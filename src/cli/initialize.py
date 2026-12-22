"""Install the workspace and optional, explicitly selected local tools."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

from src.shared.mcp_packages import executable, package_paths
from src.shared.runtime import ROOT, STATE, interpreter, scripts
from src.server.integrations import servers

CLIENTS = {'codex': '@openai/codex', 'claude': '@anthropic-ai/claude-code', 'opencode': 'opencode-ai'}
TDC = 'transportable-detonation-chamber'
PACKAGES = ('ghidra', 'rea', 'splunk')


def run(*args, **kwargs):
    subprocess.run([str(x) for x in args], check=True, timeout=600, **kwargs)


def install_python(folder, *requirements):
    python = interpreter(folder)
    if not python.is_file():
        run(sys.executable, '-m', 'venv', folder)
    if subprocess.run([str(python), '-c', 'import pip'], stderr=subprocess.DEVNULL).returncode:
        run(python, '-m', 'ensurepip')
    run(python, '-m', 'pip', 'install', '--disable-pip-version-check', *requirements)
    return python


def install_clients(names):
    pending = [CLIENTS[name] for name in names if not shutil.which(name)]
    if not pending:
        return
    npm = shutil.which('npm')
    if not npm:
        raise ValueError('Install Node.js with npm to install the selected AI clients.')
    folder = STATE / 'clients'
    folder.mkdir(exist_ok=True)
    run(npm, 'install', '--prefix', folder, '--no-audit', '--no-fund', *pending)


def install_tdc(source):
    if not source:
        source = ROOT.parent / TDC
        if not source.is_dir():
            source = STATE / TDC
            if not source.exists():
                run('git', 'clone', '--depth', '1', 'https://github.com/BenjiTrapp/'+TDC+'.git', source)
    source = source.expanduser().resolve()
    for folder, entry in [('webui', 'app.py'), ('mcp', 'server.py')]:
        if not (source / folder / entry).is_file():
            raise ValueError('Expected a TDC checkout with webui/app.py and mcp/server.py.')
    # Keep both dependency sets out of the system environment and the TDC checkout.
    install_python(ROOT / '.venv', '-r', source / 'webui/requirements.txt', '-r', source / 'mcp/requirements.txt')
    return str(source)


def install_archive(name, filename, expected, state=STATE):
    if name not in PACKAGES:
        raise ValueError('Archive name must be ghidra, rea or splunk.')
    target = state / 'tools' / name
    target.parent.mkdir(parents=True, exist_ok=True)
    with Path(filename).expanduser().open('rb') as raw:
        digest = hashlib.sha256()
        for block in iter(lambda: raw.read(1024 * 1024), b''):
            digest.update(block)
        if digest.hexdigest() != expected.lower():
            raise ValueError('Archive SHA-256 mismatch for ' + name)
        if target.exists():
            if (target / '.installed-sha256').read_text() == digest.hexdigest():
                return target
            raise ValueError('Existing tool directory will not be overwritten.')
        raw.seek(0)
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp, zipfile.ZipFile(raw) as archive:
            staging = Path(tmp) / 'install'
            staging.mkdir()
            for item in archive.infolist():
                path = PureWindowsPath(item.filename)
                mode = item.external_attr >> 16
                if (path.anchor or '..' in path.parts or ':' in item.filename or
                        stat.S_ISLNK(mode) or any(PureWindowsPath(x).is_reserved() for x in path.parts)):
                    raise ValueError('Unsafe archive entry.')
                destination = staging.joinpath(*path.parts)
                if item.is_dir():
                    destination.mkdir(parents=True, exist_ok=True)
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as src, destination.open('xb') as dest:
                    shutil.copyfileobj(src, dest)
                if mode & 0o111:
                    destination.chmod(0o755)
            (staging / '.installed-sha256').write_text(digest.hexdigest())
            staging.rename(target)
    return target


def install_profile(name, spec):
    folder, binary = package_paths(name, spec)
    install_python(folder, spec['package'])
    if not binary.is_file():
        raise ValueError('MCP executable missing after installation: ' + spec['command'])


def configure_mcp(path):
    data = json.loads(path.read_text(encoding='utf-8'))
    for name, spec in data['mcpServers'].items():
        if 'package' in spec:
            install_profile(name, spec)
    dest = STATE / 'mcp.json'
    pending = dest.with_suffix('.tmp')
    pending.write_text(json.dumps(data, indent=2), encoding='utf-8')
    servers(pending)
    pending.replace(dest)
    return str(dest)


def main(argv=None):
    parser = argparse.ArgumentParser(prog='opendefend init', description=__doc__)
    parser.add_argument('--tools', nargs='+', choices=[*CLIENTS, 'tdc'], default=[])
    parser.add_argument('--tdc-dir', type=Path, help='Use a trusted TDC checkout')
    parser.add_argument('--rea-launcher', type=Path, help='Installed executable for the REA UI')
    parser.add_argument('--archive', nargs=3, action='append', default=[], metavar=('NAME','ZIP','SHA256'),
                        help='Install a verified portable ghidra, rea or splunk ZIP')
    parser.add_argument('--mcp-config', type=Path, help='Install and register trusted local MCP profiles')
    parser.add_argument('--exports', type=Path, help='Root of approved per-hash exports')
    parser.add_argument('--check', action='store_true', help='Check existing setup without installing')
    args = parser.parse_args(argv)
    if sys.version_info < (3, 10):
        parser.error('Python 3.10+ required')
    env = ROOT / '.venv'
    config = STATE / 'init.json'
    try:
        settings = json.loads(config.read_text(encoding='utf-8')) if config.exists() else {}
        print('OpenDefend', sys.platform, flush=True)
        if not args.check:
            STATE.mkdir(exist_ok=True, mode=0o700)
            install_python(env, '-r', ROOT/'requirements.txt', '-r', ROOT/'requirements-integrations.txt')
            from src.cli.start import print_links, project_links
            print_links(project_links())
            exports = args.exports or Path(settings.get('exports', STATE/'exports'))
            exports = exports.expanduser().resolve()
            exports.mkdir(parents=True, exist_ok=True, mode=0o700)
            settings['exports'] = str(exports)
            install_clients([name for name in args.tools if name in CLIENTS])
            if 'tdc' in args.tools or args.tdc_dir:
                settings['tdc_dir'] = install_tdc(args.tdc_dir)
            for name, archive, digest in args.archive:
                print('Installed', install_archive(name, archive, digest))
            if args.rea_launcher:
                launcher = args.rea_launcher.expanduser().resolve(strict=True)
                if not launcher.is_file() or not os.access(launcher, os.X_OK):
                    raise ValueError('Expected an executable REA launcher.')
                settings['rea_launcher'] = str(launcher)
            if args.mcp_config:
                settings['mcp_config'] = configure_mcp(args.mcp_config)
            pending = config.with_suffix('.tmp')
            pending.write_text(json.dumps(settings, indent=2), encoding='utf-8')
            pending.replace(config)
        run(interpreter(env), '-B', '-c', 'import PIL, yaml, httpx, boto3, mcp, src.server.local_mcp', cwd=ROOT)
        for name in CLIENTS:
            binary = shutil.which(name, path=str(STATE/'clients/node_modules/.bin')+os.pathsep+os.getenv('PATH',''))
            print(name, binary or 'optional, not installed')
        if not config.exists():
            raise ValueError('Run init first.')
        os.environ.setdefault('OPENDEFEND_EXPORTS', settings['exports'])
        if not Path(os.environ['OPENDEFEND_EXPORTS']).is_dir():
            raise ValueError('Exports directory is missing.')
        for name, spec in servers(settings.get('mcp_config'), settings.get('tdc_dir')).items():
            if 'command' in spec and not executable(name, spec).is_file():
                raise ValueError('MCP executable missing for ' + name)
            print('MCP', name, ', '.join(spec['actions']) or 'discovery only')
        print('Start with', 'py -3 bin/opendefend-start' if os.name == 'nt' else 'bin/opendefend-start', '--client none')
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))
