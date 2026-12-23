"""Start the local OpenDefend workspace and connect local AI coding clients."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time
import webbrowser

from src.providers.ghidra import ghidra_home
from src.shared.commands import SKILLS, expand_command
from src.shared.runtime import STATE, interpreter, scripts
from src.server.integrations import servers
from src.server.workspace import WEB_ROOT, make_server, workspace_url

ROOT = Path(__file__).resolve().parents[2]
PROJECT_LINK_ROOTS = ('.opencode/skills', '.agents/skills', '.claude/skills')
CLIENTS = ('auto', 'opencode', 'codex', 'claude', 'none')
LOOPBACK = {'127.0.0.1', 'localhost', '::1'}


def skill_sources(root=ROOT):
    return {name: Path(root) / 'skills' / name for name in SKILLS}


def ensure_link(source, target, relative=False):
    """Create a skill or command link without replacing unrelated user content."""
    source = Path(source).resolve()
    target = Path(target)
    if not source.exists():
        return 'missing', target
    if target.is_symlink():
        try:
            if target.resolve() == source:
                return 'unchanged', target
        except OSError:
            pass
        return 'conflict', target
    if target.exists():
        return 'conflict', target
    target.parent.mkdir(parents=True, exist_ok=True)
    link_target = os.path.relpath(source, target.parent) if relative else str(source)
    try:
        target.symlink_to(link_target, target_is_directory=source.is_dir())
    except OSError:
        if os.name != 'nt':
            raise
        # Standard Windows accounts may lack symlink privileges.
        if source.is_dir():
            shutil.copytree(source, target, ignore=shutil.ignore_patterns('__pycache__'))
        else:
            with target.open('xb') as output:
                output.write(source.read_bytes())
        return 'copied', target
    return 'linked', target


def link_skills(destinations, root=ROOT, relative=False):
    results = []
    for destination in destinations:
        for name, source in skill_sources(root).items():
            status, target = ensure_link(source, Path(destination) / name, relative=relative)
            results.append((status, target))
    return results


def project_links(root=ROOT):
    return link_skills([Path(root) / item for item in PROJECT_LINK_ROOTS], root=root, relative=True)


def global_skill_directories(environ=None, home=None):
    env = os.environ if environ is None else environ
    home = Path.home() if home is None else Path(home)
    config = Path(env.get('XDG_CONFIG_HOME', home / '.config'))
    codex = Path(env.get('CODEX_HOME', home / '.codex'))
    return [
        config / 'opencode' / 'skills',
        home / '.agents' / 'skills',
        home / '.claude' / 'skills',
        codex / 'skills',
    ]


def python_has_dependencies(python):
    check = 'import PIL, yaml'
    try:
        return subprocess.run([str(python), '-c', check], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def prepare_environment(root=ROOT, install=True):
    """Prefer the project venv, otherwise use the interpreter running this script."""
    root = Path(root)
    venv = root / '.venv'
    venv_python = interpreter(venv)
    if venv_python.exists() and python_has_dependencies(venv_python):
        return venv, True, 'project virtualenv'
    if python_has_dependencies(sys.executable):
        return None, True, 'system Python'
    if not install:
        return None, False, 'dependencies missing (Pillow, PyYAML)'
    try:
        subprocess.run([sys.executable, '-m', 'venv', str(venv)], check=True, timeout=120)
        subprocess.run([str(venv_python), '-m', 'pip', 'install', '-r',
                        str(root / 'requirements.txt')], check=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, False, f'could not install dependencies: {exc}'
    if not python_has_dependencies(venv_python):
        return None, False, 'dependency installation did not provide Pillow and PyYAML'
    return venv, True, 'created project virtualenv'


def detect_client():
    for name in ('opencode', 'codex', 'claude'):
        if shutil.which(name):
            return name
    return None


def client_command(client, root=ROOT, model=None, prompt=None, run=False):
    prompt = expand_command(prompt)
    root = str(root)
    if client == 'opencode':
        if run:
            if not prompt:
                raise ValueError('--run with OpenCode requires --prompt or a positional prompt')
            command = ['opencode', 'run', '--agent', 'opendefend']
            if model:
                command += ['--model', model]
            return command + [prompt]
        if model:
            raise ValueError('--model with interactive OpenCode requires --run; use /models in the TUI')
        command = ['opencode']
        if prompt:
            command += ['--prompt', prompt]
        return command + [root]
    if client == 'codex':
        if run:
            command = ['codex', 'exec', '-C', root]
            if model:
                command += ['-m', model]
            if not prompt:
                raise ValueError('--run with Codex requires --prompt or a positional prompt')
            return command + [prompt]
        command = ['codex', '-C', root]
        if model:
            command += ['-m', model]
        if prompt:
            command.append(prompt)
        return command
    if client == 'claude':
        command = ['claude']
        if run:
            command.append('-p')
        if model:
            command += ['--model', model]
        if run and not prompt:
            raise ValueError('--run with Claude Code requires --prompt or a positional prompt')
        if prompt:
            command.append(prompt)
        return command
    raise ValueError('Unknown client: ' + str(client))


def build_parser():
    parser = argparse.ArgumentParser(
        prog='opendefend-start',
        description='Start the OpenDefend browser workspace and connect OpenCode, Codex, Claude Code or another model.')
    parser.add_argument('--host', default='127.0.0.1', help='Bind address (default: loopback 127.0.0.1)')
    parser.add_argument('--port', type=int, default=8765, help='Port, or 0 for an available port')
    parser.add_argument('--obsidian-vault', type=Path, default=os.getenv('OPENDEFEND_OBSIDIAN_VAULT') or None,
                        help='Existing local Obsidian vault for manually requested case snapshots')
    parser.add_argument('--mcp-config', type=Path, help='Trusted local MCP server and action definitions')
    parser.add_argument('--tdc-dir', type=Path, help='Enable TDC dashboard launch from a trusted TDC checkout')
    parser.add_argument('--rea-launcher', type=Path, help='Enable a trusted, no-argument REA executable')
    parser.add_argument('--no-browser', action='store_true', help='Do not open the workspace in a browser')
    parser.add_argument('--client', choices=CLIENTS, default='auto',
                        help='AI client to launch (default: auto-detect in an interactive terminal)')
    parser.add_argument('--model', help='Provider/model for one-shot --run or supported interactive clients')
    parser.add_argument('--prompt', dest='prompt_option', metavar='PROMPT',
                        help='Optional prompt or question for the AI client')
    parser.add_argument('prompt_positional', nargs='?', metavar='PROMPT',
                        help='Prompt as a positional argument')
    parser.add_argument('--run', action='store_true', help='Run one non-interactive AI request and exit')
    parser.add_argument('--install-skills', action='store_true',
                        help='Link the OpenDefend command and skills into global OpenCode, Codex and Claude skill folders')
    parser.add_argument('--setup-only', action='store_true',
                        help='Prepare links, check dependencies and print the plan without serving')
    parser.add_argument('--no-install', action='store_true',
                        help='Do not create a virtualenv if Python dependencies are missing')
    parser.add_argument('--verbose', action='store_true', help='Log HTTP requests')
    return parser


def print_links(results):
    for status, target in results:
        if status in ('linked', 'copied', 'conflict', 'missing'):
            note = '' if status in ('linked', 'copied') else ' (skipped)'
            print(f'Skill {status}: {target}{note}')


def install_global_skills():
    destinations = global_skill_directories()
    links = link_skills(destinations)
    command = Path('commands/opendefend.md')
    links.append(ensure_link(ROOT / '.opencode' / command, destinations[0].parent / command))
    return links


def should_open_browser(environ=None):
    env = os.environ if environ is None else environ
    if sys.platform.startswith('linux'):
        return bool(env.get('DISPLAY') or env.get('WAYLAND_DISPLAY'))
    return sys.platform in ('darwin', 'win32')


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = STATE / 'init.json'
    if settings.is_file():
        try:
            defaults = json.loads(settings.read_text(encoding='utf-8'))
            for field in ('tdc_dir', 'rea_launcher', 'mcp_config'):
                if not getattr(args, field) and defaults.get(field):
                    setattr(args, field, Path(defaults[field]))
            if defaults.get('exports'):
                os.environ.setdefault('OPENDEFEND_EXPORTS', defaults['exports'])
        except (ValueError, TypeError, OSError, AttributeError):
            parser.error('Invalid .opendefend/init.json')
    args.prompt = args.prompt_option if args.prompt_option is not None else args.prompt_positional
    if args.port < 0 or args.port > 65535:
        parser.error('--port must be between 0 and 65535')
    if args.run and not args.prompt:
        parser.error('--run requires --prompt or a positional prompt')
    if args.model and args.run is False and args.client == 'opencode':
        parser.error('--model with interactive OpenCode requires --run; use /models in the TUI')

    if args.obsidian_vault:
        vault = args.obsidian_vault.expanduser().resolve()
        if args.host not in ('127.0.0.1', 'localhost') or not vault.is_dir() or vault.is_relative_to(WEB_ROOT.resolve()):
            parser.error('Obsidian requires IPv4 loopback and an existing directory outside the web root.')
        args.obsidian_vault = vault
    links = project_links()
    print_links(links)
    if args.install_skills:
        print_links(install_global_skills())
    venv, deps_ok, note = prepare_environment(install=not args.no_install)
    print(f'Python: {note}')
    if not deps_ok:
        print('Warning: bundle generation needs Pillow and PyYAML. Install with: '
              'python3 -m pip install -r requirements.txt', file=sys.stderr)
    client = args.client
    if client == 'auto':
        client = detect_client() if sys.stdin.isatty() and not args.setup_only else None
    if client == 'none':
        client = None
    elif client and not shutil.which(client):
        print(f'Warning: client command not found: {client}', file=sys.stderr)
        client = None
    if args.setup_only:
        if client:
            try:
                print('AI command:', ' '.join(client_command(client, model=args.model,
                                                             prompt=args.prompt, run=args.run)))
            except ValueError as exc:
                parser.error(str(exc))
        print('Workspace: ' + str(WEB_ROOT))
        print('Ready. Global skill links are optional: add --install-skills.')
        return 0
    if args.run and not client:
        parser.error('--run requires an available AI client; choose --client opencode|codex|claude')

    host = args.host
    if host not in LOOPBACK:
        print('Warning: the workspace has no authentication and binds beyond loopback: ' + host,
              file=sys.stderr)
    try:
        server = make_server(host, args.port, web_root=WEB_ROOT, verbose=args.verbose)
    except OSError as exc:
        parser.error(f'Cannot bind {host}:{args.port} ({exc}). Try --port 0 or another port.')
    server.obsidian_vault = args.obsidian_vault
    if args.tdc_dir or args.rea_launcher:
        if host not in ('localhost', '127.0.0.1'):
            parser.error('Lab launch requires IPv4 loopback')
    if args.tdc_dir:
        ui = args.tdc_dir.expanduser().resolve() / 'webui'
        python = interpreter(ui / '.venv')
        server.lab_commands['tdc'] = [str(python if python.exists() else sys.executable), str(ui / 'app.py')]
    try:
        server.integrations = servers(args.mcp_config, args.tdc_dir)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        parser.error('Invalid MCP configuration. Check server paths, actions and loopback URLs.')
    if host in ('localhost','127.0.0.1') and (home := ghidra_home()):
        server.lab_commands['ghidra'] = [str(home / ('ghidraRun.bat' if os.name == 'nt' else 'ghidraRun'))]
    if args.rea_launcher:
        server.lab_commands['rea'] = [str(args.rea_launcher.expanduser().resolve())]
    port = server.server_address[1]
    url = workspace_url(host, port)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.2}, daemon=True)
    thread.start()
    print(f'Workspace: {url}', flush=True)
    print('No case data is sent automatically. Press Ctrl+C to stop the workspace.', flush=True)
    if args.prompt and not client:
        print('Tip: choose --client opencode|codex|claude to pass the prompt to a client.', file=sys.stderr)
    if not args.no_browser and should_open_browser():
        try:
            webbrowser.open(url)
        except webbrowser.Error:
            pass

    stop = threading.Event()

    def request_stop(signum, frame):
        stop.set()

    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(signum, request_stop)
        except (ValueError, OSError):
            pass

    env = dict(os.environ)
    if venv is not None:
        env['PATH'] = str(scripts(venv)) + os.pathsep + env.get('PATH', '')
        env['VIRTUAL_ENV'] = str(venv)
    exit_code = 0
    try:
        if client:
            command = client_command(client, model=args.model, prompt=args.prompt, run=args.run)
            print('Starting AI client: ' + ' '.join(command), flush=True)
            result = subprocess.run(command, cwd=ROOT, env=env)
            exit_code = result.returncode
        else:
            while not stop.is_set():
                time.sleep(0.2)
    except ValueError as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        stop.set()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())
