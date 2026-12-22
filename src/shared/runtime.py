"""Portable project paths shared by the installer, CLI and local server."""
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / '.opendefend'


def scripts(folder, platform=None):
    return Path(folder) / ('Scripts' if (platform or sys.platform) == 'win32' else 'bin')


def interpreter(folder, platform=None):
    return scripts(folder, platform) / ('python.exe' if (platform or sys.platform) == 'win32' else 'python')


def activate():
    python = interpreter(ROOT / '.venv')
    if python.is_file() and Path(sys.prefix).resolve() != python.parent.parent.resolve():
        os.execv(str(python), [str(python), *sys.argv])
    npm = STATE / 'clients' / 'node_modules' / '.bin'
    paths = [str(p) for p in (npm, python.parent) if p.is_dir()]
    os.environ['PATH'] = os.pathsep.join([*paths, os.environ.get('PATH', '')])
