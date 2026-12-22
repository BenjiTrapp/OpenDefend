"""Resolve a trusted, pinned MCP profile inside its own local environment."""
from pathlib import Path
import os
import re

from src.shared.runtime import STATE, scripts


def package_paths(name, spec):
    package, command = spec['package'], spec['command']
    if (not re.fullmatch(r'[A-Za-z0-9_-]+', name)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9.+_-]*', package)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*', command)
            or 'url' in spec):
        raise ValueError('Use an exact MCP package version and a simple executable name.')
    folder = STATE / 'mcp' / name / package
    binary = scripts(folder) / (command + ('.exe' if os.name == 'nt' else ''))
    return folder, binary


def executable(name, spec):
    return package_paths(name, spec)[1] if 'package' in spec else Path(spec['command'])
