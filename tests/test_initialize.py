import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from src.cli import initialize
from src.shared.runtime import interpreter


class InitializationTests(unittest.TestCase):
    def test_platform_paths(self):
        for system in ('linux', 'darwin'):
            self.assertEqual(interpreter('env', system), Path('env/bin/python'))
        self.assertEqual(interpreter('env', 'win32'), Path('env/Scripts/python.exe'))

    def test_checked_portable_tools(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            archive = folder/'tool.zip'
            with zipfile.ZipFile(archive, 'w') as bundle:
                bundle.writestr('folder/bin/tool', 'synthetic')
            with self.assertRaises(ValueError):
                initialize.install_archive('rea', archive, '0'*64, folder)
            expected = hashlib.sha256(archive.read_bytes()).hexdigest()
            for _ in range(2):
                target = initialize.install_archive('rea', archive, expected, folder)
                self.assertEqual((target/'folder/bin/tool').read_text(), 'synthetic')
            for name in ('../escape', 'C:/Windows/escape', '/absolute', '..\\escape'):
                with zipfile.ZipFile(archive, 'w') as bundle:
                    bundle.writestr(name, 'invalid')
                with self.assertRaises(ValueError):
                    initialize.install_archive('ghidra', archive, hashlib.sha256(archive.read_bytes()).hexdigest(), folder)

    def test_mcp_config_requires_pinned_package(self):
        with tempfile.TemporaryDirectory() as work, patch('src.cli.initialize.install_python') as install:
            path = Path(work)/'config.json'
            path.write_text('{"mcpServers":{"extra":{"package":"unversioned","command":"tool","actions":{}}}}')
            with self.assertRaises(ValueError):
                initialize.configure_mcp(path)
            install.assert_not_called()

    def test_installed_clients_are_preserved(self):
        with patch('shutil.which', return_value='/tmp/example'), patch('src.cli.initialize.run') as run:
            initialize.install_clients(list(initialize.CLIENTS))
            run.assert_not_called()

    def test_existing_environment_is_ready(self):
        from src.cli.start import prepare_environment
        with tempfile.TemporaryDirectory() as work, patch('src.cli.start.python_has_dependencies', return_value=True):
            env = Path(work)/'.venv'
            python = interpreter(env)
            python.parent.mkdir(parents=True)
            python.touch()
            self.assertEqual(prepare_environment(work, install=False), (env, True, 'project virtualenv'))

    def test_browser_only_installs_registered_missing_packages(self):
        from src.server import integrations
        with tempfile.TemporaryDirectory() as work, patch('src.shared.mcp_packages.STATE', Path(work)), \
                patch('importlib.util.find_spec', return_value=True), patch.object(initialize, 'install_profile') as install:
            spec = dict(package='approved==1.0', command='approved', actions={})
            registry = {'test': spec}
            self.assertEqual(integrations.availability('test', spec)['install'], 'approved==1.0')
            for invalid in ({'server':'unknown'}, {'server':'test','command':'other'}, {'server':'test','package':'other'}):
                with self.assertRaises(integrations.Invalid):
                    integrations.dispatch(registry, 'install', invalid)
            install.assert_not_called()
            integrations.dispatch(registry, 'install', {'server':'test'})
            install.assert_called_once_with('test', spec)
            binary = initialize.executable('test', spec)
            binary.parent.mkdir(parents=True)
            binary.touch()
            with self.assertRaises(integrations.Invalid):
                integrations.dispatch(registry, 'install', {'server':'test'})
            self.assertNotIn('install', integrations.availability('test', spec))
