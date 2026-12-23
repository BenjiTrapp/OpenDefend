import http.client
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import threading
import unittest
from urllib.request import urlopen

from src.cli.start import (ROOT, SKILLS, client_command, ensure_link, global_skill_directories,
                           link_skills, project_links)
from src.server.workspace import make_server, workspace_url


class WorkspaceServerTests(unittest.TestCase):
    def setUp(self):
        self.server = make_server('127.0.0.1', 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_serves_workspace_and_health(self):
        base = workspace_url('127.0.0.1', self.port)
        page = urlopen(base).read().decode()
        self.assertIn('<title>OpenDefend', page)
        self.assertIn('href="opendefend-royal.png"', page)
        self.assertIn('src="opendefend-royal.png"', page)
        self.assertIn('function answer', urlopen(base + 'workspace.js').read().decode())
        with urlopen(base + 'opendefend-royal.png') as logo:
            self.assertEqual(logo.headers.get_content_type(), 'image/png')
            self.assertEqual(logo.read(8), bytes.fromhex('89504e470d0a1a0a'))
        health = json.loads(urlopen(base + 'healthz').read())
        self.assertEqual(health, {'ok': True, 'app': 'OpenDefend', 'workspace': 'web'})

    def test_obsidian_requires_local_origin_and_fixed_destination(self):
        from tempfile import TemporaryDirectory

        def request(action, origin=None, **extra):
            host = f'127.0.0.1:{self.port}'
            conn = http.client.HTTPConnection(host, timeout=5)
            conn.request('POST', '/integration/obsidian', json.dumps(dict(
                action=action, cases=[dict(case_id='test')], **extra)), headers={
                    'Origin': origin or 'http://' + host, 'Content-Type': 'application/json',
                    'X-OpenDefend': 'integration'})
            response = conn.getresponse()
            body = response.read()
            conn.close()
            return response.status, body

        self.assertEqual(request('push')[0], 409)
        self.assertEqual(request('zip')[1][:2], b'PK')
        with TemporaryDirectory() as tmp:
            self.server.obsidian_vault = Path(tmp)
            self.assertEqual(request('push', origin='https://invalid.example')[0], 403)
            self.assertEqual(request('push', path='/tmp')[0], 400)
            status, data = request('push')
            self.assertEqual(status, 201)
            self.assertTrue((Path(tmp) / json.loads(data)['folder'] / 'Index.md').is_file())

    def test_lab_launch_is_local_fixed_and_opt_in(self):
        def launch(path, origin=None, body=None, method='POST'):
            conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
            conn.request(method, path, body=body, headers={
                'Origin': origin or f'http://127.0.0.1:{self.port}', 'X-OpenDefend': 'launch'})
            response = conn.getresponse()
            response.read()
            conn.close()
            return response.status

        for tool in ('tdc', 'rea'):
            path = f'/lab/{tool}/start'
            self.assertEqual(launch(path), 409)
            self.server.lab_commands[tool] = [sys.executable, '-c', 'import sys; assert len(sys.argv)==1']
            self.assertEqual(launch(path, origin='https://example.invalid'), 403)
            self.assertEqual(launch(path, body=b'case'), 403)
            self.assertEqual(launch(path, method='PUT'), 405)
            self.assertNotIn(tool, self.server.lab_processes)
            self.assertEqual(launch(path), 200)
        self.assertEqual(launch('/lab/other/start'), 405)

    def test_rejects_traversal_hidden_and_writes(self):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        for path in ('/../README.md', '/%2e%2e/README.md', '/screenshots/', '/missing.js'):
            connection.request('GET', path)
            response = connection.getresponse()
            response.read()
            self.assertEqual(response.status, 404, path)
        connection.request('POST', '/')
        response = connection.getresponse()
        response.read()
        self.assertEqual(response.status, 405)
        connection.close()


class SkillLinkTests(unittest.TestCase):
    def test_links_are_idempotent_and_do_not_overwrite_conflicts(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as folder:
            folder = Path(folder)
            target = folder / 'skills'
            first = link_skills([target])
            self.assertEqual({status for status, _ in first}, {'linked'})
            self.assertTrue(all((target / name / 'SKILL.md').is_file() for name in SKILLS))
            second = link_skills([target])
            self.assertEqual({status for status, _ in second}, {'unchanged'})
            conflict = folder / 'other'
            conflict.mkdir()
            existing = conflict / 'opendefend'
            existing.write_text('keep')
            status, _ = ensure_link(ROOT / 'skills' / 'opendefend', existing)
            self.assertEqual(status, 'conflict')
            self.assertEqual(existing.read_text(), 'keep')

    def test_global_destinations_follow_environment(self):
        folders = global_skill_directories(
            {'XDG_CONFIG_HOME': '/tmp/xdg', 'CODEX_HOME': '/tmp/codex'}, '/tmp/home')
        self.assertEqual([str(folder) for folder in folders], [
            '/tmp/xdg/opencode/skills', '/tmp/home/.agents/skills',
            '/tmp/home/.claude/skills', '/tmp/codex/skills'])

    def test_project_links_are_present(self):
        self.assertEqual({status for status, _ in project_links()}, {'unchanged'})


class ClientCommandTests(unittest.TestCase):
    def test_opencode(self):
        self.assertEqual(client_command('opencode', root='/case'),
                         ['opencode', '/case'])
        self.assertEqual(client_command('opencode', root='/case', model='ollama/gemma3:4b',
                                        prompt='Triage', run=True),
                         ['opencode', 'run', '--agent', 'opendefend', '--model',
                          'ollama/gemma3:4b', 'Triage'])
        with self.assertRaises(ValueError):
            client_command('opencode', model='openai/gpt-5')

    def test_codex_and_claude(self):
        self.assertEqual(client_command('codex', root='/case', model='m', prompt='Review'),
                         ['codex', '-C', '/case', '-m', 'm', 'Review'])
        self.assertEqual(client_command('codex', root='/case', prompt='Review', run=True),
                         ['codex', 'exec', '-C', '/case', 'Review'])
        self.assertEqual(client_command('claude', model='m', prompt='Review', run=True),
                         ['claude', '-p', '--model', 'm', 'Review'])
        self.assertEqual(client_command('claude', prompt='Review'),
                         ['claude', 'Review'])
        with self.assertRaises(ValueError):
            client_command('claude', run=True)


class LauncherTests(unittest.TestCase):
    def test_setup_only(self):
        result = subprocess.run([str(ROOT / 'bin/opendefend-start'), '--setup-only',
                                 '--client', 'none', '--no-install'],
                                capture_output=True, text=True, check=True)
        self.assertIn('Workspace:', result.stdout)
        self.assertNotIn('client command not found', result.stderr)

    def test_server_starts_and_serves_until_terminated(self):
        env = dict(os.environ, PYTHONUNBUFFERED='1')
        process = subprocess.Popen(
            [str(ROOT / 'bin/opendefend-start'), '--client', 'none', '--no-browser',
             '--no-install', '--port', '0'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        try:
            url = None
            for _ in range(20):
                ready, _, _ = select.select([process.stdout], [], [], 5)
                if not ready:
                    self.fail('Launcher did not print the workspace URL')
                line = process.stdout.readline()
                if line.startswith('Workspace: '):
                    url = line.split(': ', 1)[1].strip()
                    break
            self.assertIsNotNone(url)
            health = json.loads(urlopen(url + 'healthz').read())
            self.assertTrue(health['ok'])
        finally:
            process.terminate()
            process.wait(timeout=5)
            process.stdout.close()
            process.stderr.close()
        self.assertIn(process.returncode, (0, -15))


if __name__ == '__main__':
    unittest.main()
