from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from src.cli.start import client_command, install_global_skills
from src.server.integrations import chat
from src.shared.commands import SKILLS, expand_command


class CommandTests(unittest.TestCase):
    def test_clients_preserve_multiline_request_as_one_argument(self):
        request = 'Welche Lücken?\n--model "test" $HOME'
        for client in ('claude', 'opencode', 'codex'):
            args = client_command(client, prompt='/opendefend ' + request, run=True)
            self.assertIn('opendefend skill', args[-1])
            self.assertTrue(args[-1].endswith(request))
        self.assertIn('opendefend skill', expand_command('/opendefend'))
        for other in ('/opendefend-extra', 'Explain /opendefend', None):
            self.assertEqual(expand_command(other), other)

    @patch('src.server.integrations.api_chat')
    def test_isolated_provider_gets_skills_only_on_request(self, api):
        chat('openai', 'test', '/opendefend Compare reports')
        prompt = api.call_args.args[2]
        for name in SKILLS:
            self.assertIn('name: ' + name + '\n', prompt)
        self.assertTrue(prompt.endswith('Compare reports'))
        chat('openai', 'test', 'hello')
        self.assertEqual(api.call_args.args[2], 'hello')

    def test_global_command_is_idempotent_and_preserves_conflicts(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch('src.cli.start.global_skill_directories', return_value=[root / 'skills']):
                status, command = install_global_skills()[-1]
                self.assertEqual(command, root / 'commands/opendefend.md')
                self.assertIn('$ARGUMENTS', command.read_text())
                self.assertEqual(install_global_skills()[-1][0], 'unchanged')
                command.unlink()
                command.write_text('custom')
                self.assertEqual(install_global_skills()[-1][0], 'conflict')
                self.assertEqual(command.read_text(), 'custom')
