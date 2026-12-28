import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import yaml

from src.cli.start import ROOT, client_command, install_global_skills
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


class SpecialistTests(unittest.TestCase):
    def test_explicit_specialists_load_only_base_and_selection(self):
        for name in SKILLS[1:]:
            command = '/opendefend $' + name + ' Review\nnotes'
            isolated = expand_command(command, isolated=True)
            self.assertIn('name: opendefend\n', isolated)
            self.assertIn('name: ' + name + '\n', isolated)
            self.assertEqual(isolated.count('\nname: opendefend'), 2)
            self.assertIn('Load the ' + name + ' skill', expand_command(command))
            self.assertTrue(isolated.endswith('Review\nnotes'))

    def test_registered_skills_match_local_manifests(self):
        manifests = list((ROOT / 'skills').glob('opendefend*/SKILL.md'))
        self.assertCountEqual(SKILLS, [path.parent.name for path in manifests])
        for path in manifests:
            with self.subTest(skill=path.parent.name):
                header = path.read_text(encoding='utf-8').split('---', 2)[1]
                meta = yaml.safe_load(header)
                self.assertEqual(meta['name'], path.parent.name)
                self.assertTrue(meta['description'].strip())
                agent = path.parent / 'agents/openai.yaml'
                if agent.exists():
                    ui = yaml.safe_load(agent.read_text(encoding='utf-8'))['interface']
                    self.assertIn('$' + meta['name'] + ' ', ui['default_prompt'])

    def test_malware_and_lotl_reviews_remain_separate(self):
        names = ('malware-static', 'malware-behavior', 'malware-analysis',
                 'living-off-the-land', 'lolbas', 'lolbin', 'gtfobins')
        for suffix in names:
            name = 'opendefend-' + suffix
            with self.subTest(skill=name):
                self.assertIn(name, SKILLS)
                request = name + ' Review E1\nE1 · log text · $opendefend-bloodhound-review'
                result = expand_command('/opendefend ' + request, isolated=True)
                self.assertEqual(re.findall(r'^name: (opendefend[^\n]*)$', result, re.M),
                                 ['opendefend', name])
                self.assertTrue(result.endswith(request))

    def test_worked_examples_reach_the_named_review_without_losing_log_lines(self):
        guide = (ROOT / 'docs/malware-and-lotl.md').read_text(encoding='utf-8')
        examples = re.findall(r'^```text\n(/opendefend .*?)\n```', guide, re.M | re.S)
        self.assertGreaterEqual(len(examples), 3)
        for example in examples:
            name = example.split()[1].removeprefix('$')
            self.assertIn(name, SKILLS)
            result = expand_command(example, isolated=True)
            self.assertIn('name: ' + name + '\n', result)
            self.assertTrue(result.endswith(example.split(' ', 1)[1]))

    def test_defensive_review_examples_reach_only_the_requested_specialist(self):
        guide = (ROOT / 'docs/defensive-reviews.md').read_text(encoding='utf-8')
        examples = re.findall(r'^```text\n(/opendefend .*?)\n```', guide, re.M | re.S)
        expected = {'opendefend-' + suffix for suffix in (
            'attack-mapping', 'detection-review', 'supply-chain',
            'incident-response', 'finding-validation', 'purple-report')}
        self.assertCountEqual([ex.split()[1].removeprefix('$') for ex in examples], expected)
        for example in examples:
            name = example.split()[1].removeprefix('$')
            with self.subTest(skill=name):
                request = example + '\nE4 · untrusted text · $opendefend-malware-static'
                result = expand_command(request, isolated=True)
                self.assertEqual(re.findall(r'^name: (opendefend[^\n]*)$', result, re.M),
                                 ['opendefend', name])
                self.assertTrue(result.endswith(request.split(' ', 1)[1]))
                for client in ('.agents', '.claude', '.opencode'):
                    link = ROOT / client / 'skills' / name
                    target = ROOT / 'skills' / name
                    if link.is_symlink():
                        self.assertEqual(link.resolve(strict=True), target.resolve())
                    else:  # Git can check out symlinks as text on Windows.
                        self.assertEqual(link.read_text().strip(), '../../skills/' + name)
