import base64
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from PIL import Image

from src.server.obsidian import export


class ObsidianTests(unittest.TestCase):
    def setUp(self):
        buffer = io.BytesIO()
        Image.new('RGB', (3, 3)).save(buffer, 'PNG')
        self.image = buffer.getvalue()
        self.case = dict(case_id='../outside/[[bad]]', notes=[{'text': 'A finding'}],
                         queries=[dict(platform='splunk', text='index=demo\n```\n![[untrusted]]')],
                         screenshots=[dict(file='../../outside.png', tool='Ghidra',
                                           sha256=hashlib.sha256(self.image).hexdigest(),
                                           data='data:image/png;base64,' + base64.b64encode(self.image).decode())])

    def test_restorable_zip_with_verified_attachments(self):
        cases = [self.case, {'case_id': 'second', 'tasks': [{'action': 'Review'}]}]
        name, raw = export(cases)
        with ZipFile(io.BytesIO(raw)) as archive:
            def read(path):
                return archive.read(name + '/' + path)
            self.assertTrue(all('..' not in path for path in archive.namelist()))
            self.assertEqual(json.loads(read('workspace.json')), cases)
            self.assertEqual(read('Case-001/attachments/screen-0001.png'), self.image)
            self.assertIn(b'attachments/screen-0001.png', read('Case-001/Screenshots.md'))
            self.assertIn(b'````spl', read('Case-001/Queries-and-rules.md'))
            self.assertIn(b'Review', read('Case-002/Tasks.md'))
            manifest = json.loads(read('manifest.json'))
            self.assertEqual(len(manifest['files']), len(archive.namelist()) - 1)
            for path, digest in manifest['files'].items():
                self.assertEqual(hashlib.sha256(read(path)).hexdigest(), digest)

    def test_vault_keeps_prior_snapshots_and_rejects_corruption(self):
        with TemporaryDirectory() as folder:
            vault = Path(folder)
            first, _ = export([self.case], vault)
            (vault / first / 'Index.md').write_text('analyst edit')
            second, _ = export([self.case], vault)
            self.assertNotEqual(first, second)
            self.assertEqual((vault / first / 'Index.md').read_text(), 'analyst edit')
            self.case['screenshots'][0]['sha256'] = '0' * 64
            with self.assertRaises(ValueError):
                export([self.case], vault)
            self.assertEqual(set(vault.iterdir()), {vault / first, vault / second})
