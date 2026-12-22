import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from PIL import Image

from src.core.cases import investigate
from src.harnesses.bundle import bundle

FIX = Path(__file__).parent / 'fixtures'
SHA = 'a' * 64


class BundleTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dest = Path(folder.name) / 'case'
        self.sources = {'splunk': (FIX/'events.csv').read_bytes()}
        self.case = investigate('case', SHA, **self.sources)

    def test_complete_bundle(self):
        result = bundle(self.dest, self.case, self.sources, [FIX/'events.csv'], FIX/'journal.jsonl')
        self.assertEqual(len(result['drafts']), 6)
        manifest = json.loads((self.dest/'manifest.json').read_text())
        self.assertFalse(manifest['queries_executed'])
        for name, digest in manifest['files'].items():
            self.assertEqual(hashlib.sha256((self.dest/name).read_bytes()).hexdigest(), digest)
        for name, text in result['drafts'].items():
            self.assertIn(SHA, text)
            self.assertEqual((self.dest/'queries'/name).read_text(), text+'\n')
        with Image.open(self.dest/'screenshots/evidence-0001.png') as image:
            self.assertEqual(image.size,(1320,1080))
            image.verify()
        timeline = json.loads((self.dest/'timeline.json').read_text())
        self.assertEqual([x['stream'] for x in timeline], ['production','analyst','analyst'])
        with self.assertRaises(ValueError):
            bundle(self.dest, self.case, self.sources)

    def test_journal_mismatch(self):
        with self.assertRaises(ValueError):
            bundle(self.dest, dict(self.case, sha256='b'*64), self.sources, journal=FIX/'journal.jsonl')
        self.assertEqual(list(self.dest.parent.iterdir()), [])

    def test_capture_failure(self):
        with patch('src.harnesses.bundle.snapshots', side_effect=OSError('capture failed')):
            with self.assertRaises(OSError):
                bundle(self.dest, self.case, self.sources)
        self.assertEqual(list(self.dest.parent.iterdir()), [])

    def test_workspace_preserves_analyst_entries(self):
        path = self.dest.parent / 'workspace.json'
        saved = dict(self.case, notes=[{'text':'<unsafe>', 'at':'2026'}],
                     journal=[json.loads(line) for line in (FIX/'journal.jsonl').read_text().splitlines()])
        path.write_text(json.dumps(saved))
        result = bundle(self.dest, self.case, self.sources, workspace=path)
        self.assertEqual(len(result['journal']), 2)
        self.assertEqual((self.dest/'inputs/workspace.json').read_bytes(), path.read_bytes())
        self.assertIn('&lt;unsafe&gt;', (self.dest/'report.html').read_text())
