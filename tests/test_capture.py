import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from src.core.cases import investigate
from src.harnesses.bundle import bundle
from src.harnesses.integrity import verify


class CaptureTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root/'case'
        self.inbox = self.root/'exports'
        self.inbox.mkdir()
        self.case = investigate('CASE', 'a'*64, allow_empty=True)
        self.config = dict(folder=self.inbox, seconds=0, tool='Test tool',
                           version='1', analyst='Demo', kind='reversing')

    def test_collection_versions_and_skips(self):
        report = self.inbox/'static.txt'
        report.write_text('v1')
        (self.inbox/'draft.tmp').write_text('partial')
        (self.inbox/'link').symlink_to(report)
        self.config['seconds'] = 1
        with patch('src.harnesses.capture.time.monotonic', side_effect=[0,0,1]), \
             patch('src.harnesses.capture.time.sleep', side_effect=lambda _: report.write_text('v2')):
            result = bundle(self.out, self.case, {}, collection=self.config, browser='off')
        self.assertEqual(len(result['journal']), 2)
        self.assertEqual([p.read_text() for p in sorted((self.out/'inputs').iterdir())], ['v1','v2'])
        self.assertEqual(len((self.out/'journal.jsonl').read_text().splitlines()),2)
        self.assertTrue(all(x['stream']=='collection' for x in json.loads((self.out/'timeline.json').read_text())))
        self.assertTrue(verify(self.out)['ok'])

    def test_report_capture_modes(self):
        with patch('src.harnesses.capture.browser_capture', side_effect=ImportError()):
            with self.assertRaises(ValueError):
                bundle(self.out, self.case, {}, browser='required')
            self.assertFalse(self.out.exists())
            bundle(self.out, self.case, {})
        manifest = json.loads((self.out/'manifest.json').read_text())
        self.assertEqual(manifest['browser']['status'], 'unavailable')
        self.assertIn('screenshots/evidence-0001.png', manifest['files'])

    def test_tampering(self):
        bundle(self.out, self.case, {}, browser='off')
        pin = verify(self.out)['manifest_sha256']
        (self.out/'report.html').write_text('changed')
        (self.out/'unknown').touch()
        (self.out/'case.json').unlink()
        report = verify(self.out, pin)
        self.assertFalse(report['ok'])
        self.assertEqual(report['missing'], ['case.json'])
        self.assertEqual(report['changed'], ['report.html'])
        self.assertEqual(report['extra'], ['unknown'])
        with self.assertRaises(ValueError):
            verify(self.out,'0'*64)
        (self.out/'link').symlink_to(self.inbox)
        with self.assertRaises(ValueError):
            verify(self.out)

    def test_nested_target(self):
        with self.assertRaises(ValueError):
            bundle(self.inbox/'case', self.case, {}, collection=self.config)
