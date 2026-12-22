from pathlib import Path
import runpy
import unittest

compare = runpy.run_path(str(Path(__file__).resolve().parents[1] /
    'skills/opendefend-bloodhound-review/scripts/compare.py'))['compare']


class ReviewTests(unittest.TestCase):
    def test_comparison(self):
        before = dict(scope='AD', policy='v1', expected=100, covered=100, exceptions=8)
        after = dict(before, exceptions=3)
        self.assertEqual(compare([before, after])['delta'], -5)
        for change in (dict(covered=80), dict(scope='other'), dict(policy='v2')):
            self.assertIsNone(compare([before, dict(after, **change)])['delta'])
        with self.assertRaises(ValueError):
            compare([before, dict(after, exceptions=101)])
