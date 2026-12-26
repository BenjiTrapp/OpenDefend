import json
import re
import unittest
from html import unescape
from pathlib import Path

from src.server.report import highlight, prose, render


def decoded(html):
    return unescape(re.sub(r'</?(?:code|span)\b[^>]*>', '', html))


class ReportSyntaxTests(unittest.TestCase):
    def test_dialects_preserve_text(self):
        for lang, source, role in [
            ('cql', '#event_simpleName=Value', 'field'),
            ('sigma', 'selection:\n  EventID: 1 # comment', 'comment'),
            ('asm', 'mov eax, 0x101 ; note', 'keyword'),
            ('json', '{"n": 1.3e-4, "value": "<script>"}', 'number'),
        ]:
            with self.subTest(lang=lang):
                html = highlight(source, lang)
                self.assertEqual(decoded(html), source)
                self.assertIn(f'class="syn-{role}"', html)
                self.assertNotIn('<script>', html)

    def test_offline_transcript(self):
        text = ('At 0x140001170 `f("<&>")`\n```asm\nmov eax, 1\n```\n'
                '~~~"><img src=x>\n<script>')
        html = prose(text)
        self.assertEqual(decoded(html), text)
        self.assertIn('syn-number">0x140001170<', html)
        self.assertIn('syn-keyword">mov<', html)
        self.assertNotRegex(html, r'<img|<script')

    def test_nightshift_report(self):
        path = Path(__file__).resolve().parents[1] / 'docs/nightshift/case.json'
        case = json.loads(path.read_text())
        html = render(case)
        self.assertIn('syn-number">0x140001170<', html)
        self.assertIn('syn-number">0x1000<', html)
        self.assertNotIn('<script', html)
        self.assertIn("default-src 'none'", html)
