import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from src.core.cases import investigate
from src.server.report import render

SHA = 'a' * 64
HEADER = b'epoch,host,sha256,kind\n'
TDC = json.dumps(dict(sample_sha256=SHA, id='lab')).encode()


class CaseTests(unittest.TestCase):
    def test_lab_only(self):
        case = investigate('x', SHA, tdc=TDC)
        self.assertIsNone(case['production'])
        self.assertEqual(investigate('x', SHA, HEADER)['production']['hosts'], [])

    def test_wrong_rea(self):
        with self.assertRaises(ValueError):
            investigate('x', SHA, rea=json.dumps(dict(sha256='b'*64)).encode())

    def test_report(self):
        rea = json.dumps(dict(sha256=SHA, location='a.js', observation='<script>',
                              limitations='static')).encode()
        raw = HEADER + f'1,a,{SHA},file_write\n2,b,{SHA},process_start\n'.encode()
        case = investigate('x', SHA, raw, TDC, rea)
        states = case['production']['by_host']
        self.assertEqual(states['a']['process_lines'], [])
        self.assertEqual(states['b']['process_lines'], [3])
        self.assertIn('&lt;script&gt;', render(case))
        self.assertNotIn('<script>', render(case))

    def test_cli_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'lab.json'
            source.write_bytes(TDC)
            page = Path(folder) / 'case.html'
            command = [str(Path(__file__).resolve().parents[1] / 'bin/opendefend'),
                       'INC-1', SHA, '--tdc', source, '--html', page]
            result = subprocess.run(command, cwd=folder, capture_output=True, check=True)
            self.assertEqual(json.loads(result.stdout)['case_id'], 'INC-1')
            self.assertIn('INC-1', page.read_text())
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
