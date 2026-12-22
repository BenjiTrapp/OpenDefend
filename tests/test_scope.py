import json
import unittest

from skills.opendefend.scripts.scope import correlate

SHA = 'a' * 64
CSV = ('epoch,host,sha256,kind\n'
       f'60,pc1,{SHA.upper()},process_start\n'
       f'1,pc2,{"b"*64},process_start\n'
       f'0,pc1,{SHA},file_write\n').encode()


class ScopeTest(unittest.TestCase):
    def test_scope(self):
        report = json.dumps(dict(sample_sha256=SHA, id='lab', incomplete=['cut'])).encode()
        result = correlate(CSV, SHA, report)
        self.assertEqual(result['hosts'], ['pc1'])
        self.assertEqual([e['line'] for e in result['events']], [4, 2])
        self.assertEqual(result['events'][0]['utc'], '1970-01-01T00:00:00.000000+00:00')
        self.assertEqual(result['tdc']['incomplete'], ['cut'])

    def test_wrong_report(self):
        with self.assertRaises(ValueError):
            correlate(CSV, SHA, json.dumps(dict(sample_sha256='b'*64)).encode())

    def test_no_hits(self):
        self.assertEqual(correlate(CSV, 'c'*64)['events'], [])

    def test_invalid_export(self):
        for raw in [b'', CSV + b'1,pc3,invalid,file_write\n', CSV + b'2,pc3\n']:
            with self.assertRaises(ValueError):
                correlate(raw, SHA)
