import json
import unittest
from src.providers.lab import project_network, project_static, project_verdict
from src.server.integrations import servers, dispatch, Invalid


class LabTests(unittest.TestCase):
    def test_projection(self):
        sha = 'a' * 64
        report_id = 'b' * 32
        raw = json.dumps(dict(id=report_id, sample_sha256=sha, events=[
            dict(type='conn', ts=123, dest='test.invalid', headers='EXCLUDE', payload='EXCLUDE')])).encode()
        out = project_network(raw, sha, report_id)
        self.assertNotIn('EXCLUDE', out)
        self.assertEqual(json.loads(out)['event_count'], 1)
        with self.assertRaises(ValueError):
            project_network(raw, sha, 'd'*32)
        with self.assertRaises(ValueError):
            project_network(raw, 'c'*64, report_id)
        with self.assertRaises(Invalid):
            dispatch(servers(), 'mcp', dict(server='tdc', tool='tdc_network_report', sha256=sha, report_id='../'))

    def test_verdict_is_scoped_and_excludes_console(self):
        sha = 'a' * 64
        raw = json.dumps(dict(sha256=sha, verdict={'label':'test', 'reasons':['test']},
                              stdout='EXCLUDE', memory_evidence={'label':'observed'})).encode()
        out = project_verdict(raw, sha)
        self.assertIn('observed', out)
        self.assertNotIn('EXCLUDE', out)
        with self.assertRaises(ValueError):
            project_verdict(raw, 'b' * 64)
        self.assertIn('tdc_verdict', servers()['tdc']['actions'])

    def test_ghidra(self):
        data = dict(sha256='a'*64, location='a', observation='x', limitations='static', imports=['WS2::connect'])
        data['functionIndex'] = [dict(entry='0100', name='test', callSites=['0200']*9, extra='EXCLUDE')]
        raw = json.dumps(data).encode()
        projected = project_static(raw, data['sha256'])
        self.assertNotIn('EXCLUDE', projected)
        self.assertEqual(len(json.loads(projected)['functionIndex'][0]['callSites']), 8)
        self.assertEqual(json.loads(project_static(raw, data['sha256']))['imports'], data['imports'])
        with self.assertRaises(ValueError):
            project_static(raw, 'b'*64)
