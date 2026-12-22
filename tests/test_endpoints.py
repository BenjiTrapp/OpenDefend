import unittest

from src.core.cases import investigate
from src.server.report import render

SHA = 'a' * 64
HEADER = 'Timestamp,DeviceName,SHA256,ActionType\n'
MDE = (HEADER + f'2026-01-01 01:01:00+01:00,pc1,{SHA.upper()},ProcessCreated\n'
       '2026-01-01T00:02:00Z,pc1,,ProcessCreated\n').encode()


class EndpointTests(unittest.TestCase):
    def test_multi(self):
        case = investigate('x', SHA, mde=MDE,
            sentinel=MDE.replace(b'Timestamp', b'TimeGenerated'),
            crowdstrike=('@timestamp,ComputerName,SHA256HashData,#event_simpleName\n'
                         f'1767225600000,pc1,{SHA},ProcessRollup2\n').encode(),
            elastic=('@timestamp,host.name,process.hash.sha256,event.category,event.type\n'
                     f'2026-01-01T00:03:00Z,pc2,{SHA},network,start\n').encode(),
            splunk=f'epoch,host,sha256,kind\n1767225601,pc2,{SHA},file_write\n'.encode())
        p = case['production']
        self.assertEqual(p['rows'], 7)
        self.assertEqual(p['sources']['mde']['missing_hash'], 1)
        self.assertEqual([e['source'] for e in p['events']],
                         ['crowdstrike','splunk','mde','sentinel','elastic'])
        self.assertEqual(p['events'][2]['utc'], '2026-01-01T00:01:00.000000+00:00')
        self.assertEqual(p['by_host']['pc2']['process_lines'], [])
        self.assertIn('crowdstrike:2', render(case))

    def test_no_assumed_timezone(self):
        with self.assertRaises(ValueError):
            investigate('x', SHA, mde=MDE.replace(b'+01:00', b''))

    def test_incomplete_or_wrong_source(self):
        with self.assertRaises(ValueError):
            investigate('x', SHA, crowdstrike=MDE)
        with self.assertRaises(ValueError):
            investigate('x', SHA, mde=MDE.replace(b'pc1', b''))

    def test_nonstart(self):
        p = investigate('x', SHA, mde=MDE.replace(b'ProcessCreated', b'Other'))['production']
        self.assertEqual(p['events'][0]['kind'], 'observation')
