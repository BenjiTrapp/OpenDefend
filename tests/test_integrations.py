import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from src.cli.bridges import deploy
from src.providers.workspace import SOURCES, quality, sync


class Integrations(unittest.TestCase):
    def test_local_sync(self):
        with TemporaryDirectory() as folder:
            for name, url in SOURCES.items():
                sample = {'objects':[{'type':'attack-pattern','name':'Example',
                           'external_references':[{'external_id':'T1078'}]}]}
                if name == 'atlas':
                    sample = {'matrices':[{'techniques':[{'id':'AML.T0012','name':'Example'}]}]}
                if name == 'd3fend':
                    sample = {'@graph':[{'d3f:d3fend-id':[{'@value':' D3-UAP'}]}]}
                if name == 'mappings':
                    sample = {'results':{'bindings':[{'id':{'value':'T1078'}}]}}
                (Path(folder)/url.split('/')[-1]).write_text(json.dumps(sample))
            result = sync(Path(folder))
            self.assertEqual(len(result['rows']),5)
            self.assertEqual(result['rows'][-1]['id'],'D3-UAP')
            self.assertEqual(len(result['hashes']),6)

    @patch('src.providers.workspace.fetch',return_value=b'{"data":[{"count":3}]}')
    def test_quality(self, fetch):
        result = quality('https://bh.example','a & b','test-token')
        fetch.assert_called_once_with('https://bh.example/api/v2/data-quality-stats?environment_id=a+%26+b&limit=30','test-token')
        self.assertNotIn('test-token',json.dumps(result))
        for bad in ['http://bh.example','https://foo@bh.example','https://bh.example/path']:
            with self.assertRaises(ValueError):
                quality(bad,'a','test-token')
        self.assertEqual(fetch.call_count,1)

    def test_decoy(self):
        with TemporaryDirectory() as folder:
            first, second = [deploy(Path(folder),'CSIRT','OD-DF-01') for _ in range(2)]
            self.assertNotEqual(first['file'],second['file'])
            self.assertTrue((Path(folder)/first['file']).read_text().startswith('Synthetic'))
