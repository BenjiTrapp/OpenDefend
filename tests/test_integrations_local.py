"""Synthetic integrations only. No account or real evidence required."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

from src.server import integrations as bridge


class IntegrationTests(unittest.TestCase):
    def test_server_boundary(self):
        registry = bridge.servers(tdc='/empty')
        with self.assertRaises(bridge.Invalid):
            bridge.dispatch(registry, 'mcp', {'server': 'tdc', 'tool': 'tdc_submit_file'})
        with self.assertRaises(bridge.Invalid):
            bridge.dispatch(registry, 'mcp', {'server': 'tdc', 'tool': 'tdc_detonation_results', 'sha256': 'x'})
        with patch.dict(os.environ, {'OPENAI_API_KEY': 'never-in-browser'}):
            settings = bridge.dispatch(registry, 'settings', {})
            self.assertNotIn('never-in-browser', json.dumps(settings))
            self.assertNotIn('/empty', json.dumps(settings))
        with patch.dict(os.environ, {'GHIDRA_MCP_URL': 'https://example.invalid/mcp'}):
            with self.assertRaises(bridge.Invalid):
                bridge.servers()

    def test_tab_override_is_scoped(self):
        for other in ('custom', 'opencode', 'aws_bedrock', 'ollama'):
            with self.assertRaises(bridge.Invalid):
                bridge.chat(other, 'test', 'hello', 'synthetic-only')
        with patch.object(bridge, 'api_chat', return_value='ok') as api:
            self.assertEqual(bridge.dispatch({}, 'chat', {'provider': 'openai', 'model': 'sample',
                             'prompt': 'test', 'tabKey': 'synthetic-only'}), {'text': 'ok'})
            api.assert_called_once_with('openai', 'sample', 'test', 'synthetic-only')

    def test_cli_stdin(self):
        with patch('subprocess.run', return_value=Mock(returncode=0, stdout='ok')) as run:
            for cli in bridge.CLIS:
                self.assertEqual('ok', bridge.chat(cli, '', 'synthetic input'))
                self.assertNotIn('synthetic input', str(run.call_args.args))
                self.assertIn('synthetic input', run.call_args.kwargs['input'])
        with self.assertRaises(bridge.Invalid):
            bridge.chat('codex', '--other', 'test')

    @unittest.skipUnless(importlib.util.find_spec('httpx'), 'requires httpx')
    def test_protocols(self):
        with patch('httpx.post') as post, patch.dict(os.environ, {
                'CUSTOM_ENDPOINT': 'http://127.0.0.1:8888/respond',
                'CUSTOM_KEY_HEADER': 'X-Api-Key', 'CUSTOM_API_KEY': 'test-only',
                'ANTHROPIC_API_KEY': 'test-only', 'OPENAI_API_KEY': 'test-only'}):
            post.return_value.status_code = 200
            for provider, body in [('custom', {'choices': [{'message': {'content': 'answer'}}]}),
                                   ('openai', {'output': [{'content': [{'type': 'output_text', 'text': 'answer'}]}]}),
                                   ('anthropic', {'content': [{'type': 'text', 'text': 'answer'}]})]:
                post.return_value.json.return_value = body
                self.assertEqual(bridge.chat(provider, 'model', 'question'), 'answer')
                self.assertFalse(post.call_args.kwargs['follow_redirects'])
                if provider == 'custom':
                    self.assertEqual(post.call_args.kwargs['headers']['X-Api-Key'], 'test-only')

    @unittest.skipUnless(importlib.util.find_spec('boto3'), 'requires boto3')
    def test_bedrock(self):
        with patch('boto3.client') as client:
            client.return_value.converse.return_value = {'output': {'message': {'content': [{'text': 'ok'}]}}}
            self.assertEqual(bridge.chat('aws_bedrock', 'eu.model', 'test'), 'ok')
            self.assertEqual(client.return_value.converse.call_args.kwargs['modelId'], 'eu.model')

    @unittest.skipUnless(importlib.util.find_spec('mcp'), 'requires MCP SDK')
    def test_bundled_mcp(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {'OPENDEFEND_EXPORTS': root}, clear=True):
            sha = 'a' * 64
            folder = Path(root) / sha
            folder.mkdir()
            (folder/'splunk.csv').write_text('epoch,host,sha256,kind\n1700000000,lab,' + sha + ',process_start\n')
            registry = bridge.servers()
            tools = bridge.dispatch(registry, 'discover', {'server': 'tdc'})
            self.assertIn('tdc_status', tools['text'])
            report = dict(schemaVersion='1.0', sessionId='test', findings=[
                dict(id='one', text='example', status='verified', reproduction='omit')])
            (folder/'reva.json').write_text(json.dumps(report))
            for tool in ('reva_evidence_index', 'reva_findings'):
                output = bridge.dispatch(registry, 'mcp', dict(server='reva', tool=tool, sha256=sha))
                self.assertNotIn('omit', output['text'])
                self.assertEqual('example' in output['text'], tool == 'reva_findings')
                self.assertEqual(json.loads(output['text'])['association'], 'manual')
            for name in ('rea', 'ghidra', 'splunk'):
                if name != 'splunk':
                    (folder/(name+'.json')).write_text(json.dumps(dict(sha256=sha, location='test',
                        observation='test', limitations='synthetic')))
                output = bridge.dispatch(registry, 'mcp', {'server': name, 'sha256': sha,
                                         'tool': next(iter(registry[name]['actions']))})
                result = json.loads(output['text'])
                self.assertEqual(result['sha256'], sha)
                if name == 'splunk':
                    self.assertEqual(result['hosts'], ['lab'])

    @unittest.skipUnless(importlib.util.find_spec('mcp'), 'requires MCP SDK')
    def test_loopback_http_mcp(self):
        import socket
        import threading
        import time
        import uvicorn
        from mcp.server.fastmcp import FastMCP

        app = FastMCP('Test service', stateless_http=True, json_response=True)

        @app.tool()
        def report_status() -> str:
            return 'synthetic status'

        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            url = f'http://127.0.0.1:{sock.getsockname()[1]}/mcp'
            config = uvicorn.Config(app.streamable_http_app(), log_level='error')
            service = uvicorn.Server(config)
            thread = threading.Thread(target=service.run, kwargs={'sockets': [sock]}, daemon=True)
            thread.start()
            try:
                for _ in range(100):
                    if service.started:
                        break
                    time.sleep(.02)
                with patch.dict(os.environ, {'GHIDRA_MCP_URL': url, 'GHIDRA_MCP_ACTIONS': '{"report_status":{}}'}):
                    registry = bridge.servers()
                    result = bridge.dispatch(registry, 'mcp', {'server': 'ghidra', 'tool': 'report_status'})
                    self.assertEqual(result['text'], 'synthetic status')
            finally:
                service.should_exit = True
                thread.join(3)
