"""Nonexecuting gateway policy boundary checks; no installed service is started."""
import http.client
from http.server import ThreadingHTTPServer
import base64
import io
import json
import os
from pathlib import Path
import sys
import threading
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gateway import App, Handler
from oauth import OAuthError
from transport import SharedTransport


class FakeDispatcher:
    def __init__(self):
        self.calls = []
        self.rows = [
            {'device_id': 'owner-desktop', 'authorized': True, 'metadata': {'owner_actor_id': 'owner'},
             'grant': {'tools': ['cc_read_file'], 'work_classes': ['filesystem']}},
            {'device_id': 'peer-desktop', 'authorized': False, 'metadata': {'owner_actor_id': 'peer'}},
        ]

    def devices(self, actor):
        self.calls.append(('devices', actor))
        return self.rows

    def stop(self, **kwargs):
        self.calls.append(('stop', kwargs))
        return {'stopped': True, **kwargs}

    def submit(self, actor, operation, arguments, **kwargs):
        self.calls.append(('submit', actor, operation, arguments, kwargs))
        return {'job_id': 'fixture-job', 'state': 'queued', 'actor_id': actor, 'device_id': kwargs.get('device_id')}

    def status(self, actor, job):
        self.calls.append(('status', actor, job))
        return {'actor_id': actor, 'job_id': job}

    result = status
    cancel = status

    def list_jobs(self, actor, **kwargs):
        self.calls.append(('list_jobs', actor, kwargs))
        return []


class FakeOAuth:
    def authenticate(self, token):
        if token not in ('fixture-owner', 'fixture-peer'):
            raise OAuthError('invalid_token', 401)
        actor = token.removeprefix('fixture-')
        return {'actor_id': actor, 'principal_id': actor, 'scope': 'deus:command', 'grant_id': 'fixture-session-' + actor,
                'client_id': 'fixture-client', 'resource': 'https://example.com/mcp'}


def fake_app():
    app = App.__new__(App)
    app.dispatcher = FakeDispatcher()
    app.control_capacity = threading.BoundedSemaphore(8)
    app.oauth = FakeOAuth()
    app.config = {'issuer': 'https://example.com', 'allowed_origins': ['https://example.com', 'https://chatgpt.com']}
    app.status = lambda: {'service': 'deus-os-command-center', 'dispatcher': {'test_fixture': True}}
    return app


class GatewayControlPolicyTests(unittest.TestCase):
    def setUp(self):
        self.app = fake_app()

    def stopped(self):
        return [x for x in self.app.dispatcher.calls if x[0] == 'stop']

    def test_invalid_stop_scope_never_changes_state(self):
        with self.assertRaises(ValueError):
            self.app.call('owner', 'cc_stop', {'scope': 'invented', 'confirmation': 'STOP_COMMAND_CENTER'})
        self.assertEqual([], self.stopped())

    def test_missing_or_wrong_stop_confirmation_never_changes_state(self):
        for args in ({'scope': 'actor'}, {'scope': 'actor', 'confirmation': 'yes'}):
            with self.assertRaises(ValueError):
                self.app.call('owner', 'cc_stop', args)
        self.assertEqual([], self.stopped())

    def test_nonowner_with_readonly_grant_cannot_stop_destination(self):
        # Authorization to read files does not imply authority to stop a device.
        with self.assertRaisesRegex(PermissionError, 'device_owner_control_required'):
            self.app.call('peer', 'cc_stop', {'scope': 'device', 'device_id': 'owner-desktop', 'confirmation': 'STOP_COMMAND_CENTER'})
        self.assertEqual([], self.stopped())

    def test_unauthorized_device_stop_denied(self):
        with self.assertRaisesRegex(PermissionError, 'destination_device_not_authorized'):
            self.app.call('owner', 'cc_stop', {'scope': 'device', 'device_id': 'peer-desktop', 'confirmation': 'STOP_COMMAND_CENTER'})
        self.assertEqual([], self.stopped())

    def test_gateway_stop_requires_owner_admin(self):
        with self.assertRaisesRegex(PermissionError, 'shared_gateway_admin_required'):
            self.app.call('peer', 'cc_stop', {'scope': 'gateway', 'confirmation': 'STOP_COMMAND_CENTER'})
        self.assertEqual([], self.stopped())
        self.app.call('owner', 'cc_stop', {'scope': 'gateway', 'confirmation': 'STOP_COMMAND_CENTER'})
        self.assertEqual([('stop', {})], self.stopped())

    def test_actor_stop_uses_authenticated_actor_and_cannot_spoof(self):
        self.app.call('peer', 'cc_stop', {'scope': 'actor', 'confirmation': 'STOP_COMMAND_CENTER'})
        self.assertEqual([('stop', {'actor_id': 'peer'})], self.stopped())
        with self.assertRaises(ValueError):
            self.app.call('peer', 'cc_stop', {'scope': 'actor', 'confirmation': 'STOP_COMMAND_CENTER', 'actor_id': 'owner'})
        self.assertEqual(1, len(self.stopped()))

    def test_unknown_tool_and_unknown_tool_fields_rejected(self):
        for name, args in (('unknown', {}), ('cc_status', {'actor_id': 'owner'}),
                           ('cc_read_file', {'path': 'fixture', 'unexpected': True}),
                           ('cc_run_command', {'command': 'echo test', 'working_directory': '.', 'timeout_seconds': True})):
            with self.assertRaises(ValueError):
                self.app.call('peer', name, args)
        self.assertFalse(any(x[0] == 'submit' for x in self.app.dispatcher.calls))

    def test_generic_submission_cannot_bypass_operation_schema(self):
        for args in ({'command': 42, 'working_directory': '.'},
                     {'command': 'echo test', 'working_directory': '.', 'actor_id': 'owner'},
                     {'command': 'echo test', 'working_directory': '.', 'timeout_seconds': 7201}):
            with self.assertRaises(ValueError):
                self.app.call('peer', 'cc_submit_job', {'tool': 'cc_run_command', 'arguments': args})
        self.assertFalse(any(x[0] == 'submit' for x in self.app.dispatcher.calls))

    def test_job_access_passes_only_authenticated_actor_to_dispatcher(self):
        for name in ('cc_job_status', 'cc_job_result', 'cc_cancel_job'):
            value = self.app.call('peer', name, {'job_id': 'owned-job'})
            self.assertEqual('peer', value['actor_id'])
            with self.assertRaises(ValueError):
                self.app.call('peer', name, {'job_id': 'owned-job', 'actor_id': 'owner'})

    def test_phase_b_destination_cannot_reach_local_executor(self):
        reached = []
        self.app.executor = lambda *args: reached.append(args)
        with self.assertRaisesRegex(PermissionError, 'destination_not_locally_enrolled'):
            self.app.execute({'device_id': 'peer-desktop', 'tool': 'cc_run_command'}, threading.Event())
        self.assertEqual([], reached)


class GatewayHttpPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = fake_app()
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.server.daemon_threads = True
        cls.server.app = cls.app
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(3)

    def rpc(self, method='server/discover', params=None, version='2026-07-28', mutate_headers=None):
        if params is None:
            params = {'_meta': {'io.modelcontextprotocol/protocolVersion': version, 'io.modelcontextprotocol/clientCapabilities': {}}}
        headers = {'Authorization': 'Bearer fixture-peer', 'MCP-Protocol-Version': version, 'Mcp-Method': method,
                   'Accept': 'application/json, text/event-stream', 'Content-Type': 'application/json'}
        if method == 'tools/call' and isinstance(params, dict):
            headers['Mcp-Name'] = params.get('name', '')
        for key, value in (mutate_headers or {}).items():
            if value is None:
                headers.pop(key, None)
            else:
                headers[key] = value
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_address[1], timeout=10)
        try:
            conn.request('POST', '/mcp', json.dumps({'jsonrpc': '2.0', 'id': 11, 'method': method, 'params': params}), headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_missing_modern_required_metadata_returns_invalid_params(self):
        for params in ({}, {'_meta': {}}, {'_meta': {'io.modelcontextprotocol/protocolVersion': '2026-07-28'}},
                       {'_meta': {'io.modelcontextprotocol/clientCapabilities': {}}}):
            status, body = self.rpc(params=params)
            self.assertEqual(400, status)
            self.assertEqual(-32602, body['error']['code'])

    def test_modern_header_body_version_mismatch_rejected(self):
        params = {'_meta': {'io.modelcontextprotocol/protocolVersion': '2025-11-25', 'io.modelcontextprotocol/clientCapabilities': {}}}
        status, body = self.rpc(params=params)
        self.assertEqual(400, status)
        self.assertEqual(-32020, body['error']['code'])

    def test_modern_body_without_protocol_header_rejected(self):
        status, body = self.rpc(mutate_headers={'MCP-Protocol-Version': None})
        self.assertEqual(400, status)
        self.assertEqual(-32020, body['error']['code'])

    def test_modern_body_cannot_downgrade_through_legacy_header(self):
        status, body = self.rpc(mutate_headers={'MCP-Protocol-Version': '2025-11-25'})
        self.assertEqual(400, status)
        self.assertEqual(-32020, body['error']['code'])

    def test_method_header_mismatch_rejected(self):
        status, body = self.rpc(mutate_headers={'Mcp-Method': 'tools/list'})
        self.assertEqual(400, status)
        self.assertEqual(-32020, body['error']['code'])

    def test_unknown_modern_version_returns_supported_versions(self):
        status, body = self.rpc(version='2099-01-01')
        self.assertEqual(400, status)
        self.assertEqual(-32022, body['error']['code'])
        self.assertIn('2026-07-28', body['error']['data']['supported'])

    def test_nonobject_meta_is_rejected_as_client_error(self):
        status, _ = self.rpc(params={'_meta': []})
        self.assertEqual(400, status)

    def test_empty_nonobject_params_rejected(self):
        for params in ([], '', 0):
            status, _ = self.rpc(params=params)
            self.assertEqual(400, status)

    def test_unknown_arguments_yield_tool_error_without_dispatch(self):
        params = {'name': 'cc_status', 'arguments': {'actor_id': 'owner'},
                  '_meta': {'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {}}}
        before = len(self.app.dispatcher.calls)
        status, body = self.rpc(method='tools/call', params=params)
        self.assertEqual(200, status)
        self.assertTrue(body['result']['isError'])
        self.assertEqual(before, len(self.app.dispatcher.calls))


class TransportCredentialPolicyTests(unittest.TestCase):
    def test_only_synthetic_token_in_child_environment_and_output_redacted(self):
        # Fake Popen and WindowsJob: no executable or tunnel is launched.
        with tempfile.TemporaryDirectory(prefix='deus-transport-policy-') as temp:
            root = Path(temp)
            executable = root / 'cloudflared.exe'
            executable.write_bytes(b'nonexecuted-fixture')
            (root / 'cloudflare-tunnel.dpapi').write_bytes(base64.b64encode(b'synthetic-encrypted-blob'))
            raw_token = base64.b64encode(json.dumps({'a': 'fixture-account', 't': 'fixture-tunnel', 's': 'NOT-A-LIVE-CREDENTIAL'}).encode()).decode()
            captured = {}
            class FakeProcess:
                pid = 123456
                stdout = io.BytesIO(('fixture output ' + raw_token + '\n').encode())
                stderr = io.BytesIO(('fixture error ' + raw_token + '\n').encode())
                def poll(self): return 0
                def wait(self, timeout=None): return 0
            class FakeJob:
                def assign(self, pid): captured['assigned_pid'] = pid
                def close(self): captured['job_closed'] = True
            def fake_popen(argv, **kwargs):
                captured.update(argv=argv, env=dict(kwargs['env']))
                return FakeProcess()
            environment = {'TUNNEL_TOKEN': 'unrelated-inherited-token', 'OPENAI_API_KEY': 'not-a-real-key', 'CLOUD_SECRET': 'not-a-real-secret'}
            config = {'cloudflared_path': str(executable), 'account_id': 'fixture-account', 'tunnel_id': 'fixture-tunnel'}
            with patch.dict(os.environ, environment), patch('transport._dpapi', return_value=raw_token.encode()), patch('transport.subprocess.Popen', fake_popen), patch('transport.WindowsJob', FakeJob):
                transport = SharedTransport(config, root)
                transport.start()
                transport.close()
                self.assertEqual(environment['TUNNEL_TOKEN'], os.environ['TUNNEL_TOKEN'])
                self.assertEqual(environment['OPENAI_API_KEY'], os.environ['OPENAI_API_KEY'])
            self.assertEqual(raw_token, captured['env']['TUNNEL_TOKEN'])
            self.assertNotIn('OPENAI_API_KEY', captured['env'])
            self.assertNotIn('CLOUD_SECRET', captured['env'])
            self.assertNotIn(raw_token, ' '.join(captured['argv']))
            self.assertNotIn('--token', captured['argv'])
            self.assertEqual('fixture-tunnel', captured['argv'][-1])
            for name in ('tunnel-stdout.log', 'tunnel-stderr.log'):
                contents = (root / name).read_text()
                self.assertNotIn(raw_token, contents)
                self.assertIn('[REDACTED]', contents)
            self.assertFalse(transport.status()['edge_health_asserted'])

    def test_wrong_tunnel_credential_cannot_start_child(self):
        with tempfile.TemporaryDirectory(prefix='deus-transport-deny-') as temp:
            root = Path(temp)
            executable = root / 'cloudflared.exe'
            executable.write_bytes(b'nonexecuted-fixture')
            (root / 'cloudflare-tunnel.dpapi').write_bytes(base64.b64encode(b'synthetic-encrypted-blob'))
            raw_token = base64.b64encode(json.dumps({'a': 'fixture-account', 't': 'wrong-tunnel', 's': 'NOT-A-LIVE-CREDENTIAL'}).encode())
            transport = SharedTransport({'cloudflared_path': str(executable), 'account_id': 'fixture-account', 'tunnel_id': 'fixture-tunnel'}, root)
            with patch('transport._dpapi', return_value=raw_token), patch('transport.subprocess.Popen') as launch:
                with self.assertRaisesRegex(RuntimeError, 'credential identity mismatch'):
                    transport.start()
                launch.assert_not_called()


if __name__ == '__main__':
    unittest.main(verbosity=2)
