"""Real localhost HTTP Handler/OAuth checks with an isolated, non-executing app.

This starts no installed/public gateway, dispatcher, shell or browser executor.
"""
import hashlib
import http.client
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gateway import Handler
from oauth import OAuthStore, SCOPE, b64url


class FixtureApp:
    def __init__(self, root):
        self.config = {'issuer': 'https://example.com', 'allowed_origins': ['https://example.com', 'https://chatgpt.com']}
        self.started = 'isolated-http-handler-test'
        self.oauth = OAuthStore(Path(root) / 'oauth.sqlite3')

    def status(self):
        return {'service': 'deus-os-command-center', 'dispatcher': {'test_fixture': True}}

    def call(self, actor, name, args, session_context=None):
        return {'actor_id': actor, 'tool': name, 'arguments': args, 'executed': False}


class GatewayOAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='deus-shared-handler-test-')
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.server.daemon_threads = True
        cls.app = cls.server.app = FixtureApp(cls.temp.name)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(3)
        cls.temp.cleanup()

    def request(self, method, path, payload=None, headers=None, form=False):
        data = None
        hdr = dict(headers or {})
        if payload is not None:
            data = urlencode(payload, doseq=True) if form else json.dumps(payload)
            hdr['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        try:
            conn.request(method, path, data, hdr)
            response = conn.getresponse()
            raw = response.read().decode('utf-8')
            result = json.loads(raw) if raw and 'application/json' in response.getheader('Content-Type', '') else raw
            return response.status, dict(response.getheaders()), result
        finally:
            conn.close()

    def authorize(self, principal='owner'):
        redirect = 'http://127.0.0.1:18899/oauth/callback'
        status, _, client = self.request('POST', '/oauth/register', {'redirect_uris': [redirect], 'client_name': 'HTTP handler acceptance'})
        self.assertEqual(201, status)
        verifier = secrets.token_urlsafe(48)
        query = {'client_id': client['client_id'], 'redirect_uri': redirect, 'response_type': 'code', 'state': secrets.token_urlsafe(24),
                 'scope': SCOPE + ' offline_access', 'resource': self.app.oauth.resource,
                 'code_challenge_method': 'S256', 'code_challenge': b64url(hashlib.sha256(verifier.encode()).digest())}
        status, _, page = self.request('GET', '/oauth/authorize?' + urlencode(query))
        self.assertEqual(200, status)
        pending = self.app.oauth.list_pending()[-1]
        self.assertIn(pending['human_code'], page)
        approval = self.app.oauth.approve(pending['request_id'], principal, reference='Isolated HTTP acceptance consent fixture')
        self.assertNotIn('redirect_url', approval)
        status, _, callback = self.request('GET', '/oauth/wait?' + urlencode({'request_id': pending['request_id']}))
        self.assertEqual(200, status)
        code = parse_qs(urlsplit(callback['redirect_url']).query)['code'][0]
        status, _, tokens = self.request('POST', '/oauth/token', {'client_id': client['client_id'], 'grant_type': 'authorization_code',
                                           'redirect_uri': redirect, 'resource': self.app.oauth.resource, 'code_verifier': verifier, 'code': code}, form=True)
        self.assertEqual(200, status)
        return client, tokens

    def rpc(self, method, token, params=None, modern=False, include_caps=True, version='2026-07-28'):
        params = dict(params or {})
        hdr = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json, text/event-stream'}
        if modern:
            meta = {'io.modelcontextprotocol/protocolVersion': version}
            if include_caps:
                meta['io.modelcontextprotocol/clientCapabilities'] = {}
            params['_meta'] = meta
            hdr.update({'MCP-Protocol-Version': version, 'Mcp-Method': method})
            if method == 'tools/call':
                hdr['Mcp-Name'] = params.get('name', '')
        return self.request('POST', '/mcp', {'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}, hdr)

    def test_discovery_and_unauthenticated_challenge(self):
        status, _, metadata = self.request('GET', '/.well-known/oauth-authorization-server')
        self.assertEqual(200, status)
        self.assertEqual(self.app.oauth.issuer, metadata['issuer'])
        status, _, resource = self.request('GET', '/.well-known/oauth-protected-resource/mcp')
        self.assertEqual(200, status)
        self.assertEqual(self.app.oauth.resource, resource['resource'])
        status, headers, _ = self.request('POST', '/mcp', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'})
        self.assertEqual(401, status)
        self.assertIn('resource_metadata=', headers['WWW-Authenticate'])

    def test_live_handler_pkce_refresh_initialize_tools_and_user_identity(self):
        client, tokens = self.authorize('peer')
        status, _, result = self.rpc('initialize', tokens['access_token'], {'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'fixture', 'version': '1'}})
        self.assertEqual(200, status)
        self.assertEqual('2025-11-25', result['result']['protocolVersion'])
        status, _, result = self.rpc('tools/list', tokens['access_token'])
        self.assertEqual(200, status)
        self.assertTrue(result['result']['tools'])
        status, _, result = self.rpc('tools/call', tokens['access_token'], {'name': 'cc_status', 'arguments': {}})
        self.assertEqual(200, status)
        self.assertEqual('peer', result['result']['structuredContent']['actor_id'])
        status, _, renewed = self.request('POST', '/oauth/token', {'client_id': client['client_id'], 'grant_type': 'refresh_token',
                       'refresh_token': tokens['refresh_token'], 'resource': self.app.oauth.resource}, form=True)
        self.assertEqual(200, status)
        self.assertNotEqual(tokens['refresh_token'], renewed['refresh_token'])
        status, _, _ = self.request('POST', '/oauth/revoke', {'client_id': client['client_id'], 'token': renewed['access_token']}, form=True)
        self.assertEqual(200, status)
        self.assertEqual(401, self.rpc('tools/list', renewed['access_token'])[0])

    def test_duplicate_oauth_resource_rejected_at_http_boundary(self):
        _, tokens = self.authorize()
        status, _, error = self.request('POST', '/oauth/token', {'client_id': 'unused', 'grant_type': 'refresh_token',
                 'refresh_token': tokens['refresh_token'], 'resource': [self.app.oauth.resource, self.app.oauth.resource]}, form=True)
        self.assertEqual(400, status)
        self.assertEqual('invalid_request', error['error'])

    def test_modern_discovery_shape_and_per_response_metadata(self):
        _, tokens = self.authorize()
        status, _, result = self.rpc('server/discover', tokens['access_token'], modern=True)
        self.assertEqual(200, status)
        result = result['result']
        self.assertIn('2026-07-28', result['supportedVersions'])
        self.assertEqual('complete', result['resultType'])
        self.assertIn('io.modelcontextprotocol/serverInfo', result['_meta'])
        status, _, tools = self.rpc('tools/list', tokens['access_token'], modern=True)
        self.assertEqual(200, status)
        self.assertEqual('complete', tools['result']['resultType'])
        self.assertIn('io.modelcontextprotocol/serverInfo', tools['result']['_meta'])

    def test_modern_required_capabilities_rejected(self):
        _, tokens = self.authorize()
        status, _, error = self.rpc('server/discover', tokens['access_token'], modern=True, include_caps=False)
        self.assertEqual(400, status)
        self.assertEqual(-32602, error['error']['code'])

    def test_invalid_origin_and_host_rejected(self):
        self.assertEqual(403, self.request('GET', '/health', headers={'Origin': 'https://evil.example'})[0])
        self.assertEqual(403, self.request('GET', '/health', headers={'Host': 'example.com.evil.example'})[0])


if __name__ == '__main__':
    unittest.main(verbosity=2)
