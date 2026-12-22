"""Isolated real OAuth/DPAPI acceptance; never uses desktop credentials."""
from concurrent.futures import ThreadPoolExecutor
import base64
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from oauth import OAuthStore, OAuthError, SCOPE, b64url


class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='deus-shared-oauth-test-')
        self.path = Path(self.temp.name) / 'oauth.sqlite3'
        self.now = 1800000000.0
        self.store = OAuthStore(self.path, clock=lambda: self.now)
        self.redirect = 'http://127.0.0.1:18899/oauth/callback'
        self.client = self.store.register({'redirect_uris': [self.redirect], 'client_name': 'Owner mission isolated test'})

    def tearDown(self):
        self.temp.cleanup()

    def assert_error(self, error, call, *args, **kwargs):
        with self.assertRaises(OAuthError) as caught:
            call(*args, **kwargs)
        self.assertEqual(error, caught.exception.error)

    def request(self, client=None, principal='owner'):
        client = client or self.client
        verifier = secrets.token_urlsafe(48)
        query = {'response_type': 'code', 'client_id': client['client_id'], 'redirect_uri': self.redirect,
                 'code_challenge': b64url(hashlib.sha256(verifier.encode()).digest()), 'code_challenge_method': 'S256',
                 'state': secrets.token_urlsafe(24), 'scope': SCOPE + ' offline_access', 'resource': self.store.resource}
        pending = self.store.begin_authorization(query)
        self.assertEqual('pending', self.store.authorization_result(pending['request_id'])['status'])
        approval = self.store.approve(pending['human_code'], principal, reference='unit-test explicit consent')
        self.assertNotIn('redirect_url', approval)
        self.assertNotIn('code', approval)
        result = self.store.authorization_result(pending['request_id'])
        callback = parse_qs(urlsplit(result['redirect_url']).query)
        self.assertEqual(query['state'], callback['state'][0])
        self.assertEqual(self.store.issuer, callback['iss'][0])
        return pending, verifier, callback['code'][0]

    def exchange(self, verifier, code, client=None, **extra):
        client = client or self.client
        form = {'client_id': client['client_id'], 'grant_type': 'authorization_code', 'code': code,
                'code_verifier': verifier, 'redirect_uri': self.redirect, 'resource': self.store.resource, **extra}
        return self.store.token(form)

    def tokens(self, principal='owner'):
        _, verifier, code = self.request(principal=principal)
        return self.exchange(verifier, code)

    def refresh(self, tokens):
        return self.store.token({'client_id': self.client['client_id'], 'grant_type': 'refresh_token',
                                 'refresh_token': tokens['refresh_token'], 'resource': self.store.resource})

    def test_metadata_and_resource_challenge(self):
        metadata = self.store.metadata()
        self.assertEqual('https://example.com', metadata['issuer'])
        self.assertTrue(metadata['authorization_response_iss_parameter_supported'])
        self.assertEqual(['S256'], metadata['code_challenge_methods_supported'])
        resource = self.store.protected_resource_metadata()
        self.assertEqual('https://example.com/mcp', resource['resource'])
        self.assertNotIn('offline_access', resource['scopes_supported'])
        self.assertIn('/.well-known/oauth-protected-resource/mcp', self.store.challenge())

    def test_pkce_token_refresh_and_persistent_restart(self):
        tokens = self.tokens()
        principal = self.store.authenticate('Bearer ' + tokens['access_token'])
        self.assertEqual('owner', principal['principal_id'])
        self.assertEqual(self.store.resource, principal['resource'])
        self.store = OAuthStore(self.path, clock=lambda: self.now)
        self.assertEqual('owner', self.store.authenticate(tokens['access_token'])['actor_id'])
        renewed = self.refresh(tokens)
        self.assertNotEqual(tokens['refresh_token'], renewed['refresh_token'])
        self.assertEqual('owner', self.store.authenticate(renewed['access_token'])['principal_id'])

    def test_tokens_secrets_and_codes_are_not_plaintext_on_disk(self):
        confidential = self.store.register({'redirect_uris': [self.redirect], 'token_endpoint_auth_method': 'client_secret_post'})
        _, verifier, code = self.request()
        tokens = self.exchange(verifier, code)
        for file in Path(self.temp.name).iterdir():
            raw = file.read_bytes()
            for secret in (confidential['client_secret'], verifier, code, tokens['access_token'], tokens['refresh_token']):
                self.assertNotIn(secret.encode(), raw)

    def test_consent_requires_local_selected_valid_principal(self):
        verifier = secrets.token_urlsafe(48)
        query = {'response_type': 'code', 'client_id': self.client['client_id'], 'redirect_uri': self.redirect,
                 'code_challenge': b64url(hashlib.sha256(verifier.encode()).digest()), 'code_challenge_method': 'S256',
                 'state': 'untrusted-client-state', 'scope': SCOPE, 'resource': self.store.resource, 'principal_id': 'owner'}
        pending = self.store.begin_authorization(query)
        self.assert_error('unknown_or_disabled_principal', self.store.approve, pending['request_id'], 'attacker')
        self.assertEqual('pending', self.store.authorization_result(pending['request_id'])['status'])
        listing = self.store.list_pending()
        self.assertEqual('Owner mission isolated test', listing[0]['client_name'])
        self.assertNotIn('code', listing[0])
        self.store.approve(pending['request_id'], 'peer', False, reference='test deny')
        denied = parse_qs(urlsplit(self.store.authorization_result(pending['request_id'])['redirect_url']).query)
        self.assertEqual(['access_denied'], denied['error'])

    def test_separate_principals_and_revocation(self):
        owner, peer = self.tokens('owner'), self.tokens('peer')
        self.assertEqual('peer', self.store.authenticate(peer['access_token'])['principal_id'])
        self.store.revoke_user('owner')
        self.assert_error('invalid_token', self.store.authenticate, owner['access_token'])
        self.assertEqual('peer', self.store.authenticate(peer['access_token'])['principal_id'])

    def test_refresh_replay_revokes_family_durably(self):
        old = self.tokens()
        new = self.refresh(old)
        self.assert_error('invalid_grant', self.refresh, old)
        self.store = OAuthStore(self.path, clock=lambda: self.now)
        self.assert_error('invalid_token', self.store.authenticate, new['access_token'])
        self.assert_error('invalid_grant', self.refresh, new)

    def test_authorization_code_replay_revokes_issued_grant(self):
        _, verifier, code = self.request()
        tokens = self.exchange(verifier, code)
        self.assert_error('invalid_grant', self.exchange, verifier, code)
        self.assert_error('invalid_token', self.store.authenticate, tokens['access_token'])

    def test_bad_verifier_and_wrong_resource_rejected(self):
        _, verifier, code = self.request()
        self.assert_error('invalid_grant', self.exchange, secrets.token_urlsafe(48), code)
        self.assert_error('invalid_target', self.exchange, verifier, code, resource='https://peer.example.com/mcp')
        self.assert_error('invalid_target', self.exchange, verifier, code, resource='')
        self.assertEqual('owner', self.store.authenticate(self.exchange(verifier, code)['access_token'])['principal_id'])

    def test_redirect_validation_rejects_open_redirect_and_exact_mismatch(self):
        for uri in ('https://evil.example/callback', 'https://chatgpt.com.evil.example/connector_platform_oauth_redirect',
                    'https://chatgpt.com/connector_platform_oauth_redirect?evil=1', 'http://<IP>/callback',
                    'http://127.0.0.1:18899/callback#fragment', 'javascript:alert(1)'):
            self.assert_error('invalid_redirect_uri', self.store.register, {'redirect_uris': [uri]})
        self.store.register({'redirect_uris': ['https://chatgpt.com/connector_platform_oauth_redirect']})

    def test_confidential_client_authentication_and_cross_client_denial(self):
        other = self.store.register({'redirect_uris': [self.redirect], 'token_endpoint_auth_method': 'client_secret_post'})
        _, verifier, code = self.request(client=other)
        self.assert_error('invalid_client', self.exchange, verifier, code, client=other)
        tokens = self.exchange(verifier, code, client=other, client_secret=other['client_secret'])
        self.assert_error('invalid_grant', self.store.token, {'client_id': self.client['client_id'], 'grant_type': 'refresh_token',
                          'refresh_token': tokens['refresh_token'], 'resource': self.store.resource})
        self.store.revoke({'client_id': self.client['client_id'], 'token': tokens['access_token']})
        self.assertEqual('owner', self.store.authenticate(tokens['access_token'])['principal_id'])

    def test_basic_auth_and_no_multiple_credentials(self):
        other = self.store.register({'redirect_uris': [self.redirect], 'token_endpoint_auth_method': 'client_secret_basic'})
        _, verifier, code = self.request(client=other)
        form = {'grant_type': 'authorization_code', 'code': code, 'code_verifier': verifier,
                'redirect_uri': self.redirect, 'resource': self.store.resource}
        basic = 'Basic ' + base64.b64encode((other['client_id'] + ':' + other['client_secret']).encode()).decode()
        self.assert_error('invalid_client', self.store.token, {**form, 'client_secret': other['client_secret']}, basic)
        tokens = self.store.token(form, basic)
        self.assertEqual('owner', self.store.authenticate(tokens['access_token'])['principal_id'])

    def test_access_code_pending_expiry_and_issuer_binding(self):
        _, verifier, code = self.request()
        self.now += 121
        self.assert_error('invalid_grant', self.exchange, verifier, code)
        self.now += 500
        self.assert_error('expired_authorization', self.store.authorization_result, self.store.pending_requests()[0]['request_id'] if self.store.pending_requests() else 'missing')
        tokens = self.tokens()
        self.now += 1801
        self.assert_error('invalid_token', self.store.authenticate, tokens['access_token'])
        with self.assertRaises(ValueError):
            OAuthStore(self.path, issuer='https://other.example')

    def test_disable_principal_cannot_restore_old_authorization(self):
        pending, verifier, code = self.request()
        self.store.set_principal_enabled('owner', False)
        self.store.set_principal_enabled('owner', True)
        self.assert_error('invalid_grant', self.exchange, verifier, code)

    def test_concurrent_code_redemption_is_one_use(self):
        _, verifier, code = self.request()
        def redeem(_):
            try:
                self.exchange(verifier, code)
                return 'issued'
            except OAuthError:
                return 'denied'
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(redeem, range(8)))
        self.assertEqual(1, results.count('issued'))
        self.assertEqual(7, results.count('denied'))

    def test_malformed_duplicates_and_scope_rejected(self):
        self.assert_error('invalid_scope', self.store.register, {'redirect_uris': [self.redirect], 'scope': 'admin'})
        self.assert_error('invalid_client_metadata', self.store.register, {'redirect_uris': [self.redirect], 'grant_types': ['password']})
        self.assert_error('invalid_request', self.store.token, {'resource': [self.store.resource, self.store.resource]})
        self.assert_error('invalid_request', self.store.token, {'resource': None})

    def test_message_only_scope_is_never_upscoped_and_refresh_preserves_it(self):
        client = self.store.register({'redirect_uris': [self.redirect], 'scope': 'deus:messages offline_access'})
        self.assertNotIn(SCOPE, client['scope'].split())
        verifier = secrets.token_urlsafe(48)
        query = {'response_type': 'code', 'client_id': client['client_id'], 'redirect_uri': self.redirect,
                 'code_challenge': b64url(hashlib.sha256(verifier.encode()).digest()), 'code_challenge_method': 'S256',
                 'state': 'message-only-test', 'scope': 'deus:messages offline_access', 'resource': self.store.resource}
        pending = self.store.begin_authorization(query)
        self.store.approve(pending['request_id'], 'owner', reference='unit-test broker-only consent')
        code = parse_qs(urlsplit(self.store.authorization_result(pending['request_id'])['redirect_url']).query)['code'][0]
        tokens = self.exchange(verifier, code, client=client)
        self.assertEqual({'deus:messages', 'offline_access'}, set(tokens['scope'].split()))
        self.assertEqual(tokens['scope'], self.store.authenticate(tokens['access_token'])['scope'])
        form = {'client_id': client['client_id'], 'grant_type': 'refresh_token', 'refresh_token': tokens['refresh_token'], 'resource': self.store.resource}
        self.assert_error('invalid_scope', self.store.token, {**form, 'scope': SCOPE})
        refreshed = self.store.token(form)
        self.assertEqual(tokens['scope'], refreshed['scope'])
        self.assertNotIn(SCOPE, self.store.authenticate(refreshed['access_token'])['scope'].split())


if __name__ == '__main__':
    unittest.main(verbosity=2)
