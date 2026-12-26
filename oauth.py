"""Independent OAuth 2.1/PKCE store for BS MCP.

No approval route is exposed by this module. The local owner console calls
approve() with a displayed association code and an explicitly selected user.
Bearer/refresh/client secrets persist only as SHA-256 hashes. Authorization
codes awaiting browser redirect persist as current-user Windows DPAPI ciphertext.
No registry, credentials, consent or device grants are imported from a desktop.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from urllib.parse import urlencode, urlsplit, unquote

SCOPE = 'deus:command'
MESSAGE_SCOPE = 'deus:messages'
RESOURCE_SCOPES = frozenset((SCOPE, MESSAGE_SCOPE))
SCOPES = RESOURCE_SCOPES | {'offline_access'}
TOKEN_RE = re.compile(r'^[A-Za-z0-9._~-]{43,128}$')
CHALLENGE_RE = re.compile(r'^[A-Za-z0-9_-]{43}$')
CALLBACK_RE = re.compile(r'^https://chatgpt\.com/(?:connector_platform_oauth_redirect|connector/oauth/[A-Za-z0-9_-]{1,180})$')
ACCESS_SECONDS = 1800
REFRESH_SECONDS = 30 * 86400
GRANT_SECONDS = 90 * 86400


class OAuthError(Exception):
    def __init__(self, error: str, status: int = 400, description: str | None = None):
        self.error = self.message = error
        self.status = status
        self.description = description
        super().__init__(error)

    def as_dict(self):
        return {'error': self.error, **({'error_description': self.description} if self.description else {})}


def one(params, key, default=None):
    value = params.get(key, default)
    if isinstance(value, list):
        if len(value) != 1:
            raise OAuthError('invalid_request')
        value = value[0]
    if (key in params and value is None) or (value is not None and not isinstance(value, str)):
        raise OAuthError('invalid_request')
    return value


def digest(value):
    return hashlib.sha256(value.encode('ascii')).hexdigest()


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')


def allowed_redirect(uri):
    if not isinstance(uri, str) or len(uri) > 2048:
        return False
    if CALLBACK_RE.fullmatch(uri):
        return True
    try:
        u = urlsplit(uri)
        return (u.scheme == 'http' and u.hostname in ('127.0.0.1', '::1')
                and u.port is not None and 1 <= u.port <= 65535 and not u.username
                and not u.password and not u.fragment and not u.query
                and u.path.startswith('/') and len(u.path) <= 512)
    except ValueError:
        return False


def _dpapi(raw, entropy, decrypt=False):
    if os.name != 'nt':
        raise OAuthError('windows_dpapi_required', 503)
    from ctypes import wintypes as w
    class Blob(ctypes.Structure):
        _fields_ = [('size', w.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]
    data_buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    entropy_buf = (ctypes.c_ubyte * len(entropy)).from_buffer_copy(entropy)
    source, extra, result = Blob(len(raw), data_buf), Blob(len(entropy), entropy_buf), Blob()
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.LocalFree.argtypes, kernel.LocalFree.restype = [w.HLOCAL], w.HLOCAL
    fn = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    fn.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p if decrypt else w.LPCWSTR,
                   ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, w.DWORD, ctypes.POINTER(Blob)]
    fn.restype = w.BOOL
    description = None if decrypt else 'BS MCP pending authorization'
    if not fn(ctypes.byref(source), description, ctypes.byref(extra), None, None, 1, ctypes.byref(result)):
        raise OAuthError('oauth_encrypted_state_unavailable', 503)
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        if result.data:
            ctypes.memset(result.data, 0, result.size)
            kernel.LocalFree(result.data)


class OAuthStore:
    def __init__(self, db_path, issuer='https://example.com', resource=None, clock=time.time):
        u = urlsplit(issuer)
        host = (u.hostname or '').lower()
        if host in ('127.0.0.1', 'localhost', '::1'):
            # Local-first setups are legitimate: the gateway itself is loopback-bound,
            # so a plain-HTTP loopback issuer is accepted here (and only here).
            if (u.scheme != 'http' or u.username or u.password or u.query
                    or u.fragment or u.path not in ('', '/')):
                raise ValueError('Loopback issuers must be credential-free HTTP origins without paths')
            formatted_host = f'[{host}]' if ':' in host else host
            self.issuer = 'http://' + formatted_host + (':' + str(u.port) if u.port else '')
        else:
            if (u.scheme != 'https' or not u.hostname or u.username or u.password or u.query
                    or u.fragment or u.path not in ('', '/') or u.port not in (None, 443)):
                raise ValueError('Canonical HTTPS issuer origin required')
            self.issuer = 'https://' + host
        self.resource = resource or self.issuer + '/mcp'
        if self.resource != self.issuer + '/mcp':
            raise ValueError('Resource must be the issuer MCP URL')
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self.lock = threading.RLock()
        self.entropy = hashlib.sha256(('DeusCommandCenterOAuth/v1/' + self.issuer).encode()).digest()
        with self._transaction() as db:
            db.executescript('''
              CREATE TABLE IF NOT EXISTS oauth_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS oauth_principals(principal_id TEXT PRIMARY KEY,display_name TEXT NOT NULL,enabled INTEGER NOT NULL,created REAL NOT NULL);
              CREATE TABLE IF NOT EXISTS oauth_clients(client_id TEXT PRIMARY KEY,metadata TEXT NOT NULL,secret_hash TEXT NOT NULL,created REAL NOT NULL);
              CREATE TABLE IF NOT EXISTS oauth_pending(request_id TEXT PRIMARY KEY,human_code TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,status TEXT NOT NULL,principal_id TEXT,created REAL NOT NULL,expires REAL NOT NULL,code_cipher TEXT,code_hash TEXT);
              CREATE TABLE IF NOT EXISTS oauth_codes(code_hash TEXT PRIMARY KEY,request_id TEXT UNIQUE NOT NULL,client_id TEXT NOT NULL,principal_id TEXT NOT NULL,redirect_uri TEXT NOT NULL,challenge TEXT NOT NULL,scope TEXT NOT NULL,resource TEXT NOT NULL,expires REAL NOT NULL,consumed INTEGER NOT NULL DEFAULT 0,grant_id TEXT);
              CREATE TABLE IF NOT EXISTS oauth_grants(grant_id TEXT PRIMARY KEY,client_id TEXT NOT NULL,principal_id TEXT NOT NULL,scope TEXT NOT NULL,resource TEXT NOT NULL,created REAL NOT NULL,expires REAL NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
              CREATE TABLE IF NOT EXISTS oauth_tokens(token_hash TEXT PRIMARY KEY,kind TEXT NOT NULL,grant_id TEXT NOT NULL,client_id TEXT NOT NULL,principal_id TEXT NOT NULL,scope TEXT NOT NULL,resource TEXT NOT NULL,created REAL NOT NULL,expires REAL NOT NULL,used INTEGER NOT NULL DEFAULT 0);
              CREATE INDEX IF NOT EXISTS oauth_token_grants ON oauth_tokens(grant_id);
              CREATE TABLE IF NOT EXISTS oauth_audit(sequence INTEGER PRIMARY KEY AUTOINCREMENT,at REAL NOT NULL,event TEXT NOT NULL,principal_id TEXT,object_id TEXT,reference TEXT);
            ''')
            if not db.in_transaction:
                db.execute('BEGIN IMMEDIATE')
            if 'reference' not in {r['name'] for r in db.execute('PRAGMA table_info(oauth_audit)')}:
                db.execute('ALTER TABLE oauth_audit ADD COLUMN reference TEXT')
            expected = {'issuer': self.issuer, 'resource': self.resource, 'schema': '1'}
            for key, value in expected.items():
                prior = db.execute('SELECT value FROM oauth_meta WHERE key=?', (key,)).fetchone()
                if prior and prior['value'] != value:
                    raise ValueError('OAuth database identity mismatch; original preserved')
                db.execute('INSERT OR IGNORE INTO oauth_meta VALUES (?,?)', (key, value))
            for principal, name in (('owner', 'Owner'), ('peer', 'Peer')):
                db.execute('INSERT OR IGNORE INTO oauth_principals VALUES (?,?,1,?)', (principal, name, self.clock()))

    @contextmanager
    def _transaction(self):
        with self.lock:
            db = sqlite3.connect(str(self.db_path), timeout=10, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('PRAGMA busy_timeout=10000')
            db.execute('BEGIN IMMEDIATE')
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()

    def _event(self, db, event, principal=None, object_id=None, reference=None):
        db.execute('INSERT INTO oauth_audit(at,event,principal_id,object_id,reference) VALUES (?,?,?,?,?)', (self.clock(), event, principal, object_id, reference))

    def _encrypt(self, value):
        return base64.b64encode(_dpapi(value.encode('utf-8'), self.entropy)).decode('ascii')

    def _decrypt(self, value):
        try:
            return _dpapi(base64.b64decode(value, validate=True), self.entropy, True).decode('utf-8')
        except (ValueError, UnicodeError):
            raise OAuthError('oauth_encrypted_state_unavailable', 503) from None

    def metadata(self):
        return {'issuer': self.issuer, 'authorization_endpoint': self.issuer + '/oauth/authorize',
                'token_endpoint': self.issuer + '/oauth/token', 'registration_endpoint': self.issuer + '/oauth/register',
                'revocation_endpoint': self.issuer + '/oauth/revoke', 'response_types_supported': ['code'],
                'grant_types_supported': ['authorization_code', 'refresh_token'],
                'token_endpoint_auth_methods_supported': ['none', 'client_secret_post', 'client_secret_basic'],
                'code_challenge_methods_supported': ['S256'], 'scopes_supported': sorted(SCOPES),
                'authorization_response_iss_parameter_supported': True}

    def protected_resource_metadata(self):
        return {'resource': self.resource, 'authorization_servers': [self.issuer],
                'scopes_supported': sorted(RESOURCE_SCOPES), 'bearer_methods_supported': ['header'],
                'resource_name': 'BS MCP — Brain Slayer MCP Connector'}

    resource_metadata = protected_resource_metadata

    def challenge(self):
        return 'Bearer resource_metadata="' + self.issuer + '/.well-known/oauth-protected-resource/mcp", scope="' + SCOPE + '"'

    def register(self, payload):
        if not isinstance(payload, dict):
            raise OAuthError('invalid_client_metadata')
        redirects = payload.get('redirect_uris')
        if not isinstance(redirects, list) or not 1 <= len(redirects) <= 8 or not all(allowed_redirect(x) for x in redirects):
            raise OAuthError('invalid_redirect_uri')
        if len(set(redirects)) != len(redirects):
            raise OAuthError('invalid_redirect_uri')
        method = payload.get('token_endpoint_auth_method', 'none')
        grants = payload.get('grant_types', ['authorization_code', 'refresh_token'])
        name = payload.get('client_name', 'Registered MCP client')
        if (method not in ('none', 'client_secret_post', 'client_secret_basic') or not isinstance(grants, list)
                or not grants or not all(x in ('authorization_code', 'refresh_token') for x in grants)
                or 'authorization_code' not in grants or payload.get('response_types', ['code']) != ['code']
                or not isinstance(name, str) or len(name) > 200 or any(ord(c) < 32 for c in name)):
            raise OAuthError('invalid_client_metadata')
        requested_scope = payload.get('scope', SCOPE + ' offline_access')
        if (not isinstance(requested_scope, str) or not set(requested_scope.split()) <= SCOPES
                or not set(requested_scope.split()) & RESOURCE_SCOPES):
            raise OAuthError('invalid_scope')
        client_id = secrets.token_urlsafe(32)
        secret = secrets.token_urlsafe(32) if method != 'none' else ''
        metadata = {'redirect_uris': redirects, 'token_endpoint_auth_method': method,
                    'grant_types': sorted(set(grants)), 'response_types': ['code'], 'client_name': name,
                    'scope': ' '.join(sorted(set(requested_scope.split())))}
        with self._transaction() as db:
            if db.execute('SELECT count(*) FROM oauth_clients').fetchone()[0] >= 10000:
                raise OAuthError('registration_capacity', 429)
            db.execute('INSERT INTO oauth_clients VALUES (?,?,?,?)', (client_id, json.dumps(metadata), digest(secret) if secret else '', self.clock()))
            self._event(db, 'client_registered', object_id=client_id)
        result = {'client_id': client_id, 'client_id_issued_at': int(self.clock()), **metadata}
        if secret:
            result.update(client_secret=secret, client_secret_expires_at=0)
        return result

    def _client(self, db, client_id):
        row = db.execute('SELECT * FROM oauth_clients WHERE client_id=?', (client_id,)).fetchone()
        if not row:
            raise OAuthError('invalid_client', 401)
        return row, json.loads(row['metadata'])

    def _authenticate_client(self, db, form, basic_auth):
        client_id, supplied = one(form, 'client_id', ''), one(form, 'client_secret', '')
        basic = bool(basic_auth)
        if basic:
            if not basic_auth.startswith('Basic '):
                raise OAuthError('invalid_client', 401)
            try:
                decoded = base64.b64decode(basic_auth[6:], validate=True).decode('utf-8')
                supplied_id, basic_secret = (unquote(x) for x in decoded.split(':', 1))
            except (ValueError, UnicodeError):
                raise OAuthError('invalid_client', 401) from None
            if supplied or (client_id and client_id != supplied_id):
                raise OAuthError('invalid_client', 401)
            client_id, supplied = supplied_id, basic_secret
        client, metadata = self._client(db, client_id)
        method = metadata['token_endpoint_auth_method']
        if (method == 'client_secret_basic') != basic:
            raise OAuthError('invalid_client', 401)
        if method == 'none':
            if supplied:
                raise OAuthError('invalid_client', 401)
        else:
            try:
                matches = hmac.compare_digest(digest(supplied), client['secret_hash'])
            except UnicodeError:
                matches = False
            if not matches:
                raise OAuthError('invalid_client', 401)
        return client_id, metadata

    def begin_authorization(self, query):
        client_id, redirect = one(query, 'client_id', ''), one(query, 'redirect_uri', '')
        challenge, state = one(query, 'code_challenge', ''), one(query, 'state', '')
        if one(query, 'response_type') != 'code':
            raise OAuthError('unsupported_response_type')
        if one(query, 'code_challenge_method') != 'S256' or not CHALLENGE_RE.fullmatch(challenge):
            raise OAuthError('invalid_pkce')
        if one(query, 'resource') != self.resource:
            raise OAuthError('invalid_target')
        scope = set(one(query, 'scope', SCOPE).split())
        if not scope & RESOURCE_SCOPES or not scope <= SCOPES:
            raise OAuthError('invalid_scope')
        if not state or len(state) > 2048:
            raise OAuthError('invalid_state')
        with self._transaction() as db:
            _, metadata = self._client(db, client_id)
            if redirect not in metadata['redirect_uris']:
                raise OAuthError('invalid_client_or_redirect')
            if not scope <= set(metadata['scope'].split()):
                raise OAuthError('invalid_scope')
            count = db.execute('SELECT count(*) FROM oauth_pending WHERE expires>? AND status="pending"', (self.clock(),)).fetchone()[0]
            if count >= 1024:
                raise OAuthError('pending_capacity', 429)
            request_id, human = secrets.token_urlsafe(32), secrets.token_hex(4).upper()
            payload = {'client_id': client_id, 'redirect_uri': redirect, 'challenge': challenge,
                       'state': state, 'scope': ' '.join(sorted(scope)), 'resource': self.resource,
                       'client_name': metadata['client_name']}
            created, expires = self.clock(), self.clock() + 600
            db.execute('INSERT INTO oauth_pending VALUES (?,?,?,"pending",NULL,?,?,NULL,NULL)',
                       (request_id, human, self._encrypt(json.dumps(payload)), created, expires))
            self._event(db, 'authorization_requested', object_id=request_id)
            return {'request_id': request_id, 'human_code': human, 'status': 'pending', 'expires_at': expires,
                    'client_name': metadata['client_name'], 'redirect_uri': redirect}

    def approve(self, request_id, principal_id, decision='approve', reference=None):
        if isinstance(decision, bool):
            decision = 'approve' if decision else 'deny'
        if decision not in ('approve', 'deny'):
            raise ValueError('decision must be approve or deny')
        if reference is not None and (not isinstance(reference, str) or not 1 <= len(reference) <= 500):
            raise ValueError('A short owner-authorization reference is required')
        with self._transaction() as db:
            principal = db.execute('SELECT * FROM oauth_principals WHERE principal_id=? AND enabled=1', (principal_id,)).fetchone()
            if not principal:
                raise OAuthError('unknown_or_disabled_principal', 403)
            pending = db.execute('SELECT * FROM oauth_pending WHERE request_id=? OR human_code=?', (request_id, request_id.upper().replace('-', ''))).fetchall()
            if len(pending) != 1 or pending[0]['status'] != 'pending' or pending[0]['expires'] <= self.clock():
                raise OAuthError('expired_or_decided_authorization', 410)
            pending = pending[0]
            payload = json.loads(self._decrypt(pending['payload']))
            self._client(db, payload['client_id'])
            status, cipher, hashed = 'denied', None, None
            if decision == 'approve':
                code = secrets.token_urlsafe(32)
                hashed, cipher = digest(code), self._encrypt(code)
                db.execute('INSERT INTO oauth_codes VALUES (?,?,?,?,?,?,?,?,?,0,NULL)',
                           (hashed, pending['request_id'], payload['client_id'], principal_id, payload['redirect_uri'],
                            payload['challenge'], payload['scope'], self.resource, self.clock() + 120))
                status = 'approved'
            db.execute('UPDATE oauth_pending SET status=?,principal_id=?,code_cipher=?,code_hash=? WHERE request_id=?',
                       (status, principal_id, cipher, hashed, pending['request_id']))
            self._event(db, 'owner_' + decision, principal_id, pending['request_id'], reference)
        return {'request_id': pending['request_id'], 'human_code': pending['human_code'], 'status': status, 'principal_id': principal_id}

    def authorization_result(self, request_id):
        with self._transaction() as db:
            pending = db.execute('SELECT * FROM oauth_pending WHERE request_id=?', (request_id,)).fetchone()
            if not pending or pending['expires'] <= self.clock():
                raise OAuthError('expired_authorization', 410)
            result = {'request_id': request_id, 'human_code': pending['human_code'], 'status': pending['status'], 'expires_at': pending['expires']}
            if pending['status'] == 'pending':
                return result
            payload = json.loads(self._decrypt(pending['payload']))
            query = {'state': payload['state'], 'iss': self.issuer}
            if pending['status'] == 'denied':
                query['error'] = 'access_denied'
            else:
                code_row = db.execute('SELECT consumed,expires FROM oauth_codes WHERE code_hash=?', (pending['code_hash'],)).fetchone()
                if not code_row or code_row['consumed'] or code_row['expires'] <= self.clock():
                    raise OAuthError('expired_authorization', 410)
                query['code'] = self._decrypt(pending['code_cipher'])
            result['redirect_url'] = payload['redirect_uri'] + '?' + urlencode(query)
            return result

    def pending_requests(self):
        with self._transaction() as db:
            rows = db.execute('SELECT * FROM oauth_pending WHERE status="pending" AND expires>? ORDER BY created', (self.clock(),)).fetchall()
            result = []
            for row in rows:
                payload = json.loads(self._decrypt(row['payload']))
                result.append({**{k: row[k] for k in ('request_id', 'human_code', 'status', 'created', 'expires')},
                               **{k: payload[k] for k in ('client_name', 'scope', 'resource', 'redirect_uri')}})
            return result

    list_pending = pending_requests

    def _issue(self, db, grant_id, client_id, principal_id, scope, grant_expires, allow_refresh=True):
        access = secrets.token_urlsafe(32)
        expires = min(grant_expires, self.clock() + ACCESS_SECONDS)
        db.execute('INSERT INTO oauth_tokens VALUES (?,"access",?,?,?,?,?,?,?,0)',
                   (digest(access), grant_id, client_id, principal_id, scope, self.resource, self.clock(), expires))
        result = {'access_token': access, 'token_type': 'Bearer', 'expires_in': max(0, int(expires - self.clock())), 'scope': scope}
        if allow_refresh:
            refresh = secrets.token_urlsafe(32)
            db.execute('INSERT INTO oauth_tokens VALUES (?,"refresh",?,?,?,?,?,?,?,0)',
                       (digest(refresh), grant_id, client_id, principal_id, scope, self.resource, self.clock(), min(grant_expires, self.clock() + REFRESH_SECONDS)))
            result['refresh_token'] = refresh
        return result

    def token(self, form, basic_auth=None):
        if one(form, 'resource') != self.resource:
            raise OAuthError('invalid_target')
        error, result = None, None
        with self._transaction() as db:
            client_id, metadata = self._authenticate_client(db, form, basic_auth)
            grant_type = one(form, 'grant_type')
            if grant_type not in metadata['grant_types']:
                raise OAuthError('unauthorized_client')
            if grant_type == 'authorization_code':
                code, verifier = one(form, 'code', ''), one(form, 'code_verifier', '')
                if not TOKEN_RE.fullmatch(code) or not TOKEN_RE.fullmatch(verifier):
                    raise OAuthError('invalid_grant')
                record = db.execute('SELECT * FROM oauth_codes WHERE code_hash=?', (digest(code),)).fetchone()
                actual = b64url(hashlib.sha256(verifier.encode('ascii')).digest())
                if (not record or record['client_id'] != client_id or record['expires'] <= self.clock()
                        or record['redirect_uri'] != one(form, 'redirect_uri') or not hmac.compare_digest(record['challenge'], actual)):
                    raise OAuthError('invalid_grant')
                principal = db.execute('SELECT enabled FROM oauth_principals WHERE principal_id=?', (record['principal_id'],)).fetchone()
                if not principal or not principal['enabled']:
                    raise OAuthError('invalid_grant')
                if record['consumed']:
                    db.execute('UPDATE oauth_grants SET revoked=1 WHERE grant_id=?', (record['grant_id'],))
                    self._event(db, 'authorization_code_replay', record['principal_id'], record['grant_id'])
                    error = OAuthError('invalid_grant')
                else:
                    grant_id = secrets.token_hex(16)
                    grant_expires = self.clock() + GRANT_SECONDS
                    db.execute('INSERT INTO oauth_grants VALUES (?,?,?,?,?,?,?,0)',
                               (grant_id, client_id, record['principal_id'], record['scope'], self.resource, self.clock(), grant_expires))
                    db.execute('UPDATE oauth_codes SET consumed=1,grant_id=? WHERE code_hash=?', (grant_id, record['code_hash']))
                    db.execute('UPDATE oauth_pending SET code_cipher=NULL WHERE request_id=?', (record['request_id'],))
                    result = self._issue(db, grant_id, client_id, record['principal_id'], record['scope'], grant_expires, 'refresh_token' in metadata['grant_types'])
                    self._event(db, 'token_issued_code', record['principal_id'], grant_id)
            elif grant_type == 'refresh_token':
                raw = one(form, 'refresh_token', '')
                if not TOKEN_RE.fullmatch(raw):
                    raise OAuthError('invalid_grant')
                record = db.execute('SELECT t.*,g.revoked,g.expires AS grant_expires,p.enabled FROM oauth_tokens t JOIN oauth_grants g USING(grant_id) JOIN oauth_principals p ON p.principal_id=t.principal_id WHERE t.token_hash=? AND t.kind="refresh"', (digest(raw),)).fetchone()
                if (not record or record['client_id'] != client_id or record['resource'] != self.resource
                        or record['expires'] <= self.clock() or record['grant_expires'] <= self.clock()
                        or record['revoked'] or not record['enabled']):
                    raise OAuthError('invalid_grant')
                if record['used']:
                    db.execute('UPDATE oauth_grants SET revoked=1 WHERE grant_id=?', (record['grant_id'],))
                    self._event(db, 'refresh_replay', record['principal_id'], record['grant_id'])
                    error = OAuthError('invalid_grant')
                else:
                    scope = set(one(form, 'scope', record['scope']).split())
                    if not scope & RESOURCE_SCOPES or not scope <= set(record['scope'].split()):
                        raise OAuthError('invalid_scope')
                    db.execute('UPDATE oauth_tokens SET used=1 WHERE token_hash=?', (record['token_hash'],))
                    result = self._issue(db, record['grant_id'], client_id, record['principal_id'], ' '.join(sorted(scope)), record['grant_expires'])
                    self._event(db, 'token_refreshed', record['principal_id'], record['grant_id'])
            else:
                raise OAuthError('unsupported_grant_type')
        if error:
            raise error
        return result

    def authenticate(self, bearer):
        if not isinstance(bearer, str):
            raise OAuthError('invalid_token', 401)
        raw = bearer[7:] if bearer.startswith('Bearer ') else bearer
        if not TOKEN_RE.fullmatch(raw):
            raise OAuthError('invalid_token', 401)
        with self._transaction() as db:
            record = db.execute('SELECT t.*,g.revoked,g.expires AS grant_expires,p.enabled FROM oauth_tokens t JOIN oauth_grants g USING(grant_id) JOIN oauth_principals p ON p.principal_id=t.principal_id WHERE t.token_hash=? AND t.kind="access"', (digest(raw),)).fetchone()
            if (not record or record['expires'] <= self.clock() or record['grant_expires'] <= self.clock()
                    or record['resource'] != self.resource or not set(record['scope'].split()) & RESOURCE_SCOPES
                    or record['revoked'] or not record['enabled']):
                raise OAuthError('invalid_token', 401)
            return {'principal_id': record['principal_id'], 'actor_id': record['principal_id'],
                    'client_id': record['client_id'], 'scope': record['scope'], 'resource': record['resource'], 'grant_id': record['grant_id']}

    def revoke(self, form, basic_auth=None):
        with self._transaction() as db:
            client_id, _ = self._authenticate_client(db, form, basic_auth)
            raw = one(form, 'token', '')
            if TOKEN_RE.fullmatch(raw):
                record = db.execute('SELECT grant_id,principal_id FROM oauth_tokens WHERE token_hash=? AND client_id=?', (digest(raw), client_id)).fetchone()
                if record:
                    db.execute('UPDATE oauth_grants SET revoked=1 WHERE grant_id=?', (record['grant_id'],))
                    self._event(db, 'grant_revoked', record['principal_id'], record['grant_id'])
        return {}

    def revoke_principal(self, principal_id):
        with self._transaction() as db:
            changed = db.execute('UPDATE oauth_grants SET revoked=1 WHERE principal_id=? AND revoked=0', (principal_id,)).rowcount
            db.execute('UPDATE oauth_pending SET status="denied",code_cipher=NULL WHERE principal_id=?', (principal_id,))
            db.execute('UPDATE oauth_codes SET consumed=1 WHERE principal_id=?', (principal_id,))
            self._event(db, 'principal_grants_revoked', principal_id)
            return {'principal_id': principal_id, 'revoked_grants': changed}

    revoke_user = revoke_principal

    def set_principal_enabled(self, principal_id, enabled):
        with self._transaction() as db:
            changed = db.execute('UPDATE oauth_principals SET enabled=? WHERE principal_id=?', (int(bool(enabled)), principal_id)).rowcount
            if not changed:
                raise OAuthError('unknown_principal', 404)
            if not enabled:
                db.execute('UPDATE oauth_grants SET revoked=1 WHERE principal_id=?', (principal_id,))
                db.execute('UPDATE oauth_pending SET status="denied",code_cipher=NULL WHERE principal_id=?', (principal_id,))
                db.execute('UPDATE oauth_codes SET consumed=1 WHERE principal_id=?', (principal_id,))
            self._event(db, 'principal_enabled' if enabled else 'principal_disabled', principal_id)
            return {'principal_id': principal_id, 'enabled': bool(enabled)}
