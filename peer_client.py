"""Owner-enrolled local messaging client; no scheduler, model call or wakeup.

Examples (run locally as the installed gateway Windows user):
  python peer_client.py enroll --peer-id owner-local --kind local_agent --display-name "Owner local peer"
  python peer_client.py peers --peer-id owner-local
  python peer_client.py inbox --peer-id owner-local
  python peer_client.py send --peer-id owner-local --to owner-gpt --body-file note.txt
  python peer_client.py ack --peer-id owner-local --message-id ID --stage received
  python peer_client.py status --peer-id owner-local --message-id ID

Enrollment opens the real OAuth page and waits for explicit local-owner approval.
It never approves consent. Reading an inbox never acknowledges or processes it.
Acknowledgements are peer declarations; processing/result/review remain separate.
Tokens are same-user DPAPI ciphertext under runtime/peers; never CLI arguments.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request
import uuid
import webbrowser

from oauth import _dpapi

ROOT = Path(__file__).resolve().parent
_CFG_PATH = ROOT / 'config.json'
try:
    _CFG = json.loads(_CFG_PATH.read_text(encoding='utf-8-sig'))
except Exception as _exc:
    raise RuntimeError('config.json must sit next to peer_client.py (copy '
                       'config.example.json and fill it in): %s' % _exc)
ISSUER = str(_CFG['issuer']).rstrip('/')
RESOURCE = str(_CFG.get('resource') or ISSUER + '/mcp')
SCOPE = 'deus:messages offline_access'
SAFE_PEER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')


class ClientError(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None  # Never forward a bearer token to a redirect destination.


def request_json(path, payload=None, *, token=None, form=False):
    if not path.startswith('/') or path.startswith('//'):
        raise ClientError('invalid_fixed_origin_path')
    headers = {'accept': 'application/json'}
    raw = None
    if payload is not None:
        raw = (urlencode(payload).encode() if form else json.dumps(payload).encode('utf-8'))
        headers['content-type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
    if token is not None:
        headers['authorization'] = 'Bearer ' + token
        headers['accept'] = 'application/json, text/event-stream'
        headers['MCP-Protocol-Version'] = '2025-11-25'
    try:
        with build_opener(NoRedirect()).open(Request(ISSUER + path, raw, headers), timeout=25) as response:
            data = response.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise ClientError('response_too_large')
        return json.loads(data)
    except HTTPError as error:
        # Do not echo URLs, Authorization, callback codes or raw response bodies.
        raise ClientError('server_http_' + str(error.code)) from None
    except (URLError, ValueError, TimeoutError):
        raise ClientError('network_or_json_failure_no_automatic_replay') from None


def safe_peer(value):
    reserved = {'CON', 'PRN', 'AUX', 'NUL', *('COM' + str(n) for n in range(1,10)), *('LPT' + str(n) for n in range(1,10))}
    if not SAFE_PEER.fullmatch(value) or value.endswith('.') or value.split('.')[0].upper() in reserved:
        raise ClientError('peer_id_not_safe_for_windows_storage')
    return value


def credential_directory():
    if os.name != 'nt':
        raise ClientError('windows_current_user_dpapi_required')
    runtime = ROOT / 'runtime'
    if not runtime.is_dir() or runtime.is_symlink() or getattr(runtime.stat(), 'st_file_attributes', 0) & 0x400:
        raise ClientError('installed_private_runtime_required')
    # Root runtime must already have the installed current-user/SYSTEM ACL.
    from gateway import verify_runtime_acl
    verify_runtime_acl(runtime)
    peers = runtime / 'peers'
    peers.mkdir(exist_ok=True)
    if peers.is_symlink() or getattr(peers.stat(), 'st_file_attributes', 0) & 0x400:
        raise ClientError('peer_credential_directory_must_not_be_a_link')
    quoted = str(peers).replace("'", "''")
    script = "$a=Get-Acl -LiteralPath '" + quoted + "';$s=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;$b=@($a.Access|Where-Object{$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @($s,'S-1-5-18')});if($b.Count){exit 3}"
    ps = str(Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/WindowsPowerShell/v1.0/powershell.exe')
    checked = subprocess.run([ps, '-NoProfile', '-NonInteractive', '-Command', script],
                             capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
    if checked.returncode:
        raise ClientError('peer_directory_acl_is_not_private')
    return peers


@contextmanager
def locked_peer(peer_id):
    import msvcrt
    directory = credential_directory()
    path = directory / (safe_peer(peer_id) + '.dpapi')
    lock_path = directory / (peer_id + '.lock')
    with lock_path.open('a+b') as lock:
        lock.seek(0); lock.write(b'0'); lock.flush(); lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise ClientError('peer_client_busy_retry_after_current_command_finishes') from None
        try:
            if path.is_symlink() or (path.exists() and getattr(path.stat(), 'st_file_attributes', 0) & 0x400):
                raise ClientError('credential_path_must_not_be_a_link')
            yield path
        finally:
            lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def entropy(peer_id):
    return ('deus-os-local-peer-v1:' + peer_id).encode('utf-8')


def save_state(path, state):
    encrypted = _dpapi(json.dumps(state, separators=(',', ':')).encode('utf-8'), entropy(state['peer_id']))
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    with temporary.open('xb') as stream:
        stream.write(encrypted); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary, path)


def load_state(path, peer_id):
    if not path.is_file():
        raise ClientError('peer_not_enrolled_run_local_enroll')
    state = json.loads(_dpapi(path.read_bytes(), entropy(peer_id), decrypt=True))
    if state.get('peer_id') != peer_id or state.get('issuer') != ISSUER or state.get('resource') != RESOURCE:
        raise ClientError('stored_peer_or_issuer_mismatch')
    require_messages_scope(state.get('scope', ''))
    return state


def require_messages_scope(scope):
    if 'deus:messages' not in str(scope).split() or 'deus:command' in str(scope).split():
        raise ClientError('messages_only_scope_required')


def apply_tokens(state, tokens):
    require_messages_scope(tokens.get('scope', ''))
    if str(tokens.get('token_type', '')).lower() != 'bearer' or not tokens.get('access_token') or not tokens.get('refresh_token'):
        raise ClientError('invalid_oauth_token_response')
    lifetime = int(tokens['expires_in'])
    if not 1 <= lifetime <= 86400:
        raise ClientError('invalid_oauth_token_lifetime')
    state.update(access_token=tokens['access_token'], refresh_token=tokens['refresh_token'],
                 scope=tokens['scope'], expires_at=time.time() + lifetime)


def access_token(path, state):
    if state['expires_at'] <= time.time() + 30:
        tokens = request_json('/oauth/token', {'grant_type':'refresh_token', 'client_id':state['client_id'],
                              'refresh_token':state['refresh_token'], 'resource':RESOURCE}, form=True)
        apply_tokens(state, tokens)
        try:
            save_state(path, state)
        except Exception:
            raise ClientError('rotated_credential_commit_failed_owner_reenrollment_required_no_refresh_replay') from None
    return state['access_token']


def call_tool(path, state, name, arguments):
    response = request_json('/mcp', {'jsonrpc':'2.0','id':uuid.uuid4().hex,'method':'tools/call',
                            'params':{'name':name,'arguments':arguments}}, token=access_token(path, state))
    if 'error' in response:
        raise ClientError('mcp_protocol_error')
    result = response.get('result', {})
    if result.get('isError'):
        return {'tool_error':True, 'response':result}
    if 'structuredContent' in result:
        return result['structuredContent']
    return result


def enroll(path, args):
    if path.exists():
        raise ClientError('existing_enrollment_preserved_use_existing_credential_or_owner_revoke_first')
    if args.kind == 'hermes_child' and not args.parent_peer_id:
        raise ClientError('hermes_child_requires_registered_parent_peer_id')
    discovery = request_json('/.well-known/oauth-authorization-server')
    if discovery.get('issuer') != ISSUER or 'S256' not in discovery.get('code_challenge_methods_supported', []):
        raise ClientError('issuer_discovery_or_pkce_mismatch')
    for name, suffix in [('authorization_endpoint','/oauth/authorize'),('token_endpoint','/oauth/token'),('registration_endpoint','/oauth/register')]:
        if discovery.get(name) != ISSUER + suffix:
            raise ClientError('discovery_endpoint_mismatch')
    if 'deus:messages' not in discovery.get('scopes_supported', []):
        raise ClientError('server_messages_scope_not_deployed')
    callback = {'code':None,'error':None}
    state_value = secrets.token_urlsafe(32)
    class Callback(BaseHTTPRequestHandler):
        def log_message(self, *unused):
            pass
        def do_GET(self):
            parsed = urlsplit(self.path)
            values = parse_qs(parsed.query)
            state = values.get('state', [''])[0]
            valid = parsed.path == '/oauth/callback' and hmac.compare_digest(state, state_value)
            if valid and values.get('iss', [''])[0] == ISSUER and values.get('code'):
                callback['code'] = values['code'][0]
            elif valid and values.get('error'):
                callback['error'] = 'authorization_denied'
            else:
                self.send_response(400); self.end_headers(); return
            raw = b'Authorization response received. Return to the local peer client.'
            self.send_response(200); self.send_header('Content-Type','text/plain'); self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(raw)
    server = HTTPServer(('127.0.0.1',0), Callback)
    server.timeout = .5
    redirect = f'http://127.0.0.1:{server.server_port}/oauth/callback'
    try:
        client = request_json('/oauth/register', {'client_name':'Deus local peer: ' + args.display_name,
                              'redirect_uris':[redirect], 'token_endpoint_auth_method':'none',
                              'grant_types':['authorization_code','refresh_token'], 'response_types':['code'], 'scope':SCOPE})
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')
        authorize = ISSUER + '/oauth/authorize?' + urlencode({'response_type':'code','client_id':client['client_id'],
                    'redirect_uri':redirect,'scope':SCOPE,'resource':RESOURCE,'state':state_value,
                    'code_challenge':challenge,'code_challenge_method':'S256'})
        if not webbrowser.open(authorize, new=1):
            raise ClientError('default_browser_did_not_open_no_automatic_approval')
        print('Waiting for explicit approval in the local Command Center owner console; no consent is automated.', file=sys.stderr)
        deadline = time.monotonic() + 300
        while not callback['code'] and not callback['error'] and time.monotonic() < deadline:
            server.handle_request()
        if callback['error'] or not callback['code']:
            raise ClientError(callback['error'] or 'local_owner_approval_timeout')
        tokens = request_json('/oauth/token', {'grant_type':'authorization_code','client_id':client['client_id'],
                              'code':callback['code'],'redirect_uri':redirect,'code_verifier':verifier,'resource':RESOURCE}, form=True)
        state = {'schema_version':1,'peer_id':args.peer_id,'kind':args.kind,'display_name':args.display_name,
                 'parent_peer_id':args.parent_peer_id,'issuer':ISSUER,'resource':RESOURCE,'client_id':client['client_id']}
        apply_tokens(state, tokens)
        save_state(path, state)
        registration = {'peer_id':state['peer_id'],'kind':state['kind'],'display_name':state['display_name']}
        if state['parent_peer_id']:
            registration['parent_peer_id'] = state['parent_peer_id']
        return {'enrolled':True,'peer_id':args.peer_id,'scope':state['scope'],
                'registration':call_tool(path,state,'cc_peer_register',registration),
                'processing_or_model_execution_verified':False,'automatic_wakeup':False}
    finally:
        server.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('enroll','peers','inbox','send','ack','status','thread','threads','binding'):
        action = commands.add_parser(name)
        action.add_argument('--peer-id', required=True)
        if name == 'enroll':
            action.add_argument('--kind', choices=('local_agent','hermes_parent','hermes_child'), required=True)
            action.add_argument('--display-name', required=True)
            action.add_argument('--parent-peer-id')
        elif name == 'inbox':
            action.add_argument('--after'); action.add_argument('--limit', type=int, choices=range(1,201), default=100)
        elif name == 'send':
            action.add_argument('--to', required=True)
            body = action.add_mutually_exclusive_group(required=True)
            body.add_argument('--body'); body.add_argument('--body-file', type=Path)
            action.add_argument('--kind', choices=('message','consultation','result','correction'), default='message')
            for field in ('thread-id','task-ref','reply-to'):
                action.add_argument('--' + field)
            action.add_argument('--artifact-ref', action='append', default=[])
        elif name == 'ack':
            action.add_argument('--message-id', required=True)
            action.add_argument('--stage', choices=('received','processing','responded','accepted','rejected'), required=True)
            action.add_argument('--note')
        elif name == 'status':
            action.add_argument('--message-id', required=True)
        elif name == 'thread':
            action.add_argument('--thread-id', required=True)
    args = parser.parse_args(argv)
    safe_peer(args.peer_id)
    with locked_peer(args.peer_id) as path:
        if args.command == 'enroll':
            output = enroll(path, args)
        else:
            state = load_state(path, args.peer_id)
            mapping = {'peers':'cc_peers','inbox':'cc_inbox','send':'cc_message_send','ack':'cc_message_ack',
                       'status':'cc_message_status','thread':'cc_message_thread','threads':'cc_message_threads','binding':'cc_project_binding'}
            values = {}
            if args.command == 'inbox':
                values = {'peer_id':state['peer_id'],'limit':args.limit}
                if args.after: values['after'] = args.after
            elif args.command == 'send':
                text = args.body_file.read_text(encoding='utf-8') if args.body_file else args.body
                if len(text.encode('utf-8')) > 65536: raise ClientError('message_body_too_large')
                values = {'sender_peer_id':state['peer_id'],'recipient_peer_id':args.to,'body':text,'kind':args.kind,'artifact_refs':args.artifact_ref}
                for key in ('thread_id','task_ref','reply_to'):
                    if getattr(args,key): values[key] = getattr(args,key)
            elif args.command == 'ack':
                values = {'peer_id':state['peer_id'],'message_id':args.message_id,'stage':args.stage}
                if args.note: values['note'] = args.note
            elif args.command == 'status': values = {'message_id':args.message_id}
            elif args.command == 'thread': values = {'thread_id':args.thread_id}
            output = call_tool(path,state,mapping[args.command],values)
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (SystemExit, KeyboardInterrupt):
        raise
    except Exception as error:
        # All errors are deliberately bounded labels; never echo OAuth payloads.
        label = str(error) if isinstance(error, ClientError) else type(error).__name__
        print(json.dumps({'error':label,'completed':False,'automatic_replay':False}),file=sys.stderr)
        raise SystemExit(1)
