"""Owner-local consent and controls for the independent shared gateway.

No approval route is exposed over HTTP. Run this from the trusted local operator
context. References document the specific owner instruction; they are not a
claim that executing this CLI proves a fresh physical-human action.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent


def _issuer_resource():
    cfg_path = ROOT / 'config.json'
    if not cfg_path.is_file():
        raise RuntimeError('config.json is required next to owner_console.py '
                           '(copy config.example.json and fill it in)')
    cfg = json.loads(cfg_path.read_text(encoding='utf-8-sig'))
    issuer = str(cfg['issuer']).rstrip('/')
    return issuer, str(cfg.get('resource') or issuer + '/mcp')


def oauth_store(runtime: Path):
    from oauth import OAuthStore
    issuer, resource = _issuer_resource()
    return OAuthStore(runtime / 'oauth.sqlite3', issuer, resource)


def safe_pending(value):
    allowed = ('request_id', 'human_code', 'client_name', 'scope', 'resource',
               'status', 'created', 'expires', 'principal_id')
    if isinstance(value, dict):
        return {key: value[key] for key in allowed if key in value}
    return value


def send_control(runtime: Path, command: str, reference: str, *, actor_id=None,
                 device_id=None, tools=None, work_classes=None, timeout=10.0):
    if not runtime.is_dir() or runtime.is_symlink():
        raise RuntimeError('Installed owner-restricted runtime directory is unavailable')
    inbox = runtime / 'control_inbox'
    results = runtime / 'control_results'
    inbox.mkdir(exist_ok=True)
    results.mkdir(exist_ok=True)
    if inbox.is_symlink() or results.is_symlink():
        raise RuntimeError('Control directories must not be links')
    request_id = str(uuid.uuid4())
    payload = {'request_id': request_id, 'command': command, 'actor_id': actor_id,
               'device_id': device_id, 'reference': reference}
    if tools is not None:
        payload['tools'] = tools
    if work_classes is not None:
        payload['work_classes'] = work_classes
    temporary = inbox / (request_id + '.tmp')
    final = inbox / (request_id + '.json')
    with temporary.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(payload, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, final)
    deadline = time.monotonic() + min(max(float(timeout), 0.1), 10.0)
    receipt = results / (request_id + '.json')
    while time.monotonic() < deadline:
        if receipt.is_file():
            value = json.loads(receipt.read_text(encoding='utf-8-sig'))
            return {'request_id': request_id, 'command': command, 'receipt': value}
        time.sleep(0.1)
    return {'request_id': request_id, 'command': command,
            'status': 'pending_or_unavailable', 'completed': False,
            'instruction': 'Inspect this exact request and gateway state. Do not replay an uncertain control under another ID.'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, default=ROOT / 'runtime')
    commands = parser.add_subparsers(dest='operation', required=True)
    commands.add_parser('pending', help='List consent requests without OAuth codes/tokens/callbacks')
    for verb in ('approve', 'deny'):
        action = commands.add_parser(verb)
        action.add_argument('request_id')
        action.add_argument('--principal', choices=('owner', 'peer'), required=True)
        action.add_argument('--reference', required=True)
    revoke = commands.add_parser('revoke-user')
    revoke.add_argument('principal', choices=('owner', 'peer'))
    revoke.add_argument('--reference', required=True)
    control = commands.add_parser('control')
    control.add_argument('--command', choices=('stop', 'resume', 'shutdown'), required=True)
    control.add_argument('--reference', required=True)
    control.add_argument('--actor-id')
    control.add_argument('--device-id')
    for verb in ('grant', 'revoke'):
        action = commands.add_parser(verb)
        action.add_argument('--actor-id', required=True)
        action.add_argument('--device-id', required=True)
        action.add_argument('--reference', required=True)
        if verb == 'grant':
            action.add_argument('--tool', action='append', default=[])
            action.add_argument('--work-class', action='append', default=[])
    args = parser.parse_args(argv)
    runtime = args.runtime.resolve()
    if args.operation == 'pending':
        result = {'pending': [safe_pending(item) for item in oauth_store(runtime).list_pending()]}
    elif args.operation in ('approve', 'deny'):
        result = safe_pending(oauth_store(runtime).approve(
            args.request_id, args.principal, args.operation == 'approve', reference=args.reference))
    elif args.operation == 'revoke-user':
        result = oauth_store(runtime).revoke_user(args.principal)
        result = {'principal_id': args.principal, 'oauth_revocation': result,
                  'reference': args.reference, 'device_grants_revoked': False}
    elif args.operation == 'control':
        result = send_control(runtime, args.command, args.reference,
                              actor_id=args.actor_id, device_id=args.device_id)
    else:
        result = send_control(runtime, args.operation, args.reference,
                              actor_id=args.actor_id, device_id=args.device_id,
                              tools=getattr(args, 'tool', None),
                              work_classes=getattr(args, 'work_class', None))
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        # Never include exception text from OAuth/token parsing in console output.
        print(json.dumps({'error': 'owner_command_failed', 'type': type(exc).__name__,
                          'completed': False}), file=sys.stderr)
        raise SystemExit(1)
