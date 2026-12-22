import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import owner_console


class OwnerConsoleTests(unittest.TestCase):
    def test_approval_output_excludes_callback_code_and_token(self):
        class Store:
            def approve(self, request, principal, decision, reference=None):
                self.received = (request, principal, decision, reference)
                return {'request_id': request, 'principal_id': principal, 'status': 'approved',
                        'redirect_url': 'https://callback/?code=do-not-print',
                        'access_token': 'do-not-print-token', 'code': 'do-not-print-code'}
        store = Store()
        output = io.StringIO()
        with patch.object(owner_console, 'oauth_store', return_value=store), contextlib.redirect_stdout(output):
            self.assertEqual(0, owner_console.main(['approve', 'request', '--principal', 'owner', '--reference', 'owner mission test']))
        self.assertEqual(('request', 'owner', True, 'owner mission test'), store.received)
        self.assertNotIn('do-not-print', output.getvalue())

    def test_approval_requires_reference(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            owner_console.main(['approve', 'request', '--principal', 'owner'])

    def test_control_uses_atomic_request_and_exact_result(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            def gateway_fixture():
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    items = list((runtime / 'control_inbox').glob('*.json')) if (runtime / 'control_inbox').exists() else []
                    if items:
                        payload = json.loads(items[0].read_text())
                        result = runtime / 'control_results' / (payload['request_id'] + '.json')
                        result.write_text(json.dumps({'completed': True, 'command': payload['command'],
                                                      'reference': payload['reference']}))
                        return
                    time.sleep(.01)
            worker = threading.Thread(target=gateway_fixture)
            worker.start()
            result = owner_console.send_control(runtime, 'stop', 'owner fixture', timeout=3)
            worker.join()
            self.assertTrue(result['receipt']['completed'])
            self.assertEqual('stop', result['receipt']['command'])
            self.assertEqual(1, len(list((runtime / 'control_inbox').glob('*.json'))))
            self.assertEqual([], list((runtime / 'control_inbox').glob('*.tmp')))

    def test_timeout_remains_pending_and_preserves_request_id(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            result = owner_console.send_control(runtime, 'shutdown', 'owner fixture', timeout=.1)
            self.assertFalse(result['completed'])
            self.assertEqual('pending_or_unavailable', result['status'])
            request = runtime / 'control_inbox' / (result['request_id'] + '.json')
            self.assertTrue(request.exists())
            self.assertEqual('shutdown', json.loads(request.read_text())['command'])


if __name__ == '__main__':
    unittest.main()
