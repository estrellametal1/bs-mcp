"""Real Windows process/file acceptance of the isolated executor in temp dirs.

These tests never touch an installed connector, its storage, or Peer's PC.
"""
import concurrent.futures
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from executor import LocalExecutor, ExecutionError, exclusive_file, _shell_env


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='deus-cc-executor-test-')
        self.root = Path(self.directory.name)
        self.runtime = self.root / 'runtime'
        self.runtime.mkdir()
        # Jobs run outside the protected gateway folder, mirroring production:
        # root is the installed connector directory and must stay read-only to tools.
        self.workdir = tempfile.TemporaryDirectory(prefix='deus-cc-executor-work-')
        self.files = Path(self.workdir.name)
        self.executor = LocalExecutor(self.root, self.runtime, {})

    def tearDown(self):
        self.executor.close()
        self.workdir.cleanup()
        self.directory.cleanup()

    def job(self, tool, arguments=None, device='owner-desktop'):
        return {'job_id': str(uuid.uuid4()), 'actor_id': 'owner', 'device_id': device,
                'tool': tool, 'arguments': arguments or {}, 'work_class': 'shell' if tool == 'cc_run_command' else 'filesystem'}

    def run_job(self, tool, arguments=None):
        return self.executor(self.job(tool, arguments), threading.Event())

    def test_exclusive_revision_create_update_read_and_conflict(self):
        path = self.files / 'revision.txt'
        created = self.run_job('cc_write_file', {'path': str(path), 'content': 'first',
                               'expected_sha256': 'MISSING', 'revision_note': 'temporary test creation'})
        read = self.run_job('cc_read_file', {'path': str(path)})
        self.assertEqual('first', read['text'])
        self.assertEqual(created['sha256'], read['sha256'])
        job = self.job('cc_write_file', {'path': str(path), 'content': 'second',
                       'expected_sha256': created['sha256'], 'revision_note': 'temporary revision'})
        updated = self.executor(job, threading.Event())
        self.assertEqual('second', path.read_text())
        self.assertEqual(b'first', (self.runtime / 'file_revisions' / (job['job_id'] + '.before')).read_bytes())
        self.assertEqual(hashlib.sha256(b'second').hexdigest(), updated['sha256'])
        with self.assertRaises(ExecutionError):
            self.run_job('cc_write_file', {'path': str(path), 'content': 'wrong',
                         'expected_sha256': created['sha256'], 'revision_note': 'must fail'})
        self.assertEqual('second', path.read_text())
        with self.assertRaises(OSError):
            self.run_job('cc_write_file', {'path': str(path), 'content': 'wrong',
                         'expected_sha256': 'MISSING', 'revision_note': 'must not overwrite'})

    def test_private_runtime_and_other_connector_path_denied(self):
        for path in (self.runtime / 'oauth.sqlite3', self.root / 'gateway.py', Path(r'<REPO_ROOT>\private.txt')):
            with self.assertRaises(ExecutionError):
                self.run_job('cc_read_file', {'path': str(path)})

    def test_shell_env_allowlist_excludes_unrelated_host_variables(self):
        synthetic_host_env = {
            'PATH': r'C:\Windows\System32',
            'SystemRoot': r'C:\Windows',
            'COMSPEC': r'C:\Windows\System32\cmd.exe',
            'TEMP': r'C:\Temp',
            'TMP': r'C:\Temp',
            'UNRELATED_HOST_VAR': 'must-not-leak',
            'AWS_ACCESS_KEY_ID': 'AKIA-synthetic',
            'GH_CREDENTIAL': 'synthetic-cred',
            'MY_SESSION_COOKIE': 'synthetic-cookie',
            'OPENAI_ORG_ID': 'org-synthetic',
            'DEUS_EXECUTOR_SYNTHETIC_TOKEN': 'synthetic-token',
        }
        filtered = _shell_env(synthetic_host_env)
        self.assertIn('PATH', filtered)
        for forbidden in ('UNRELATED_HOST_VAR', 'AWS_ACCESS_KEY_ID', 'GH_CREDENTIAL',
                          'MY_SESSION_COOKIE', 'OPENAI_ORG_ID', 'DEUS_EXECUTOR_SYNTHETIC_TOKEN'):
            self.assertNotIn(forbidden, filtered)

    def test_destination_and_preexecution_cancel_denied(self):
        with self.assertRaises(ExecutionError):
            self.executor(self.job('cc_echo', {'text': 'wrong device'}, 'peer-desktop'), threading.Event())
        cancelled = threading.Event()
        cancelled.set()
        with self.assertRaises(ExecutionError):
            self.executor(self.job('cc_write_file', {'path': str(self.files / 'must-not-exist'),
                          'content': 'no', 'expected_sha256': 'MISSING', 'revision_note': 'cancel test'}), cancelled)
        self.assertFalse((self.files / 'must-not-exist').exists())

    @unittest.skipUnless(os.name == 'nt', 'Windows exclusive sharing acceptance')
    def test_held_file_is_rejected_without_overwrite(self):
        path = self.files / 'held.txt'
        path.write_text('held')
        with exclusive_file(path):
            with self.assertRaises(OSError):
                self.run_job('cc_read_file', {'path': str(path)})
        self.assertEqual('held', path.read_text())

    @unittest.skipUnless(os.name == 'nt', 'Windows owned Job Object acceptance')
    def test_real_shell_output_and_child_environment_isolation(self):
        command = (
            "Write-Output 'executor-owned-shell'; "
            "[Console]::Error.WriteLine('executor-owned-stderr'); "
            "foreach($n in @('DEUS_EXECUTOR_SYNTHETIC_TOKEN','UNRELATED_HOST_VAR','AWS_ACCESS_KEY_ID','MY_SESSION_COOKIE')){"
            "if(Test-Path ('Env:'+$n)){Write-Output ('LEAK:'+$n)}else{Write-Output ('ABSENT:'+$n)}}"
        )
        injected = {
            'DEUS_EXECUTOR_SYNTHETIC_TOKEN': 'synthetic-not-a-credential',
            'UNRELATED_HOST_VAR': 'synthetic-host-value',
            'AWS_ACCESS_KEY_ID': 'synthetic-aws-key-id',
            'MY_SESSION_COOKIE': 'synthetic-cookie',
        }
        with patch.dict(os.environ, injected):
            result = self.run_job('cc_run_command', {'command': command,
                                  'working_directory': str(self.files), 'timeout_seconds': 10})
            self.assertEqual('synthetic-not-a-credential', os.environ['DEUS_EXECUTOR_SYNTHETIC_TOKEN'])
        self.assertEqual(0, result['exit_code'])
        self.assertIn('executor-owned-shell', result['stdout'])
        self.assertIn('executor-owned-stderr', result['stderr'])
        for name in injected:
            self.assertIn('ABSENT:' + name, result['stdout'])
            self.assertNotIn('LEAK:' + name, result['stdout'])
        self.assertTrue(result['evidence_verified_complete'])
        self.assertTrue(result['tree_verified_stopped'])
        self.assertEqual(0, result['owned_active_processes'])

    @unittest.skipUnless(os.name == 'nt', 'Windows owned Job Object cancellation acceptance')
    def test_real_shell_cancel_returns_cancelled_and_verified_terminal_evidence(self):
        job = self.job('cc_run_command', {'command': "Write-Output 'cancel-ready'; Start-Sleep -Seconds 20",
                       'working_directory': str(self.files), 'timeout_seconds': 30})
        cancel = threading.Event()
        started = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as worker:
            future = worker.submit(self.executor, job, cancel)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                with self.executor.lock:
                    child = self.executor.processes.get(job['job_id'])
                if child is not None and 'cancel-ready' in child.snapshot()['stdout']:
                    break
                time.sleep(.03)
            else:
                cancel.set()
                self.fail('Owned shell never reached the real cancellation fixture')
            cancel.set()
            result = future.result(timeout=8)
        self.assertLess(time.monotonic() - started, 12)
        self.assertEqual('cancelled', result['reason'])
        self.assertTrue(result['evidence_verified_complete'])
        self.assertTrue(result['tree_verified_stopped'])
        self.assertEqual(0, result['owned_active_processes'])
        self.assertTrue(result.get('cancelled'), 'Verified cancellation must not be reported as a completed shell job')

    @unittest.skipUnless(os.name == 'nt', 'Windows owned shell failure evidence')
    def test_real_nonzero_exit_preserves_output_and_marks_failure(self):
        result = self.run_job('cc_run_command', {'command': "Write-Output 'nonzero-stdout'; [Console]::Error.WriteLine('nonzero-stderr'); exit 7",
                              'working_directory': str(self.files), 'timeout_seconds': 10})
        self.assertEqual(7, result['exit_code'])
        self.assertTrue(result['failed'])
        self.assertFalse(result.get('cancelled', False))
        self.assertIn('nonzero-stdout', result['stdout'])
        self.assertIn('nonzero-stderr', result['stderr'])
        self.assertTrue(result['evidence_verified_complete'])

    @unittest.skipUnless(os.name == 'nt', 'Windows owned shell timeout evidence')
    def test_real_timeout_preserves_output_and_marks_failure(self):
        result = self.run_job('cc_run_command', {'command': "Write-Output 'timeout-stdout'; Start-Sleep -Seconds 20",
                              'working_directory': str(self.files), 'timeout_seconds': 1})
        self.assertEqual('timeout', result['reason'])
        self.assertTrue(result['failed'])
        self.assertFalse(result.get('cancelled', False))
        self.assertIn('timeout-stdout', result['stdout'])
        self.assertTrue(result['evidence_verified_complete'])
        self.assertEqual(0, result['owned_active_processes'])


if __name__ == '__main__':
    unittest.main()
