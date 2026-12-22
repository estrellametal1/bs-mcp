"""Owned command trees. Windows Job Objects contain descendants; no PID-wide kills.

The fixed Python worker cannot run the requested command until its parent has
successfully assigned it to a kill-on-close Job Object and sent the payload.
"""
from __future__ import annotations
import ctypes
import datetime as dt
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

LOG_LIMIT = 4 * 1024 * 1024
WORKER = r'''
import ctypes, json, os, subprocess, sys
line = sys.stdin.buffer.readline(65537)
if not line or len(line) > 65536:
    raise SystemExit(125)
p = json.loads(line)
try:
    child = subprocess.Popen(p["argv"], cwd=p["cwd"], stdin=subprocess.DEVNULL)
    code = child.wait()
except Exception as exc:
    print("DEUS_COMMAND_START_ERROR: " + str(exc), file=sys.stderr, flush=True)
    code = 127
sys.stdout.flush()
sys.stderr.flush()
if os.name == "nt":
    ctypes.windll.kernel32.ExitProcess(ctypes.c_uint32(code).value)
os._exit(code if code >= 0 else 128 - code)
'''


class WindowsJob:
    """A non-inheritable job handle owned only by this gateway process."""
    def __init__(self):
        from ctypes import wintypes as w
        self.k = ctypes.WinDLL('kernel32', use_last_error=True)
        class Basic(ctypes.Structure):
            _fields_ = [('PerProcessUserTimeLimit', ctypes.c_longlong),
                        ('PerJobUserTimeLimit', ctypes.c_longlong), ('LimitFlags', w.DWORD),
                        ('MinimumWorkingSetSize', ctypes.c_size_t),
                        ('MaximumWorkingSetSize', ctypes.c_size_t),
                        ('ActiveProcessLimit', w.DWORD), ('Affinity', ctypes.c_size_t),
                        ('PriorityClass', w.DWORD), ('SchedulingClass', w.DWORD)]
        class IO(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in ('ReadOperationCount', 'WriteOperationCount',
                        'OtherOperationCount', 'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]
        class Extended(ctypes.Structure):
            _fields_ = [('BasicLimitInformation', Basic), ('IoInfo', IO),
                        ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t),
                        ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]
        class Accounting(ctypes.Structure):
            _fields_ = [(n, ctypes.c_longlong) for n in ('TotalUserTime', 'TotalKernelTime',
                        'ThisPeriodTotalUserTime', 'ThisPeriodTotalKernelTime')] + [
                        (n, w.DWORD) for n in ('TotalPageFaultCount', 'TotalProcesses',
                        'ActiveProcesses', 'TotalTerminatedProcesses')]
        self.Accounting = Accounting
        self.k.CreateJobObjectW.argtypes = [ctypes.c_void_p, w.LPCWSTR]
        self.k.CreateJobObjectW.restype = w.HANDLE
        self.k.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
        self.k.SetInformationJobObject.restype = w.BOOL
        self.k.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
        self.k.AssignProcessToJobObject.restype = w.BOOL
        self.k.QueryInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.c_void_p]
        self.k.QueryInformationJobObject.restype = w.BOOL
        self.k.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
        self.k.TerminateJobObject.restype = w.BOOL
        self.k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
        self.k.OpenProcess.restype = w.HANDLE
        self.k.CloseHandle.argtypes = [w.HANDLE]
        self.k.CloseHandle.restype = w.BOOL
        self.handle = self.k.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = Extended()
        limits.BasicLimitInformation.LimitFlags = 0x00002000
        if not self.k.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            err = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise err

    def assign(self, pid):
        handle = self.k.OpenProcess(0x0101, False, pid)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not self.k.AssignProcessToJobObject(self.handle, handle):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            self.k.CloseHandle(handle)

    def accounting(self):
        if self.handle is None:
            raise RuntimeError('Job handle already closed; active count is unverified')
        value = self.Accounting()
        if not self.k.QueryInformationJobObject(self.handle, 1, ctypes.byref(value), ctypes.sizeof(value), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return {'active_processes': int(value.ActiveProcesses),
                'total_processes': int(value.TotalProcesses),
                'terminated_processes': int(value.TotalTerminatedProcesses),
                'observed_utc': dt.datetime.now(dt.timezone.utc).isoformat()}

    def active(self):
        return self.accounting()['active_processes']

    def terminate(self, code):
        if self.handle is not None and not self.k.TerminateJobObject(self.handle, code):
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        if self.handle is not None:
            if not self.k.CloseHandle(self.handle):
                raise ctypes.WinError(ctypes.get_last_error())
            self.handle = None


def process_identity():
    if os.name != 'nt':
        import getpass
        return {'platform': os.name, 'user': getpass.getuser(), 'pid': os.getpid(),
                'is_administrator': None, 'privilege_verified': False,
                'note': 'Non-Windows test host; not Windows privilege evidence'}
    from ctypes import wintypes as w
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    adv = ctypes.WinDLL('advapi32', use_last_error=True)
    security = ctypes.WinDLL('secur32', use_last_error=True)
    kernel.GetCurrentProcess.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    adv.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    adv.OpenProcessToken.restype = w.BOOL
    adv.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
    adv.GetTokenInformation.restype = w.BOOL
    security.GetUserNameExW.argtypes = [ctypes.c_int, w.LPWSTR, ctypes.POINTER(w.ULONG)]
    security.GetUserNameExW.restype = w.BOOL
    user = ctypes.create_unicode_buffer(1024)
    size = w.ULONG(len(user))
    if not security.GetUserNameExW(2, user, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    token = w.HANDLE()
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        elevation, elevation_type, needed = w.DWORD(), w.DWORD(), w.DWORD()
        for info_class, value in ((20, elevation), (18, elevation_type)):
            if not adv.GetTokenInformation(token, info_class, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(needed)):
                raise ctypes.WinError(ctypes.get_last_error())
        return {'platform': 'windows', 'user': user.value, 'pid': os.getpid(),
                'is_administrator': bool(elevation.value), 'privilege_verified': True,
                'elevation_type': {1: 'default', 2: 'full', 3: 'limited'}.get(elevation_type.value, 'unknown'),
                'source': 'GetUserNameExW and this process TokenElevation/TokenElevationType',
                'can_self_elevate': False}
    finally:
        kernel.CloseHandle(token)


class OwnedProcess:
    def __init__(self, argv, cwd, directory: Path, timeout_seconds, on_finish=None, env=None, on_commit=None):
        self.directory = Path(directory)
        self.lock = threading.RLock()
        self.finished = threading.Event()
        self.started_monotonic = time.monotonic()
        self.finished_monotonic = None
        self.timeout = timeout_seconds
        self.reason = None
        self.cleanup_errors = []
        self.returncode = None
        self.active_at_finish = None
        self.cleanup_phase = 'running'
        self.tree_evidence = []
        self.output_verified_complete = False
        self.bytes_seen = {'stdout': 0, 'stderr': 0}
        self.retained = {'stdout': 0, 'stderr': 0}
        self.on_finish = on_finish
        self.on_commit = on_commit
        self.job = WindowsJob() if os.name == 'nt' else None
        flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        try:
            self.proc = subprocess.Popen([sys.executable, '-I', '-u', '-c', WORKER], cwd=str(cwd),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                creationflags=flags, start_new_session=os.name != 'nt', env=env)
            if self.job:
                self.job.assign(self.proc.pid)
                self.tree_evidence.append({'phase': 'assigned', **self.job.accounting()})
            self.readers = []
            for name in ('stdout', 'stderr'):
                t = threading.Thread(target=self._drain, args=(name, getattr(self.proc, name)), daemon=True)
                t.start()
                self.readers.append(t)
            payload = (json.dumps({'argv': argv, 'cwd': str(cwd)}) + '\n').encode('utf-8')
            if len(payload) > 65536:
                raise ValueError('Command payload exceeds worker limit')
            self.proc.stdin.write(payload)
            self.proc.stdin.flush()
            self.proc.stdin.close()
        except BaseException:
            if hasattr(self, 'proc'):
                if self.proc.poll() is None:
                    self.proc.kill()
                self.proc.wait(timeout=5)
                for name in ('stdin', 'stdout', 'stderr'):
                    pipe = getattr(self.proc, name)
                    if pipe and not pipe.closed:
                        pipe.close()
            if self.job:
                self.job.close()
            raise
        self.watcher = threading.Thread(target=self._watch, daemon=True)
        self.watcher.start()

    def _drain(self, name, pipe):
        try:
            with (self.directory / (name + '_v1.log')).open('xb') as log:
                while True:
                    data = os.read(pipe.fileno(), 8192)
                    if not data:
                        break
                    with self.lock:
                        self.bytes_seen[name] += len(data)
                        saved = data[:max(0, LOG_LIMIT - self.retained[name])]
                        self.retained[name] += len(saved)
                    if saved:
                        log.write(saved)
                        log.flush()
                os.fsync(log.fileno())
        except Exception as exc:
            with self.lock:
                self.cleanup_errors.append(name + ': ' + str(exc))
        finally:
            pipe.close()

    def _terminate(self, code):
        if self.job:
            self.job.terminate(code)
        else:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def cancel(self, reason='cancelled'):
        with self.lock:
            if self.finished.is_set():
                return False
            if self.reason is None:
                self.reason = reason
            self._terminate(1460 if reason == 'timeout' else 1223)
            return True

    def _watch(self):
        try:
            while self.proc.poll() is None:
                if self.timeout is not None and time.monotonic() - self.started_monotonic > self.timeout:
                    self.cancel('timeout')
                time.sleep(0.05)
            self.returncode = self.proc.wait()
            with self.lock:
                if self.reason is None:
                    self.reason = 'exited'
            if self.job:
                observed = self.job.accounting()
                self.tree_evidence.append({'phase': 'root_exited', **observed})
                if observed['active_processes']:
                    self._terminate(1223)
                deadline = time.monotonic() + 5
                while self.job.active() and time.monotonic() < deadline:
                    time.sleep(0.05)
                observed = self.job.accounting()
                self.tree_evidence.append({'phase': 'cleanup', **observed})
                self.active_at_finish = observed['active_processes']
            else:
                self._terminate(1223)
                self.active_at_finish = None
            # Reader delay is not proof that the process tree is still alive,
            # nor is it permission to publish an immutable terminal result.
            # Keep the job owned/capacity-accounted until EOF and log close.
            # A blocked disk or pipe remains visible as evidence_pending.
            with self.lock:
                self.cleanup_phase = 'output_drain_pending'
            while any(t.is_alive() for t in self.readers):
                for thread in self.readers:
                    thread.join(timeout=0.1)
            self.output_verified_complete = not self.cleanup_errors
        except Exception as exc:
            self.cleanup_errors.append('Watcher: ' + str(exc))
        finally:
            with self.lock:
                self.finished_monotonic = time.monotonic()
                if self.job:
                    try:
                        self.job.close()
                    except Exception as exc:
                        self.cleanup_errors.append('Job close: ' + str(exc))
                self.cleanup_phase = 'verified' if (
                    self.active_at_finish == 0 and self.output_verified_complete
                    and not self.cleanup_errors) else 'unverified'
                if self.on_finish:
                    try:
                        self.on_finish(self.snapshot(final=True))
                        # Positive archive commit is issued only after the
                        # result writer returned successfully. A parseable
                        # result left by a failed fsync is not a commit.
                        if self.on_commit and self.cleanup_phase == 'verified':
                            self.on_commit()
                    except Exception as exc:
                        self.cleanup_errors.append('Result record: ' + str(exc))
                        self.cleanup_phase = 'unverified'
                self.finished.set()

    def snapshot(self, max_chars=12000, final=False):
        with self.lock:
            done = final or self.finished.is_set()
            active = self.active_at_finish if done else (self.job.active() if self.job else None)
            state = 'finished' if done else ('evidence_pending' if self.cleanup_phase == 'output_drain_pending' else 'running')
            result = {'evidence_schema': 'deus-command-evidence/v2',
                      'pid': self.proc.pid, 'state': state,
                      'reason': self.reason, 'exit_code': self.returncode if done else None,
                      'elapsed_seconds': round((self.finished_monotonic or time.monotonic()) - self.started_monotonic, 3),
                      'owned_active_processes': active,
                      'tree_verified_stopped': bool(done and self.job is not None and active == 0 and not self.cleanup_errors),
                      'containment': 'Windows Job Object, kill-on-close' if self.job else 'POSIX test process group',
                      'output_cap_bytes_per_stream': LOG_LIMIT, 'cleanup_errors': list(self.cleanup_errors),
                      'cleanup_phase': self.cleanup_phase,
                      'tree_evidence': list(self.tree_evidence),
                      'output_verified_complete': self.output_verified_complete,
                      'evidence_verified_complete': bool(done and self.active_at_finish == 0
                          and self.output_verified_complete and not self.cleanup_errors)}
        # Do not hold the state lock across filesystem I/O: a concurrent
        # status read must not starve the output-draining threads.
        for name in ('stdout', 'stderr'):
            path = self.directory / (name + '_v1.log')
            raw = path.read_bytes() if path.exists() else b''
            text = raw.decode('utf-8', errors='replace')
            with self.lock:
                seen, retained = self.bytes_seen[name], self.retained[name]
            result[name] = text[:max_chars]
            result[name + '_bytes_seen'] = seen
            result[name + '_truncated'] = seen > retained or len(text) > max_chars
            result[name + '_log'] = str(path)
        return result
