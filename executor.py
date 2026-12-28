"""Isolated Owner executor. Never uses another connector's bearer tokens/state."""
from __future__ import annotations
import base64
import contextlib
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import time
from vendor.owned_process import OwnedProcess, process_identity

class ExecutionError(Exception):
    pass

_cpu_lock=threading.Lock()
_cpu_previous=None

# Explicit allowlist of minimal OS environment variables passed to shell jobs.
# Host, gateway and agent environment variables are never inherited by default.
_WINDOWS_SHELL_ENV=frozenset((
    'COMSPEC',
    'NUMBER_OF_PROCESSORS',
    'OS',
    'PATH',
    'PATHEXT',
    'PROCESSOR_ARCHITECTURE',
    'SYSTEMDRIVE',
    'SYSTEMROOT',
    'TEMP',
    'TMP',
    'WINDIR',
))
_POSIX_SHELL_ENV=frozenset(('HOME','LANG','LC_ALL','PATH','TERM','TMPDIR'))

def _shell_env(source=None):
    raw=os.environ if source is None else source
    if os.name=='nt':
        return {k:v for k,v in raw.items() if k.upper() in _WINDOWS_SHELL_ENV}
    return {k:v for k,v in raw.items() if k in _POSIX_SHELL_ENV}

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

@contextlib.contextmanager
def exclusive_file(path, write=False, create=False):
    # Derived from the installed verified control_ops exclusive-handle contract.
    if os.name == 'nt':
        import msvcrt
        from ctypes import wintypes as w
        k=ctypes.WinDLL('kernel32',use_last_error=True)
        k.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,ctypes.c_void_p,w.DWORD,w.DWORD,w.HANDLE]
        k.CreateFileW.restype=w.HANDLE
        k.CloseHandle.argtypes=[w.HANDLE]
        h=k.CreateFileW(str(path),0x80000000|(0x40000000 if write else 0),0,None,1 if create else 3,0x80,None)
        if h==ctypes.c_void_p(-1).value: raise ctypes.WinError(ctypes.get_last_error())
        try: fd=msvcrt.open_osfhandle(h,(os.O_RDWR if write else os.O_RDONLY)|os.O_BINARY)
        except BaseException: k.CloseHandle(h);raise
        with os.fdopen(fd,'r+b' if write else 'rb') as stream: yield stream
    else:
        import fcntl
        fd=os.open(path,(os.O_RDWR if write else os.O_RDONLY)|(os.O_CREAT|os.O_EXCL if create else 0),0o600)
        with os.fdopen(fd,'r+b' if write else 'rb') as stream:
            fcntl.flock(stream,fcntl.LOCK_EX);yield stream

class MemoryStatus(ctypes.Structure):
    _fields_=[('length',ctypes.c_ulong),('load',ctypes.c_ulong),('total_physical',ctypes.c_ulonglong),('available_physical',ctypes.c_ulonglong),('total_page',ctypes.c_ulonglong),('available_page',ctypes.c_ulonglong),('total_virtual',ctypes.c_ulonglong),('available_virtual',ctypes.c_ulonglong),('available_extended',ctypes.c_ulonglong)]

def resources():
    global _cpu_previous
    result={'logical_cpus':os.cpu_count(),'gpu_inference_sessions':0,'gpu_work_scheduled':False}
    if os.name=='nt':
        s=MemoryStatus();s.length=ctypes.sizeof(s)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)):
            result.update(memory_load_percent=s.load,total_ram_mb=s.total_physical//1048576,available_ram_mb=s.available_physical//1048576)
        idle,kernel,user=ctypes.c_ulonglong(),ctypes.c_ulonglong(),ctypes.c_ulonglong()
        if ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle),ctypes.byref(kernel),ctypes.byref(user)):
            with _cpu_lock:
                current=(idle.value,kernel.value+user.value,time.monotonic())
                if _cpu_previous and current[2]-_cpu_previous[2]>=.1:
                    delta=current[1]-_cpu_previous[1]
                    if delta>0:result['cpu_busy_percent']=round(100*(1-(current[0]-_cpu_previous[0])/delta),2)
                    _cpu_previous=current
                elif _cpu_previous is None:_cpu_previous=current
    return result

class LocalExecutor:
    def __init__(self,root,runtime,config):
        self.root=Path(root).resolve();self.runtime=Path(runtime).resolve();self.config=config
        self.processes={};self.lock=threading.RLock();self.browser=None

    def _path(self,value):
        p=Path(str(value))
        if not p.is_absolute(): raise ExecutionError('absolute_path_required')
        resolved=p.resolve()
        # The shared file API cannot read its OAuth database or other connectors'
        # credentials. Shell is explicitly owner-authorized and is not a sandbox.
        protected=[self.runtime,self.root,Path.home()/'.cloudflared',Path(os.environ.get('APPDATA',''))/'xdg.config'/'.wrangler']
        if any(resolved==x.resolve() or x.resolve() in resolved.parents for x in protected):
            raise ExecutionError('protected_control_or_credential_path')
        for ancestor in [p,*p.parents]:
            if ancestor.exists() and (ancestor.is_symlink() or (getattr(ancestor.lstat(),'st_file_attributes',0)&0x400)):
                raise ExecutionError('reparse_path_not_allowed')
        return resolved

    def __call__(self,job,cancel):
        if job['device_id']!='owner-desktop': raise ExecutionError('destination_not_locally_enrolled')
        tool=job['tool'];args=job.get('arguments') or {}
        result={'device_id':job['device_id'],'actor_id':job['actor_id'],'tool':tool,'gateway_pid':os.getpid()}
        if cancel.is_set(): raise ExecutionError('cancelled_before_execution')
        if tool=='cc_echo': result['text']=str(args.get('text',''))[:4000]
        elif tool=='cc_diagnostic_wait':
            seconds=float(args.get('seconds',0))
            if not 0<=seconds<=30: raise ExecutionError('diagnostic_wait_out_of_range')
            start=time.monotonic();cancelled=cancel.wait(seconds)
            result.update(elapsed_seconds=time.monotonic()-start,cancelled=cancelled,kind='lightweight_wait_no_inference',tag=str(args.get('tag',''))[:100])
        elif tool=='cc_list_directory':
            path=self._path(args['path']);limit=min(200,max(1,int(args.get('limit',100))));offset=max(0,int(args.get('offset',0)))
            values=sorted(path.iterdir(),key=lambda x:x.name.casefold())
            result.update(path=str(path),entries=[{'name':p.name,'is_directory':p.is_dir(),'is_link':p.is_symlink(),'bytes':None if p.is_dir() else p.stat().st_size} for p in values[offset:offset+limit]],offset=offset,next_offset=offset+limit if len(values)>offset+limit else None)
        elif tool=='cc_read_file':
            path=self._path(args['path']);offset=max(0,int(args.get('offset',0)));maximum=min(65536,max(1,int(args.get('max_bytes',32768))))
            with exclusive_file(path) as stream:
                raw=stream.read(64*1024*1024+1)
            if len(raw)>64*1024*1024: raise ExecutionError('file_exceeds_64mib')
            chunk=raw[offset:offset+maximum]
            result.update(path=str(path),file_bytes=len(raw),sha256=digest(raw),offset=offset,returned_bytes=len(chunk),next_offset=offset+len(chunk) if offset+len(chunk)<len(raw) else None)
            try:result['text']=chunk.decode('utf-8')
            except UnicodeDecodeError:result['base64']=base64.b64encode(chunk).decode()
        elif tool=='cc_write_file':
            path=self._path(args['path']);content=str(args['content']).encode('utf-8');expected=str(args['expected_sha256'])
            if len(content)>1024*1024: raise ExecutionError('write_exceeds_1mib')
            if not str(args.get('revision_note','')).strip(): raise ExecutionError('revision_note_required')
            with exclusive_file(path,write=True,create=expected=='MISSING') as stream:
                original=stream.read(64*1024*1024+1)
                if expected!='MISSING' and digest(original).lower()!=expected.lower():raise ExecutionError('revision_conflict')
                if len(original)>64*1024*1024:raise ExecutionError('existing_file_exceeds_64mib')
                backup=None
                if expected!='MISSING':
                    directory=self.runtime/'file_revisions';directory.mkdir(exist_ok=True)
                    backup=directory/(job['job_id']+'.before')
                    with backup.open('xb') as f:f.write(original);f.flush();os.fsync(f.fileno())
                stream.seek(0);stream.write(content);stream.truncate();stream.flush();os.fsync(stream.fileno())
            result.update(path=str(path),bytes=len(content),sha256=digest(content),previous_sha256=digest(original) if expected!='MISSING' else None,backup_id=job['job_id'] if backup else None)
        elif tool=='cc_run_command':
            command=str(args['command']);cwd=self._path(args['working_directory']);timeout=min(7200,max(1,int(args.get('timeout_seconds',300))))
            if not cwd.is_dir():raise ExecutionError('working_directory_missing')
            if not 0<len(command)<=16000:raise ExecutionError('invalid_command_length')
            shell=args.get('shell','powershell')
            if shell=='powershell':argv=[str(Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe'),'-NoProfile','-NonInteractive','-Command',command]
            elif shell=='cmd':argv=[str(Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/cmd.exe'),'/d','/s','/c',command]
            else:raise ExecutionError('unsupported_shell')
            directory=self.runtime/'commands'/job['job_id'];directory.mkdir(parents=True,exist_ok=False)
            env=_shell_env()
            proc=OwnedProcess(argv,str(cwd),directory,timeout,env=env)
            with self.lock:self.processes[job['job_id']]=proc
            try:
                while not proc.finished.wait(0.03):
                    if cancel.is_set():proc.cancel('cancelled')
                result.update(proc.snapshot(),privilege=process_identity())
                if result.get('reason') in ('cancelled','gateway_shutdown') and result.get('evidence_verified_complete'):result['cancelled']=True
                elif not result.get('evidence_verified_complete'):result.update(failed=True,error='command_cleanup_or_output_evidence_unverified')
                elif result.get('reason')=='timeout':result.update(failed=True,error='command_timeout')
                elif result.get('exit_code')!=0:result.update(failed=True,error='command_exit_nonzero:'+str(result.get('exit_code')))
            finally:
                with self.lock:self.processes.pop(job['job_id'],None)
        elif tool=='cc_browser_open' and self.browser is not None:
            result.update(self.browser(job,cancel))
        else: raise ExecutionError('unsupported_or_unenrolled_capability')
        return result

    def close(self):
        with self.lock:procs=list(self.processes.values())
        for p in procs:p.cancel('gateway_shutdown')
        for p in procs:p.finished.wait(10)
        if self.browser is not None and hasattr(self.browser,'close'):self.browser.close()
