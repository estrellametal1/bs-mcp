"""Dedicated named tunnel client owned by the shared gateway, never Owner's client."""
from __future__ import annotations
import base64
import json
import os
from pathlib import Path
import subprocess
import threading
import time
from oauth import _dpapi
from vendor.owned_process import WindowsJob

class SharedTransport:
    def __init__(self,config,runtime):
        self.config=config;self.runtime=Path(runtime);self.proc=None;self.job=None;self.readers=[];self.started_at=None
    def start(self):
        executable=Path(self.config['cloudflared_path']).resolve()
        if not executable.is_file():raise RuntimeError('Dedicated tunnel executable missing')
        encrypted=self.runtime/'cloudflare-tunnel.dpapi'
        token=_dpapi(base64.b64decode(encrypted.read_bytes()),b'deus-os-command-center-tunnel-v1',decrypt=True).decode('ascii')
        data=json.loads(base64.b64decode(token))
        if data.get('a')!=self.config['account_id'] or data.get('t')!=self.config['tunnel_id']:raise RuntimeError('Dedicated tunnel credential identity mismatch')
        env=dict(os.environ)
        for name in list(env):
            if any(value in name.upper() for value in ('TOKEN','SECRET','PASSWORD','API_KEY','AUTH_KEY')):env.pop(name,None)
        env['TUNNEL_TOKEN']=token
        try:
            self.job=WindowsJob() if os.name=='nt' else None
            self.proc=subprocess.Popen([str(executable),'tunnel','--no-autoupdate','--loglevel','warn','run',self.config['tunnel_id']],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
            if self.job:self.job.assign(self.proc.pid)
            self.started_at=time.time()
            for name,pipe in [('stdout',self.proc.stdout),('stderr',self.proc.stderr)]:
                reader=threading.Thread(target=self._drain,args=(name,pipe,token),daemon=True,name='cc-tunnel-'+name);reader.start();self.readers.append(reader)
        except BaseException:
            self.close();raise
        finally:
            env.pop('TUNNEL_TOKEN',None);token=None;data=None
    def _drain(self,name,pipe,secret):
        saved=0;limit=1024*1024
        try:
            with (self.runtime/('tunnel-'+name+'.log')).open('ab') as output:
                for raw in iter(pipe.readline,b''):
                    safe=raw.decode('utf-8','replace').replace(secret,'[REDACTED]').encode('utf-8')
                    chunk=safe[:max(0,limit-saved)]
                    if chunk:output.write(chunk);output.flush();saved+=len(chunk)
        finally:pipe.close()
    def status(self):
        return {'tunnel_id':self.config['tunnel_id'],'tunnel_name':'deus-os-command-center','client_pid':self.proc.pid if self.proc else None,'client_running':bool(self.proc and self.proc.poll() is None),'started_unix':self.started_at,'edge_health_asserted':False,'dedicated_to_shared_gateway':True}
    def close(self):
        if self.proc and self.proc.poll() is None:
            if self.job:self.job.terminate(1223)
            else:self.proc.terminate()
            try:self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=5)
        if self.job:self.job.close();self.job=None
        for reader in self.readers:reader.join(timeout=2)
