"""BS MCP: independent authenticated MCP, control and dispatch."""
from __future__ import annotations
import argparse
import datetime as dt
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
import uuid
from urllib.parse import parse_qs, urlsplit
from dispatcher import Dispatcher
from executor import LocalExecutor, process_identity, resources
from oauth import OAuthStore, OAuthError
from broker import Broker

VERSION='1.0.0-phase-a'
PROTOCOLS=['2026-07-28','2025-11-25','2025-06-18','2025-03-26']
WORK_CLASSES={'cc_echo':'diagnostic','cc_diagnostic_wait':'diagnostic','cc_read_file':'filesystem','cc_write_file':'filesystem','cc_list_directory':'filesystem','cc_run_command':'shell','cc_browser_read':'browser'}

def utc():return dt.datetime.now(dt.timezone.utc).isoformat()
def write_json(path,value):
    path=Path(path);temp=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    with temp.open('x',encoding='utf-8') as f:json.dump(value,f,indent=2);f.flush();os.fsync(f.fileno())
    os.replace(temp,path)
def obj(properties=None,required=None):return {'type':'object','properties':properties or {},'required':required or [],'additionalProperties':False}
STR={'type':'string'}
DEVICE={'type':'string','description':'Explicit authorized device ID. Omit only for authorized automatic placement.'}
JOB={'type':'string','description':'Durable job ID returned by this connector.'}
def tool(name,description,schema,read=True):
    return {'name':name,'description':description,'inputSchema':schema,'annotations':{'readOnlyHint':read,'destructiveHint':not read,'idempotentHint':read,'openWorldHint':not read},'_meta':{'securitySchemes':[{'type':'oauth2','scopes':['deus:command']}]}}

def validate_schema(value,schema,label='arguments'):
    kind=schema.get('type')
    if kind=='object':
        if not isinstance(value,dict):raise ValueError(label+'_must_be_object')
        for key in schema.get('required',[]):
            if key not in value:raise ValueError(label+'_missing_'+key)
        props=schema.get('properties',{})
        if schema.get('additionalProperties') is False and set(value)-set(props):raise ValueError(label+'_unknown_fields')
        for key,item in value.items():
            if key in props:validate_schema(item,props[key],label+'.'+key)
    elif kind=='string':
        if not isinstance(value,str):raise ValueError(label+'_must_be_string')
        if len(value)>schema.get('maxLength',10000000) or len(value)<schema.get('minLength',0):raise ValueError(label+'_length_out_of_range')
    elif kind=='integer':
        if not isinstance(value,int) or isinstance(value,bool):raise ValueError(label+'_must_be_integer')
        if value<schema.get('minimum',-sys.maxsize) or value>schema.get('maximum',sys.maxsize):raise ValueError(label+'_out_of_range')
    elif kind=='number':
        if not isinstance(value,(int,float)) or isinstance(value,bool) or not float('-inf')<value<float('inf'):raise ValueError(label+'_must_be_finite_number')
        if value<schema.get('minimum',-sys.maxsize) or value>schema.get('maximum',sys.maxsize):raise ValueError(label+'_out_of_range')
    if 'enum' in schema and value not in schema['enum']:raise ValueError(label+'_invalid_choice')

def verify_runtime_acl(path):
    if os.name!='nt':return
    # The runtime store holds OAuth/broker state: inheritance off, only the
    # current owner and SYSTEM may hold Allow ACEs. Enumerate read-only, then
    # repair with icacls (proven forms: /remove and /grant:r take *SID args).
    # Failures raise with the exact manual repair command so new users are
    # never left with a dead-end error.
    ps=str(Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe')
    icacls=str(Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/icacls.exe')
    env=dict(os.environ)
    env['PSModulePath']=str(Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/Modules')+';'+str(Path(os.environ.get('ProgramFiles',r'C:\Program Files'))/'WindowsPowerShell/Modules')
    quoted=str(path).replace("'","''")
    manual=('Repair manually: icacls "<runtime>" /inheritance:r ; '
            'icacls "<runtime>" /remove *<extra-sid> ; '
            'icacls "<runtime>" /grant:r *<your-sid>:(OI)(CI)F *S-1-5-18:(OI)(CI)F ; '
            'then the directory must be access-protected with only owner + SYSTEM Allow ACEs.')
    enum_cmd=("$a=Get-Acl -LiteralPath '"+quoted+"';$keep=@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18');"
              "$bad=@();foreach($ace in $a.Access){if($ace.AccessControlType -eq 'Allow'){$id=$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;"
              "if($id -notin $keep){$bad+=$id}}};"
              "$p='U';if($a.AreAccessRulesProtected){$p='P'};"
              "Write-Output ($p+'|'+[Security.Principal.WindowsIdentity]::GetCurrent().User.Value+'|'+($bad -join ' '))")
    check=subprocess.run([ps,'-NoProfile','-NonInteractive','-Command',enum_cmd],
                         capture_output=True,text=True,creationflags=subprocess.CREATE_NO_WINDOW,timeout=30,env=env)
    if check.returncode:
        raise RuntimeError('Runtime ACL check failed: '+manual)
    parts=(check.stdout or '').strip().split('|')
    if len(parts)!=3:
        raise RuntimeError('Runtime ACL check returned an unexpected answer: '+manual)
    protected,owner_sid,bad=parts[0]=='P',parts[1],[s for s in parts[2].split() if s]
    if not protected:
        subprocess.run([icacls,str(path),'/inheritance:r'],capture_output=True,
                       creationflags=subprocess.CREATE_NO_WINDOW,timeout=30)
        # Inherited ACEs are gone; re-enumerate so /remove only sees real explicit ones.
        check=subprocess.run([ps,'-NoProfile','-NonInteractive','-Command',enum_cmd],
                             capture_output=True,text=True,creationflags=subprocess.CREATE_NO_WINDOW,timeout=30,env=env)
        parts=(check.stdout or '').strip().split('|')
        if len(parts)==3:
            protected,owner_sid,bad=parts[0]=='P',parts[1],[s for s in parts[2].split() if s]
    if bad:
        rc=subprocess.run([icacls,str(path),'/remove']+['*'+s for s in bad],
                          capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW,timeout=30).returncode
        if rc:
            raise RuntimeError('Runtime ACL repair could not remove extra principals (%d): '%rc+manual)
    rc=subprocess.run([icacls,str(path),'/grant:r','*%s:(OI)(CI)F'%owner_sid,'*S-1-5-18:(OI)(CI)F'],
                      capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW,timeout=30).returncode
    if rc:
        raise RuntimeError('Runtime ACL repair could not grant owner+SYSTEM (%d): '%rc+manual)
    verify_cmd=("$a=Get-Acl -LiteralPath '"+quoted+"';$keep=@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18');"
                "$ok=$a.AreAccessRulesProtected;foreach($ace in $a.Access){if($ace.AccessControlType -eq 'Allow'){"
                "$id=$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;"
                "if($id -notin $keep){$ok=$false}}};if($ok){exit 0}else{exit 3}")
    check2=subprocess.run([ps,'-NoProfile','-NonInteractive','-Command',verify_cmd],
                          capture_output=True,text=True,creationflags=subprocess.CREATE_NO_WINDOW,timeout=30,env=env)
    if check2.returncode:
        raise RuntimeError('Runtime ACL could not be restricted to the current owner and SYSTEM. '+manual)

TOOLS=[
tool('cc_status','Read this shared gateway identity, actual active/queued jobs and measured host capacity.',obj()),
tool('cc_devices','List device registration, authorization, availability, supported operations and concurrency.',obj()),
tool('cc_capabilities','Report actual per-device capabilities and unavailable work classes.',obj({'device_id':DEVICE})),
tool('cc_submit_job','Queue one authorized device operation. Returns a durable ID immediately. Queued jobs are not executing; use status/result. Research and inference are unavailable until separately configured.',obj({'device_id':DEVICE,'tool':{'type':'string','enum':list(WORK_CLASSES)},'arguments':{'type':'object'},'priority':{'type':'integer','minimum':-10,'maximum':10},'idempotency_key':{'type':'string','maxLength':128}},['tool','arguments']),False),
tool('cc_job_status','Read one job owned by your authenticated principal, including exact destination and state.',obj({'job_id':JOB},['job_id'])),
tool('cc_job_result','Read one owned durable result. Pending, failed, cancelled and completed are distinct.',obj({'job_id':JOB},['job_id'])),
tool('cc_list_jobs','List your assigned queued/running/completed/failed/cancelled/rejected jobs.',obj({'state':STR,'limit':{'type':'integer','minimum':1,'maximum':200}})),
tool('cc_cancel_job','Cancel only your owned job. A cancellation request is not a verified terminal state.',obj({'job_id':JOB},['job_id']),False),
tool('cc_stop','Persistently stop your shared jobs, or an authorized device. Scope gateway is Owner-admin only. Does not stop either independent desktop connector. Resume is owner-local.',obj({'scope':{'type':'string','enum':['actor','device','gateway']},'device_id':DEVICE,'confirmation':{'type':'string','enum':['STOP_COMMAND_CENTER']}},['scope','confirmation']),False),
tool('cc_read_file','Queue an exclusive-handle bounded file read on an authorized device.',obj({'device_id':DEVICE,'path':STR,'offset':{'type':'integer','minimum':0},'max_bytes':{'type':'integer','minimum':1,'maximum':65536}},['path'])),
tool('cc_write_file','Queue a revision-checked UTF-8 write. expected_sha256=MISSING creates only; existing data is backed up. Requires explicit device authorization.',obj({'device_id':DEVICE,'path':STR,'content':{'type':'string','maxLength':1048576},'expected_sha256':STR,'revision_note':STR,'idempotency_key':{'type':'string','maxLength':128}},['path','content','expected_sha256','revision_note']),False),
tool('cc_run_command','Queue an authorized Windows command and return immediately. Not sandboxed; actual process privilege applies. Per-device shell capacity32 is independent from128 logical scheduling slots.',obj({'device_id':DEVICE,'command':{'type':'string','maxLength':16000},'working_directory':STR,'shell':{'type':'string','enum':['powershell','cmd']},'timeout_seconds':{'type':'integer','minimum':1,'maximum':7200},'idempotency_key':{'type':'string','maxLength':128}},['command','working_directory']),False),
tool('cc_browser_read','Queue a fresh isolated Chrome page read. Returns title/text; no personal browser sessions, click/input or desktop control is implied.',obj({'device_id':DEVICE,'url':STR},['url'])),
tool('cc_project_binding','Read the verified Team/Project references and explicit binding/access gaps. Does not retrieve private ChatGPT history.',obj()),
tool('cc_peers','Discover authorized project peers. Reserved/offline identities do not imply a running GPT.',obj()),
tool('cc_peer_register','Bind a peer identity to your authenticated principal. Does not grant device access or prove autonomous GPT execution.',obj({'peer_id':STR,'kind':{'type':'string','enum':['gpt','local_agent','hermes_parent','hermes_child']},'display_name':STR,'parent_peer_id':STR,'device_id':STR},['peer_id','kind','display_name']),False),
tool('cc_message_send','Durably send a project message, consultation, correction or result to an authorized peer inbox. Delivery does not awaken a GPT. Do not include private credentials or unrelated records.',obj({'sender_peer_id':STR,'recipient_peer_id':STR,'body':{'type':'string','maxLength':65536},'thread_id':STR,'task_ref':STR,'reply_to':STR,'kind':{'type':'string','enum':['message','consultation','result','correction']},'artifact_refs':{'type':'array','items':STR}},['sender_peer_id','recipient_peer_id','body']),False),
tool('cc_inbox','Read the inbox of a peer you own. Reading does not acknowledge receipt or processing.',obj({'peer_id':STR,'after':STR,'limit':{'type':'integer','minimum':1,'maximum':200}},['peer_id'])),
tool('cc_message_ack','Record receipt, processing, response or review separately. Only the authorized receiving peer may acknowledge. Actual GPT execution is not inferred.',obj({'message_id':STR,'peer_id':STR,'stage':{'type':'string','enum':['received','processing','responded','accepted','rejected']},'note':STR},['message_id','peer_id','stage']),False),
tool('cc_message_status','Read delivery, processing and review states of an authorized project message.',obj({'message_id':STR},['message_id'])),
tool('cc_message_thread','Retrieve authorized project-scoped operational history for a thread. Private ChatGPT histories are not synchronized.',obj({'thread_id':STR},['thread_id'])),
tool('cc_message_threads','List project-scoped operational message threads visible to your authenticated principal.',obj()),
]
MESSAGE_TOOLS={'cc_project_binding','cc_peers','cc_peer_register','cc_message_send','cc_inbox','cc_message_ack','cc_message_status','cc_message_thread','cc_message_threads'}

class App:
    def __init__(self,path):
        self.config_path=Path(path).resolve();self.root=self.config_path.parent;self.config=json.loads(self.config_path.read_text('utf-8-sig'))
        self.runtime=(self.root/self.config.get('runtime_directory','runtime')).resolve();self.runtime.mkdir(parents=True,exist_ok=True)
        verify_runtime_acl(self.runtime)
        self._instance=(self.runtime/'gateway.lock').open('a+b');self._instance.seek(0);self._instance.write(b'0');self._instance.flush();self._instance.seek(0)
        if os.name=='nt':
            import msvcrt
            msvcrt.locking(self._instance.fileno(),msvcrt.LK_NBLCK,1)
        self.started=utc();self.identity=process_identity();self.exit_event=threading.Event()
        self.control_capacity=threading.BoundedSemaphore(int(self.config.get('reserved_control_slots',8)))
        self.oauth=OAuthStore(self.runtime/'oauth.sqlite3',self.config['issuer'],self.config['resource'])
        self.broker=Broker(self.runtime/'broker.sqlite3',self.config['resource'])
        self.executor=LocalExecutor(self.root,self.runtime,self.config)
        self.measured_resources=resources()
        self.config['resource_gate']=self.resource_gate
        if self.config.get('browser_enabled'):
            from browser_adapter import IsolatedBrowserReader
            self.executor.browser=IsolatedBrowserReader()
        self.dispatcher=Dispatcher(self.runtime/'jobs.sqlite3',self.config,self.execute)
        self.server=CommandCenterHTTPServer((self.config['listen_host'],int(self.config['listen_port'])),Handler,backlog=self.config.get('http_accept_backlog',256))
        self.server.daemon_threads=True;self.server.app=self
        self.transport=None
        for folder in ['control_inbox','control_results','commands','file_revisions']:(self.runtime/folder).mkdir(exist_ok=True)
        if self.config.get('transport',{}).get('enabled'):
            from transport import SharedTransport
            self.transport=SharedTransport(self.config['transport'],self.runtime);self.transport.start()
        write_json(self.runtime/'process.json',{'pid':os.getpid(),'started_utc':self.started,'executable':sys.executable,'config':str(self.config_path),'version':VERSION,'identity':self.identity,'transport':self.transport.status() if self.transport else None})
        self.dispatcher.start()
        self.control_thread=threading.Thread(target=self.control_loop,daemon=True,name='cc-owner-control');self.control_thread.start()
        self.heartbeat=threading.Thread(target=self.heartbeat_loop,daemon=True,name='cc-heartbeat');self.heartbeat.start()

    def execute(self,job,cancel):
        if job['device_id']!='owner-desktop':raise PermissionError('destination_not_locally_enrolled')
        if job['tool']=='cc_browser_read':
            if self.executor.browser is None:raise RuntimeError('browser_adapter_unavailable')
            return self.executor.browser(job,cancel)
        return self.executor(job,cancel)

    def resource_gate(self,job,device):
        if job['work_class'] not in self.config.get('resource_admission_work_classes',[]):return True
        measured=self.measured_resources
        if measured.get('available_ram_mb',999999)<self.config.get('memory_min_available_mb',2048):return 'host_memory_pressure'
        if measured.get('cpu_busy_percent',0)>=self.config.get('cpu_pause_threshold_percent',95):return 'host_cpu_pressure'
        return True

    def status(self):
        return {'service':'deus-os-command-center','display_name':self.config['name'],'version':VERSION,'started_utc':self.started,'pid':os.getpid(),'identity':self.identity,'issuer':self.config['issuer'],'mcp_resource':self.config['resource'],'dispatcher':self.dispatcher.metrics(),'resources':self.measured_resources,'reserved_control_slots':self.config.get('reserved_control_slots',8),'transport':self.transport.status() if self.transport else {'enabled':False},'desktop':{'enabled':False,'reason':'no_shared_exact_target_enrollment'},'browser':{'isolated_page_read':bool(self.executor.browser),'personal_browser_access':False},'inference':{'enabled':False,'simultaneous_sessions':0},'original_connector_modified':False}

    def heartbeat_loop(self):
        while not self.exit_event.wait(1):
            try:
                self.measured_resources={**self.measured_resources,**resources()}
                write_json(self.runtime/'heartbeat.json',{'at':utc(),'pid':os.getpid(),'started_utc':self.started,'dispatcher':self.dispatcher.metrics()})
            except Exception:pass

    def control_loop(self):
        while not self.exit_event.wait(.1):
            for file in (self.runtime/'control_inbox').glob('*.json'):
                try:
                    command=json.loads(file.read_text('utf-8-sig'));request_id=command['request_id']
                    if file.stem!=request_id:raise ValueError('request_identity_mismatch')
                    done=self.runtime/'control_results'/(request_id+'.json')
                    if done.exists():continue
                    action=command['command'];args={k:command[k] for k in ['actor_id','device_id'] if command.get(k) is not None}
                    if action=='stop':result=self.dispatcher.stop(**args)
                    elif action=='resume':result=self.dispatcher.resume(**args)
                    elif action=='grant':result=self.dispatcher.grant(command['actor_id'],command['device_id'],tools=command.get('tools'),work_classes=command.get('work_classes'))
                    elif action=='revoke':result=self.dispatcher.revoke(command['actor_id'],command['device_id'])
                    elif action=='device_online':result=self.dispatcher.set_device_online(command['device_id'],bool(command['online']))
                    elif action=='shutdown':
                        result=self.dispatcher.stop();write_json(done,{'request_id':request_id,'ok':True,'result':result,'at':utc(),'reference':command.get('reference')});threading.Thread(target=self.server.shutdown,daemon=True).start();return
                    else:raise ValueError('unsupported_owner_command')
                    write_json(done,{'request_id':request_id,'ok':True,'result':result,'at':utc(),'reference':command.get('reference')})
                except Exception as e:
                    try:write_json(self.runtime/'control_results'/(file.stem+'.json'),{'ok':False,'error':str(e)[:300],'at':utc()})
                    except Exception:pass

    def call(self,actor,name,args,session_context=None):
        definition=next((t for t in TOOLS if t['name']==name),None)
        if not definition:raise ValueError('unknown_tool')
        validate_schema(args,definition['inputSchema'])
        control=name in ('cc_status','cc_devices','cc_capabilities','cc_job_status','cc_job_result','cc_list_jobs','cc_cancel_job','cc_stop') or name.startswith('cc_message') or name in ('cc_project_binding','cc_peers','cc_peer_register','cc_inbox')
        if control and not self.control_capacity.acquire(timeout=.2):raise RuntimeError('control_capacity_temporarily_busy')
        try:return self._call(actor,name,args,session_context=session_context)
        finally:
            if control:self.control_capacity.release()

    def _call(self,actor,name,args,session_context=None):
        if name=='cc_project_binding':
            binding=self.root/'project_binding.json'
            return json.loads(binding.read_text('utf-8')) if binding.is_file() else {'binding_status':'pending','project_id':None,'chat_history_sync':False,'autonomous_gpt_execution':False}
        if name=='cc_peers':return {'peers':self.broker.peers(actor,'deus-os'),'actual_gpt_execution_asserted':False}
        if name=='cc_peer_register':return self.broker.register_peer(actor,args['peer_id'],args['kind'],args['display_name'],project_scope='deus-os',parent_peer_id=args.get('parent_peer_id'),device_id=args.get('device_id'),session_context=session_context)
        if name=='cc_message_send':return self.broker.send(actor,args['sender_peer_id'],args['recipient_peer_id'],args['body'],project_scope='deus-os',thread_id=args.get('thread_id'),task_ref=args.get('task_ref'),reply_to=args.get('reply_to'),kind=args.get('kind','message'),artifact_refs=args.get('artifact_refs'),session_context=session_context)
        if name=='cc_inbox':return self.broker.inbox(actor,args['peer_id'],'deus-os',after=args.get('after'),limit=args.get('limit',100),session_context=session_context)
        if name=='cc_message_ack':return self.broker.ack(actor,args['message_id'],args['peer_id'],args['stage'],note=args.get('note'),session_context=session_context)
        if name=='cc_message_status':return self.broker.status(actor,args['message_id'],session_context=session_context)
        if name=='cc_message_thread':return self.broker.thread(actor,args['thread_id'],'deus-os',session_context=session_context)
        if name=='cc_message_threads':return {'threads':self.broker.threads(actor,'deus-os',session_context=session_context)}
        if name=='cc_status':return self.status()
        if name=='cc_devices':return {'devices':self.dispatcher.devices(actor),'workspace_membership_grants_access':False}
        if name=='cc_capabilities':
            devices=self.dispatcher.devices(actor)
            return {'devices':[d for d in devices if not args.get('device_id') or d['device_id']==args['device_id']],'execution_requires_user_and_device_grant':True}
        if name in ('cc_job_status','cc_job_result','cc_cancel_job'):
            return {'cc_job_status':self.dispatcher.status,'cc_job_result':self.dispatcher.result,'cc_cancel_job':self.dispatcher.cancel}[name](actor,args['job_id'])
        if name=='cc_list_jobs':return {'jobs':self.dispatcher.list_jobs(actor,limit=min(200,int(args.get('limit',100))),state=args.get('state'))}
        if name=='cc_stop':
            if args.get('confirmation')!='STOP_COMMAND_CENTER':raise ValueError('confirmation_required')
            if args['scope']=='gateway':
                if actor!='owner':raise PermissionError('shared_gateway_admin_required')
                return self.dispatcher.stop()
            if args['scope']=='device':
                if not args.get('device_id'):raise ValueError('device_id_required')
                granted=[d for d in self.dispatcher.devices(actor) if d['device_id']==args['device_id'] and d.get('authorized')]
                if not granted:raise PermissionError('destination_device_not_authorized')
                if granted[0].get('metadata',{}).get('owner_actor_id')!=actor:raise PermissionError('device_owner_control_required')
                return self.dispatcher.stop(actor_id=actor,device_id=args['device_id'])
            return self.dispatcher.stop(actor_id=actor)
        if name=='cc_submit_job':
            destination=args.get('device_id');operation=args['tool'];arguments=args.get('arguments',{});priority=int(args.get('priority',0));key=args.get('idempotency_key')
        elif name in WORK_CLASSES:
            destination=args.get('device_id');operation=name;arguments={k:v for k,v in args.items() if k not in ('device_id','idempotency_key')};priority=0;key=args.get('idempotency_key')
        else:raise ValueError('unknown_tool')
        if operation not in WORK_CLASSES:raise ValueError('unsupported_work_operation')
        if not isinstance(arguments,dict):raise ValueError('arguments_must_be_object')
        definition=next((t for t in TOOLS if t['name']==operation),None)
        if definition:
            schema=dict(definition['inputSchema']);schema['properties']={k:v for k,v in schema['properties'].items() if k not in ('device_id','idempotency_key')}
        elif operation=='cc_echo':schema=obj({'text':{'type':'string','maxLength':4000}},['text'])
        elif operation=='cc_diagnostic_wait':schema=obj({'seconds':{'type':'number','minimum':0,'maximum':30},'tag':{'type':'string','maxLength':100}},['seconds'])
        else:raise ValueError('unsupported_work_operation')
        validate_schema(arguments,schema)
        if not -10<=priority<=10:raise ValueError('priority_out_of_range')
        return self.dispatcher.submit(actor,operation,arguments,device_id=destination,work_class=WORK_CLASSES[operation],priority=priority,idempotency_key=key)

    def close(self):
        self.exit_event.set()
        self.dispatcher.stop();self.executor.close();self.dispatcher.shutdown()
        if self.transport:self.transport.close()
        self.server.server_close();self._instance.close()
        write_json(self.runtime/'last_exit.json',{'pid':os.getpid(),'at':utc(),'clean_shutdown':True})

class CommandCenterHTTPServer(ThreadingHTTPServer):
    """Accept bounded bursts before handlers hand work to the separate dispatcher."""
    daemon_threads=True
    def __init__(self,address,handler,backlog=256):
        self.request_queue_size=max(16,min(1024,int(backlog)))
        super().__init__(address,handler)

class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    server_version='DeusCommandCenter/1.0'
    def log_message(self,*args):pass # OAuth codes, query strings and bearer tokens never logged.
    @property
    def app(self):return self.server.app
    def setup(self):super().setup();self.connection.settimeout(10)
    def respond(self,status,payload=None,headers=None,content_type='application/json'):
        raw=b'' if payload is None else (json.dumps(payload,ensure_ascii=False).encode('utf-8') if content_type=='application/json' else str(payload).encode('utf-8'))
        self.send_response(status);self.send_header('Content-Type',content_type);self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff')
        for k,v in (headers or {}).items():self.send_header(k,str(v))
        self.end_headers()
        if self.command!='HEAD':self.wfile.write(raw)
    def validate(self):
        origin=self.headers.get('Origin');host=self.headers.get('Host','').split(':')[0]
        if origin and origin not in self.app.config['allowed_origins']:self.respond(403,{'error':'invalid_origin'});return False
        allowed={'127.0.0.1','localhost'}
        for _src in [self.app.config.get('issuer','')]+list(self.app.config.get('allowed_origins') or []):
            try:allowed.add((urlsplit(_src).hostname or '').lower())
            except Exception:pass
        allowed.discard('')
        if host not in allowed:self.respond(403,{'error':'invalid_host'});return False
        return True
    def body(self):
        if self.headers.get('Transfer-Encoding'):raise ValueError('transfer_encoding_not_supported')
        length=int(self.headers.get('Content-Length','0'))
        if not 0<=length<=2*1024*1024:raise ValueError('body_too_large')
        raw=self.rfile.read(length)
        if len(raw)!=length:raise ValueError('incomplete_body')
        return raw
    def principal(self):
        authorization=self.headers.get('Authorization','')
        if not authorization.startswith('Bearer '):raise OAuthError('invalid_token',401,'Bearer token required')
        return self.app.oauth.authenticate(authorization[7:])
    def oauth_error(self,e):
        code=getattr(e,'error','invalid_request');status=getattr(e,'status',400)
        self.respond(status,{'error':code,'error_description':getattr(e,'message',str(e))[:300]}, {'WWW-Authenticate':'Bearer resource_metadata="'+self.app.config['issuer']+'/.well-known/oauth-protected-resource/mcp", scope="deus:command"'} if status==401 else None)
    def do_GET(self):
        if not self.validate():return
        parsed=urlsplit(self.path);path=parsed.path;query=parse_qs(parsed.query,keep_blank_values=True)
        try:
            if path in ('/health','/healthz'):
                status=self.app.status();self.respond(200,{'service':status['service'],'version':VERSION,'pid':os.getpid(),'started_utc':self.app.started,'dispatcher':status['dispatcher'],'oauth_required':True});return
            if path=='/.well-known/oauth-authorization-server':self.respond(200,self.app.oauth.metadata());return
            if path in ('/.well-known/oauth-protected-resource','/.well-known/oauth-protected-resource/mcp'):self.respond(200,self.app.oauth.protected_resource_metadata());return
            if path=='/oauth/authorize':
                pending=self.app.oauth.begin_authorization(query);code=html.escape(pending['human_code']);rid=json.dumps(pending['request_id'])
                page='<!doctype html><meta charset="utf-8"><title>BS MCP consent</title><h1>BS MCP — Brain Slayer MCP Connector</h1><p>Approve this exact request in the local Command Center owner console. Workspace membership grants no device access.</p><p>Pairing code: <strong>'+code+'</strong></p><p id="state">Waiting for local owner approval.</p><script>const id='+rid+';setInterval(async()=>{let r=await fetch("/oauth/wait?request_id="+encodeURIComponent(id));let j=await r.json();if(j.redirect_url)location.replace(j.redirect_url);else document.getElementById("state").textContent=j.status;},1000);</script>'
                self.respond(200,page,{'Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"},'text/html; charset=utf-8');return
            if path=='/oauth/wait':
                rid=query.get('request_id',[])
                if len(rid)!=1:raise ValueError('exactly_one_request_id_required')
                self.respond(200,self.app.oauth.authorization_result(rid[0]));return
            if path=='/fixtures/browser':self.respond(200,'<!doctype html><title>Command Center Browser Acceptance</title><h1>Isolated browser fixture</h1><p>No personal browser profile or desktop input.</p>',content_type='text/html; charset=utf-8');return
            if path=='/mcp':self.principal();self.respond(405,{'error':'get_stream_not_implemented'},{'Allow':'POST'});return
            self.respond(404,{'error':'not_found'})
        except OAuthError as e:self.oauth_error(e)
        except Exception as e:self.respond(400,{'error':'invalid_request','error_description':str(e)[:200]})
    def do_POST(self):
        if not self.validate():return
        path=urlsplit(self.path).path
        try:
            raw=self.body()
            if path=='/oauth/register':self.respond(201,self.app.oauth.register(json.loads(raw)));return
            if path in ('/oauth/token','/oauth/revoke'):
                form=parse_qs(raw.decode(),keep_blank_values=True);basic=self.headers.get('Authorization')
                if path=='/oauth/token':self.respond(200,self.app.oauth.token(form,basic_auth=basic));return
                self.app.oauth.revoke(form,basic_auth=basic);self.respond(200,{});return
            if path!='/mcp':self.respond(404,{'error':'not_found'});return
            principal=self.principal();message=json.loads(raw)
            if not isinstance(message,dict) or message.get('jsonrpc')!='2.0':raise ValueError('single_jsonrpc_object_required')
            request_id=message.get('id');method=message.get('method');params=message.get('params',{})
            if not isinstance(params,dict):raise ValueError('params_must_be_object')
            version=self.headers.get('MCP-Protocol-Version')
            body_meta=params.get('_meta',{})
            if isinstance(body_meta,dict) and body_meta.get('io.modelcontextprotocol/protocolVersion')=='2026-07-28' and version!='2026-07-28':
                self.respond(400,{'jsonrpc':'2.0','id':request_id,'error':{'code':-32020,'message':'HeaderMismatch'}});return
            if version and version not in PROTOCOLS:
                self.respond(400,{'jsonrpc':'2.0','id':request_id,'error':{'code':-32022,'message':'Unsupported protocol version','data':{'supported':PROTOCOLS,'requested':version}}});return
            if version=='2026-07-28':
                meta=params.get('_meta',{})
                if not isinstance(meta,dict):raise ValueError('request_metadata_must_be_object')
                if not isinstance(meta.get('io.modelcontextprotocol/clientCapabilities'),dict) or not meta.get('io.modelcontextprotocol/protocolVersion'):
                    self.respond(400,{'jsonrpc':'2.0','id':request_id,'error':{'code':-32602,'message':'Required request metadata missing'}});return
                if meta.get('io.modelcontextprotocol/protocolVersion')!=version or self.headers.get('Mcp-Method')!=method or (method=='tools/call' and self.headers.get('Mcp-Name')!=params.get('name')):
                    self.respond(400,{'jsonrpc':'2.0','id':request_id,'error':{'code':-32020,'message':'HeaderMismatch'}});return
            if request_id is None:self.respond(202);return
            if method=='initialize':
                selected=params.get('protocolVersion','2025-03-26');selected=selected if selected in PROTOCOLS and selected!='2026-07-28' else '2025-11-25'
                result={'protocolVersion':selected,'capabilities':{'tools':{'listChanged':False}},'serverInfo':{'name':'BS MCP — Brain Slayer MCP Connector','version':VERSION},'instructions':'All operations require explicit user and destination-device authorization. Long-running operations return durable job IDs; queued is not running.'}
            elif method=='server/discover':result={'supportedVersions':PROTOCOLS,'capabilities':{'tools':{'listChanged':False}},'instructions':'Use cc_devices, explicit device IDs and durable job polling.'}
            elif method=='ping':result={}
            elif method=='tools/list':
                full='deus:command' in principal.get('scope','').split()
                listed=TOOLS if full else [t for t in TOOLS if t['name'] in MESSAGE_TOOLS]
                if not full:listed=[{**t,'_meta':{'securitySchemes':[{'type':'oauth2','scopes':['deus:messages']}]}} for t in listed]
                result={'tools':listed}
            elif method=='tools/call':
                name=params.get('name');args=params.get('arguments',{})
                try:
                    if 'deus:command' not in principal.get('scope','').split() and name not in MESSAGE_TOOLS:raise PermissionError('execution_scope_required')
                    output=self.app.call(principal['actor_id'],name,args,session_context=principal);result={'content':[{'type':'text','text':json.dumps(output,ensure_ascii=False)}],'structuredContent':output if isinstance(output,dict) else {'result':output},'isError':False}
                except Exception as e:result={'content':[{'type':'text','text':json.dumps({'error':str(e)[:400],'actor_id':principal['actor_id']})}],'isError':True}
            else:self.respond(404,{'jsonrpc':'2.0','id':request_id,'error':{'code':-32601,'message':'Method not found'}});return
            if version=='2026-07-28':
                result['resultType']='complete';result.setdefault('_meta',{})['io.modelcontextprotocol/serverInfo']={'name':'BS MCP — Brain Slayer MCP Connector','version':VERSION}
            self.respond(200,{'jsonrpc':'2.0','id':request_id,'result':result})
        except OAuthError as e:self.oauth_error(e)
        except (ValueError,KeyError,TypeError) as e:self.respond(400,{'error':'invalid_request','error_description':str(e)[:200]})
        except Exception:self.respond(500,{'error':'internal_error'})
    def do_DELETE(self):
        if not self.validate():return
        try:self.principal();self.respond(405,{'error':'stateless_transport_no_sessions'},{'Allow':'POST'})
        except OAuthError as e:self.oauth_error(e)
    def do_HEAD(self):self.do_GET()

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--config',default=str(Path(__file__).with_name('config.json')));args=parser.parse_args()
    app=App(args.config)
    for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,lambda *_:threading.Thread(target=app.server.shutdown,daemon=True).start())
    try:app.server.serve_forever(poll_interval=.2)
    finally:app.close()
if __name__=='__main__':main()
