// Uses the existing encrypted official Wrangler login. Never prints raw tokens.
import {spawnSync} from 'node:child_process';
import {writeFileSync,readFileSync,mkdirSync,existsSync} from 'node:fs';
import path from 'node:path';
const root=path.resolve(import.meta.dirname,'..');
const cli='<REPO_ROOT>/node_modules/wrangler/bin/wrangler.js';
const authProcess=spawnSync(process.execPath,[cli,'auth','token','--json'],{encoding:'utf8',windowsHide:true,env:{...process.env,WRANGLER_SEND_METRICS:'false',WRANGLER_LOG_SANITIZE:'true'}});
if(authProcess.status!==0)throw new Error('Existing encrypted Cloudflare login unavailable');
const auth=JSON.parse(authProcess.stdout);authProcess.stdout='';
const account='<ACCOUNT_ID>';
async function api(resource,method='GET',body){
 const response=await fetch('https://api.cloudflare.com/client/v4'+resource,{method,headers:{authorization:'Bearer '+auth.token,...(body?{'content-type':'application/json'}:{})},body:body?JSON.stringify(body):undefined});
 const data=await response.json();
 if(!response.ok||!data.success)throw new Error('Cloudflare API failed '+resource+' status '+response.status+' codes '+JSON.stringify(data.errors?.map(e=>e.code)));
 return data.result;
}
const mode=process.argv[2]||'snapshot';
if(mode==='snapshot'){
 const [tunnels,services,domains,deployments,settings]=await Promise.all([
  api(`/accounts/${account}/cfd_tunnel?is_deleted=false`),api(`/accounts/${account}/connectivity/directory/services`),api(`/accounts/${account}/workers/domains`),api(`/accounts/${account}/workers/scripts/deus-mcp-permanent-hosts/deployments`),api(`/accounts/${account}/workers/scripts/deus-mcp-permanent-hosts/settings`)
 ]);
 const result={at:new Date().toISOString(),tunnels:tunnels.map(t=>({id:t.id,name:t.name,status:t.status,connections:t.connections?.length})),services,domains,deployments,settings:{bindings:settings.bindings?.filter(b=>b.type==='vpc_service'),observability:settings.observability}};
 const stamp=new Date().toISOString().replace(/[:.]/g,'-');
 mkdirSync(path.join(root,'backups/cloudflare'),{recursive:true});
 writeFileSync(path.join(root,'backups/cloudflare',stamp+'.json'),JSON.stringify(result,null,2));
 const source=await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/deus-mcp-permanent-hosts`,{headers:{authorization:'Bearer '+auth.token}});
 if(!source.ok)throw new Error('Live Worker source read failed');
 writeFileSync(path.join(root,'backups/cloudflare',stamp+'.worker-multipart.txt'),await source.text());
 console.log(JSON.stringify(result,null,2));
}else if(mode==='provision'){
 const tunnels=await api(`/accounts/${account}/cfd_tunnel?is_deleted=false`);
 let tunnel=tunnels.find(t=>t.name==='deus-os-command-center');
 if(!tunnel)tunnel=await api(`/accounts/${account}/cfd_tunnel`,'POST',{name:'deus-os-command-center',config_src:'cloudflare'});
 const allServices=await api(`/accounts/${account}/connectivity/directory/services`);
 const list=Array.isArray(allServices)?allServices:allServices.services;
 if(!Array.isArray(list))throw new Error('Unexpected VPC service list');
 let service=list.find(s=>s.name==='deus-os-command-center-gateway');
 if(!service)service=await api(`/accounts/${account}/connectivity/directory/services`,'POST',{name:'deus-os-command-center-gateway',type:'http',http_port:18791,host:{ipv4:'127.0.0.1',network:{tunnel_id:tunnel.id}}});
 if(service.host?.network?.tunnel_id!==tunnel.id||service.host?.ipv4!=='127.0.0.1'||service.http_port!==18791)throw new Error('Existing shared service differs from authorized mapping');
 const token=await api(`/accounts/${account}/cfd_tunnel/${tunnel.id}/token`);
 const identity=JSON.parse(Buffer.from(token,'base64').toString('utf8'));
 if(identity.a!==account||identity.t!==tunnel.id)throw new Error('Shared tunnel credential identity mismatch');
 const runtime=path.join(root,'runtime');
 const encrypted=path.join(runtime,'cloudflare-tunnel.dpapi');
 if(existsSync(encrypted))throw new Error('Existing encrypted shared enrollment preserved; inspect before re-enrolling');
 const code="import sys,base64;from pathlib import Path;from oauth import _dpapi;raw=sys.stdin.buffer.read();Path(sys.argv[1]).write_bytes(base64.b64encode(_dpapi(raw,b'deus-os-command-center-tunnel-v1')))";
 const store=spawnSync('<USER_HOME>/AppData/Local/Programs/Python/Python313/python.exe',['-c',code,encrypted],{cwd:root,input:token,encoding:'utf8',windowsHide:true});
 if(store.status!==0)throw new Error('Same-user DPAPI enrollment failed');
 const result={at:new Date().toISOString(),account_id:account,tunnel_id:tunnel.id,tunnel_name:tunnel.name,service_id:service.service_id,service,credential_storage:'runtime/cloudflare-tunnel.dpapi (Windows current-user encrypted; restricted directory ACL)',credential_printed:false};
 writeFileSync(path.join(root,'cloudflare/resources.json'),JSON.stringify(result,null,2));
 console.log(JSON.stringify(result,null,2));
}else throw new Error('Unsupported maintenance mode');
auth.token='';
