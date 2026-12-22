"""Seal credential-free Phase A source and acceptance records; no deployment actions."""
from pathlib import Path
import datetime as dt
import hashlib
import json
import re
import shutil
import sqlite3
import zipfile

ROOT = Path(__file__).resolve().parent

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def load(relative):
    return json.loads((ROOT / relative).read_text('utf-8-sig'))

def write(relative, value):
    (ROOT / relative).write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')

def main():
    now = dt.datetime.now(dt.timezone.utc)
    stamp = now.strftime('%Y%m%dT%H%M%SZ')
    backup = ROOT / 'backups/documentation' / stamp
    backup.mkdir(parents=True, exist_ok=False)
    for relative in ['README.md', 'docs/PROJECT_INTEGRATION.md', 'project_binding.json']:
        destination = backup / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, destination)
        assert digest(ROOT / relative) == digest(destination)
    readme = ROOT / 'README.md'
    text = readme.read_text('utf-8')
    text = text.replace('remaining ChatGPT approval gates', 'remaining Project and Phase B gates')
    marker = 'Public health returned HTTP 200' if 'Public health returned HTTP 200' in text else 'Final live acceptance observed gateway PID'
    start = text.index(marker)
    end = text.index('\n\n## What this gateway implements', start)
    text = text[:start] + 'Final live acceptance observed gateway PID **<PID>**, started **2026-11-18T18:18:34.714332+00:00**, with owned cloudflared PID **<PID>**. The app is published/enabled with22tools and passed actual Owner ChatGPT tool use, native connector file/shell operations and Stop. Progressive lightweight execution reached128active jobs; a144-job saturation test observed128active plus16queued. These are dated observations; [CURRENT_CHECKPOINT.md](CURRENT_CHECKPOINT.md) and [VERIFICATION_RESULTS.json](VERIFICATION_RESULTS.json) identify exact receipts and pending layers.' + text[end:]
    readme.write_text(text, encoding='utf-8')
    integration = ROOT / 'docs/PROJECT_INTEGRATION.md'
    text = integration.read_text('utf-8').replace('actual GPT tool acceptance was still under verification when this document was updated.', 'Owner actual ordinary-Chat acceptance has now passed; evidence/chatgpt_live_acceptance.txt and the correlated broker audit record the original account-bound message. Peer account and Project access remain pending.')
    text = text.replace('3. Obtain an actual authenticated ChatGPT invocation and its original returned result from the new app. Record the chat/connection identity and distinguish it from a standalone MCP test client. A Project-chat invocation requires actual access to that Project.', '3. Owner actual authenticated invocation passed in ordinary Chat (conversation<CONVERSATION_ID>). Peer must independently connect, retrieve and respond to the queued message. A Project-chat invocation additionally requires access to the intended Project.')
    integration.write_text(text, encoding='utf-8')
    checkpoint = ROOT / 'CURRENT_CHECKPOINT.md'
    text = checkpoint.read_text('utf-8').replace(r'<DOMAIN>\\<USER>', r'<DOMAIN>\<USER>')
    checkpoint.write_text(text, encoding='utf-8')
    binding = load('project_binding.json')
    binding['command_center_app'] = {'id':'<APP_ID>', 'published':True, 'enabled':True, 'tool_count':22, 'owner_actual_chatgpt_connection_tested':True, 'peer_actual_chatgpt_connection_tested':False, 'actual_acceptance_chat_url':'https://chatgpt.com/c/<CONVERSATION_ID>', 'message_id':'<MESSAGE_ID>', 'note':'App installed independently from Project sharing; no private history synchronization'}
    write('project_binding.json', binding)
    summary = load('evidence/live_acceptance_summary_20261118T1825.json')
    actual = load('evidence/actual_installed_connector_receipts.json')
    public = load('evidence/final_live_readback.json')
    baseline = load('evidence/owner_preservation_baseline.json')
    final = load('evidence/owner_final_readback.json')
    protected = load('evidence/protected_source_readback.json')
    protected_final = []
    for f in protected['files']:
        path = Path(f['path'])
        protected_final.append({'path':str(path), 'sha256':digest(path), 'matches_earlier_readback':digest(path)==f['sha256']})
    assert all(x['matches_earlier_readback'] for x in protected_final)
    snapshots = sorted((ROOT/'backups/cloudflare').glob('*.json'))
    cloudflare = json.loads(snapshots[-1].read_text('utf-8'))
    with sqlite3.connect('file:'+(ROOT/'runtime/jobs.sqlite3').as_posix()+'?mode=ro', uri=True) as db:
        db.row_factory = sqlite3.Row
        jobs = [dict(x) for x in db.execute('select * from cc_jobs where job_id in (?,?,?,?)', ('bfaf721b2a82467795af6d8e83d58623','1b5e6d2461954a3b87db7a7f43596bdc','c8a222d3e55b4e388af7ac86cd12e329','649d51f2c83e439cb088f32a7f3a7185'))]
        nonterminal = [dict(x) for x in db.execute("select job_id,state from cc_jobs where state in ('queued','running')")]
    assert not nonterminal
    assert len(jobs)==4 and all(x['state'] in ['completed','cancelled'] for x in jobs)
    write('evidence/actual_installed_jobs_readback.json', {'utc':now.isoformat(),'source':'read-only original durable job IDs after actual installed app tool calls','jobs':jobs})
    results = {'recorded_utc':now.isoformat(), 'installed_version':'1.0.0-phase-a', 'permanent_mcp_url':'https://example.com/mcp', 'phase_a_core_status':'installed_public_oauth_actual_chatgpt_and_tool_acceptance_passed', 'overall_distributed_ecosystem_status':'partial_Project_sharing_Peer_remote_executor_Hermes_and_native_desktop_pending', 'process':load('runtime/process.json'), 'startup':{'task':'DEUS_OS_COMMAND_CENTER','single_interactive_logon_trigger':True,'recurring_scheduler':False,'definition':'evidence/installed_task.xml'}, 'source_tests':{'python':{'passed':90,'failed':0,'receipt':'evidence/final_unit_results.txt'},'worker':{'passed':9,'failed':0,'receipt':'evidence/final_worker_results.txt'}}, 'live_public_fixture_acceptance':summary, 'actual_account_acceptance':{'owner':True,'peer':False,'ordinary_chat':True,'work_mode_used':False,'paid_api_used':False,'published_app':binding['command_center_app'],'broker_oauth_correlation_receipt':'evidence/final_live_readback.json','ui_receipt':'evidence/chatgpt_live_acceptance.txt','native_connector_receipts':'evidence/actual_installed_connector_receipts.json','actual_file_write_read':True,'actual_shell_exit_0_and_tree_0':True,'actual_running_diagnostic_stop_cancelled':True,'owner_local_test_stop_released':True,'actual_jobs_receipt':'evidence/actual_installed_jobs_readback.json'}, 'public_final':public['public'], 'hostname_validated_tls':public['tls'], 'cloudflare_snapshot':str(snapshots[-1].relative_to(ROOT)), 'cloudflare_tunnels':cloudflare['tunnels'], 'independent_connectors':{'owner_final_authenticated':final,'owner_same_process_start_schema_command_cap':True,'owner_operated_while_shared_stopped':True,'peer_route_source_unchanged':True,'peer_public_discovery_status':503,'peer_public_error':'peer_gateway_unreachable','peer_host_contacted':False}, 'protected_file_hashes':protected_final,'final_active_jobs':nonterminal,'permissions':{'peer_shared_device':'offline_unenrolled_capacity0','peer_temporary_diagnostic_grant_revoked':True,'device_grants_not_inherited_from_workspace':True,'private_project_history_or_memory_copied':False}, 'project_binding':binding, 'limits':['Native desktop exact-target enrollment unavailable; isolated Chrome page title/text reading only.','Peer own OAuth account, shared Project access and physical executor remain pending.','Remote executor enrollment transport is a Phase B implementation contract, not a live remote route.','Existing Hermes/local workers not enrolled; messages-only client and causal routing are staged/tested with local-agent fixtures.','Research/inference adapters disabled; no GPU/inference load scheduled.','128 observed active lightweight diagnostic waits do not establish128 heavyweight sessions.','512-request stress had10pre-HTTP errors; unresolved, preserved, not a clean512pass.','Privileged owner shell is not a credential sandbox.'], 'historical_failures_retained':True, 'rollback':'docs/ROLLBACK.md'}
    results['limits'].extend(['Shared native-desktop adapter is not implemented; exact-target enrollment and adapter acceptance are future work.','No separate coding executor route; coding commands currently use shell class.','OAuth enrollment has finite client/pending caps but no rate limiter or expired-row cleanup; no denial-of-service-hardening claim.'])
    write('VERIFICATION_RESULTS.json', results)
    allow = [ROOT/'README.md',ROOT/'CURRENT_CHECKPOINT.md',ROOT/'PEER_PHASE_B_CODEX_PROMPT.md',ROOT/'VERIFICATION_RESULTS.json',ROOT/'config.json',ROOT/'project_binding.json']
    allow += list(ROOT.glob('*.py'))
    allow += [ROOT/'install.ps1']
    allow += list((ROOT/'docs').glob('*.md'))
    allow += list((ROOT/'tests').glob('test_*.py')) + [ROOT/'tests/live_acceptance.py',ROOT/'tests/worker_route.test.mjs']
    allow += list((ROOT/'vendor').glob('*.py'))
    allow += [ROOT/'cloudflare/worker.mjs',ROOT/'cloudflare/wrangler.json',ROOT/'cloudflare/resources.json',ROOT/'cloudflare/manage.mjs']
    allow = sorted(set(allow))
    # Patterns inspect values without printing candidate credential material.
    patterns=[re.compile(rb'\beyJ[A-Za-z0-9_-]{18,}\.[A-Za-z0-9_-]{18,}\.[A-Za-z0-9_-]{18,}\b'), re.compile(rb'\bsk-proj-[A-Za-z0-9_-]{30,}'),re.compile(rb'Bearer [A-Za-z0-9_-]{40,}')]
    suspicious=[]
    for path in allow:
        data=path.read_bytes()
        if any(pattern.search(data) for pattern in patterns):suspicious.append(str(path.relative_to(ROOT)))
    if suspicious:raise RuntimeError('Credential-pattern review required in '+','.join(suspicious))
    manifest={'version':'1.0.0-phase-a','recorded_utc':now.isoformat(),'files':[{'path':x.relative_to(ROOT).as_posix(),'sha256':digest(x),'bytes':x.stat().st_size} for x in allow],'exclusions':['runtime/**','backups/**','private operational databases','DPAPI files','logs','credential-bearing enrollment state'],'credential_pattern_scan':{'candidate_files':suspicious,'patterns_only_not_a_proof_of_all_possible_secrets':True}}
    write('SOURCE_MANIFEST.json',manifest)
    release_dir=ROOT/'releases';release_dir.mkdir(exist_ok=True)
    archive=release_dir/('deus-command-center-1.0.0-phase-a-'+stamp+'-source.zip')
    with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
        for path in allow+[ROOT/'SOURCE_MANIFEST.json']:z.write(path,path.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        assert not any(n.startswith(('runtime/','backups/')) or n.endswith(('.dpapi','.sqlite3','.log')) for n in z.namelist())
        for entry in manifest['files']:assert hashlib.sha256(z.read(entry['path'])).hexdigest()==entry['sha256']
    receipt={'recorded_utc':now.isoformat(),'version':'1.0.0-phase-a','source_archive':archive.relative_to(ROOT).as_posix(),'archive_sha256':digest(archive),'archive_bytes':archive.stat().st_size,'source_manifest_sha256':digest(ROOT/'SOURCE_MANIFEST.json'),'verification_results_sha256':digest(ROOT/'VERIFICATION_RESULTS.json'),'source_file_count':len(allow),'archive_readback_verified':True,'credential_runtime_excluded':True,'suspicious_credential_patterns':False}
    write('RELEASE_RECEIPT.json',receipt)
    print(json.dumps(receipt,indent=2))

if __name__=='__main__':main()
