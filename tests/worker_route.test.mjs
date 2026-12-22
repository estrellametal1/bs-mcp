import assert from 'node:assert/strict';
import {test, after} from 'node:test';
import {createHash} from 'node:crypto';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {performance} from 'node:perf_hooks';
import worker from '../cloudflare/worker.mjs';

const shared = 'example.com';
const peer = 'peer.example.com';
const root = new URL('../', import.meta.url);
const oldPath = '<REPO_ROOT>';
const outcomes = [];
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function check(name, fn, options) {
  test(name, options || {}, async () => {
    const start = performance.now();
    try {
      await fn();
      outcomes.push({name, passed:true, elapsed_ms:Number((performance.now()-start).toFixed(3))});
    } catch (error) {
      outcomes.push({name, passed:false, error_type:error.constructor.name});
      throw error;
    }
  });
}

for (const [host, binding, other, transport] of [
  [shared, 'COMMAND_CENTER_GATEWAY', 'PEER_GATEWAY', 'command-center-vpc-1'],
  [peer, 'PEER_GATEWAY', 'COMMAND_CENTER_GATEWAY', 'peer-vpc-1'],
]) {
  check(`${host} uses only its fixed VPC binding and preserves method/path/query/body/auth`, async () => {
    let calls = 0;
    const env = {
      [binding]: {fetch:async (url, init) => {
        calls++;
        assert.equal(url, `http://${host}/actual/token-route?device=other-desktop&state=fixture`);
        assert.equal(init.method, 'POST');
        assert.equal(init.redirect, 'manual');
        assert.equal(await new Response(init.body).text(), 'grant_type=fixture&code_verifier=synthetic');
        assert.equal(init.headers.get('authorization'), `Bearer synthetic-${binding}`);
        assert.equal(init.headers.get('mcp-session-id'), 'fixture-session');
        assert.equal(init.headers.get('mcp-protocol-version'), '2025-11-25');
        assert.equal(init.headers.get('content-type'), 'application/x-www-form-urlencoded');
        assert.equal(init.headers.get('x-forwarded-host'), host);
        assert.equal(init.headers.get('x-forwarded-proto'), 'https');
        for (const name of ['host','connection','forwarded','proxy-authorization']) assert.equal(init.headers.has(name),false);
        assert.equal(init.headers.has('x-device-secret'), false);
        return new Response('origin-receipt', {status:207, headers:{'x-origin-fixture':binding}});
      }},
      get [other]() {throw new Error('wrong-device binding accessed');},
      DEVICE_SECRET: 'must-never-be-injected',
    };
    const response = await worker.fetch(new Request(`https://${host}/actual/token-route?device=other-desktop&state=fixture`, {
      method:'POST', body:'grant_type=fixture&code_verifier=synthetic', headers:{
        authorization:`Bearer synthetic-${binding}`, host:'attacker.example', connection:'keep-alive',
        forwarded:'host=attacker.example;proto=http', 'proxy-authorization':'must-strip',
        'x-forwarded-host':'attacker.example', 'x-forwarded-proto':'http',
        'mcp-session-id':'fixture-session','mcp-protocol-version':'2025-11-25',
        'content-type':'application/x-www-form-urlencoded',
      },
    }), env);
    assert.equal(calls,1);
    assert.equal(response.status,207);
    assert.equal(await response.text(),'origin-receipt');
    assert.equal(response.headers.get('x-origin-fixture'),binding);
    assert.equal(response.headers.get('x-deus-transport'),transport);
    assert.equal(response.headers.get('cache-control'),'no-store');
  });
}

check('simultaneous shared and Peer requests do not cross-forward bearer credentials', async () => {
  const seen = [];
  const env = Object.fromEntries([
    [shared,'COMMAND_CENTER_GATEWAY'],[peer,'PEER_GATEWAY'],
  ].map(([host,binding])=>[binding,{fetch:async(url,init)=>{
    seen.push({binding,url,authorization:init.headers.get('authorization')});
    return new Response(binding);
  }}]));
  await Promise.all([
    worker.fetch(new Request(`https://${shared}/mcp?device=peer-desktop`,{headers:{authorization:'Bearer synthetic-shared'}}),env),
    worker.fetch(new Request(`https://${peer}/mcp?device=owner-desktop`,{headers:{authorization:'Bearer synthetic-peer'}}),env),
  ]);
  assert.deepEqual(seen.map(x=>[x.binding,x.authorization]).sort(),[
    ['COMMAND_CENTER_GATEWAY','Bearer synthetic-shared'],['PEER_GATEWAY','Bearer synthetic-peer'],
  ]);
});

check('unknown, lookalike and original Owner workers.dev hosts cannot reach either binding', async () => {
  const env = new Proxy({}, {get(){throw new Error('unexpected binding access');}});
  for (const host of ['unknown.example', `evil.${shared}`, `${shared}.example`,
    `evil.${peer}`, `${peer}.example`, 'your-worker.example.workers.dev']) {
    const response = await worker.fetch(new Request(`https://${host}/mcp`),env);
    assert.equal(response.status,404);
    assert.deepEqual(await response.json(),{error:'unknown_host'});
  }
});

check('plain HTTP is rejected before any binding access', async () => {
  const env = new Proxy({}, {get(){throw new Error('unexpected binding access');}});
  for (const host of [shared,peer]) {
    const response = await worker.fetch(new Request(`http://${host}/mcp`),env);
    assert.equal(response.status,400);
    assert.deepEqual(await response.json(),{error:'https_required'});
  }
});

check('missing or failing bindings return the correct independent non-secret 503', async () => {
  for (const [host,binding,errorName] of [
    [shared,'COMMAND_CENTER_GATEWAY','command_center_gateway_unreachable'],
    [peer,'PEER_GATEWAY','peer_gateway_unreachable'],
  ]) {
    for (const env of [{},{[binding]:{fetch:async()=>{throw new Error('do-not-expose-origin-credential');}}}]) {
      const response = await worker.fetch(new Request(`https://${host}/mcp`),env);
      assert.equal(response.status,503);
      assert.deepEqual(await response.json(),{error:errorName,endpoint_live:false});
    }
  }
});

check('OAuth challenge and redirect headers remain device-specific and manual', async () => {
  for (const [host,binding] of [[shared,'COMMAND_CENTER_GATEWAY'],[peer,'PEER_GATEWAY']]) {
    const challenge = `Bearer resource_metadata="https://${host}/.well-known/oauth-protected-resource/mcp"`;
    let calls = 0;
    const env = {[binding]:{fetch:async(url,init)=>{
      calls++;
      assert.equal(init.redirect,'manual');
      return calls===1 ? new Response('unauthorized',{status:401,headers:{'www-authenticate':challenge}}) :
        new Response(null,{status:302,headers:{location:`https://${host}/actual-consent-route?state=fixture`}});
    }}};
    const denied = await worker.fetch(new Request(`https://${host}/mcp`),env);
    assert.equal(denied.status,401);
    assert.equal(denied.headers.get('www-authenticate'),challenge);
    const redirect = await worker.fetch(new Request(`https://${host}/actual-authorize-route`),env);
    assert.equal(redirect.status,302);
    assert.equal(redirect.headers.get('location'),`https://${host}/actual-consent-route?state=fixture`);
    assert.equal(calls,2);
  }
});

check('Peer proxy suffix is exactly unchanged bytes from the previous verified Worker', () => {
  const current = readFileSync(new URL('cloudflare/worker.mjs',root));
  const prior = readFileSync(oldPath);
  const marker = Buffer.from("    if (url.hostname !== PEER) return json(404, {error: 'unknown_host'});");
  assert.ok(current.indexOf(marker)>=0 && prior.indexOf(marker)>=0);
  assert.deepEqual(current.subarray(current.indexOf(marker)),prior.subarray(prior.indexOf(marker)));
}, existsSync(oldPath) ? {} : { skip: 'the previous verified Worker reference is a private artifact not included in this public repository' });

check('shared transport source closes only its owned process/job and keeps token out of argv', () => {
  const source = readFileSync(new URL('transport.py',root),'utf8');
  for (const forbidden of ['<PID>','<PID>','<TUNNEL_ID>','<TUNNEL_ID>','taskkill','Get-CimInstance']) assert.equal(source.includes(forbidden),false);
  assert.ok(source.includes('self.job.terminate(1223)'));
  assert.ok(source.includes('self.proc.wait(timeout=10)'));
  assert.ok(source.includes("env['TUNNEL_TOKEN']=token"));
  const argv = source.match(/self\.proc=subprocess\.Popen\((\[[^\n]+\])/);
  assert.ok(argv);
  assert.equal(argv[1].includes('token'),false);
  assert.ok(source.includes("replace(secret,'[REDACTED]')"));
});

after(() => {
  const current = readFileSync(new URL('cloudflare/worker.mjs',root));
  const priorAvailable = existsSync(oldPath);
  const prior = priorAvailable ? readFileSync(oldPath) : null;
  const marker = Buffer.from("    if (url.hostname !== PEER) return json(404, {error: 'unknown_host'});");
  const record = {
    recorded_utc:new Date().toISOString(),
    command:'node --test tests/worker_route.test.mjs',
    scope:'Source tests with stub VPC bindings and static owned-transport lifecycle checks; not public/Cloudflare origin/ChatGPT acceptance',
    passed:outcomes.filter(x=>x.passed).length,
    failed:outcomes.filter(x=>!x.passed).length,
    results:outcomes,
    peer_suffix_exact_bytes_unchanged:prior?current.subarray(current.indexOf(marker)).equals(prior.subarray(prior.indexOf(marker))):null,
    peer_suffix_sha256:sha(current.subarray(current.indexOf(marker))),
    worker_sha256:sha(current),prior_worker_sha256:prior?sha(prior):null,
    transport_sha256:sha(readFileSync(new URL('transport.py',root))),
    credentials:'Synthetic fixture bearer values only; no real token fetched or used',
    original_connector_touched:false,peer_computer_touched:false,
  };
  if(existsSync(new URL('evidence',root)))writeFileSync(new URL('evidence/worker_routes.json',root),JSON.stringify(record,null,2));
});
