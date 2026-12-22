// Fixed transport only. OAuth, owner consent, tools and Stop remain on Peer's PC.
// Shared host routes only to the independently authenticated Command Center.
const PEER = 'peer.example.com';
const SHARED = 'example.com';

function json(status, value) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {'content-type': 'application/json', 'cache-control': 'no-store'},
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol !== 'https:') return json(400, {error: 'https_required'});
    if (url.hostname === SHARED) {
      const target = new URL(request.url);
      target.protocol = 'http:';
      const headers = new Headers(request.headers);
      for (const key of ['host', 'connection', 'proxy-authorization', 'forwarded']) headers.delete(key);
      headers.set('x-forwarded-host', SHARED);
      headers.set('x-forwarded-proto', 'https');
      try {
        const response = await env.COMMAND_CENTER_GATEWAY.fetch(target.toString(), {
          method: request.method, headers, body: request.body, redirect: 'manual',
        });
        const outgoing = new Headers(response.headers);
        outgoing.set('cache-control', 'no-store');
        outgoing.set('x-deus-transport', 'command-center-vpc-1');
        return new Response(response.body, {status: response.status, statusText: response.statusText, headers: outgoing});
      } catch {
        return json(503, {error: 'command_center_gateway_unreachable', endpoint_live: false});
      }
    }
    if (url.hostname !== PEER) return json(404, {error: 'unknown_host'});
    // The VPC binding pins the actual network destination to Peer's tunnel,
    // 127.0.0.1:18790. Retain the public Host for issuer-aware local servers.
    const target = new URL(request.url);
    target.protocol = 'http:';
    const headers = new Headers(request.headers);
    for (const key of ['host', 'connection', 'proxy-authorization', 'forwarded']) headers.delete(key);
    headers.set('x-forwarded-host', PEER);
    headers.set('x-forwarded-proto', 'https');
    try {
      const response = await env.PEER_GATEWAY.fetch(target.toString(), {
        method: request.method,
        headers,
        body: request.body,
        redirect: 'manual',
      });
      const outgoing = new Headers(response.headers);
      outgoing.set('cache-control', 'no-store');
      outgoing.set('x-deus-transport', 'peer-vpc-1');
      return new Response(response.body, {status: response.status, statusText: response.statusText, headers: outgoing});
    } catch {
      return json(503, {error: 'peer_gateway_unreachable', endpoint_live: false});
    }
  },
};
