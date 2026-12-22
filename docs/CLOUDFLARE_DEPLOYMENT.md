# Cloudflare deployment record

This document records the installed transport configuration. The final live process, OAuth, workload and ChatGPT acceptance state is owned by `CURRENT_CHECKPOINT.md` and `VERIFICATION_RESULTS.json`; deployment alone does not establish those gates.

## Exact resources

| Item | Verified configuration |
|---|---|
| Account | `<ACCOUNT_ID>` — the owner's Cloudflare account |
| Zone | `example.com`, ID `<ZONE_ID>` |
| Shared permanent MCP | `https://example.com/mcp` |
| Shared OAuth issuer/resource | `https://example.com` / `https://example.com/mcp` |
| Existing transport Worker | `deus-mcp-permanent-hosts` |
| Previous Worker version | `<WORKER_VERSION>` — shared hostname explicitly unavailable |
| Phase A deployed Worker version | `<WORKER_VERSION>` |
| Shared binding | `COMMAND_CENTER_GATEWAY` |
| Shared VPC service | `deus-os-command-center-gateway`, ID `<VPC_SERVICE_ID>` |
| Shared VPC destination | HTTP `127.0.0.1:18791`, HTTPS port unset |
| Dedicated shared tunnel | `deus-os-command-center`, ID `<TUNNEL_ID>` |
| Existing Peer binding | `PEER_GATEWAY`, service `<PEER_VPC_SERVICE_ID>` |
| Existing Peer destination | Tunnel `<TUNNEL_ID>`, HTTP `127.0.0.1:18790` |
| Preserved independent Owner MCP | `https://your-worker.example.workers.dev/mcp` |
| Preserved independent Peer MCP | `https://peer.example.com/mcp` |

The existing custom domains and managed TLS remain on the same Worker. Both are proxied Worker DNS records. No replacement domain, additional public origin hostname or subscription upgrade is required. Worker `workers_dev`, preview URLs and observability are disabled in `cloudflare/wrangler.json`.

## Routing and independent lifecycle

```text
example.com
  -> existing deus-mcp-permanent-hosts Worker
  -> COMMAND_CENTER_GATEWAY VPC service
  -> dedicated deus-os-command-center tunnel
  -> 127.0.0.1:18791 on Owner's PC
  -> independent shared OAuth + dispatcher + broker

peer.example.com
  -> same existing transport Worker
  -> preserved PEER_GATEWAY VPC service
  -> existing peer-deus-mcp tunnel
  -> 127.0.0.1:18790 on Peer's PC
```

The shared gateway owns its own cloudflared child and Windows Job Object through `transport.py`. It does not depend on Owner's original connector/tunnel process to stay online. This third-purpose tunnel is necessary for independent lifecycle: stopping Owner's original gateway must not terminate the shared transport, and stopping the shared gateway must not terminate either independent desktop connector. The existing Worker is reused; neither existing desktop tunnel was replaced or duplicated.

The shared process starts from the single `DEUS_OS_COMMAND_CENTER` same-user interactive logon task. The dedicated child uses the existing official cloudflared executable configured in `config.json`, but owns a different process, token and tunnel. A shared gateway shutdown terminates only its owned child/job. No separate recurring transport scheduler or general process-name termination was introduced.

The shared credential is current-user DPAPI ciphertext in `runtime/cloudflare-tunnel.dpapi` under the private runtime ACL. It is decrypted only for the dedicated child's environment; no raw credential is placed in argv, source or deployment reports. Existing encrypted Wrangler authentication is used by maintenance tooling, with token retrieval captured in memory. Do not run `manage.mjs provision` as a routine status check: it is an enrollment operation and preserves/refuses an existing credential.

## Preserved Peer route

Only the shared-host branch was added to `cloudflare/worker.mjs`. From the Peer hostname guard through EOF, the Peer proxy suffix is byte-for-byte identical to the prior verified Worker source (the private reference copy is not part of this public repository).

Unchanged suffix SHA-256:

`15b3c717bf90a0cd00d2c80b922204f134a99b8ad410356a678a691fceb89d83`

Route tests in `tests/worker_route.test.mjs` passed 9/9. They verify fixed host-to-binding separation, request/response/header preservation, no cross-binding synthetic bearer forwarding, correct 404/400/503 responses and unchanged Peer source. `evidence/worker_routes.json` records the tested hashes. These are source/stub checks; they do not assert Peer's machine is online or that either user's ChatGPT connection passed.

## Original records and dated live evidence

- `backups/cloudflare/2026-11-18T17-44-36-501Z.json`: account resource/domain/deployment snapshot before shared provisioning.
- `backups/cloudflare/2026-11-18T17-44-36-501Z.worker-multipart.txt`: original Worker source/metadata response. This is an archival multipart API response, not a ready-to-deploy `.mjs` file.
- `cloudflare/resources.json`: exact dedicated shared tunnel/VPC mapping and credential-storage method, recorded at `2026-11-18T17:47:02.720Z`.
- `evidence/first_public_deployment.json`: first HTTPS readback at `2026-11-18T17:51:30.781029+00:00`; shared `/health` and authorization metadata returned 200 with `command-center-vpc-1`, unauthenticated `/mcp` returned 401. This first receipt predates later broker/scope changes and is not a current tool-catalog record.
- `evidence/shared_independent_shutdown.json`: recorded shared listener shutdown and clean exit during the later acceptance run. Final preservation and reactivation state belong to the current checkpoint.
- `evidence/protected_source_readback.json`: original gateway/source and prior Worker hashes retained without edits.

Keep failed attempts, transient DNS/TLS behavior, early load failures and superseded live receipts. Later passing evidence supersedes their acceptance status; it does not erase them.

## Controlled deployment and readback

Use the existing isolated Wrangler 4.164.0 client at:

```text
<REPO_ROOT>/node_modules/wrangler/bin/wrangler.js
```

The deployment definition is this project's `cloudflare/wrangler.json`. Before any future update, capture `node cloudflare/manage.mjs snapshot`, verify expected account/tunnel/service/Worker identities and preserve the prior source/configuration. Snapshot mode is read-only with respect to Cloudflare but writes a new local backup. Never substitute a different account, bind to an original desktop tunnel, reset the shared credential, or recreate existing resources to force a retry.

After an authorized deployment, verify the active version, both custom domains and exact VPC mappings, hostname-validated TLS, shared public health, OAuth metadata and real authenticated MCP behavior. Verify Owner's original connector through its authenticated status/echo path. Preserve the observed Peer endpoint behavior without controlling his machine. Restore a stopped shared gateway only through its own task and owner controls.

See `ROLLBACK.md` for the specific shared-only shutdown and prior Worker restoration procedure. No deployment, restart or load test was performed while authoring this document.
