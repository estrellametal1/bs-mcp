# BS MCP — Brain Slayer MCP Connector

Formerly Deus OS Command Center. Same architecture, owner-consented OAuth, local-first.

The Deus Command Center MCP Connector is a local-first Model Context Protocol (MCP) gateway for a
personal command center: an owner-consented OAuth endpoint in front of a durable job dispatcher, a
peer message broker, and an isolated local executor, with optional Cloudflare Tunnel exposure that
is disabled by default and keeps every store on the owner's machine.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Estrella Metal Productions.

## What is in this repository

| Path | Purpose |
|---|---|
| `gateway.py` | Local HTTP/MCP server: routing, OAuth wiring, dispatcher/broker lifecycle, transport ownership |
| `oauth.py` | OAuth provider: dynamic client registration, PKCE, local consent, tokens, DPAPI-protected pending state |
| `broker.py` | Peer identity bindings, inboxes, threads and receipts (peer messages are never executed) |
| `dispatcher.py` | Durable queued dispatch with per-device grants, work-class limits and fair scheduling |
| `executor.py` | Isolated filesystem/shell execution inside owned process trees with verified cleanup |
| `browser_adapter.py` | Optional isolated browser page reader (lazy `playwright` import; not needed for the tests) |
| `transport.py` | Optional owned `cloudflared` child lifecycle (Job-Object contained, token redaction) |
| `owner_console.py` | Local owner consent and administration CLI (no public approval endpoint) |
| `peer_client.py` | Explicit local peer enrollment and messaging client |
| `install.ps1` | Windows same-user scheduled-task installer (review before use) |
| `seal_release.py` | Historical release-sealing helper (references internal records excluded from this baseline) |
| `vendor/owned_process.py` | Owned Windows Job Object process helpers |
| `cloudflare/` | Fixed-hostname transport Worker, Wrangler configuration, resource record, maintenance tooling |
| `tests/` | Python unit/acceptance suite (`test_*.py`) plus an optional Node Worker-route test |
| `docs/` | Architecture, dispatcher, OAuth, Cloudflare, device-authorization, peer-enrollment and rollback records |

**Placeholder convention.** Angle-bracket values such as `<REPO_ROOT>`, `<USER_HOME>`,
`<ACCOUNT_ID>`, `<ZONE_ID>`, `<TUNNEL_ID>`, `<VPC_SERVICE_ID>`, `<WORKER_VERSION>`, `<PID>` and
`<IP>`, the literal `REPLACE_ME`, and hosts like `example.com`, `peer.example.com` and
`your-worker.example.workers.dev` are sanitized placeholders for deployment-specific values that
were removed when this public baseline was cut. Account-platform identifiers (application,
conversation, client, grant, workspace and project IDs) likewise appear as placeholders.
Historical live-acceptance receipts, checkpoint files and runtime stores referenced by the
documents are intentionally not part of this repository.

## Quick start

1. Create and activate a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. Install dependencies. No requirements file ships with this repository: the connector and its
   Python test suite run on the Python standard library alone (this baseline was developed and
   tested on Windows with CPython 3.14). Optional extras:
   - `playwright` (plus a local Chrome installation) is imported lazily only when an isolated
     browser-read job actually runs; it is not required for the gateway or the test suite.
   - Node.js is required only for the Cloudflare Worker route test
     (`node --test tests/worker_route.test.mjs`), which is separate from the Python suite.

3. Copy the example configuration and fill in the placeholders:

   ```powershell
   Copy-Item config.example.json config.json
   ```

   Replace the `REPLACE_ME` values and the `<REPO_ROOT>`/`<USER_HOME>` paths with your own
   deployment values, set your issuer/resource URLs and allowed origins, and leave
   `transport.enabled` at `false` unless you deliberately want public exposure.

4. Run the test suite from the repository root:

   ```powershell
   python -m unittest discover -s tests -p "test_*.py"
   ```

   The tests have no third-party requirements: they import only the Python standard library and
   the modules in this repository. Windows-specific acceptance tests (owned Job Objects, exclusive
   file sharing, real owned-shell runs) skip automatically on other platforms. In the Node Worker
   route test, the check that compared against a private prior-worker reference is skipped in this
   public repository.

5. Start the gateway locally:

   ```powershell
   python gateway.py --config config.json
   ```

   `owner_console.py` provides local consent and administration; `install.ps1` (Windows only) can
   register the same-user logon task after review.

## Full disclosure

This software is intentionally capable. Read this section before deploying it.

- **It runs a local MCP broker and gateway.** The connector serves an MCP endpoint over local HTTP
  (default bind `127.0.0.1`) with a durable job dispatcher, a peer message broker and an owner
  console.
- **It can execute local commands — only for explicitly enrolled peers.** Filesystem reads/writes,
  shell commands and isolated browser reads run through the dispatcher/executor only when the
  target device is enrolled, the acting principal holds an explicit grant for that device and work
  class, and the owner has not activated Stop. Grants are issued locally by the owner; there is no
  public approval endpoint, and peer message content is never executed.
- **It implements an OAuth device authorization flow.** Dynamic client registration, PKCE (S256),
  exact callback/resource validation, local owner consent, hash-only bearer/client-secret storage,
  refresh rotation and replay revocation. Pending codes are protected with Windows DPAPI.
- **Cloudflare Tunnel exposure is optional and disabled by default.** `transport.enabled` is
  `false` in the shipped configuration. When — and only when — the owner enables it, the gateway
  starts its own owned `cloudflared` child and exposes fixed hostnames over a dedicated tunnel.
- **All data stays local unless the owner enables tunneling.** OAuth, job, broker and runtime
  stores (SQLite databases, identity/heartbeat files, the DPAPI-encrypted tunnel credential) live
  under the local `runtime/` directory. Nothing is uploaded, synced or shared by default; the only
  network egress path is the explicitly enabled tunnel.

## Security notes

- Secrets never enter argv, source or reports: the tunnel token is passed to the owned child via
  environment only, log lines redact it, and OAuth bearer/client-secret values are stored hash-only.
- The executor confines jobs to owned Windows process trees (Job Objects), enforces absolute-path
  and protected-directory rules, and verifies tree-stopped and cancellation evidence before
  reporting completion.
- This baseline is sanitized: it contains no credentials, no live deployment receipts and no
  personal identifiers. Review `docs/` for the operating model before re-deploying.

## Hermes Marketplace (Agent Plugins v1)

This repository is also a portable Agent Plugins v1 package (`plugin.json` + `mcp.json`).

1. Start the gateway locally: `Copy-Item config.example.json config.json`, fill the placeholders,
   then `python gateway.py --config config.json` (loopback only by default).
2. `hermes plugins install estrellametal1/bs-mcp --no-enable`
3. `hermes plugins enable bs-mcp`

The `bs-mcp` server entry is streamable HTTP to `http://127.0.0.1:18791/mcp`. The package declares
its server `untrusted`, so Hermes asks for per-tool-call approval before any cc_* tool runs.

## Default example grants (read this before you run it)

The shipped `config.example.json` is deliberately minimal: the owner device is
granted the **diagnostic** work class only. Shell, filesystem writes and browser
reads are NOT granted by the example. Expanding `class_limits` or `tools` is an
explicit owner decision made through `owner_console.py grant` — each work class
is documented in `docs/DISPATCHER.md`, and every grant is audited.

The example also runs the OAuth issuer on the loopback origin
(`http://127.0.0.1:18791`) so the documented local setup signs in out of the
box. A non-loopback deployment must use a canonical HTTPS issuer on port 443.
