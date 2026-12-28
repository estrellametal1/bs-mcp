# BS MCP — Brain Slayer MCP Connector

Formerly Deus OS Command Center. Same architecture, owner-consented OAuth, local-first, Windows-native.

The Brain Slayer MCP Connector is a local-first Model Context Protocol (MCP) gateway for a
personal Windows command center: an owner-consented OAuth 2.1 (Authorization Code + PKCE) endpoint
in front of a durable job dispatcher, a peer message broker, and an isolated local executor, with
optional Cloudflare Tunnel exposure that is disabled by default and keeps every store on the
owner's machine.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Estrella Metal Productions.

## Platform requirement (Windows)

**Running the gateway and signing in with OAuth requires Windows.** Pending OAuth authorization
state is encrypted with current-user Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`), so
`oauth.py` rejects sign-in with HTTP `503 windows_dpapi_required` on non-Windows platforms.
`peer_client.py` (DPAPI token storage and Windows ACL verification), Windows Job Object shell
execution (`vendor/owned_process.py`, `executor.py`), `install.ps1`, and isolated Windows Chrome
reads (`browser_adapter.py`) are likewise Windows-only. Non-Windows systems can run only the
non-Windows subset of the unit test suite.

## What is in this repository

| Path | Purpose |
|---|---|
| `gateway.py` | Local HTTP/MCP server: routing, OAuth wiring, dispatcher/broker lifecycle, transport ownership |
| `oauth.py` | OAuth 2.1/PKCE provider: dynamic client registration, local consent, tokens, Windows DPAPI pending state |
| `broker.py` | Peer identity bindings, inboxes, threads and receipts (peer messages are never executed) |
| `dispatcher.py` | Durable queued dispatch with per-device grants, work-class limits and fair scheduling |
| `executor.py` | Isolated filesystem/shell execution inside owned Windows process trees with minimal allowlisted env |
| `browser_adapter.py` | Optional isolated Chrome page reader (lazy `playwright` import; blocks non-public hosts on every redirect hop) |
| `transport.py` | Optional owned `cloudflared` child lifecycle (Job-Object contained, token redaction) |
| `owner_console.py` | Local owner consent and administration CLI (required to approve OAuth sign-in; no public approval endpoint) |
| `peer_client.py` | Explicit local peer enrollment and messaging client (Windows DPAPI) |
| `install.ps1` | Windows same-user scheduled-task installer (review before use) |
| `vendor/owned_process.py` | Owned Windows Job Object process helpers |
| `cloudflare/` | Fixed-hostname transport Worker, Wrangler configuration and resource record |
| `tests/` | Python unit/acceptance suite (`test_*.py`) plus an optional Node Worker-route test |
| `docs/` | Architecture, dispatcher, OAuth, Cloudflare, device-authorization, peer-enrollment and rollback records |

**Placeholder convention.** Angle-bracket values such as `<REPO_ROOT>`, `<USER_HOME>`,
`<ACCOUNT_ID>`, `<ZONE_ID>`, `<TUNNEL_ID>`, `<VPC_SERVICE_ID>`, `<WORKER_VERSION>`, `<PID>` and
`<IP>`, the literal `REPLACE_ME`, and hosts like `example.com`, `peer.example.com` and
`your-worker.example.workers.dev` are sanitized placeholders for deployment-specific values that
were removed when this public baseline was cut. Account-platform identifiers (application,
conversation, client, grant, workspace and project IDs) likewise appear as placeholders.
Historical live-acceptance receipts, checkpoint files, maintainer Cloudflare provisioning scripts
and runtime stores referenced by `docs/` are intentionally excluded from this package.

## Quick start (Windows)

1. Create and activate a virtual environment on Windows:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. Dependencies. No requirements file ships with this repository: the connector and its Python test
   suite run on the Python standard library alone (tested on Windows with CPython 3.13/3.14).
   Optional extras:
   - `playwright` (plus local Google Chrome at `C:\Program Files\Google\Chrome\Application\chrome.exe`)
     is imported lazily only when an isolated browser-read job actually runs; it is not required
     for the gateway or the test suite.
   - Node.js is required only for the Cloudflare Worker route test
     (`node --test tests/worker_route.test.mjs`), which is separate from the Python suite.

3. Copy the example configuration:

   ```powershell
   Copy-Item config.example.json config.json
   ```

   `config.example.json` is pre-configured for local loopback use (`http://127.0.0.1:18791` issuer,
   `http://127.0.0.1:18791/mcp` resource, `transport.enabled: false`, and `diagnostic`-only initial
   grant). Replace `"grant_reference": "REPLACE_ME"` with your own audit note; leave the
   `transport.*` placeholders untouched unless you explicitly configure and enable Cloudflare
   Tunnel exposure.

4. Run the test suite from the repository root:

   ```powershell
   python -m unittest discover -s tests -p "test_*.py"
   ```

   The Python tests import only the standard library and modules in this repository.
   Windows-specific acceptance tests (Windows DPAPI OAuth, owned Job Objects, exclusive file
   sharing, real owned-shell runs) skip automatically on other platforms. In the Node Worker route
   test, the check that compared against a private prior-worker reference is skipped in this public
   repository.

5. Start the gateway locally on Windows:

   ```powershell
   python gateway.py --config config.json
   ```

   `install.ps1` (Windows only) can register the same-user logon task after review.

6. **Approve sign-in locally through `owner_console.py` (required).**
   There is **no browser "Approve" button** and no HTTP approval endpoint. When an MCP client
   (such as Hermes) starts OAuth sign-in, `/oauth/authorize` displays a pairing code and polls
   `/oauth/wait` until you approve or deny the exact request from a local terminal on the Windows
   host:

   ```powershell
   # 1. Inspect pending authorization requests and verify the pairing code (human_code), client and scope
   python owner_console.py pending

   # 2. Approve the matching request_id for the owner (or deny it with `deny`)
   python owner_console.py approve <request_id> --principal owner --reference "local Hermes sign-in"
   ```

   Once approved locally, the waiting browser tab redirects to the client's loopback callback and
   completes the PKCE token exchange.

## Full disclosure

This software is intentionally capable. Read this section before deploying it.

- **Windows-only gateway and OAuth sign-in.** Sign-in uses current-user Windows DPAPI to encrypt
  pending authorization state and refuses non-Windows hosts (`windows_dpapi_required`). Runtime
  directory ACL checks, owned Job Object shell jobs, `peer_client.py` credential storage, and the
  Chrome browser reader also require Windows.
- **It runs a local MCP broker and gateway.** The connector serves an MCP endpoint over local HTTP
  (default bind `127.0.0.1:18791`) with a durable job dispatcher, a peer message broker and a local
  owner console CLI.
- **It can execute local commands — only for explicitly enrolled peers and grants.** Filesystem
  reads/writes, shell commands and isolated browser reads run through the dispatcher/executor only
  when the target device is enrolled, the acting principal holds an explicit grant for that device
  and work class, and the owner has not activated Stop. Grants are issued locally by the owner via
  `owner_console.py`; there is no public approval endpoint, and peer message content is never
  executed.
- **It implements OAuth 2.1 Authorization Code + PKCE with local owner approval.** Dynamic client
  registration (`/oauth/register`), PKCE (`S256`), exact callback/resource validation, out-of-band
  local owner approval via `owner_console.py`, hash-only bearer/client-secret storage, refresh
  rotation and replay revocation. Pending authorization state is protected with current-user
  Windows DPAPI.
- **Network access and egress paths.** Out of the box (`config.example.json`), the gateway binds
  only `127.0.0.1:18791`, `transport.enabled` is `false`, and the initial owner grant allows only
  `diagnostic` tools (`cc_echo`, `cc_diagnostic_wait`), so no outbound network traffic happens by
  default. However, the gateway supports multiple optional outbound network paths once enabled or
  granted by the owner:
  - **Isolated browser reads (`cc_browser_read`, `browser` work class):** when granted by the owner
    (and `playwright` + Chrome are installed), fetches public HTTP/HTTPS web pages. Loopback,
    private, link-local, CGNAT, and other non-global destinations are refused on both the initial
    URL and every redirect hop before following it.
  - **Shell execution (`cc_run_command`, `shell` work class):** when granted by the owner, runs
    unsandboxed Windows `powershell` or `cmd` commands with the owner's user privileges; those
    commands can make outbound network connections.
  - **Optional Cloudflare Tunnel (`transport.enabled: true`):** when explicitly enabled by the
    owner, starts an owned `cloudflared` child process that connects outbound to Cloudflare to
    expose the gateway on fixed hostnames.
  - **Local peer CLI (`peer_client.py`):** sends HTTP(S) requests to the configured `issuer` URL
    (loopback `http://127.0.0.1:18791` in the example config, or a remote HTTPS issuer if configured).
- **Local storage.** OAuth, job, broker and runtime stores (SQLite databases, identity/heartbeat
  files, DPAPI-encrypted credentials) live under the owner-restricted `runtime/` directory. Nothing
  is uploaded, synced or shared automatically.

## Security notes

- Secrets never enter argv, source or reports: the optional tunnel token is passed to the owned
  child via environment only, log lines redact it, and OAuth bearer/client-secret values are stored
  hash-only.
- Shell jobs receive only a minimal allowlist of OS environment variables (`COMSPEC`, `PATH`,
  `PATHEXT`, `SYSTEMROOT`, `WINDIR`, `TEMP`, `TMP`, `SYSTEMDRIVE`, `OS`, `PROCESSOR_ARCHITECTURE`,
  `NUMBER_OF_PROCESSORS`) rather than inheriting the host/gateway environment.
- The executor confines jobs to owned Windows process trees (Job Objects), enforces absolute-path
  and protected-directory rules (protecting the gateway's own folder, `runtime/`, `.cloudflared`,
  and `.wrangler`), and verifies tree-stopped and cancellation evidence before reporting completion.
- This baseline is sanitized: it contains no credentials, no live deployment receipts and no
  personal identifiers. Review `docs/` for the operating model before re-deploying.

## Hermes Marketplace (Agent Plugins v1)

This repository is a portable Agent Plugins v1 package (`plugin.json` + `mcp.json`) targeting a
local Windows gateway.

1. On Windows, copy the example config and start the gateway locally:
   ```powershell
   Copy-Item config.example.json config.json
   # Edit grant_reference in config.json (loopback issuer/resource are already configured)
   python gateway.py --config config.json
   ```
2. Install and enable the plugin in Hermes:
   ```powershell
   hermes plugins install bs-mcp --no-enable
   hermes plugins enable bs-mcp
   ```
3. Complete the required local owner approval step when Hermes connects and opens `/oauth/authorize`:
   ```powershell
   python owner_console.py pending
   python owner_console.py approve <request_id> --principal owner --reference "local Hermes sign-in"
   ```
   Hermes will finish OAuth sign-in automatically once the request is approved in `owner_console.py`.

The `bs-mcp` server entry is streamable HTTP to `http://127.0.0.1:18791/mcp`. The package declares
its server `untrusted`, so Hermes asks for per-tool-call approval before any `cc_*` tool runs.

## Default example grants (read this before you run it)

The shipped `config.example.json` is deliberately minimal: the owner device is
granted the **diagnostic** work class only. Shell, filesystem writes and browser
reads are NOT granted by the example. Expanding `class_limits` or `tools` is an
explicit owner decision made through `owner_console.py grant` — each work class
is documented in `docs/DISPATCHER.md`, and every grant is audited.

The example also runs the OAuth issuer on the loopback origin
(`http://127.0.0.1:18791`) so the documented local Windows setup signs in out of
the box once approved in `owner_console.py`. A non-loopback deployment must use
a canonical HTTPS issuer on port 443.
