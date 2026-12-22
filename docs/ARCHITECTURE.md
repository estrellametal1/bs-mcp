# Command Center architecture

Version `1.0.0-phase-a` is an independently installed Python gateway on Owner's PC. [CURRENT_CHECKPOINT.md](../CURRENT_CHECKPOINT.md) is authoritative for final runtime and ChatGPT acceptance. This document describes routing and ownership, not a blanket live-acceptance claim.

```text
Authenticated MCP caller
  https://example.com/mcp
       |
  existing Cloudflare Worker: deus-mcp-permanent-hosts
       | fixed COMMAND_CENTER_GATEWAY binding
  dedicated VPC service -> dedicated named tunnel
       |
  local 127.0.0.1:18791
       |
  OAuth principal + resource/scope checks
       +-- command tools -> destination grants + Stop -> durable 128-slot dispatcher
       |                                                  -> Owner local adapter
       |                                                  -> Peer offline/unregistered executor
       +-- communication tools -> actor/client-bound durable peer broker
```

## Public transport

| Resource | Identity |
|---|---|
| Account | `<ACCOUNT_ID>` |
| Existing Worker | `deus-mcp-permanent-hosts` |
| Shared hostname | `example.com` |
| Shared binding | `COMMAND_CENTER_GATEWAY` |
| Shared VPC service | `<VPC_SERVICE_ID>` |
| Shared tunnel | `deus-os-command-center`, `<TUNNEL_ID>` |
| Actual local destination | HTTP `127.0.0.1:18791` |

[cloudflare/wrangler.json](../cloudflare/wrangler.json) pins the resource bindings and both custom domains. The shared branch now forwards to the independent gateway. The Peer branch retains its own fixed `PEER_GATEWAY` binding and port 18790; it does not route through the Command Center. Owner's original workers.dev Worker/tunnel/port 18785 remain outside this path.

The transport preserves OAuth/MCP methods, paths, queries, bodies, authentication/challenge headers and manual redirects. It has no owner OAuth registry or dispatch authority. Fixed bindings prevent a caller-controlled URL or `device` parameter from choosing a different tunnel. Managed custom-domain TLS terminates at Cloudflare; the tunnel encrypts traffic to its connector. The shared connector credential is stored as same-user DPAPI ciphertext, passed only to the owned cloudflared child environment, and kept out of source/reports. Source configuration contains resource IDs, not raw credentials.

## Process and persistence boundaries

`gateway.py` owns the local HTTP server, OAuth store, dispatcher, broker and its dedicated transport lifecycle. One `DEUS_OS_COMMAND_CENTER` same-user interactive logon task starts it using the installed Python executable and exact configuration. The task has no periodic trigger or new recurring recovery loop. Process/database locks and task IgnoreNew policy prevent duplicates. `runtime/process.json` and heartbeat records identify the actual process; a configured task alone is not runtime proof.

- `oauth.py` manages this connector's issuer, resource, consent, client registration and grants/tokens. No independent desktop bearer is forwarded downstream.
- `dispatcher.py` persists actor-owned jobs, device grants, offline state and Stop in SQLite WAL. Control remains outside the execution pool.
- `executor.py` implements Owner's independent authorized filesystem and owned command-tree operations. The isolated browser adapter reads fresh pages without personal sessions. Shared native desktop is disabled pending its own enrollment.
- `broker.py` persists peer identity bindings, communication, acknowledgements, review and return-route receipts. It does not execute peer content or add an inference/scheduling loop.
- `owner_console.py` performs local consent and explicit administrative mailbox actions with durable request/result IDs.

SQLite stores and DPAPI credential blobs are private runtime material, excluded from source/report archives. Recovery preserves grants, Stop, original IDs and receipts. A previously running operation is failed as interrupted rather than replayed under a new identity.

## Scheduling and authorization

The dispatcher has 128 configurable logical slots. Owner's filesystem class is limited to 64, shell to 32, browser reading to 1 and diagnostics to 128, subject to the same aggregate ceiling. Coding has a capacity setting for future mappings; current code executed through the command tool counts as shell. Research, native desktop and inference have no active executor. The service schedules no GPU inference sessions.

Per-actor/device round-robin opportunities, bounded priority with aging and load-aware eligible-device placement apply to queued work. Scheduling is nonpreemptive. Measured RAM/CPU pressure keeps configured work classes queued with a visible reason. Metrics distinguish actually entered adapter bodies from reserved slots and jobs still queued. See [DISPATCHER.md](DISPATCHER.md) for limits and source-test boundaries.

A valid OAuth principal and scope are necessary but not sufficient for device execution. The chosen destination must grant that actor the actual operation and work class, remain available and permit work under current Stop. Peer receives no shared device access from Business-team membership. Phase B must enroll his executor independently without reinstalling his standalone connector.

## Peer communication and Project binding

The broker's `deus-os` communication ACL is separate from device grants and from ChatGPT Project sharing. First authenticated registration binds a peer to actor plus OAuth client. Subsequent send/inbox/ack/message/thread access enforces that binding, including same-actor clients. Scope `deus:messages` permits communication without exposing execution tools. Non-secret client/grant audit records preserve original provenance; no bearer values are copied into broker messages.

Reserved GPT labels remain unregistered/offline until their expected owner actually registers through authenticated context. A label or stored “result” does not prove a GPT session, local process or model turn. Offline inbox delivery is durable and queued; received, processing, responded, accepted and rejected retain separate meanings. Matching child consultation results produce a causally linked parent inbox copy, with no automatic acceptance or execution.

The existing [Deus OS (DOS) Project](https://chatgpt.com/g/g-p-<PROJECT_ID>/project) was observed as Owner-only. [project_binding.json](../project_binding.json) records the verified URL, owner, membership/share limits and absence of private-history synchronization. A local operational record is not proof that ChatGPT Project sources changed. Final team sharing, app registration and an actual Project-chat tool call are separate account-level acceptance gates.

No native Hermes/model/runtime settings are changed by these components. Existing local agents need their own deliberate enrollment before using the messaging client. The system supplies no paid API, unattended GPT wakeup or second workforce scheduler.
