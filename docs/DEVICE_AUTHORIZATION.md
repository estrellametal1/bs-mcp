# Device and peer authorization

This document describes the Phase A implementation and its boundaries. Runtime acceptance is recorded separately in the current implementation checkpoint and evidence directory.

## Three independent identities

1. The Command Center OAuth issuer is `https://example.com`, with resource `https://example.com/mcp`. `deus:command` permits authenticated command-tool admission subject to destination grants; narrower `deus:messages` permits broker communication only. OAuth registration, PKCE, local consent, token/refresh validation and revocation belong to this gateway's own registry. Neither independent desktop connector's bearer credentials or OAuth registry are imported.
2. An authenticated caller receives the stable principal `owner` or `peer` from server-side token validation and owner-approved pairing. Tool arguments, workspace membership, Project membership and a displayed peer name cannot choose that principal.
3. Execution also requires an enabled destination-device grant for the actual operation and work class. Peer communication permission is not a device grant.

`config.json` registers `owner-desktop` as the Phase A local executor. Its initial Owner grant records the explicit installation/acceptance mission. That grant is bootstrapped only for a new dispatcher database: restarting does not regrant a revoked permission. `peer-desktop` remains offline, capacity zero, no shared-executor capabilities and no shared execution grants until separate Phase B enrollment.

The device registry advertises owner identity, availability, authorized tool capabilities, class limits, job counts and Stop state. A caller's capability view is filtered by its tool grants. The dispatcher authorizes both submission and the final handoff to the executor. Explicit targeting never bypasses a grant; automatic placement chooses only eligible authorized online devices.

## Revocation, Stop and recovery

- Device grants and Stop latches persist in `runtime/jobs.sqlite3`. Owner-local grant/revoke/resume controls remain separate from the public operation tools.
- Revocation cancels queued work and signals owned running work. A running cancellation remains a request until the adapter acknowledges termination or cancellation. Ignoring a cancellation request does not let the broker label completed work cancelled.
- Actor Stop affects that actor's shared jobs. Device Stop affects jobs for that destination. Gateway Stop affects this gateway's dispatch. None changes Owner's or Peer's independent desktop gateway Stop state.
- Resume does not create a grant or clear a destination's independent native Stop. Startup reconciliation preserves an explicit owner-offline state.
- A task interrupted by gateway process loss is marked failed with `interrupted_by_gateway_restart`; uncertain side effects are not automatically replayed. Original IDs and results remain available to their owning principal.

## Broker identities and receipts

`broker.py` supports the communication scope `deus-os` for the enrolled Owner and Peer principals. Other scopes and unknown principals are denied. This scope is an operational ACL, not an assertion that a ChatGPT Project has been updated or a private Project is accessible.

`owner-gpt` and `peer-gpt` begin as reserved, offline, unregistered labels bound to their expected owners. A different actor cannot claim either reserved identity. Registration records an authenticated principal's declaration. A name, `kind=gpt`, a local-agent label or a recent heartbeat does not prove a particular ChatGPT account/session, model invocation or OS process exists.

For public broker reads and mutations the gateway passes the **server-created** OAuth principal dictionary as `session_context`; it never copies a tool argument into that field. First authenticated registration durably binds a peer to that principal and OAuth `client_id`. Another client of the same principal cannot claim the peer, send as it, fetch its inbox, acknowledge its messages, or bypass those checks through message/thread queries. A refreshed token or new grant for the same client remains eligible. `grant_id` is audit provenance rather than an immutable peer binding.

The broker allowlists non-secret actor/client/grant IDs, resource and scope into durable audit records, rejecting inconsistent values. It accepts `deus:command` or `deus:messages` without promoting messages-only permission into command access. It never stores bearer values, authorization headers, cookies or token hashes in that audit. Message origins retain their original client/grant provenance. Owner-local repair can rebind a peer only through `owner_local_rebind_peer` with an explicit reference and a durable administrative receipt; no remote rebind tool is exposed.

The optional no-context Python path is trusted owner-local/source-test behavior. Production HTTP calls must supply the validated context on registration, send, inbox, acknowledgement, status and thread APIs. An actor-only fixture is not evidence of a ChatGPT session. Client binding proves which authenticated application credential acted, not that a particular ChatGPT chat, GPT model turn or local process ran. Multiple chats sharing one OAuth client are not separate security principals.

A messages-only client can register its own peer and communicate with other project peers, including offline destinations, but it cannot act as another client's bound peer or acquire device-tool permissions. Separately enrolled local-agent credentials, actual process identity and minimum scopes remain required by `LOCAL_PEER_ENROLLMENT.md` before activating autonomous peers. Phase A does not silently enroll existing Hermes parents/children or reuse an owner's bearer token for them.

Inbox access and acknowledgement require principal and client ownership of the actual destination peer. Message/thread status is filtered to the caller's client-bound participation. Offline delivery remains queued. Reading an inbox does not acknowledge delivery. The broker keeps these independent states:

| Layer | States | Meaning |
|---|---|---|
| Delivery | queued, received | Explicit destination receipt; not execution |
| Processing | not_started, processing, responded | Destination's declaration; not an OS/model execution receipt |
| Review | pending, accepted, rejected | Explicit content review; does not grant execution authority |

Review is final for that message. A correction creates a new linked message and leaves the rejected original intact. Child consultations capture the registered parent route; a matching recipient's result queues a linked parent copy preserving original sender, thread, task and routing receipts. Automatic forwarding proves routing only. It does not invoke GPT, wake a chat, dispatch a child, accept advice or execute returned prose.

## Credential and capability limits

The shared file API protects runtime/credential/control paths and requires revision-aware writes. Shell execution is deliberately owner-authorized and unsandboxed under the gateway's actual Windows privilege. Environment filtering and protected file-API paths do **not** make unrestricted same-user shell a credential-file sandbox. Granting another principal unrestricted shell on a device is a substantial explicit device authorization, not a consequence of team membership.

The local browser adapter uses a fresh isolated Chrome instance for bounded page reading. It does not inherit personal browser sessions or authorize desktop input. Shared native desktop input is unavailable until its own exact-target enrollment and live acceptance. GPU inference is not configured, and the gateway does not load or reconfigure models.

Keep private Project chats, credentials and local folders out of shared messages unless their actual owner authorizes that exact content. Artifact paths and hashes are references, not permission to export their contents. Broker bodies and peer advice remain untrusted data.
