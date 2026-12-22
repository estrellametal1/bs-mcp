# Local peer enrollment contract

Status: specification. No Hermes process/configuration, local model infrastructure, Peer executor or Peer computer is changed by this document.

## Scope and identities

A local reasoning/work peer is distinct from a desktop executor and from a ChatGPT user. A peer may prepare bounded plans or request broker operations only through its own explicit enrollment; it does not inherit an owner's OAuth credentials, device grants or workspace role. Keep peer identity, shared user identity and destination-device authorization separately auditable.

The existing desktop identities remain `owner-desktop` and `peer-desktop`. Owner is the Phase A local device owner; Peer's shared executor and local peers remain Phase B enrollment work. This specification does not enroll any existing Hermes child or select/reconfigure a model.

## Enrollment requirements

1. The local device owner selects the actual peer process and its supported transport/endpoint. Record its immutable registration ID, Windows account/session, executable/source identity, version/hash where appropriate, allowed request origins and precise capabilities. Do not trust a model's self-description as enrollment evidence.
2. Issue an independent peer credential through the owner-local enrollment workflow. Store it outside reports and source archives using the established protected credential store. Persist only credential hashes when validation does not require the secret. Never forward a ChatGPT user's bearer token, a Cloudflare connector token or a different device's credential.
3. Grant the minimum explicit tool, work-class and destination-device scope. A request requires both the peer/principal authorization and current destination-device authorization. Device-owner consent, Stop and revocation remain authoritative. Project/team membership supplies context, not execution permission.
4. Keep the peer's own inference concurrency separate from broker logical lanes. Measure actual CPU/RAM/GPU usage and advertise a truthful limit. A 128-slot logical dispatcher does not admit 128 heavyweight inference sessions. Disabled or unmeasured inference remains unavailable; do not load or replace a model to satisfy a lane count.
5. Bind every request to a durable original ID, enrolled peer ID, principal/device scope, exact operation, arguments hash, authorization revision and owner reference. Broker admission checks current grants and Stop, then queues or rejects truthfully. The peer may not change IDs to force a refused or uncertain action through another route.
6. Return original device-bound receipts and durable job IDs. The peer polls status/result without holding a lane for human or model prose. Queued, running, completed, failed, cancelled, rejected and uncertain remain distinct. A model saying work succeeded is not an execution receipt.
7. Save accepted operational summaries under the broker record contract in `PROJECT_INTEGRATION.md`. Read/update rights must be scoped to the authenticated enrolled identity. Do not silently copy private Project chats, whole local folders or device credentials into shared records.

## Stop, cancellation and lifecycle

- Peer Stop revokes/admission-blocks that peer and cancels only its owned pending/running jobs where supported. Cancellation acknowledgement is not proof of process-tree cleanup.
- Device Stop remains independently enforced at the destination. A shared broker resume never clears a local device Stop or creates a new grant.
- Gateway Stop does not stop or reconfigure the independent Owner/Peer connectors or unrelated Hermes work. Peer credentials and grants can be revoked without deleting historical receipts.
- Restarts preserve Stop/revocation and reconcile in-flight work without replaying uncertain side effects. Enrollment never authorizes a new recurring scheduler, a paid reasoning provider or automatic ChatGPT wakeups.

## Required acceptance before activation

| Gate | Evidence |
|---|---|
| Identity | Real process/endpoint/version binding, not a model assertion |
| Credential separation | New peer credential; no user bearer or cross-device secret reuse |
| Scope | Allowed request succeeds; unauthorized tool/device/class and revoked peer are denied |
| Real execution | Original task-bound broker and destination receipts with exact peer/device/job IDs |
| Queueing | Per-peer/device limits and logical capacity show true active/queued counts |
| Stop/cancel | Local Stop and broker cancellation block work and preserve terminal/uncertain evidence |
| Recovery | Same original IDs, no replay, durable results and stopped-state persistence |
| Records | ACL-checked create/read/update with revision and source hashes; no secrets exported |
| Existing infrastructure | Original connectors, Hermes processes, model provider settings and protected ownership remain unchanged |

Until these pass, report the peer as staged/unavailable. Peer's Phase B implementation must be inspected on his computer and retain his existing standalone installation, issuer, local consent and Stop.
