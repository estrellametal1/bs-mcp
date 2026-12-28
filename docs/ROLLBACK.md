# Independent shared-gateway rollback and recovery

Scope: only `<REPO_ROOT>`, its `DEUS_OS_COMMAND_CENTER` task, dedicated shared transport and the shared-host change in `deus-mcp-permanent-hosts`. Preserve both independent desktop connectors, their registries/grants/Stop, Hermes/model processes and unrelated ownership holds.

This is the first installed shared-gateway release. No earlier accepted local Command Center binary/source release is asserted. The known transport rollback target is Worker version `<WORKER_VERSION>`, which returns an explicit shared-unimplemented 503 and retains the Peer route. Current Phase A Worker deployment is `<WORKER_VERSION>`.

## Capture state before changes

1. Read the authoritative checkpoint and runtime process/heartbeat. Bind any action to the exact installed task, gateway PID/start identity and owned dedicated tunnel PID; do not act on process names alone.
2. Record queued/running jobs and original request IDs, pending controls, result/cleanup receipts and any uncertain effects. Never reset IDs or replay an uncertain write/command merely because a rollback is planned.
3. Preserve source/configuration hashes and existing backup material. Capture a fresh local Cloudflare resource/source snapshot with your operator tooling when needed (maintainer scripts are excluded from the public plugin package). Do not expose or copy raw tokens, OAuth registries, private operational databases or private Project contents into a source/report archive.
4. Keep the private runtime directory, DPAPI blobs, OAuth clients/grants/revocation, job/broker stores, file revisions and failed-attempt evidence intact. Do not delete or replace them with an independent desktop gateway's state.

## Stop shared work and its process only

Run these commands from the installed project root under the authorized local owner account. They are instructions for a deliberate maintenance/rollback action; they were not executed while writing this document.

```powershell
& '<USER_HOME>\AppData\Local\Programs\Python\Python313\python.exe' .\owner_console.py control --command stop --reference 'Owner-authorized Command Center rollback'
```

The control receipt acknowledges persistent shared Stop/cancellation requests. It does not prove that command trees have already exited. Inspect the original running job IDs until terminal cleanup evidence is verified; preserve unresolved/uncertain states.

For a complete independent shutdown:

```powershell
& '<USER_HOME>\AppData\Local\Programs\Python\Python313\python.exe' .\owner_console.py control --command shutdown --reference 'Owner-authorized Command Center rollback shutdown'
```

Verify that port `127.0.0.1:18791` no longer listens, the exact shared process exited, `runtime/last_exit.json` records its clean exit, and its dedicated cloudflared process is gone. A mailbox acknowledgement alone is not shutdown acceptance. The dedicated tunnel is `deus-os-command-center`, ID `<TUNNEL_ID>`.

If a verified shared process fails to shut down, inspect the exact `DEUS_OS_COMMAND_CENTER` task action before stopping that one task. Do not use broad `taskkill` calls against Python/cloudflared or stop `DEUS_GATEWAY_RECOVERY_MONITOR_V1`. The shared process's owned Windows Job Objects contain its own command/transport children; they do not authorize killing unrelated PIDs.

To hold the shared installation offline across the next logon, disable only its startup task:

```powershell
Disable-ScheduledTask -TaskName 'DEUS_OS_COMMAND_CENTER'
```

Do not remove the task or credentials as a routine rollback step. Retaining them preserves a controlled recovery path and evidence.

## Restore the prior Worker behavior if required

Stopping the shared gateway leaves the shared public route returning an unreachable 503. To restore the exact pre-Command-Center shared-unimplemented response, roll back only the existing transport Worker to its prior verified version:

```powershell
& 'C:\Program Files\nodejs\node.exe' '<REPO_ROOT>/node_modules/wrangler/bin/wrangler.js' rollback <WORKER_VERSION> --name deus-mcp-permanent-hosts --message 'Owner-authorized Command Center transport rollback'
```

The installed Wrangler help confirms this version-ID rollback syntax. Do not add `--yes` without the applicable maintenance authorization. After the rollback, read back the active version and verify:

- `example.com/mcp` returns `503 shared_device_routing_not_implemented`.
- Peer's host retains its original `PEER_GATEWAY` route and observed independent behavior. Do not confuse an offline device with a transport regression or control his PC during Phase A.
- Owner's original workers.dev endpoint still passes its authenticated status/echo checks with unchanged identity/schema/limit.
- Existing custom domains, DNS records and managed certificates remain present. Do not delete/recreate them or alter account/subscription settings.

The previous Worker contains the original Peer proxy unchanged. Source comparison evidence is in `evidence/worker_routes.json`; the suffix hash is `15b3c717bf90a0cd00d2c80b922204f134a99b8ad410356a678a691fceb89d83`.

Preserve the dedicated shared tunnel and VPC service during a routine rollback. Their IDs are `<TUNNEL_ID>` and `<VPC_SERVICE_ID>`. Deleting registered infrastructure or rotating a credential is a different operation and is not needed to restore the prior Worker response.

## Restore a sealed shared release after maintenance

1. Use only a reviewed source/configuration snapshot with its complete hash manifest. Do not mix source versions, reintroduce rejected prototypes or restore an old mutable runtime database over newer receipts.
2. Preserve the shared issuer/resource, independent credential storage and exact tunnel/VPC mapping. The source definition is `cloudflare/wrangler.json`; reactivation must retain the Peer binding and both domains. If the Worker was rolled back, restore the approved shared Worker through the normal controlled deployment workflow and verify its actual resulting version.
3. Re-enable the distinct shared task if it was disabled, then start that exact task. Confirm the new process/start identity, private ACLs, listener, owned dedicated transport, public HTTPS health and authentication. Do not start a second client or another scheduler.
4. A deliberate shared Stop remains persistent across process restart. Release it only through an explicit owner-local `resume` control with a concrete authorization reference. Resume does not recreate revoked device grants, clear independent device Stop or approve a pending OAuth request.
5. Run a bounded authorized canary and inspect its original durable result. Recheck both independent connectors. New load tests are justified only by changed code or unresolved performance concerns; do not automatically repeat an entire stress run for a transport rollback.

If the plugin was published, changing its workspace availability is a separate admin-console action. Do not delete existing desktop plugins or claim the shared app connected from deployment alone. Retain the shared app's enrollment/approval evidence and state the exact remaining account gate in the checkpoint.
