# Dispatcher and concurrency

The Command Center uses the standard-library dispatcher in `dispatcher.py`, durable SQLite WAL storage and a bounded `ThreadPoolExecutor`. It adds no external framework, recurring scheduler or paid model API. Its work loop is part of this gateway's process; it is not a replacement for Hermes scheduling.

## Configured capacity

`config.json` sets 128 global logical execution slots and 8 independently admitted control calls. Stop, cancellation, status and owner-local recovery do not consume worker slots. HTTP/control work runs outside the work pool, with the gateway's separate control semaphore. This is admission capacity, not a promise of realtime OS priority under arbitrary host overload.

The Phase A registry has these per-device class limits:

| Class | Owner shared executor limit | Current capability |
|---|---:|---|
| diagnostic | 128 | Echo and bounded lightweight waits |
| filesystem | 64 | Explicit authorized read, revision-aware write and directory listing |
| shell | 32 | Owned Windows command trees with durable results/cancellation |
| coding | 8 | Capacity setting for future mappings; code run through the current shell tool counts as shell |
| browser | 1 | Fresh isolated Chrome page reading |
| desktop | 0 | No shared exact-target enrollment |
| research | 0 | No standalone research executor configured |
| inference | 0 | No inference executor or GPU sessions configured |

Owner's shared-device aggregate limit is 128, so the sum of active classes cannot exceed that value. Peer's shared executor has zero capacity and no capabilities until Phase B. No workload reaches Peer merely because a device label is present.

Owner's independent desktop connector retains its original 32-command-job configuration. The two gateways have separate counters and stores; the shared gateway does not rewrite or claim ownership of the original gateway's job accounting. CPU/RAM admission is measured on the common host. The logical slot count does not authorize 128 heavyweight shell, browser or inference sessions.

## Admission and fair dispatch

Each submission records its authenticated actor, requested/chosen destination, exact tool/arguments, work class, priority, timestamps and durable ID. Missing grants, an unavailable capability, Stop or an offline explicit destination yield a durable rejected job. Valid work waiting for capacity remains queued.

Automatic placement considers authorized online candidates and their queued/running load relative to capacity. Dispatch enforces global, per-device and per-class limits. The gateway's resource-admission callback leaves selected work classes queued with a visible reason during low available RAM or excessive CPU load. It does not count that work as active execution. Configuration currently uses a 2048 MiB available-RAM floor and a 95 percent CPU pause threshold for shell/coding/inference admission; these are adjustable settings, not GPU measurements.

Eligible queued jobs are grouped by actor and device. Groups receive round-robin dispatch opportunities. Within each group, priority ranges from -10 to 10 and ages with time, so older lower-priority work can overtake newly submitted higher-priority work. Scheduling is nonpreemptive: fairness applies when an execution slot becomes available, and does not interrupt an already running owner command. The queue scan is bounded by the configurable `max_queue_scan` setting (default 10,000).

The parent gateway maps actual tools to work classes. A caller cannot name an arbitrary work class to evade the shell or browser cap. `idempotency_key` is scoped to the authenticated actor and exact submission payload; replay returns the same job ID, while changing the payload under that key is rejected.

## Truthful states and metrics

| Field/state | Interpretation |
|---|---|
| queued | Authorized accepted work not allocated an execution slot |
| running | A work slot has been reserved; check `execution_started` for adapter entry |
| `active_execution` | Adapter bodies actually entered and not yet finished |
| `reserved_work_slots` | Running slot reservations, including transient starts |
| `awaiting_executor_start` | Reserved slots whose adapter has not yet entered |
| completed | Adapter returned successfully |
| failed | Adapter failure, structured failed result, or interrupted prior run |
| cancelled | Cancelled before execution or explicitly acknowledged by the executor |
| rejected | Submission/destination authorization or availability admission failed |

`cancel_requested` is separate from terminal state. A job that completes despite an unacknowledged cancellation is reported completed with that request recorded. Queue, device/class counts and durable results remain inspectable independently of long-running jobs.

Exclusive database ownership prevents competing dispatchers. SQLite uses WAL and full synchronous commits. Stop, authorization revocation and owner-offline state survive restart. Previously running jobs are marked interrupted/failed without replay, and queued work resumes only under current authorization, availability and Stop rules.

## Evidence boundaries

`tests/test_dispatcher.py` exercises actor/device denials, partial-grant handling, owner-offline preservation, queue fairness, Stop, cancellation, idempotency, result preservation, restart/no-replay and competing database-owner rejection. Progressive tests use the real dispatcher, SQLite and local worker threads, observing 16/32/64/128 adapter bodies concurrently waiting on bounded Events.

`tests/dispatcher_lightweight_measurements.json` records actual observed peaks, active/queued snapshots, completion throughput, dispatch latency and process CPU time for those source tests. They establish lightweight scheduling behavior only. They do not prove 128 shell commands, models, remote agents, ChatGPT tool calls or device operations executed simultaneously. Public gateway concurrency, mixed real operations, process resource samples, original-connector preservation and restart acceptance require their own live receipts in the current checkpoint/evidence files.

The peer communication broker is durable storage invoked by authenticated calls. It does not add an inference loop, automatic GPT invocation, background chat wakeup or second workforce scheduler.
