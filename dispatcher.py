"""Durable, actor/device-scoped work dispatcher for the independent Command Center.

Control calls never enter the execution pool. Logical slots do not represent model
sessions: device and work-class limits are enforced independently. No uncertain
running operation is replayed after a process restart.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
import uuid


TERMINAL = frozenset(("completed", "failed", "cancelled", "rejected"))


class JobCancelled(Exception):
    """Executor acknowledgement that an operation was cancelled."""


class Dispatcher:
    def __init__(self, db_path, config, executor):
        self.db_path = str(Path(db_path).resolve())
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.config = dict(config)
        self.global_slots = int(config.get("global_slots", 128))
        if not 1 <= self.global_slots <= 4096:
            raise ValueError("global_slots must be between 1 and 4096")
        self.executor = executor
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._closing = threading.Event()
        self._events = {}
        self._futures = {}
        self._round_robin = []
        self._next_group = 0
        self._pool = None
        self._scheduler = None
        self._owner_handle = None
        self._release_owner_when_idle = False
        self._acquire_owner()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False, timeout=15, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA busy_timeout=15000")
        self._db.executescript("""
          CREATE TABLE IF NOT EXISTS cc_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS cc_devices(device_id TEXT PRIMARY KEY,config TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS cc_grants(actor_id TEXT NOT NULL,device_id TEXT NOT NULL,
            tools TEXT NOT NULL,work_classes TEXT NOT NULL,enabled INTEGER NOT NULL,
            updated_at REAL NOT NULL,PRIMARY KEY(actor_id,device_id));
          CREATE TABLE IF NOT EXISTS cc_stops(scope TEXT NOT NULL,identity TEXT NOT NULL,
            latched INTEGER NOT NULL,updated_at REAL NOT NULL,PRIMARY KEY(scope,identity));
          CREATE TABLE IF NOT EXISTS cc_jobs(job_id TEXT PRIMARY KEY,actor_id TEXT NOT NULL,
            device_id TEXT,requested_device_id TEXT,tool TEXT NOT NULL,arguments TEXT NOT NULL,
            work_class TEXT NOT NULL,priority INTEGER NOT NULL,state TEXT NOT NULL,
            submitted_at REAL NOT NULL,started_at REAL,finished_at REAL,result TEXT,error TEXT,
            cancel_requested INTEGER NOT NULL DEFAULT 0,blocked_reason TEXT,
            idempotency_key TEXT,request_hash TEXT);
          CREATE INDEX IF NOT EXISTS cc_jobs_state ON cc_jobs(state,submitted_at);
          CREATE INDEX IF NOT EXISTS cc_jobs_actor ON cc_jobs(actor_id,submitted_at);
          CREATE UNIQUE INDEX IF NOT EXISTS cc_jobs_idempotency
            ON cc_jobs(actor_id,idempotency_key) WHERE idempotency_key IS NOT NULL;
        """)
        # Configuration reconciles known devices, never grants or Stop state.
        for device in config.get("devices", []):
            self.register_device(device, preserve_online=True)
        with self._lock, self._transaction():
            bootstrapped = self._db.execute("SELECT value FROM cc_meta WHERE key='grants_initialized'").fetchone()
            if not bootstrapped:
                for grant in config.get("initial_grants", []):
                    self._grant_locked(grant["actor_id"], grant["device_id"], grant.get("tools", ["*"]), grant.get("work_classes", ["*"]))
                self._db.execute("INSERT INTO cc_meta VALUES('grants_initialized','true')")

    @contextmanager
    def _transaction(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        else:
            self._db.execute("COMMIT")

    def _acquire_owner(self):
        """OS-owned lock prevents competing dispatchers for this database."""
        handle = open(self.db_path + ".dispatcher.lock", "a+b")
        try:
            handle.seek(0)
            if handle.read(1) == b"":
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            if __import__("os").name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            handle.close()
            raise RuntimeError("another_dispatcher_owns_database") from None
        self._owner_handle = handle

    def start(self):
        with self._lock:
            if self._scheduler and self._scheduler.is_alive():
                return
            if self._events:
                raise RuntimeError("prior_executor_shutdown_pending")
            if self._owner_handle is None:
                self._acquire_owner()
            now = time.time()
            # A prior running task may already have side effects. Never retry it.
            self._db.execute("UPDATE cc_jobs SET state='failed',finished_at=?,error='interrupted_by_gateway_restart',blocked_reason=NULL WHERE state='running'", (now,))
            self._closing.clear()
            self._release_owner_when_idle = False
            self._pool = ThreadPoolExecutor(max_workers=self.global_slots, thread_name_prefix="cc-lane")
            self._scheduler = threading.Thread(target=self._schedule_loop, name="cc-dispatch", daemon=True)
            self._scheduler.start()
            self._wake.set()

    def shutdown(self, wait=True, cancel_running=True):
        """Stop this dispatcher only; persistent Stop must be requested separately."""
        self._closing.set()
        self._wake.set()
        if cancel_running:
            with self._lock:
                for job_id, event in list(self._events.items()):
                    self._db.execute("UPDATE cc_jobs SET cancel_requested=1 WHERE job_id=? AND state='running'", (job_id,))
                    event.set()
        if self._scheduler:
            self._scheduler.join(timeout=5)
        if self._pool:
            self._pool.shutdown(wait=wait, cancel_futures=False)
        with self._lock:
            if not wait and self._events:
                # A nonblocking shutdown cannot release the writer lease while
                # its executor callbacks are still committing final results.
                self._release_owner_when_idle = True
            else:
                self._release_owner_locked()

    def _release_owner_locked(self):
        if self._owner_handle:
            self._owner_handle.close()
            self._owner_handle = None
        self._pool = None
        self._scheduler = None
        self._release_owner_when_idle = False

    def close(self):
        self.shutdown()
        with self._lock:
            self._db.close()

    def register_device(self, device, preserve_online=False):
        value = dict(device)
        device_id = value.get("device_id")
        if not isinstance(device_id, str) or not device_id or len(device_id) > 128:
            raise ValueError("invalid_device_id")
        value["online"] = bool(value.get("online", False))
        value["max_concurrency"] = int(value.get("max_concurrency", 0))
        if not 0 <= value["max_concurrency"] <= 4096:
            raise ValueError("invalid_device_capacity")
        value["class_limits"] = {str(k): int(v) for k, v in value.get("class_limits", {}).items()}
        if any(not 0 <= v <= 4096 for v in value["class_limits"].values()):
            raise ValueError("invalid_class_capacity")
        value["capabilities"] = list(value.get("capabilities", []))
        with self._lock:
            if preserve_online:
                previous = self._device_locked(device_id)
                if previous is not None:
                    # Restart/config reconciliation cannot silently undo an
                    # owner-offline decision. An explicit owner call is needed.
                    value["online"] = previous["online"]
            self._db.execute("INSERT INTO cc_devices VALUES(?,?) ON CONFLICT(device_id) DO UPDATE SET config=excluded.config", (device_id, json.dumps(value)))
        self._wake.set()
        return value

    def set_device_online(self, device_id, online):
        with self._lock:
            device = self._device_locked(device_id)
            if device is None:
                raise KeyError("device_not_found")
            device["online"] = bool(online)
            return self.register_device(device)

    def set_capacity(self, device_id, max_concurrency=None, class_limits=None):
        with self._lock:
            device = self._device_locked(device_id)
            if device is None:
                raise KeyError("device_not_found")
            if max_concurrency is not None:
                device["max_concurrency"] = max_concurrency
            if class_limits is not None:
                device["class_limits"].update(class_limits)
            return self.register_device(device)

    def _device_locked(self, device_id):
        row = self._db.execute("SELECT config FROM cc_devices WHERE device_id=?", (device_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def _grant_locked(self, actor_id, device_id, tools, work_classes):
        if self._device_locked(device_id) is None:
            raise KeyError("device_not_found")
        if not isinstance(actor_id, str) or not actor_id:
            raise ValueError("invalid_actor_id")
        for values in (tools, work_classes):
            if not isinstance(values, (list, tuple)) or len(values) > 256 or any(not isinstance(v, str) or not v for v in values):
                raise ValueError("grant_permissions_must_be_string_lists")
        self._db.execute("INSERT INTO cc_grants VALUES(?,?,?,?,1,?) ON CONFLICT(actor_id,device_id) DO UPDATE SET tools=excluded.tools,work_classes=excluded.work_classes,enabled=1,updated_at=excluded.updated_at", (actor_id, device_id, json.dumps(list(tools)), json.dumps(list(work_classes)), time.time()))

    def grant(self, actor_id, device_id, tools=None, work_classes=None):
        """Owner-local administration. Gateway must not expose arbitrary grant calls."""
        with self._lock:
            self._grant_locked(actor_id, device_id, ["*"] if tools is None else tools, ["*"] if work_classes is None else work_classes)
        self._wake.set()

    def revoke(self, actor_id, device_id):
        with self._lock, self._transaction():
            self._db.execute("UPDATE cc_grants SET enabled=0,updated_at=? WHERE actor_id=? AND device_id=?", (time.time(), actor_id, device_id))
            self._cancel_scope_locked(actor_id, device_id, "device_authorization_revoked")
        self._wake.set()

    def _authorized_locked(self, actor_id, device_id, tool=None, work_class=None):
        row = self._db.execute("SELECT tools,work_classes,enabled FROM cc_grants WHERE actor_id=? AND device_id=?", (actor_id, device_id)).fetchone()
        if not row or not row["enabled"]:
            return False
        tools, classes = json.loads(row["tools"]), json.loads(row["work_classes"])
        if not tools or not classes:
            return False
        return (tool is None or "*" in tools or tool in tools) and (work_class is None or "*" in classes or work_class in classes)

    def _stopped_locked(self, actor_id, device_id):
        row = self._db.execute("SELECT 1 FROM cc_stops WHERE latched=1 AND ((scope='global' AND identity='*') OR (scope='actor' AND identity=?) OR (scope='device' AND identity=?)) LIMIT 1", (actor_id, device_id)).fetchone()
        return bool(row)

    def devices(self, actor_id=None):
        with self._lock:
            result = []
            for row in self._db.execute("SELECT config FROM cc_devices ORDER BY device_id"):
                device = json.loads(row[0])
                authorized = actor_id is None or self._authorized_locked(actor_id, device["device_id"])
                counts = self._db.execute("SELECT state,COUNT(*) n FROM cc_jobs WHERE device_id=? GROUP BY state", (device["device_id"],)).fetchall()
                device["authorization_status"] = "authorized" if authorized else "not_authorized"
                device["authorized"] = authorized
                if actor_id is not None:
                    device["capabilities"] = [tool for tool in device["capabilities"] if self._authorized_locked(actor_id, device["device_id"], tool)]
                elif not authorized:
                    device["capabilities"] = []
                device["job_counts"] = {r["state"]: r["n"] for r in counts}
                device["stop_latched"] = self._stopped_locked(actor_id or "", device["device_id"])
                result.append(device)
            return result

    def submit(self, actor_id, tool, arguments, device_id=None, work_class="filesystem", priority=0, idempotency_key=None):
        if not isinstance(actor_id, str) or not actor_id or not isinstance(tool, str) or not tool:
            raise ValueError("invalid_actor_or_tool")
        if not isinstance(arguments, dict):
            raise ValueError("arguments_must_be_object")
        if not isinstance(work_class, str) or not work_class:
            raise ValueError("invalid_work_class")
        if isinstance(priority, bool) or not isinstance(priority, int) or not -10 <= priority <= 10:
            raise ValueError("priority_must_be_integer_between_minus10_and10")
        encoded = json.dumps(arguments, separators=(",", ":"), sort_keys=True, allow_nan=False)
        if len(encoded.encode()) > int(self.config.get("max_arguments_bytes", 2 * 1024 * 1024)):
            raise ValueError("arguments_too_large")
        if idempotency_key is not None and (not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 200):
            raise ValueError("invalid_idempotency_key")
        digest = hashlib.sha256(json.dumps([tool, arguments, device_id, work_class, priority], sort_keys=True).encode()).hexdigest()
        with self._lock, self._transaction():
            if idempotency_key is not None:
                previous = self._db.execute("SELECT * FROM cc_jobs WHERE actor_id=? AND idempotency_key=?", (actor_id, idempotency_key)).fetchone()
                if previous:
                    if previous["request_hash"] != digest:
                        raise ValueError("idempotency_key_payload_mismatch")
                    return self._job(previous)
            devices = [json.loads(r[0]) for r in self._db.execute("SELECT config FROM cc_devices")]
            reason = None
            eligible = []
            for device in devices:
                did = device["device_id"]
                if device_id is not None and did != device_id:
                    continue
                if not self._authorized_locked(actor_id, did, tool, work_class):
                    continue
                if self._stopped_locked(actor_id, did):
                    continue
                if not device["online"] or device["max_concurrency"] <= 0:
                    continue
                if tool not in device["capabilities"] or device["class_limits"].get(work_class, 0) <= 0:
                    continue
                load = self._db.execute("SELECT COUNT(*) FROM cc_jobs WHERE device_id=? AND state IN ('queued','running')", (did,)).fetchone()[0]
                eligible.append((load / max(1, device["max_concurrency"]), load, did))
            selected = min(eligible)[2] if eligible else device_id
            if not eligible:
                device = self._device_locked(device_id) if device_id else None
                if device_id and device is None:
                    reason = "device_not_found"
                elif device_id and not self._authorized_locked(actor_id, device_id, tool, work_class):
                    reason = "device_not_authorized"
                elif device_id and self._stopped_locked(actor_id, device_id):
                    reason = "stop_latched"
                elif device and not device["online"]:
                    reason = "device_offline"
                elif device and (tool not in device["capabilities"] or device["class_limits"].get(work_class, 0) <= 0):
                    reason = "capability_or_work_class_unavailable"
                else:
                    reason = "no_eligible_authorized_device"
            job_id = uuid.uuid4().hex
            now = time.time()
            state = "rejected" if reason else "queued"
            self._db.execute("INSERT INTO cc_jobs(job_id,actor_id,device_id,requested_device_id,tool,arguments,work_class,priority,state,submitted_at,finished_at,error,idempotency_key,request_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (job_id, actor_id, selected, device_id, tool, encoded, work_class, priority, state, now, now if reason else None, reason, idempotency_key, digest))
            value = self._job(self._db.execute("SELECT * FROM cc_jobs WHERE job_id=?", (job_id,)).fetchone())
        self._wake.set()
        return value

    @staticmethod
    def _job(row):
        job = dict(row)
        job["arguments"] = json.loads(job["arguments"])
        job["result"] = json.loads(job["result"]) if job["result"] is not None else None
        job["cancel_requested"] = bool(job["cancel_requested"])
        job["execution_started"] = job["started_at"] is not None
        job.pop("request_hash", None)
        job["terminal"] = job["state"] in TERMINAL
        return job

    def status(self, actor_id, job_id):
        with self._lock:
            row = self._db.execute("SELECT * FROM cc_jobs WHERE actor_id=? AND job_id=?", (actor_id, job_id)).fetchone()
            if row is None:
                raise KeyError("job_not_found")
            return self._job(row)

    def result(self, actor_id, job_id):
        return self.status(actor_id, job_id)

    def list_jobs(self, actor_id, limit=100, state=None):
        limit = max(1, min(int(limit), 1000))
        with self._lock:
            if state is None:
                rows = self._db.execute("SELECT * FROM cc_jobs WHERE actor_id=? ORDER BY submitted_at DESC LIMIT ?", (actor_id, limit))
            else:
                rows = self._db.execute("SELECT * FROM cc_jobs WHERE actor_id=? AND state=? ORDER BY submitted_at DESC LIMIT ?", (actor_id, state, limit))
            return [self._job(row) for row in rows]

    def cancel(self, actor_id, job_id):
        with self._lock:
            job = self.status(actor_id, job_id)
            if job["state"] == "queued":
                self._db.execute("UPDATE cc_jobs SET state='cancelled',cancel_requested=1,finished_at=?,error='cancelled_before_execution' WHERE job_id=?", (time.time(), job_id))
            elif job["state"] == "running":
                self._db.execute("UPDATE cc_jobs SET cancel_requested=1 WHERE job_id=?", (job_id,))
                event = self._events.get(job_id)
                if event:
                    event.set()
        self._wake.set()
        return self.status(actor_id, job_id)

    def _cancel_scope_locked(self, actor_id, device_id, reason):
        clauses, params = [], []
        if actor_id is not None:
            clauses.append("actor_id=?"); params.append(actor_id)
        if device_id is not None:
            clauses.append("device_id=?"); params.append(device_id)
        where = " AND ".join(clauses) or "1=1"
        now = time.time()
        running = self._db.execute("SELECT job_id FROM cc_jobs WHERE " + where + " AND state='running'", params).fetchall()
        self._db.execute("UPDATE cc_jobs SET state='cancelled',cancel_requested=1,finished_at=?,error=? WHERE " + where + " AND state='queued'", [now, reason] + params)
        self._db.execute("UPDATE cc_jobs SET cancel_requested=1 WHERE " + where + " AND state='running'", params)
        for row in running:
            event = self._events.get(row["job_id"])
            if event:
                event.set()

    def stop(self, actor_id=None, device_id=None, cancel_running=True):
        scope, identity = ("device", device_id) if device_id else (("actor", actor_id) if actor_id else ("global", "*"))
        with self._lock, self._transaction():
            self._db.execute("INSERT INTO cc_stops VALUES(?,?,1,?) ON CONFLICT(scope,identity) DO UPDATE SET latched=1,updated_at=excluded.updated_at", (scope, identity, time.time()))
            if cancel_running:
                self._cancel_scope_locked(actor_id if scope == "actor" else None, device_id if scope == "device" else None, "stop_requested")
        self._wake.set()
        return {"scope": scope, "identity": identity, "stop_latched": True, "running_cancellation_is_request_only": True}

    def resume(self, actor_id=None, device_id=None):
        """Owner-local release only. Release never creates a device grant."""
        scope, identity = ("device", device_id) if device_id else (("actor", actor_id) if actor_id else ("global", "*"))
        with self._lock:
            self._db.execute("UPDATE cc_stops SET latched=0,updated_at=? WHERE scope=? AND identity=?", (time.time(), scope, identity))
        self._wake.set()
        return {"scope": scope, "identity": identity, "stop_latched": False}

    def metrics(self):
        with self._lock:
            states = {r["state"]: r["n"] for r in self._db.execute("SELECT state,COUNT(*) n FROM cc_jobs GROUP BY state")}
            actual_active = self._db.execute("SELECT COUNT(*) FROM cc_jobs WHERE state='running' AND started_at IS NOT NULL").fetchone()[0]
            active_classes = [dict(r) for r in self._db.execute("SELECT device_id,work_class,COUNT(*) active FROM cc_jobs WHERE state='running' AND started_at IS NOT NULL GROUP BY device_id,work_class")]
            return {"global_slots": self.global_slots, "active_execution": actual_active,
                    "reserved_work_slots": states.get("running", 0), "awaiting_executor_start": states.get("running", 0) - actual_active,
                    "queued": states.get("queued", 0), "states": states, "active_by_device_class": active_classes,
                    "control_capacity": "independent_of_work_pool", "dispatcher_running": bool(self._scheduler and self._scheduler.is_alive()),
                    "stops": [dict(r) for r in self._db.execute("SELECT scope,identity,latched,updated_at FROM cc_stops")],
                    "logical_lanes_are_not_inference_sessions": True}

    def _capacity_locked(self, job, device):
        active_device = self._db.execute("SELECT COUNT(*) FROM cc_jobs WHERE state='running' AND device_id=?", (job["device_id"],)).fetchone()[0]
        active_class = self._db.execute("SELECT COUNT(*) FROM cc_jobs WHERE state='running' AND device_id=? AND work_class=?", (job["device_id"], job["work_class"])).fetchone()[0]
        return active_device < device["max_concurrency"] and active_class < device["class_limits"].get(job["work_class"], 0)

    def _select_locked(self):
        candidates = list(self._db.execute("SELECT * FROM cc_jobs WHERE state='queued' ORDER BY submitted_at LIMIT ?", (int(self.config.get("max_queue_scan", 10000)),)))
        groups = {}
        now = time.time()
        for row in candidates:
            job = self._job(row)
            device = self._device_locked(job["device_id"])
            if not self._authorized_locked(job["actor_id"], job["device_id"], job["tool"], job["work_class"]):
                self._db.execute("UPDATE cc_jobs SET state='rejected',error='device_authorization_revoked',finished_at=? WHERE job_id=?", (now, job["job_id"]))
                continue
            reason = None
            if self._stopped_locked(job["actor_id"], job["device_id"]):
                reason = "stop_latched"
            elif not device or not device["online"]:
                reason = "device_offline"
            elif job["tool"] not in device["capabilities"] or device["class_limits"].get(job["work_class"], 0) <= 0:
                reason = "capability_or_work_class_unavailable"
            elif not self._capacity_locked(job, device):
                reason = "device_or_class_capacity"
            gate = self.config.get("resource_gate")
            if reason is None and callable(gate):
                try:
                    outcome = gate(job, device)
                    if outcome is not True and outcome is not None:
                        reason = str(outcome)[:200] if outcome is not False else "resource_pressure"
                except Exception:
                    reason = "resource_gate_unavailable"
            self._db.execute("UPDATE cc_jobs SET blocked_reason=? WHERE job_id=?", (reason, job["job_id"]))
            if reason is not None:
                continue
            # Priority ages without bound, so old low-priority work eventually wins.
            age = (now - job["submitted_at"]) / max(0.001, float(self.config.get("priority_aging_seconds", 2)))
            job["_effective_priority"] = job["priority"] + age
            groups.setdefault((job["actor_id"], job["device_id"]), []).append(job)
        if not groups:
            return None
        old_groups = self._round_robin
        self._round_robin = [g for g in old_groups if g in groups]
        self._round_robin.extend(sorted(g for g in groups if g not in self._round_robin))
        self._next_group %= len(self._round_robin)
        group = self._round_robin[self._next_group]
        self._next_group = (self._next_group + 1) % len(self._round_robin)
        chosen = max(groups[group], key=lambda j: (j["_effective_priority"], -j["submitted_at"]))
        chosen.pop("_effective_priority", None)
        return chosen

    def _schedule_loop(self):
        while not self._closing.is_set():
            dispatched = False
            with self._lock:
                active = self._db.execute("SELECT COUNT(*) FROM cc_jobs WHERE state='running'").fetchone()[0]
                if active < self.global_slots and not self._closing.is_set():
                    job = self._select_locked()
                    if job:
                        now = time.time()
                        self._db.execute("UPDATE cc_jobs SET state='running',blocked_reason=NULL WHERE job_id=? AND state='queued'", (job["job_id"],))
                        job["state"] = "running"
                        cancel_event = threading.Event()
                        self._events[job["job_id"]] = cancel_event
                        future = self._pool.submit(self._execute, job, cancel_event)
                        self._futures[job["job_id"]] = future
                        dispatched = True
            if not dispatched:
                self._wake.wait(float(self.config.get("poll_interval", 0.01)))
                self._wake.clear()

    def _execute(self, job, cancel_event):
        state, result, error = "completed", None, None
        try:
            # Re-check revocation/Stop at the last point before handing to adapter.
            with self._lock:
                if cancel_event.is_set() or self._stopped_locked(job["actor_id"], job["device_id"]) or not self._authorized_locked(job["actor_id"], job["device_id"], job["tool"], job["work_class"]):
                    raise JobCancelled()
                job["started_at"] = time.time()
                job["execution_started"] = True
                self._db.execute("UPDATE cc_jobs SET started_at=? WHERE job_id=?", (job["started_at"], job["job_id"]))
            result = self.executor(job, cancel_event)
            if isinstance(result, dict) and result.get("cancelled") is True:
                state = "cancelled"
            elif isinstance(result, dict) and result.get("failed") is True:
                state, error = "failed", str(result.get("error", "executor_reported_failure"))[:400]
            encoded = json.dumps(result, allow_nan=False)
            if len(encoded.encode()) > int(self.config.get("max_result_bytes", 4 * 1024 * 1024)):
                state, error, result = "failed", "result_too_large", None
        except JobCancelled:
            state, error = "cancelled", "executor_acknowledged_cancellation"
        except BaseException as exc:
            state, error = "failed", "executor_error:" + type(exc).__name__
        with self._lock:
            self._db.execute("UPDATE cc_jobs SET state=?,result=?,error=?,finished_at=?,blocked_reason=NULL WHERE job_id=?", (state, json.dumps(result, allow_nan=False) if result is not None else None, error, time.time(), job["job_id"]))
            self._events.pop(job["job_id"], None)
            self._futures.pop(job["job_id"], None)
            if self._release_owner_when_idle and not self._events:
                self._release_owner_locked()
        self._wake.set()
