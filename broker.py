"""Durable principal-bound peer mailboxes; no scheduler or remote execution.

Peer names are labels, not authentication. The gateway supplies actor_id only
after authenticating the caller. A stored result is untrusted peer content until
the destination explicitly reviews it; broker forwarding attests only routing.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import re
import sqlite3
import threading
import time
import uuid


KINDS = frozenset(("gpt", "local_agent", "hermes_parent", "hermes_child"))
MESSAGE_KINDS = frozenset(("message", "consultation", "result", "correction"))
ACK_STAGES = frozenset(("received", "processing", "responded", "accepted", "rejected"))
RESERVED = {"owner-gpt": "owner", "peer-gpt": "peer"}
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class Broker:
    def __init__(self, db_path, resource=None):
        self.resource=resource
        self.db_path = str(Path(db_path).resolve())
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, isolation_level=None, check_same_thread=False, timeout=15)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA busy_timeout=15000")
        self._db.executescript("""
          CREATE TABLE IF NOT EXISTS broker_peers(
            peer_id TEXT PRIMARY KEY,owner_actor_id TEXT NOT NULL,kind TEXT NOT NULL,
            display_name TEXT NOT NULL,project_scope TEXT NOT NULL,parent_peer_id TEXT,
            device_id TEXT,registered INTEGER NOT NULL,reserved INTEGER NOT NULL,
            created_at REAL NOT NULL,last_seen REAL,bound_client_id TEXT);
          CREATE TABLE IF NOT EXISTS broker_threads(
            thread_id TEXT PRIMARY KEY,project_scope TEXT NOT NULL,created_at REAL NOT NULL);
          CREATE TABLE IF NOT EXISTS broker_messages(
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,message_id TEXT UNIQUE NOT NULL,
            thread_id TEXT NOT NULL,project_scope TEXT NOT NULL,sender_peer_id TEXT NOT NULL,
            recipient_peer_id TEXT NOT NULL,sender_actor_id TEXT NOT NULL,
            recipient_actor_id TEXT NOT NULL,kind TEXT NOT NULL,body TEXT NOT NULL,
            task_ref TEXT,artifact_refs TEXT NOT NULL,reply_to TEXT,return_to_peer_id TEXT,
            origin_message_id TEXT,consultation_message_id TEXT,broker_forwarded INTEGER NOT NULL,
            created_at REAL NOT NULL,delivery_state TEXT NOT NULL,process_state TEXT NOT NULL,
            review_state TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS broker_inbox
            ON broker_messages(recipient_peer_id,project_scope,sequence);
          CREATE INDEX IF NOT EXISTS broker_thread_messages
            ON broker_messages(thread_id,project_scope,sequence);
          CREATE TABLE IF NOT EXISTS broker_acks(
            receipt_id TEXT PRIMARY KEY,message_id TEXT NOT NULL,peer_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,stage TEXT NOT NULL,note TEXT,created_at REAL NOT NULL,
            UNIQUE(message_id,peer_id,stage));
          CREATE TABLE IF NOT EXISTS broker_return_routes(
            receipt_id TEXT PRIMARY KEY,source_message_id TEXT NOT NULL,
            forwarded_message_id TEXT NOT NULL,consultation_message_id TEXT NOT NULL,
            parent_peer_id TEXT NOT NULL,created_at REAL NOT NULL,
            UNIQUE(source_message_id,parent_peer_id));
          CREATE TABLE IF NOT EXISTS broker_auth_audit(
            audit_id INTEGER PRIMARY KEY AUTOINCREMENT,event TEXT NOT NULL,
            actor_id TEXT NOT NULL,peer_id TEXT NOT NULL,message_id TEXT,
            receipt_id TEXT,auth_context TEXT NOT NULL,created_at REAL NOT NULL);
          CREATE INDEX IF NOT EXISTS broker_auth_message
            ON broker_auth_audit(message_id,event,audit_id);
          CREATE INDEX IF NOT EXISTS broker_auth_peer
            ON broker_auth_audit(peer_id,audit_id);
          CREATE TABLE IF NOT EXISTS broker_peer_admin(
            receipt_id TEXT PRIMARY KEY,actor_id TEXT NOT NULL,peer_id TEXT NOT NULL,
            previous_client_id TEXT,new_client_id TEXT NOT NULL,reference TEXT NOT NULL,
            created_at REAL NOT NULL);
        """)
        if "bound_client_id" not in {r["name"] for r in self._db.execute("PRAGMA table_info(broker_peers)")}:
            self._db.execute("ALTER TABLE broker_peers ADD COLUMN bound_client_id TEXT")
        with self._lock, self._transaction():
            for peer_id, actor_id in RESERVED.items():
                self._db.execute("INSERT OR IGNORE INTO broker_peers(peer_id,owner_actor_id,kind,display_name,project_scope,parent_peer_id,device_id,registered,reserved,created_at,last_seen) VALUES(?,?, 'gpt',?,'deus-os',NULL,NULL,0,1,?,NULL)", (peer_id, actor_id, actor_id.title() + " GPT (reserved)", time.time()))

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

    @staticmethod
    def _scope(actor_id, project_scope):
        # This release enrolls the two named team principals only. Membership is
        # communication permission; it never establishes destination-device grants.
        if actor_id not in ("owner", "peer"):
            raise PermissionError("broker_principal_not_enrolled")
        if project_scope != "deus-os":
            raise PermissionError("project_scope_not_authorized")

    @staticmethod
    def _identifier(value, label):
        if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
            raise ValueError("invalid_" + label)
        return value

    @staticmethod
    def _json(value, max_bytes, label):
        try:
            text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        except (ValueError, TypeError):
            raise ValueError("invalid_" + label) from None
        if len(text.encode("utf-8")) > max_bytes:
            raise ValueError(label + "_too_large")
        return text

    def close(self):
        with self._lock:
            self._db.close()

    def _peer(self, peer_id):
        row = self._db.execute("SELECT * FROM broker_peers WHERE peer_id=?", (peer_id,)).fetchone()
        if row is None:
            raise KeyError("peer_not_found")
        return row

    def _owned_peer(self, actor_id, peer_id, scope, registered=True, session_context=None):
        self._scope(actor_id, scope)
        row = self._peer(peer_id)
        if row["project_scope"] != scope or row["owner_actor_id"] != actor_id:
            raise PermissionError("peer_not_owned_by_authenticated_principal")
        if registered and not row["registered"]:
            raise PermissionError("peer_not_registered")
        if session_context is not None:
            context = self._authentication_context(actor_id, session_context)
            if row["bound_client_id"] != context["client_id"]:
                raise PermissionError("peer_not_bound_to_authenticated_client")
        return row

    def _touch(self, peer_id):
        self._db.execute("UPDATE broker_peers SET last_seen=? WHERE peer_id=? AND registered=1", (time.time(), peer_id))

    def _authentication_context(self, actor_id, session_context):
        """Allowlisted SERVER-SUPPLIED OAuth audit context, never a tool argument.

        Client identity also enforces the peer binding, while grant identity is
        audit-only so refresh/reconsent under the same client remains possible.
        """
        if session_context is None:
            return {"actor_id": actor_id, "binding_level": "authenticated_actor_only", "actual_gpt_session_verified": False}
        if not isinstance(session_context, dict):
            raise ValueError("invalid_server_authentication_context")
        if session_context.get("actor_id", session_context.get("principal_id")) != actor_id:
            raise PermissionError("authentication_context_principal_mismatch")
        if session_context.get("principal_id", actor_id) != actor_id:
            raise PermissionError("authentication_context_principal_mismatch")
        value = {"actor_id": actor_id, "binding_level": "oauth_client_and_grant_audit", "actual_gpt_session_verified": False}
        for key in ("client_id", "grant_id", "resource", "scope"):
            item = session_context.get(key)
            if not isinstance(item, str) or not 1 <= len(item) <= 2048:
                raise ValueError("incomplete_server_authentication_context")
            value[key] = item
        expected=getattr(self,"resource",None)
        if (expected and value["resource"] != expected) or not {"deus:command", "deus:messages"}.intersection(value["scope"].split()):
            raise PermissionError("authentication_context_resource_or_scope_mismatch")
        return value

    def _audit(self, event, actor_id, peer_id, session_context=None, message_id=None, receipt_id=None):
        context = self._authentication_context(actor_id, session_context)
        self._db.execute("INSERT INTO broker_auth_audit(event,actor_id,peer_id,message_id,receipt_id,auth_context,created_at) VALUES(?,?,?,?,?,?,?)", (event, actor_id, peer_id, message_id, receipt_id, json.dumps(context, separators=(",", ":")), time.time()))
        return context

    def _peer_value(self, row):
        value = dict(row)
        value["registered"] = bool(value["registered"])
        value["reserved"] = bool(value["reserved"])
        value["identity_status"] = "registered_authenticated_principal" if value["registered"] else "reserved_unregistered"
        recent = bool(value["registered"] and value["last_seen"] and time.time() - value["last_seen"] <= 120)
        value["presence_state"] = "recent_authenticated_contact" if recent else "offline_or_unobserved"
        value["execution_verified"] = False
        value["identity_attestation"] = "actor-bound registration only; peer name/kind does not prove a GPT session or local process"
        value["device_authorization_granted"] = False
        value["authentication_binding"] = "oauth_client" if value["bound_client_id"] else "owner_local_actor_only"
        audit = self._db.execute("SELECT event,auth_context,created_at FROM broker_auth_audit WHERE peer_id=? ORDER BY audit_id DESC LIMIT 1", (value["peer_id"],)).fetchone()
        value["last_authentication_audit"] = ({"event": audit["event"], "context": json.loads(audit["auth_context"]), "at": audit["created_at"]} if audit else None)
        return value

    def register_peer(self, actor_id, peer_id, kind="gpt", display_name=None, project_scope="deus-os", parent_peer_id=None, device_id=None, session_context=None):
        self._scope(actor_id, project_scope)
        self._authentication_context(actor_id, session_context)
        self._identifier(peer_id, "peer_id")
        if kind not in KINDS:
            raise ValueError("invalid_peer_kind")
        if peer_id in RESERVED and RESERVED[peer_id] != actor_id:
            raise PermissionError("reserved_peer_belongs_to_another_principal")
        if peer_id in RESERVED and kind != "gpt":
            raise ValueError("reserved_peer_kind_must_remain_gpt")
        display_name = peer_id if display_name is None else display_name
        if not isinstance(display_name, str) or not 1 <= len(display_name) <= 200:
            raise ValueError("invalid_display_name")
        if device_id is not None:
            self._identifier(device_id, "device_id")
        if parent_peer_id is not None:
            self._identifier(parent_peer_id, "parent_peer_id")
        if kind == "hermes_child" and parent_peer_id is None:
            raise ValueError("hermes_child_requires_registered_parent")
        with self._lock, self._transaction():
            existing = self._db.execute("SELECT * FROM broker_peers WHERE peer_id=?", (peer_id,)).fetchone()
            if existing and (existing["owner_actor_id"] != actor_id or existing["project_scope"] != project_scope):
                raise PermissionError("peer_not_owned_by_authenticated_principal")
            context = self._authentication_context(actor_id, session_context)
            if existing and session_context is not None and existing["bound_client_id"] and existing["bound_client_id"] != context["client_id"]:
                raise PermissionError("peer_not_bound_to_authenticated_client")
            if existing and existing["registered"] and existing["kind"] != kind:
                raise ValueError("registered_peer_kind_is_immutable")
            if parent_peer_id is not None:
                if parent_peer_id == peer_id:
                    raise ValueError("peer_cannot_parent_itself")
                parent = self._owned_peer(actor_id, parent_peer_id, project_scope)
                visited = {peer_id}
                while parent:
                    if parent["peer_id"] in visited:
                        raise ValueError("peer_parent_cycle")
                    visited.add(parent["peer_id"])
                    parent = self._peer(parent["parent_peer_id"]) if parent["parent_peer_id"] else None
            now = time.time()
            bound_client = context.get("client_id") if session_context is not None else (existing["bound_client_id"] if existing else None)
            self._db.execute("INSERT INTO broker_peers(peer_id,owner_actor_id,kind,display_name,project_scope,parent_peer_id,device_id,registered,reserved,created_at,last_seen,bound_client_id) VALUES(?,?,?,?,?,?,?,1,0,?,?,?) ON CONFLICT(peer_id) DO UPDATE SET kind=excluded.kind,display_name=excluded.display_name,parent_peer_id=excluded.parent_peer_id,device_id=excluded.device_id,registered=1,last_seen=excluded.last_seen,bound_client_id=excluded.bound_client_id", (peer_id, actor_id, kind, display_name, project_scope, parent_peer_id, device_id, now, now, bound_client))
            self._audit("register", actor_id, peer_id, session_context)
            return self._peer_value(self._peer(peer_id))

    def peers(self, actor_id, scope="deus-os"):
        self._scope(actor_id, scope)
        with self._lock:
            return [self._peer_value(r) for r in self._db.execute("SELECT * FROM broker_peers WHERE project_scope=? ORDER BY peer_id", (scope,))]

    def _message_visible_to_client(self, actor_id, row, session_context):
        if session_context is None:
            return actor_id in (row["sender_actor_id"], row["recipient_actor_id"])
        context = self._authentication_context(actor_id, session_context)
        for actor_key, peer_key in (("sender_actor_id", "sender_peer_id"), ("recipient_actor_id", "recipient_peer_id")):
            if row[actor_key] == actor_id:
                peer = self._peer(row[peer_key])
                if peer["registered"] and peer["bound_client_id"] == context["client_id"]:
                    return True
        return False

    def _visible_message(self, actor_id, message_id, scope=None, session_context=None):
        row = self._db.execute("SELECT * FROM broker_messages WHERE message_id=?", (message_id,)).fetchone()
        if row is None or actor_id not in (row["sender_actor_id"], row["recipient_actor_id"]) or (scope is not None and row["project_scope"] != scope):
            raise KeyError("message_not_found")
        self._scope(actor_id, row["project_scope"])
        if not self._message_visible_to_client(actor_id, row, session_context):
            raise KeyError("message_not_found")
        return row

    def _message_value(self, row):
        value = dict(row)
        value["body"] = json.loads(value["body"])
        value["task_ref"] = json.loads(value["task_ref"]) if value["task_ref"] is not None else None
        value["artifact_refs"] = json.loads(value["artifact_refs"])
        value["broker_forwarded"] = bool(value["broker_forwarded"])
        value["delivery_is_execution_proof"] = False
        value["acknowledgements_are_peer_declarations"] = True
        value["content_trust"] = "untrusted_peer_content; review receipt required for acceptance"
        value["receipts"] = [dict(r) for r in self._db.execute("SELECT * FROM broker_acks WHERE message_id=? ORDER BY created_at,receipt_id", (value["message_id"],))]
        value["parent_return_receipts"] = [dict(r) for r in self._db.execute("SELECT * FROM broker_return_routes WHERE source_message_id=? OR forwarded_message_id=? ORDER BY created_at", (value["message_id"], value["message_id"]))]
        origin = self._db.execute("SELECT auth_context FROM broker_auth_audit WHERE message_id=? AND event IN ('send','automatic_parent_forward') ORDER BY audit_id LIMIT 1", (value["message_id"],)).fetchone()
        value["origin_authentication_context"] = json.loads(origin[0]) if origin else None
        return value

    def _insert_message(self, sender, recipient, body_json, thread_id, scope, kind, task_ref_json, artifact_refs_json, reply_to=None, return_to_peer_id=None, origin_message_id=None, consultation_message_id=None, forwarded=False):
        message_id = uuid.uuid4().hex
        self._db.execute("INSERT INTO broker_messages(message_id,thread_id,project_scope,sender_peer_id,recipient_peer_id,sender_actor_id,recipient_actor_id,kind,body,task_ref,artifact_refs,reply_to,return_to_peer_id,origin_message_id,consultation_message_id,broker_forwarded,created_at,delivery_state,process_state,review_state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'queued','not_started','pending')", (message_id, thread_id, scope, sender["peer_id"], recipient["peer_id"], sender["owner_actor_id"], recipient["owner_actor_id"], kind, body_json, task_ref_json, artifact_refs_json, reply_to, return_to_peer_id, origin_message_id, consultation_message_id, int(forwarded), time.time()))
        return self._db.execute("SELECT * FROM broker_messages WHERE message_id=?", (message_id,)).fetchone()

    def send(self, actor_id, sender_peer_id, recipient_peer_id, body, thread_id=None, task_ref=None, reply_to=None, kind="message", project_scope="deus-os", artifact_refs=None, session_context=None):
        self._scope(actor_id, project_scope)
        self._authentication_context(actor_id, session_context)
        self._identifier(sender_peer_id, "sender_peer_id")
        self._identifier(recipient_peer_id, "recipient_peer_id")
        if kind not in MESSAGE_KINDS:
            raise ValueError("invalid_message_kind")
        if not isinstance(body, (str, dict, list)):
            raise ValueError("body_must_be_text_or_json_container")
        body_json = self._json(body, 65536, "message_body")
        task_ref_json = self._json(task_ref, 4096, "task_ref") if task_ref is not None else None
        artifact_refs = [] if artifact_refs is None else artifact_refs
        if not isinstance(artifact_refs, list) or len(artifact_refs) > 32 or any(not isinstance(a, (str, dict)) for a in artifact_refs):
            raise ValueError("artifact_refs_must_be_a_bounded_reference_list")
        artifacts_json = self._json(artifact_refs, 16384, "artifact_refs")
        if thread_id is not None:
            self._identifier(thread_id, "thread_id")
        if reply_to is not None:
            self._identifier(reply_to, "reply_to")
        with self._lock, self._transaction():
            sender = self._owned_peer(actor_id, sender_peer_id, project_scope, session_context=session_context)
            recipient = self._peer(recipient_peer_id)
            if recipient["project_scope"] != project_scope:
                raise PermissionError("destination_project_scope_not_authorized")
            self._scope(recipient["owner_actor_id"], project_scope)
            original = self._visible_message(actor_id, reply_to, project_scope, session_context) if reply_to else None
            if original is not None:
                if thread_id is not None and thread_id != original["thread_id"]:
                    raise ValueError("reply_thread_mismatch")
                thread_id = original["thread_id"]
                if kind == "result" and (sender_peer_id != original["recipient_peer_id"] or recipient_peer_id != original["sender_peer_id"]):
                    raise PermissionError("result_must_reply_from_original_recipient_to_original_sender")
                if task_ref_json is None:
                    task_ref_json = original["task_ref"]
            if thread_id is None:
                thread_id = uuid.uuid4().hex
                self._db.execute("INSERT INTO broker_threads VALUES(?,?,?)", (thread_id, project_scope, time.time()))
            else:
                thread = self._db.execute("SELECT * FROM broker_threads WHERE thread_id=? AND project_scope=?", (thread_id, project_scope)).fetchone()
                if thread is None:
                    raise KeyError("thread_not_found")
                candidates = self._db.execute("SELECT * FROM broker_messages WHERE thread_id=? AND (sender_actor_id=? OR recipient_actor_id=?)", (thread_id, actor_id, actor_id)).fetchall()
                participating = any(self._message_visible_to_client(actor_id, candidate, session_context) for candidate in candidates)
                if not participating:
                    raise PermissionError("thread_not_owned_or_participating")
            parent_id = sender["parent_peer_id"] if kind == "consultation" else None
            row = self._insert_message(sender, recipient, body_json, thread_id, project_scope, kind, task_ref_json, artifacts_json, reply_to=reply_to, return_to_peer_id=parent_id)
            self._audit("send", actor_id, sender_peer_id, session_context, message_id=row["message_id"])
            self._touch(sender_peer_id)
            parent_forward = None
            if kind == "result" and original is not None and original["kind"] == "consultation" and original["return_to_peer_id"]:
                parent = self._peer(original["return_to_peer_id"])
                if parent["project_scope"] != project_scope or parent["owner_actor_id"] != original["sender_actor_id"]:
                    raise PermissionError("captured_parent_return_route_invalid")
                if parent["peer_id"] != recipient_peer_id:
                    copy = self._insert_message(sender, parent, body_json, thread_id, project_scope, kind, task_ref_json, artifacts_json, reply_to=original["message_id"], origin_message_id=row["message_id"], consultation_message_id=original["message_id"], forwarded=True)
                    self._audit("automatic_parent_forward", actor_id, sender_peer_id, session_context, message_id=copy["message_id"])
                    receipt_id = uuid.uuid4().hex
                    self._db.execute("INSERT INTO broker_return_routes VALUES(?,?,?,?,?,?)", (receipt_id, row["message_id"], copy["message_id"], original["message_id"], parent["peer_id"], time.time()))
                    parent_forward = {"receipt_id": receipt_id, "message_id": copy["message_id"], "parent_peer_id": parent["peer_id"], "delivery_state": "queued", "execution_verified": False}
            value = self._message_value(row)
            value["parent_return"] = parent_forward
            return value

    def inbox(self, actor_id, peer_id, scope="deus-os", after=None, limit=100, session_context=None):
        self._scope(actor_id, scope)
        self._authentication_context(actor_id, session_context)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValueError("inbox_limit_must_be_between_1_and_200")
        with self._lock:
            self._owned_peer(actor_id, peer_id, scope, session_context=session_context)
            sequence = 0
            if after is not None:
                cursor = self._db.execute("SELECT sequence FROM broker_messages WHERE message_id=? AND recipient_peer_id=? AND project_scope=?", (after, peer_id, scope)).fetchone()
                if cursor is None:
                    raise ValueError("invalid_inbox_cursor")
                sequence = cursor[0]
            rows = list(self._db.execute("SELECT * FROM broker_messages WHERE recipient_peer_id=? AND project_scope=? AND sequence>? ORDER BY sequence LIMIT ?", (peer_id, scope, sequence, limit + 1)))
            values = [self._message_value(r) for r in rows[:limit]]
            self._touch(peer_id)
            self._audit("inbox_read", actor_id, peer_id, session_context)
            return {"peer_id": peer_id, "project_scope": scope, "messages": values,
                    "next_cursor": values[-1]["message_id"] if len(rows) > limit else None,
                    "delivery_acknowledged_by_read": False}

    def ack(self, actor_id, message_id, peer_id, stage="received", note=None, session_context=None):
        self._authentication_context(actor_id, session_context)
        if stage not in ACK_STAGES:
            raise ValueError("invalid_acknowledgement_stage")
        if note is not None and (not isinstance(note, str) or len(note.encode("utf-8")) > 4096):
            raise ValueError("acknowledgement_note_too_large_or_invalid")
        with self._lock, self._transaction():
            row = self._visible_message(actor_id, message_id, session_context=session_context)
            self._owned_peer(actor_id, peer_id, row["project_scope"], session_context=session_context)
            if peer_id != row["recipient_peer_id"] or actor_id != row["recipient_actor_id"]:
                raise PermissionError("only_original_recipient_can_acknowledge")
            existing = self._db.execute("SELECT * FROM broker_acks WHERE message_id=? AND peer_id=? AND stage=?", (message_id, peer_id, stage)).fetchone()
            if existing:
                if existing["note"] != note:
                    raise ValueError("acknowledgement_retry_payload_mismatch")
                self._audit("acknowledgement_replay", actor_id, peer_id, session_context, message_id=message_id, receipt_id=existing["receipt_id"])
                return {"receipt": dict(existing), "message": self._message_value(row), "idempotent_replay": True}
            delivery, processing, review = row["delivery_state"], row["process_state"], row["review_state"]
            if stage == "received":
                delivery = "received"
            else:
                if delivery != "received":
                    raise ValueError("received_acknowledgement_required_first")
                if stage == "processing":
                    if processing == "responded":
                        raise ValueError("process_state_cannot_regress")
                    processing = "processing"
                elif stage == "responded":
                    processing = "responded"
                else:
                    if review != "pending":
                        raise ValueError("review_is_final_use_a_correction_message")
                    review = stage
            receipt_id = uuid.uuid4().hex
            self._db.execute("INSERT INTO broker_acks VALUES(?,?,?,?,?,?,?)", (receipt_id, message_id, peer_id, actor_id, stage, note, time.time()))
            self._audit("acknowledgement", actor_id, peer_id, session_context, message_id=message_id, receipt_id=receipt_id)
            self._db.execute("UPDATE broker_messages SET delivery_state=?,process_state=?,review_state=? WHERE message_id=?", (delivery, processing, review, message_id))
            self._touch(peer_id)
            current = self._db.execute("SELECT * FROM broker_messages WHERE message_id=?", (message_id,)).fetchone()
            receipt = self._db.execute("SELECT * FROM broker_acks WHERE receipt_id=?", (receipt_id,)).fetchone()
            return {"receipt": dict(receipt), "message": self._message_value(current), "idempotent_replay": False}

    def status(self, actor_id, id, session_context=None):
        with self._lock:
            return self._message_value(self._visible_message(actor_id, id, session_context=session_context))

    def thread(self, actor_id, thread_id, scope="deus-os", session_context=None):
        self._scope(actor_id, scope)
        self._authentication_context(actor_id, session_context)
        with self._lock:
            rows = list(self._db.execute("SELECT * FROM broker_messages WHERE thread_id=? AND project_scope=? AND (sender_actor_id=? OR recipient_actor_id=?) ORDER BY sequence", (thread_id, scope, actor_id, actor_id)))
            rows = [row for row in rows if self._message_visible_to_client(actor_id, row, session_context)]
            if not rows:
                raise KeyError("thread_not_found")
            return {"thread_id": thread_id, "project_scope": scope, "messages": [self._message_value(r) for r in rows], "execution_verified": False}

    def threads(self, actor_id, scope="deus-os", session_context=None):
        self._scope(actor_id, scope)
        self._authentication_context(actor_id, session_context)
        with self._lock:
            rows = self._db.execute("SELECT * FROM broker_messages WHERE project_scope=? AND (sender_actor_id=? OR recipient_actor_id=?) ORDER BY created_at", (scope, actor_id, actor_id)).fetchall()
            groups = {}
            for row in rows:
                if not self._message_visible_to_client(actor_id, row, session_context):
                    continue
                value = groups.setdefault(row["thread_id"], {"thread_id": row["thread_id"], "project_scope": scope, "created_at": row["created_at"], "updated_at": row["created_at"], "visible_message_count": 0, "accepted_messages": 0, "rejected_messages": 0})
                value["updated_at"] = row["created_at"]
                value["visible_message_count"] += 1
                value["accepted_messages"] += int(row["review_state"] == "accepted")
                value["rejected_messages"] += int(row["review_state"] == "rejected")
            return sorted(groups.values(), key=lambda v: v["updated_at"], reverse=True)

    def owner_local_rebind_peer(self, actor_id, peer_id, new_client_id, reference):
        """Explicit owner-local repair only. Never expose this as a remote tool."""
        if not isinstance(new_client_id, str) or not 1 <= len(new_client_id) <= 2048:
            raise ValueError("invalid_new_client_id")
        if not isinstance(reference, str) or not 1 <= len(reference.strip()) <= 1024:
            raise ValueError("explicit_owner_reference_required")
        with self._lock, self._transaction():
            peer = self._owned_peer(actor_id, peer_id, "deus-os")
            receipt_id = uuid.uuid4().hex
            self._db.execute("INSERT INTO broker_peer_admin VALUES(?,?,?,?,?,?,?)", (receipt_id, actor_id, peer_id, peer["bound_client_id"], new_client_id, reference, time.time()))
            self._db.execute("UPDATE broker_peers SET bound_client_id=? WHERE peer_id=?", (new_client_id, peer_id))
            self._audit("owner_local_rebind", actor_id, peer_id)
            return {"receipt_id": receipt_id, "peer_id": peer_id, "previous_client_id": peer["bound_client_id"], "bound_client_id": new_client_id, "reference": reference, "remote_rebind_supported": False}
