"""Broker persistence/authorization tests; no model invocation or remote process."""
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from broker import Broker


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='deus-cc-broker-')
        self.path = Path(self.directory.name) / 'broker.sqlite3'
        self.broker = Broker(self.path, 'https://example.com/mcp')

    def tearDown(self):
        self.broker.close()
        self.directory.cleanup()

    def register_both(self):
        self.broker.register_peer('owner', 'owner-gpt', display_name='Owner GPT')
        self.broker.register_peer('peer', 'peer-gpt', display_name='Peer GPT')

    @staticmethod
    def context(actor, client='fixture-client', grant='fixture-grant'):
        return {'actor_id': actor, 'principal_id': actor, 'client_id': client, 'grant_id': grant,
                'resource': 'https://example.com/mcp', 'scope': 'deus:command'}

    def test_reserved_peers_are_offline_not_live_or_registered(self):
        peers = self.broker.peers('owner', 'deus-os')
        self.assertEqual(2, len(peers))
        for peer in peers:
            self.assertFalse(peer['registered'])
            self.assertEqual('reserved_unregistered', peer['identity_status'])
            self.assertEqual('offline_or_unobserved', peer['presence_state'])
            self.assertIsNone(peer['last_seen'])
            self.assertFalse(peer['execution_verified'])
            self.assertFalse(peer['device_authorization_granted'])

    def test_authenticated_principal_required_reserved_name_is_not_authority(self):
        with self.assertRaisesRegex(PermissionError, 'broker_principal_not_enrolled'):
            self.broker.register_peer('unknown', 'owner-gpt')
        with self.assertRaisesRegex(PermissionError, 'reserved_peer_belongs_to_another_principal'):
            self.broker.register_peer('owner', 'peer-gpt')
        self.broker.register_peer('owner', 'owner-gpt')
        with self.assertRaisesRegex(PermissionError, 'peer_not_owned_by_authenticated_principal'):
            self.broker.send('peer', 'owner-gpt', 'peer-gpt', 'forged source')
        peer = self.broker.register_peer('peer', 'owner-looking-name', display_name='Owner GPT')
        self.assertEqual('peer', peer['owner_actor_id'])
        self.assertFalse(peer['execution_verified'])

    def test_private_project_scope_is_blocked_without_creating_records(self):
        self.register_both()
        for scope in ('owner-private', 'peer-private', 'other-project', ''):
            with self.assertRaisesRegex(PermissionError, 'project_scope_not_authorized'):
                self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'not copied', project_scope=scope)
            with self.assertRaises(PermissionError):
                self.broker.peers('owner', scope)
            with self.assertRaises(PermissionError):
                self.broker.threads('owner', scope)
        self.assertEqual([], self.broker.threads('owner', 'deus-os'))

    def test_offline_recipient_queues_and_reads_after_own_registration(self):
        self.broker.register_peer('owner', 'owner-gpt')
        msg = self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'durable offline hello', task_ref='DEUS-1')
        self.assertEqual('queued', msg['delivery_state'])
        self.assertEqual('not_started', msg['process_state'])
        self.assertEqual('pending', msg['review_state'])
        with self.assertRaisesRegex(PermissionError, 'peer_not_registered'):
            self.broker.inbox('peer', 'peer-gpt')
        self.broker.close()
        self.broker = Broker(self.path)
        self.broker.register_peer('peer', 'peer-gpt')
        inbox = self.broker.inbox('peer', 'peer-gpt', 'deus-os')
        self.assertEqual(msg['message_id'], inbox['messages'][0]['message_id'])
        self.assertEqual('durable offline hello', inbox['messages'][0]['body'])
        self.assertEqual('queued', inbox['messages'][0]['delivery_state'])
        self.assertFalse(inbox['delivery_acknowledged_by_read'])

    def test_inbox_and_receipts_owned_by_destination_principal(self):
        self.register_both()
        msg = self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'hello')
        with self.assertRaises(PermissionError):
            self.broker.inbox('owner', 'peer-gpt')
        with self.assertRaises(PermissionError):
            self.broker.ack('owner', msg['message_id'], 'peer-gpt')
        with self.assertRaisesRegex(PermissionError, 'only_original_recipient_can_acknowledge'):
            self.broker.ack('owner', msg['message_id'], 'owner-gpt')
        self.assertEqual(msg['message_id'], self.broker.status('owner', msg['message_id'])['message_id'])
        self.assertEqual(msg['message_id'], self.broker.status('peer', msg['message_id'])['message_id'])

    def test_delivery_processing_response_and_review_are_distinct(self):
        self.register_both()
        msg = self.broker.send('owner', 'owner-gpt', 'peer-gpt', {'request': 'bounded review'})
        with self.assertRaisesRegex(ValueError, 'received_acknowledgement_required_first'):
            self.broker.ack('peer', msg['message_id'], 'peer-gpt', 'accepted')
        received = self.broker.ack('peer', msg['message_id'], 'peer-gpt', 'received')
        self.assertEqual('received', received['message']['delivery_state'])
        self.assertEqual('not_started', received['message']['process_state'])
        self.assertEqual('pending', received['message']['review_state'])
        processing = self.broker.ack('peer', msg['message_id'], 'peer-gpt', 'processing')
        self.assertEqual('processing', processing['message']['process_state'])
        self.assertEqual('pending', processing['message']['review_state'])
        responded = self.broker.ack('peer', msg['message_id'], 'peer-gpt', 'responded')
        self.assertEqual('responded', responded['message']['process_state'])
        self.assertEqual('pending', responded['message']['review_state'])
        accepted = self.broker.ack('peer', msg['message_id'], 'peer-gpt', 'accepted', 'reviewed explicit fixture')
        self.assertEqual('accepted', accepted['message']['review_state'])
        self.assertFalse(accepted['message']['delivery_is_execution_proof'])
        replay = self.broker.ack('peer', msg['message_id'], 'peer-gpt', 'accepted', 'reviewed explicit fixture')
        self.assertEqual(accepted['receipt']['receipt_id'], replay['receipt']['receipt_id'])
        self.assertTrue(replay['idempotent_replay'])
        with self.assertRaisesRegex(ValueError, 'review_is_final'):
            self.broker.ack('peer', msg['message_id'], 'peer-gpt', 'rejected')

    def test_rejection_requires_explicit_correction_not_relabel(self):
        self.register_both()
        msg = self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'candidate result', kind='result')
        self.broker.ack('peer', msg['message_id'], 'peer-gpt', 'received')
        self.broker.ack('peer', msg['message_id'], 'peer-gpt', 'rejected', 'missing original evidence')
        correction = self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'new independently reviewable correction', reply_to=msg['message_id'], kind='correction')
        self.assertNotEqual(msg['message_id'], correction['message_id'])
        self.assertEqual(msg['thread_id'], correction['thread_id'])
        self.assertEqual('rejected', self.broker.status('peer', msg['message_id'])['review_state'])
        self.assertEqual('pending', correction['review_state'])

    def test_parent_return_uses_captured_causal_route_and_no_execution_claim(self):
        self.register_both()
        self.broker.register_peer('owner', 'hermes-parent', 'hermes_parent', 'Existing parent label')
        self.broker.register_peer('owner', 'hermes-child', 'hermes_child', 'Existing child label', parent_peer_id='hermes-parent', device_id='owner-desktop')
        consultation = self.broker.send('owner', 'hermes-child', 'peer-gpt', {'question': 'review this task artifact'}, kind='consultation', task_ref={'task_id': 'TASK-3'}, artifact_refs=[{'path': 'task/output.json', 'sha256': 'a'*64}])
        self.assertEqual('hermes-parent', consultation['return_to_peer_id'])
        answer = self.broker.send('peer', 'peer-gpt', 'hermes-child', {'answer': 'fixture advice, not execution'}, reply_to=consultation['message_id'], kind='result')
        forward = answer['parent_return']
        self.assertEqual('hermes-parent', forward['parent_peer_id'])
        parent_inbox = self.broker.inbox('owner', 'hermes-parent')
        copy = parent_inbox['messages'][0]
        self.assertEqual(forward['message_id'], copy['message_id'])
        self.assertTrue(copy['broker_forwarded'])
        self.assertEqual(answer['message_id'], copy['origin_message_id'])
        self.assertEqual(consultation['message_id'], copy['consultation_message_id'])
        self.assertEqual(consultation['thread_id'], copy['thread_id'])
        self.assertEqual('peer-gpt', copy['sender_peer_id'])
        self.assertEqual('peer', copy['sender_actor_id'])
        self.assertEqual({'task_id': 'TASK-3'}, copy['task_ref'])
        self.assertEqual('queued', copy['delivery_state'])
        self.assertEqual('not_started', copy['process_state'])
        self.assertEqual('pending', copy['review_state'])
        self.assertFalse(copy['delivery_is_execution_proof'])
        self.assertEqual(1, len(copy['parent_return_receipts']))
        self.assertEqual('queued', self.broker.status('owner', consultation['message_id'])['delivery_state'])
        self.assertEqual('not_started', self.broker.status('owner', consultation['message_id'])['process_state'])

    def test_forged_result_or_foreign_parent_binding_denied(self):
        self.register_both()
        self.broker.register_peer('owner', 'child', 'local_agent')
        consultation = self.broker.send('owner', 'child', 'peer-gpt', 'question', kind='consultation')
        with self.assertRaisesRegex(PermissionError, 'result_must_reply'):
            self.broker.send('owner', 'owner-gpt', 'child', 'pretended GPT reply', reply_to=consultation['message_id'], kind='result')
        with self.assertRaises(PermissionError):
            self.broker.register_peer('owner', 'bad-child', 'hermes_child', parent_peer_id='peer-gpt')
        self.broker.register_peer('owner', 'parent', 'hermes_parent')
        self.broker.register_peer('owner', 'own-child', 'hermes_child', parent_peer_id='parent')
        with self.assertRaisesRegex(ValueError, 'peer_parent_cycle'):
            self.broker.register_peer('owner', 'parent', 'hermes_parent', parent_peer_id='own-child')

    def test_unrelated_actor_cannot_read_private_same_actor_thread(self):
        self.register_both()
        self.broker.register_peer('owner', 'owner-local', 'local_agent')
        msg = self.broker.send('owner', 'owner-gpt', 'owner-local', 'project-scoped same-actor note')
        with self.assertRaises(KeyError):
            self.broker.status('peer', msg['message_id'])
        with self.assertRaises(KeyError):
            self.broker.thread('peer', msg['thread_id'], 'deus-os')
        self.assertEqual([], self.broker.threads('peer', 'deus-os'))
        with self.assertRaisesRegex(PermissionError, 'thread_not_owned_or_participating'):
            self.broker.send('peer', 'peer-gpt', 'owner-gpt', 'cannot append by guessing thread', thread_id=msg['thread_id'])

    def test_inbox_pagination_is_durable_and_never_acknowledges_implicitly(self):
        self.register_both()
        ids = [self.broker.send('owner', 'owner-gpt', 'peer-gpt', str(i))['message_id'] for i in range(5)]
        first = self.broker.inbox('peer', 'peer-gpt', limit=2)
        second = self.broker.inbox('peer', 'peer-gpt', after=first['next_cursor'], limit=2)
        third = self.broker.inbox('peer', 'peer-gpt', after=second['next_cursor'], limit=2)
        self.assertEqual(ids, [m['message_id'] for page in (first, second, third) for m in page['messages']])
        self.assertIsNone(third['next_cursor'])
        self.assertTrue(all(m['delivery_state'] == 'queued' for page in (first, second, third) for m in page['messages']))
        with self.assertRaisesRegex(ValueError, 'invalid_inbox_cursor'):
            self.broker.inbox('owner', 'owner-gpt', after=ids[0])

    def test_bounded_body_artifacts_and_receipt_notes(self):
        self.register_both()
        with self.assertRaisesRegex(ValueError, 'message_body_too_large'):
            self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'x' * 65536)
        with self.assertRaisesRegex(ValueError, 'artifact_refs_must_be'):
            self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'small', artifact_refs=['x']*33)
        msg = self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'small')
        with self.assertRaisesRegex(ValueError, 'acknowledgement_note_too_large'):
            self.broker.ack('peer', msg['message_id'], 'peer-gpt', note='x' * 4097)
        self.broker.ack('peer', msg['message_id'], 'peer-gpt', note='one')
        with self.assertRaisesRegex(ValueError, 'retry_payload_mismatch'):
            self.broker.ack('peer', msg['message_id'], 'peer-gpt', note='changed')

    def test_concurrent_local_sends_produce_unique_durable_messages(self):
        self.register_both()
        errors = []
        def worker(index):
            try:
                for i in range(16):
                    self.broker.send('owner', 'owner-gpt', 'peer-gpt', {'thread': index, 'i': i})
            except Exception as exc:
                errors.append(type(exc).__name__)
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
            self.assertFalse(t.is_alive())
        self.assertEqual([], errors)
        inbox = self.broker.inbox('peer', 'peer-gpt', limit=100)
        self.assertEqual(64, len(inbox['messages']))
        self.assertEqual(64, len({m['message_id'] for m in inbox['messages']}))
        self.broker.close()
        self.broker = Broker(self.path, 'https://example.com/mcp')
        self.assertEqual(64, len(self.broker.inbox('peer', 'peer-gpt', limit=100)['messages']))

    def test_server_client_grant_context_audited_without_secret_copy(self):
        ctx = self.context('owner')
        ctx['access_token'] = 'DO_NOT_STORE_SYNTHETIC_SECRET'
        ctx['Authorization'] = 'Bearer DO_NOT_STORE_SYNTHETIC_SECRET'
        registered = self.broker.register_peer('owner', 'owner-gpt', session_context=ctx)
        audit = registered['last_authentication_audit']['context']
        self.assertEqual('fixture-client', audit['client_id'])
        self.assertEqual('fixture-grant', audit['grant_id'])
        self.assertEqual('oauth_client_and_grant_audit', audit['binding_level'])
        self.assertFalse(audit['actual_gpt_session_verified'])
        msg = self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'bounded fixture', session_context=ctx)
        self.assertEqual('fixture-client', msg['origin_authentication_context']['client_id'])
        stored = '\n'.join(r[0] for r in self.broker._db.execute('SELECT auth_context FROM broker_auth_audit'))
        self.assertNotIn('DO_NOT_STORE_SYNTHETIC_SECRET', stored)
        self.assertNotIn('Authorization', stored)
        # Refresh/reconsent under the SAME bound client is auditable and cannot
        # rewrite the original message's immutable authentication provenance.
        self.broker.register_peer('owner', 'owner-gpt', session_context=self.context('owner', 'fixture-client', 'another-grant'))
        self.assertEqual('fixture-client', self.broker.status('owner', msg['message_id'])['origin_authentication_context']['client_id'])
        with self.assertRaisesRegex(PermissionError, 'peer_not_bound'):
            self.broker.register_peer('owner', 'owner-gpt', session_context=self.context('owner', 'another-client', 'another-grant'))

    def test_server_context_principal_resource_and_scope_mismatch_denied(self):
        for ctx in (self.context('peer'), {**self.context('owner'), 'resource': 'https://elsewhere.invalid/mcp'},
                    {**self.context('owner'), 'scope': 'another:scope'}, {'actor_id': 'owner'}):
            with self.assertRaises((PermissionError, ValueError)):
                self.broker.register_peer('owner', 'owner-gpt', session_context=ctx)
        self.assertFalse(self.broker.peers('owner')[0]['registered'])

    def test_messages_only_context_remains_narrow_without_scope_upcast(self):
        ctx = {**self.context('owner', 'local-agent-client', 'local-agent-grant'), 'scope': 'deus:messages'}
        registered = self.broker.register_peer('owner', 'local-messages-peer', kind='local_agent', session_context=ctx)
        self.assertEqual('deus:messages', registered['last_authentication_audit']['context']['scope'])
        self.assertFalse(registered['device_authorization_granted'])
        msg = self.broker.send('owner', 'local-messages-peer', 'peer-gpt', 'broker-only fixture', session_context=ctx)
        self.assertEqual('deus:messages', msg['origin_authentication_context']['scope'])
        self.assertNotIn('deus:command', msg['origin_authentication_context']['scope'])

    def test_same_actor_different_clients_cannot_claim_send_read_or_ack_peers(self):
        first = self.context('owner', 'first-client', 'first-grant')
        second = self.context('owner', 'second-client', 'second-grant')
        self.broker.register_peer('owner', 'owner-gpt', session_context=first)
        self.broker.register_peer('owner', 'agent-two', kind='local_agent', session_context=second)
        self.broker.register_peer('owner', 'private-recipient', kind='local_agent', session_context=first)
        msg = self.broker.send('owner', 'owner-gpt', 'private-recipient', 'bound private conversation', session_context=first)
        with self.assertRaises(PermissionError):
            self.broker.register_peer('owner', 'owner-gpt', session_context=second)
        with self.assertRaises(PermissionError):
            self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'forged source', session_context=second)
        with self.assertRaises(PermissionError):
            self.broker.inbox('owner', 'private-recipient', session_context=second)
        with self.assertRaises((KeyError, PermissionError)):
            self.broker.ack('owner', msg['message_id'], 'private-recipient', session_context=second)
        with self.assertRaises(KeyError):
            self.broker.status('owner', msg['message_id'], session_context=second)
        with self.assertRaises(KeyError):
            self.broker.thread('owner', msg['thread_id'], session_context=second)
        self.assertEqual([], self.broker.threads('owner', session_context=second))
        self.assertEqual(msg['message_id'], self.broker.inbox('owner', 'private-recipient', session_context=first)['messages'][0]['message_id'])
        self.broker.close()
        self.broker = Broker(self.path)
        with self.assertRaises(PermissionError):
            self.broker.inbox('owner', 'private-recipient', session_context=second)
        refreshed = {**first, 'grant_id': 'new-refreshed-grant'}
        received = self.broker.ack('owner', msg['message_id'], 'private-recipient', session_context=refreshed)
        self.assertEqual('received', received['message']['delivery_state'])

    def test_bound_child_parent_and_gpt_clients_have_isolated_return_inboxes(self):
        parent = self.context('owner', 'parent-client', 'parent-grant')
        child = {**self.context('owner', 'child-client', 'child-grant'), 'scope': 'deus:messages'}
        gpt = self.context('owner', 'gpt-client', 'gpt-grant')
        self.broker.register_peer('owner', 'owner-gpt', session_context=gpt)
        self.broker.register_peer('owner', 'real-parent-label', kind='hermes_parent', session_context=parent)
        self.broker.register_peer('owner', 'real-child-label', kind='hermes_child', parent_peer_id='real-parent-label', session_context=child)
        question = self.broker.send('owner', 'real-child-label', 'owner-gpt', 'bounded source packet', kind='consultation', session_context=child)
        answer = self.broker.send('owner', 'owner-gpt', 'real-child-label', 'result fixture', kind='result', reply_to=question['message_id'], session_context=gpt)
        parent_copy = self.broker.inbox('owner', 'real-parent-label', session_context=parent)['messages'][0]
        child_result = self.broker.inbox('owner', 'real-child-label', session_context=child)['messages'][0]
        self.assertEqual(answer['message_id'], child_result['message_id'])
        self.assertEqual(answer['message_id'], parent_copy['origin_message_id'])
        with self.assertRaises(PermissionError):
            self.broker.inbox('owner', 'real-parent-label', session_context=child)
        with self.assertRaises(KeyError):
            self.broker.status('owner', parent_copy['message_id'], session_context=child)
        parent_thread = self.broker.thread('owner', question['thread_id'], session_context=parent)
        self.assertEqual([parent_copy['message_id']], [m['message_id'] for m in parent_thread['messages']])

    def test_owner_local_rebind_needs_reference_and_preserves_origin_audit(self):
        old = self.context('owner', 'old-client', 'old-grant')
        new = self.context('owner', 'new-client', 'new-grant')
        self.broker.register_peer('owner', 'owner-gpt', session_context=old)
        with self.assertRaisesRegex(ValueError, 'explicit_owner_reference_required'):
            self.broker.owner_local_rebind_peer('owner', 'owner-gpt', 'new-client', '')
        receipt = self.broker.owner_local_rebind_peer('owner', 'owner-gpt', 'new-client', 'Synthetic owner-local rebind test; no remote gateway')
        self.assertEqual('old-client', receipt['previous_client_id'])
        self.assertFalse(receipt['remote_rebind_supported'])
        with self.assertRaises(PermissionError):
            self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'old client no longer owns peer', session_context=old)
        msg = self.broker.send('owner', 'owner-gpt', 'peer-gpt', 'new client owns peer', session_context=new)
        self.assertEqual('new-client', msg['origin_authentication_context']['client_id'])

    def test_legacy_peer_table_migrates_client_binding_without_deleting_peers(self):
        import sqlite3
        legacy_path = Path(self.directory.name) / 'legacy.sqlite3'
        db = sqlite3.connect(legacy_path)
        db.execute('CREATE TABLE broker_peers(peer_id TEXT PRIMARY KEY,owner_actor_id TEXT NOT NULL,kind TEXT NOT NULL,display_name TEXT NOT NULL,project_scope TEXT NOT NULL,parent_peer_id TEXT,device_id TEXT,registered INTEGER NOT NULL,reserved INTEGER NOT NULL,created_at REAL NOT NULL,last_seen REAL)')
        db.execute("INSERT INTO broker_peers VALUES('legacy-peer','owner','local_agent','Legacy','deus-os',NULL,NULL,1,0,1,NULL)")
        db.commit()
        db.close()
        migrated = Broker(legacy_path)
        try:
            peer = next(p for p in migrated.peers('owner') if p['peer_id'] == 'legacy-peer')
            self.assertIsNone(peer['bound_client_id'])
            bound = migrated.register_peer('owner', 'legacy-peer', kind='local_agent', session_context=self.context('owner'))
            self.assertEqual('fixture-client', bound['bound_client_id'])
        finally:
            migrated.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
