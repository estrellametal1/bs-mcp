"""Real dispatcher/thread/SQLite tests with a bounded lightweight local adapter.

These tests are not ChatGPT, remote device, or public transport acceptance.
"""
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dispatcher import Dispatcher, JobCancelled


TOOLS = ['cc_echo', 'cc_run_command', 'cc_diagnostic_wait']


def configuration(slots=128, device_slots=128, shell_slots=32):
    return {'global_slots': slots, 'poll_interval': .001, 'priority_aging_seconds': .01,
            'devices': [
                {'device_id': 'owner-desktop', 'online': True, 'max_concurrency': device_slots,
                 'class_limits': {'diagnostic': device_slots, 'shell': shell_slots}, 'capabilities': TOOLS},
                {'device_id': 'peer-desktop', 'online': False, 'max_concurrency': 32,
                 'class_limits': {'diagnostic': 32, 'shell': 8}, 'capabilities': []}],
            'initial_grants': [{'actor_id': 'owner', 'device_id': 'owner-desktop', 'tools': ['*'], 'work_classes': ['*']}]}


def until(predicate, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(.002)
    raise AssertionError('bounded condition timed out')


class DispatcherTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='deus-cc-dispatcher-')
        self.path = Path(self.directory.name) / 'jobs.sqlite3'
        self.instances = []

    def make(self, config=None, executor=None):
        d = Dispatcher(self.path, config or configuration(), executor or (lambda job, event: {'echo': job['arguments']}))
        self.instances.append(d)
        return d

    def tearDown(self):
        for d in reversed(self.instances):
            try:
                d.close()
            except sqlite3.ProgrammingError:
                pass
        self.directory.cleanup()

    def test_actor_device_denial_and_actor_owned_results(self):
        d = self.make()
        denied = d.submit('peer', 'cc_echo', {}, 'owner-desktop', 'diagnostic')
        self.assertEqual(('rejected', 'device_not_authorized'), (denied['state'], denied['error']))
        no_remote = d.submit('owner', 'cc_echo', {}, 'peer-desktop', 'diagnostic')
        self.assertEqual('device_not_authorized', no_remote['error'])
        missing = d.submit('owner', 'cc_echo', {}, 'unknown', 'diagnostic')
        self.assertEqual('device_not_found', missing['error'])
        d.start()
        accepted = d.submit('owner', 'cc_echo', {'value': 3}, 'owner-desktop', 'diagnostic')
        done = until(lambda: (j if (j := d.status('owner', accepted['job_id']))['terminal'] else None))
        self.assertEqual('completed', done['state'])
        with self.assertRaisesRegex(KeyError, 'job_not_found'):
            d.result('peer', accepted['job_id'])
        self.assertEqual([], d.devices('peer')[0]['capabilities'])

    def test_idempotency_prevents_replay_and_rejects_changed_payload(self):
        d = self.make()
        a = d.submit('owner', 'cc_echo', {'x': 1}, 'owner-desktop', 'diagnostic', idempotency_key='one')
        b = d.submit('owner', 'cc_echo', {'x': 1}, 'owner-desktop', 'diagnostic', idempotency_key='one')
        self.assertEqual(a['job_id'], b['job_id'])
        with self.assertRaisesRegex(ValueError, 'idempotency_key_payload_mismatch'):
            d.submit('owner', 'cc_echo', {'x': 2}, 'owner-desktop', 'diagnostic', idempotency_key='one')

    def test_empty_or_partial_grant_is_not_expanded_to_wildcard(self):
        d = self.make()
        d.grant('peer', 'owner-desktop', tools=[], work_classes=['diagnostic'])
        self.assertFalse(d.devices('peer')[0]['authorized'])
        self.assertEqual('device_not_authorized', d.submit('peer', 'cc_echo', {}, 'owner-desktop', 'diagnostic')['error'])
        d.grant('peer', 'owner-desktop', tools=['cc_echo'], work_classes=['diagnostic'])
        self.assertEqual(['cc_echo'], d.devices('peer')[0]['capabilities'])
        self.assertEqual('device_not_authorized', d.submit('peer', 'cc_run_command', {}, 'owner-desktop', 'shell')['error'])
        with self.assertRaisesRegex(ValueError, 'grant_permissions_must_be_string_lists'):
            d.grant('peer', 'owner-desktop', tools='cc_*')

    def test_restart_preserves_explicit_owner_offline_state(self):
        d = self.make()
        d.set_device_online('owner-desktop', False)
        d.close()
        self.instances.remove(d)
        fresh = self.make(configuration())
        self.assertFalse(fresh.devices('owner')[0]['online'])
        self.assertEqual('device_offline', fresh.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')['error'])
        fresh.set_device_online('owner-desktop', True)
        self.assertEqual('queued', fresh.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')['state'])

    def test_shell_cap_excess_queued_control_outside_pool(self):
        release = threading.Event()
        def executor(job, cancel):
            while not release.wait(.01):
                if cancel.is_set():
                    raise JobCancelled()
            return {'done': True}
        d = self.make(executor=executor)
        jobs = [d.submit('owner', 'cc_run_command', {}, 'owner-desktop', 'shell') for _ in range(64)]
        d.start()
        until(lambda: d.metrics()['active_execution'] == 32)
        self.assertEqual(32, d.metrics()['queued'])
        start = time.monotonic()
        cancelled = d.cancel('owner', jobs[-1]['job_id'])
        self.assertEqual('cancelled', cancelled['state'])
        self.assertLess(time.monotonic() - start, .5)
        release.set()
        until(lambda: d.metrics()['states'].get('completed') == 63)

    def test_round_robin_fairness_and_priority_within_actor(self):
        order = []
        lock = threading.Lock()
        def executor(job, event):
            with lock:
                order.append((job['actor_id'], job['arguments']['number']))
            time.sleep(.005)
            return {'done': True}
        d = self.make(configuration(slots=1, device_slots=1), executor)
        d.grant('peer', 'owner-desktop')  # Explicit test-only destination authorization.
        for i in range(6):
            d.submit('owner', 'cc_echo', {'number': i}, 'owner-desktop', 'diagnostic')
        for i in range(3):
            d.submit('peer', 'cc_echo', {'number': i}, 'owner-desktop', 'diagnostic', priority=10 if i == 2 else 0)
        d.start()
        until(lambda: len(order) == 9)
        self.assertEqual(['owner', 'peer', 'owner', 'peer', 'owner', 'peer'], [x[0] for x in order[:6]])
        self.assertEqual(2, order[1][1])

    def test_stop_revoke_and_restart_do_not_regrant(self):
        release = threading.Event()
        def executor(job, cancel):
            while not release.wait(.01):
                if cancel.is_set():
                    raise JobCancelled()
            return {'done': True}
        d = self.make(configuration(slots=1, device_slots=1), executor)
        first = d.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')
        second = d.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')
        d.start()
        until(lambda: d.status('owner', first['job_id'])['state'] == 'running')
        stopped = d.stop(actor_id='owner')
        self.assertTrue(stopped['stop_latched'])
        until(lambda: d.status('owner', first['job_id'])['state'] == 'cancelled')
        self.assertEqual('cancelled', d.status('owner', second['job_id'])['state'])
        self.assertEqual('stop_latched', d.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')['error'])
        d.revoke('owner', 'owner-desktop')
        d.close()
        self.instances.remove(d)
        fresh = self.make(configuration(slots=1, device_slots=1))
        fresh.resume(actor_id='owner')
        self.assertEqual('device_not_authorized', fresh.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')['error'])

    def test_restart_marks_uncertain_running_failed_and_never_replays(self):
        d = self.make()
        a = d.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')
        # Simulate the durable state left by a process that died mid-operation.
        d._db.execute("UPDATE cc_jobs SET state='running',started_at=? WHERE job_id=?", (time.time(), a['job_id']))
        calls = []
        d.executor = lambda job, event: calls.append(job)
        d.start()
        result = d.status('owner', a['job_id'])
        self.assertEqual('failed', result['state'])
        self.assertEqual('interrupted_by_gateway_restart', result['error'])
        self.assertEqual([], calls)

    def test_device_stop_cancels_all_destination_jobs_but_not_other_devices(self):
        d = self.make()
        d.grant('peer', 'owner-desktop')
        d.register_device({'device_id': 'isolated-test-device', 'online': True, 'max_concurrency': 1,
                           'class_limits': {'diagnostic': 1}, 'capabilities': TOOLS})
        d.grant('owner', 'isolated-test-device')
        a = d.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')
        b = d.submit('peer', 'cc_echo', {}, 'owner-desktop', 'diagnostic')
        other = d.submit('owner', 'cc_echo', {}, 'isolated-test-device', 'diagnostic')
        d.stop(actor_id='owner', device_id='owner-desktop')
        self.assertEqual('cancelled', d.status('owner', a['job_id'])['state'])
        self.assertEqual('cancelled', d.status('peer', b['job_id'])['state'])
        self.assertEqual('queued', d.status('owner', other['job_id'])['state'])

    def test_device_offline_and_load_aware_auto_placement(self):
        d = self.make()
        d.grant('owner', 'peer-desktop')
        offline = d.submit('owner', 'cc_echo', {}, 'peer-desktop', 'diagnostic')
        self.assertEqual('device_offline', offline['error'])
        # Pure local stub device; no machine or remote transport is contacted.
        d.register_device({'device_id': 'test-device', 'online': True, 'max_concurrency': 128,
                           'class_limits': {'diagnostic': 128}, 'capabilities': TOOLS})
        d.grant('owner', 'test-device')
        assigned = [d.submit('owner', 'cc_echo', {}, work_class='diagnostic')['device_id'] for _ in range(8)]
        self.assertEqual(4, assigned.count('owner-desktop'))
        self.assertEqual(4, assigned.count('test-device'))
        self.assertNotIn('peer-desktop', assigned)

    def test_ignored_cancel_is_not_reported_as_cancelled(self):
        entered = threading.Event()
        release = threading.Event()
        def executor(job, event):
            entered.set()
            release.wait(2)
            return {'already_completed': True}
        d = self.make(executor=executor)
        d.start()
        job = d.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')
        self.assertTrue(entered.wait(2))
        self.assertEqual('running', d.cancel('owner', job['job_id'])['state'])
        release.set()
        final = until(lambda: (j if (j := d.status('owner', job['job_id']))['terminal'] else None))
        self.assertEqual('completed', final['state'])
        self.assertTrue(final['cancel_requested'])

    def test_resource_pressure_retains_queue_without_execution_claim(self):
        gate_open = threading.Event()
        config = configuration()
        config['resource_gate'] = lambda job, device: True if gate_open.is_set() else 'host_memory_pressure'
        d = self.make(config)
        d.start()
        job = d.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')
        until(lambda: d.status('owner', job['job_id'])['blocked_reason'] == 'host_memory_pressure')
        self.assertEqual('queued', d.status('owner', job['job_id'])['state'])
        self.assertEqual(0, d.metrics()['active_execution'])
        self.assertEqual(0, d.metrics()['reserved_work_slots'])
        gate_open.set()
        until(lambda: d.status('owner', job['job_id'])['state'] == 'completed')

    def test_structured_executor_failure_retains_result_and_error(self):
        d = self.make(executor=lambda job, event: {'failed': True, 'error': 'command_exit_nonzero', 'exit_code': 7, 'stdout': 'bounded fixture'})
        d.start()
        job = d.submit('owner', 'cc_echo', {}, 'owner-desktop', 'diagnostic')
        final = until(lambda: (j if (j := d.status('owner', job['job_id']))['terminal'] else None))
        self.assertEqual('failed', final['state'])
        self.assertEqual('command_exit_nonzero', final['error'])
        self.assertEqual(7, final['result']['exit_code'])
        self.assertEqual('bounded fixture', final['result']['stdout'])

    def test_duplicate_dispatcher_refused_before_shared_db_mutations(self):
        d = self.make()
        d.start()
        with self.assertRaisesRegex(RuntimeError, 'another_dispatcher_owns_database'):
            Dispatcher(self.path, configuration(), lambda job, event: {})

    def test_progressive_lightweight_16_32_64_128_observed_active(self):
        measurements = []
        for count in (16, 32, 64, 128):
            path = Path(self.directory.name) / ('load-' + str(count) + '.sqlite3')
            release = threading.Event()
            observed = {'active': 0, 'peak': 0}
            lock = threading.Lock()
            def executor(job, event):
                with lock:
                    observed['active'] += 1
                    observed['peak'] = max(observed['peak'], observed['active'])
                try:
                    while not release.wait(.01):
                        if event.is_set():
                            raise JobCancelled()
                    return {'lightweight': True}
                finally:
                    with lock:
                        observed['active'] -= 1
            d = Dispatcher(path, configuration(), executor)
            self.instances.append(d)
            started = time.monotonic()
            jobs = [d.submit('owner', 'cc_diagnostic_wait', {}, 'owner-desktop', 'diagnostic') for _ in range(count)]
            cpu0 = time.process_time()
            d.start()
            until(lambda: observed['peak'] == count, timeout=15)
            active_snapshot = d.metrics()
            release.set()
            until(lambda: d.metrics()['states'].get('completed') == count, timeout=10)
            elapsed = time.monotonic() - started
            latencies = [d.status('owner', j['job_id'])['started_at'] - j['submitted_at'] for j in jobs]
            measurements.append({'logical_workloads': count, 'observed_executor_peak': observed['peak'],
                                 'active_snapshot': active_snapshot['active_execution'], 'queued_snapshot': active_snapshot['queued'],
                                 'completed': count, 'errors': 0, 'elapsed_seconds': elapsed,
                                 'completion_throughput_per_second': count / elapsed, 'process_cpu_seconds': time.process_time() - cpu0,
                                 'dispatch_latency_max_seconds': max(latencies), 'dispatch_latency_mean_seconds': sum(latencies) / len(latencies),
                                 'scope': 'real dispatcher and local threads, bounded Event-wait stub adapter; not shell/inference/remote/ChatGPT acceptance'})
            d.close()
            self.instances.remove(d)
        output = Path(__file__).with_name('dispatcher_lightweight_measurements.json')
        output.write_text(json.dumps(measurements, indent=2), encoding='utf-8')
        self.assertEqual([16, 32, 64, 128], [r['observed_executor_peak'] for r in measurements])


if __name__ == '__main__':
    unittest.main(verbosity=2)
