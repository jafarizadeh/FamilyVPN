"""Synthetic engine adapter and real Linux child lifetime tests (not Xray proof)."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from backend.bynet import private, runtime
from backend.bynet.errors import Error
from backend.bynet.guard import MAX_LEASE
from backend.bynet.profile import Settings
from backend.bynet.state import Store
from test_bynet_state import REQUEST

REPO = Path(__file__).resolve().parents[1]


def settings():
    return Settings("192.0.2.1", "synthetic.invalid", "synthetic", 19000, 19100,
                    "/synthetic/xray", "26.2.6", "/synthetic/certificate", "/synthetic/key")


class FakeWorker:
    def __init__(self):
        self.running, self.stopped, self.renewed = True, False, []

    def alive(self):
        return self.running

    def renew(self, seconds):
        self.renewed.append(seconds)

    def stop(self):
        self.running, self.stopped = False, True


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-runtime-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store.initialize(self.root)
        self.addCleanup(self.store.close)
        self.controller = runtime.Controller(self.store, settings())
        self.controller.pool = ThreadPoolExecutor(max_workers=4)
        self.addCleanup(self.controller.pool.shutdown)
        self.controller.ready = True
        self.controller.stop_event.set()  # Synthetic tests do not admit real engines.

    def attach(self, **changes):
        status, _ = self.store.create(dict(REQUEST, **changes))
        identity = status["id"]
        epoch, row = self.store.begin_epoch(identity)
        worker = FakeWorker()
        path = self.root / (str(row["slot"]) + ".json")
        private.write_new(path, "{}")
        self.controller.workers[identity] = epoch, worker, path
        return identity, epoch, worker

    def test_constructor_observes_committed_exposure_and_failure_is_uncertain(self):
        import sqlite3
        from types import SimpleNamespace
        identity = self.store.create(REQUEST)[0]["id"]
        self.controller.temp = SimpleNamespace(name=str(self.root))
        def construct(*args, **kwargs):
            self.assertTrue(self.store.db.in_transaction)
            import contextlib
            with contextlib.closing(sqlite3.connect(self.root / "state.sqlite3", timeout=0)) as reader:
                self.assertIsNotNone(reader.execute("SELECT current_epoch FROM devices WHERE id=?", (identity,)).fetchone()[0])
                self.assertFalse(reader.execute("SELECT 1 FROM meta WHERE key GLOB 'preflight:*'").fetchone())
                with self.assertRaises(sqlite3.OperationalError):
                    reader.execute("BEGIN IMMEDIATE")
            raise RuntimeError("synthetic partial construction")
        with mock.patch.object(runtime, "checked"), mock.patch.object(runtime, "probe_listener_port"), mock.patch.object(runtime, "Worker", side_effect=construct):
            with self.assertRaises(RuntimeError):
                self.controller._admit(self.store.get(identity))
        row = self.store.get(identity)
        self.assertTrue(row["fault"] and row["time_fault"] and row["accounting_uncertain"])
        self.assertEqual(row["reserved_bytes"], 1000)
        self.assertEqual(row["last_stop_reason"], "runtime_unavailable")

    def test_admission_rejects_enclosing_transaction_before_preflight(self):
        identity = self.store.create(REQUEST)[0]["id"]
        with self.store.transaction(), mock.patch.object(runtime, "Worker") as worker:
            with self.assertRaises(Error):
                self.controller._admit(self.store.get(identity))
            worker.assert_not_called()
            self.assertIsNone(self.store.get(identity)["current_epoch"])

    def test_policy_rechecked_after_exposure_commit(self):
        from types import SimpleNamespace
        self.controller.temp = SimpleNamespace(name=str(self.root))
        original = self.store.expose_epoch
        for action in ("revoke", "disable", "revision", "expire"):
            identity = self.store.create(REQUEST)[0]["id"]
            def expose(identity, epoch):
                original(identity, epoch)
                self.assertFalse(self.store.db.in_transaction)
                if action in ("revoke", "disable"):
                    self.store.mutate(identity, action, {})
                else:
                    self.store.mutate(identity, "renew", {"quota_bytes": 2000} if action == "revision" else {"expires_at": "2020-01-01T00:00:00Z"})
            with mock.patch.object(self.store, "expose_epoch", side_effect=expose), mock.patch.object(runtime, "checked"), mock.patch.object(runtime, "probe_listener_port"), mock.patch.object(runtime, "Worker") as worker:
                with self.assertRaises(Error):
                    self.controller._admit(self.store.get(identity))
                worker.assert_not_called()

    def test_worker_constructor_cleans_owned_process_on_initial_lease_failure(self):
        process = mock.Mock()
        with mock.patch.object(runtime.subprocess, "Popen", return_value=process), mock.patch.object(runtime.Worker, "renew", side_effect=RuntimeError("synthetic lease failure")):
            with self.assertRaises(RuntimeError):
                runtime.Worker("synthetic", self.root / "synthetic.json")
        process.stdin.close.assert_called_once()
        process.wait.assert_called_once()

    def test_two_devices_revoke_one_retains_other_worker_and_counters(self):
        first, epoch, a = self.attach()
        second, _, b = self.attach()
        with mock.patch.object(runtime, "stats", return_value=(10, 20)):
            self.controller.tick()
        self.store.mutate(first, "revoke", {})
        with mock.patch.object(runtime, "stats", return_value=(20, 40)):
            self.controller.tick()
        self.assertTrue(a.stopped)
        self.assertFalse(b.stopped)
        self.assertIs(self.controller.workers[second][1], b)
        self.assertEqual(self.store.status(first)["status"], "revoked")
        self.assertEqual(self.store.status(second)["used_bytes"], 60)
        self.assertEqual(self.store.status(second)["enforcement"], "available")
        self.assertTrue(self.store.db.execute("SELECT closed FROM epochs WHERE id=?", (epoch,)).fetchone()[0])

    def test_gate_outage_withdraws_acknowledgement_and_preserves_sessions(self):
        identity, epoch, worker = self.attach()
        self.controller.admission_options = ("/run/fixture/gate.sock", 1, 1)
        self.controller.admission = mock.Mock()
        self.controller.admission.healthy.return_value = True
        with mock.patch.object(runtime, "stats", return_value=(10, 20)):
            self.controller.tick()
        self.assertEqual(self.store.status(identity)["enforcement"], "available")

        pending = self.store.create(REQUEST)[0]["id"]
        self.controller.stop_event.clear()
        self.controller.admission.healthy.return_value = False
        with mock.patch.object(runtime, "stats", return_value=(20, 40)), \
             mock.patch.object(self.controller, "_admit") as admit:
            self.controller.tick()
            admit.assert_not_called()
        row = self.store.get(identity)
        self.assertEqual(self.store.status(identity)["enforcement"], "unavailable")
        self.assertEqual((row["current_epoch"], row["used_bytes"], row["reserved_bytes"]), (epoch, 60, 0))
        self.assertIsNone(row["lease_until"])
        self.assertIsNone(row["runtime_revision"])
        self.assertIsNone(self.store.get(pending)["current_epoch"])
        self.assertEqual(len(worker.renewed), 2)
        self.assertFalse(worker.stopped)

        self.controller.admission.healthy.return_value = True
        with mock.patch.object(runtime, "stats", return_value=(25, 45)), \
             mock.patch.object(self.controller, "_admit") as admit:
            self.controller.tick()
        self.assertEqual([call.args[0]["id"] for call in admit.call_args_list], [pending])
        self.assertIs(self.controller.workers[identity][1], worker)
        self.assertEqual(self.store.get(identity)["current_epoch"], epoch)
        self.assertEqual(self.store.status(identity)["enforcement"], "available")
        self.assertEqual(self.store.status(identity)["used_bytes"], 70)

        self.controller.admission.healthy.return_value = False
        self.store.mutate(identity, "revoke", {})
        with mock.patch.object(runtime, "stats", return_value=(25, 45)):
            self.controller.tick()
        self.assertTrue(worker.stopped)
        self.assertEqual(self.store.status(identity)["status"], "revoked")

    def test_quota_stops_only_affected_worker(self):
        first, _, a = self.attach(quota_bytes=25)
        second, _, b = self.attach()
        with mock.patch.object(runtime, "stats", return_value=(10, 20)):
            self.controller.tick()
        self.assertTrue(a.stopped)
        self.assertFalse(b.stopped)
        self.assertEqual(self.store.status(first)["status"], "exhausted")
        self.assertEqual(self.store.status(second)["used_bytes"], 30)

    def test_absolute_expiry_stops_existing_worker(self):
        identity, _, worker = self.attach()
        self.store.mutate(identity, "renew", {"expires_at": "2020-01-01T00:00:00Z"})
        with mock.patch.object(runtime, "stats", return_value=(0, 0)):
            self.controller.tick()
        self.assertTrue(worker.stopped)
        self.assertEqual(self.store.status(identity)["status"], "expired")

    def test_unavailable_stats_stop_worker_and_prevent_fresh_epoch(self):
        identity, epoch, worker = self.attach()
        self.store.account(identity, epoch, 20, 10)
        with mock.patch.object(runtime, "stats", side_effect=Error("unavailable", "Synthetic unavailable.", 503)):
            self.controller.tick()
        self.assertTrue(worker.stopped)
        self.assertEqual(self.store.status(identity)["enforcement"], "unavailable")
        self.assertEqual(self.store.status(identity)["used_bytes"], 30)
        with self.assertRaises(Error):
            self.store.begin_epoch(identity)

    def test_rollback_stops_without_resetting_quota(self):
        identity, epoch, worker = self.attach()
        self.store.account(identity, epoch, 100, 100)
        with mock.patch.object(runtime, "stats", return_value=(0, 0)):
            self.controller.tick()
        self.assertTrue(worker.stopped)
        self.assertEqual(self.store.status(identity)["used_bytes"], 200)
        self.assertTrue(self.store.get(identity)["fault"])

    def test_full_cycle_budget_checked_before_any_renewal(self):
        devices = [self.attach() for _ in range(20)]
        calls = []
        def counters(*_):
            calls.append(1)
            return 0, 0
        for _, _, worker in devices:
            original = worker.renew
            def renew(seconds, original=original):
                self.assertEqual(len(calls), 20)
                original(seconds)
            worker.renew = renew
        with mock.patch.object(runtime, "stats", side_effect=counters):
            self.controller.tick()
        self.assertTrue(all(worker.renewed for _, _, worker in devices))
        with mock.patch.object(runtime, "stats", return_value=(0, 0)), mock.patch.object(runtime.time, "monotonic", side_effect=[100] + [120] * 100):
            self.controller.tick()
        self.assertTrue(all(worker.stopped for _, _, worker in devices))

    def test_worker_deadline_caps_unactivated_duration_even_with_absolute_deadline(self):
        identity, _, _ = self.attach(validity_seconds=1, expires_at="2099-01-01T00:00:00Z")
        self.assertEqual(self.controller._seconds(self.store.get(identity), self.store.clock()), 1)

    def test_api_routing_and_server_side_destination_denial(self):
        _, _, _ = self.attach()
        row = self.store.runtime_rows()[0]
        cfg = runtime.config(settings(), row)
        self.assertEqual(cfg["log"]["loglevel"], "none")
        self.assertTrue(all(x["listen"] == "127.0.0.1" for x in cfg["inbounds"]))
        self.assertEqual(cfg["api"]["services"], ["StatsService"])
        rules = cfg["routing"]["rules"]
        self.assertEqual(rules[0], {"type": "field", "inboundTag": ["management"], "outboundTag": "api"})
        self.assertEqual(sum(r.get("outboundTag") == "api" for r in rules), 1)
        self.assertIn("::/0", rules[2]["ip"])
        self.assertIn("127.0.0.0/8", rules[2]["ip"])
        self.assertEqual(rules[1]["domain"], ["regexp:.*"])
        self.assertEqual(cfg["routing"]["domainStrategy"], "AsIs")
        self.assertEqual(cfg["outbounds"][0]["protocol"], "blackhole")
        self.assertEqual(rules[-1]["outboundTag"], "block")

    def test_stats_parser_high_water_no_reset_and_malformed_rejection(self):
        output = {"stat": [{"name": f"user>>>{runtime.EMAIL}>>>traffic>>>uplink", "value": "123"},
                           {"name": f"user>>>{runtime.EMAIL}>>>traffic>>>downlink", "value": 456}]}
        with mock.patch.object(runtime, "checked", return_value=json.dumps(output)) as checked:
            self.assertEqual(runtime.stats("synthetic", 19000), (123, 456))
            self.assertIn("-reset=false", checked.call_args.args[0])
        for invalid in ({"garbage": []}, {"stat": [{"name": "unrelated", "value": 1}]},
                        {"stat": [output["stat"][0], output["stat"][0]]}, {"stat": None},
                        {"stat": [{"name": output["stat"][0]["name"], "value": -1}]}):
            with mock.patch.object(runtime, "checked", return_value=json.dumps(invalid)):
                with self.assertRaises(Error):
                    runtime.stats("synthetic", 19000)

    def test_missing_binary_is_explicit_unavailable_without_admission(self):
        controller = runtime.Controller(self.store, settings())
        with self.assertRaises((Error, OSError)):
            controller.start()
        self.assertFalse(controller.ready)
        self.assertIsNone(controller.lock_fd)
        self.assertFalse(controller.workers)

    def test_runtime_lock_rejects_second_owner(self):
        import fcntl
        path = self.root / "runtime.lock"
        private.write_new(path, "")
        with path.open("r+") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(Error) as caught:
                runtime.Controller(self.store, settings()).start()
            self.assertEqual(caught.exception.code, "runtime_busy")

    def test_failed_first_admission_does_not_starve_second_device(self):
        identities = [self.store.create(REQUEST)[0]["id"] for _ in range(2)]
        self.controller.stop_event.clear()
        attempted = []
        def admit(row):
            attempted.append(row["id"])
            raise Error("unavailable", "Synthetic port conflict.", 503)
        with mock.patch.object(self.controller, "_admit", side_effect=admit):
            self.controller.tick()
            self.controller.tick()
        self.assertEqual(attempted, identities)

    def test_revoke_during_config_validation_prevents_worker_start(self):
        from types import SimpleNamespace
        identity = self.store.create(REQUEST)[0]["id"]
        self.controller.temp = SimpleNamespace(name=str(self.root))
        def validate(*_, **__):
            self.store.mutate(identity, "revoke", {})
            return ""
        with mock.patch.object(runtime, "checked", side_effect=validate), mock.patch.object(runtime.socket, "socket"), mock.patch.object(runtime, "Worker") as worker:
            with self.assertRaises(Error):
                self.controller._admit(self.store.get(identity))
            worker.assert_not_called()
        self.assertIsNone(self.store.get(identity)["current_epoch"])
        self.assertEqual(self.store.status(identity)["status"], "revoked")

    def test_preflight_revision_and_expiry_changes_require_fresh_admission(self):
        from types import SimpleNamespace
        self.controller.temp = SimpleNamespace(name=str(self.root))
        for change in ({"quota_bytes": 2000}, {"expires_at": "2020-01-01T00:00:00Z"}):
            identity = self.store.create(REQUEST)[0]["id"]
            def validate(*_, **__):
                self.store.mutate(identity, "renew", change)
                return ""
            with mock.patch.object(runtime, "checked", side_effect=validate), mock.patch.object(runtime.socket, "socket"), mock.patch.object(runtime, "Worker") as worker:
                with self.assertRaises(Error):
                    self.controller._admit(self.store.get(identity))
                worker.assert_not_called()
            self.assertEqual(self.store.status(identity)["last_stop_reason"], "preflight_denied")
            self.assertFalse(self.store.status(identity)["accounting_uncertain"])

    def test_scheduled_time_expiry_can_renew_without_resetting_measured_usage(self):
        identity, epoch, worker = self.attach(quota_bytes=None)
        self.store.account(identity, epoch, 20, 40)
        activated = self.store.status(identity)["activated_at"]
        self.store.mutate(identity, "renew", {"expires_at": "2020-01-01T00:00:00Z"})
        worker.running = False
        worker.expired = lambda _: True  # Explicit synthetic guard receipt.
        with mock.patch.object(runtime, "stats", side_effect=Error("unavailable", "Synthetic stopped stats.", 503)):
            self.controller.tick()
        status = self.store.status(identity)
        self.assertEqual(status["last_stop_reason"], "expired")
        self.assertTrue(status["accounting_uncertain"])
        self.assertFalse(self.store.get(identity)["fault"])
        self.store.mutate(identity, "renew", {"expires_at": "2099-01-01T00:00:00Z"})
        self.store.begin_epoch(identity)
        self.assertEqual(self.store.status(identity)["used_bytes"], 60)
        self.assertEqual(self.store.status(identity)["activated_at"], activated)
        sealed = self.store.db.execute("SELECT stop_reason,uncertain,up,down FROM epochs WHERE id=?", (epoch,)).fetchone()
        self.assertEqual(tuple(sealed), ("expired", 1, 20, 40))

    def test_scheduled_expiry_with_finite_quota_requires_audited_new_allowance(self):
        identity, epoch, worker = self.attach(quota_bytes=1000)
        self.store.account(identity, epoch, 20, 40)
        self.store.mutate(identity, "renew", {"expires_at": "2020-01-01T00:00:00Z"})
        worker.running = False
        worker.expired = lambda _: True
        with mock.patch.object(runtime, "stats", side_effect=Error("unavailable", "Synthetic stopped stats.", 503)):
            self.controller.tick()
        self.store.mutate(identity, "renew", {"expires_at": "2099-01-01T00:00:00Z", "quota_bytes": 1000})
        with self.assertRaises(Error):
            self.store.begin_epoch(identity)
        self.store.mutate(identity, "renew", {"quota_bytes": 2000})
        self.store.begin_epoch(identity)
        self.assertEqual(self.store.status(identity)["used_bytes"], 60)
        self.assertTrue(self.store.status(identity)["accounting_uncertain"])
        self.assertEqual(self.store.status(identity)["remaining_bytes"], 1000)
        self.assertEqual(self.store.status(identity)["reserved_bytes"], 940)
        audit = self.store.db.execute("SELECT action,measured_before,quota_before,quota_after FROM policy_audit WHERE device_id=?", (identity,)).fetchone()
        self.assertEqual(tuple(audit), ("new_allowance", 60, 1000, 2000))


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux parent-death signal semantics")
class GuardProcessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bynet-guard-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pidfile = self.root / "owned-child"

    def wait_for(self, test, timeout=3):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if test():
                return
            time.sleep(.02)
        self.fail("Owned synthetic process did not reach expected lifecycle state")

    def child_stopped(self):
        pid = int(self.pidfile.read_text())
        path = Path("/proc") / str(pid) / "stat"
        try:
            return path.read_text().split(") ", 1)[1][0] == "Z"
        except FileNotFoundError:
            return True

    def child_command(self):
        return [sys.executable, "-c", "import os,pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(60)", str(self.pidfile)]

    def guard(self, seconds):
        child = subprocess.Popen([sys.executable, "-m", "backend.bynet.guard", *self.child_command()],
                                 stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=REPO)
        self.addCleanup(self.cleanup_process, child)
        child.stdin.write(struct.pack("!d", time.monotonic() + seconds))
        child.stdin.flush()
        self.wait_for(self.pidfile.exists)
        return child

    @staticmethod
    def cleanup_process(child):
        if child.stdin and not child.stdin.closed:
            child.stdin.close()
        if child.poll() is None:
            child.send_signal(signal.SIGCONT)
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)
        else:
            child.wait()

    def test_expired_lease_stops_real_child_without_controller_cleanup(self):
        guard = self.guard(.4)
        self.assertEqual(guard.wait(timeout=3), runtime.EXPIRED)
        self.wait_for(self.child_stopped)

    def test_controller_pipe_eof_stops_child(self):
        guard = self.guard(4)
        guard.stdin.close()
        guard.wait(timeout=3)
        self.wait_for(self.child_stopped)

    def test_guard_death_kernel_kills_child(self):
        guard = self.guard(4)
        guard.kill()
        guard.wait(timeout=3)
        self.assertNotEqual(guard.returncode, runtime.EXPIRED)
        self.wait_for(self.child_stopped)

    def test_stalled_controller_does_not_extend_child_lifetime(self):
        source = '''import pathlib,subprocess,sys,struct,time
p=subprocess.Popen([sys.executable,"-m","backend.bynet.guard",*sys.argv[1:]],stdin=subprocess.PIPE)
try:
    while True:
        p.stdin.write(struct.pack("!d",time.monotonic()+.5));p.stdin.flush();time.sleep(.05)
finally:
    p.stdin.close();p.wait()
'''
        parent = subprocess.Popen([sys.executable, "-c", source, *self.child_command()], cwd=REPO,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.cleanup_process, parent)
        self.wait_for(self.pidfile.exists)
        parent.send_signal(signal.SIGSTOP)
        self.wait_for(self.child_stopped, timeout=3)


if __name__ == "__main__":
    unittest.main()
