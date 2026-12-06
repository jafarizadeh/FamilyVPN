"""Synthetic proof and protocol tests; no production state or credentials."""
import asyncio
import contextlib
import errno
import os
from pathlib import Path
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

from backend.bynet import admission, ingress
from backend.bynet.errors import Error
from backend.bynet.state import Store

REQUEST = dict(owner_label="fixture", label="fixture", platform="android",
               core_version="1.14.7", quota_bytes=1000, validity_seconds=600)
HASH = "a"*64
PORT = 21440


class ProofTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.clock = 1800000000.0
        self.store = Store.initialize(self.root, clock=lambda:self.clock,
                                      monotonic=lambda:self.clock)
        self.addCleanup(self.store.close)
        self.gate = admission.Gate(self.store, PORT, HASH)

    def enroll(self, **kw):
        d,_ = self.store.create(dict(REQUEST, **kw))
        row = self.store.get(d["id"])
        epoch,_ = self.store.begin_epoch(row["id"], preflight=True)
        self.store.expose_epoch(row["id"], epoch, gated=True)
        self.store.account(row["id"], epoch, 0, 0)
        self.store.acknowledge(row["id"], self.clock+7, HASH)
        return row["id"], epoch, PORT+row["slot"]

    def test_idle_launched_recovery(self):
        i,e,_ = self.enroll()
        self.assertTrue(self.store._is_untouched(self.store.get(i),e))
        self.store.recover(gated=True)
        r=self.store.get(i)
        self.assertEqual((r["used_bytes"],r["reserved_bytes"],r["fault"],r["time_fault"]), (0,0,0,0))
        self.assertIsNone(r["activated_at"])
        e,_=self.store.begin_epoch(i);self.store.close_epoch(i,e)

    def test_grant_committed_before_reply_and_conservative_recovery(self):
        i,e,p=self.enroll()
        self.gate.grant(p)
        with contextlib.closing(sqlite3.connect(self.root/"state.sqlite3")) as reader:
            self.assertIsNone(reader.execute("SELECT value FROM meta WHERE key=?",("untouched:"+e,)).fetchone())
        self.gate.grant(p)
        self.store.recover(gated=True)
        r=self.store.get(i)
        self.assertEqual((r["used_bytes"],r["reserved_bytes"],r["fault"],r["time_fault"]), (0,1000,1,1))
        self.assertIsNone(r["activated_at"])

    def test_legacy_recovery_cannot_use_proof(self):
        i,_,_=self.enroll()
        self.store.recover()
        self.assertEqual(self.store.get(i)["reserved_bytes"],1000)

    def test_malformed_and_nonzero_and_bad_samples_destroy_proof(self):
        for kind in ("malformed","positive","bad"):
            i,e,_=self.enroll()
            if kind=="malformed":
                self.store.db.execute("UPDATE meta SET value='{}' WHERE key=?",("untouched:"+e,))
            elif kind=="positive":
                self.store.account(i,e,12,34)
            else:
                with self.assertRaises(Error):
                    self.store.account(i,e,-1,0)
            self.assertFalse(self.store._is_untouched(self.store.get(i),e))
            self.store.recover(gated=True)
            self.assertTrue(self.store.get(i)["fault"])

    def test_stale_revoked_wrong_hash_and_nested_transaction_denied(self):
        i,e,p=self.enroll()
        with self.store.transaction(), self.assertRaises(Error):
            self.gate.grant(p)
        with self.assertRaises(Error):
            admission.Gate(self.store,PORT,"b"*64).grant(p)
        self.clock+=8
        with self.assertRaises(Error):self.gate.grant(p)
        self.store.acknowledge(i,self.clock+7,HASH)
        self.store.mutate(i,"revoke",{})
        with self.assertRaises(Error):self.gate.grant(p)

    def test_graceful_idle_close_preserves_old_usage(self):
        i,e,_=self.enroll()
        self.store.close_epoch(i,e,uncertain=True,block=True,gated=True)
        self.assertEqual(self.store.get(i)["reserved_bytes"],0)
        self.assertFalse(self.store.get(i)["fault"])


class ProtocolTests(unittest.TestCase):
    def serve(self, raw, *, uid=None, delayed=False):
        a,b=socket.socketpair()
        gate=mock.Mock()
        started=threading.Event()
        release=threading.Event()
        if delayed:
            def grant(_):
                started.set()
                if not release.wait(.7):raise RuntimeError()
            gate.grant.side_effect=grant
        server=admission.Server("/run/fixture/gate.sock",os.geteuid() if uid is None and os.geteuid() else (uid or 1),1,None,PORT,HASH)
        server.ingress_uid=os.geteuid() if uid is None else uid
        def peer():
            with a:server._serve(a,gate)
        t=threading.Thread(target=peer)
        t.start()
        try:
            with b:
                b.settimeout(1.5)
                try:
                    b.sendall(raw);b.shutdown(socket.SHUT_WR)
                except (BrokenPipeError, ConnectionResetError):
                    self.assertIsNotNone(uid)
                    return b"",gate
                if delayed:
                    self.assertTrue(started.wait(.3))
                    b.settimeout(.05)
                    with self.assertRaises(TimeoutError):b.recv(1)
                    release.set();b.settimeout(1.5)
                try:
                    result=b.recv(2)
                    self.assertEqual(b.recv(1),b"")
                except ConnectionResetError:
                    self.assertIsNotNone(uid)
                    result=b""
            return result,gate
        finally:
            release.set();t.join(2)
            self.assertFalse(t.is_alive())

    def test_exact_request_and_no_reply_before_grant(self):
        result,gate=self.serve(admission.request_bytes(PORT),delayed=True)
        self.assertEqual(result,admission.GRANTED);gate.grant.assert_called_once_with(PORT)

    def test_invalid_length_and_peer_denied(self):
        for raw in (b"",b"bad",admission.request_bytes(PORT)+b"x"):
            result,gate=self.serve(raw)
            self.assertEqual(result,b"");gate.grant.assert_not_called()
        result,gate=self.serve(admission.request_bytes(PORT),uid=os.geteuid()+1)
        self.assertEqual(result,b"");gate.grant.assert_not_called()


class ListenerTests(unittest.TestCase):
    def setUp(self):
        self.server = admission.Server("/run/fixture/gate.sock", 1, 1, None, PORT, HASH)
        self.server.thread = threading.current_thread()
        self.gate = mock.Mock()
        self.listener = mock.Mock()

    def test_resource_pressure_backs_off_and_resumes_on_same_listener(self):
        conn = mock.MagicMock()
        self.listener.accept.side_effect = [
            OSError(errno.EMFILE, "fixture"), OSError(errno.ENFILE, "fixture"),
            (conn, None), OSError(errno.EBADF, "fixture"),
        ]
        def waiting(seconds):
            self.assertGreater(seconds, 0)
            self.assertFalse(self.server.healthy())
        def serving(client, gate):
            self.assertTrue(self.server.healthy())
            self.assertIs(client, conn)
            self.assertIs(gate, self.gate)
        with mock.patch.object(self.server.stop, "wait", side_effect=waiting) as wait, \
             mock.patch.object(self.server, "_serve", side_effect=serving) as serve:
            self.server._run(self.gate, self.listener)
        self.assertEqual(wait.call_count, 2)
        serve.assert_called_once_with(conn, self.gate)
        self.assertEqual(self.listener.accept.call_count, 4)
        self.listener.close.assert_called_once_with()
        self.assertFalse(self.server.healthy())
        self.gate.store.close.assert_called_once_with()

    def test_shutdown_interrupts_retry_without_another_accept(self):
        self.listener.accept.side_effect = OSError(errno.EMFILE, "fixture")
        with mock.patch.object(self.server.stop, "wait", side_effect=lambda _: self.server.stop.set()):
            self.server._run(self.gate, self.listener)
        self.listener.accept.assert_called_once_with()
        self.assertFalse(self.server.healthy())
        self.gate.store.close.assert_called_once_with()


class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def test_no_transfer_on_denial(self):
        settings=ingress.Settings("192.168.9.9",(PORT,),65532,admission_socket="/run/fixture/gate.sock")
        relay=ingress.Relay(settings)
        relay.owners.verify=mock.AsyncMock(return_value=True)
        reader,writer,upreader,upwriter=(mock.Mock() for _ in range(4))
        for allowed in (False,True):
            with mock.patch.object(ingress.asyncio,"open_connection",new=mock.AsyncMock(return_value=(upreader,upwriter))) as connection, \
                 mock.patch.object(admission,"granted",new=mock.AsyncMock(return_value=allowed)) as grant, \
                 mock.patch.object(ingress,"transfer",new=mock.AsyncMock()) as transfer:
                await relay._session(PORT,reader,writer)
                connection.assert_awaited_once()
                grant.assert_awaited_once()
                if allowed:transfer.assert_awaited_once()
                else:transfer.assert_not_called()
