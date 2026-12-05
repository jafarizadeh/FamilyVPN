"""Synthetic deterministic pacing and disposable local control tests only."""
import asyncio
import heapq
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from backend.bynet.bandwidth import Client, Control, Limiter, QUANTUM, policy
from backend.bynet.errors import Error


class Clock:
    def __init__(self):
        self.now = 0
        self.events = []
        self.serial = 0

    def time(self):
        return self.now

    def create_future(self):
        return asyncio.get_running_loop().create_future()

    def call_later(self, delay, callback):
        class Handle:
            cancelled = False
            def cancel(self):
                self.cancelled = True
        handle = Handle()
        self.serial += 1
        heapq.heappush(self.events, (self.now + delay, self.serial, handle, callback))
        return handle

    def advance(self, seconds):
        target = self.now + seconds
        while self.events and self.events[0][0] <= target:
            when, _, handle, callback = heapq.heappop(self.events)
            self.now = when
            if not handle.cancelled:
                callback()
        self.now = target


class Pacing(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.clock = Clock()
        self.limiter = Limiter(4, loop=self.clock)
        self.addCleanup(self.limiter.close)

    async def enqueue(self, size=QUANTUM):
        task = asyncio.create_task(self.limiter.acquire(size))
        self.addAsyncCleanup(self.finish, task)
        await asyncio.sleep(0)
        return task

    async def finish(self, task):
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    async def test_unlimited_has_no_wait_or_timer(self):
        with patch.object(self.clock, 'create_future', side_effect=AssertionError), patch.object(self.clock, 'call_later', side_effect=AssertionError):
            for _ in range(1000):
                await self.limiter.acquire(QUANTUM)
        self.assertEqual(self.limiter.status(), {'mode':'unlimited','mbps':None,'remaining_seconds':None})

    async def test_aggregate_fifo_burst_and_no_idle_credit(self):
        self.clock.advance(10000)
        self.limiter.configure({'mode':'capped','mbps':1,'minutes':1})
        tasks = [await self.enqueue() for _ in range(4)]  # upload/download of two sessions
        self.assertFalse(any(t.done() for t in tasks))
        for i in range(4):
            self.clock.advance(QUANTUM / 125000 + .000001)
            await asyncio.sleep(0)
            self.assertEqual([t.done() for t in tasks], [j <= i for j in range(4)])
        self.clock.advance(10)
        await self.limiter.acquire(QUANTUM)  # Only one quantum saved during capped idle.
        task = await self.enqueue()
        self.assertFalse(task.done())

    async def test_release_expiry_and_toggle_no_stale_waits(self):
        self.limiter.configure({'mode':'capped','mbps':1,'minutes':1})
        tasks = [await self.enqueue() for _ in range(3)]
        self.limiter.configure({'mode':'unlimited'})
        await asyncio.gather(*tasks)
        self.assertEqual(len(self.limiter.queue), 0)
        self.assertIsNone(self.limiter.timer)
        self.limiter.configure({'mode':'capped','mbps':1,'minutes':1})
        self.clock.advance(59.999)
        await self.limiter.acquire(QUANTUM)
        task = await self.enqueue()
        self.clock.advance(.0011)
        await task
        self.assertEqual(self.limiter.status()['mode'], 'unlimited')
        self.assertIsNone(self.limiter.timer)

    async def test_cancellation_capacity_and_rate_change(self):
        self.limiter.configure({'mode':'capped','mbps':1,'minutes':1})
        tasks = [await self.enqueue() for _ in range(4)]
        with self.assertRaises(RuntimeError):
            await self.limiter.acquire(1)
        tasks[0].cancel()
        await asyncio.gather(tasks[0], return_exceptions=True)
        self.assertEqual(len(self.limiter.queue), 3)
        self.limiter.configure({'mode':'capped','mbps':1000,'minutes':2})
        self.clock.advance(QUANTUM / 125000000)
        await asyncio.sleep(0)
        self.assertTrue(tasks[1].done())
        self.assertFalse(tasks[2].done())
        self.limiter.close()
        await asyncio.gather(*tasks[1:])

    async def test_strict_policy_and_restart_default(self):
        for data in ({}, [], {'mode':'unlimited','mbps':1}, {'mode':'capped','mbps':True,'minutes':1},
                     {'mode':'capped','mbps':1,'minutes':1.0}, {'mode':'capped','mbps':0,'minutes':1},
                     {'mode':'capped','mbps':1001,'minutes':1}, {'mode':'capped','mbps':1,'minutes':241},
                     {'mode':'capped','mbps':1,'minutes':0}):
            with self.subTest(data=data), self.assertRaises(Error):
                policy(data)
        self.limiter.configure({'mode':'capped','mbps':1000,'minutes':240})
        self.assertEqual(Limiter(2, loop=self.clock).status()['mode'], 'unlimited')


@unittest.skipUnless(hasattr(socket, 'SO_PEERCRED'), 'Linux credentials required')
class LocalControl(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bynet-bandwidth-')
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        root.chmod(0o750)
        self.path = str(root / 'control.sock')
        self.limiter = Limiter(8)
        self.addCleanup(self.limiter.close)
        self.control = Control(self.limiter, self.path, os.geteuid(), os.getegid())
        try:
            await self.control.start()
        except PermissionError:
            self.skipTest('Sandbox prohibits disposable Unix socket binding')
        self.addAsyncCleanup(self.control.close)
        self.client = Client(self.path, os.geteuid())

    async def exchange(self, raw):
        reader, writer = await asyncio.open_unix_connection(self.path)
        try:
            writer.write(raw)
            await writer.drain()
            return await asyncio.wait_for(reader.read(), 2)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_actual_peer_and_private_modes(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o660)
        self.assertEqual((await asyncio.to_thread(self.client.request))['mode'], 'unlimited')
        result = await asyncio.to_thread(self.client.request, {'mode':'capped','mbps':4,'minutes':2})
        self.assertEqual(result, {'mode':'capped','mbps':4,'remaining_seconds':120})
        self.control.api_uid = os.geteuid() + 1
        self.assertEqual(await self.exchange(b'{"op":"set","policy":{"mode":"unlimited"}}\n'), b'')
        self.assertEqual(self.limiter.status()['mode'], 'capped')
        self.control.api_uid = os.geteuid()
        self.assertEqual((await asyncio.to_thread(self.client.request, {'mode':'unlimited'}))['mode'], 'unlimited')
        with self.assertRaises(Error):
            await asyncio.to_thread(Client(self.path, os.geteuid()+1).request)

    async def test_malformed_bounded_and_deadline(self):
        for raw in (b'[]\n', b'{"op":"status","op":"status"}\n', b'{"op":"status","x":0}\n',
                    b'\xff\n', b'{"op":"set","policy":{"mode":"capped","mbps":true,"minutes":1}}\n',
                    b' ' * 513 + b'\n'):
            with self.subTest(raw=raw):
                self.assertEqual(await self.exchange(raw), b'')
        with patch('backend.bynet.bandwidth.DEADLINE', .02):
            self.assertEqual(await self.exchange(b'{'), b'')
        self.assertEqual(self.limiter.status()['mode'], 'unlimited')

    async def test_connection_bound_and_cleanup(self):
        pairs = [await asyncio.open_unix_connection(self.path) for _ in range(5)]
        try:
            await asyncio.sleep(.01)
            self.assertLessEqual(len(self.control.tasks), 4)
            self.assertEqual(await asyncio.wait_for(pairs[-1][0].read(), 1), b'')
            await self.control.close()
            self.assertFalse(Path(self.path).exists())
            self.assertFalse(self.control.tasks)
        finally:
            for _, writer in pairs:
                writer.close()
                await writer.wait_closed()

    async def test_unsafe_destination_rejected_without_removal(self):
        other = Control(self.limiter, self.path, os.geteuid(), os.getegid())
        with self.assertRaises(Error):
            await other.start()
        self.assertTrue(Path(self.path).exists())
        await self.control.close()
        Path(self.path).write_text('synthetic sentinel')
        with self.assertRaises(Error):
            await other.start()
        self.assertEqual(Path(self.path).read_text(), 'synthetic sentinel')
        Path(self.path).unlink()
        Path(self.path).parent.chmod(0o770)
        with self.assertRaises(Error):
            await other.start()


class MemoryControl(unittest.IsolatedAsyncioTestCase):
    async def test_authorization_and_strict_wire_without_listener(self):
        import struct
        from unittest.mock import Mock
        limiter = Limiter(4)
        self.addCleanup(limiter.close)
        control = Control(limiter, '/synthetic/control.sock', 1234, 1234)
        async def submit(raw, uid=1234):
            reader = asyncio.StreamReader(limit=512)
            reader.feed_data(raw)
            reader.feed_eof()
            peer = Mock()
            peer.getsockopt.return_value = struct.pack('3i', 10, uid, 1234)
            writer = Mock()
            writer.get_extra_info.return_value = peer
            writer.drain = unittest.mock.AsyncMock()
            await control._request(reader, writer)
            peer.getsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            return json.loads(writer.write.call_args.args[0])
        raw = b'{"op":"set","policy":{"mode":"capped","mbps":1,"minutes":2}}\n'
        with self.assertRaises(Error):
            await submit(raw, uid=4321)
        self.assertEqual(limiter.status()['mode'], 'unlimited')
        self.assertEqual((await submit(raw))['mode'], 'capped')
        for raw in (b'[]\n', b'{"op":"status","op":"status"}\n', b'{"op":"status","extra":1}\n',
                    b'\xff\n', b'{"op":"status"}', b' ' * 513 + b'\n',
                    b'{"op":"set","policy":{"mode":"capped","mbps":NaN,"minutes":2}}\n'):
            with self.subTest(raw=raw), self.assertRaises((Error, ValueError)):
                await submit(raw)
        self.assertEqual(limiter.status()['mbps'], 1)
        self.assertEqual((await submit(b'{"op":"set","policy":{"mode":"unlimited"}}\n'))['mode'], 'unlimited')

    async def test_deadline_and_slots_without_listener(self):
        from unittest.mock import Mock, AsyncMock
        limiter = Limiter(4)
        control = Control(limiter, '/synthetic/control.sock', 1234, 1234)
        writers = [Mock() for _ in range(5)]
        readers = [asyncio.StreamReader() for _ in range(5)]
        control._request = AsyncMock(side_effect=lambda *args: None)
        async def blocked(*args):
            await asyncio.Future()
        control._request.side_effect = blocked
        with patch('backend.bynet.bandwidth.DEADLINE', .01):
            for reader, writer in zip(readers, writers):
                control._accept(reader, writer)
            self.assertEqual(len(control.tasks), 4)
            writers[-1].transport.abort.assert_called_once()
            await asyncio.gather(*control.tasks)
        for writer in writers:
            writer.transport.abort.assert_called_once()
        self.assertFalse(control.tasks)


class MemoryTransfer(unittest.IsolatedAsyncioTestCase):
    async def test_both_directions_share_budget_waits_are_not_idle_and_restore(self):
        from backend.bynet.ingress import transfer
        class Writer:
            def __init__(self):
                self.output = bytearray()
                self.transport = self
            def get_write_buffer_size(self):
                return 0
            def write(self, data):
                self.output.extend(data)
            async def drain(self):
                pass
            def write_eof(self):
                pass
            def close(self):
                pass
            async def wait_closed(self):
                pass
        clock = Clock()
        limiter = Limiter(4, loop=clock)
        limiter.configure({'mode':'capped','mbps':1,'minutes':1})
        pairs = []
        for _ in range(4):
            reader = asyncio.StreamReader()
            reader.feed_data(b'x' * QUANTUM)
            reader.feed_eof()
            pairs.append((reader, Writer()))
        tasks = [asyncio.create_task(transfer(pairs[0], pairs[1], .01, limiter)),
                 asyncio.create_task(transfer(pairs[2], pairs[3], .01, limiter))]
        try:
            await asyncio.sleep(.04)  # Four idle periods; pacing must retain sessions.
            self.assertEqual(len(limiter.queue), 4)
            self.assertFalse(any(t.done() for t in tasks))
            clock.advance(QUANTUM / 125000 + .000001)
            await asyncio.sleep(0)
            self.assertEqual(sum(len(w.output) for _, w in pairs), QUANTUM)
            limiter.configure({'mode':'unlimited'})
            self.assertEqual(await asyncio.gather(*tasks), [True, True])
            self.assertEqual([len(w.output) for _, w in pairs], [QUANTUM] * 4)
            self.assertFalse(limiter.queue)
        finally:
            limiter.close()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
