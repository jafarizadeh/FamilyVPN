"""Bounded public socket drain checks, with no operational network or state."""
import socket
import unittest
from unittest import mock

from backend.bynet import http


class PublicResponseDrainTests(unittest.TestCase):
    def test_half_close_before_wait_and_queue_completion(self):
        sock = mock.Mock()
        with mock.patch.object(http.sys, "platform", "linux"), \
                mock.patch.object(http, "pending_output", side_effect=[32768, 512, 0]) as queue, \
                mock.patch.object(http.time, "monotonic", side_effect=[100, 100.01, 100.02]), \
                mock.patch.object(http.time, "sleep") as sleep:
            http.drain_public_response(sock)
        sock.shutdown.assert_called_once_with(socket.SHUT_WR)
        self.assertEqual(queue.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        sock.close.assert_not_called()  # The worker owns close and slot release.

    def test_stalled_ack_wait_is_bounded(self):
        sock = mock.Mock()
        with mock.patch.object(http.sys, "platform", "linux"), \
                mock.patch.object(http, "pending_output", return_value=123) as queue, \
                mock.patch.object(http.time, "monotonic", side_effect=[100, 101.995, 102.001]), \
                mock.patch.object(http.time, "sleep") as sleep:
            http.drain_public_response(sock)
        self.assertEqual(queue.call_count, 2)
        self.assertEqual(sleep.call_count, 1)
        self.assertLessEqual(sleep.call_args.args[0], http.PUBLIC_DRAIN_POLL_SECONDS)

    def test_disconnect_and_non_linux(self):
        sock = mock.Mock()
        sock.shutdown.side_effect = OSError("synthetic disconnect")
        with mock.patch.object(http, "pending_output") as queue:
            http.drain_public_response(sock)
            queue.assert_not_called()
        sock.shutdown.side_effect = None
        with mock.patch.object(http.sys, "platform", "darwin"), mock.patch.object(http, "pending_output") as queue:
            http.drain_public_response(sock)
            queue.assert_not_called()

    def test_ioctl_failure_returns_without_delay(self):
        with mock.patch.object(http.sys, "platform", "linux"), \
                mock.patch.object(http, "pending_output", side_effect=OSError("synthetic ioctl failure")), \
                mock.patch.object(http.time, "sleep") as sleep:
            http.drain_public_response(mock.Mock())
            sleep.assert_not_called()
