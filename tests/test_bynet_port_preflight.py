"""Real loopback checks for fast restart without sharing another listener."""
import errno
import socket
import sys
import unittest
from contextlib import closing

from backend.bynet.runtime import probe_listener_port


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux listener lifecycle")
class ListenerPreflight(unittest.TestCase):
    def listener(self):
        try:
            server = socket.socket()
            self.addCleanup(server.close)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(1)
            return server
        except PermissionError:
            self.skipTest("Environment forbids loopback sockets")

    def test_existing_listener_is_rejected_and_still_serves(self):
        server = self.listener()
        port = server.getsockname()[1]
        with self.assertRaises(OSError) as caught:
            probe_listener_port(port)
        self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
        self.assertEqual(server.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1)
        with closing(socket.create_connection(("127.0.0.1", port), timeout=1)) as client:
            peer, _ = server.accept()
            with closing(peer):
                peer.sendall(b"still-owned")
                self.assertEqual(client.recv(32), b"still-owned")

    def test_recently_closed_server_can_restart_without_waiting(self):
        server = self.listener()
        port = server.getsockname()[1]
        client = socket.create_connection(("127.0.0.1", port), timeout=1)
        self.addCleanup(client.close)
        peer, _ = server.accept()
        self.addCleanup(peer.close)
        # The server closes first, so its established endpoint enters TIME_WAIT.
        peer.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1), b"")
        client.close()
        peer.close()
        server.close()
        with socket.socket() as legacy:
            with self.assertRaises(OSError) as caught:
                legacy.bind(("127.0.0.1", port))
            self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
        probe_listener_port(port)
        # The probe must release its own listener for the real worker.
        with socket.socket() as replacement:
            replacement.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            replacement.bind(("127.0.0.1", port))
            replacement.listen(1)
            self.assertEqual(replacement.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1)


if __name__ == "__main__":
    unittest.main()
