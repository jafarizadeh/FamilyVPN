"""Offline synthetic observations and wire mocks; no external connections."""

import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import ssl
import unittest
from unittest.mock import Mock, PropertyMock, patch


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).resolve().parents[1] / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


observer = load("bynet_wan_observer")
guard = load("bynet_wan_guard")
ADDRESS = "198.51.100.2"
SOURCE = "192.0.2.10"
NAME = "home.example"


def dns(name=NAME, address=ADDRESS):
    return {"Status": 0, "TC": False, "CD": False, "AD": True,
            "Question": [{"name": name + ".", "type": 1}],
            "Answer": [{"name": name + ".", "type": 1, "TTL": 60, "data": address}]}


def encoded(data):
    return json.dumps(data).encode()


def response(service, *_):
    return ADDRESS.encode() + b"\n" if service.startswith("reflector") else encoded(dns())


def planned(observations):
    return guard.plan({"mode": "initial", "uid": 23456, "interface": "wan-test0",
                       "hostname": NAME, "initial_home": "192.0.2.1", "history": [],
                       "history_exhausted": False, **observations})


class WireSocket:
    def __init__(self, owner):
        self.owner = owner
        self.payload = b""
        self.bound = None
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True

    def bind(self, source):
        self.bound = source

    def settimeout(self, timeout):
        assert 0 < timeout <= observer.REQUEST_SECONDS

    def connect(self, destination):
        assert self.bound == (SOURCE, 0)
        ipaddress.IPv4Address(destination[0])
        assert destination[1] == 443

    def sendall(self, request):
        self.owner.requests.append(request)
        self.payload = self.owner.wire

    def recv_into(self, buffer, length):
        count = min(length, len(self.payload))
        buffer[:count] = self.payload[:count]
        self.payload = self.payload[count:]
        return count


class ObserverTests(unittest.TestCase):
    def setUp(self):
        # No production validation bypass: TEST-NET allowance exists only here.
        self.global_mock = patch.object(ipaddress.IPv4Address, "is_global",
                                        new_callable=PropertyMock, return_value=True)
        self.global_mock.start()
        self.addCleanup(self.global_mock.stop)
        no_network = patch.object(observer.socket, "socket", side_effect=AssertionError("network forbidden"))
        no_network.start()
        self.addCleanup(no_network.stop)

    def collect(self, transport=response, clock=None):
        if clock is None:
            clock = Mock(side_effect=range(20000, 30000, 10))
        return observer.collect(NAME, SOURCE, transport=transport, clock=clock)

    def test_fixed_independent_sources_and_planner_compatibility(self):
        transport = Mock(side_effect=response)
        result = self.collect(transport)
        self.assertEqual(set(result), {"now_ms", "reflectors", "resolvers"})
        self.assertEqual([len(result[k]) for k in ("reflectors", "resolvers")], [2, 2])
        self.assertEqual(len({r["source"] for k in ("reflectors", "resolvers") for r in result[k]}), 4)
        self.assertEqual([call.args[0] for call in transport.call_args_list],
                         [r[0] for r in observer.REFLECTORS + observer.RESOLVERS])
        for call in transport.call_args_list:
            self.assertEqual(call.args[1:3], (NAME, SOURCE))
            self.assertLessEqual(call.args[3], observer.REQUEST_SECONDS)
        self.assertTrue(planned(result)["ready"])
        self.assertEqual(result["reflectors"][0]["observed_ms"], 20010)
        self.assertLess(result["resolvers"][-1]["observed_ms"], result["now_ms"])

    def test_missing_tls_timeout_and_malformed_reflectors(self):
        for bad in (None, b"", b"x", b"::1", b"0.0.0.0", b"224.0.0.1",
                    b"01.2.3.4", ADDRESS.encode() + b"\n\n", b" " + ADDRESS.encode(), b"x" * (observer.MAX_BODY + 1),
                    ssl.SSLError("sensitive-detail"), TimeoutError("sensitive-detail")):
            def transport(service, *args):
                if service == observer.REFLECTORS[0][0]:
                    if isinstance(bad, Exception):
                        raise bad
                    return bad
                return response(service, *args)
            with self.subTest(bad=type(bad).__name__):
                result = self.collect(transport)
                self.assertIsNone(result["reflectors"][0]["address"])
                self.assertFalse(planned(result)["ready"])
                self.assertTrue(result["resolvers"][1]["ad"])

    def test_strict_dns_negative_and_ambiguous_responses(self):
        bads = [None, b"", b"[]", b"{}", b"x" * (observer.MAX_BODY + 1),
                b'{"Status":0,"Status":0}', b'{"x":NaN}',
                encoded(dns()).replace(b'"type": 1', b'"type":1,"type":1', 1)]
        for key, value in (("Status", 3), ("Status", True), ("TC", True), ("CD", True),
                           ("AD", False), ("AD", 1), ("Answer", []),
                           ("Answer", dns()["Answer"] * 2), ("Question", [])):
            data = dns()
            data[key] = value
            bads.append(encoded(data))
        for section in ("Question", "Answer"):
            for key, value in (("name", "wrong.example."), ("name", NAME + ".evil."),
                               ("type", 5), ("type", True), ("type", 28)):
                data = dns()
                data[section][0][key] = value
                bads.append(encoded(data))
        for value in ("::1", "127.0.0.1", ADDRESS + " "):
            bads.append(encoded(dns(address=value)))
        alias = dns()
        alias["Answer"].append({"name": NAME, "type": 5, "TTL": 1, "data": "alias.example"})
        bads.append(encoded(alias))
        for bad in bads:
            with self.subTest(body_type=type(bad).__name__):
                result = self.collect(lambda service, *args: bad if service.startswith("resolver")
                                      else response(service, *args))
                self.assertFalse(planned(result)["ready"])
                self.assertEqual(result["resolvers"][0]["answers"], [])
                self.assertFalse(result["resolvers"][0]["ad"])

    def test_disagreement_is_preserved_and_closes_planner(self):
        result = self.collect(lambda service, *args: encoded(dns(address="203.0.113.9"))
                              if service == observer.RESOLVERS[1][0] else response(service, *args))
        plan = planned(result)
        self.assertFalse(plan["ready"])
        self.assertIn("no_consensus", plan["reasons"])
        self.assertIn("203.0.113.9", plan["next_history"])

    def test_clock_rollback_invalidates_even_if_clock_recovers(self):
        values = [20000, 20010, 20009] + list(range(20020, 20200, 10))
        result = self.collect(clock=Mock(side_effect=values))
        self.assertFalse(planned(result)["ready"])
        self.assertTrue(all(r["observed_ms"] is None for k in ("reflectors", "resolvers") for r in result[k]))

    def test_clock_exception_latches_failure(self):
        values = [20000, 20010, RuntimeError("private")] + list(range(20020, 20200, 10))
        result = self.collect(clock=Mock(side_effect=values))
        self.assertFalse(planned(result)["ready"])
        self.assertTrue(all(r["observed_ms"] is None
                            for k in ("reflectors", "resolvers") for r in result[k]))

    def test_clock_failures_stale_samples_and_delayed_planning(self):
        for values in ([True], [-1], [float("nan")], [observer.MAX_CLOCK + 1],
                       [20000, 20010, 30010, 30020], [20000, 28000]):
            self.assertFalse(planned(self.collect(clock=Mock(side_effect=values)))["ready"])
        result = self.collect()
        result["now_ms"] = result["reflectors"][0]["observed_ms"] + guard.MAX_AGE_MS
        self.assertFalse(planned(result)["ready"])

    def test_input_rejection_never_calls_transport(self):
        for hostname, source in (("https://evil.example/x", SOURCE), ("$(id).example", SOURCE),
                                 (NAME, "0.0.0.0"), (NAME, "::1"), (NAME, "127.0.0.1")):
            transport = Mock()
            result = observer.collect(hostname, source, transport=transport)
            transport.assert_not_called()
            self.assertIsNone(result["reflectors"][0]["observed_ms"])

    def test_unmocked_validator_rejects_documentation_addresses(self):
        self.global_mock.stop()
        for address in (ADDRESS, "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "240.0.0.1"):
            with self.assertRaises(observer.ObservationError):
                observer._ipv4(address)

    def run_wire(self, wire, service=None, tls_error=False):
        self.wire, self.requests, self.sockets = wire, [], []
        def make_socket(family, kind):
            self.assertEqual((family, kind), (observer.socket.AF_INET, observer.socket.SOCK_STREAM))
            sock = WireSocket(self)
            self.sockets.append(sock)
            return sock
        context = Mock()
        context.wrap_socket.side_effect = ssl.SSLError("private") if tls_error else lambda sock, **_: sock
        with patch.object(observer.socket, "socket", side_effect=make_socket), \
                patch.object(observer.ssl, "create_default_context", return_value=context), \
                patch.dict("os.environ", {"HTTPS_PROXY": "http://proxy.invalid", "ALL_PROXY": "http://proxy.invalid"}), \
                patch.object(observer.socket, "getaddrinfo", side_effect=AssertionError("local DNS forbidden")):
            transport = observer.HTTPSIPv4Transport(clock=lambda: 1.0)
            try:
                return transport(service or observer.RESOLVERS[0][0], NAME, SOURCE, 1.5)
            finally:
                self.assertTrue(all(s.bound == (SOURCE, 0) and s.closed for s in self.sockets))
                self.assertTrue(context.check_hostname)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                if self.sockets:
                    self.assertIn(context.wrap_socket.call_args.kwargs["server_hostname"],
                                  {r[1] for r in observer.RESOLVERS + observer.REFLECTORS})

    def test_wire_tls_source_binding_no_proxy_and_fixed_query(self):
        body = encoded(dns())
        self.assertEqual(self.run_wire(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
                                      + b"\r\n\r\n" + body), body)
        self.assertEqual(len(self.sockets), 1)
        self.assertIn(b"GET /dns-query?name=home.example&type=A&do=false&cd=false HTTP/1.1", self.requests[0])
        self.assertNotIn(b"CONNECT", self.requests[0])
        with self.assertRaises(ssl.SSLError):
            self.run_wire(b"", tls_error=True)

    def test_reflector_bootstrap_also_bound_and_authenticated(self):
        body = encoded(dns(name=observer.REFLECTORS[0][1]))
        self.run_wire(b"HTTP/1.1 200 OK\r\n\r\n" + body, observer.REFLECTORS[0][0])
        self.assertEqual(len(self.sockets), 2)
        self.assertIn(b"Host: api4.ipify.org", self.requests[1])

    def test_bootstrap_cname_is_bounded_and_only_for_reflector(self):
        name = "checkip.amazonaws.com"
        data = dns(name=name)
        data["AD"] = False
        data["Answer"] = [
            {"name": name + ".", "type": 5, "TTL": 30, "data": "alias.example."},
            {"name": "alias.example.", "type": 1, "TTL": 30, "data": ADDRESS},
        ]
        self.assertEqual(observer._dns(encoded(data), name, bootstrap=True), [ADDRESS])
        data["AD"] = True
        with self.assertRaises(observer.ObservationError):
            observer._dns(encoded(data), name)
        data["Answer"].append({"name": "other.example.", "type": 1, "TTL": 30, "data": ADDRESS})
        with self.assertRaises(observer.ObservationError):
            observer._dns(encoded(data), name, bootstrap=True)
        data["Answer"] = [
            {"name": name + ".", "type": 5, "TTL": 30, "data": "alias.example."},
            {"name": "alias.example.", "type": 5, "TTL": 30, "data": name + "."},
        ]
        with self.assertRaises(observer.ObservationError):
            observer._dns(encoded(data), name, bootstrap=True)

    def test_wire_redirect_oversize_malformed_and_truncated(self):
        for wire in (b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\n\r\n",
                     b"HTTP/1.1 200 OK\r\nLocation: https://evil.example/\r\n\r\n",
                     b"HTTP/1.1 500 Error\r\n\r\n",
                     b"HTTP/1.1 200 OK\r\nContent-Length: 8193\r\n\r\n",
                     b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx",
                     b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
                     b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nx",
                     b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 8193,
                     b"HTTP/1.1 200 OK\r\nX-Large: " + b"x" * observer.MAX_WIRE,
                     b"not-http\r\n\r\n"):
            with self.subTest(size=len(wire)), self.assertRaises((ValueError, observer.http.client.HTTPException)):
                self.run_wire(wire)
            self.assertEqual(len(self.sockets), 1)

    def test_deadline_reader_rejects_expired_clock(self):
        sock = Mock()
        reader = observer._DeadlineReader(sock, 2.0, lambda: 2.0)
        with self.assertRaises(observer.ObservationError):
            reader.readinto(bytearray(10))
        sock.recv_into.assert_not_called()

    def test_deadline_is_absolute_across_reads(self):
        sock = Mock()
        sock.recv_into.return_value = 1
        reader = observer._DeadlineReader(sock, 2.0, Mock(side_effect=[1.0, 1.9, 2.1]))
        self.assertEqual(reader.readinto(bytearray(10)), 1)
        self.assertEqual(reader.readinto(bytearray(10)), 1)
        with self.assertRaises(observer.ObservationError):
            reader.readinto(bytearray(10))
        self.assertEqual(sock.recv_into.call_count, 2)

    def test_unknown_service_cannot_open_socket(self):
        with self.assertRaises(observer.ObservationError):
            observer.HTTPSIPv4Transport()("https://evil.example", NAME, SOURCE, 1.0)

    def test_cli_status_is_redacted_and_offline(self):
        stdout = io.StringIO()
        with patch("sys.stdout", stdout), patch.object(observer, "collect", side_effect=AssertionError):
            code = observer.main([NAME, SOURCE, "secret-identifier", "--enable"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(stdout.getvalue()),
                         {"ok": False, "status": "offline_only", "enforcement": False})
        for value in (NAME, SOURCE, "secret-identifier", "cloudflare", "ipify"):
            self.assertNotIn(value, stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
