#!/usr/bin/env python3
"""Local-only behavioral tests for the bounded per-node egress probe.

The fixtures replace only OS locking, upstream sockets, TLS transport and the
clock. HTTP framing, deadlines, byte accounting and result policy run for real.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import socket
import ssl
import types
import unittest
from pathlib import Path
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
SOURCE = HERE / "nodegw_speed.py"
BYTE_LIMIT = 5_000_000


def node(**changes):
    value = {
        "name": "fixture-node",
        "upstream_type": "socks",
        "upstream_host": "192.0.2.10",
        "upstream_port": 1080,
        "upstream_username": "NEVER-OUTPUT-USERNAME",
        "upstream_password": "NEVER-OUTPUT-PASSWORD",
        "ss_password": "NEVER-OUTPUT-SS-PASSWORD",
        "expected_exit_ip": "198.51.100.8",
        "lifecycle_status": "active",
    }
    value.update(changes)
    return value


def response(body=b"x" * BYTE_LIMIT, headers=None, status=b"HTTP/1.1 200 OK"):
    fields = headers if headers is not None else [(b"Content-Length", str(len(body)).encode())]
    return status + b"\r\n" + b"".join(k + b": " + v + b"\r\n" for k, v in fields) + b"\r\n" + body


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class Transport:
    """A socket-level byte stream: no HTTP parsing or business behavior here."""

    def __init__(self, wire, clock, *, eof_error=None, body_delay=0.0):
        self.wire = wire
        self.clock = clock
        self.offset = 0
        self.timeout = None
        self.requests = []
        self.sent = b""
        self.closed = False
        self.eof_error = eof_error
        self.body_delay = body_delay
        self.header_end = wire.find(b"\r\n\r\n") + 4

    def settimeout(self, value):
        if value <= 0:
            raise AssertionError("socket timeout must remain positive")
        self.timeout = value

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        self.requests.append(size)
        delay = self.body_delay if self.offset >= self.header_end else 0.0
        if delay and self.timeout is not None and delay > self.timeout:
            self.clock.now += self.timeout
            raise socket.timeout("NEVER-OUTPUT-PASSWORD timeout detail")
        self.clock.now += delay or 0.0001
        if self.offset == len(self.wire):
            if self.eof_error is not None:
                raise self.eof_error
            return b""
        data = self.wire[self.offset : self.offset + size]
        self.offset += len(data)
        return data

    def close(self):
        self.closed = True


class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.speed = None
        if SOURCE.exists():
            spec = importlib.util.spec_from_file_location("nodegw_speed_fixture", SOURCE)
            cls.speed = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.speed)

    def setUp(self):
        # A missing production module is the intended initial RED assertion,
        # not an import error or a substitute implementation inside the test.
        self.assertIsNotNone(self.speed, "bounded measure() implementation is missing")
        self.clock = Clock()
        self.health_calls = []
        self.connect_calls = []
        self.lock_calls = []
        self.lock_paths = []
        self.health_values = ["198.51.100.8", "198.51.100.8"]
        self.transport = Transport(response(), self.clock)
        self.lock_error = None
        self.connect_error = None
        self.tls_error = None
        self.health_delay = 0.0

        def flock(fd, operation):
            self.lock_calls.append(operation)
            if self.lock_error is not None and operation & 4:
                raise self.lock_error

        def open_lock(path, flags, mode):
            self.lock_paths.append((path, flags, mode))
            return 91

        def wrap_socket(context, raw, *, server_hostname):
            self.assertIs(raw, self.transport)
            self.assertEqual(server_hostname, "speed.cloudflare.com")
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(context.check_hostname)
            if self.tls_error is not None:
                raise self.tls_error
            return raw

        lock_api = types.SimpleNamespace(LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, flock=flock)
        self.patches = [
            patch.object(self.speed, "fcntl", lock_api),
            patch.object(self.speed.os, "open", open_lock),
            patch.object(self.speed.os, "close", lambda fd: None),
            patch.object(self.speed.time, "monotonic", self.clock),
            patch.object(self.speed.ssl.SSLContext, "wrap_socket", wrap_socket),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def health(self, candidate, timeout):
        self.health_calls.append((candidate, timeout, self.clock.now))
        self.clock.now += min(self.health_delay, timeout)
        value = self.health_values.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    def connect(self, candidate, host, port, timeout):
        self.connect_calls.append((candidate, host, port, timeout))
        if self.connect_error is not None:
            raise self.connect_error
        return self.transport

    def measure(self, candidate=None):
        candidate = candidate if candidate is not None else node()
        before = copy.deepcopy(candidate)
        value = self.speed.measure(candidate, self.connect, self.health)
        self.assertEqual(candidate, before, "probe must not mutate node state")
        serialized = json.dumps(value, allow_nan=False)
        self.assertNotIn("NEVER-OUTPUT", serialized)
        self.assertEqual(value["scope"], "server-egress-not-client-last-mile")
        self.assertIsInstance(value["errors"], list)
        for error in value["errors"]:
            self.assertRegex(error, r"^[a-z][a-z0-9_]*$")
        return value

    def test_complete_content_length_is_verified_actual_download(self):
        # Mutation caught: accepting an incomplete body as a full-speed success.
        value = self.measure()
        self.assertEqual(value["status"], "completed")
        self.assertEqual(value["actual_bytes"], 5_000_000)
        self.assertTrue(value["verified"])
        self.assertEqual(value["expected_exit_ip"], "198.51.100.8")
        self.assertEqual(value["before_exit_ip"], "198.51.100.8")
        self.assertEqual(value["after_exit_ip"], "198.51.100.8")
        self.assertGreater(value["mbps"], 0)
        self.assertGreater(value["duration_seconds"], 0)
        self.assertGreaterEqual(value["ttfb_seconds"], 0)
        self.assertEqual(value["errors"], [])
        self.assertEqual(len(self.health_calls), 2)
        self.assertEqual(len(self.connect_calls), 1)
        self.assertEqual(self.connect_calls[0][1:3], ("speed.cloudflare.com", 443))
        self.assertEqual(
            self.transport.sent,
            b"GET /__down?bytes=5000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\n"
            b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
        )
        self.assertLessEqual(max(self.transport.requests), 32768)
        self.assertTrue(self.transport.closed)
        self.assertEqual(self.lock_paths[0][0], "/run/lock/nodegw-speed.lock")
        self.assertEqual(self.lock_calls, [6, 8])

    def test_existing_direct_node_uses_its_original_route(self):
        # Mutation caught: disabling an existing legitimate DIRECT node.
        candidate = node(upstream_type="direct", expected_exit_ip="203.0.113.109")
        self.health_values = ["203.0.113.109", "203.0.113.109"]
        self.assertEqual(self.measure(candidate)["status"], "completed")
        self.assertIs(self.connect_calls[0][0], candidate)

    def test_before_exit_mismatch_never_downloads(self):
        # Mutation caught: downloading before an expected-exit check passes.
        self.health_values = ["203.0.113.2"]
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertEqual(value["actual_bytes"], 0)
        self.assertIsNone(value["mbps"])
        self.assertFalse(value["verified"])
        self.assertIn("before_exit_mismatch", value["errors"])
        self.assertEqual(self.connect_calls, [])

    def test_after_exit_mismatch_never_reports_success_or_verified_speed(self):
        # Mutation caught: allowing an after-check failure to look successful.
        self.health_values = ["198.51.100.8", "203.0.113.2"]
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertEqual(value["actual_bytes"], 5_000_000)
        self.assertFalse(value["verified"])
        self.assertIsNone(value["mbps"])
        self.assertIn("after_exit_mismatch", value["errors"])

    def test_missing_or_invalid_expected_exit_fails_before_network(self):
        # Mutation caught: allowing unbound nodes or leaking raw expected input.
        for expected in ("", "NEVER-OUTPUT-PASSWORD", None):
            with self.subTest(expected=expected is None):
                value = self.measure(node(expected_exit_ip=expected))
                self.assertEqual(value["status"], "failed")
                self.assertEqual(value["actual_bytes"], 0)
                self.assertEqual(self.health_calls, [])
                self.assertEqual(self.connect_calls, [])

    def test_ipv6_zone_identifier_is_not_echoed_as_a_literal_expected_ip(self):
        # Mutation caught: ipaddress's permissive scope suffix echoing raw input.
        value = self.speed.measure(
            node(expected_exit_ip="fe80::1%NEVER-OUTPUT-PASSWORD"), self.connect, self.health
        )
        self.assertNotIn("NEVER-OUTPUT", json.dumps(value))
        self.assertEqual(value["status"], "failed")
        self.assertIn("invalid_expected_exit_ip", value["errors"])
        self.assertEqual(self.health_calls, [])

    def test_ipv6_zone_identifier_from_health_is_not_echoed(self):
        # Mutation caught: echoing a malformed scoped health response as safe data.
        self.health_values = ["fe80::1%NEVER-OUTPUT-PASSWORD"]
        value = self.speed.measure(node(), self.connect, self.health)
        self.assertNotIn("NEVER-OUTPUT", json.dumps(value))
        self.assertEqual(value["status"], "failed")
        self.assertIn("before_exit_check_failed", value["errors"])
        self.assertEqual(self.connect_calls, [])

    def test_quarantined_nodes_fail_closed(self):
        # Mutation caught: measuring an expired/disabled lifecycle node.
        for lifecycle in ("expired", "disabled", "quarantined", "", None):
            with self.subTest(lifecycle=lifecycle):
                value = self.measure(node(lifecycle_status=lifecycle))
                self.assertEqual(value["status"], "failed")
                self.assertIn("node_quarantined", value["errors"])
        self.assertEqual(self.health_calls, [])
        self.assertEqual(self.connect_calls, [])

    def test_unknown_expiry_and_legacy_active_nodes_remain_eligible(self):
        # Mutation caught: treating an existing unknown-expiry/legacy node as disabled.
        for candidate in (node(lifecycle_status="unknown_expiry"), node()):
            if candidate["lifecycle_status"] == "active":
                candidate.pop("lifecycle_status")
            self.health_values = ["198.51.100.8", "198.51.100.8"]
            self.transport = Transport(response(), self.clock)
            self.assertEqual(self.measure(candidate)["status"], "completed")

    def test_unknown_upstream_type_is_not_reinterpreted_as_direct(self):
        # Mutation caught: silently substituting a route for an unknown type.
        value = self.measure(node(upstream_type="NEVER-OUTPUT-PASSWORD"))
        self.assertEqual(value["status"], "failed")
        self.assertIn("unsupported_upstream_type", value["errors"])
        self.assertEqual(self.connect_calls, [])

    def test_truncated_content_length_is_truthful_partial_and_postchecked(self):
        # Mutation caught: inventing requested bytes for an incomplete response.
        self.transport = Transport(response(b"x" * 97, [(b"Content-Length", b"5000000")]), self.clock)
        value = self.measure()
        self.assertEqual(value["status"], "partial")
        self.assertEqual(value["actual_bytes"], 97)
        self.assertTrue(value["verified"])
        self.assertIn("body_truncated", value["errors"])
        self.assertEqual(len(self.health_calls), 2)

    def test_timeout_after_some_bytes_preserves_partial_count_and_postcheck(self):
        # Mutation caught: discarding partial byte count or skipping the postcheck.
        self.transport = Transport(
            response(b"x" * 97, [(b"Content-Length", b"5000000")]),
            self.clock,
            eof_error=socket.timeout("NEVER-OUTPUT-PASSWORD"),
        )
        value = self.measure()
        self.assertEqual(value["status"], "partial")
        self.assertEqual(value["actual_bytes"], 97)
        self.assertIn("download_timeout", value["errors"])
        self.assertEqual(len(self.health_calls), 2)

    def test_connection_failure_is_safe_without_route_fallback(self):
        # Mutation caught: retrying a failed proxy through another/direct route.
        self.connect_error = OSError("NEVER-OUTPUT-PASSWORD")
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertIn("upstream_connect_failed", value["errors"])
        self.assertEqual(len(self.connect_calls), 1)
        self.assertEqual(len(self.health_calls), 2)

    def test_tls_certificate_failure_cannot_be_bypassed(self):
        # Mutation caught: changing strict TLS into an unverified context/retry.
        self.tls_error = ssl.SSLCertVerificationError("NEVER-OUTPUT-PASSWORD")
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertIn("tls_verification_failed", value["errors"])
        self.assertEqual(value["actual_bytes"], 0)
        self.assertEqual(len(self.connect_calls), 1)
        self.assertTrue(self.transport.closed)

    def test_tls_context_setup_does_not_extend_download_deadline(self):
        # Mutation caught: retaining a stale pre-context timeout for TLS handshake.
        create_context = self.speed.ssl.create_default_context

        def slow_context():
            self.clock.now += 14.0
            return create_context()

        def handshake_until_timeout(context, raw, *, server_hostname):
            self.clock.now += raw.timeout
            raise socket.timeout

        with patch.object(self.speed.ssl, "create_default_context", slow_context), patch.object(
            self.speed.ssl.SSLContext, "wrap_socket", handshake_until_timeout
        ):
            value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertIn("download_timeout", value["errors"])
        self.assertLessEqual(value["duration_seconds"], 15.0)
        self.assertEqual(len(self.health_calls), 2)

    def test_before_check_exception_is_safe_and_prevents_download(self):
        # Mutation caught: swallowing a failed precheck then still downloading.
        self.health_values = [OSError("NEVER-OUTPUT-PASSWORD")]
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertIn("before_exit_check_failed", value["errors"])
        self.assertEqual(self.connect_calls, [])

    def test_after_check_exception_invalidates_full_download(self):
        # Mutation caught: reporting full-transfer success without an after check.
        self.health_values = ["198.51.100.8", OSError("NEVER-OUTPUT-PASSWORD")]
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertFalse(value["verified"])
        self.assertIsNone(value["mbps"])
        self.assertIn("after_exit_check_failed", value["errors"])

    def test_non_200_and_redirect_are_rejected_without_following_location(self):
        # Mutation caught: following a redirect or counting an HTTP error as data.
        self.transport = Transport(response(b"", [(b"Location", b"https://NEVER-OUTPUT-PASSWORD/")], b"HTTP/1.1 302 Found"), self.clock)
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertEqual(value["actual_bytes"], 0)
        self.assertIn("http_status_not_200", value["errors"])
        self.assertEqual(len(self.connect_calls), 1)

    def test_invalid_or_ambiguous_framing_fails_closed(self):
        # Mutation caught: accepting request-smuggling/compressed/unframed responses.
        cases = [
            ([(b"Content-Length", b"5000000"), (b"Content-Length", b"5000000")], "conflicting_message_framing"),
            ([(b"Content-Length", b"5000000"), (b"Transfer-Encoding", b"chunked")], "conflicting_message_framing"),
            ([(b"Content-Length", b"-1")], "invalid_content_length"),
            ([(b"Transfer-Encoding", b"gzip, chunked")], "unsupported_transfer_encoding"),
            ([(b"Content-Encoding", b"gzip"), (b"Content-Length", b"5000000")], "unsupported_content_encoding"),
            ([], "missing_message_framing"),
        ]
        for headers, error in cases:
            with self.subTest(error=error):
                self.health_values = ["198.51.100.8", "198.51.100.8"]
                self.transport = Transport(response(b"", headers), self.clock)
                value = self.measure()
                self.assertEqual(value["status"], "failed")
                self.assertIn(error, value["errors"])

    def test_content_length_larger_than_five_mb_is_rejected_before_body(self):
        # Mutation caught: permitting an oversized advertised response body.
        self.transport = Transport(response(b"x" * 200, [(b"Content-Length", b"5000001")]), self.clock)
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertEqual(value["actual_bytes"], 0)
        self.assertIn("body_limit_exceeded", value["errors"])
        self.assertEqual(self.transport.offset, self.transport.header_end)

    def test_short_but_complete_content_length_is_partial_not_success(self):
        # Mutation caught: calling a fully framed but undersized response success.
        self.transport = Transport(response(b"xyz"), self.clock)
        value = self.measure()
        self.assertEqual(value["status"], "partial")
        self.assertEqual(value["actual_bytes"], 3)
        self.assertIn("incomplete_download", value["errors"])

    def test_legal_chunked_body_extensions_and_trailers_are_streamed(self):
        # Mutation caught: counting chunk framing as payload or rejecting valid chunks.
        body = b"1e8480;fixture=one\r\n" + b"x" * 2_000_000 + b"\r\n"
        body += b"f4240;flag;tag=\"two words\"\r\n" + b"x" * 1_000_000 + b"\r\n"
        body += b"1e8480\r\n" + b"x" * 2_000_000 + b"\r\n0\r\nX-Test: fine\r\n\r\n"
        self.transport = Transport(response(body, [(b"Transfer-Encoding", b"chunked")]), self.clock)
        value = self.measure()
        self.assertEqual(value["status"], "completed")
        self.assertEqual(value["actual_bytes"], 5_000_000)
        self.assertLessEqual(max(self.transport.requests), 32768)

    def test_malformed_chunk_after_data_is_truthful_partial(self):
        # Mutation caught: ignoring malformed trailing chunk framing after bytes arrived.
        self.transport = Transport(response(b"3\r\nabc\r\nnot-hex\r\n", [(b"Transfer-Encoding", b"chunked")]), self.clock)
        value = self.measure()
        self.assertEqual(value["status"], "partial")
        self.assertEqual(value["actual_bytes"], 3)
        self.assertIn("malformed_chunked", value["errors"])
        self.assertEqual(len(self.health_calls), 2)

    def test_chunked_payload_never_receives_beyond_five_mb(self):
        # Mutation caught: reading a further chunk before checking the payload cap.
        body = b"4c4b40\r\n" + b"x" * BYTE_LIMIT + b"\r\n1\r\ny\r\n0\r\n\r\n"
        self.transport = Transport(response(body, [(b"Transfer-Encoding", b"chunked")]), self.clock)
        value = self.measure()
        self.assertEqual(value["status"], "partial")
        self.assertEqual(value["actual_bytes"], 5_000_000)
        self.assertIn("body_limit_exceeded", value["errors"])
        self.assertEqual(self.transport.wire[self.transport.offset : self.transport.offset + 1], b"y")

    def test_oversized_headers_stop_with_bounded_memory(self):
        # Mutation caught: accumulating arbitrary untrusted headers in memory.
        self.transport = Transport(b"HTTP/1.1 200 OK\r\nX-Large: " + b"x" * 20000, self.clock)
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertIn("malformed_http_headers", value["errors"])
        self.assertLessEqual(self.transport.offset, 16385)

    def test_busy_lock_returns_without_waiting_or_network(self):
        # Mutation caught: waiting for the global lock or probing despite contention.
        self.lock_error = BlockingIOError("NEVER-OUTPUT-PASSWORD")
        value = self.measure()
        self.assertEqual(value["status"], "busy")
        self.assertIn("lock_busy", value["errors"])
        self.assertEqual(self.clock.now, 0.0)
        self.assertEqual(self.health_calls, [])
        self.assertEqual(self.connect_calls, [])
        self.assertEqual(self.lock_calls, [6])

    def test_lock_failure_fails_closed(self):
        # Mutation caught: proceeding unprotected when OS lock acquisition fails.
        self.lock_error = PermissionError("NEVER-OUTPUT-PASSWORD")
        value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertIn("lock_unavailable", value["errors"])
        self.assertEqual(self.health_calls, [])

    def test_lock_release_failure_returns_safe_failure_not_exception(self):
        # Mutation caught: leaking an OS exception from the final lock release.
        original_flock = self.speed.fcntl.flock

        def fail_release(fd, operation):
            if operation == 8:
                raise OSError("NEVER-OUTPUT-PASSWORD")
            return original_flock(fd, operation)

        with patch.object(self.speed.fcntl, "flock", fail_release):
            try:
                value = self.measure()
            except Exception:
                self.fail("lock-release failure must remain a safe result, not an exception")
        self.assertEqual(value["status"], "failed")
        self.assertIsNone(value["mbps"])
        self.assertIn("lock_release_failed", value["errors"])

    def test_lock_close_failure_returns_safe_failure_not_exception(self):
        # Mutation caught: a failed fd close escaping after the probe completed.
        with patch.object(self.speed.os, "close", side_effect=OSError("fixture-close")):
            try:
                value = self.measure()
            except Exception:
                self.fail("fd-close failure must remain a safe result, not an exception")
        self.assertEqual(value["status"], "failed")
        self.assertIn("lock_release_failed", value["errors"])

    def test_lock_error_cleanup_failure_never_starts_network(self):
        # Mutation caught: cleanup exceptions escaping from a busy lock attempt.
        self.lock_error = BlockingIOError("fixture-busy")
        with patch.object(self.speed.os, "close", side_effect=OSError("fixture-close")):
            try:
                value = self.measure()
            except Exception:
                self.fail("lock acquisition cleanup must remain a safe result")
        self.assertEqual(value["status"], "failed")
        self.assertIn("lock_unavailable", value["errors"])
        self.assertEqual(self.health_calls, [])

    def test_platform_without_flock_fails_closed_before_network(self):
        # Mutation caught: treating missing Linux flock support as unlocked success.
        with patch.object(self.speed, "fcntl", None):
            value = self.measure()
        self.assertEqual(value["status"], "failed")
        self.assertIn("lock_unavailable", value["errors"])
        self.assertEqual(self.connect_calls, [])
        self.assertEqual(self.health_calls, [])

    def test_download_deadline_stops_slow_stream_and_reserves_postcheck(self):
        # Mutation caught: resetting each read timeout rather than using one deadline.
        self.health_delay = 6.0
        self.transport = Transport(response(), self.clock, body_delay=1.0)
        value = self.measure()
        self.assertEqual(value["status"], "partial")
        self.assertIn("download_timeout", value["errors"])
        self.assertGreater(value["actual_bytes"], 0)
        self.assertLess(value["actual_bytes"], 5_000_000)
        self.assertLessEqual(value["duration_seconds"], 15.0)
        self.assertLessEqual(self.clock.now, 35.0)
        self.assertEqual(len(self.health_calls), 2)
        self.assertTrue(value["verified"])
        for _, timeout, _ in self.health_calls:
            self.assertLessEqual(timeout, 8.0)
        self.assertLessEqual(self.connect_calls[0][3], 15.0)


if __name__ == "__main__":
    unittest.main()
