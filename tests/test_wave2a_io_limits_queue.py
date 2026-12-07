"""Wave 2A boundary regressions: bounded reads, connection slots and ingest drain."""

from contextlib import closing
import http.client
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from rasen_fuukin.bridges import mcp_stdio
from rasen_fuukin.bridges.shinobu import RasenShinobuPlugin
from rasen_fuukin.compiler.runner import CompilerRunnerError, HttpOpenAICompatRunner
from rasen_fuukin.plugins import thermal_radar
from rasen_fuukin.security.loopback_server import RasenLoopbackServer


class Wave2ATests(unittest.TestCase):
    def test_mcp_rejects_before_consuming_unbounded_lines_or_headers(self):
        cases = [(b"x" * 300, "ndjson", 129), (b" " * 128, "ndjson", 128),
                 (b" CoNtEnT-LeNgTh:" + b"9" * 300, "content-length", 129),
                 (b"\xc2\xa0CoNtEnT-LeNgTh:" + b"9" * 300, "content-length", 129),
                 (b"Content-Length: 2\r\n" + b"X:" + b"x" * 300, "content-length", 52),
                 (b"Content-Length: 2\r\n" + b"X: a\r\n" * 70 + b"\r\n{}", "content-length", 43)]
        with patch.object(mcp_stdio, "MAX_MESSAGE_BYTES", 128), patch.object(mcp_stdio, "MAX_HEADER_LINE_BYTES", 32), patch.object(mcp_stdio, "MAX_HEADER_COUNT", 4):
            for wire, framing, consumed in cases:
                with self.subTest(framing=framing, length=len(wire)), io.BytesIO(wire) as stream:
                    with self.assertRaises(mcp_stdio._FramedParseError) as error:
                        mcp_stdio._read_framed_message(stream)
                    self.assertEqual(error.exception.detected_framing, framing)
                    self.assertEqual(stream.tell(), consumed)
            for wire in (b'{}' + b' ' * 125 + b'\n', b"Content-Length: 2\r\n" + b"X: a\r\n" * 3 + b"\r\n{}"):
                with io.BytesIO(wire) as stream:
                    self.assertEqual(mcp_stdio._read_framed_message(stream)[0], {})

    def test_mcp_oversize_frame_tail_never_executes_tool(self):
        engine = Mock()
        engine.status.return_value = {}
        server = mcp_stdio.RasenMCPServer(engine)
        call = json.dumps({"id": 1, "method": "tools/call", "params": {"name": "rasen_pulse", "arguments": {}}}).encode() + b"\n"
        prefixes = (b" " * 257, b"Content-Length:" + b" " * 242,
                    b"Content-Length: 2\r\n" + b" " * 33,
                    b"Content-Length: 2\r\n" + b"X:a\r\n" * 4, b"Content-Length: 257\r\n\r\n")
        with patch.object(mcp_stdio, "MAX_MESSAGE_BYTES", 256), patch.object(mcp_stdio, "MAX_HEADER_LINE_BYTES", 32), patch.object(mcp_stdio, "MAX_HEADER_COUNT", 4):
            for prefix in prefixes:
                with self.subTest(prefix=prefix), io.BytesIO(prefix + call) as reader, io.BytesIO() as writer:
                    self.assertEqual(server.serve(reader, writer), 0)
                    engine.status.assert_not_called()
                    self.assertEqual(reader.tell(), len(prefix))
                    writer.seek(0)
                    error, _ = mcp_stdio._read_framed_message(writer)
                    self.assertEqual(error["error"]["code"], -32700)
                    self.assertIsNone(mcp_stdio._read_framed_message(writer)[0])

    def test_http_response_read_limit_and_cleanup(self):
        for body in (b"x" * 200, b'{"extracted":[]}' + b" " * 48):
            with self.subTest(length=len(body)), io.BytesIO(body) as response:
                with patch.object(response, "read", wraps=response.read) as read:
                    runner = HttpOpenAICompatRunner("http://127.0.0.1/", max_response_bytes=64, opener=Mock(return_value=response))
                    if len(body) > 64:
                        with self.assertRaisesRegex(CompilerRunnerError, "HTTP response exceeded 64 byte limit"):
                            runner.complete_json("system", "{}")
                    else:
                        self.assertEqual(runner.complete_json("system", "{}"), {"extracted": []})
                    read.assert_called_once_with(65)
                    self.assertTrue(response.closed)

    def test_radar_batches_and_preserves_cursor_on_oversize_or_partial_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "transcript.jsonl"
            wire = ("xx" + "\u754c" * 9 + "\n").encode() * 4
            target.write_bytes(wire)
            radar = thermal_radar.ThermalRadar(Path(tmp) / "home", max_sync_bytes=64)
            ingested = []
            for expected in (60, 120):
                result = radar.sync_if_opportune(target, ingested.append, force=True)
                self.assertTrue(result["synced"])
                self.assertEqual(result["new_offset"], expected)
                self.assertEqual(radar.get_cursor(target)["offset"], expected)
            self.assertEqual("".join(ingested).encode(), wire)
            for suffix, reason in ((b"x" * 80, "line_too_large"), (b"x" * 8, "incomplete_line")):
                target.write_bytes(wire + suffix)
                result = radar.sync_if_opportune(target, ingested.append, force=True)
                self.assertEqual((result["synced"], result["reason"], result["new_offset"]), (False, reason, 120))
                self.assertEqual(radar.get_cursor(target)["offset"], 120)
            for platform in dict.fromkeys((sys.platform, "posix")):
                with patch.object(thermal_radar.sys, "platform", platform):
                    raw, size, truncated = thermal_radar._read_raw_shared(target, offset=17, max_bytes=64)
                self.assertEqual((raw, size, truncated), ((wire + b"x" * 8)[17:81], 128, False))

    def test_invalid_budget_types_and_values(self):
        factories = (lambda v: HttpOpenAICompatRunner("http://127.0.0.1/", max_response_bytes=v),
                     lambda v: thermal_radar.ThermalRadar("unused", max_sync_bytes=v),
                     lambda v: RasenShinobuPlugin(ingest_queue_maxsize=v),
                     lambda v: RasenLoopbackServer(max_concurrent_requests=v))
        for factory in factories:
            for value in (True, None, "2", 1.5, 0, -1):
                with self.subTest(factory=factory, value=value), self.assertRaises((TypeError, ValueError)):
                    factory(value)
        for value in (True, None, "1", 0, -1, float("nan"), float("inf")):
            with self.subTest(timeout=value), self.assertRaises((TypeError, ValueError)):
                RasenLoopbackServer(request_timeout=value)

    def test_loopback_busy_and_slow_body_timeout_release_slot(self):
        for timeout in (0.3, 0.8):
            started, release = threading.Event(), threading.Event()
            def dispatch(*_):
                started.set()
                release.wait(2)
                return {"ok": True}
            with self.subTest(timeout=timeout), RasenLoopbackServer(max_concurrent_requests=1, request_timeout=timeout, require_admin_token=False, dispatch_fn=dispatch) as server:
                with closing(http.client.HTTPConnection(server.host, server.port, timeout=2)) as first, closing(http.client.HTTPConnection(server.host, server.port, timeout=2)) as second:
                    try:
                        first.request("POST", "/v1/tick", b"{}", {"X-Rasen-Request-Id": "wave2a-first", "Connection": "close"})
                        self.assertTrue(started.wait(1))
                        second.request("GET", "/v1/health")
                        before = time.monotonic()
                        with second.getresponse() as response:
                            self.assertEqual(response.status, 503)
                            self.assertIn(b"error", response.read())
                        self.assertLess(time.monotonic() - before, 0.25)
                        with socket.create_connection(server.server_address, timeout=0.25) as idle, http.client.HTTPResponse(idle) as response:
                            response.begin()
                            self.assertEqual(response.status, 503)
                            response.read()
                            self.assertEqual(idle.recv(1), b"")
                            release.set()
                            with first.getresponse() as accepted:
                                self.assertEqual(accepted.status, 200)
                                accepted.read()
                            before = time.monotonic()
                            second.request("GET", "/v1/health", headers={"Connection": "close"})
                            with second.getresponse() as healthy:
                                self.assertEqual(healthy.status, 200)
                                healthy.read()
                            self.assertLess(time.monotonic() - before, 0.5)
                    finally:
                        release.set()
                with patch("sys.stderr", new_callable=io.StringIO) as errors:
                    for partial in (b"GET /v1/health HTTP/1.1\r\n", b"POST /v1/cue HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Rasen-Request-Id: wave2a-slow\r\nContent-Length: 20\r\n\r\n{"):
                        with socket.create_connection(server.server_address, timeout=2) as slow:
                            slow.sendall(partial)
                            data = b""
                            try:
                                while chunk := slow.recv(4096):
                                    data += chunk
                            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                                pass
                            self.assertTrue(not data or b"408" in data)
                    self.assertEqual(errors.getvalue(), "")
                with closing(http.client.HTTPConnection(server.host, server.port, timeout=2)) as connection:
                    connection.request("GET", "/v1/health", headers={"Connection": "close"})
                    with connection.getresponse() as response:
                        self.assertEqual(response.status, 200)
                        response.read()

    def test_loopback_busy_drains_late_request_without_rst(self):
        started, release = threading.Event(), threading.Event()
        def dispatch(*_):
            started.set()
            release.wait(2)
            return {"ok": True}
        with RasenLoopbackServer(max_concurrent_requests=1, request_timeout=0.5, require_admin_token=False, dispatch_fn=dispatch) as server:
            with closing(http.client.HTTPConnection(server.host, server.port, timeout=2)) as first, closing(http.client.HTTPConnection(server.host, server.port, timeout=2)) as second:
                try:
                    first.request("POST", "/v1/tick", b"{}", {"X-Rasen-Request-Id": "wave2a-late-first", "Connection": "close"})
                    self.assertTrue(started.wait(1))
                    second.connect()
                    time.sleep(0.025)
                    second.request("GET", "/v1/health")
                    with second.getresponse() as response:
                        self.assertEqual(response.status, 503)
                        self.assertIn(b"busy", response.read())
                finally:
                    release.set()
                with first.getresponse() as accepted:
                    self.assertEqual(accepted.status, 200)
                    accepted.read()

    def test_ingest_backpressure_errors_drain_and_no_resurrection(self):
        engine = Mock()
        plugin = RasenShinobuPlugin(engine=engine, ingest_queue_maxsize=2)
        started, release = threading.Event(), threading.Event()
        finished = []
        def blocked():
            started.set()
            release.wait(2)
        try:
            self.assertTrue(plugin._submit_async_ingest(blocked))
            self.assertTrue(started.wait(1))
            self.assertTrue(plugin._submit_async_ingest(Mock(side_effect=RuntimeError("ingest boom"))))
            self.assertTrue(plugin._submit_async_ingest(lambda: finished.append(True)))
            before = time.monotonic()
            with self.assertLogs("rasen_fuukin.bridges.shinobu", level="WARNING"):
                self.assertFalse(plugin._submit_async_ingest(lambda: None))
                self.assertFalse(plugin._submit_async_ingest(lambda: None))
                self.assertEqual(plugin.ingest_stats(), {"queued": 2, "maxsize": 2, "dropped_count": 2, "failed_count": 0, "last_error": ""})
                plugin.close(timeout=0.03)
            self.assertLess(time.monotonic() - before, 0.3)
            self.assertFalse(plugin._submit_async_ingest(lambda: None))
            with self.assertLogs("rasen_fuukin.bridges.shinobu", level="WARNING") as logs:
                release.set()
                plugin.close(timeout=2)
            self.assertTrue(any("async ingest task failed: ingest boom" in line for line in logs.output))
            self.assertEqual(finished, [True])
            self.assertEqual(plugin.ingest_stats(), {"queued": 0, "maxsize": 2, "dropped_count": 2, "failed_count": 1, "last_error": "RuntimeError: ingest boom"})
            engine.close.assert_not_called()
        finally:
            release.set()
            plugin.close(timeout=2)

    def test_loopback_thread_start_failure_restores_budget(self):
        with RasenLoopbackServer(max_concurrent_requests=1, require_admin_token=False) as server:
            with patch("rasen_fuukin.security.loopback_server.threading.Thread.start", side_effect=RuntimeError("start failed")):
                with self.assertRaisesRegex(RuntimeError, "start failed"):
                    server._httpd.process_request(Mock(), ("127.0.0.1", 1))
            with closing(http.client.HTTPConnection(server.host, server.port, timeout=2)) as connection:
                connection.request("GET", "/v1/health", headers={"Connection": "close"})
                with connection.getresponse() as response:
                    self.assertEqual(response.status, 200)
                    response.read()
            rejected = Mock()
            rejected.sendall.side_effect = OSError(10057, "not connected")
            with patch.object(server._httpd._request_slots, "acquire", return_value=False):
                server._httpd.process_request(rejected, ("127.0.0.1", 1))
            rejected.close.assert_called_once_with()
            rejected.recv.assert_not_called()
            self.assertLessEqual(rejected.settimeout.call_args.args[0], 0.2)

    def test_ingest_close_between_worker_creation_and_enqueue_rejects_task(self):
        plugin = RasenShinobuPlugin(engine=Mock())
        ready, resume = threading.Event(), threading.Event()
        ensure, accepted = plugin._ensure_ingest_worker, []
        def paused_ensure():
            work_queue = ensure()
            ready.set()
            resume.wait(2)
            return work_queue
        submitter = threading.Thread(target=lambda: accepted.append(plugin._submit_async_ingest(lambda: None)))
        try:
            with patch.object(plugin, "_ensure_ingest_worker", side_effect=paused_ensure):
                submitter.start()
                self.assertTrue(ready.wait(1))
                plugin.close(timeout=1)
                resume.set()
                submitter.join(2)
            self.assertEqual(accepted, [False])
            self.assertEqual(plugin.ingest_stats()["queued"], 0)
        finally:
            resume.set()
            submitter.join(2)
            plugin.close(timeout=2)

    def test_overlapping_closes_keep_owned_engine_alive_until_drain(self):
        engine = Mock()
        with patch("rasen_fuukin.bridges.shinobu.RasenEngine", return_value=engine):
            plugin = RasenShinobuPlugin()
            plugin.get_engine()
        release, joining, resume = threading.Event(), threading.Event(), threading.Event()
        plugin._submit_async_ingest(lambda: release.wait(2))
        worker = plugin._ingest_thread
        real_join = worker.join
        def paused_join(timeout=None):
            if threading.current_thread() is closer:
                joining.set()
                resume.wait(2)
            real_join(timeout)
        closer = threading.Thread(target=lambda: plugin.close(timeout=0.03))
        try:
            with patch.object(worker, "join", side_effect=paused_join):
                closer.start()
                self.assertTrue(joining.wait(1))
                with self.assertLogs("rasen_fuukin.bridges.shinobu", level="WARNING"):
                    plugin.close(timeout=0)
                engine.close.assert_not_called()
        finally:
            release.set()
            resume.set()
            closer.join(2)
            plugin.close(timeout=2)
        engine.close.assert_called_once_with()
