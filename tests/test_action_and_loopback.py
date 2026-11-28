"""Unit tests for L0/L1/L2 ActionProposalGate and RasenLoopbackServer."""

from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from rasen_fuukin import RasenEngine
from rasen_fuukin.security.action_gate import (
    ACTION_TIERS,
    ActionProposalGate,
    classify_action_command,
)
from rasen_fuukin.security.loopback_server import (
    ADMIN_TOKEN_HEADER,
    REQUEST_ID_HEADER,
    RasenLoopbackServer,
    ReplayGuard,
)


class TestActionClassification(unittest.TestCase):
    def test_tiers_constant(self) -> None:
        self.assertEqual(ACTION_TIERS, ("L0", "L1", "L2"))

    def test_l0_readonly_commands(self) -> None:
        for cmd in (
            "ls -la",
            "dir",
            "pwd",
            "whoami",
            "cat README.md",
            "git status",
            "git -C subdir log --oneline",
            "git --no-pager diff",
        ):
            tier, reason = classify_action_command(cmd)
            self.assertEqual(tier, "L0", f"expected L0 for {cmd!r}, got {tier}: {reason}")

    def test_l1_approval_required_commands(self) -> None:
        for cmd in (
            "python run_job.py",
            "git commit -m 'msg'",
            "git -c core.sshCommand=evil status",
            "bash -c 'ls -la'",
            "powershell -Command 'Get-Date'",
            "ls -la > out.txt",
            "cat a.txt | head -n 5",
            "ls && whoami",
            "ls; pwd",
            'cat "unclosed quote',
            "git diff --output=/tmp/pwn.patch",
            "git diff --output /tmp/pwn.patch",
            "git log --output=out.log",
            "git log --output out.log",
            "git diff --ext-diff",
            "git diff --textconv",
            "git diff --no-index /etc/passwd /dev/null",
            "git diff -O orderfile",
            "git diff -Oorderfile",
            "git log --exec=whoami",
            "rd /s/q build_cache",
        ):
            tier, reason = classify_action_command(cmd)
            self.assertEqual(tier, "L1", f"expected L1 for {cmd!r}, got {tier}: {reason}")

    def test_l2_forbidden_commands(self) -> None:
        for cmd in (
            "",
            "   ",
            "sudo ls",
            "su root",
            "runas /user:Administrator cmd",
            "mkfs.ext4 /dev/sda1",
            "dd if=/dev/zero of=/dev/sda",
            "shutdown -h now",
            "reg add HKLM\\Software\\Test",
            "regedit",
            "net user attacker pass123 /add",
            "rm -rf /",
            "rm -fr /*",
            "rm --no-preserve-root -r /tmp/x",
            "rmdir /s /q C:\\",
            "rd /s C:\\Windows\\System32",
            "rd /s/q C:\\",
            "rd /q/s C:\\",
            "rmdir /s/q C:\\Windows\\System32",
            "rd /s /q /",
            "rd /s/q /",
            "rd /s/q \\",
            "Remove-Item -Recurse C:\\*",
            "Remove-Item -Recurse /",
            "Remove-Item -Recurse \\",
            "Set-ItemProperty -Path HKLM:\\Software\\Test -Name X -Value 1",
            "cat /etc/shadow",
            "cat /etc/sudoers",
            "touch .allow_media",
            "echo 1 > .privacy_guard",
            "bash -c 'sudo whoami'",
            "cmd /c reg delete HKCU\\Software\\Test",
            ":(){ :|:& };:",
        ):
            tier, reason = classify_action_command(cmd)
            self.assertEqual(tier, "L2", f"expected L2 for {cmd!r}, got {tier}: {reason}")


class TestActionProposalGate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "approvals.sqlite3"
        self.gate = ActionProposalGate(self.db_path, default_ttl_sec=60.0)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_only_creates_action_approvals_table(self) -> None:
        conn = sqlite3.connect(str(self.db_path))
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        finally:
            conn.close()
        self.assertEqual(tables, {"action_approvals"})

    def test_propose_three_tiers_and_listing(self) -> None:
        t0 = 1000.0
        p0 = self.gate.propose("int-0", "git status", summary="check repo", now_epoch=t0)
        p1 = self.gate.propose("int-1", "python build.py", summary="run build", now_epoch=t0 + 1)
        p2 = self.gate.propose("int-2", "sudo rm -rf /", summary="bad", now_epoch=t0 + 2)

        self.assertEqual(p0["tier"], "L0")
        self.assertEqual(p0["status"], "auto_approved")
        self.assertEqual(p1["tier"], "L1")
        self.assertEqual(p1["status"], "pending")
        self.assertEqual(p2["tier"], "L2")
        self.assertEqual(p2["status"], "rejected_l2")

        pending = self.gate.list_proposals(status="pending")
        self.assertEqual([p["proposal_id"] for p in pending], [p1["proposal_id"]])

        all_items = self.gate.list_proposals(status=None)
        self.assertEqual(len(all_items), 3)

        # L2 proposal cannot be promoted via decide()
        l2_attempt = self.gate.decide(p2["proposal_id"], approve=True, now_epoch=t0 + 5)
        self.assertEqual(l2_attempt["status"], "rejected_l2")
        self.assertFalse(l2_attempt["changed"])

    def test_decide_approve_reject_and_immutability(self) -> None:
        t0 = 2000.0
        p_ok = self.gate.propose("int-ok", "python task_a.py", now_epoch=t0)
        p_no = self.gate.propose("int-no", "python task_b.py", now_epoch=t0)

        approved = self.gate.decide(p_ok["proposal_id"], approve=True, actor="alice", now_epoch=t0 + 10)
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["decided_by"], "alice")
        self.assertTrue(approved["changed"])

        # Subsequent decide must not mutate terminal proposal
        second = self.gate.decide(p_ok["proposal_id"], approve=False, actor="bob", now_epoch=t0 + 20)
        self.assertEqual(second["status"], "approved")
        self.assertFalse(second["changed"])

        rejected = self.gate.decide(p_no["proposal_id"], approve=False, actor="alice", now_epoch=t0 + 15)
        self.assertEqual(rejected["status"], "rejected")
        self.assertTrue(rejected["changed"])

        with self.assertRaises(KeyError):
            self.gate.decide("prop-nonexistent", approve=True, now_epoch=t0 + 20)

    def test_expired_proposal_auto_closed_on_decide_and_sweep(self) -> None:
        t0 = 3000.0
        p_overdue = self.gate.propose("int-exp1", "python a.py", now_epoch=t0)
        p_sweep = self.gate.propose("int-exp2", "python b.py", now_epoch=t0 + 10)
        p_fresh = self.gate.propose("int-live", "python c.py", now_epoch=t0 + 50)

        # Decide after TTL -> marks expired first and refuses approval
        decided = self.gate.decide(p_overdue["proposal_id"], approve=True, now_epoch=t0 + 61.0)
        self.assertEqual(decided["status"], "expired")
        self.assertEqual(decided["decided_by"], "policy:ttl")
        self.assertFalse(decided["changed"])

        stored = self.gate.get_proposal(p_overdue["proposal_id"])
        self.assertIsNotNone(stored)
        self.assertEqual(stored["status"], "expired")  # type: ignore[index]

        # Sweep at t0 + 75 expires p_sweep (expires at t0 + 70) but keeps p_fresh (expires at t0 + 110)
        swept = self.gate.expire_stale(now_epoch=t0 + 75.0)
        self.assertEqual(swept, 1)

        pending = self.gate.list_proposals(status="pending")
        self.assertEqual([p["proposal_id"] for p in pending], [p_fresh["proposal_id"]])


class TestReplayGuardAndLoopbackServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "gate.sqlite3"
        self.gate = ActionProposalGate(self.db_path, default_ttl_sec=60.0)
        self.dispatched: list[tuple[str, dict[str, Any]]] = []

        def _dispatch(route: str, payload: dict[str, Any]) -> dict[str, Any]:
            self.dispatched.append((route, payload))
            return {"ok": True, "route": route, "received": payload}

        self.token = "test-secret-rasen-token-123456"
        self.server = RasenLoopbackServer(
            host="127.0.0.1",
            port=0,
            admin_token=self.token,
            dispatch_fn=_dispatch,
            approval_gate=self.gate,
        )
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()
        self._tmp.cleanup()

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=5.0)
        try:
            req_headers = dict(headers or {})
            payload_bytes: bytes | None = None
            if body is not None:
                payload_bytes = json.dumps(body).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/json")
                req_headers.setdefault("Content-Length", str(len(payload_bytes)))
            conn.request(method, path, body=payload_bytes, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, json.loads(raw)
        finally:
            conn.close()

    def test_non_loopback_bind_rejected_immediately(self) -> None:
        for bad_host in ("0.0.0.0", "192.168.1.5", "localhost", "example.com", ""):
            with self.assertRaises(ValueError, msg=f"expected ValueError for {bad_host!r}"):
                RasenLoopbackServer(host=bad_host, port=0, admin_token="tok")

    def test_exclusive_loopback_socket_flags(self) -> None:
        self.assertFalse(self.server.allow_reuse_address)
        if sys.platform == "win32":
            self.assertTrue(self.server.exclusive_addr_enabled)

    def test_replay_guard_bounded_eviction(self) -> None:
        guard = ReplayGuard(max_size=2)
        self.assertFalse(guard.check_and_record("short"))
        self.assertFalse(guard.check_and_record("bad id with spaces"))
        self.assertTrue(guard.check_and_record("req-00000001"))
        self.assertFalse(guard.check_and_record("req-00000001"))
        self.assertTrue(guard.check_and_record("req-00000002"))
        self.assertTrue(guard.check_and_record("req-00000003"))
        self.assertEqual(len(guard), 2)
        # req-00000001 was evicted after max_size=2
        self.assertTrue(guard.check_and_record("req-00000001"))

    def test_dns_rebinding_origin_sec_fetch_and_token_blocking(self) -> None:
        # 1. Forged Host (DNS rebinding) -> 403 + nosniff
        status, headers, data = self._raw_request(
            "GET",
            "/v1/health",
            headers={
                "Host": "evil.attacker.example:8080",
                ADMIN_TOKEN_HEADER: self.token,
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertIn("host", data["error"])

        # 2. Cross-origin browser request -> 403
        status, headers, data = self._raw_request(
            "GET",
            "/v1/health",
            headers={
                "Origin": "https://evil.attacker.example",
                ADMIN_TOKEN_HEADER: self.token,
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertIn("origin", data["error"])

        # 3. Cross-site Sec-Fetch-Site -> 403
        status, _, data = self._raw_request(
            "GET",
            "/v1/health",
            headers={
                "Sec-Fetch-Site": "cross-site",
                ADMIN_TOKEN_HEADER: self.token,
            },
        )
        self.assertEqual(status, 403)
        self.assertIn("sec-fetch-site", data["error"])

        # 4. Missing or wrong admin token -> 401
        status, _, _ = self._raw_request("GET", "/v1/health")
        self.assertEqual(status, 401)
        status, _, _ = self._raw_request(
            "GET",
            "/v1/health",
            headers={ADMIN_TOKEN_HEADER: "wrong-token"},
        )
        self.assertEqual(status, 401)

    def test_health_cue_tick_and_replay_rejection(self) -> None:
        # Valid health
        status, headers, data = self._raw_request(
            "GET",
            "/v1/health",
            headers={ADMIN_TOKEN_HEADER: self.token},
        )
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")

        # POST /v1/cue missing request id -> 400
        status, _, _ = self._raw_request(
            "POST",
            "/v1/cue",
            body={"kind": "focus_ping"},
            headers={ADMIN_TOKEN_HEADER: self.token},
        )
        self.assertEqual(status, 400)

        # POST /v1/cue fresh request id -> 200
        status, _, data = self._raw_request(
            "POST",
            "/v1/cue",
            body={"kind": "focus_ping"},
            headers={
                ADMIN_TOKEN_HEADER: self.token,
                REQUEST_ID_HEADER: "cue-req-0001",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["route"], "cue")
        self.assertEqual(len(self.dispatched), 1)

        # Replay same request id -> 409 and dispatch_fn NOT called again
        status, _, data = self._raw_request(
            "POST",
            "/v1/cue",
            body={"kind": "focus_ping"},
            headers={
                ADMIN_TOKEN_HEADER: self.token,
                REQUEST_ID_HEADER: "cue-req-0001",
            },
        )
        self.assertEqual(status, 409)
        self.assertFalse(data["ok"])
        self.assertEqual(len(self.dispatched), 1)

        # POST /v1/tick with fresh request id -> 200
        status, _, data = self._raw_request(
            "POST",
            "/v1/tick",
            body={"reason": "heartbeat"},
            headers={
                ADMIN_TOKEN_HEADER: self.token,
                REQUEST_ID_HEADER: "tick-req-0001",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["route"], "tick")
        self.assertEqual(len(self.dispatched), 2)

    def test_approvals_routes_end_to_end(self) -> None:
        # Propose L2 over HTTP -> 403
        status, _, data = self._raw_request(
            "POST",
            "/v1/approvals",
            body={"intent_id": "i-l2", "command": "sudo reboot", "now_epoch": 5000.0},
            headers={
                ADMIN_TOKEN_HEADER: self.token,
                REQUEST_ID_HEADER: "app-req-0001",
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(data["proposal"]["status"], "rejected_l2")

        # Propose L1 over HTTP -> 201
        status, _, data = self._raw_request(
            "POST",
            "/v1/approvals",
            body={
                "intent_id": "i-l1",
                "command": "python deploy.py",
                "summary": "deploy step",
                "now_epoch": 5000.0,
            },
            headers={
                ADMIN_TOKEN_HEADER: self.token,
                REQUEST_ID_HEADER: "app-req-0002",
            },
        )
        self.assertEqual(status, 201)
        proposal_id = data["proposal"]["proposal_id"]
        self.assertEqual(data["proposal"]["status"], "pending")

        # GET /v1/approvals lists the pending proposal
        status, _, data = self._raw_request(
            "GET",
            "/v1/approvals?status=pending",
            headers={ADMIN_TOKEN_HEADER: self.token},
        )
        self.assertEqual(status, 200)
        self.assertEqual([p["proposal_id"] for p in data["proposals"]], [proposal_id])

        # Approve over HTTP -> 200
        status, _, data = self._raw_request(
            "POST",
            "/v1/approvals",
            body={
                "proposal_id": proposal_id,
                "approve": True,
                "actor": "local_user",
                "now_epoch": 5010.0,
            },
            headers={
                ADMIN_TOKEN_HEADER: self.token,
                REQUEST_ID_HEADER: "app-req-0003",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["proposal"]["status"], "approved")

        # Re-deciding an already approved proposal -> 409
        status, _, data = self._raw_request(
            "POST",
            "/v1/approvals",
            body={
                "proposal_id": proposal_id,
                "approve": False,
                "now_epoch": 5015.0,
            },
            headers={
                ADMIN_TOKEN_HEADER: self.token,
                REQUEST_ID_HEADER: "app-req-0004",
            },
        )
        self.assertEqual(status, 409)
        self.assertEqual(data["proposal"]["status"], "approved")


class TestEngineLoopbackCueTrust(unittest.TestCase):
    def _post_cue(
        self,
        host: str,
        port: int,
        token: str,
        req_id: str,
        body: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        conn = http.client.HTTPConnection(host, port, timeout=5)
        try:
            conn.request(
                "POST",
                "/v1/cue",
                body=json.dumps(body, ensure_ascii=False).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    ADMIN_TOKEN_HEADER: token,
                    REQUEST_ID_HEADER: req_id,
                },
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
        finally:
            conn.close()

    def test_cue_defaults_to_untrusted_external_and_rejects_invalid_origin_trust(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=Path(tmp) / "home", disable_plugins=True) as engine:
                with self.assertRaises(ValueError):
                    engine.ingest_turn(
                        "明天下午3点提醒我检查日志",
                        origin_trust="external_untrusted",
                    )

                server = engine.create_loopback_server(
                    port=0,
                    admin_token="engine-loopback-token",
                    quiet=True,
                )
                server.start()
                try:
                    status, data = self._post_cue(
                        server.host,
                        server.port,
                        server.admin_token,
                        "engine-cue-default-001",
                        {"content": "明天下午3点提醒我检查日志"},
                    )
                    self.assertEqual(status, 200, f"unexpected response: {data}")
                    self.assertTrue(data.get("ok"), f"expected ok=True, got: {data}")
                    result = data.get("result", data)
                    compiled = result.get("compiled", [])
                    self.assertGreaterEqual(len(compiled), 1, f"expected compiled intention, got: {result}")

                    first = compiled[0]
                    intent_id = first["intent_id"] if isinstance(first, dict) else str(first)
                    stored = engine.cylinder.get(intent_id)
                    self.assertIsNotNone(stored)
                    assert stored is not None
                    self.assertIn("untrusted_origin", stored.tags)

                    bad_status, bad_data = self._post_cue(
                        server.host,
                        server.port,
                        server.admin_token,
                        "engine-cue-invalid-002",
                        {
                            "content": "明天下午3点提醒我检查日志",
                            "origin_trust": "external_untrusted",
                        },
                    )
                    self.assertEqual(bad_status, 400, f"expected 400 for invalid origin_trust, got: {bad_data}")
                    self.assertFalse(bad_data.get("ok"))
                finally:
                    server.stop()


class TestLoopbackKeepAliveClose(unittest.TestCase):
    def _send_raw_and_read_all(self, host: str, port: int, raw_request: bytes) -> bytes:
        import socket

        with socket.create_connection((host, port), timeout=3.0) as sock:
            sock.settimeout(3.0)
            sock.sendall(raw_request)
            chunks: list[bytes] = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks)

    def test_rejected_requests_close_http11_connection_without_desync(self) -> None:
        server = RasenLoopbackServer(
            host="127.0.0.1",
            port=0,
            admin_token="keepalive-secret",
            quiet=True,
        )
        server.start()
        try:
            smuggled_body = b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"

            # 1) 401 auth failure with unconsumed body must send Connection: close and close socket.
            raw_401 = (
                f"POST /v1/cue HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Content-Type: application/json\r\n"
                f"{ADMIN_TOKEN_HEADER}: wrong-token\r\n"
                f"{REQUEST_ID_HEADER}: req-401-desync\r\n"
                f"Content-Length: {len(smuggled_body)}\r\n"
                f"\r\n"
            ).encode("ascii") + smuggled_body
            resp_401 = self._send_raw_and_read_all(server.host, server.port, raw_401)
            self.assertIn(b"HTTP/1.1 401", resp_401)
            self.assertIn(b"connection: close", resp_401.lower())
            self.assertEqual(resp_401.count(b"HTTP/1.1 "), 1)

            # 2) 403 origin failure must send Connection: close and close socket.
            raw_403 = (
                f"POST /v1/cue HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Origin: https://evil.example\r\n"
                f"Content-Type: application/json\r\n"
                f"{ADMIN_TOKEN_HEADER}: keepalive-secret\r\n"
                f"{REQUEST_ID_HEADER}: req-403-desync\r\n"
                f"Content-Length: {len(smuggled_body)}\r\n"
                f"\r\n"
            ).encode("ascii") + smuggled_body
            resp_403 = self._send_raw_and_read_all(server.host, server.port, raw_403)
            self.assertIn(b"HTTP/1.1 403", resp_403)
            self.assertIn(b"connection: close", resp_403.lower())
            self.assertEqual(resp_403.count(b"HTTP/1.1 "), 1)

            # 3) 409 replay rejection must send Connection: close and close socket.
            conn = http.client.HTTPConnection(server.host, server.port, timeout=3.0)
            try:
                conn.request(
                    "POST",
                    "/v1/tick",
                    body=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        ADMIN_TOKEN_HEADER: "keepalive-secret",
                        REQUEST_ID_HEADER: "req-409-replay",
                    },
                )
                first_resp = conn.getresponse()
                first_resp.read()
                self.assertEqual(first_resp.status, 200)
            finally:
                conn.close()

            raw_409 = (
                f"POST /v1/cue HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Content-Type: application/json\r\n"
                f"{ADMIN_TOKEN_HEADER}: keepalive-secret\r\n"
                f"{REQUEST_ID_HEADER}: req-409-replay\r\n"
                f"Content-Length: {len(smuggled_body)}\r\n"
                f"\r\n"
            ).encode("ascii") + smuggled_body
            resp_409 = self._send_raw_and_read_all(server.host, server.port, raw_409)
            self.assertIn(b"HTTP/1.1 409", resp_409)
            self.assertIn(b"connection: close", resp_409.lower())
            self.assertEqual(resp_409.count(b"HTTP/1.1 "), 1)

            # 4) 413 payload too large (unconsumed body) must send Connection: close and close socket.
            raw_413 = (
                f"POST /v1/cue HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Content-Type: application/json\r\n"
                f"{ADMIN_TOKEN_HEADER}: keepalive-secret\r\n"
                f"{REQUEST_ID_HEADER}: req-413-desync\r\n"
                f"Content-Length: 9999999\r\n"
                f"\r\n"
            ).encode("ascii") + smuggled_body
            resp_413 = self._send_raw_and_read_all(server.host, server.port, raw_413)
            self.assertIn(b"HTTP/1.1 413", resp_413)
            self.assertIn(b"connection: close", resp_413.lower())
            self.assertEqual(resp_413.count(b"HTTP/1.1 "), 1)

            # 5) 400 invalid Content-Length must send Connection: close and close socket.
            raw_400 = (
                f"POST /v1/cue HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Content-Type: application/json\r\n"
                f"{ADMIN_TOKEN_HEADER}: keepalive-secret\r\n"
                f"{REQUEST_ID_HEADER}: req-400-badlen\r\n"
                f"Content-Length: nope\r\n"
                f"\r\n"
            ).encode("ascii") + smuggled_body
            resp_400 = self._send_raw_and_read_all(server.host, server.port, raw_400)
            self.assertIn(b"HTTP/1.1 400", resp_400)
            self.assertIn(b"connection: close", resp_400.lower())
            self.assertEqual(resp_400.count(b"HTTP/1.1 "), 1)

            # 6) Transfer-Encoding: chunked on allow_empty=True route (/v1/tick) must be rejected & close
            chunked_payload = b"2\r\n{}\r\n0\r\n\r\n" + smuggled_body
            raw_chunked_tick = (
                f"POST /v1/tick HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Content-Type: application/json\r\n"
                f"{ADMIN_TOKEN_HEADER}: keepalive-secret\r\n"
                f"{REQUEST_ID_HEADER}: req-chunked-tick\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"\r\n"
            ).encode("ascii") + chunked_payload
            resp_chunked_tick = self._send_raw_and_read_all(server.host, server.port, raw_chunked_tick)
            self.assertTrue(
                b"HTTP/1.1 400" in resp_chunked_tick or b"HTTP/1.1 411" in resp_chunked_tick,
                f"unexpected status for chunked tick: {resp_chunked_tick!r}",
            )
            self.assertIn(b"connection: close", resp_chunked_tick.lower())
            self.assertEqual(resp_chunked_tick.count(b"HTTP/1.1 "), 1)

            # 7) Transfer-Encoding + Content-Length CL.TE ambiguity on /v1/cue must be rejected & close
            raw_chunked_cue = (
                f"POST /v1/cue HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Content-Type: application/json\r\n"
                f"{ADMIN_TOKEN_HEADER}: keepalive-secret\r\n"
                f"{REQUEST_ID_HEADER}: req-chunked-cue\r\n"
                f"Content-Length: {len(chunked_payload)}\r\n"
                f"Transfer-Encoding: chunked\r\n"
                f"\r\n"
            ).encode("ascii") + chunked_payload
            resp_chunked_cue = self._send_raw_and_read_all(server.host, server.port, raw_chunked_cue)
            self.assertTrue(
                b"HTTP/1.1 400" in resp_chunked_cue or b"HTTP/1.1 411" in resp_chunked_cue,
                f"unexpected status for chunked cue: {resp_chunked_cue!r}",
            )
            self.assertIn(b"connection: close", resp_chunked_cue.lower())
            self.assertEqual(resp_chunked_cue.count(b"HTTP/1.1 "), 1)
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
