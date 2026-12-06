"""Round 5 security regression tests for rasen-fuukin.

Covers:
1. ActionGate process substitution / input redirection blocking (`<`, `<(`, `>(`),
   split `rm` flags and critical directory L2 blocking, NaN/Inf/bool rejection,
   and `decide()` backdated clock rejection.
2. LoopbackServer server-side clock enforcement on `POST /v1/approvals`
   (ignoring client-supplied `now_epoch` to prevent TTL bypass) and duplicate
   `Host`/`Origin`/`Sec-Fetch-Site`/`Content-Length` header rejection.
3. SecurityAuditChain external HMAC sidecar `<db_path>.audit_anchor`,
   no self-resigning when anchor row or sidecar is deleted/tampered, and
   one-time legacy DB migration compatibility.
"""

from __future__ import annotations

from contextlib import closing
from http.client import HTTPMessage
import json
import os
from pathlib import Path
import socket
import sqlite3
import tempfile
import time
from typing import Any
import unittest

from rasen_fuukin.security.action_gate import (
    ActionProposalGate,
    STATUS_EXPIRED,
    STATUS_PENDING,
    classify_action_command,
)
from rasen_fuukin.engine import RasenEngine
from rasen_fuukin.security.vault import SecretVault, export_safe_bundle
from rasen_fuukin.security.audit_chain import (
    AuditChainLedger,
    GENESIS_HASH,
    compute_entry_hash,
)
from rasen_fuukin.security.loopback_server import (
    ADMIN_TOKEN_HEADER,
    REQUEST_ID_HEADER,
    RasenLoopbackServer,
    validate_loopback_request,
)


def _send_raw_http(port: int, raw_request: bytes) -> tuple[int, dict[str, Any]]:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(raw_request)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    response = b"".join(chunks)
    head, _, body = response.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
    status_code = int(status_line.split(" ", 2)[1])
    parsed = json.loads(body.decode("utf-8")) if body.strip() else {}
    return status_code, parsed


class TestRound5ActionGate(unittest.TestCase):
    def test_overwrite_import_preserves_audit_key_sources(self):
        for source in ("vault_path", "vault", "ledger_vault", "ledger_path", "anchor_key"):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                vault = SecretVault(root / "separate" / "vault.json")
                options = {}
                if source == "vault_path":
                    options["vault_path"] = root / "separate" / "vault.json"
                elif source == "vault":
                    options["vault"] = vault
                else:
                    key_options = {"vault": vault} if source == "ledger_vault" else (
                        {"vault_path": root / "separate" / "vault.json"} if source == "ledger_path"
                        else {"anchor_key": b"custom audit key"})
                    options["audit_ledger"] = AuditChainLedger(root / "engine.db", **key_options)
                with RasenEngine(home=root, db_path=root / "engine.db", load_plugins=False, **options) as engine:
                    chain = engine.audit_ledger
                    key = chain._resolve_anchor_key()
                    chain.append("before", "test", {}, now_iso="2026-12-07T00:00:00Z")
                    bundle = root / "bundle.zip"
                    engine.export_bundle(bundle)
                    for failed in (False, True):
                        old_hub = engine.db_hub
                        if failed:
                            with self.assertRaises(FileNotFoundError):
                                engine.import_bundle(root / "missing.zip", overwrite=True)
                        else:
                            engine.import_bundle(bundle, overwrite=True)
                        rebuilt = engine.audit_ledger
                        self.assertIs(rebuilt._vault, chain._vault)
                        self.assertEqual(rebuilt._vault_path, chain._vault_path)
                        self.assertEqual(rebuilt._resolve_anchor_key(), key)
                        self.assertIsNot(engine.db_hub, old_hub)
                        self.assertTrue(old_hub.is_closed)
                        self.assertIs(rebuilt._hub, engine.db_hub)
                        self.assertTrue(rebuilt.verify_chain()["ok"])
                        rebuilt.append("after", "test", {}, now_iso="2026-12-07T01:00:00Z")
                        self.assertTrue(rebuilt.verify_chain()["ok"])

    def test_overwrite_import_does_not_reanchor_corrupted_audit(self):
        for corruption in ("UPDATE security_audit_chain SET detail_json = '{}' WHERE seq = 1",
                           "UPDATE security_audit_anchor SET mac = 'invalid'"):
            with self.subTest(corruption=corruption), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                ledger = AuditChainLedger(root / "engine.db", anchor_key=b"custom anchor")
                with RasenEngine(home=root, db_path=root / "engine.db", audit_ledger=ledger, load_plugins=False) as engine:
                    ledger.append("before", "test", {"value": 1}, now_iso="2026-12-07T00:00:00Z")
                    sidecar = ledger._sidecar_path()
                    original = sidecar.read_bytes()
                    with engine.db_hub.transaction() as conn:
                        conn.execute(corruption)
                    bundle = root / "corrupted.zip"
                    export_safe_bundle(engine.db_path, bundle, master_key=engine._master_key)
                    with engine.db_hub.transaction() as conn:
                        conn.execute("CREATE TABLE changed_since_export (id INTEGER)")
                    self.assertEqual(engine.import_bundle(bundle, overwrite=True)["status"], "overwritten")
                    self.assertFalse(engine.audit_ledger.verify_chain()["ok"])
                    self.assertEqual(sidecar.read_bytes(), original)

    def test_process_substitution_and_input_redirection_not_l0(self) -> None:
        for cmd in (
            "cat <(whoami)",
            "cat < /etc/passwd",
            "tee >(cat)",
            "cat <<EOF",
            "cat <<<secret",
            "ls <(id)",
        ):
            tier, _ = classify_action_command(cmd)
            self.assertNotEqual(tier, "L0", f"expected non-L0 for {cmd!r}, got {tier}")

        for readonly_cmd in ("git status", "cat README.md", "ls -la"):
            tier, _ = classify_action_command(readonly_cmd)
            self.assertEqual(tier, "L0", f"expected L0 for {readonly_cmd!r}, got {tier}")

    def test_split_rm_flags_and_critical_paths_rejected_l2(self) -> None:
        dangerous = (
            "rm -r -f /",
            "rm -f -r /",
            "rm --recursive --force /",
            "rm --force --recursive /",
            "rm -r --force /etc",
            "rm --recursive -f /usr",
            "rm -r -f /var",
            "rm -r -f /boot",
            "rm -r -f /etc/",
            "rm -r -f /etc/*",
            r"rm -r -f C:\Windows",
            r"rm --recursive --force C:\Windows\System32",
            'sh -c "rm -r -f /etc"',
            "echo ok && rm --recursive --force /",
        )
        for cmd in dangerous:
            tier, _ = classify_action_command(cmd)
            self.assertEqual(tier, "L2", f"expected L2 for {cmd!r}, got {tier}")

        non_critical = (
            "rm -rf /tmp/demo_build",
            "rm -r -f ./dist",
            "rm -rf /var/tmp/my_cache_dir",
        )
        for cmd in non_critical:
            tier, _ = classify_action_command(cmd)
            self.assertEqual(tier, "L1", f"expected L1 for {cmd!r}, got {tier}")

    def test_nan_inf_and_bool_rejected_for_ttl_and_now_epoch(self) -> None:
        gate = ActionProposalGate(":memory:", default_ttl_sec=60.0)
        self.addCleanup(gate.close)
        for bad_ttl in (float("nan"), float("inf"), float("-inf"), 0.0, -5.0, True):
            with self.assertRaises(ValueError, msg=f"bad ttl_sec={bad_ttl!r}"):
                gate.propose("i1", "git push", ttl_sec=bad_ttl)

        for bad_now in (float("nan"), float("inf"), float("-inf"), True):
            with self.assertRaises(ValueError, msg=f"bad propose now_epoch={bad_now!r}"):
                gate.propose("i1", "git push", now_epoch=bad_now)

        proposal = gate.propose("i1", "git push", ttl_sec=60.0, now_epoch=1000.0)
        for bad_now in (float("nan"), float("inf"), float("-inf"), True):
            with self.assertRaises(ValueError, msg=f"bad decide now_epoch={bad_now!r}"):
                gate.decide(proposal["proposal_id"], approve=True, now_epoch=bad_now)

    def test_decide_rejects_backdated_now_epoch(self) -> None:
        gate = ActionProposalGate(":memory:", default_ttl_sec=60.0)
        self.addCleanup(gate.close)
        proposal = gate.propose("i1", "git push", ttl_sec=60.0, now_epoch=1000.0)
        self.assertEqual(proposal["status"], STATUS_PENDING)

        with self.assertRaises(ValueError):
            gate.decide(proposal["proposal_id"], approve=True, now_epoch=999.0)

        # Still pending after rejected backdate attempt and can be decided normally.
        approved = gate.decide(proposal["proposal_id"], approve=True, now_epoch=1010.0)
        self.assertEqual(approved["status"], "approved")


class TestRound5LoopbackServer(unittest.TestCase):
    def test_validate_rejects_duplicate_host_origin_sec_fetch_site(self) -> None:
        token = "secret-admin-token"

        # Duplicate Host via HTTPMessage.get_all
        msg_host = HTTPMessage()
        msg_host.add_header("Host", "127.0.0.1:8765")
        msg_host.add_header("Host", "evil.example")
        msg_host.add_header(ADMIN_TOKEN_HEADER, token)
        ok, status, _ = validate_loopback_request(msg_host, admin_token=token)
        self.assertFalse(ok)
        self.assertEqual(status, 403)

        # Duplicate Host via mixed-case dict
        ok, status, _ = validate_loopback_request(
            {"Host": "127.0.0.1:8765", "host": "127.0.0.1:8765", ADMIN_TOKEN_HEADER: token},
            admin_token=token,
        )
        self.assertFalse(ok)
        self.assertEqual(status, 403)

        # Duplicate Origin
        msg_origin = HTTPMessage()
        msg_origin.add_header("Host", "127.0.0.1:8765")
        msg_origin.add_header("Origin", "http://127.0.0.1:8765")
        msg_origin.add_header("Origin", "https://evil.example")
        msg_origin.add_header(ADMIN_TOKEN_HEADER, token)
        ok, status, _ = validate_loopback_request(msg_origin, admin_token=token)
        self.assertFalse(ok)
        self.assertEqual(status, 403)

        # Duplicate Sec-Fetch-Site
        msg_sfs = HTTPMessage()
        msg_sfs.add_header("Host", "127.0.0.1:8765")
        msg_sfs.add_header("Sec-Fetch-Site", "same-origin")
        msg_sfs.add_header("Sec-Fetch-Site", "cross-site")
        msg_sfs.add_header(ADMIN_TOKEN_HEADER, token)
        ok, status, _ = validate_loopback_request(msg_sfs, admin_token=token)
        self.assertFalse(ok)
        self.assertEqual(status, 403)

    def test_http_duplicate_headers_and_server_clock_enforcement(self) -> None:
        gate = ActionProposalGate(":memory:", default_ttl_sec=0.15)
        self.addCleanup(gate.close)
        token = "round5-test-token"
        server = RasenLoopbackServer(
            host="127.0.0.1",
            port=0,
            admin_token=token,
            approval_gate=gate,
            quiet=True,
        )
        server.start()
        try:
            port = server.port

            # 1. Duplicate Host header -> 403
            raw_dup_host = (
                f"GET /v1/health HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Host: evil.example\r\n"
                f"{ADMIN_TOKEN_HEADER}: {token}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            status, _ = _send_raw_http(port, raw_dup_host)
            self.assertEqual(status, 403)

            # 2. Duplicate Content-Length header -> 400
            body = b'{"intent_id":"i1","command":"git push"}'
            raw_dup_cl = (
                f"POST /v1/approvals HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"{ADMIN_TOKEN_HEADER}: {token}\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + body
            status, _ = _send_raw_http(port, raw_dup_cl)
            self.assertEqual(status, 400)

            # 3. POST /v1/approvals ignores client-supplied now_epoch (propose & decide)
            before = time.time()
            propose_body = json.dumps(
                {
                    "intent_id": "intent-r5",
                    "command": "git push origin main",
                    "summary": "test server clock",
                    "now_epoch": 9999999999.0,
                }
            ).encode("utf-8")
            raw_propose = (
                f"POST /v1/approvals HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"{ADMIN_TOKEN_HEADER}: {token}\r\n"
                f"{REQUEST_ID_HEADER}: req-r5-propose-1\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(propose_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + propose_body
            status, resp = _send_raw_http(port, raw_propose)
            after = time.time()
            self.assertEqual(status, 201, f"unexpected propose response: {resp}")
            proposal = resp["proposal"]
            self.assertGreaterEqual(proposal["created_at"], before - 1.0)
            self.assertLessEqual(proposal["created_at"], after + 1.0)

            # Wait past TTL (0.15s) and attempt to bypass expiry with backdated now_epoch
            time.sleep(0.25)
            decide_body = json.dumps(
                {
                    "proposal_id": proposal["proposal_id"],
                    "approve": True,
                    "actor": "attacker",
                    "now_epoch": proposal["created_at"] + 0.01,
                }
            ).encode("utf-8")
            raw_decide = (
                f"POST /v1/approvals HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"{ADMIN_TOKEN_HEADER}: {token}\r\n"
                f"{REQUEST_ID_HEADER}: req-r5-decide-1\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(decide_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + decide_body
            status, resp = _send_raw_http(port, raw_decide)
            self.assertEqual(status, 409, f"unexpected decide response: {resp}")
            self.assertEqual(resp["proposal"]["status"], STATUS_EXPIRED)
        finally:
            server.stop()


class TestRound5AuditChainAnchor(unittest.TestCase):
    def test_sidecar_written_and_no_self_resign_on_anchor_or_sidecar_tamper(self) -> None:
        key = b"r5-audit-anchor-secret-key-32byt"
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "audit.db"
            sidecar = Path(f"{db_path}.audit_anchor")

            chain = AuditChainLedger(db_path, anchor_key=key)
            self.addCleanup(chain.close)
            chain.append("commit_intent", "intent-1", {"k": "v1"}, now_iso="2026-11-29T00:00:00Z")
            chain.append("resolve_intent", "intent-1", {"k": "v2"}, now_iso="2026-11-29T00:01:00Z")

            self.assertTrue(sidecar.exists(), "expected external .audit_anchor sidecar")
            if os.name != "nt":
                self.assertEqual(sidecar.stat().st_mode & 0o777, 0o600)

            res = chain.verify_chain()
            self.assertTrue(res["ok"])
            self.assertTrue(res["anchored"])
            self.assertEqual(res["checked"], 2)

            # Attack 1: delete anchor row from DB -> must NOT self-resign
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("DELETE FROM security_audit_anchor")
                conn.commit()

            res_deleted_row = chain.verify_chain()
            self.assertFalse(res_deleted_row["ok"])
            self.assertEqual(res_deleted_row.get("reason"), "anchor_mismatch")

            # Re-opening DB must also refuse to self-resign
            chain_reopened = AuditChainLedger(db_path, anchor_key=key)
            self.addCleanup(chain_reopened.close)
            res_reopened = chain_reopened.verify_chain()
            self.assertFalse(res_reopened["ok"])
            self.assertEqual(res_reopened.get("reason"), "anchor_mismatch")
            with closing(sqlite3.connect(str(db_path))) as conn:
                cnt = conn.execute("SELECT COUNT(*) FROM security_audit_anchor").fetchone()[0]
                self.assertEqual(cnt, 0, "verify_chain must not self-resign deleted anchor")

    def test_sidecar_deleted_or_corrupted_or_db_wiped_detected(self) -> None:
        key = b"r5-sidecar-tamper-key-32bytes!!!"
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "audit.db"
            sidecar = Path(f"{db_path}.audit_anchor")

            chain = AuditChainLedger(db_path, anchor_key=key)
            self.addCleanup(chain.close)
            chain.append("commit_intent", "i1", {"a": 1}, now_iso="2026-11-29T00:00:00Z")
            saved_sidecar = sidecar.read_text(encoding="utf-8")

            # Attack A: sidecar corrupted
            sidecar.write_text("{bad json", encoding="utf-8")
            res = chain.verify_chain()
            self.assertFalse(res["ok"])
            self.assertEqual(res.get("reason"), "anchor_mismatch")

            # Attack B: sidecar deleted
            sidecar.unlink()
            res = chain.verify_chain()
            self.assertFalse(res["ok"])
            self.assertEqual(res.get("reason"), "anchor_mismatch")

            # Attack C: DB wiped completely while sidecar remains
            sidecar.write_text(saved_sidecar, encoding="utf-8")
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("DELETE FROM security_audit_chain")
                conn.execute("DELETE FROM security_audit_anchor")
                conn.commit()
            res = chain.verify_chain()
            self.assertFalse(res["ok"])
            self.assertEqual(res.get("reason"), "anchor_mismatch")

    def test_legacy_db_one_time_migration_then_strict(self) -> None:
        key = b"r5-legacy-migration-key-32bytes!"
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy.db"
            sidecar = Path(f"{db_path}.audit_anchor")

            # Build a legacy DB with only security_audit_chain (no anchor table, no sidecar)
            detail_json = '{"legacy":true}'
            now_iso = "2026-11-28T12:00:00Z"
            entry_hash = compute_entry_hash(
                seq=1,
                prev_hash=GENESIS_HASH,
                action="commit_intent",
                subject_id="legacy-1",
                canonical_json=detail_json,
                now_iso=now_iso,
            )
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute(
                    """
                    CREATE TABLE security_audit_chain (
                        seq INTEGER PRIMARY KEY,
                        prev_hash TEXT NOT NULL,
                        action TEXT NOT NULL,
                        subject_id TEXT NOT NULL,
                        detail_json TEXT NOT NULL,
                        now_iso TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO security_audit_chain
                        (seq, prev_hash, action, subject_id, detail_json, now_iso, entry_hash)
                    VALUES (1, ?, 'commit_intent', 'legacy-1', ?, ?, ?)
                    """,
                    (GENESIS_HASH, detail_json, now_iso, entry_hash),
                )
                conn.commit()

            # First verify migrates and writes both DB anchor and external sidecar
            chain = AuditChainLedger(db_path, anchor_key=key)
            self.addCleanup(chain.close)
            res = chain.verify_chain()
            self.assertTrue(res["ok"])
            self.assertTrue(res["anchored"])
            self.assertTrue(sidecar.exists())

            # Deleting anchor afterwards MUST fail (one-time flag already consumed)
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("DELETE FROM security_audit_anchor")
                conn.commit()
            res2 = chain.verify_chain()
            self.assertFalse(res2["ok"])
            self.assertEqual(res2.get("reason"), "anchor_mismatch")

    def test_unanchored_mode_creates_no_sidecar_and_refuses_self_resign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "plain.db"
            sidecar = Path(f"{db_path}.audit_anchor")

            chain = AuditChainLedger(db_path)
            self.addCleanup(chain.close)
            chain.append("commit_intent", "i1", {"x": 1}, now_iso="2026-11-29T00:00:00Z")
            self.assertFalse(sidecar.exists())

            res = chain.verify_chain()
            self.assertTrue(res["ok"])
            self.assertFalse(res["anchored"])

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("DELETE FROM security_audit_anchor")
                conn.commit()
            res2 = chain.verify_chain()
            self.assertFalse(res2["ok"])
            self.assertEqual(res2.get("reason"), "anchor_mismatch")


if __name__ == "__main__":
    unittest.main()
