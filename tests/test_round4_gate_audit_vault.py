"""Round-4 security tests: action_gate single '&', audit HMAC anchor, vault sidecar order."""

from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.engine import RasenEngine
from rasen_fuukin.security.action_gate import classify_action_command
from rasen_fuukin.security.audit_chain import (
    GENESIS_HASH,
    AuditChainLedger,
    compute_entry_hash,
)
from rasen_fuukin.security.vault import (
    DEFAULT_VAULT_FILENAME,
    SecretVault,
    export_safe_bundle,
    import_safe_bundle,
)


def _make_intent(iid: str) -> TypedIntention:
    return TypedIntention(
        intent_id=iid,
        domain="proj",
        title=f"title {iid}",
        scope=f"scope {iid}",
        pin=TriggerPin(kind="time_window", target="clock", predicate={"at": "2026-01-01T00:00:00Z"}),
        urgency=0.8,
        salience=0.8,
    )


class TestRound4ActionGate(unittest.TestCase):
    def test_single_ampersand_and_escaped_operators_not_l0(self) -> None:
        for cmd in (
            "dir & calc.exe",
            "dir & del /q C:\\important.txt",
            "ls ^& whoami",
            "ls ^| cat",
            "ls ^> out.txt",
            "ls ^< in.txt",
        ):
            tier, _ = classify_action_command(cmd)
            self.assertNotEqual(tier, "L0", f"expected non-L0 for {cmd!r}, got {tier}")

    def test_variable_expansion_downgraded_to_l1(self) -> None:
        for cmd in ("echo %PATH%", "dir %COMSPEC%", "dir !CMD!"):
            tier, _ = classify_action_command(cmd)
            self.assertEqual(tier, "L1", f"expected L1 for {cmd!r}, got {tier}")

    def test_lone_caret_and_readonly_commands_stay_l0(self) -> None:
        for cmd in ("git log HEAD^", "git diff HEAD^1", "dir", "ls -la", "git status"):
            tier, _ = classify_action_command(cmd)
            self.assertEqual(tier, "L0", f"expected L0 for {cmd!r}, got {tier}")


class TestRound4AuditAnchor(unittest.TestCase):
    def test_engine_truncation_rehash_and_anchor_forgery_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = RasenEngine(home=Path(tmp) / "r4", load_plugins=False)
            try:
                for i in range(5):
                    eng.commit_intention(_make_intent(f"a{i}"))

                baseline = eng.verify_audit()
                self.assertTrue(baseline["ok"])
                self.assertTrue(baseline["anchored"])
                self.assertIsNone(baseline["broken_seq"])

                # 1. Tail truncation
                with eng.db_hub.transaction() as conn:
                    max_seq = conn.execute("SELECT MAX(seq) FROM security_audit_chain").fetchone()[0]
                    conn.execute("DELETE FROM security_audit_chain WHERE seq > ?", (max_seq - 2,))
                trunc_res = eng.verify_audit()
                self.assertFalse(trunc_res["ok"])
                self.assertEqual(trunc_res.get("reason"), "anchor_mismatch")
                self.assertTrue(trunc_res["anchored"])

                # 2. Tamper row 2 + forward rehash
                with eng.db_hub.transaction() as conn:
                    conn.execute(
                        "UPDATE security_audit_chain SET detail_json=? WHERE seq=2",
                        ('{"forged":true}',),
                    )
                    rows = conn.execute(
                        "SELECT seq, action, subject_id, detail_json, now_iso "
                        "FROM security_audit_chain ORDER BY seq"
                    ).fetchall()
                    prev = GENESIS_HASH
                    for seq, action, subj, dj, ni in rows:
                        h = compute_entry_hash(
                            seq=seq,
                            prev_hash=prev,
                            action=action,
                            subject_id=subj,
                            canonical_json=dj,
                            now_iso=ni,
                        )
                        conn.execute(
                            "UPDATE security_audit_chain SET prev_hash=?, entry_hash=? WHERE seq=?",
                            (prev, h, seq),
                        )
                        prev = h
                    last_seq = rows[-1][0]
                rehash_res = eng.verify_audit()
                self.assertFalse(rehash_res["ok"])
                self.assertEqual(rehash_res.get("reason"), "anchor_mismatch")

                # 3. Also forge anchor head_seq/head_hash without knowing master key
                with eng.db_hub.transaction() as conn:
                    conn.execute(
                        "UPDATE security_audit_anchor SET head_seq=?, head_hash=?, mac=? WHERE id=1",
                        (last_seq, prev, "0" * 64),
                    )
                forged_anchor_res = eng.verify_audit()
                self.assertFalse(forged_anchor_res["ok"])
                self.assertEqual(forged_anchor_res.get("reason"), "anchor_mismatch")
            finally:
                eng.close()

    def test_degraded_without_vault_marks_unanchored_and_detects_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "standalone.sqlite3"
            ledger = AuditChainLedger(db_path)
            for i in range(3):
                ledger.append("test", f"s{i}", {"i": i}, now_iso=f"2026-01-01T00:00:0{i}Z")

            res = ledger.verify_chain()
            self.assertTrue(res["ok"])
            self.assertEqual(res["checked"], 3)
            self.assertIsNone(res["broken_seq"])
            self.assertFalse(res["anchored"])
            self.assertFalse((Path(tmp) / DEFAULT_VAULT_FILENAME).exists())

            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("DELETE FROM security_audit_chain WHERE seq = 3")
                conn.commit()
            finally:
                conn.close()

            trunc = ledger.verify_chain()
            self.assertFalse(trunc["ok"])
            self.assertEqual(trunc.get("reason"), "anchor_mismatch")
            self.assertFalse(trunc["anchored"])

    def test_legacy_db_without_anchor_auto_migrates_on_first_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy.sqlite3"
            vault = SecretVault(Path(tmp) / DEFAULT_VAULT_FILENAME)
            vault.get_or_create_master_key()

            conn = sqlite3.connect(str(db_path))
            try:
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
                prev = GENESIS_HASH
                for seq in (1, 2):
                    dj = f'{{"seq":{seq}}}'
                    ni = f"2026-01-01T00:00:0{seq}Z"
                    eh = compute_entry_hash(
                        seq=seq,
                        prev_hash=prev,
                        action="legacy",
                        subject_id=f"id{seq}",
                        canonical_json=dj,
                        now_iso=ni,
                    )
                    conn.execute(
                        "INSERT INTO security_audit_chain VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (seq, prev, "legacy", f"id{seq}", dj, ni, eh),
                    )
                    prev = eh
                conn.commit()
            finally:
                conn.close()

            ledger = AuditChainLedger(db_path)
            first = ledger.verify_chain()
            self.assertTrue(first["ok"])
            self.assertEqual(first["checked"], 2)
            self.assertTrue(first["anchored"])

            # Subsequent truncation is now detected by migrated HMAC anchor
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("DELETE FROM security_audit_chain WHERE seq = 2")
                conn.commit()
            finally:
                conn.close()

            after = ledger.verify_chain()
            self.assertFalse(after["ok"])
            self.assertEqual(after.get("reason"), "anchor_mismatch")


class TestRound4VaultSidecarOrder(unittest.TestCase):
    def _create_sqlite_db(self, path: Path, marker: str) -> None:
        conn = sqlite3.connect(str(path))
        try:
            conn.execute("CREATE TABLE t (v TEXT)")
            conn.execute("INSERT INTO t VALUES (?)", (marker,))
            conn.commit()
        finally:
            conn.close()

    def test_sidecar_busy_aborts_before_replace_and_cleans_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_db = root / "src.sqlite3"
            dst_db = root / "dst.sqlite3"
            bundle = root / "bundle.zip"
            key = b"k" * 32

            self._create_sqlite_db(src_db, "new_version")
            self._create_sqlite_db(dst_db, "original_version")
            export_safe_bundle(src_db, bundle, master_key=key)

            wal_file = Path(str(dst_db) + "-wal")
            shm_file = Path(str(dst_db) + "-shm")
            wal_file.write_bytes(b"wal-bytes")
            shm_file.write_bytes(b"shm-bytes")

            original_bytes = dst_db.read_bytes()
            real_remove = os.remove

            def fake_remove(path: str | os.PathLike[str], *args, **kwargs) -> None:
                if str(path).endswith("-shm"):
                    raise PermissionError("sidecar locked by another process")
                real_remove(path, *args, **kwargs)

            with patch("rasen_fuukin.security.vault.os.remove", side_effect=fake_remove):
                with self.assertRaises(OSError):
                    import_safe_bundle(bundle, dst_db, master_key=key, overwrite=True)

            # Main DB untouched
            self.assertEqual(dst_db.read_bytes(), original_bytes)
            # Temp files cleaned up
            leftover_tmps = [p for p in root.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftover_tmps, [])

    def test_overwrite_removes_sidecars_and_replaces_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_db = root / "src.sqlite3"
            dst_db = root / "dst.sqlite3"
            bundle = root / "bundle.zip"
            key = b"k" * 32

            self._create_sqlite_db(src_db, "new_version")
            self._create_sqlite_db(dst_db, "original_version")
            export_safe_bundle(src_db, bundle, master_key=key)

            wal_file = Path(str(dst_db) + "-wal")
            shm_file = Path(str(dst_db) + "-shm")
            wal_file.write_bytes(b"stale-wal")
            shm_file.write_bytes(b"stale-shm")

            res = import_safe_bundle(bundle, dst_db, master_key=key, overwrite=True)
            self.assertEqual(res["status"], "overwritten")
            self.assertFalse(wal_file.exists())
            self.assertFalse(shm_file.exists())

            conn = sqlite3.connect(str(dst_db))
            try:
                val = conn.execute("SELECT v FROM t").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(val, "new_version")


if __name__ == "__main__":
    unittest.main()
