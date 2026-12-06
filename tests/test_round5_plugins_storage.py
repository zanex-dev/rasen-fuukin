"""Round-5 audit regression tests for rasen-fuukin plugins and SQLite pool (T12)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import threading
import unittest
from unittest import mock

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.plugins.epoch_vault import EpochColdVault
from rasen_fuukin.plugins.probes import (
    _inspect_fs_target,
    make_fs_snapshot_probe,
    make_sqlite_ro_probe,
)
from rasen_fuukin.plugins.thermal_radar import ThermalRadar
from rasen_fuukin.storage.sqlite_pool import RasenSQLiteHub


def _init_hot_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE intentions (
                intent_id TEXT PRIMARY KEY,
                domain TEXT NOT NULL,
                title TEXT NOT NULL,
                scope TEXT NOT NULL,
                pin_kind TEXT NOT NULL,
                pin_target TEXT NOT NULL,
                pin_predicate_json TEXT NOT NULL DEFAULT '{}',
                pin_not_before TEXT,
                pin_expires_at TEXT,
                cancel_cues_json TEXT NOT NULL DEFAULT '[]',
                tags_json TEXT NOT NULL DEFAULT '[]',
                salience REAL NOT NULL DEFAULT 0.5,
                urgency REAL NOT NULL DEFAULT 0.5,
                status TEXT NOT NULL,
                source_card_id TEXT,
                evidence_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT '',
                embedding_blob BLOB,
                embedding_dim INTEGER NOT NULL DEFAULT 0,
                fire_count INTEGER NOT NULL DEFAULT 0,
                last_fired_at TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE probe_snapshots (
                probe_key TEXT PRIMARY KEY,
                intent_id TEXT NOT NULL,
                target TEXT NOT NULL,
                value_json TEXT NOT NULL,
                value_digest TEXT NOT NULL,
                observed_at TEXT NOT NULL
            );

            CREATE TABLE transition_log (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                intent_id TEXT NOT NULL,
                from_status TEXT NOT NULL,
                to_status TEXT NOT NULL,
                reason TEXT NOT NULL,
                detail_json TEXT NOT NULL DEFAULT '{}',
                transitioned_at TEXT NOT NULL
            );

            CREATE TABLE monologues (
                monologue_id TEXT PRIMARY KEY,
                body TEXT NOT NULL,
                status TEXT NOT NULL,
                consumed_at TEXT,
                updated_at TEXT NOT NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def _insert_intention_row(
    db_path: Path,
    *,
    intent_id: str,
    title: str = "Test Intention",
    status: str = "enacted",
    created_at: str = "2025-01-01T00:00:00+00:00",
    updated_at: str = "2025-01-02T00:00:00+00:00",
    fire_count: int = 0,
    last_fired_at: str = "",
) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT INTO intentions (
                intent_id, domain, title, scope,
                pin_kind, pin_target, pin_predicate_json,
                pin_not_before, pin_expires_at,
                cancel_cues_json, tags_json,
                salience, urgency, status,
                source_card_id, evidence_note,
                created_at, updated_at,
                embedding_blob, embedding_dim,
                fire_count, last_fired_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                intent_id,
                "proj",
                title,
                "unit test scope",
                "time_window",
                "clock",
                "{}",
                None,
                None,
                "[]",
                '["r5"]',
                0.7,
                0.6,
                status,
                None,
                "note",
                created_at,
                updated_at,
                None,
                0,
                fire_count,
                last_fired_at,
            ),
        )
        conn.commit()
    finally:
        conn.close()


class TestEpochVaultRound5(unittest.TestCase):
    def test_restore_monologues_preserves_existing_hot_rows(self):
        conn = sqlite3.connect(self.db_path)
        try:
            conn.executemany("INSERT INTO monologues VALUES (?, ?, 'consumed', ?, ?)",
                             [(mid, "cold", "2025-01-01T00:00:00Z", "2025-01-01T00:00:00Z")
                              for mid in ("conflict", "clean")])
            conn.commit()
            vault = EpochColdVault(self.db_path, self.vault_dir)
            epoch = vault.seal_epoch(older_than_days=14, now_iso="2026-12-07T00:00:00Z")
            live = ("conflict", "live", "pending", None, "2026-12-07T00:00:00Z")
            conn.execute("INSERT INTO monologues VALUES (?, ?, ?, ?, ?)", live)
            conn.commit()
            restored = vault.restore_epoch(epoch["epoch_id"])
            self.assertEqual(conn.execute("SELECT * FROM monologues WHERE monologue_id='conflict'").fetchone(), live)
            self.assertEqual(restored["restored_monologues"], 1)
            self.assertEqual(restored["monologue_ids"], ["clean"])
            self.assertEqual(restored["skipped_monologues"], ["conflict"])
            self.assertEqual(conn.execute("SELECT body, status FROM monologues WHERE monologue_id='clean'").fetchone(),
                             ("cold", "consumed"))
            again = vault.restore_epoch(epoch["epoch_id"])
            self.assertEqual(again["restored_monologues"], 0)
            self.assertEqual(set(again["skipped_monologues"]), {"conflict", "clean"})
        finally:
            conn.close()

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "hot.db"
        self.vault_dir = self.root / "vault"
        _init_hot_db(self.db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_seal_epoch_toctou_protects_reopened_or_updated_intention(self) -> None:
        _insert_intention_row(
            self.db_path,
            intent_id="int_reopen",
            status="enacted",
            updated_at="2025-01-02T00:00:00+00:00",
        )
        _insert_intention_row(
            self.db_path,
            intent_id="int_updated_ts",
            status="expired",
            updated_at="2025-01-02T00:00:00+00:00",
        )
        _insert_intention_row(
            self.db_path,
            intent_id="int_unchanged",
            status="enacted",
            updated_at="2025-01-02T00:00:00+00:00",
        )

        conn = sqlite3.connect(str(self.db_path))
        conn.execute(
            "INSERT INTO transition_log (intent_id, from_status, to_status, reason, detail_json, transitioned_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("int_reopen", "watching", "enacted", "done", "{}", "2025-01-02T00:00:00+00:00"),
        )
        conn.commit()
        conn.close()

        vault = EpochColdVault(self.db_path, self.vault_dir)
        orig_verify = vault._verify_epoch_directory
        mutated = {"done": False}

        def _hook_verify(*args, **kwargs):
            res = orig_verify(*args, **kwargs)
            if not mutated["done"]:
                mutated["done"] = True
                # Simulate concurrent hot-DB mutations after cold export, before hot DELETE
                c = sqlite3.connect(str(self.db_path))
                c.execute(
                    "UPDATE intentions SET status = 'watching', updated_at = '2026-11-29T01:00:00+00:00' "
                    "WHERE intent_id = 'int_reopen'"
                )
                c.execute(
                    "UPDATE intentions SET updated_at = '2026-11-29T01:05:00+00:00' "
                    "WHERE intent_id = 'int_updated_ts'"
                )
                c.commit()
                c.close()
            return res

        with mock.patch.object(vault, "_verify_epoch_directory", side_effect=_hook_verify):
            res = vault.seal_epoch(older_than_days=14, now_iso="2026-11-29T00:00:00+00:00")

        self.assertTrue(res["sealed"])
        self.assertEqual(res["removed_intentions"], 1)

        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        remaining = {r["intent_id"]: dict(r) for r in conn.execute("SELECT * FROM intentions").fetchall()}
        tr_count = conn.execute(
            "SELECT COUNT(*) FROM transition_log WHERE intent_id = 'int_reopen'"
        ).fetchone()[0]
        conn.close()

        self.assertIn("int_reopen", remaining)
        self.assertEqual(remaining["int_reopen"]["status"], "watching")
        self.assertIn("int_updated_ts", remaining)
        self.assertNotIn("int_unchanged", remaining)
        self.assertEqual(tr_count, 1)

    def test_seal_epoch_toctou_protects_mutated_monologue(self) -> None:
        conn = sqlite3.connect(str(self.db_path))
        conn.execute(
            "INSERT INTO monologues (monologue_id, body, status, consumed_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            ("m_mut", "hello", "consumed", "2025-01-02T00:00:00+00:00", "2025-01-02T00:00:00+00:00"),
        )
        conn.execute(
            "INSERT INTO monologues (monologue_id, body, status, consumed_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            ("m_ok", "bye", "consumed", "2025-01-02T00:00:00+00:00", "2025-01-02T00:00:00+00:00"),
        )
        conn.commit()
        conn.close()

        vault = EpochColdVault(self.db_path, self.vault_dir)
        orig_verify = vault._verify_epoch_directory
        mutated = {"done": False}

        def _hook_verify(*args, **kwargs):
            res = orig_verify(*args, **kwargs)
            if not mutated["done"]:
                mutated["done"] = True
                c = sqlite3.connect(str(self.db_path))
                c.execute(
                    "UPDATE monologues SET status = 'pending', updated_at = '2026-11-29T02:00:00+00:00' "
                    "WHERE monologue_id = 'm_mut'"
                )
                c.commit()
                c.close()
            return res

        with mock.patch.object(vault, "_verify_epoch_directory", side_effect=_hook_verify):
            res = vault.seal_epoch(older_than_days=14, now_iso="2026-11-29T00:00:00+00:00")

        self.assertTrue(res["sealed"])
        self.assertEqual(res["removed_monologues"], 1)

        conn = sqlite3.connect(str(self.db_path))
        ids = [r[0] for r in conn.execute("SELECT monologue_id FROM monologues").fetchall()]
        conn.close()
        self.assertEqual(ids, ["m_mut"])

    def test_seal_and_restore_preserves_fire_count_and_last_fired_at(self) -> None:
        _insert_intention_row(
            self.db_path,
            intent_id="int_fired",
            status="enacted",
            updated_at="2025-01-05T00:00:00+00:00",
            fire_count=7,
            last_fired_at="2025-01-04T23:59:59+00:00",
        )
        vault = EpochColdVault(self.db_path, self.vault_dir)
        sealed = vault.seal_epoch(older_than_days=14, now_iso="2026-11-29T00:00:00+00:00")
        self.assertTrue(sealed["sealed"])
        epoch_id = sealed["epoch_id"]

        # Hot row should have been evicted
        conn = sqlite3.connect(str(self.db_path))
        self.assertIsNone(
            conn.execute("SELECT 1 FROM intentions WHERE intent_id = 'int_fired'").fetchone()
        )
        conn.close()

        restored = vault.restore_epoch(epoch_id)
        self.assertTrue(restored["ok"])
        self.assertEqual(restored["restored_intentions"], 1)
        self.assertEqual(restored["skipped_active"], [])

        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT fire_count, last_fired_at, status FROM intentions WHERE intent_id = 'int_fired'"
        ).fetchone()
        conn.close()
        self.assertIsNotNone(row)
        self.assertEqual(row["fire_count"], 7)
        self.assertEqual(row["last_fired_at"], "2025-01-04T23:59:59+00:00")
        self.assertEqual(row["status"], "enacted")

    def test_restore_epoch_skips_active_intention_without_overwriting(self) -> None:
        _insert_intention_row(
            self.db_path,
            intent_id="int_conflict",
            title="Old Enacted",
            status="enacted",
            updated_at="2025-01-05T00:00:00+00:00",
            fire_count=2,
            last_fired_at="2025-01-04T00:00:00+00:00",
        )
        _insert_intention_row(
            self.db_path,
            intent_id="int_clean",
            title="Clean Enacted",
            status="enacted",
            updated_at="2025-01-05T00:00:00+00:00",
            fire_count=4,
            last_fired_at="2025-01-04T12:00:00+00:00",
        )

        vault = EpochColdVault(self.db_path, self.vault_dir)
        sealed = vault.seal_epoch(older_than_days=14, now_iso="2026-11-29T00:00:00+00:00")
        epoch_id = sealed["epoch_id"]

        # Re-insert int_conflict into hot DB as an ACTIVE watching intention
        _insert_intention_row(
            self.db_path,
            intent_id="int_conflict",
            title="Live Active Intention",
            status="watching",
            updated_at="2026-11-29T03:00:00+00:00",
            fire_count=99,
            last_fired_at="2026-11-29T02:59:00+00:00",
        )

        restored = vault.restore_epoch(epoch_id)
        self.assertTrue(restored["ok"])
        self.assertEqual(restored["skipped_active"], ["int_conflict"])
        self.assertEqual(restored["skipped_active_count"], 1)
        self.assertEqual(restored["restored_intentions"], 1)
        self.assertEqual(restored["intention_ids"], ["int_clean"])

        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        live = conn.execute(
            "SELECT title, status, fire_count, last_fired_at FROM intentions WHERE intent_id = 'int_conflict'"
        ).fetchone()
        clean = conn.execute(
            "SELECT title, status, fire_count, last_fired_at FROM intentions WHERE intent_id = 'int_clean'"
        ).fetchone()
        conn.close()

        self.assertEqual(live["title"], "Live Active Intention")
        self.assertEqual(live["status"], "watching")
        self.assertEqual(live["fire_count"], 99)
        self.assertEqual(live["last_fired_at"], "2026-11-29T02:59:00+00:00")
        self.assertEqual(clean["fire_count"], 4)
        self.assertEqual(clean["last_fired_at"], "2025-01-04T12:00:00+00:00")


class TestThermalRadarRound5(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sync_if_opportune_stops_at_last_newline_and_preserves_partial_utf8(self) -> None:
        transcript = self.root / "session.jsonl"
        line1 = b'{"role":"user","text":"first line"}\n'
        # Second line contains multi-byte UTF-8 ("测试") truncated mid-codepoint and no newline
        line2_full = '{"role":"assistant","text":"测试完整消息"}\n'.encode("utf-8")
        split_at = line2_full.index("测试".encode("utf-8")) + 2  # mid-character cut!
        line2_part1 = line2_full[:split_at]
        line2_part2 = line2_full[split_at:]

        transcript.write_bytes(line1 + line2_part1)
        now = transcript.stat().st_mtime + 220.0  # in COOLING_WINDOW

        radar = ThermalRadar(self.home, clock=lambda: now)
        ingested: list[str] = []

        res1 = radar.sync_if_opportune(
            transcript,
            ingest_fn=lambda text: ingested.append(text) or len(text),
            now_epoch=now,
        )
        self.assertTrue(res1["synced"])
        self.assertEqual(res1["new_offset"], len(line1))
        self.assertEqual(res1["bytes_read"], len(line1))
        self.assertEqual(ingested, [line1.decode("utf-8")])

        # Calling again before line2 completes must NOT advance offset or call ingest_fn
        res_mid = radar.sync_if_opportune(
            transcript,
            ingest_fn=lambda text: ingested.append(text) or len(text),
            now_epoch=now + 1.0,
        )
        self.assertFalse(res_mid["synced"])
        self.assertEqual(res_mid["reason"], "incomplete_line")
        self.assertEqual(res_mid["new_offset"], len(line1))
        self.assertEqual(res_mid["bytes_read"], 0)
        self.assertEqual(len(ingested), 1)

        # Complete line2 and sync again -> lossless UTF-8 decoding
        with transcript.open("ab") as fh:
            fh.write(line2_part2)
        now2 = transcript.stat().st_mtime + 220.0
        res2 = radar.sync_if_opportune(
            transcript,
            ingest_fn=lambda text: ingested.append(text) or len(text),
            now_epoch=now2,
        )
        self.assertTrue(res2["synced"])
        self.assertEqual(res2["new_offset"], len(line1) + len(line2_full))
        self.assertEqual(ingested[1], line2_full.decode("utf-8"))
        self.assertIn("测试完整消息", ingested[1])

    def test_concurrent_cursor_updates_merge_without_losing_entries(self) -> None:
        files: list[Path] = []
        for idx in range(8):
            fp = self.root / f"t_{idx}.jsonl"
            fp.write_text(f'{{"idx":{idx}}}\n', encoding="utf-8")
            files.append(fp)

        errors: list[BaseException] = []
        barrier = threading.Barrier(len(files))

        def _worker(fp: Path) -> None:
            try:
                now = fp.stat().st_mtime + 220.0
                radar = ThermalRadar(self.home, clock=lambda: now)
                barrier.wait()
                res = radar.sync_if_opportune(
                    fp,
                    ingest_fn=lambda text: len(text),
                    now_epoch=now,
                )
                assert res["synced"] is True
                radar.probe_transcript(fp, now_epoch=now + 1.0, persist=True)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(fp,)) for fp in files]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        radar = ThermalRadar(self.home)
        for fp in files:
            cur = radar.get_cursor(fp)
            self.assertEqual(cur.get("offset"), fp.stat().st_size)

        # Cursor JSON must be valid and contain all 8 keys
        saved = json.loads(radar.cursor_path.read_text(encoding="utf-8"))
        self.assertEqual(len(saved["cursors"]), len(files))


class TestProbesSymlinkRound5(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_intent(self, target: str, predicate: dict) -> TypedIntention:
        return TypedIntention(
            intent_id="intent_probe_r5",
            domain="proj",
            title="Probe symlink test",
            scope="security",
            pin=TriggerPin(kind="state_delta", target=target, predicate=predicate),
        )

    def test_fs_snapshot_rejects_reparse_point_target_and_ancestor(self) -> None:
        sub = self.root / "linkdir"
        sub.mkdir()
        target_file = sub / "secret.txt"
        target_file.write_text("top-secret", encoding="utf-8")

        probe = make_fs_snapshot_probe()
        intent_file = self._make_intent("fs_snapshot", {"path": str(target_file)})

        real_lstat = os.lstat

        class _FakeReparseStat:
            st_mode = stat.S_IFREG | 0o644
            st_file_attributes = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT

        def _lstat_target_reparse(p, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(p))) == os.path.normcase(str(target_file)):
                return _FakeReparseStat()
            return real_lstat(p, *args, **kwargs)

        with mock.patch("rasen_fuukin.plugins.probes.os.lstat", side_effect=_lstat_target_reparse):
            with self.assertRaises(PermissionError):
                probe(intent_file)

        def _lstat_ancestor_reparse(p, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(p))) == os.path.normcase(str(sub)):
                return _FakeReparseStat()
            return real_lstat(p, *args, **kwargs)

        with mock.patch("rasen_fuukin.plugins.probes.os.lstat", side_effect=_lstat_ancestor_reparse):
            with self.assertRaises(PermissionError):
                probe(intent_file)

    def test_fs_snapshot_dir_walk_skips_symlink_and_reparse_entries(self) -> None:
        scan_dir = self.root / "workspace"
        scan_dir.mkdir()
        good_file = scan_dir / "good.txt"
        good_file.write_text("ok", encoding="utf-8")
        evil_file = scan_dir / "evil_link.txt"
        evil_file.write_text("outside", encoding="utf-8")
        evil_sub = scan_dir / "evil_junction"
        evil_sub.mkdir()
        (evil_sub / "nested_secret.txt").write_text("leak", encoding="utf-8")

        real_lstat = os.lstat

        class _FakeReparseStat:
            st_mode = stat.S_IFREG | 0o644
            st_file_attributes = 0x400

        evil_targets = {
            os.path.normcase(str(evil_file)),
            os.path.normcase(str(evil_sub)),
        }

        def _lstat_skip_evil(p, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(p))) in evil_targets:
                return _FakeReparseStat()
            return real_lstat(p, *args, **kwargs)

        with mock.patch("rasen_fuukin.plugins.probes.os.lstat", side_effect=_lstat_skip_evil):
            snap_flat = _inspect_fs_target(scan_dir, recursive=False)
            snap_rec = _inspect_fs_target(scan_dir, recursive=True)

        self.assertEqual(snap_flat["file_count"], 1)
        self.assertEqual(snap_rec["file_count"], 1)

    def test_sqlite_ro_rejects_reparse_point_db_and_ancestor(self) -> None:
        sub = self.root / "dbdir"
        sub.mkdir()
        db_file = sub / "sample.db"
        conn = sqlite3.connect(str(db_file))
        try:
            conn.executescript("CREATE TABLE t (x INT); INSERT INTO t VALUES (1);")
            conn.commit()
        finally:
            conn.close()

        probe = make_sqlite_ro_probe()
        intent = self._make_intent(
            "sqlite_ro",
            {"db_path": str(db_file), "query": "SELECT COUNT(*) FROM t"},
        )

        # Normal read works
        ok_res = probe(intent)
        self.assertEqual(ok_res["facts"]["value"], 1)

        real_lstat = os.lstat

        class _FakeSymlinkStat:
            st_mode = stat.S_IFLNK | 0o777
            st_file_attributes = 0

        def _lstat_db_symlink(p, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(p))) == os.path.normcase(str(db_file)):
                return _FakeSymlinkStat()
            return real_lstat(p, *args, **kwargs)

        with mock.patch("rasen_fuukin.plugins.probes.os.lstat", side_effect=_lstat_db_symlink):
            with self.assertRaises(PermissionError):
                probe(intent)

        class _FakeReparseStat:
            st_mode = stat.S_IFDIR | 0o755
            st_file_attributes = 0x400

        def _lstat_ancestor_reparse(p, *args, **kwargs):
            if os.path.normcase(os.path.abspath(str(p))) == os.path.normcase(str(sub)):
                return _FakeReparseStat()
            return real_lstat(p, *args, **kwargs)

        with mock.patch("rasen_fuukin.plugins.probes.os.lstat", side_effect=_lstat_ancestor_reparse):
            with self.assertRaises(PermissionError):
                probe(intent)

    def test_windows_ntfs_junction_rejected_and_skipped(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows NTFS junction test")
        import subprocess

        outside_dir = self.root / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "secret.txt").write_text("leaked", encoding="utf-8")
        outside_db = outside_dir / "ext.db"
        conn = sqlite3.connect(str(outside_db))
        try:
            conn.executescript("CREATE TABLE s (v INT); INSERT INTO s VALUES (42);")
            conn.commit()
        finally:
            conn.close()

        scan_dir = self.root / "safe_scan"
        scan_dir.mkdir()
        (scan_dir / "inside.txt").write_text("safe", encoding="utf-8")
        junction = scan_dir / "ext_junction"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            self.skipTest(f"mklink /J unavailable: {proc.stderr.strip()}")

        try:
            # 1) Direct fs_snapshot on junction or descendant inside junction must raise PermissionError
            fs_probe = make_fs_snapshot_probe()
            with self.assertRaises(PermissionError):
                fs_probe(self._make_intent("fs_snapshot", {"path": str(junction)}))
            with self.assertRaises(PermissionError):
                fs_probe(
                    self._make_intent("fs_snapshot", {"path": str(junction / "secret.txt")})
                )

            # 2) Recursive fs_snapshot on parent dir must skip junction & only count inside.txt
            snap = _inspect_fs_target(scan_dir, recursive=True)
            self.assertEqual(snap["file_count"], 1)

            # 3) sqlite_ro via junction ancestor must raise PermissionError
            sql_probe = make_sqlite_ro_probe()
            with self.assertRaises(PermissionError):
                sql_probe(
                    self._make_intent(
                        "sqlite_ro",
                        {
                            "db_path": str(junction / "ext.db"),
                            "query": "SELECT v FROM s",
                        },
                    )
                )
        finally:
            # Remove junction safely before TemporaryDirectory cleanup
            subprocess.run(["cmd", "/c", "rmdir", str(junction)], capture_output=True, check=False)

    def test_real_os_symlink_rejected_when_supported(self) -> None:
        outside = self.root / "outside.txt"
        outside.write_text("external", encoding="utf-8")
        link_path = self.root / "link.txt"
        try:
            os.symlink(outside, link_path)
        except OSError:
            self.skipTest("OS/user lacks privilege to create real symlinks")

        probe = make_fs_snapshot_probe()
        intent = self._make_intent("fs_snapshot", {"path": str(link_path)})
        with self.assertRaises(PermissionError):
            probe(intent)


class TestSQLitePoolRound5(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "pool.db"
        self.hub = RasenSQLiteHub(self.db_path, auto_migrate=False)
        with self.hub.transaction() as conn:
            conn.executescript(
                """
                CREATE TABLE parent (id INTEGER PRIMARY KEY);
                CREATE TABLE child (
                    id INTEGER PRIMARY KEY,
                    parent_id INTEGER NOT NULL REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED
                );
                """
            )

    def tearDown(self) -> None:
        self.hub.checkpoint_and_close()
        self._tmp.cleanup()

    def test_transaction_commit_error_rolls_back_without_dangling_tx(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            with self.hub.transaction() as conn:
                conn.execute("INSERT INTO child (id, parent_id) VALUES (1, 999);")

        # Connection must NOT be left in a dangling transaction!
        self.assertFalse(self.hub._require_conn().in_transaction)
        self.assertEqual(self.hub._tx_depth, 0)

        # Subsequent transactions must succeed cleanly
        with self.hub.transaction() as conn:
            conn.execute("INSERT INTO parent (id) VALUES (10);")
            conn.execute("INSERT INTO child (id, parent_id) VALUES (2, 10);")

        count = self.hub.execute("SELECT COUNT(*) FROM child").fetchone()[0]
        self.assertEqual(count, 1)

    def test_nested_savepoint_release_error_rolls_back_and_cleans_up(self) -> None:
        with self.hub.transaction() as outer_conn:
            outer_conn.execute("INSERT INTO parent (id) VALUES (1);")
            # Simulate a failure during RELEASE SAVEPOINT on the inner transaction
            orig_require = self.hub._require_conn

            class _FailingReleaseConn:
                def __init__(self, real: sqlite3.Connection) -> None:
                    self._real = real
                    self._failed_once = False

                @property
                def in_transaction(self) -> bool:
                    return self._real.in_transaction

                def execute(self, sql: str, *args, **kwargs):
                    if (
                        sql.strip().upper().startswith("RELEASE SAVEPOINT")
                        and not self._failed_once
                    ):
                        self._failed_once = True
                        raise sqlite3.IntegrityError("simulated deferred release failure")
                    return self._real.execute(sql, *args, **kwargs)

            wrapped = _FailingReleaseConn(outer_conn)
            with mock.patch.object(self.hub, "_require_conn", return_value=wrapped):
                with self.assertRaises(sqlite3.IntegrityError):
                    with self.hub.transaction() as inner_conn:
                        inner_conn.execute("INSERT INTO parent (id) VALUES (2);")

            # Outer transaction is still alive, inner insert (id=2) was rolled back
            self.assertTrue(outer_conn.in_transaction)
            ids = [r[0] for r in outer_conn.execute("SELECT id FROM parent ORDER BY id").fetchall()]
            self.assertEqual(ids, [1])

        self.assertFalse(self.hub._require_conn().in_transaction)
        self.assertEqual(self.hub._tx_depth, 0)


if __name__ == "__main__":
    unittest.main()
