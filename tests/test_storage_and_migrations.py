"""Unit tests for RasenSQLiteHub and backup-protected user_version migrations."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import unittest

from rasen_fuukin.storage import (
    CURRENT_SCHEMA_VERSION,
    RasenSQLiteHub,
    SchemaMigrationError,
    SchemaMigrationStep,
    ensure_migrated,
    get_applied_migrations,
    get_schema_version,
)


_LEGACY_V0_INTENTIONS_SQL = """
CREATE TABLE IF NOT EXISTS intentions (
    intent_id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    title TEXT NOT NULL,
    scope TEXT NOT NULL,
    pin_kind TEXT NOT NULL,
    pin_target TEXT NOT NULL,
    pin_predicate_json TEXT NOT NULL,
    pin_not_before TEXT,
    pin_expires_at TEXT,
    cancel_cues_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    salience REAL NOT NULL,
    urgency REAL NOT NULL,
    status TEXT NOT NULL,
    source_card_id TEXT,
    evidence_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    embedding_blob BLOB,
    embedding_dim INTEGER NOT NULL DEFAULT 0
);
"""


def _seed_legacy_v0_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(_LEGACY_V0_INTENTIONS_SQL)
        conn.execute(
            """
            INSERT INTO intentions (
                intent_id, domain, title, scope, pin_kind, pin_target,
                pin_predicate_json, cancel_cues_json, tags_json,
                salience, urgency, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                "intent_legacy_001",
                "ops",
                "Check release gate",
                "global",
                "manual",
                "release",
                "{}",
                "[]",
                "[]",
                0.8,
                0.7,
                "armed",
            ),
        )
        conn.execute("PRAGMA user_version = 0;")
        conn.commit()
    finally:
        conn.close()


class TestRasenSQLiteHub(unittest.TestCase):
    def test_file_and_memory_init_pragmas_and_zero_handle_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "nested" / "rasen.db"
            with RasenSQLiteHub(db_path) as hub:
                self.assertFalse(hub.is_memory)
                self.assertFalse(hub.is_closed)
                self.assertEqual(get_schema_version(hub.connection), CURRENT_SCHEMA_VERSION)
                journal_mode = hub.fetchone("PRAGMA journal_mode;")
                self.assertIsNotNone(journal_mode)
                self.assertEqual(str(journal_mode[0]).lower(), "wal")
                fk = hub.fetchone("PRAGMA foreign_keys;")
                self.assertEqual(int(fk[0]), 1)
                self.assertIsNotNone(hub.migration_report)
                self.assertIsNone(hub.migration_report["backup_path"])

                with hub.transaction() as conn:
                    conn.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT);")
                    conn.execute("INSERT INTO kv VALUES ('a', '1');")

            self.assertTrue(hub.is_closed)
            # Idempotent double-close
            hub.checkpoint_and_close()
            with self.assertRaises(sqlite3.ProgrammingError):
                _ = hub.connection

            wal_file = Path(f"{db_path}-wal")
            if wal_file.exists():
                self.assertEqual(wal_file.stat().st_size, 0)

        with RasenSQLiteHub(":memory:") as mem_hub:
            self.assertTrue(mem_hub.is_memory)
            self.assertEqual(get_schema_version(mem_hub.connection), CURRENT_SCHEMA_VERSION)

    def test_reentrant_nested_transactions_commit_and_partial_rollback(self) -> None:
        with RasenSQLiteHub(":memory:") as hub:
            hub.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL);")

            # Nested commit persists both outer and inner rows
            with hub.transaction() as outer_conn:
                outer_conn.execute("INSERT INTO items (id, label) VALUES (1, 'outer');")
                with hub.transaction() as inner_conn:
                    inner_conn.execute("INSERT INTO items (id, label) VALUES (2, 'inner_ok');")

            rows = hub.fetchall("SELECT id, label FROM items ORDER BY id;")
            self.assertEqual([(r["id"], r["label"]) for r in rows], [(1, "outer"), (2, "inner_ok")])

            # Inner rollback preserves outer transaction when exception is caught
            with hub.transaction() as outer_conn:
                outer_conn.execute("INSERT INTO items (id, label) VALUES (3, 'outer_keep');")
                with self.assertRaises(RuntimeError):
                    with hub.transaction() as inner_conn:
                        inner_conn.execute("INSERT INTO items (id, label) VALUES (4, 'inner_drop');")
                        raise RuntimeError("abort inner savepoint")

            rows = hub.fetchall("SELECT id, label FROM items ORDER BY id;")
            self.assertEqual(
                [(r["id"], r["label"]) for r in rows],
                [(1, "outer"), (2, "inner_ok"), (3, "outer_keep")],
            )

            # Uncaught outer exception rolls back both outer and inner savepoint
            with self.assertRaises(ValueError):
                with hub.transaction() as outer_conn:
                    outer_conn.execute("INSERT INTO items (id, label) VALUES (5, 'outer_drop');")
                    with hub.transaction() as inner_conn:
                        inner_conn.execute("INSERT INTO items (id, label) VALUES (6, 'inner_also_drop');")
                    raise ValueError("abort outer transaction")

            rows = hub.fetchall("SELECT id FROM items ORDER BY id;")
            self.assertEqual([r["id"] for r in rows], [1, 2, 3])

    def test_post_commit_rejects_unmanaged_transactions_and_invalid_callbacks(self) -> None:
        with RasenSQLiteHub(":memory:") as hub:
            seen = []
            hub.execute("CREATE TABLE marker (value TEXT)")
            with self.assertRaises(TypeError):
                hub.on_post_commit(None)
            hub.execute("BEGIN")
            with self.assertRaisesRegex(sqlite3.OperationalError, "active transaction"):
                hub.executescript("INSERT INTO marker VALUES ('script');")
            with self.assertRaisesRegex(sqlite3.OperationalError, "hub-managed"):
                hub.on_post_commit(lambda: seen.append("raw"))
            with self.assertRaisesRegex(sqlite3.OperationalError, "hub-managed"):
                with hub.transaction() as conn:
                    conn.execute("INSERT INTO marker VALUES ('savepoint')")
                    hub.on_post_commit(lambda: seen.append("savepoint"))
            self.assertTrue(hub.connection.in_transaction)
            self.assertEqual(hub.fetchall("SELECT * FROM marker"), [])
            hub.execute("ROLLBACK")
            hub.on_post_commit(lambda: seen.append("immediate"))
            self.assertEqual(seen, ["immediate"])

    def test_close_rolls_back_and_discards_callbacks_without_revival(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "close.db"
            seen = []
            with RasenSQLiteHub(db) as hub:
                hub.execute("CREATE TABLE marker (value TEXT)")
                with hub.transaction() as conn:
                    conn.execute("INSERT INTO marker VALUES ('uncommitted')")
                    hub.on_post_commit(lambda: seen.append("closed"))
                    hub.checkpoint_and_close()
            self.assertEqual(seen, [])
            with self.assertRaises(sqlite3.ProgrammingError):
                hub.on_post_commit(lambda: seen.append("revived"))
            with RasenSQLiteHub(db) as reopened:
                self.assertEqual(reopened.fetchall("SELECT * FROM marker"), [])

    def test_post_commit_error_propagates_after_commit_and_does_not_leak(self) -> None:
        def fail() -> None:
            raise OSError("side effect failed")

        with RasenSQLiteHub(":memory:") as hub:
            hub.execute("CREATE TABLE marker (value TEXT)")
            with self.assertRaisesRegex(OSError, "side effect failed"):
                with hub.transaction() as conn:
                    conn.execute("INSERT INTO marker VALUES ('committed')")
                    hub.on_post_commit(fail)
            self.assertEqual(hub.fetchone("SELECT value FROM marker")[0], "committed")
            with hub.transaction():
                hub.on_post_commit(lambda: hub.execute("DELETE FROM marker"))
            self.assertEqual(hub.fetchall("SELECT * FROM marker"), [])

    def test_concurrent_readers_and_writers_no_sqlite_busy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "concurrent.db"
            with RasenSQLiteHub(db_path) as hub:
                hub.execute(
                    "CREATE TABLE counter_log (worker INTEGER NOT NULL, seq INTEGER NOT NULL, val INTEGER NOT NULL);"
                )
                workers = 10
                iters = 30

                def _worker(worker_id: int) -> int:
                    read_seen = 0
                    for seq in range(iters):
                        with hub.transaction() as conn:
                            conn.execute(
                                "INSERT INTO counter_log (worker, seq, val) VALUES (?, ?, ?);",
                                (worker_id, seq, worker_id * 100 + seq),
                            )
                            with hub.transaction() as nested:
                                row = nested.execute(
                                    "SELECT COUNT(*) FROM counter_log WHERE worker = ?;",
                                    (worker_id,),
                                ).fetchone()
                                read_seen += int(row[0])
                        _ = hub.fetchone("SELECT COUNT(*) FROM counter_log;")
                    return read_seen

                with ThreadPoolExecutor(max_workers=workers) as pool:
                    results = list(pool.map(_worker, range(workers)))

                self.assertEqual(len(results), workers)
                expected_per_worker = iters * (iters + 1) // 2
                self.assertTrue(all(r == expected_per_worker for r in results))

                total = hub.fetchone("SELECT COUNT(*) FROM counter_log;")
                self.assertEqual(int(total[0]), workers * iters)


class TestSchemaMigrations(unittest.TestCase):
    def test_v0_legacy_db_upgrades_smoothly_to_v2_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy_v0.db"
            _seed_legacy_v0_db(db_path)

            with RasenSQLiteHub(db_path, auto_migrate=True) as hub:
                report = hub.migration_report
                self.assertIsNotNone(report)
                self.assertEqual(report["previous_version"], 0)
                self.assertEqual(report["current_version"], CURRENT_SCHEMA_VERSION)
                self.assertEqual(
                    [s["version"] for s in report["applied"]],
                    list(range(1, CURRENT_SCHEMA_VERSION + 1)),
                )
                self.assertIsNotNone(report["backup_path"])
                backup_file = Path(report["backup_path"])
                self.assertTrue(backup_file.exists())
                self.assertTrue(backup_file.name.endswith(".pre_mig.bak"))

                cols = {
                    str(r["name"])
                    for r in hub.fetchall("PRAGMA table_info(intentions);")
                }
                self.assertIn("fire_count", cols)
                self.assertIn("last_fired_at", cols)

                indexes = {
                    str(r["name"])
                    for r in hub.fetchall("PRAGMA index_list(intentions);")
                }
                self.assertIn("idx_intentions_last_fired_at", indexes)
                self.assertIn("idx_intentions_status_fire_count", indexes)

                row = hub.fetchone(
                    "SELECT intent_id, title, fire_count, last_fired_at FROM intentions WHERE intent_id = ?;",
                    ("intent_legacy_001",),
                )
                self.assertIsNotNone(row)
                self.assertEqual(row["title"], "Check release gate")
                self.assertEqual(int(row["fire_count"]), 0)
                self.assertEqual(row["last_fired_at"], "")

                applied_rows = get_applied_migrations(hub.connection)
                self.assertEqual(
                    [r["version"] for r in applied_rows],
                    list(range(1, CURRENT_SCHEMA_VERSION + 1)),
                )

                # Second call is strictly idempotent and creates no new backup
                second_report = hub.ensure_migrated()
                self.assertEqual(second_report["previous_version"], CURRENT_SCHEMA_VERSION)
                self.assertEqual(second_report["current_version"], CURRENT_SCHEMA_VERSION)
                self.assertEqual(second_report["applied"], [])
                self.assertIsNone(second_report["backup_path"])

    def test_migration_failure_auto_restores_from_pre_mig_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "rollback_v0.db"
            _seed_legacy_v0_db(db_path)

            def _step1_force_commit(conn: sqlite3.Connection) -> None:
                # executescript forces an implicit commit to prove backup-based restore works
                conn.executescript(
                    """
                    CREATE TABLE mig_temp_marker (id INTEGER PRIMARY KEY);
                    INSERT INTO mig_temp_marker (id) VALUES (42);
                    UPDATE intentions SET title = 'CORRUPTED_MID_MIGRATION';
                    """
                )

            def _step2_explode(conn: sqlite3.Connection) -> None:
                raise RuntimeError("simulated catastrophic migration error")

            failing_steps = (
                SchemaMigrationStep(version=1, name="step1_mutate", upgrade=_step1_force_commit),
                SchemaMigrationStep(version=2, name="step2_fail", upgrade=_step2_explode),
            )

            with RasenSQLiteHub(db_path, auto_migrate=False) as hub:
                with self.assertRaises(SchemaMigrationError) as ctx:
                    hub.ensure_migrated(steps=failing_steps)
                self.assertIn("restored from", str(ctx.exception))
                self.assertIn(".pre_mig.bak", str(ctx.exception))

                # Verify live connection is completely restored to v0 original state
                self.assertEqual(get_schema_version(hub.connection), 0)
                marker = hub.fetchone(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'mig_temp_marker';"
                )
                self.assertIsNone(marker)
                row = hub.fetchone(
                    "SELECT title FROM intentions WHERE intent_id = ?;",
                    ("intent_legacy_001",),
                )
                self.assertIsNotNone(row)
                self.assertEqual(row["title"], "Check release gate")

            # Verify on-disk persistence after reopen
            backup_file = Path(f"{db_path}.pre_mig.bak")
            self.assertTrue(backup_file.exists())
            reopened = sqlite3.connect(str(db_path))
            try:
                self.assertEqual(get_schema_version(reopened), 0)
                row = reopened.execute(
                    "SELECT title FROM intentions WHERE intent_id = 'intent_legacy_001';"
                ).fetchone()
                self.assertEqual(row[0], "Check release gate")
            finally:
                reopened.close()

    def test_future_schema_version_rejected(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION + 5};")
            with self.assertRaises(SchemaMigrationError):
                ensure_migrated(conn)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
