"""Transaction boundaries shared by schema setup, audit anchors and probe snapshots."""

from pathlib import Path
import json
import sqlite3
import tempfile
import unittest
from unittest import mock

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.cylinder import store as cylinder_store
from rasen_fuukin.cylinder.store import IntentionCylinder
from rasen_fuukin.plugins.probes import ProbeStateCache
from rasen_fuukin.security.audit_chain import AuditChainLedger
from rasen_fuukin.storage import RasenSQLiteHub, SchemaMigrationError, ensure_migrated


class TestTransactionBoundaries(unittest.TestCase):
    def test_pending_migrations_and_executescript_never_commit_outer_writes(self):
        for operation in ("migration", "script", "raw_script"):
            with self.subTest(operation=operation), RasenSQLiteHub(":memory:", auto_migrate=False) as hub:
                hub.execute("CREATE TABLE marker (value TEXT)")
                error = SchemaMigrationError if operation == "migration" else sqlite3.OperationalError
                message = (
                    "Cannot run schema migrations inside an active transaction."
                    if operation == "migration" else "Cannot run executescript inside an active transaction"
                )
                with self.assertRaises(error) as caught:
                    if operation == "raw_script":
                        hub.execute("BEGIN")
                    with hub.transaction() as conn:
                        conn.execute("INSERT INTO marker VALUES ('uncommitted')")
                        if operation == "migration":
                            ensure_migrated(conn)
                        else:
                            hub.executescript("INSERT INTO marker VALUES ('script');")
                self.assertEqual(str(caught.exception), message)
                if hub.connection.in_transaction:
                    hub.execute("ROLLBACK")
                self.assertEqual(hub.fetchall("SELECT * FROM marker"), [])
                self.assertEqual(hub.fetchone("PRAGMA user_version")[0], 0)

    def test_idempotent_migrations_allow_active_transaction(self):
        with RasenSQLiteHub(":memory:") as hub:
            with hub.transaction() as conn:
                self.assertEqual(ensure_migrated(conn)["applied"], [])
                self.assertTrue(conn.in_transaction)

    def test_cylinder_ddl_and_complete_trigger_blocks_respect_outer_rollback(self):
        trigger = """
CREATE TRIGGER IF NOT EXISTS test_fts_update AFTER UPDATE OF title ON intentions
BEGIN
    DELETE FROM cylinder_fts WHERE intent_id = new.intent_id;
    INSERT INTO cylinder_fts (intent_id, title_tokens) VALUES (new.intent_id, new.title);
END;
"""
        intent = TypedIntention(
            intent_id="fts-test", domain="proj", title="alpha", scope="global",
            pin=TriggerPin(kind="event_cue", target="test", predicate={"event": "test"}),
        )
        with RasenSQLiteHub(":memory:") as hub, mock.patch.object(
            cylinder_store, "_SCHEMA_SQL", cylinder_store._SCHEMA_SQL + trigger
        ):
            hub.execute("CREATE TABLE marker (value TEXT)")
            with self.assertRaisesRegex(RuntimeError, "abort"):
                with hub.transaction() as conn:
                    conn.execute("INSERT INTO marker VALUES ('uncommitted')")
                    with IntentionCylinder(":memory:", hub=hub) as cylinder:
                        cylinder.upsert(intent)
                        self.assertEqual(cylinder.search_fts("alpha"), [intent.intent_id])
                    self.assertFalse(hub.is_closed)
                    raise RuntimeError("abort")
            self.assertEqual(hub.fetchall("SELECT * FROM marker"), [])
            self.assertIsNone(hub.fetchone("SELECT name FROM sqlite_master WHERE name = 'intentions'"))
            with IntentionCylinder(":memory:", hub=hub) as cylinder:
                cylinder.upsert(intent)
                hub.execute("UPDATE intentions SET title = 'beta' WHERE intent_id = ?", (intent.intent_id,))
                self.assertEqual(cylinder.search_fts("alpha"), [])
                self.assertEqual(cylinder.search_fts("beta"), [intent.intent_id])

    def test_post_commit_order_nested_discard_and_synchronous_execution(self):
        with RasenSQLiteHub(":memory:") as hub:
            seen = []
            hub.on_post_commit(lambda: seen.append("immediate"))
            with hub.transaction() as conn:
                hub.on_post_commit(lambda: seen.append(("outer", conn.in_transaction)))
                with hub.transaction():
                    hub.on_post_commit(lambda: seen.append("nested"))
                with self.assertRaises(ValueError):
                    with hub.transaction():
                        hub.on_post_commit(lambda: seen.append("discarded"))
                        raise ValueError("rollback savepoint")
                hub.on_post_commit(lambda: seen.append("last"))
                self.assertEqual(seen, ["immediate"])
            self.assertEqual(seen, ["immediate", ("outer", False), "nested", "last"])
            with self.assertRaises(ValueError):
                with hub.transaction():
                    with hub.transaction():
                        hub.on_post_commit(lambda: seen.append("outer rollback"))
                    raise ValueError("rollback outer")
            hub.on_post_commit(lambda: seen.append("after rollback"))
            self.assertEqual(seen[-1], "after rollback")
            self.assertNotIn("outer rollback", seen)

    def test_failed_commit_discards_callbacks_and_hub_recovers(self):
        with RasenSQLiteHub(":memory:") as hub:
            hub.executescript("""
CREATE TABLE parent (id INTEGER PRIMARY KEY);
CREATE TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
""")
            seen = []
            with self.assertRaises(sqlite3.IntegrityError):
                with hub.transaction() as conn:
                    conn.execute("INSERT INTO child VALUES (1)")
                    hub.on_post_commit(lambda: seen.append("failed"))
            self.assertEqual(hub.fetchall("SELECT * FROM child"), [])
            with hub.transaction():
                hub.on_post_commit(lambda: seen.append("recovered"))
            self.assertEqual(seen, ["recovered"])

    def test_audit_sidecar_changes_only_after_outer_commit(self):
        for seeded in (False, True):
            with self.subTest(seeded=seeded), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "audit.db"
                sidecar = Path(f"{db}.audit_anchor")
                with RasenSQLiteHub(db) as hub:
                    ledger = AuditChainLedger(db, hub=hub, anchor_key=b"test-key")
                    self.addCleanup(ledger.close)
                    if seeded:
                        ledger.append("seed", "proposal", {}, now_iso="now")
                    before = sidecar.read_bytes() if seeded else None
                    with self.assertRaises(ValueError):
                        with hub.transaction():
                            with hub.transaction():
                                ledger.append("rolled", "proposal", {}, now_iso="now")
                            self.assertEqual(sidecar.read_bytes() if sidecar.exists() else None, before)
                            raise ValueError("rollback outer")
                    self.assertEqual(sidecar.read_bytes() if sidecar.exists() else None, before)
                    self.assertTrue(ledger.verify_chain()["ok"])
                    with hub.transaction():
                        with self.assertRaises(ValueError):
                            with hub.transaction():
                                ledger.append("discarded", "proposal", {}, now_iso="now")
                                raise ValueError("rollback savepoint")
                        ledger.append("keep1", "proposal", {}, now_iso="now")
                        last = ledger.append("keep2", "proposal", {}, now_iso="now")
                        self.assertEqual(sidecar.read_bytes() if sidecar.exists() else None, before)
                    anchor = json.loads(sidecar.read_text(encoding="utf-8"))
                    self.assertEqual(anchor["head_seq"], last["seq"])
                    self.assertEqual(anchor["head_hash"], last["entry_hash"])
                    self.assertTrue(ledger.verify_chain()["ok"])
                    self.assertEqual([e["action"] for e in ledger.list_entries()][-2:], ["keep1", "keep2"])
                    committed = sidecar.read_bytes()
                    hub.executescript("""
CREATE TABLE parent (id INTEGER PRIMARY KEY);
CREATE TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
""")
                    with self.assertRaises(sqlite3.IntegrityError):
                        with hub.transaction() as conn:
                            ledger.append("failed", "proposal", {}, now_iso="now")
                            conn.execute("INSERT INTO child VALUES (1)")
                    self.assertEqual(sidecar.read_bytes(), committed)
                    self.assertTrue(ledger.verify_chain()["ok"])

    def test_callback_failures_preserve_later_audit_anchors_and_all_errors(self):
        def fail(error):
            raise error

        for errors in ((OSError("first"),), (OSError("first"), ValueError("second")), (KeyboardInterrupt(), SystemExit())):
            with self.subTest(errors=errors), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "callbacks.db"
                with RasenSQLiteHub(db) as hub:
                    ledger = AuditChainLedger(db, hub=hub, anchor_key=b"test-key")
                    self.addCleanup(ledger.close)
                    ledger.append("seed", "proposal", {}, now_iso="now")
                    with self.assertRaises(type(errors[0]) if len(errors) == 1 else BaseExceptionGroup) as caught:
                        with hub.transaction():
                            hub.on_post_commit(lambda: fail(errors[0]))
                            last = ledger.append("committed", "proposal", {}, now_iso="now")
                            if len(errors) > 1:
                                hub.on_post_commit(lambda: fail(errors[1]))
                    reported = (caught.exception,) if len(errors) == 1 else caught.exception.exceptions
                    self.assertEqual(reported, errors)
                    self.assertEqual(len(ledger.list_entries()), 2)
                    anchor = json.loads(Path(f"{db}.audit_anchor").read_text(encoding="utf-8"))
                    self.assertEqual(anchor["head_seq"], last["seq"])
                    self.assertTrue(ledger.verify_chain()["ok"])

    def test_legacy_anchor_permission_survives_rollback(self):
        with tempfile.TemporaryDirectory() as tmp, RasenSQLiteHub(Path(tmp) / "legacy.db") as hub:
            ledger = AuditChainLedger(hub.db_path, hub=hub)
            self.addCleanup(ledger.close)
            ledger.append("legacy", "proposal", {}, now_iso="now")
            hub.execute("DROP TABLE security_audit_anchor")
            legacy = AuditChainLedger(hub.db_path, hub=hub, anchor_key=b"test-key")
            self.addCleanup(legacy.close)
            with self.assertRaises(ValueError):
                with hub.transaction():
                    legacy.append("rollback", "proposal", {}, now_iso="now")
                    raise ValueError("rollback")
            self.assertTrue(legacy.verify_chain()["ok"])

    def test_sqlite_probe_cache_rollback_and_shared_updates(self):
        with RasenSQLiteHub(":memory:") as hub, IntentionCylinder(":memory:", hub=hub):
            cache = ProbeStateCache(hub=hub)
            peer = ProbeStateCache(hub=hub)
            cache.set("key", {"value": "old"})
            with self.assertRaises(ValueError):
                with hub.transaction():
                    cache.set("key", {"value": "dirty"})
                    cache.set("new", {"value": "new"})
                    self.assertEqual(cache.get("key"), {"value": "dirty"})
                    raise ValueError("rollback")
            self.assertEqual(cache.get("key"), {"value": "old"})
            self.assertIsNone(cache.get("new"))
            peer.set("key", {"value": "peer"})
            self.assertEqual(cache.get("key"), {"value": "peer"})
            hub.execute("DELETE FROM probe_snapshots WHERE probe_key = 'key'")
            self.assertIsNone(cache.get("key"))
        with self.assertRaises(sqlite3.ProgrammingError):
            cache.get("key")
        memory = ProbeStateCache()
        memory.set("key", {"value": "memory"})
        self.assertEqual(memory.get("key"), {"value": "memory"})
        memory.clear()
        self.assertIsNone(memory.get("key"))
