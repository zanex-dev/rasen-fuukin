"""Unit tests for append-only SHA-256 verified EpochColdVault plugin."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.cylinder.store import IntentionCylinder
from rasen_fuukin.plugins.epoch_vault import (
    ELIGIBLE_TERMINAL_STATUSES,
    ENV_EPOCH_VAULT_DIR,
    EpochColdVault,
    EpochVaultPlugin,
    EpochVerificationError,
    create_plugin,
    resolve_epoch_vault_dir,
)


def _insert_intention_row(
    db_path: Path,
    *,
    intent_id: str,
    status: str,
    updated_at: str,
    created_at: str = "2026-01-01T00:00:00+00:00",
    domain: str = "proj",
    title: str = "Check release tag",
    scope: str = "release pipeline",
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
                embedding_blob, embedding_dim
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                intent_id,
                domain,
                title,
                scope,
                "event_cue",
                "release",
                json.dumps({"contains": "v1.0"}),
                None,
                None,
                json.dumps(["done"]),
                json.dumps(["release"]),
                0.7,
                0.6,
                status,
                "card_123",
                "verified note",
                created_at,
                updated_at,
                b"\x00\x00\x80\x3f",
                1,
            ),
        )
        conn.execute(
            """
            INSERT INTO cylinder_fts (
                intent_id, domain, title_tokens, scope_tokens, tags_tokens, cancel_tokens
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (intent_id, domain, "check release tag", "release pipeline", "release", "done"),
        )
        conn.execute(
            """
            INSERT INTO transition_log (
                intent_id, from_status, to_status, reason, detail_json, transitioned_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (intent_id, "watching", status, "test_transition", "{}", updated_at),
        )
        conn.commit()
    finally:
        conn.close()


def _create_monologue_table(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS monologues (
                monologue_id TEXT PRIMARY KEY,
                intent_id TEXT,
                content TEXT NOT NULL,
                status TEXT NOT NULL,
                consumed_at TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


class TestEpochColdVault(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db_path = self.root / "intentions.sqlite3"
        self.vault_dir = self.root / "cold_vault"
        # Initialize canonical IntentionCylinder schema and release file handle on Windows
        cylinder = IntentionCylinder(self.db_path)
        cylinder.close()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_append_only_no_delete_api(self) -> None:
        self.assertEqual(ENV_EPOCH_VAULT_DIR, "RASEN_FUUKIN_EPOCH_VAULT_DIR")
        self.assertEqual(
            ELIGIBLE_TERMINAL_STATUSES,
            ("enacted", "self_cancelled", "expired"),
        )
        self.assertFalse(hasattr(EpochColdVault, "delete_epoch"))
        public_methods = [
            name for name in dir(EpochColdVault) if not name.startswith("_")
        ]
        for forbidden_prefix in ("delete", "remove", "purge", "drop"):
            for method_name in public_methods:
                self.assertFalse(
                    method_name.startswith(forbidden_prefix),
                    f"Forbidden destructive method exposed: {method_name}",
                )

    def test_scan_and_seal_protects_active_and_archives_terminal_and_monologues(self) -> None:
        now_iso = "2026-06-01T00:00:00+00:00"
        old_ts = "2026-05-01T00:00:00+00:00"
        recent_ts = "2026-05-25T00:00:00+00:00"

        # Active intentions (even very old) MUST stay protected
        _insert_intention_row(self.db_path, intent_id="int_active_formed", status="formed", updated_at=old_ts)
        _insert_intention_row(self.db_path, intent_id="int_active_watching", status="watching", updated_at=old_ts)
        _insert_intention_row(self.db_path, intent_id="int_active_staged", status="staged", updated_at=old_ts)

        # Recent terminal intention should be skipped when older_than_days=14
        _insert_intention_row(self.db_path, intent_id="int_recent_enacted", status="enacted", updated_at=recent_ts)

        # Old terminal intentions (all three eligible statuses)
        _insert_intention_row(self.db_path, intent_id="int_old_enacted", status="enacted", updated_at=old_ts)
        _insert_intention_row(self.db_path, intent_id="int_old_cancelled", status="self_cancelled", updated_at=old_ts)
        _insert_intention_row(self.db_path, intent_id="int_old_expired", status="expired", updated_at=old_ts)

        # Add consumed & pending monologues
        _create_monologue_table(self.db_path)
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                "INSERT INTO monologues VALUES (?, ?, ?, ?, ?, ?)",
                ("mono_old_consumed", "int_old_enacted", "already surfaced", "consumed", old_ts, old_ts),
            )
            conn.execute(
                "INSERT INTO monologues VALUES (?, ?, ?, ?, ?, ?)",
                ("mono_pending", "int_active_watching", "still pending", "pending", None, old_ts),
            )
            conn.commit()
        finally:
            conn.close()

        vault = EpochColdVault(self.db_path, self.vault_dir)

        scan = vault.scan_candidates(older_than_days=14, now_iso=now_iso)
        self.assertEqual(scan["eligible_intentions"], 3)
        self.assertEqual(scan["eligible_monologues"], 1)
        self.assertEqual(
            scan["intention_ids"],
            ["int_old_cancelled", "int_old_enacted", "int_old_expired"],
        )
        self.assertEqual(scan["monologue_ids"], ["mono_old_consumed"])
        self.assertEqual(scan["protected_active_count"], 3)
        self.assertEqual(scan["skipped_recent_terminal_count"], 1)

        sealed = vault.seal_epoch(older_than_days=14, now_iso=now_iso)
        self.assertTrue(sealed["sealed"])
        self.assertEqual(sealed["intention_count"], 3)
        self.assertEqual(sealed["monologue_count"], 1)
        self.assertEqual(sealed["removed_intentions"], 3)
        self.assertEqual(sealed["removed_monologues"], 1)

        # Staging directory must remain empty after atomic commit
        self.assertEqual(list((self.vault_dir / ".staging").iterdir()), [])

        # Verify hot DB: active + recent terminal remain, old terminal + old consumed monologue evicted
        conn = sqlite3.connect(str(self.db_path))
        try:
            remaining_ids = sorted(
                r[0] for r in conn.execute("SELECT intent_id FROM intentions").fetchall()
            )
            remaining_monos = sorted(
                r[0] for r in conn.execute("SELECT monologue_id FROM monologues").fetchall()
            )
        finally:
            conn.close()

        self.assertEqual(
            remaining_ids,
            [
                "int_active_formed",
                "int_active_staged",
                "int_active_watching",
                "int_recent_enacted",
            ],
        )
        self.assertEqual(remaining_monos, ["mono_pending"])

        # Verify cold vault passes integrity check
        verdict = vault.verify_vault()
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["epoch_count"], 1)
        self.assertEqual(verdict["sealed_intentions"], 3)
        self.assertEqual(verdict["broken_epochs"], [])

        # Sealing again with no new candidates is a safe no-op
        noop = vault.seal_epoch(older_than_days=14, now_iso=now_iso)
        self.assertFalse(noop["sealed"])
        self.assertIsNone(noop["epoch_id"])

    def test_two_way_verification_aborts_eviction_on_staging_tamper(self) -> None:
        now_iso = "2026-06-01T00:00:00+00:00"
        old_ts = "2026-04-01T00:00:00+00:00"
        _insert_intention_row(self.db_path, intent_id="int_safe_keep", status="enacted", updated_at=old_ts)

        vault = EpochColdVault(self.db_path, self.vault_dir)
        original_verify = vault._verify_epoch_directory

        def _failing_verify(*args, **kwargs):
            raise EpochVerificationError("simulated disk read-back corruption")

        with patch.object(vault, "_verify_epoch_directory", side_effect=_failing_verify):
            with self.assertRaises(EpochVerificationError):
                vault.seal_epoch(older_than_days=14, now_iso=now_iso)

        # Hot DB row must NOT be evicted on verification failure
        conn = sqlite3.connect(str(self.db_path))
        try:
            rows = conn.execute("SELECT intent_id FROM intentions").fetchall()
        finally:
            conn.close()
        self.assertEqual([r[0] for r in rows], ["int_safe_keep"])
        self.assertEqual(list((self.vault_dir / ".staging").iterdir()), [])
        self.assertEqual(vault.list_epochs(), [])
        # Sanity check original_verify reference still valid
        self.assertTrue(callable(original_verify))

    def test_tamper_detection_and_refused_restore(self) -> None:
        now_iso = "2026-06-01T00:00:00+00:00"
        old_ts = "2026-04-01T00:00:00+00:00"
        _insert_intention_row(self.db_path, intent_id="int_tamper_target", status="expired", updated_at=old_ts)

        vault = EpochColdVault(self.db_path, self.vault_dir)
        sealed = vault.seal_epoch(older_than_days=14, now_iso=now_iso)
        epoch_id = sealed["epoch_id"]
        epoch_dir = Path(sealed["epoch_dir"])

        # Tamper 1 byte in intentions.jsonl
        jsonl_path = epoch_dir / "intentions.jsonl"
        original_bytes = jsonl_path.read_bytes()
        tampered_bytes = original_bytes.replace(b"verified note", b"tampered note")
        self.assertNotEqual(original_bytes, tampered_bytes)
        jsonl_path.write_bytes(tampered_bytes)

        verdict = vault.verify_vault()
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["epoch_count"], 1)
        self.assertIn(epoch_id, verdict["broken_epochs"])

        # Restore MUST refuse tampered epoch and keep hot DB untouched
        with self.assertRaises(EpochVerificationError):
            vault.restore_epoch(epoch_id)

        conn = sqlite3.connect(str(self.db_path))
        try:
            count = conn.execute("SELECT COUNT(*) FROM intentions").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(count, 0)

    def test_lossless_restore_and_seal_fn_callback(self) -> None:
        now_iso = "2026-06-01T00:00:00+00:00"
        old_ts = "2026-04-01T00:00:00+00:00"
        _insert_intention_row(
            self.db_path,
            intent_id="int_restore_me",
            status="enacted",
            updated_at=old_ts,
            title="Publish build artifacts",
            scope="ci pipeline",
        )
        _create_monologue_table(self.db_path)
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                "INSERT INTO monologues VALUES (?, ?, ?, ?, ?, ?)",
                ("mono_restore_me", "int_restore_me", "build succeeded", "consumed", old_ts, old_ts),
            )
            conn.commit()
        finally:
            conn.close()

        resealed_items: list[TypedIntention] = []

        def _record_seal(intention: TypedIntention) -> str:
            resealed_items.append(intention)
            return f"hmac:{intention.intent_id}"

        vault = EpochColdVault(self.db_path, self.vault_dir, seal_fn=_record_seal)
        sealed = vault.seal_epoch(older_than_days=14, now_iso=now_iso)
        epoch_id = sealed["epoch_id"]

        # Confirm evicted before restore
        conn = sqlite3.connect(str(self.db_path))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM intentions").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM monologues").fetchone()[0], 0)
        finally:
            conn.close()

        restored = vault.restore_epoch(epoch_id)
        self.assertTrue(restored["ok"])
        self.assertEqual(restored["restored_intentions"], 1)
        self.assertEqual(restored["restored_monologues"], 1)
        self.assertEqual(restored["resealed_count"], 1)
        self.assertEqual(restored["intention_ids"], ["int_restore_me"])
        self.assertEqual(restored["monologue_ids"], ["mono_restore_me"])

        # Verify seal_fn received exact TypedIntention
        self.assertEqual(len(resealed_items), 1)
        self.assertIsInstance(resealed_items[0], TypedIntention)
        self.assertEqual(resealed_items[0].intent_id, "int_restore_me")
        self.assertEqual(resealed_items[0].title, "Publish build artifacts")
        self.assertIsInstance(resealed_items[0].pin, TriggerPin)
        self.assertEqual(resealed_items[0].status, "enacted")

        # Verify hot DB row, FTS, transition_log, and monologue all restored
        conn = sqlite3.connect(str(self.db_path))
        try:
            row = conn.execute(
                "SELECT title, status, embedding_dim FROM intentions WHERE intent_id = ?",
                ("int_restore_me",),
            ).fetchone()
            fts_count = conn.execute(
                "SELECT COUNT(*) FROM cylinder_fts WHERE intent_id = ?",
                ("int_restore_me",),
            ).fetchone()[0]
            log_count = conn.execute(
                "SELECT COUNT(*) FROM transition_log WHERE intent_id = ?",
                ("int_restore_me",),
            ).fetchone()[0]
            mono_row = conn.execute(
                "SELECT content, status FROM monologues WHERE monologue_id = ?",
                ("mono_restore_me",),
            ).fetchone()
        finally:
            conn.close()

        self.assertEqual(row, ("Publish build artifacts", "enacted", 1))
        self.assertEqual(fts_count, 1)
        self.assertEqual(log_count, 1)
        self.assertEqual(mono_row, ("build succeeded", "consumed"))

        # Cold vault remains intact and append-only after restore
        verdict = vault.verify_vault()
        self.assertTrue(verdict["ok"])
        self.assertEqual(verdict["epoch_count"], 1)

    def test_plugin_factory_and_cli_integration(self) -> None:
        plugin = create_plugin()
        self.assertIsInstance(plugin, EpochVaultPlugin)
        self.assertEqual(plugin.name, "epoch_vault")

        kernel = RasenKernel(home=self.root, disable_plugins=True)
        # Register CLI command directly through the plugin slot
        plugin.register_cli(kernel)

        env_vault = resolve_epoch_vault_dir(
            env={ENV_EPOCH_VAULT_DIR: str(self.vault_dir)}
        )
        self.assertEqual(env_vault, self.vault_dir.resolve())

        old_ts = "2026-03-01T00:00:00+00:00"
        now_iso = "2026-06-01T00:00:00+00:00"
        _insert_intention_row(self.db_path, intent_id="int_cli_1", status="self_cancelled", updated_at=old_ts)

        scan_res = plugin.handle_cli(
            [
                "scan",
                "--db",
                str(self.db_path),
                "--vault-dir",
                str(self.vault_dir),
                "--older-than-days",
                "14",
                "--now",
                now_iso,
            ]
        )
        self.assertEqual(scan_res["eligible_intentions"], 1)

        seal_res = plugin.handle_cli(
            [
                "seal",
                "--db",
                str(self.db_path),
                "--vault-dir",
                str(self.vault_dir),
                "--older-than-days",
                "14",
                "--now",
                now_iso,
            ]
        )
        self.assertTrue(seal_res["sealed"])

        verify_res = plugin.handle_cli(
            ["verify", "--db", str(self.db_path), "--vault-dir", str(self.vault_dir)]
        )
        self.assertTrue(verify_res["ok"])

        restore_res = plugin.handle_cli(
            [
                "restore",
                "--db",
                str(self.db_path),
                "--vault-dir",
                str(self.vault_dir),
                seal_res["epoch_id"],
            ]
        )
        self.assertTrue(restore_res["ok"])
        self.assertEqual(restore_res["restored_intentions"], 1)

    def test_manifest_tamper_orphan_dir_and_invalid_inputs(self) -> None:
        now_iso = "2026-06-01T00:00:00+00:00"
        old_ts = "2026-04-01T00:00:00+00:00"
        _insert_intention_row(self.db_path, intent_id="int_edge_1", status="enacted", updated_at=old_ts)

        vault = EpochColdVault(self.db_path, self.vault_dir)

        with self.assertRaises(TypeError):
            vault.scan_candidates(older_than_days=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            vault.scan_candidates(older_than_days=-1)
        with self.assertRaises(KeyError):
            vault.restore_epoch("ep_nonexistent_0000")

        sealed = vault.seal_epoch(older_than_days=14, now_iso=now_iso)
        epoch_id = sealed["epoch_id"]
        epoch_dir = Path(sealed["epoch_dir"])

        # Add an unindexed orphan epoch directory on disk
        orphan_dir = self.vault_dir / "epochs" / "2026" / "06" / "ep_orphan_fake"
        orphan_dir.mkdir(parents=True, exist_ok=True)
        (orphan_dir / "manifest.json").write_text("{}", encoding="utf-8")

        verdict_orphan = vault.verify_vault()
        self.assertFalse(verdict_orphan["ok"])
        self.assertIn("ep_orphan_fake", verdict_orphan["broken_epochs"])

        # Corrupt manifest.json of the indexed epoch as well
        manifest_path = epoch_dir / "manifest.json"
        manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_obj["older_than_days"] = 999
        manifest_path.write_text(json.dumps(manifest_obj), encoding="utf-8")

        verdict_manifest = vault.verify_vault()
        self.assertFalse(verdict_manifest["ok"])
        self.assertIn(epoch_id, verdict_manifest["broken_epochs"])

    def test_plugin_cli_restore_reseals_with_real_engine(self) -> None:
        from types import SimpleNamespace

        from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
        from rasen_fuukin.engine import RasenEngine

        eng_home = self.root / "real_engine_home"
        vault_dir = self.root / "real_engine_vault"
        old_ts = "2026-03-01T00:00:00Z"
        now_iso = "2026-06-01T00:00:00Z"

        plugin = create_plugin()
        home_only_vault = plugin._resolve_vault(
            db_path=None,
            vault_dir=str(vault_dir),
            engine=SimpleNamespace(home=eng_home),
        )
        self.assertEqual(
            home_only_vault.db_path,
            (eng_home / "rasen_fuukin.db").resolve(),
        )

        with RasenEngine(home=eng_home, disable_plugins=True) as eng:
            intent = TypedIntention(
                intent_id="int_real_eng_1",
                domain="proj",
                title="Old resolved intention",
                scope="Verify seal and restore reseal with real RasenEngine",
                pin=TriggerPin(kind="event_cue", target="release", predicate={}),
                status="watching",
                created_at=old_ts,
                updated_at=old_ts,
            )
            eng.commit_intention(intent)
            eng.resolve_intention(
                "int_real_eng_1",
                status="enacted",
                evidence_note="completed before archive",
                now_iso=old_ts,
            )
            self.assertTrue(eng.verify_seals()["ok"])

            seal_res = plugin.handle_cli(
                [
                    "seal",
                    "--vault-dir",
                    str(vault_dir),
                    "--older-than-days",
                    "14",
                    "--now",
                    now_iso,
                ],
                engine=eng,
            )
            self.assertTrue(seal_res["sealed"])

            restore_res = plugin.handle_cli(
                [
                    "restore",
                    "--vault-dir",
                    str(vault_dir),
                    seal_res["epoch_id"],
                ],
                engine=eng,
            )
            self.assertTrue(restore_res["ok"])
            self.assertEqual(restore_res["restored_intentions"], 1)
            self.assertEqual(restore_res["resealed_count"], 1)

            seal_check = eng.verify_seals()
            self.assertTrue(seal_check["ok"], seal_check)
            self.assertEqual(seal_check["checked"], 1)


if __name__ == "__main__":
    unittest.main()
