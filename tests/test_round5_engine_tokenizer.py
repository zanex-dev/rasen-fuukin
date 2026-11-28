"""Round 5 regression tests for RasenEngine, repeatable cooldown, Unicode tokenizer, v3 migration, and vault anchoring."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.cylinder.matcher import sparse_similarity, tokenize_mixed
from rasen_fuukin.cylinder.store import IntentionCylinder
from rasen_fuukin.engine import RasenEngine
from rasen_fuukin.security.vault import SecretVault
from rasen_fuukin.storage import RasenSQLiteHub
from rasen_fuukin.storage.migrations import (
    CURRENT_SCHEMA_VERSION,
    _migrate_v3_rebuild_cylinder_fts,
    ensure_migrated,
    get_schema_version,
)


def _make_repeatable_intention(
    intent_id: str,
    *,
    predicate_extra: dict | None = None,
    status: str = "watching",
) -> TypedIntention:
    pred: dict = {"cue": "deploy_check", "match": "exact", "repeatable": True}
    if predicate_extra:
        pred.update(predicate_extra)
    return TypedIntention(
        intent_id=intent_id,
        domain="infra",
        title="Check deploy readiness",
        scope="release pipeline",
        pin=TriggerPin(kind="event_cue", target="deploy_check", predicate=pred),
        cancel_cues=("deploy done",),
        tags=("ops", "deploy"),
        salience=0.9,
        urgency=0.8,
        status=status,
        created_at="2026-11-29T00:00:00Z",
        updated_at="2026-11-29T00:00:00Z",
    )


class TestRound5ResolveIntentionEvidence(unittest.TestCase):
    """Fix 1: resolve_intention must upgrade whisper_surfaced to formal evidence_note."""

    def test_resolve_intention_upgrades_whisper_surfaced_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "rasen.sqlite"
            engine = RasenEngine(db_path=db_path, home=Path(tmp))
            try:
                intent = TypedIntention(
                    intent_id="int_r5_evidence",
                    domain="proj",
                    title="Merge release hotfix",
                    scope="repo/main",
                    pin=TriggerPin(
                        kind="event_cue",
                        target="hotfix_ready",
                        predicate={"cue": "hotfix_ready", "match": "exact"},
                    ),
                    cancel_cues=(),
                    tags=("release",),
                    salience=0.95,
                    urgency=0.9,
                    status="watching",
                    created_at="2026-11-29T00:00:00Z",
                    updated_at="2026-11-29T00:00:00Z",
                )
                engine.cylinder.upsert(intent)

                # Simulate whisper_for_context(consume=True) marking enacted with whisper_surfaced
                engine.cylinder.mark_enacted(
                    "int_r5_evidence",
                    "whisper_surfaced",
                    "2026-11-29T00:05:00Z",
                )
                before = engine.cylinder.get("int_r5_evidence")
                self.assertIsNotNone(before)
                assert before is not None
                self.assertEqual(before.status, "enacted")
                self.assertEqual(before.evidence_note, "whisper_surfaced")

                upgraded = engine.resolve_intention(
                    "int_r5_evidence",
                    status="enacted",
                    evidence_note="Merged PR #405 and verified CI green",
                    now_iso="2026-11-29T00:10:00Z",
                )
                self.assertEqual(upgraded.status, "enacted")
                self.assertEqual(
                    upgraded.evidence_note,
                    "Merged PR #405 and verified CI green",
                )

                persisted = engine.cylinder.get("int_r5_evidence")
                self.assertIsNotNone(persisted)
                assert persisted is not None
                self.assertEqual(
                    persisted.evidence_note,
                    "Merged PR #405 and verified CI green",
                )
            finally:
                engine.close()


class TestRound5RepeatableCooldownGate(unittest.TestCase):
    """Fix 2: evaluate_due_pins enforces cooldown for repeatable watching intentions."""

    def test_repeatable_cooldown_blocks_refire_after_whisper_consume(self) -> None:
        hub = RasenSQLiteHub(":memory:")
        try:
            cylinder = IntentionCylinder(":memory:", hub=hub)
            intent = _make_repeatable_intention("int_rep_default")
            cylinder.upsert(intent)

            # First trigger succeeds when last_fired_at is empty
            due_initial = cylinder.evaluate_due_pins(
                "2026-11-29T01:00:00Z",
                events=("deploy_check",),
            )
            self.assertEqual([item.intent_id for item in due_initial], ["int_rep_default"])

            # Simulate fire + whisper consumption returning status to watching with last_fired_at set
            with hub.transaction():
                cylinder._conn.execute(
                    "UPDATE intentions SET status = 'watching', fire_count = 1, last_fired_at = ? "
                    "WHERE intent_id = ?",
                    ("2026-11-29T01:00:00Z", "int_rep_default"),
                )

            # 10s later: must be blocked by default 3600s cooldown
            due_10s = cylinder.evaluate_due_pins(
                "2026-11-29T01:00:10Z",
                events=("deploy_check",),
            )
            self.assertEqual(due_10s, [])

            # 3599s later: still blocked
            due_3599s = cylinder.evaluate_due_pins(
                "2026-11-29T01:59:59Z",
                events=("deploy_check",),
            )
            self.assertEqual(due_3599s, [])

            # 3600s later: allowed to fire again
            due_3600s = cylinder.evaluate_due_pins(
                "2026-11-29T02:00:00Z",
                events=("deploy_check",),
            )
            self.assertEqual([item.intent_id for item in due_3600s], ["int_rep_default"])
        finally:
            hub.close()

    def test_repeatable_cooldown_key_aliases_and_invalid_fallbacks(self) -> None:
        cases = [
            ("int_cd_sec", {"cooldown_sec": 60}, "2026-11-29T01:00:59Z", "2026-11-29T01:01:00Z"),
            ("int_cd_seconds", {"cooldown_seconds": 120}, "2026-11-29T01:01:59Z", "2026-11-29T01:02:00Z"),
            ("int_cd_repeat", {"repeat_cooldown_sec": 90}, "2026-11-29T01:01:29Z", "2026-11-29T01:01:30Z"),
            ("int_cd_zero", {"cooldown_sec": 0}, "2026-11-29T01:59:59Z", "2026-11-29T02:00:00Z"),
            ("int_cd_neg", {"cooldown_sec": -30}, "2026-11-29T01:59:59Z", "2026-11-29T02:00:00Z"),
            ("int_cd_bad", {"cooldown_sec": "not-a-number"}, "2026-11-29T01:59:59Z", "2026-11-29T02:00:00Z"),
            ("int_cd_bool", {"cooldown_sec": True}, "2026-11-29T01:59:59Z", "2026-11-29T02:00:00Z"),
        ]
        for intent_id, extra, blocked_ts, allowed_ts in cases:
            with self.subTest(intent_id=intent_id):
                hub = RasenSQLiteHub(":memory:")
                try:
                    cylinder = IntentionCylinder(":memory:", hub=hub)
                    cylinder.upsert(_make_repeatable_intention(intent_id, predicate_extra=extra))
                    with hub.transaction():
                        cylinder._conn.execute(
                            "UPDATE intentions SET status = 'watching', fire_count = 1, last_fired_at = ? "
                            "WHERE intent_id = ?",
                            ("2026-11-29T01:00:00Z", intent_id),
                        )
                    self.assertEqual(
                        cylinder.evaluate_due_pins(blocked_ts, events=("deploy_check",)),
                        [],
                    )
                    due = cylinder.evaluate_due_pins(allowed_ts, events=("deploy_check",))
                    self.assertEqual([item.intent_id for item in due], [intent_id])
                finally:
                    hub.close()


class TestRound5UnicodeTokenizerAndV3Migration(unittest.TestCase):
    """Fix 3: Unicode tokenizer upgrade and schema v3 FTS rebuild migration."""

    def test_tokenize_mixed_unicode_scripts_and_accent_folding(self) -> None:
        self.assertEqual(tokenize_mixed("café"), ["cafe"])
        self.assertEqual(tokenize_mixed("Café naïve résumé"), ["cafe", "naive", "resume"])
        self.assertAlmostEqual(sparse_similarity("café", "cafe"), 1.0)

        self.assertEqual(tokenize_mixed("Привет Москва"), ["привет", "москва"])
        self.assertEqual(tokenize_mixed("안녕하세요 프로젝트"), ["안녕하세요", "프로젝트"])

        jp_tokens = tokenize_mixed("プロジェクトの確認")
        self.assertIn("プロ", jp_tokens)
        self.assertIn("確認", jp_tokens)
        self.assertGreater(sparse_similarity("プロジェクト", "プロジェクトの確認"), 0.5)
        self.assertEqual(tokenize_mixed("がっこう"), ["がっ", "っこ", "こう"])

        # Existing CJK / ASCII contract preserved
        self.assertEqual(tokenize_mixed("螺旋风琴"), ["螺旋", "旋风", "风琴"])
        self.assertEqual(tokenize_mixed("中"), ["中"])
        self.assertEqual(tokenize_mixed("Python3_test"), ["python3", "test"])

    def test_schema_v3_rebuilds_cylinder_fts_for_unicode_entries(self) -> None:
        self.assertEqual(CURRENT_SCHEMA_VERSION, 3)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "v2_upgrade.sqlite"
            hub = RasenSQLiteHub(db_path)
            try:
                cylinder = IntentionCylinder(db_path, hub=hub)
                intent = TypedIntention(
                    intent_id="int_unicode_v2",
                    domain="research",
                    title="Café Москва 한국어 プロジェクト",
                    scope="global rollout",
                    pin=TriggerPin(
                        kind="event_cue",
                        target="launch",
                        predicate={"cue": "launch", "match": "exact"},
                    ),
                    cancel_cues=("готово",),
                    tags=("résumé", "서울"),
                    salience=0.8,
                    urgency=0.7,
                    status="watching",
                    created_at="2026-11-29T00:00:00Z",
                    updated_at="2026-11-29T00:00:00Z",
                )
                cylinder.upsert(intent)

                # Simulate legacy v2 FTS index (ASCII-only tokens) & downgrade schema markers to v2
                with hub.transaction():
                    cylinder._conn.execute("DELETE FROM cylinder_fts;")
                    cylinder._conn.execute(
                        """
                        INSERT INTO cylinder_fts (
                            intent_id, domain, title_tokens, scope_tokens, tags_tokens, cancel_tokens
                        ) VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        ("int_unicode_v2", "research", "caf", "global rollout", "r sum", ""),
                    )
                    cylinder._conn.execute("DELETE FROM schema_migrations WHERE version >= 3;")
                    cylinder._conn.execute("PRAGMA user_version = 2;")

                # Before migration, Unicode search misses
                self.assertEqual(cylinder.search_fts("cafe"), [])
                self.assertEqual(cylinder.search_fts("Москва"), [])
                self.assertEqual(cylinder.search_fts("한국어"), [])
                self.assertEqual(cylinder.search_fts("プロジェクト"), [])

                # Run forward migration to v3
                report = ensure_migrated(cylinder._conn, db_path=db_path)
                self.assertEqual(get_schema_version(cylinder._conn), 3)
                self.assertEqual([step["version"] for step in report["applied"]], [3])

                # After v3 rebuild, all Unicode queries hit
                self.assertEqual(cylinder.search_fts("cafe"), ["int_unicode_v2"])
                self.assertEqual(cylinder.search_fts("москва"), ["int_unicode_v2"])
                self.assertEqual(cylinder.search_fts("한국어"), ["int_unicode_v2"])
                self.assertEqual(cylinder.search_fts("プロジェクト"), ["int_unicode_v2"])
                self.assertEqual(cylinder.search_fts("resume"), ["int_unicode_v2"])
            finally:
                hub.close()

    def test_v3_migration_is_idempotent_without_cylinder_tables(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            _migrate_v3_rebuild_cylinder_fts(conn)
            ensure_migrated(conn)
            self.assertEqual(get_schema_version(conn), 3)
        finally:
            conn.close()


class TestRound5EngineVaultAnchoring(unittest.TestCase):
    """Fix 4: RasenEngine wires self.vault into AuditChainLedger before ledger init."""

    def test_file_db_engine_wires_vault_into_audit_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "engine.sqlite"
            engine = RasenEngine(db_path=db_path, home=Path(tmp))
            try:
                self.assertIs(engine.audit_ledger._vault, engine.vault)
                engine.audit_ledger.append(
                    "round5_test",
                    "subj_r5",
                    {"ok": True},
                    now_iso="2026-11-29T00:00:00Z",
                )
                report = engine.audit_ledger.verify_chain()
                self.assertTrue(report["ok"])
            finally:
                engine.close()

    def test_memory_db_engine_vault_wiring_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mem_engine = RasenEngine(db_path=":memory:", home=Path(tmp))
            try:
                self.assertIsNone(mem_engine.audit_ledger._vault)
            finally:
                mem_engine.close()

            explicit_vault = SecretVault(Path(tmp) / "explicit.vault")
            mem_with_vault = RasenEngine(
                db_path=":memory:",
                home=Path(tmp),
                vault=explicit_vault,
            )
            try:
                self.assertIs(mem_with_vault.audit_ledger._vault, explicit_vault)
            finally:
                mem_with_vault.close()

            vault_file = Path(tmp) / "explicit_path.vault"
            mem_with_vault_path = RasenEngine(
                db_path=":memory:",
                home=Path(tmp),
                vault_path=vault_file,
            )
            try:
                self.assertIs(mem_with_vault_path.audit_ledger._vault, mem_with_vault_path.vault)
            finally:
                mem_with_vault_path.close()


if __name__ == "__main__":
    unittest.main()
