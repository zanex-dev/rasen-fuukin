"""Unit tests for rasen_fuukin.cylinder matcher and SQLite WAL state machine."""

from __future__ import annotations

import math
from pathlib import Path
import sqlite3
import tempfile
import unittest

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.cylinder import (
    IntentionCylinder,
    pack_f32_vector,
    prospective_score,
    sparse_similarity,
    tokenize_mixed,
    unpack_f32_cosine,
)


def _make_intent(
    intent_id: str,
    *,
    domain: str = "proj",
    title: str = "检查构建状态",
    scope: str = "ci pipeline",
    pin: TriggerPin | None = None,
    cancel_cues: tuple[str, ...] = (),
    tags: tuple[str, ...] = (),
    salience: float = 0.6,
    urgency: float = 0.5,
    status: str = "watching",
    created_at: str = "2026-11-28T08:00:00+08:00",
) -> TypedIntention:
    return TypedIntention(
        intent_id=intent_id,
        domain=domain,
        title=title,
        scope=scope,
        pin=pin or TriggerPin(kind="event_cue", target="ci_done", predicate={}),
        cancel_cues=cancel_cues,
        tags=tags,
        salience=salience,
        urgency=urgency,
        status=status,
        created_at=created_at,
        updated_at=created_at,
    )


class TestMatcher(unittest.TestCase):
    def test_tokenize_mixed_cjk_bigrams_single_fallback_and_ascii(self) -> None:
        tokens = tokenize_mixed("部署v2的SQLite状态机")
        self.assertEqual(
            tokens,
            ["部署", "v2", "的", "sqlite", "状态", "态机"],
        )
        self.assertEqual(tokenize_mixed("   "), [])
        self.assertEqual(tokenize_mixed("门"), ["门"])

    def test_sparse_similarity_bounds_and_semantics(self) -> None:
        self.assertEqual(sparse_similarity("", "检查部署"), 0.0)
        self.assertEqual(sparse_similarity("完全无关", "python build"), 0.0)
        same = sparse_similarity("检查SQLite音筒", "检查SQLite音筒")
        self.assertAlmostEqual(same, 1.0, places=6)
        partial = sparse_similarity("SQLite音筒", "检查SQLite音筒状态机")
        self.assertGreater(partial, 0.0)
        self.assertLess(partial, 1.0)

    def test_f32_pack_and_cosine(self) -> None:
        v1 = pack_f32_vector([1.0, 2.0, 3.0])
        v2 = pack_f32_vector([2.0, 4.0, 6.0])
        v_orth = pack_f32_vector([0.0, 0.0, 0.0])
        v_neg = pack_f32_vector([-1.0, -2.0, -3.0])

        self.assertEqual(len(v1), 12)
        self.assertAlmostEqual(unpack_f32_cosine(v1, v2), 1.0, places=6)
        self.assertEqual(unpack_f32_cosine(v1, v_orth), 0.0)
        self.assertAlmostEqual(unpack_f32_cosine(v1, v_neg), -1.0, places=6)
        self.assertEqual(unpack_f32_cosine(b"", v1), 0.0)

        with self.assertRaises(ValueError):
            unpack_f32_cosine(v1, pack_f32_vector([1.0, 2.0]))
        with self.assertRaises(ValueError):
            unpack_f32_cosine(b"abc", b"def")
        with self.assertRaises(ValueError):
            pack_f32_vector([math.nan])

    def test_prospective_score_zero_gate_and_salience_boost(self) -> None:
        self.assertEqual(prospective_score(0.0, 1.0), 0.0)
        self.assertEqual(prospective_score(-0.4, 0.9), 0.0)
        self.assertAlmostEqual(prospective_score(0.5, 0.8, weight=0.5), 0.7, places=6)
        self.assertAlmostEqual(prospective_score(0.5, -0.5, weight=0.5), 0.5, places=6)


class TestIntentionCylinder(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "cylinder.sqlite3"
        self.cylinder = IntentionCylinder(self.db_path)

    def tearDown(self) -> None:
        self.cylinder.close()
        self._tmpdir.cleanup()

    def test_schema_tables_and_wal_mode(self) -> None:
        conn = sqlite3.connect(str(self.db_path))
        try:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'cylinder_fts_%'"
            ).fetchall()
            table_names = {r[0] for r in rows}
            self.assertEqual(
                table_names,
                {"intentions", "cylinder_fts", "probe_snapshots", "transition_log"},
            )
        finally:
            conn.close()

    def test_upsert_get_fts_and_hybrid_vector_matching(self) -> None:
        i1 = _make_intent(
            "int-1",
            title="修复风琴音筒状态机",
            scope="rasen_fuukin sqlite wal",
            tags=("sqlite", "状态机"),
            salience=0.9,
        )
        i2 = _make_intent(
            "int-2",
            title="采购咖啡豆",
            scope="生活日常清单",
            domain="life",
            tags=("咖啡",),
            salience=0.2,
        )
        self.cylinder.upsert(i1, embedding=[1.0, 0.0, 0.0, 0.0])
        self.cylinder.upsert(i2, embedding=[0.0, 1.0, 0.0, 0.0])

        loaded = self.cylinder.get("int-1")
        self.assertEqual(loaded, i1)

        fts_ids = self.cylinder.search_fts("音筒 SQLite")
        self.assertIn("int-1", fts_ids)
        self.assertNotIn("int-2", fts_ids)

        # Pure vector slot matching
        vec_hits = self.cylinder.match_intentions("", query_embedding=[0.0, 1.0, 0.0, 0.0])
        self.assertEqual([item[0].intent_id for item in vec_hits], ["int-2"])

        # Hybrid sparse + vector matching
        hybrid_hits = self.cylinder.match_intentions(
            "SQLite状态机",
            query_embedding=[0.95, 0.05, 0.0, 0.0],
        )
        self.assertEqual(hybrid_hits[0][0].intent_id, "int-1")

    def test_evaluate_due_pins_time_window_and_expiry(self) -> None:
        intent = _make_intent(
            "tw-1",
            pin=TriggerPin(
                kind="time_window",
                target="morning_sync",
                predicate={},
                not_before="2026-11-28T09:00:00+08:00",
                expires_at="2026-11-28T10:00:00+08:00",
            ),
        )
        self.cylinder.upsert(intent)

        # Before not_before
        self.assertEqual(self.cylinder.evaluate_due_pins("2026-11-28T08:59:00+08:00"), [])

        # Inside window
        due = self.cylinder.evaluate_due_pins("2026-11-28T09:30:00+08:00")
        self.assertEqual([i.intent_id for i in due], ["tw-1"])

        # At/after expiry -> transitions to expired
        due_after = self.cylinder.evaluate_due_pins("2026-11-28T10:00:00+08:00")
        self.assertEqual(due_after, [])
        expired = self.cylinder.get("tw-1")
        assert expired is not None
        self.assertEqual(expired.status, "expired")

    def test_evaluate_due_pins_event_cue(self) -> None:
        i_exact = _make_intent(
            "ev-exact",
            pin=TriggerPin(kind="event_cue", target="pr_merged", predicate={}),
        )
        i_contains = _make_intent(
            "ev-contains",
            pin=TriggerPin(
                kind="event_cue",
                target="deploy",
                predicate={"match": "contains"},
            ),
        )
        self.cylinder.upsert(i_exact)
        self.cylinder.upsert(i_contains)

        self.assertEqual(self.cylinder.evaluate_due_pins("2026-11-28T09:00:00+08:00", events=["other"]), [])

        due = self.cylinder.evaluate_due_pins(
            "2026-11-28T09:01:00+08:00",
            events=["PR_MERGED", "prod_deploy_finished"],
        )
        self.assertEqual({i.intent_id for i in due}, {"ev-exact", "ev-contains"})

    def test_evaluate_due_pins_state_delta_changed_equals_and_gt(self) -> None:
        i_changed = _make_intent(
            "sd-changed",
            pin=TriggerPin(kind="state_delta", target="repo.head", predicate={"changed": True}),
        )
        i_equals = _make_intent(
            "sd-equals",
            pin=TriggerPin(kind="state_delta", target="ci.status", predicate={"equals": "failed"}),
        )
        i_gt = _make_intent(
            "sd-gt",
            pin=TriggerPin(kind="state_delta", target="gpu.temp", predicate={"op": "gt", "value": 85}),
        )
        self.cylinder.upsert(i_changed)
        self.cylinder.upsert(i_equals)
        self.cylinder.upsert(i_gt)

        # Round 1: establish baseline for repo.head, ci ok, temp 70 -> nothing due
        due1 = self.cylinder.evaluate_due_pins(
            "2026-11-28T09:00:00+08:00",
            state_map={"repo.head": "abc123", "ci.status": "passed", "gpu.temp": 70},
        )
        self.assertEqual(due1, [])

        # Round 2: same repo.head, ci failed, temp 88 -> equals & gt trigger, changed does not
        due2 = self.cylinder.evaluate_due_pins(
            "2026-11-28T09:05:00+08:00",
            state_map={"repo.head": "abc123", "ci.status": "failed", "gpu.temp": 88},
        )
        self.assertEqual({i.intent_id for i in due2}, {"sd-equals", "sd-gt"})

        # Round 3: repo.head changes -> changed triggers
        due3 = self.cylinder.evaluate_due_pins(
            "2026-11-28T09:10:00+08:00",
            state_map={"repo.head": "def456", "ci.status": "passed", "gpu.temp": 72},
        )
        self.assertEqual([i.intent_id for i in due3], ["sd-changed"])

        # Round 4: repo.head unchanged again -> does not re-trigger
        due4 = self.cylinder.evaluate_due_pins(
            "2026-11-28T09:15:00+08:00",
            state_map={"repo.head": "def456"},
        )
        self.assertEqual(due4, [])

    def test_scan_self_cancellations_auto_transitions_and_logs(self) -> None:
        i1 = _make_intent(
            "c-1",
            cancel_cues=("不用提醒了", "already fixed"),
            status="watching",
        )
        i2 = _make_intent(
            "c-2",
            cancel_cues=("已经合并",),
            status="staged",
        )
        i3 = _make_intent(
            "c-3",
            cancel_cues=("放弃发布",),
            status="watching",
        )
        self.cylinder.upsert(i1)
        self.cylinder.upsert(i2)
        self.cylinder.upsert(i3)

        cancelled = self.cylinder.scan_self_cancellations(
            "那个问题 ALREADY   FIXED 了，而且分支已经合并。",
            "2026-11-28T09:20:00+08:00",
        )
        self.assertEqual({i.intent_id for i in cancelled}, {"c-1", "c-2"})
        self.assertTrue(all(i.status == "self_cancelled" for i in cancelled))

        still_watching = self.cylinder.get("c-3")
        assert still_watching is not None
        self.assertEqual(still_watching.status, "watching")

        logs = self.cylinder.get_transitions("c-1")
        self.assertEqual(logs[-1]["to_status"], "self_cancelled")
        self.assertEqual(logs[-1]["detail"]["matched_cue"], "already fixed")

    def test_mark_enacted_requires_non_empty_evidence(self) -> None:
        intent = _make_intent("e-1", status="staged")
        self.cylinder.upsert(intent)

        with self.assertRaises(ValueError):
            self.cylinder.mark_enacted("e-1", "", "2026-11-28T09:30:00+08:00")
        with self.assertRaises(ValueError):
            self.cylinder.mark_enacted("e-1", "   \t\n ", "2026-11-28T09:30:00+08:00")

        enacted = self.cylinder.mark_enacted(
            "e-1",
            "Delivered briefing card #42 and confirmed fix.",
            "2026-11-28T09:31:00+08:00",
        )
        self.assertEqual(enacted.status, "enacted")
        self.assertEqual(enacted.evidence_note, "Delivered briefing card #42 and confirmed fix.")

        # Terminal state cannot be enacted again
        with self.assertRaises(ValueError):
            self.cylinder.mark_enacted("e-1", "duplicate", "2026-11-28T09:32:00+08:00")

        with self.assertRaises(KeyError):
            self.cylinder.mark_enacted("missing-id", "evidence", "2026-11-28T09:32:00+08:00")


if __name__ == "__main__":
    unittest.main()
