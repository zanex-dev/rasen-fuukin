"""Unit tests for FuzetsuSandbox and ThoughtReservoir."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import tempfile
import time
import unittest

from rasen_fuukin.core import StagedBriefing, TriggerPin, TypedIntention, WhisperThought
from rasen_fuukin.fuzetsu import (
    FuzetsuSandbox,
    ThoughtReservoir,
    bigram_cosine_similarity,
)


def _make_intent(
    *,
    intent_id: str = "int-001",
    target: str = "ci.pipeline",
    kind: str = "state_delta",
    title: str = "Check release pipeline status",
    salience: float = 0.8,
    urgency: float = 0.6,
) -> TypedIntention:
    return TypedIntention(
        intent_id=intent_id,
        domain="proj",
        title=title,
        scope="release",
        pin=TriggerPin(kind=kind, target=target, predicate={"branch": "main"}),
        salience=salience,
        urgency=urgency,
    )


class FuzetsuSandboxTests(unittest.TestCase):
    def test_rejects_non_readonly_probe_registration(self) -> None:
        sandbox = FuzetsuSandbox()
        with self.assertRaises(ValueError):
            sandbox.register_probe("git.repo", lambda _: {"has_delta": False}, read_only=False)
        self.assertFalse(sandbox.has_probe("git.repo"))

    def test_unregistered_target_returns_default_ready_briefing(self) -> None:
        sandbox = FuzetsuSandbox()
        intent = _make_intent(target="calendar.window", kind="time_window", salience=0.8, urgency=0.4)
        briefing = sandbox.stage(intent, "2026-11-28T14:00:00+08:00")

        self.assertIsInstance(briefing, StagedBriefing)
        self.assertEqual(briefing.intent_id, intent.intent_id)
        self.assertTrue(briefing.has_delta)
        self.assertEqual(briefing.delta_summary, intent.title)
        self.assertAlmostEqual(briefing.estimated_voi, 0.6)
        self.assertEqual(briefing.staged_at, "2026-11-28T14:00:00+08:00")
        self.assertEqual(briefing.raw_facts["probe_status"], "default_ready")

    def test_registered_probe_returns_staged_delta_and_isolates_intent_mutation(self) -> None:
        sandbox = FuzetsuSandbox()

        def probe(intent: TypedIntention) -> dict[str, object]:
            # Attempt to mutate nested predicate dict inside probe; caller intent must stay intact.
            intent.pin.predicate["branch"] = "mutated"
            return {
                "has_delta": True,
                "summary": "2 new failed jobs on main",
                "facts": {"failed_jobs": 2, "commit": "abc123"},
                "voi": 0.92,
            }

        sandbox.register_probe("ci.pipeline", probe, read_only=True)
        intent = _make_intent(target="ci.pipeline")
        briefing = sandbox.stage(intent, "2026-11-28T14:05:00+08:00")

        self.assertTrue(briefing.has_delta)
        self.assertEqual(briefing.delta_summary, "2 new failed jobs on main")
        self.assertEqual(briefing.raw_facts, {"failed_jobs": 2, "commit": "abc123"})
        self.assertAlmostEqual(briefing.estimated_voi, 0.92)
        self.assertEqual(intent.pin.predicate["branch"], "main")

    def test_no_delta_probe_suppresses_voi(self) -> None:
        sandbox = FuzetsuSandbox()
        sandbox.register_probe(
            "ci.pipeline",
            lambda _: {
                "has_delta": False,
                "summary": "still green",
                "facts": {"failed_jobs": 0},
                "voi": 0.95,
            },
            read_only=True,
        )

        briefing = sandbox.stage(_make_intent(target="ci.pipeline"), "2026-11-28T14:06:00+08:00")
        self.assertFalse(briefing.has_delta)
        self.assertEqual(briefing.estimated_voi, 0.0)
        self.assertEqual(briefing.raw_facts, {"failed_jobs": 0})

    def test_probe_exception_degrades_safely(self) -> None:
        sandbox = FuzetsuSandbox()

        def broken_probe(_: TypedIntention) -> dict[str, object]:
            raise RuntimeError("upstream read failed")

        sandbox.register_probe("ci.pipeline", broken_probe, read_only=True)
        briefing = sandbox.stage(_make_intent(target="ci.pipeline"), "2026-11-28T14:07:00+08:00")

        self.assertFalse(briefing.has_delta)
        self.assertEqual(briefing.estimated_voi, 0.0)
        self.assertEqual(briefing.delta_summary, "")
        self.assertEqual(briefing.raw_facts["probe_status"], "error")
        self.assertEqual(briefing.raw_facts["error_type"], "RuntimeError")

    def test_probe_invalid_payload_degrades_safely(self) -> None:
        sandbox = FuzetsuSandbox()
        sandbox.register_probe("ci.pipeline", lambda _: "not-a-mapping", read_only=True)  # type: ignore[arg-type,return-value]

        briefing = sandbox.stage(_make_intent(target="ci.pipeline"), "2026-11-28T14:07:30+08:00")
        self.assertFalse(briefing.has_delta)
        self.assertEqual(briefing.estimated_voi, 0.0)
        self.assertEqual(briefing.raw_facts["probe_status"], "invalid_result")

    def test_probe_timeout_degrades_quickly_without_blocking(self) -> None:
        sandbox = FuzetsuSandbox(default_timeout_sec=0.06)

        def slow_probe(_: TypedIntention) -> dict[str, object]:
            time.sleep(1.5)
            return {"has_delta": True, "summary": "too late", "facts": {}, "voi": 1.0}

        sandbox.register_probe("ci.pipeline", slow_probe, read_only=True)
        started = time.monotonic()
        briefing = sandbox.stage(_make_intent(target="ci.pipeline"), "2026-11-28T14:08:00+08:00")
        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 0.5)
        self.assertFalse(briefing.has_delta)
        self.assertEqual(briefing.estimated_voi, 0.0)
        self.assertEqual(briefing.raw_facts["probe_status"], "timeout")


class ThoughtReservoirTests(unittest.TestCase):
    def test_creates_only_whisper_thoughts_table_and_persists_across_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "rasen.sqlite"
            reservoir = ThoughtReservoir(db_path)

            thought = WhisperThought(
                thought_id="th-001",
                intent_id="int-001",
                domain="proj",
                summary="提醒核对数据库迁移脚本回滚路径",
                staged_payload={"migration": "0042_add_index.sql"},
                tags=("sqlite", "migration", "rollback"),
                salience=0.85,
                created_at="2026-11-28T14:00:00+08:00",
            )
            deposited = reservoir.deposit(thought)
            self.assertEqual(deposited, thought)

            conn = sqlite3.connect(db_path)
            try:
                tables = [
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                    ).fetchall()
                ]
            finally:
                conn.close()
            self.assertEqual(tables, ["whisper_thoughts"])

            reopened = ThoughtReservoir(db_path)
            loaded = reopened.get("th-001")
            self.assertEqual(loaded, thought)

    def test_multiplicative_salience_ranking_suppresses_unrelated_high_salience(self) -> None:
        reservoir = ThoughtReservoir(":memory:")
        self.addCleanup(reservoir.close)

        unrelated_loud = WhisperThought(
            thought_id="th-unrelated",
            intent_id="int-1",
            domain="life",
            summary="周末去买咖啡豆与牛奶",
            staged_payload={},
            tags=("coffee", "shopping"),
            salience=1.0,
            created_at="2026-11-28T13:00:00+08:00",
        )
        related_low = WhisperThought(
            thought_id="th-rel-low",
            intent_id="int-2",
            domain="proj",
            summary="构建流水线发布缓存失效排查",
            staged_payload={"step": "cache"},
            tags=("ci", "release"),
            salience=0.35,
            created_at="2026-11-28T13:05:00+08:00",
        )
        related_high = WhisperThought(
            thought_id="th-rel-high",
            intent_id="int-3",
            domain="proj",
            summary="构建流水线发布缓存失效与重试策略",
            staged_payload={"step": "retry"},
            tags=("ci", "release"),
            salience=0.90,
            created_at="2026-11-28T13:10:00+08:00",
        )

        for item in (unrelated_loud, related_low, related_high):
            reservoir.deposit(item)

        surfaced = reservoir.surface_for_context(
            "正在看构建流水线发布缓存失效的问题",
            top_k=3,
            min_score=0.12,
            consume=False,
        )
        ids = [thought.thought_id for thought, _ in surfaced]
        self.assertEqual(ids, ["th-rel-high", "th-rel-low"])
        self.assertNotIn("th-unrelated", ids)
        self.assertGreater(surfaced[0][1], surfaced[1][1])
        self.assertEqual(surfaced[0][0].status, "pending")

    def test_custom_similarity_exact_multiplicative_score_domain_filter_and_consume(self) -> None:
        def stub_similarity(ctx: str, candidate: str) -> float:
            if "deploy" in ctx and "deploy" in candidate:
                return 0.8
            if "infra" in ctx and "infra" in candidate:
                return 0.6
            return 0.0

        reservoir = ThoughtReservoir(":memory:", similarity_fn=stub_similarity)
        self.addCleanup(reservoir.close)

        t1 = WhisperThought(
            thought_id="th-proj-hi",
            intent_id="int-10",
            domain="proj",
            summary="deploy checklist ready",
            staged_payload={"env": "staging"},
            tags=("deploy",),
            salience=0.75,
        )
        t2 = WhisperThought(
            thought_id="th-proj-lo",
            intent_id="int-11",
            domain="proj",
            summary="deploy notes minor",
            staged_payload={},
            tags=("deploy",),
            salience=0.10,  # 0.8 * 0.10 = 0.08 < min_score 0.12
        )
        t3 = WhisperThought(
            thought_id="th-infra",
            intent_id="int-12",
            domain="infra",
            summary="deploy infra certificate rotation",
            staged_payload={},
            tags=("deploy", "infra"),
            salience=0.90,
        )
        for item in (t1, t2, t3):
            reservoir.deposit(item)

        # Domain filter isolates proj and threshold excludes t2 (0.08 < 0.12)
        first_pass = reservoir.surface_for_context(
            "deploy now", domain="proj", top_k=2, min_score=0.12, consume=True
        )
        self.assertEqual(len(first_pass), 1)
        surfaced_thought, score = first_pass[0]
        self.assertEqual(surfaced_thought.thought_id, "th-proj-hi")
        self.assertEqual(surfaced_thought.status, "surfaced")
        self.assertAlmostEqual(score, 0.8 * 0.75)

        # Consumed thought must not surface a second time
        second_pass = reservoir.surface_for_context(
            "deploy now", domain="proj", top_k=2, min_score=0.12, consume=True
        )
        self.assertEqual(second_pass, [])

        # Other domain thought remains pending and can surface
        infra_pass = reservoir.surface_for_context(
            "deploy now", domain="infra", top_k=2, min_score=0.12, consume=True
        )
        self.assertEqual(len(infra_pass), 1)
        self.assertEqual(infra_pass[0][0].thought_id, "th-infra")
        self.assertAlmostEqual(infra_pass[0][1], 0.8 * 0.90)

    def test_bigram_cosine_and_edge_cases(self) -> None:
        self.assertAlmostEqual(bigram_cosine_similarity("alpha beta", "alpha beta"), 1.0)
        self.assertEqual(bigram_cosine_similarity("", "alpha"), 0.0)
        self.assertEqual(bigram_cosine_similarity("abc", "xyz"), 0.0)

        reservoir = ThoughtReservoir(":memory:")
        self.addCleanup(reservoir.close)
        self.assertEqual(reservoir.surface_for_context("   "), [])
        with self.assertRaises(ValueError):
            reservoir.surface_for_context("hello", domain="invalid_domain")


if __name__ == "__main__":
    unittest.main()
