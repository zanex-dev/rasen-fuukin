"""Unit tests for rasen_fuukin.gate (VoI gate, MGR reviewer, sliding budget, calibration)."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import tempfile
import unittest
from typing import Any

from rasen_fuukin.core import LOCKED_DOMAINS, StagedBriefing, TriggerPin, TypedIntention
from rasen_fuukin.gate import (
    CardBridgeProtocol,
    MAX_THRESHOLD,
    MIN_THRESHOLD,
    MemoryGuidedReviewer,
    USER_STATES,
    USER_STATE_COSTS,
    VoICalibrationGate,
)


class _StubCardBridge:
    def __init__(
        self,
        recalled: list[dict[str, Any]] | None = None,
        *,
        raise_error: bool = False,
    ) -> None:
        self._recalled = list(recalled) if recalled is not None else []
        self._raise_error = raise_error
        self.calls: list[dict[str, Any]] = []

    def recall_cards(
        self,
        query: str,
        *,
        domain: str | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        self.calls.append({"query": query, "domain": domain, "top_k": top_k})
        if self._raise_error:
            raise RuntimeError("bridge unavailable")
        return list(self._recalled)

    def list_foresight_cards(
        self,
        *,
        now_iso: str | None = None,
    ) -> list[dict[str, Any]]:
        del now_iso
        return []


def _make_intent(
    *,
    intent_id: str = "int-001",
    domain: str = "proj",
    title: str = "Watch CI build",
    scope: str = "repo:rasen-fuukin",
    urgency: float = 0.7,
    cancel_cues: tuple[str, ...] = ("merged", "cancelled by user"),
    tags: tuple[str, ...] = ("ci", "release"),
) -> TypedIntention:
    return TypedIntention(
        intent_id=intent_id,
        domain=domain,
        title=title,
        scope=scope,
        pin=TriggerPin(kind="state_delta", target="ci/main", predicate={"status": "failed"}),
        cancel_cues=cancel_cues,
        tags=tags,
        salience=0.7,
        urgency=urgency,
    )


def _make_briefing(
    *,
    intent_id: str = "int-001",
    has_delta: bool = True,
    delta_summary: str = "Build failed on main branch",
    estimated_voi: float = 0.75,
    staged_at: str = "2026-11-28T10:00:00Z",
) -> StagedBriefing:
    return StagedBriefing(
        intent_id=intent_id,
        has_delta=has_delta,
        delta_summary=delta_summary,
        raw_facts={"job": "unit-tests", "exit_code": 1},
        estimated_voi=estimated_voi,
        staged_at=staged_at,
    )


class TestVoICalibrationGate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "gate.sqlite3"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_schema_creates_only_expected_tables_and_protocol_conformance(self) -> None:
        bridge = _StubCardBridge()
        self.assertIsInstance(bridge, CardBridgeProtocol)

        gate = VoICalibrationGate(self.db_path, card_bridge=bridge)
        self.assertEqual(gate.max_daily_budget, 5)
        self.assertAlmostEqual(gate.default_threshold, 0.30)
        self.assertEqual(USER_STATES, ("idle", "normal", "deep_flow", "dnd"))
        self.assertAlmostEqual(USER_STATE_COSTS["idle"], 0.10)
        self.assertAlmostEqual(USER_STATE_COSTS["normal"], 0.25)
        self.assertAlmostEqual(USER_STATE_COSTS["deep_flow"], 0.55)
        self.assertAlmostEqual(USER_STATE_COSTS["dnd"], 9.99)

        conn = sqlite3.connect(self.db_path)
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
        finally:
            conn.close()
        self.assertEqual(tables, {"interruption_log", "domain_thresholds"})

    def test_no_delta_immediately_holds_silent_without_calling_mgr_or_spending_budget(self) -> None:
        bridge = _StubCardBridge(recalled=[{"card_id": "c-1", "status": "resolved"}])
        gate = VoICalibrationGate(self.db_path, max_daily_budget=3, card_bridge=bridge)
        intent = _make_intent()
        briefing = _make_briefing(has_delta=False, estimated_voi=0.99)

        decision = gate.evaluate(intent, briefing, now_iso="2026-11-28T10:00:00Z", user_state="idle")
        self.assertEqual(decision.outcome, "hold_silent")
        self.assertEqual(decision.reason, "no_delta_hold_silent")
        self.assertEqual(len(bridge.calls), 0)
        self.assertEqual(gate.remaining_budget("2026-11-28T10:00:00Z"), 3)

    def test_mgr_self_cancel_on_cancel_cue_and_resolved_card(self) -> None:
        # Case 1: recall hits cancel_cue (case-insensitive)
        cue_bridge = _StubCardBridge(
            recalled=[{"card_id": "card-cue-1", "summary": "PR #42 already MERGED into main"}]
        )
        gate_cue = VoICalibrationGate(self.db_path, max_daily_budget=2, card_bridge=cue_bridge)
        decision = gate_cue.evaluate(
            _make_intent(cancel_cues=("merged",)),
            _make_briefing(estimated_voi=0.95),
            now_iso="2026-11-28T10:00:00Z",
            user_state="idle",
        )
        self.assertEqual(decision.outcome, "self_cancel")
        self.assertIn("merged", decision.reason)
        self.assertEqual(gate_cue.remaining_budget("2026-11-28T10:00:00Z"), 2)
        self.assertEqual(len(cue_bridge.calls), 1)
        self.assertEqual(cue_bridge.calls[0]["domain"], "proj")

        # Case 2: recall returns explicitly resolved card
        resolved_bridge = _StubCardBridge(
            recalled=[{"card_id": "card-res-1", "status": "resolved", "summary": "CI green again"}]
        )
        gate_res = VoICalibrationGate(self.db_path, max_daily_budget=2, card_bridge=resolved_bridge)
        decision_res = gate_res.evaluate(
            _make_intent(cancel_cues=("unrelated_cue",)),
            _make_briefing(estimated_voi=0.95),
            now_iso="2026-11-28T10:05:00Z",
            user_state="normal",
        )
        self.assertEqual(decision_res.outcome, "self_cancel")
        self.assertIn("card-res-1", decision_res.reason)
        self.assertEqual(gate_res.remaining_budget("2026-11-28T10:05:00Z"), 2)

        # Case 3: resolved card bound to a different intent_id should not cancel this intent
        other_intent_bridge = _StubCardBridge(
            recalled=[{"card_id": "card-other", "intent_id": "int-999", "resolved": True}]
        )
        reviewer = MemoryGuidedReviewer(card_bridge=other_intent_bridge)
        review = reviewer.review(_make_intent(intent_id="int-001"), _make_briefing())
        self.assertFalse(review.should_cancel)

    def test_mgr_bridge_exception_degrades_gracefully(self) -> None:
        faulty_bridge = _StubCardBridge(raise_error=True)
        gate = VoICalibrationGate(self.db_path, max_daily_budget=2, card_bridge=faulty_bridge)
        decision = gate.evaluate(
            _make_intent(),
            _make_briefing(estimated_voi=0.80),
            now_iso="2026-11-28T10:00:00Z",
            user_state="normal",
        )
        self.assertEqual(decision.outcome, "break_seal")
        self.assertEqual(gate.remaining_budget("2026-11-28T10:00:00Z"), 1)

    def test_user_state_flow_suppression_and_dnd_override(self) -> None:
        gate = VoICalibrationGate(self.db_path, max_daily_budget=10, default_threshold=0.30)
        intent = _make_intent(urgency=0.8)
        briefing_mid = _make_briefing(estimated_voi=0.75)

        # idle: 0.75 - 0.10 = 0.65 >= 0.30 -> break_seal
        d_idle = gate.evaluate(intent, briefing_mid, now_iso="2026-11-28T10:00:00Z", user_state="idle")
        self.assertEqual(d_idle.outcome, "break_seal")
        self.assertAlmostEqual(d_idle.net_voi, 0.65)
        self.assertAlmostEqual(d_idle.interruption_cost, 0.10)

        # normal: 0.75 - 0.25 = 0.50 >= 0.30 -> break_seal
        d_normal = gate.evaluate(intent, briefing_mid, now_iso="2026-11-28T10:01:00Z", user_state="normal")
        self.assertEqual(d_normal.outcome, "break_seal")
        self.assertAlmostEqual(d_normal.net_voi, 0.50)

        # deep_flow: 0.75 - 0.55 = 0.20 < 0.30 -> suppressed to whisper_pool
        d_flow = gate.evaluate(intent, briefing_mid, now_iso="2026-11-28T10:02:00Z", user_state="deep_flow")
        self.assertEqual(d_flow.outcome, "whisper_pool")
        self.assertAlmostEqual(d_flow.net_voi, 0.20)
        self.assertEqual(d_flow.reason, "deep_flow_suppressed_whisper_pool")

        # deep_flow with extreme VoI: 0.95 - 0.55 = 0.40 >= 0.30 -> break_seal allowed
        d_flow_critical = gate.evaluate(
            intent,
            _make_briefing(estimated_voi=0.95),
            now_iso="2026-11-28T10:03:00Z",
            user_state="deep_flow",
        )
        self.assertEqual(d_flow_critical.outcome, "break_seal")

        # dnd: never breaks seal even with huge VoI -> falls back to whisper_pool
        d_dnd = gate.evaluate(
            intent,
            _make_briefing(estimated_voi=15.0),
            now_iso="2026-11-28T10:04:00Z",
            user_state="dnd",
        )
        self.assertEqual(d_dnd.outcome, "whisper_pool")
        self.assertEqual(d_dnd.reason, "dnd_suppressed_whisper_pool")

        # Only 3 break_seal decisions should have consumed budget
        self.assertEqual(gate.remaining_budget("2026-11-28T10:05:00Z"), 7)

    def test_low_urgency_and_low_voi_fallbacks(self) -> None:
        gate = VoICalibrationGate(self.db_path, max_daily_budget=5)

        # Low urgency (< 0.5) cannot break seal; estimated_voi >= 0.20 -> whisper_pool
        d_low_urg = gate.evaluate(
            _make_intent(urgency=0.49),
            _make_briefing(estimated_voi=0.80),
            now_iso="2026-11-28T10:00:00Z",
            user_state="idle",
        )
        self.assertEqual(d_low_urg.outcome, "whisper_pool")
        self.assertEqual(d_low_urg.reason, "low_urgency_whisper_pool")

        # estimated_voi < 0.20 -> hold_silent
        d_low_voi = gate.evaluate(
            _make_intent(urgency=0.9),
            _make_briefing(estimated_voi=0.19),
            now_iso="2026-11-28T10:01:00Z",
            user_state="idle",
        )
        self.assertEqual(d_low_voi.outcome, "hold_silent")
        self.assertEqual(gate.remaining_budget("2026-11-28T10:02:00Z"), 5)

    def test_sliding_window_budget_exhaustion_and_recovery(self) -> None:
        gate = VoICalibrationGate(self.db_path, max_daily_budget=2)
        intent = _make_intent(urgency=0.9)
        briefing = _make_briefing(estimated_voi=0.85)

        # 1st break_seal at 08:00 UTC (16:00+08:00)
        d1 = gate.evaluate(intent, briefing, now_iso="2026-11-28T16:00:00+08:00", user_state="normal")
        self.assertEqual(d1.outcome, "break_seal")
        self.assertEqual(gate.remaining_budget("2026-11-28T08:05:00Z"), 1)

        # 2nd break_seal at 09:00 UTC
        d2 = gate.evaluate(intent, briefing, now_iso="2026-11-28T09:00:00Z", user_state="normal")
        self.assertEqual(d2.outcome, "break_seal")
        self.assertEqual(gate.remaining_budget("2026-11-28T09:05:00Z"), 0)

        # 3rd attempt while budget exhausted -> degrades to whisper_pool
        d3 = gate.evaluate(intent, briefing, now_iso="2026-11-28T10:00:00Z", user_state="normal")
        self.assertEqual(d3.outcome, "whisper_pool")
        self.assertEqual(d3.reason, "budget_exhausted_whisper_pool")
        self.assertEqual(len(gate.list_interruptions()), 2)

        # Still exhausted at 2026-11-29T07:59:59Z
        self.assertEqual(gate.remaining_budget("2026-11-29T07:59:59Z"), 0)

        # First entry slides out at 2026-11-29T08:00:00Z -> 1 unit recovered
        self.assertEqual(gate.remaining_budget("2026-11-29T08:00:00Z"), 1)
        d4 = gate.evaluate(intent, briefing, now_iso="2026-11-29T08:00:00Z", user_state="normal")
        self.assertEqual(d4.outcome, "break_seal")
        self.assertEqual(gate.remaining_budget("2026-11-29T08:01:00Z"), 0)

        # Second entry slides out at 2026-11-29T09:00:00Z -> 1 unit recovered
        self.assertEqual(gate.remaining_budget("2026-11-29T09:00:00Z"), 1)

    def test_feedback_calibration_clamping_persistence_and_gate_effect(self) -> None:
        gate = VoICalibrationGate(self.db_path, default_threshold=0.30)

        # accepted: -0.04, ignored: +0.05, dismissed: +0.10
        self.assertAlmostEqual(gate.record_feedback("proj", "accepted", now_iso="2026-11-28T10:00:00Z"), 0.26)
        self.assertAlmostEqual(gate.record_feedback("proj", "ignored", now_iso="2026-11-28T10:01:00Z"), 0.31)
        self.assertAlmostEqual(gate.record_feedback("proj", "dismissed", now_iso="2026-11-28T10:02:00Z"), 0.41)
        self.assertAlmostEqual(gate.record_feedback("proj", "dismissed", now_iso="2026-11-28T10:03:00Z"), 0.51)

        # Threshold raised to 0.51 for proj -> net_voi=0.45 (0.70 - 0.25) now downgraded to whisper_pool
        d_proj = gate.evaluate(
            _make_intent(domain="proj", urgency=0.8),
            _make_briefing(estimated_voi=0.70),
            now_iso="2026-11-28T10:05:00Z",
            user_state="normal",
        )
        self.assertEqual(d_proj.outcome, "whisper_pool")
        self.assertAlmostEqual(d_proj.threshold, 0.51)

        # Other domain ("infra") stays at default 0.30 -> net_voi=0.45 breaks seal
        d_infra = gate.evaluate(
            _make_intent(intent_id="int-infra", domain="infra", urgency=0.8),
            _make_briefing(intent_id="int-infra", estimated_voi=0.70),
            now_iso="2026-11-28T10:06:00Z",
            user_state="normal",
        )
        self.assertEqual(d_infra.outcome, "break_seal")
        self.assertAlmostEqual(d_infra.threshold, 0.30)

        # Upper clamp at 0.90
        for _ in range(10):
            tau_high = gate.record_feedback("research", "dismissed")
        self.assertAlmostEqual(tau_high, MAX_THRESHOLD)

        # Lower clamp at 0.10
        for _ in range(10):
            tau_low = gate.record_feedback("companion", "accepted")
        self.assertAlmostEqual(tau_low, MIN_THRESHOLD)

        # Re-open from disk and verify persistence across instances
        reopened = VoICalibrationGate(self.db_path, default_threshold=0.30)
        thresholds = reopened.get_all_thresholds()
        self.assertEqual(set(thresholds.keys()), set(LOCKED_DOMAINS))
        self.assertAlmostEqual(thresholds["proj"], 0.51)
        self.assertAlmostEqual(thresholds["research"], MAX_THRESHOLD)
        self.assertAlmostEqual(thresholds["companion"], MIN_THRESHOLD)
        self.assertAlmostEqual(thresholds["infra"], 0.30)
        self.assertAlmostEqual(thresholds["life"], 0.30)
        self.assertEqual(reopened.remaining_budget("2026-11-28T10:10:00Z"), 4)

    def test_validation_errors_and_in_memory_db(self) -> None:
        gate = VoICalibrationGate(":memory:", max_daily_budget=2)
        try:
            with self.assertRaises(ValueError):
                gate.evaluate(
                    _make_intent(),
                    _make_briefing(),
                    now_iso="2026-11-28T10:00:00Z",
                    user_state="sleeping",
                )
            with self.assertRaises(ValueError):
                gate.evaluate(
                    _make_intent(intent_id="int-a"),
                    _make_briefing(intent_id="int-b"),
                    now_iso="2026-11-28T10:00:00Z",
                )
            with self.assertRaises(ValueError):
                gate.record_feedback("unknown_domain", "accepted")
            with self.assertRaises(ValueError):
                gate.record_feedback("proj", "snoozed")
            with self.assertRaises(ValueError):
                gate.remaining_budget("not-a-timestamp")

            decision = gate.evaluate(
                _make_intent(),
                _make_briefing(estimated_voi=0.80),
                now_iso="2026-11-28T10:00:00Z",
            )
            self.assertEqual(decision.outcome, "break_seal")
            self.assertEqual(gate.remaining_budget("2026-11-28T10:00:00Z"), 1)
        finally:
            gate.close()


class TestMGRRelevanceGuard(unittest.TestCase):
    def test_unrelated_resolved_card_does_not_false_cancel_intent(self) -> None:
        bridge = _StubCardBridge(
            recalled=[
                {
                    "card_id": "card-unrelated-1",
                    "status": "resolved",
                    "summary": "Quarterly tax filing completed",
                    "tags": ["finance", "resolved"],
                },
                {
                    "card_id": "card-empty-resolved",
                    "resolved": True,
                },
            ]
        )
        reviewer = MemoryGuidedReviewer(card_bridge=bridge)
        intent = _make_intent(
            intent_id="int-ci-01",
            title="Watch CI build",
            scope="repo:rasen-fuukin",
            cancel_cues=("pr_merged",),
            tags=("ci", "release"),
        )
        review = reviewer.review(intent, _make_briefing(intent_id="int-ci-01"))
        self.assertFalse(review.should_cancel)
        self.assertEqual(review.reason, "mgr_clear")

    def test_explicit_intent_or_source_card_binding_still_cancels_when_resolved(self) -> None:
        # Case A: explicit same intent_id binding even with rewritten summary
        same_intent_bridge = _StubCardBridge(
            recalled=[
                {
                    "card_id": "card-bound-intent",
                    "intent_id": "int-bound-1",
                    "status": "done",
                    "summary": "Completely different phrasing",
                }
            ]
        )
        reviewer_a = MemoryGuidedReviewer(card_bridge=same_intent_bridge)
        intent_a = _make_intent(intent_id="int-bound-1", cancel_cues=())
        review_a = reviewer_a.review(intent_a, _make_briefing(intent_id="int-bound-1"))
        self.assertTrue(review_a.should_cancel)
        self.assertEqual(review_a.matched_card_id, "card-bound-intent")

        # Case B: card_id matches intent.source_card_id
        source_bridge = _StubCardBridge(
            recalled=[
                {
                    "card_id": "src-card-77",
                    "resolved": True,
                    "summary": "Unrelated phrasing",
                }
            ]
        )
        reviewer_b = MemoryGuidedReviewer(card_bridge=source_bridge)
        intent_b = TypedIntention(
            intent_id="int-from-card",
            domain="proj",
            title="Monitor nightly benchmark",
            scope="bench:v2",
            pin=TriggerPin(kind="state_delta", target="bench/v2", predicate={"regress": True}),
            source_card_id="src-card-77",
            cancel_cues=(),
            tags=("bench",),
            salience=0.7,
            urgency=0.7,
        )
        review_b = reviewer_b.review(intent_b, _make_briefing(intent_id="int-from-card"))
        self.assertTrue(review_b.should_cancel)
        self.assertEqual(review_b.matched_card_id, "src-card-77")

    def test_tag_intersection_resolved_card_still_cancels(self) -> None:
        tag_bridge = _StubCardBridge(
            recalled=[
                {
                    "card_id": "card-tag-hit",
                    "status": "completed",
                    "summary": "All checks passed",
                    "tags": ["release", "completed"],
                }
            ]
        )
        reviewer = MemoryGuidedReviewer(card_bridge=tag_bridge)
        intent = _make_intent(
            intent_id="int-tag-1",
            title="Prepare deployment window",
            scope="svc:gateway",
            cancel_cues=(),
            tags=("release",),
        )
        review = reviewer.review(intent, _make_briefing(intent_id="int-tag-1"))
        self.assertTrue(review.should_cancel)
        self.assertEqual(review.matched_card_id, "card-tag-hit")


class TestDeferredBudgetCommit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "gate_deferred.sqlite3"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_evaluate_commit_budget_false_defers_spend_until_commit_interruption(self) -> None:
        gate = VoICalibrationGate(self.db_path, max_daily_budget=1)
        try:
            intent = _make_intent(intent_id="int-defer", urgency=0.9)
            briefing = _make_briefing(intent_id="int-defer", estimated_voi=0.9)
            ts = "2026-11-29T02:00:00Z"

            decision = gate.evaluate(
                intent,
                briefing,
                now_iso=ts,
                user_state="normal",
                commit_budget=False,
            )
            self.assertEqual(decision.outcome, "break_seal")
            self.assertEqual(gate.remaining_budget(ts), 1)
            self.assertEqual(gate.list_interruptions(), [])

            # Re-evaluating with commit_budget=False still sees full remaining budget
            decision2 = gate.evaluate(
                intent,
                briefing,
                now_iso=ts,
                user_state="normal",
                commit_budget=False,
            )
            self.assertEqual(decision2.outcome, "break_seal")
            self.assertEqual(gate.remaining_budget(ts), 1)

            # Atomic commit consumes the single budget unit
            self.assertTrue(
                gate.commit_interruption(intent, decision, now_iso=ts, user_state="normal")
            )
            self.assertEqual(gate.remaining_budget(ts), 0)
            self.assertEqual(len(gate.list_interruptions()), 1)

            # Second commit returns False without inserting duplicate log rows
            self.assertFalse(
                gate.commit_interruption(intent, decision, now_iso=ts, user_state="normal")
            )
            self.assertEqual(len(gate.list_interruptions()), 1)

            # Subsequent evaluation degrades to whisper_pool once budget is exhausted
            degraded = gate.evaluate(
                intent,
                briefing,
                now_iso=ts,
                user_state="normal",
                commit_budget=False,
            )
            self.assertEqual(degraded.outcome, "whisper_pool")
            self.assertEqual(degraded.reason, "budget_exhausted_whisper_pool")
        finally:
            gate.close()


if __name__ == "__main__":
    unittest.main()
