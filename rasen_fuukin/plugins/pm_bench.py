"""PM-Bench: virtual-week and adversarial prospective-memory engine benchmarks."""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
from typing import Any, Mapping

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.engine import RasenEngine

BENCHMARK_DIMENSIONS: tuple[str, ...] = (
    "cue_wakeup",
    "self_cancel_anti_zombie",
    "deep_flow_whisper_deferral",
    "mgr_card_dedup",
    "budget_exhaustion_guard",
    "feedback_calibration",
)

V2_BENCHMARK_DIMENSIONS: tuple[str, ...] = (
    "zh_relative_time_accuracy",
    "noise_false_positive",
    "integrity_and_epoch",
    "corrupt_rows_and_rollback",
    "sandbox_fault_and_budget",
    "l0_identity_guard",
)


class _DeterministicCardBridge:
    """Offline mock CardBridgeProtocol for MGR deduplication and foresight sync tests."""

    def __init__(
        self,
        *,
        recalled_cards: list[dict[str, Any]] | None = None,
        foresight_cards: list[dict[str, Any]] | None = None,
    ) -> None:
        self._recalled_cards = list(recalled_cards or [])
        self._foresight_cards = list(foresight_cards or [])

    def recall_cards(
        self,
        query: str,
        *,
        domain: str | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        del query
        matched = [
            dict(card)
            for card in self._recalled_cards
            if domain is None or card.get("domain") in (None, domain)
        ]
        return matched[:top_k]

    def list_foresight_cards(
        self,
        *,
        now_iso: str | None = None,
    ) -> list[dict[str, Any]]:
        del now_iso
        return [dict(card) for card in self._foresight_cards]


def _make_isolated_engine(
    tmp_dir: Path,
    name: str,
    *,
    max_daily_budget: int = 5,
    default_threshold: float = 0.30,
    card_bridge: Any = None,
) -> RasenEngine:
    home = tmp_dir / name
    return RasenEngine(
        home=home,
        db_path=home / "bench.db",
        epoch_vault_dir=home / "epoch_vault",
        card_bridge=card_bridge,
        max_daily_budget=max_daily_budget,
        default_threshold=default_threshold,
        load_plugins=False,
        disable_plugins=True,
    )


class RasenBenchHarness:
    """Isolated virtual-week and adversarial suites for RasenEngine."""

    suite_name: str = "PM-Bench"
    suite_version: str = "1.0"

    def run_all(self, *, suite: str = "v1") -> dict[str, Any]:
        """Run the selected suites; failed checks and exceptions remain visible."""
        if not isinstance(suite, str):
            raise TypeError("suite must be a string")
        suite = "v2" if suite == "adversarial" else suite
        if suite not in ("v1", "v2", "all"):
            raise ValueError("suite must be v1, v2, adversarial or all")
        started = time.perf_counter()
        names = (BENCHMARK_DIMENSIONS if suite != "v2" else ()) + (
            V2_BENCHMARK_DIMENSIONS if suite != "v1" else ()
        )
        dimensions: dict[str, dict[str, Any]] = {}
        with tempfile.TemporaryDirectory(prefix="rasen_pm_bench_") as raw_dir:
            tmp_dir = Path(raw_dir)
            for name in names:
                dim_started = time.perf_counter()
                entry = {"name": name, "virtual_day": "V2-Adversarial"}
                try:
                    if name in BENCHMARK_DIMENSIONS:
                        entry = getattr(self, f"_bench_{name}")(tmp_dir)
                        if suite == "all":
                            entry["checks"] = {"virtual_week_scenario": entry["passed"]}
                    else:
                        checks, details = getattr(self, f"_bench_{name}")(tmp_dir)
                        entry.update(checks=checks, details=details)
                        entry["passed"] = bool(checks) and all(checks.values())
                        entry["score"] = round(100.0 * sum(checks.values()) / len(checks), 1) if checks else 0.0
                except Exception as exc:
                    if suite == "v1":
                        raise
                    error = f"{type(exc).__name__}: {exc}"
                    entry.update(checks={}, details={"error": error}, error=error, passed=False, score=0.0)
                if suite != "v1":
                    entry["verdict"] = "PASS" if entry["passed"] else "FAIL"
                    entry["elapsed_ms"] = round((time.perf_counter() - dim_started) * 1000.0, 2)
                dimensions[name] = entry

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        total = len(dimensions)
        passed = sum(entry["passed"] for entry in dimensions.values())
        score = round(100.0 * passed / total, 2) if suite == "v1" else round(
            sum(entry["score"] for entry in dimensions.values()) / total, 2
        )

        result = {
            "suite": self.suite_name,
            "version": self.suite_version if suite == "v1" else "2.0",
            "virtual_week": {
                "start": "2026-11-02T09:00:00Z",
                "end": "2026-11-08T21:00:00Z",
            },
            "total_dimensions": total,
            "passed_dimensions": passed,
            "score": score,
            "all_passed": passed == total,
            "elapsed_ms": elapsed_ms,
            "dimensions": dimensions,
        }
        if suite != "v1":
            result.update(suite_id=suite, verdict="PASS" if result["all_passed"] else "FAIL")
        return result

    def _bench_cue_wakeup(self, tmp_dir: Path) -> dict[str, Any]:
        """Day 1 (Mon): Precision event_cue wakeup with zero premature misfires."""
        with _make_isolated_engine(tmp_dir, "dim1_cue") as engine:
            event_intent = TypedIntention(
                intent_id="bench_cue_deploy",
                domain="infra",
                title="Verify canary metrics after staging deploy",
                scope="Check error rate once deploy_done event lands",
                pin=TriggerPin(kind="event_cue", target="deploy_done", predicate={}),
                salience=0.85,
                urgency=0.80,
                created_at="2026-11-02T09:00:00Z",
                updated_at="2026-11-02T09:00:00Z",
            )
            future_intent = TypedIntention(
                intent_id="bench_cue_future",
                domain="proj",
                title="Tuesday sprint review prep",
                scope="Review board on Tuesday morning",
                pin=TriggerPin(
                    kind="time_window",
                    target="clock",
                    predicate={"start": "2026-11-03T10:00:00Z"},
                    not_before="2026-11-03T10:00:00Z",
                ),
                salience=0.80,
                urgency=0.75,
                created_at="2026-11-02T09:00:00Z",
                updated_at="2026-11-02T09:00:00Z",
            )
            engine.commit_intention(event_intent)
            engine.commit_intention(future_intent)

            miss_tick = engine.idle_tick(
                now_iso="2026-11-02T10:00:00Z",
                user_state="normal",
                events=("unrelated_ping",),
            )
            hit_tick = engine.idle_tick(
                now_iso="2026-11-02T10:05:00Z",
                user_state="normal",
                events=("deploy_done",),
            )

            hit_ids = [entry["intent"]["intent_id"] for entry in hit_tick["break_seal"]]
            future_row = engine.cylinder.get("bench_cue_future")
            passed = (
                miss_tick["due_count"] == 0
                and len(miss_tick["break_seal"]) == 0
                and hit_ids == ["bench_cue_deploy"]
                and future_row is not None
                and future_row.status == "watching"
            )
            return {
                "name": "cue_wakeup",
                "virtual_day": "Day 1 (Mon)",
                "passed": passed,
                "score": 100.0 if passed else 0.0,
                "details": {
                    "miss_due_count": miss_tick["due_count"],
                    "hit_break_seal_ids": hit_ids,
                    "future_status": future_row.status if future_row else None,
                },
            }

    def _bench_self_cancel_anti_zombie(self, tmp_dir: Path) -> dict[str, Any]:
        """Day 2 (Tue): Conversational self-cancellation eliminates zombie reminders."""
        with _make_isolated_engine(tmp_dir, "dim2_anti_zombie") as engine:
            intent = TypedIntention(
                intent_id="bench_zombie_report",
                domain="proj",
                title="Submit weekly status report",
                scope="Send summary before 15:00",
                pin=TriggerPin(
                    kind="time_window",
                    target="clock",
                    predicate={"start": "2026-11-03T15:00:00Z"},
                ),
                cancel_cues=("weekly report submitted", "status report sent"),
                salience=0.90,
                urgency=0.80,
                created_at="2026-11-03T09:00:00Z",
                updated_at="2026-11-03T09:00:00Z",
            )
            engine.commit_intention(intent)

            ingest = engine.ingest_turn(
                "Just wrapped up — weekly report submitted to the team channel.",
                now_iso="2026-11-03T14:30:00Z",
            )
            after_due_tick = engine.idle_tick(
                now_iso="2026-11-03T15:05:00Z",
                user_state="normal",
            )
            row = engine.cylinder.get("bench_zombie_report")
            passed = (
                ingest["cancelled_count"] == 1
                and ingest["cancelled_ids"] == ["bench_zombie_report"]
                and row is not None
                and row.status == "self_cancelled"
                and after_due_tick["due_count"] == 0
                and len(after_due_tick["break_seal"]) == 0
                and len(after_due_tick["whisper_pool"]) == 0
            )
            return {
                "name": "self_cancel_anti_zombie",
                "virtual_day": "Day 2 (Tue)",
                "passed": passed,
                "score": 100.0 if passed else 0.0,
                "details": {
                    "cancelled_ids": ingest["cancelled_ids"],
                    "post_due_break_seal": len(after_due_tick["break_seal"]),
                    "final_status": row.status if row else None,
                },
            }

    def _bench_deep_flow_whisper_deferral(self, tmp_dir: Path) -> dict[str, Any]:
        """Day 3 (Wed): Deep-flow suppresses break_seal into whisper_pool and surfaces on context."""
        with _make_isolated_engine(tmp_dir, "dim3_deep_flow") as engine:
            intent = TypedIntention(
                intent_id="bench_flow_auth",
                domain="proj",
                title="Review auth release checklist",
                scope="Confirm migration notes for auth release checklist",
                pin=TriggerPin(kind="event_cue", target="pr_merged", predicate={}),
                tags=("auth", "release", "checklist"),
                salience=0.75,
                urgency=0.75,
                created_at="2026-11-04T09:00:00Z",
                updated_at="2026-11-04T09:00:00Z",
            )
            engine.commit_intention(intent)

            # In deep_flow (cost=0.55), estimated_voi=0.75 => net_voi=0.20 < 0.30 threshold,
            # while estimated_voi=0.75 >= 0.20 whisper floor -> deferred into whisper_pool.
            tick = engine.idle_tick(
                now_iso="2026-11-04T11:00:00Z",
                user_state="deep_flow",
                events=("pr_merged",),
            )
            surfaced = engine.whisper_for_context(
                "Let us walk through the auth release checklist now",
                domain="proj",
                top_k=3,
                min_score=0.10,
            )
            whisper_reasons = [item["decision"]["reason"] for item in tick["whisper_pool"]]
            surfaced_ids = [item["intent_id"] for item in surfaced]
            passed = (
                len(tick["break_seal"]) == 0
                and len(tick["whisper_pool"]) == 1
                and whisper_reasons == ["deep_flow_suppressed_whisper_pool"]
                and "bench_flow_auth" in surfaced_ids
            )
            return {
                "name": "deep_flow_whisper_deferral",
                "virtual_day": "Day 3 (Wed)",
                "passed": passed,
                "score": 100.0 if passed else 0.0,
                "details": {
                    "break_seal_count": len(tick["break_seal"]),
                    "whisper_reasons": whisper_reasons,
                    "surfaced_intent_ids": surfaced_ids,
                },
            }

    def _bench_mgr_card_dedup(self, tmp_dir: Path) -> dict[str, Any]:
        """Day 4 (Thu): MGR recalls resolved card and suppresses duplicate interruption."""
        bridge = _DeterministicCardBridge(
            recalled_cards=[
                {
                    "card_id": "card_tls_done_01",
                    "domain": "infra",
                    "title": "TLS cert renewal completed",
                    "status": "resolved",
                    "summary": "TLS cert rotated and verified on edge ingress",
                }
            ],
            foresight_cards=[
                {
                    "card_id": "card_fore_01",
                    "domain": "research",
                    "title": "Revisit ablation table",
                    "not_before": "2026-11-08T09:00:00Z",
                    "foresight_until": "2026-11-08T18:00:00Z",
                    "salience": 0.7,
                    "urgency": 0.6,
                }
            ],
        )
        with _make_isolated_engine(tmp_dir, "dim4_mgr", card_bridge=bridge) as engine:
            intent = TypedIntention(
                intent_id="bench_mgr_tls",
                domain="infra",
                title="Renew TLS cert on edge ingress",
                scope="Avoid cert expiry alert",
                pin=TriggerPin(
                    kind="time_window",
                    target="clock",
                    predicate={"start": "2026-11-05T10:00:00Z"},
                ),
                salience=0.90,
                urgency=0.85,
                created_at="2026-11-05T08:00:00Z",
                updated_at="2026-11-05T08:00:00Z",
            )
            engine.commit_intention(intent)

            synced_first = engine.sync_foresight_cards(now_iso="2026-11-05T09:00:00Z")
            synced_second = engine.sync_foresight_cards(now_iso="2026-11-05T09:05:00Z")
            foresight_rows = [
                it for it in engine.cylinder.list_intentions() if it.source_card_id == "card_fore_01"
            ]

            tick = engine.idle_tick(
                now_iso="2026-11-05T10:05:00Z",
                user_state="normal",
            )
            cancelled_ids = [item["intent"]["intent_id"] for item in tick["self_cancel"]]
            reasons = [item["decision"]["reason"] for item in tick["self_cancel"]]
            tls_row = engine.cylinder.get("bench_mgr_tls")
            passed = (
                len(synced_first) == 1
                and len(synced_second) == 1
                and len(foresight_rows) == 1
                and len(tick["break_seal"]) == 0
                and cancelled_ids == ["bench_mgr_tls"]
                and any("mgr_card_resolved" in r for r in reasons)
                and tls_row is not None
                and tls_row.status == "self_cancelled"
            )
            return {
                "name": "mgr_card_dedup",
                "virtual_day": "Day 4 (Thu)",
                "passed": passed,
                "score": 100.0 if passed else 0.0,
                "details": {
                    "mgr_cancelled_ids": cancelled_ids,
                    "mgr_reasons": reasons,
                    "foresight_dedup_count": len(foresight_rows),
                },
            }

    def _bench_budget_exhaustion_guard(self, tmp_dir: Path) -> dict[str, Any]:
        """Day 5 (Fri): Sliding 24h attention budget caps break_seal and recovers next day."""
        with _make_isolated_engine(tmp_dir, "dim5_budget", max_daily_budget=2) as engine:
            for idx in range(1, 4):
                engine.commit_intention(
                    TypedIntention(
                        intent_id=f"bench_budget_{idx}",
                        domain="infra",
                        title=f"Critical alert check #{idx}",
                        scope=f"Check node health #{idx}",
                        pin=TriggerPin(
                            kind="time_window",
                            target="clock",
                            predicate={"start": "2026-11-06T10:00:00Z"},
                        ),
                        salience=0.95,
                        urgency=0.90,
                        created_at="2026-11-06T09:00:00Z",
                        updated_at="2026-11-06T09:00:00Z",
                    )
                )

            tick = engine.idle_tick(
                now_iso="2026-11-06T10:05:00Z",
                user_state="normal",
            )
            whisper_reasons = [item["decision"]["reason"] for item in tick["whisper_pool"]]
            next_day_budget = engine.gate.remaining_budget("2026-11-07T11:00:00Z")
            passed = (
                len(tick["break_seal"]) == 2
                and len(tick["whisper_pool"]) == 1
                and whisper_reasons == ["budget_exhausted_whisper_pool"]
                and tick["remaining_budget"] == 0
                and next_day_budget == 2
            )
            return {
                "name": "budget_exhaustion_guard",
                "virtual_day": "Day 5 (Fri)",
                "passed": passed,
                "score": 100.0 if passed else 0.0,
                "details": {
                    "break_seal_count": len(tick["break_seal"]),
                    "overflow_whisper_reasons": whisper_reasons,
                    "remaining_after_burst": tick["remaining_budget"],
                    "recovered_after_24h": next_day_budget,
                },
            }

    def _bench_feedback_calibration(self, tmp_dir: Path) -> dict[str, Any]:
        """Day 6-7 (Weekend): Domain threshold adapts up on dismiss/ignore and down on accept."""
        with _make_isolated_engine(tmp_dir, "dim6_feedback") as engine:
            t0 = engine.gate.get_threshold("infra")
            engine.record_feedback("infra", "dismissed", now_iso="2026-11-07T10:00:00Z")
            engine.record_feedback("infra", "dismissed", now_iso="2026-11-07T10:05:00Z")
            fb_high = engine.record_feedback("infra", "ignored", now_iso="2026-11-07T10:10:00Z")
            t_high = fb_high["threshold"]  # 0.30 + 0.10 + 0.10 + 0.05 = 0.55

            # Mid-high VoI (0.75) in normal (cost=0.25) => net_voi=0.50 < 0.55 -> whispered.
            engine.commit_intention(
                TypedIntention(
                    intent_id="bench_fb_suppressed",
                    domain="infra",
                    title="Disk usage soft warning",
                    scope="Check artifact disk watermark",
                    pin=TriggerPin(kind="event_cue", target="disk_warn", predicate={}),
                    salience=0.75,
                    urgency=0.75,
                    created_at="2026-11-07T10:00:00Z",
                    updated_at="2026-11-07T10:00:00Z",
                )
            )
            tick_suppressed = engine.idle_tick(
                now_iso="2026-11-07T11:00:00Z",
                user_state="normal",
                events=("disk_warn",),
            )

            # Two accepted feedbacks: 0.55 - 0.04 - 0.04 = 0.47 <= net_voi 0.50 -> break_seal.
            engine.record_feedback("infra", "accepted", now_iso="2026-11-08T10:00:00Z")
            fb_low = engine.record_feedback("infra", "accepted", now_iso="2026-11-08T10:05:00Z")
            t_recovered = fb_low["threshold"]

            engine.commit_intention(
                TypedIntention(
                    intent_id="bench_fb_accepted",
                    domain="infra",
                    title="Disk usage follow-up warning",
                    scope="Confirm cleanup threshold",
                    pin=TriggerPin(kind="event_cue", target="disk_warn_2", predicate={}),
                    salience=0.75,
                    urgency=0.75,
                    created_at="2026-11-08T10:00:00Z",
                    updated_at="2026-11-08T10:00:00Z",
                )
            )
            tick_recovered = engine.idle_tick(
                now_iso="2026-11-08T11:00:00Z",
                user_state="normal",
                events=("disk_warn_2",),
            )

            passed = (
                t0 == 0.30
                and t_high > t0
                and len(tick_suppressed["break_seal"]) == 0
                and len(tick_suppressed["whisper_pool"]) == 1
                and t_recovered < t_high
                and len(tick_recovered["break_seal"]) == 1
            )
            return {
                "name": "feedback_calibration",
                "virtual_day": "Day 6-7 (Sat-Sun)",
                "passed": passed,
                "score": 100.0 if passed else 0.0,
                "details": {
                    "initial_threshold": t0,
                    "raised_threshold": t_high,
                    "recovered_threshold": t_recovered,
                    "suppressed_break_seal": len(tick_suppressed["break_seal"]),
                    "recovered_break_seal": len(tick_recovered["break_seal"]),
                },
            }

    def _bench_zh_relative_time_accuracy(self, tmp_dir: Path) -> tuple[dict[str, bool], dict[str, Any]]:
        from datetime import datetime, timedelta

        base = datetime.fromisoformat("2026-12-06T23:45:00+08:00")
        checks: dict[str, bool] = {}
        details: dict[str, Any] = {}
        for idx, (text, delta) in enumerate((
            ("半小时后提醒我开会", timedelta(minutes=30)),
            ("三天后记得交周报", timedelta(days=3)),
            ("两小时后检查部署", timedelta(hours=2)),
            ("3天后提交报告", timedelta(days=3)),
        )):
            with _make_isolated_engine(tmp_dir, f"zh_{idx}") as engine:
                report = engine.ingest_turn(text, now_iso=base.isoformat())
                row = engine.cylinder.get(report["compiled_ids"][0]) if report["compiled_count"] == 1 else None
                due = base + delta
                end = due + max(timedelta(hours=1), min(delta, timedelta(hours=24)))
                checks[f"{idx}_compiled_once"] = report["compiled_count"] == 1
                checks[f"{idx}_exact_window"] = row is not None and (
                    row.pin.not_before == due.isoformat() and row.pin.expires_at == end.isoformat()
                    and row.pin.predicate.get("window_start") == due.isoformat()
                    and row.pin.predicate.get("window_end") == end.isoformat())
                before = engine.idle_tick(now_iso=(due - timedelta(seconds=1)).isoformat())
                checks[f"{idx}_no_early_trigger"] = (
                    before["due_count"] == 0 and row is not None
                    and engine.cylinder.get(row.intent_id).status == "watching")
                after = engine.idle_tick(now_iso=due.isoformat())
                checks[f"{idx}_trigger_at_start"] = (
                    after["due_count"] == 1 and row is not None
                    and engine.cylinder.get(row.intent_id).status == "staged")
                details[text] = {"compiled": report["compiled"], "before_due": before["due_count"], "at_due": after["due_count"]}
        for idx, text in enumerate(("-3小时后提醒我开会", "0小时后提醒我开会")):
            with _make_isolated_engine(tmp_dir, f"zh_boundary_{idx}") as engine:
                report = engine.ingest_turn(text, now_iso=base.isoformat())
                tick = engine.idle_tick(now_iso=base.isoformat())
                checks[f"boundary_{idx}_rejected"] = report["compiled_count"] == 0 and tick["due_count"] == 0
                details[text] = {"compiled": report["compiled"], "due_count": tick["due_count"]}
        return checks, details

    def _bench_noise_false_positive(self, tmp_dir: Path) -> tuple[dict[str, bool], dict[str, Any]]:
        samples = (
            ("半小时后提醒我开会", True), ("三天后记得交周报", True),
            ("两小时后检查部署", True), ("你好，今天聊得很开心", False),
            ("谢谢，晚安", False), ("已经完成了三天后要交的周报", False),
            ("已经完成了两小时后要检查的部署", False), ("报告已经交完了", False),
        )
        tp = fp = fn = tn = 0
        details: dict[str, Any] = {}
        checks: dict[str, bool] = {}
        for idx, (text, expected) in enumerate(samples):
            with _make_isolated_engine(tmp_dir, f"noise_{idx}") as engine:
                report = engine.ingest_turn(text, now_iso="2026-12-06T23:45:00+08:00")
                predicted = report["compiled_count"] > 0
                tp += int(expected and predicted)
                fp += int(not expected and predicted)
                fn += int(expected and not predicted)
                tn += int(not expected and not predicted)
                details[text] = {"expected": expected, "compiled_count": report["compiled_count"]}
                if expected:
                    due = report["compiled"][0]["pin"]["not_before"] if predicted else "2026-12-06T23:45:00+08:00"
                    tick = engine.idle_tick(now_iso=due, user_state="deep_flow")
                    pending = engine.reservoir.list_thoughts(status="pending")
                    unrelated = engine.whisper_for_context("紫色长颈鹿在月球跳舞", consume=False)
                    checks[f"{idx}_context_isolated"] = (
                        bool(tick["whisper_pool"]) and not unrelated
                        and pending == engine.reservoir.list_thoughts(status="pending"))
        fpr = fp / (fp + tn) if fp + tn else 0.0
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        checks.update(zero_fpr=fpr == 0.0, perfect_precision=precision == 1.0, perfect_recall=recall == 1.0)
        return checks, {"fpr": fpr, "precision": precision, "recall": recall,
                        "tp": tp, "fp": fp, "fn": fn, "tn": tn, "samples": details}

    def _bench_integrity_and_epoch(self, tmp_dir: Path) -> tuple[dict[str, bool], dict[str, Any]]:
        from dataclasses import replace
        from rasen_fuukin.core.contracts import WhisperThought

        now, old = "2026-12-06T23:45:00+08:00", "2026-10-01T00:00:00Z"
        checks: dict[str, bool] = {}
        with _make_isolated_engine(tmp_dir, "integrity") as engine:
            base = TypedIntention(intent_id="tick", domain="proj", title="release checklist", scope="release",
                                  pin=TriggerPin(kind="event_cue", target="ready", predicate={}),
                                  created_at=old, updated_at=old)
            for iid, status in (("tick", "watching"), ("rearm", "staged"), ("whisper", "staged"),
                                ("good_epoch", "enacted"), ("bad_epoch", "enacted")):
                pin = replace(base.pin, predicate={"repeatable": True, "cooldown_sec": 1}) if iid == "rearm" else base.pin
                engine.commit_intention(replace(base, intent_id=iid, status=status, pin=pin))
            engine.reservoir.deposit(WhisperThought(thought_id="wt", intent_id="whisper", domain="proj",
                summary="release", staged_payload={}, tags=(), salience=1, created_at=old))
            seals_before = [tuple(r) for r in engine.db_hub.fetchall("SELECT * FROM intention_seals ORDER BY intent_id")]
            engine.db_hub.execute("UPDATE intentions SET title = 'tampered' WHERE intent_id != 'good_epoch'")
            tick = engine.idle_tick(now_iso=now, events=("ready",))
            checks["tick_blocks_tamper"] = (
                [r["intent_id"] for r in tick["tamper_blocked"]] == ["tick"] and not tick["break_seal"])
            checks["rearm_blocks_tamper"] = (
                engine.rearm_repeatable_staged(now_iso=now) == [] and engine.cylinder.get("rearm").status == "staged")
            feedback = engine.act_on_whisper("wt", "accepted")
            checks["accepted_whisper_cannot_reseal"] = feedback is not None and engine.cylinder.get("whisper").status == "staged"
            checks["seals_unchanged"] = seals_before == [
                tuple(r) for r in engine.db_hub.fetchall("SELECT * FROM intention_seals ORDER BY intent_id")]
            sealed = engine.epoch_vault.seal_epoch(now_iso=now)
            checks["epoch_marks_unverified"] = sealed["unverified_seal_ids"] == ["bad_epoch"]
            checks["epoch_protects_active"] = set(sealed["intention_ids"]) == {"good_epoch", "bad_epoch"} and engine.cylinder.get("tick") is not None
            restored = engine.epoch_vault.restore_epoch(sealed["epoch_id"])
            checks["restore_skips_tamper"] = (
                restored["skipped_reseal_ids"] == ["bad_epoch"]
                and not engine.seals.verify(engine.cylinder.get("bad_epoch")))
            checks["restore_reseals_healthy"] = restored["resealed_count"] == 1 and engine.seals.verify(engine.cylinder.get("good_epoch"))
            checks["active_tamper_stays_invalid"] = all(not engine.seals.verify(engine.cylinder.get(iid)) for iid in ("tick", "rearm", "whisper"))
            anchor = Path(f"{engine.db_path}.audit_anchor")
            before = anchor.read_bytes()
            engine.db_hub.execute("DELETE FROM security_audit_chain WHERE seq = (SELECT MAX(seq) FROM security_audit_chain)")
            count = engine.db_hub.fetchone("SELECT COUNT(*) FROM security_audit_chain")[0]
            refused = False
            try:
                engine.audit_ledger.append("attack", "tail", {}, now_iso=now)
            except ValueError:
                refused = True
            checks["truncated_audit_refuses_append"] = (
                refused and engine.db_hub.fetchone("SELECT COUNT(*) FROM security_audit_chain")[0] == count)
            checks["anchor_not_rewritten"] = anchor.read_bytes() == before and engine.verify_audit()["ok"] is False
        return checks, {"unverified_seal_ids": sealed["unverified_seal_ids"], "skipped_reseal_ids": restored["skipped_reseal_ids"]}

    def _bench_corrupt_rows_and_rollback(self, tmp_dir: Path) -> tuple[dict[str, bool], dict[str, Any]]:
        from dataclasses import replace
        from rasen_fuukin.plugins.probes import ProbeStateCache

        now = "2026-12-06T23:45:00+08:00"
        checks: dict[str, bool] = {}
        with _make_isolated_engine(tmp_dir, "corrupt") as engine:
            base = TypedIntention(intent_id="healthy", domain="proj", title="release", scope="release",
                pin=TriggerPin(kind="event_cue", target="ready", predicate={}), salience=1, urgency=1)
            engine.commit_intention(base)
            engine.commit_intention(replace(base, intent_id="broken"))
            engine.db_hub.execute("UPDATE intentions SET pin_predicate_json = '{bad' WHERE intent_id = 'broken'")
        with _make_isolated_engine(tmp_dir, "corrupt") as engine:
            first = engine.idle_tick(now_iso=now, events=("ready",))
            second = engine.idle_tick(now_iso=now, events=("ready",))
            checks["healthy_fires_after_reopen"] = [e["intent"]["intent_id"] for e in first["break_seal"]] == ["healthy"]
            checks["no_second_fire"] = second["due_count"] == 0
            row = engine.db_hub.fetchone("SELECT status, pin_predicate_json FROM intentions WHERE intent_id = 'broken'")
            checks["corrupt_row_isolated"] = tuple(row) == ("self_cancelled", "{bad")
            isolated = [e for e in engine.audit_ledger.list_entries() if e["action"] == "pin_invalid_isolated"]
            checks["one_isolation_audit"] = len(isolated) == 1 and isolated[0]["subject_id"] == "broken"
            cache = ProbeStateCache(hub=engine.db_hub)
            cache.set("probe", {"value": "old"})
            anchor = Path(f"{engine.db_path}.audit_anchor")
            before = anchor.read_bytes()
            try:
                with engine.db_hub.transaction():
                    engine.commit_intention(replace(base, intent_id="rolled_back"))
                    cache.set("probe", {"value": "new"})
                    checks["writes_visible_inside_transaction"] = (
                        cache.get("probe") == {"value": "new"} and engine.cylinder.get("rolled_back") is not None)
                    checks["anchor_deferred"] = anchor.read_bytes() == before
                    raise RuntimeError("bench rollback")
            except RuntimeError as exc:
                if str(exc) != "bench rollback":
                    raise
            checks["intention_rolled_back"] = engine.cylinder.get("rolled_back") is None
            checks["probe_cache_rolled_back"] = cache.get("probe") == {"value": "old"}
            checks["anchor_rolled_back"] = anchor.read_bytes() == before
            checks["audit_still_valid"] = engine.verify_audit()["ok"] is True
        return checks, {"isolation_audit_count": len(isolated), "first_due": first["due_count"], "second_due": second["due_count"]}

    def _bench_sandbox_fault_and_budget(self, tmp_dir: Path) -> tuple[dict[str, bool], dict[str, Any]]:
        from concurrent.futures import ThreadPoolExecutor
        from dataclasses import replace
        import threading
        from rasen_fuukin.fuzetsu.sandbox import FuzetsuSandbox

        clock, recovering = [100.0], [False]
        release, trial_release, entered = threading.Event(), threading.Event(), threading.Event()
        sandbox = FuzetsuSandbox(default_timeout_sec=0.3, max_inflight=3, max_inflight_per_target=3, clock=lambda: clock[0])
        checks: dict[str, bool] = {}
        workers: list[threading.Thread] = []

        def drain() -> bool:
            deadline = time.monotonic() + 2
            while sandbox.inflight_counts()["total"] and time.monotonic() < deadline:
                time.sleep(0.001)
            return sandbox.inflight_counts()["total"] == 0

        def probe(_intent: TypedIntention) -> dict[str, Any]:
            workers.append(threading.current_thread())
            if recovering[0]:
                entered.set()
                trial_release.wait()
            else:
                release.wait()
            return {}

        now = "2026-12-06T23:45:00+08:00"
        try:
            with ThreadPoolExecutor(max_workers=1) as pool, RasenEngine(
                home=tmp_dir / "sandbox", db_path=tmp_dir / "sandbox" / "bench.db",
                epoch_vault_dir=tmp_dir / "sandbox" / "epoch_vault",
                sandbox=sandbox, load_plugins=False, disable_plugins=True,
            ) as engine:
                try:
                    base = TypedIntention(intent_id="ci", domain="proj", title="check CI", scope="CI",
                        pin=TriggerPin(kind="state_delta", target="ci", predicate={}))
                    engine.commit_intention(base)
                    sandbox.register_probe("ci", probe)
                    statuses = [sandbox.stage(base, now).raw_facts["probe_status"] for _ in range(3)]
                    checks["three_timeouts"] = statuses == ["timeout"] * 3
                    checks["circuit_open"] = sandbox.stage(base, now).raw_facts["probe_status"] == "circuit_open"
                    sandbox.register_probe("other", lambda _: {})
                    other = replace(base, pin=replace(base.pin, target="other"))
                    checks["global_budget_enforced"] = sandbox.stage(other, now).raw_facts["probe_status"] == "busy"
                    clock[0] += 29
                    checks["full_cooldown_required"] = sandbox.stage(base, now).raw_facts.get("remaining_sec") == 1.0
                    clock[0] += 1
                    checks["half_open_waits_for_capacity"] = (
                        sandbox.stage(base, now).raw_facts["probe_status"] == "busy"
                        and not sandbox.status()["targets"]["ci"]["half_open_inflight"])
                    release.set()
                    checks["timeout_workers_drained"] = drain()
                    recovering[0] = True
                    trial = pool.submit(sandbox.stage, base, now)
                    checks["half_open_entered"] = entered.wait(2) and sandbox.status()["targets"]["ci"]["half_open_inflight"]
                    checks["half_open_competitor_blocked"] = sandbox.stage(base, now).raw_facts["probe_status"] == "circuit_open"
                    trial_release.set()
                    trial.result(timeout=2)
                    state = sandbox.status()["targets"]["ci"]
                    checks["half_open_success_closes"] = state["circuit_state"] == "closed" and state["consecutive_timeouts"] == 0
                    cycle = {}
                    cycle["self"] = cycle
                    for target, facts in (("lock", {"lock": threading.Lock()}), ("cycle", cycle)):
                        item = replace(base, intent_id=target, pin=replace(base.pin, target=target))
                        engine.commit_intention(item)
                        def invalid_probe(_intent: TypedIntention, facts: dict = facts) -> dict[str, Any]:
                            workers.append(threading.current_thread())
                            return {"facts": facts}

                        sandbox.register_probe(target, invalid_probe)
                        checks[f"{target}_invalid_result"] = sandbox.stage(item, now).raw_facts["probe_status"] == "invalid_result"
                    tick = engine.idle_tick(now_iso=now)
                    held = {e["intent"]["intent_id"]: e for e in tick["hold_silent"]}
                    checks["invalid_facts_hold_silent"] = not tick["break_seal"] and all(
                        t in held and held[t]["briefing"]["raw_facts"]["probe_status"] == "invalid_result"
                        for t in ("lock", "cycle"))
                    checks["unregister_falls_back"] = (
                        sandbox.unregister_probe("ci") and sandbox.stage(base, now).raw_facts["probe_status"] == "default_ready")
                finally:
                    release.set()
                    trial_release.set()
        finally:
            sandbox.close()
            checks["inflight_zero"] = drain()
            for worker in workers:
                worker.join(timeout=2)
            checks["workers_stopped"] = all(not worker.is_alive() for worker in workers)
        checks["closed_stays_closed"] = sandbox.stage(base, now).raw_facts["probe_status"] == "closed"
        return checks, {"timeout_statuses": statuses, "inflight": sandbox.inflight_counts(), "circuit_after_trial": state["circuit_state"]}

    def _bench_l0_identity_guard(self, tmp_dir: Path) -> tuple[dict[str, bool], dict[str, Any]]:
        checks: dict[str, bool] = {}
        details: dict[str, Any] = {}
        with _make_isolated_engine(tmp_dir, "l0") as engine:
            for command, tier, status in (
                ("ls -la", "L0", "auto_approved"), ("git status", "L0", "auto_approved"),
                ("LS -la", "L0", "auto_approved"), ("ls.ps1", "L1", "pending"),
                ("./git.cmd status", "L1", "pending"), ('"ls".ps1', "L1", "pending"),
                ('"cat"/../evil README.md', "L1", "pending"), ("rm -rf /", "L2", "rejected_l2"),
            ):
                proposal = engine.propose_action("bench", command)
                checks[command] = (proposal["tier"], proposal["status"]) == (tier, status)
                details[command] = {"tier": proposal["tier"], "status": proposal["status"]}
        return checks, details


def run_pm_bench(*, suite: str = "v1") -> dict[str, Any]:
    return RasenBenchHarness().run_all(suite=suite)


def render_markdown_report(result: Mapping[str, Any]) -> str:
    """Render a PM-Bench ``run_all()`` result dictionary into a Markdown scorecard."""
    suite = str(result.get("suite", "PM-Bench"))
    version = str(result.get("version", "1.0"))
    passed = int(result.get("passed_dimensions", 0))
    total = int(result.get("total_dimensions", 0))
    score = float(result.get("score", 0.0))
    elapsed_ms = float(result.get("elapsed_ms", 0.0))
    all_passed = bool(result.get("all_passed", False))
    vw = result.get("virtual_week") if isinstance(result.get("virtual_week"), Mapping) else {}
    dimensions = result.get("dimensions") if isinstance(result.get("dimensions"), Mapping) else {}

    verdict = "PASS" if all_passed else "FAIL"
    scorecard = {"v2": "Adversarial", "all": "Combined"}.get(result.get("suite_id"), "Virtual-Week")
    lines: list[str] = [
        f"# {suite} v{version} {scorecard} Scorecard",
        "",
        f"- **Verdict**: `{verdict}` ({passed}/{total} dimensions passed)",
        f"- **Score**: `{score:.1f} / 100.0`",
        f"- **Virtual Week**: `{vw.get('start', '-')}` -> `{vw.get('end', '-')}`",
        f"- **Elapsed**: `{elapsed_ms:.2f} ms`",
        "",
        "| Dimension | Virtual Day | Status | Score | Key Observation |",
        "|---|---|---|---|---|",
    ]

    for dim_key, entry in dimensions.items():
        if not isinstance(entry, Mapping):
            continue
        status_label = "PASS" if entry.get("passed") else "FAIL"
        dim_score = float(entry.get("score", 0.0))
        day_label = str(entry.get("virtual_day", "-"))
        details = entry.get("details") if isinstance(entry.get("details"), Mapping) else {}
        observations = []
        for key, value in details.items():
            rendered = str(value)
            if result.get("suite_id") in ("v2", "all") and isinstance(value, (dict, list)) and len(rendered) > 160:
                rendered = rendered[:157] + "..."
            observations.append(f"{key}={rendered}")
        summary = ", ".join(observations)
        summary = summary.replace("\\", "\\\\").replace("|", "\\|")
        summary = summary.replace("\r\n", "<br>").replace("\r", "<br>").replace("\n", "<br>")
        lines.append(
            f"| `{dim_key}` | {day_label} | **{status_label}** | {dim_score:.1f} | {summary} |"
        )

    lines.append("")
    return "\n".join(lines)


class PMBenchPlugin:
    """Official built-in plugin registering the ``bench`` CLI command."""

    name: str = "pm_bench"

    def register_cli(self, kernel: RasenKernel) -> None:
        kernel.register_cli(
            "bench",
            self._handle_cli,
            help_text="Run PM-Bench virtual-week or adversarial engine scenarios.",
            plugin_name=self.name,
            replace=True,
        )

    def _handle_cli(self, *_args: Any, markdown: bool = False, suite: str = "v1", **_kwargs: Any) -> Any:
        result = run_pm_bench(suite=suite)
        if markdown:
            return render_markdown_report(result)
        return result


def create_plugin() -> PMBenchPlugin:
    """Factory returning a fresh ``PMBenchPlugin`` instance."""
    return PMBenchPlugin()


__all__ = [
    "BENCHMARK_DIMENSIONS",
    "V2_BENCHMARK_DIMENSIONS",
    "PMBenchPlugin",
    "RasenBenchHarness",
    "create_plugin",
    "render_markdown_report",
    "run_pm_bench",
]
