"""PM-Bench: deterministic virtual-week 6-dimension prospective-memory benchmark plugin."""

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
        card_bridge=card_bridge,
        max_daily_budget=max_daily_budget,
        default_threshold=default_threshold,
        load_plugins=False,
        disable_plugins=True,
    )


class RasenBenchHarness:
    """Deterministic virtual-week 6-dimension adversarial harness for RasenEngine."""

    suite_name: str = "PM-Bench"
    suite_version: str = "1.0"

    def run_all(self) -> dict[str, Any]:
        """Run all six virtual-week dimensions and return a structured benchmark result."""
        started = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="rasen_pm_bench_") as raw_dir:
            tmp_dir = Path(raw_dir)
            dimensions: dict[str, dict[str, Any]] = {
                "cue_wakeup": self._bench_cue_wakeup(tmp_dir),
                "self_cancel_anti_zombie": self._bench_self_cancel_anti_zombie(tmp_dir),
                "deep_flow_whisper_deferral": self._bench_deep_flow_whisper_deferral(tmp_dir),
                "mgr_card_dedup": self._bench_mgr_card_dedup(tmp_dir),
                "budget_exhaustion_guard": self._bench_budget_exhaustion_guard(tmp_dir),
                "feedback_calibration": self._bench_feedback_calibration(tmp_dir),
            }

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        total = len(BENCHMARK_DIMENSIONS)
        passed = sum(1 for key in BENCHMARK_DIMENSIONS if dimensions[key]["passed"])
        score = round((passed / total) * 100.0, 2) if total else 0.0

        return {
            "suite": self.suite_name,
            "version": self.suite_version,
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
    lines: list[str] = [
        f"# {suite} v{version} Virtual-Week Scorecard",
        "",
        f"- **Verdict**: `{verdict}` ({passed}/{total} dimensions passed)",
        f"- **Score**: `{score:.1f} / 100.0`",
        f"- **Virtual Week**: `{vw.get('start', '-')}` -> `{vw.get('end', '-')}`",
        f"- **Elapsed**: `{elapsed_ms:.2f} ms`",
        "",
        "| Dimension | Virtual Day | Status | Score | Key Observation |",
        "|---|---|---|---|---|",
    ]

    for dim_key in BENCHMARK_DIMENSIONS:
        entry = dimensions.get(dim_key)
        if not isinstance(entry, Mapping):
            continue
        status_label = "PASS" if entry.get("passed") else "FAIL"
        dim_score = float(entry.get("score", 0.0))
        day_label = str(entry.get("virtual_day", "-"))
        details = entry.get("details") if isinstance(entry.get("details"), Mapping) else {}
        summary = ", ".join(f"{k}={v}" for k, v in details.items())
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
            help_text="Run the deterministic 6-dimension PM-Bench virtual-week harness.",
            plugin_name=self.name,
            replace=True,
        )

    def _handle_cli(self, *_args: Any, markdown: bool = False, **_kwargs: Any) -> Any:
        result = RasenBenchHarness().run_all()
        if markdown:
            return render_markdown_report(result)
        return result


def create_plugin() -> PMBenchPlugin:
    """Factory returning a fresh ``PMBenchPlugin`` instance."""
    return PMBenchPlugin()


__all__ = [
    "BENCHMARK_DIMENSIONS",
    "PMBenchPlugin",
    "RasenBenchHarness",
    "create_plugin",
    "render_markdown_report",
]
