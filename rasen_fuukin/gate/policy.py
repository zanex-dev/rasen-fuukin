"""VoI net-value gate, sliding attention budget, MGR deduplication, and self-calibration."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import math
from pathlib import Path
import sqlite3
from types import MappingProxyType
from typing import Any, Mapping, Protocol, runtime_checkable

from rasen_fuukin.core.contracts import (
    GateDecision,
    LOCKED_DOMAINS,
    StagedBriefing,
    TypedIntention,
)
from rasen_fuukin.cylinder.matcher import sparse_similarity, tokenize_mixed

USER_STATES: tuple[str, ...] = ("idle", "normal", "deep_flow", "dnd")
USER_STATE_COSTS: Mapping[str, float] = MappingProxyType(
    {
        "idle": 0.10,
        "normal": 0.25,
        "deep_flow": 0.55,
        "dnd": 9.99,
    }
)

FEEDBACK_KINDS: tuple[str, ...] = ("accepted", "ignored", "dismissed")
FEEDBACK_DELTAS: Mapping[str, float] = MappingProxyType(
    {
        "accepted": -0.04,
        "ignored": 0.05,
        "dismissed": 0.10,
    }
)

MIN_THRESHOLD: float = 0.10
MAX_THRESHOLD: float = 0.90
DEFAULT_THRESHOLD: float = 0.30
DEFAULT_MAX_DAILY_BUDGET: int = 5
DEFAULT_BUDGET_WINDOW_HOURS: float = 24.0
DEFAULT_WHISPER_VOI_FLOOR: float = 0.20
DEFAULT_BREAK_SEAL_URGENCY_FLOOR: float = 0.50

_DOMAIN_SET: frozenset[str] = frozenset(LOCKED_DOMAINS)
_USER_STATE_SET: frozenset[str] = frozenset(USER_STATES)
_RESOLVED_STATUSES: frozenset[str] = frozenset(
    {
        "resolved",
        "done",
        "completed",
        "closed",
        "cancelled",
        "canceled",
        "superseded",
        "archived",
    }
)
_CARD_TEXT_FIELDS: tuple[str, ...] = (
    "title",
    "summary",
    "content",
    "body",
    "text",
    "note",
    "notes",
    "evidence",
    "evidence_note",
    "outcome",
    "resolution",
    "status",
    "state",
    "tags",
)


def _parse_iso_to_epoch(iso_str: str, field_name: str = "now_iso") -> float:
    if not isinstance(iso_str, str) or not iso_str.strip():
        raise ValueError(f"{field_name} must be a non-empty ISO-8601 timestamp string")
    normalized = iso_str.strip()
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp for {field_name}: {iso_str!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _clamp_threshold(value: float) -> float:
    clamped = max(MIN_THRESHOLD, min(MAX_THRESHOLD, value))
    return round(clamped, 6)


def _validate_domain(domain: str) -> str:
    if not isinstance(domain, str) or domain not in _DOMAIN_SET:
        choices = ", ".join(LOCKED_DOMAINS)
        raise ValueError(f"Invalid domain {domain!r}; expected one of: {choices}")
    return domain


def _validate_user_state(user_state: str) -> str:
    if not isinstance(user_state, str) or user_state not in _USER_STATE_SET:
        choices = ", ".join(USER_STATES)
        raise ValueError(f"Invalid user_state {user_state!r}; expected one of: {choices}")
    return user_state


def _validate_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{field_name} must be a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{field_name} must be finite")
    if min_value is not None and result < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}")
    if max_value is not None and result > max_value:
        raise ValueError(f"{field_name} must be <= {max_value}")
    return result


@runtime_checkable
class CardBridgeProtocol(Protocol):
    """Protocol for memory-card backends used by MGR deduplication."""

    def recall_cards(
        self,
        query: str,
        *,
        domain: str | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]: ...

    def list_foresight_cards(
        self,
        *,
        now_iso: str | None = None,
    ) -> list[dict[str, Any]]: ...


@dataclass(frozen=True, slots=True)
class ReviewResult:
    """Outcome of Memory-Guided Review (MGR) card deduplication."""

    should_cancel: bool
    reason: str
    matched_card_id: str | None = None
    matched_cue: str | None = None


class MemoryGuidedReviewer:
    """Memory-Guided Reviewer (MGR) that checks recalled cards for resolution or cancel cues."""

    def __init__(
        self,
        card_bridge: CardBridgeProtocol | None = None,
        *,
        top_k: int = 5,
    ) -> None:
        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k <= 0:
            raise ValueError("top_k must be a positive integer")
        self._card_bridge = card_bridge
        self._top_k = top_k

    @property
    def card_bridge(self) -> CardBridgeProtocol | None:
        return self._card_bridge

    @staticmethod
    def _build_query(intent: TypedIntention, briefing: StagedBriefing) -> str:
        parts: list[str] = [intent.title, intent.scope]
        if intent.tags:
            parts.extend(intent.tags)
        if intent.cancel_cues:
            parts.extend(intent.cancel_cues)
        if briefing.delta_summary.strip():
            parts.append(briefing.delta_summary.strip())
        return " ".join(part for part in parts if part)

    @staticmethod
    def _extract_card_id(card: Mapping[str, Any]) -> str | None:
        for key in ("card_id", "id", "memory_id"):
            value = card.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None

    @staticmethod
    def _extract_searchable_text(card: Mapping[str, Any]) -> str:
        fragments: list[str] = []
        for field in _CARD_TEXT_FIELDS:
            value = card.get(field)
            if isinstance(value, str) and value.strip():
                fragments.append(value.strip())
            elif isinstance(value, (list, tuple, set)):
                for item in value:
                    if isinstance(item, str) and item.strip():
                        fragments.append(item.strip())
        return " ".join(fragments).lower()

    @staticmethod
    def _is_card_relevant(card: Mapping[str, Any], intent: TypedIntention) -> bool:
        card_text = MemoryGuidedReviewer._extract_searchable_text(card)
        intent_text = f"{intent.title} {intent.scope}".strip()
        if intent_text and card_text and sparse_similarity(intent_text, card_text) > 0.0:
            return True

        intent_tags = {
            tag.strip().lower()
            for tag in intent.tags
            if isinstance(tag, str) and tag.strip()
        } - _RESOLVED_STATUSES
        if not intent_tags:
            return False

        raw_card_tags = card.get("tags")
        if isinstance(raw_card_tags, (list, tuple, set)):
            card_tags = {
                tag.strip().lower()
                for tag in raw_card_tags
                if isinstance(tag, str) and tag.strip()
            } - _RESOLVED_STATUSES
            if intent_tags & card_tags:
                return True

        if card_text:
            intent_tag_tokens = set(tokenize_mixed(" ".join(sorted(intent_tags)))) - _RESOLVED_STATUSES
            card_tokens = set(tokenize_mixed(card_text)) - _RESOLVED_STATUSES
            if intent_tag_tokens & card_tokens:
                return True

        return False

    @staticmethod
    def _is_card_resolved(card: Mapping[str, Any], intent: TypedIntention) -> bool:
        card_intent_id = card.get("intent_id")
        explicitly_bound = False
        if isinstance(card_intent_id, str) and card_intent_id.strip():
            if card_intent_id.strip() != intent.intent_id:
                return False
            explicitly_bound = True

        card_id = MemoryGuidedReviewer._extract_card_id(card)
        source_card_id = getattr(intent, "source_card_id", None)
        if (
            isinstance(source_card_id, str)
            and source_card_id.strip()
            and card_id is not None
            and card_id == source_card_id.strip()
        ):
            explicitly_bound = True

        resolved_flag = False
        if card.get("resolved") is True or card.get("is_resolved") is True:
            resolved_flag = True
        else:
            for key in ("status", "state"):
                raw_status = card.get(key)
                if isinstance(raw_status, str) and raw_status.strip().lower() in _RESOLVED_STATUSES:
                    resolved_flag = True
                    break

        if not resolved_flag:
            resolution = card.get("resolution")
            if resolution is True or (isinstance(resolution, str) and bool(resolution.strip())):
                resolved_flag = True

        if not resolved_flag:
            tags = card.get("tags")
            if isinstance(tags, (list, tuple, set)):
                lowered_tags = {t.strip().lower() for t in tags if isinstance(t, str)}
                if lowered_tags & _RESOLVED_STATUSES:
                    resolved_flag = True

        if not resolved_flag:
            return False

        if explicitly_bound:
            return True

        return MemoryGuidedReviewer._is_card_relevant(card, intent)

    def review(
        self,
        intent: TypedIntention,
        briefing: StagedBriefing,
        *,
        now_iso: str | None = None,
    ) -> ReviewResult:
        del now_iso  # Reserved for temporal filtering extensions.
        if self._card_bridge is None:
            return ReviewResult(should_cancel=False, reason="no_card_bridge")

        query = self._build_query(intent, briefing)
        try:
            cards = self._card_bridge.recall_cards(
                query,
                domain=intent.domain,
                top_k=self._top_k,
            )
        except Exception as exc:  # noqa: BLE001 - isolate bridge failure from gate liveness
            return ReviewResult(
                should_cancel=False,
                reason=f"card_bridge_error:{type(exc).__name__}",
            )

        if not isinstance(cards, list):
            return ReviewResult(should_cancel=False, reason="card_bridge_invalid_response")

        normalized_cues = [
            (cue, cue.strip().lower())
            for cue in intent.cancel_cues
            if isinstance(cue, str) and cue.strip()
        ]

        for card in cards:
            if not isinstance(card, Mapping):
                continue
            card_id = self._extract_card_id(card)

            if self._is_card_resolved(card, intent):
                reason = f"mgr_card_resolved:{card_id}" if card_id else "mgr_card_resolved"
                return ReviewResult(
                    should_cancel=True,
                    reason=reason,
                    matched_card_id=card_id,
                )

            if normalized_cues:
                haystack = self._extract_searchable_text(card)
                for original_cue, lowered_cue in normalized_cues:
                    if lowered_cue in haystack:
                        reason = f"mgr_cancel_cue_matched:{original_cue}"
                        return ReviewResult(
                            should_cancel=True,
                            reason=reason,
                            matched_card_id=card_id,
                            matched_cue=original_cue,
                        )

        return ReviewResult(should_cancel=False, reason="mgr_clear")


class VoICalibrationGate:
    """Four-way VoI gate with sliding attention budget, MGR review, and feedback calibration."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        max_daily_budget: int = DEFAULT_MAX_DAILY_BUDGET,
        default_threshold: float = DEFAULT_THRESHOLD,
        card_bridge: CardBridgeProtocol | None = None,
        budget_window_hours: float = DEFAULT_BUDGET_WINDOW_HOURS,
        hub: "RasenSQLiteHub | None" = None,
    ) -> None:
        if isinstance(max_daily_budget, bool) or not isinstance(max_daily_budget, int) or max_daily_budget < 0:
            raise ValueError("max_daily_budget must be a non-negative integer")
        validated_threshold = _validate_finite_float(
            default_threshold,
            "default_threshold",
            min_value=MIN_THRESHOLD,
            max_value=MAX_THRESHOLD,
        )
        validated_window = _validate_finite_float(
            budget_window_hours,
            "budget_window_hours",
        )
        if validated_window <= 0.0:
            raise ValueError("budget_window_hours must be > 0")

        self._hub = hub
        self._max_daily_budget = max_daily_budget
        self._default_threshold = _clamp_threshold(validated_threshold)
        self._budget_window_seconds = validated_window * 3600.0
        self._reviewer = MemoryGuidedReviewer(card_bridge=card_bridge)
        self._memory_conn: sqlite3.Connection | None = None

        if self._hub is not None:
            self._raw_db_path = str(self._hub.db_path)
            self._is_memory = bool(getattr(self._hub, "is_memory", False))
            self._db_path: Path | None = None if self._is_memory else Path(self._raw_db_path)
        else:
            self._raw_db_path = str(db_path)
            self._is_memory = self._raw_db_path == ":memory:"
            self._db_path = None if self._is_memory else Path(db_path)
            if self._db_path is not None:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
            if self._is_memory:
                self._memory_conn = sqlite3.connect(":memory:")
                self._memory_conn.row_factory = sqlite3.Row

        self._init_schema()

    @property
    def max_daily_budget(self) -> int:
        return self._max_daily_budget

    @property
    def default_threshold(self) -> float:
        return self._default_threshold

    @property
    def reviewer(self) -> MemoryGuidedReviewer:
        return self._reviewer

    def close(self) -> None:
        if self._hub is not None:
            return
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def _connect(self) -> tuple[sqlite3.Connection, bool]:
        if self._is_memory:
            if self._memory_conn is None:
                raise RuntimeError("In-memory VoICalibrationGate database has been closed")
            return self._memory_conn, False
        assert self._db_path is not None
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        return conn, True

    def _acquire(self, *, write: bool = False) -> "_GateConnContext":
        return _GateConnContext(self, write=write)

    def _init_schema(self) -> None:
        with self._acquire(write=True) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS interruption_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    intent_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    user_state TEXT NOT NULL,
                    net_voi REAL NOT NULL,
                    interruption_cost REAL NOT NULL,
                    threshold REAL NOT NULL,
                    cost_units INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    created_ts REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_interruption_log_created_ts
                ON interruption_log (created_ts)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS domain_thresholds (
                    domain TEXT PRIMARY KEY,
                    threshold REAL NOT NULL,
                    accepted_count INTEGER NOT NULL DEFAULT 0,
                    ignored_count INTEGER NOT NULL DEFAULT 0,
                    dismissed_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                )
                """
            )

    def get_threshold(self, domain: str) -> float:
        validated_domain = _validate_domain(domain)
        with self._acquire(write=False) as conn:
            row = conn.execute(
                "SELECT threshold FROM domain_thresholds WHERE domain = ?",
                (validated_domain,),
            ).fetchone()
            if row is None:
                return self._default_threshold
            return _clamp_threshold(float(row["threshold"]))

    def get_all_thresholds(self) -> dict[str, float]:
        thresholds = {domain: self._default_threshold for domain in LOCKED_DOMAINS}
        with self._acquire(write=False) as conn:
            rows = conn.execute("SELECT domain, threshold FROM domain_thresholds").fetchall()
            for row in rows:
                domain = str(row["domain"])
                if domain in _DOMAIN_SET:
                    thresholds[domain] = _clamp_threshold(float(row["threshold"]))
            return thresholds

    def _used_budget_with_conn(self, conn: sqlite3.Connection, now_ts: float) -> int:
        window_start_ts = now_ts - self._budget_window_seconds
        row = conn.execute(
            """
            SELECT COALESCE(SUM(cost_units), 0) AS used
            FROM interruption_log
            WHERE created_ts > ? AND created_ts <= ?
            """,
            (window_start_ts, now_ts),
        ).fetchone()
        return int(row["used"]) if row is not None else 0

    def used_budget(self, now_iso: str) -> int:
        now_ts = _parse_iso_to_epoch(now_iso, "now_iso")
        with self._acquire(write=False) as conn:
            return self._used_budget_with_conn(conn, now_ts)

    def remaining_budget(self, now_iso: str) -> int:
        used = self.used_budget(now_iso)
        return max(0, self._max_daily_budget - used)

    def list_interruptions(self, *, limit: int = 50) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        with self._acquire(write=False) as conn:
            rows = conn.execute(
                """
                SELECT id, intent_id, domain, user_state, net_voi,
                       interruption_cost, threshold, cost_units, created_at, created_ts
                FROM interruption_log
                ORDER BY created_ts DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def record_feedback(
        self,
        domain: str,
        feedback: str,
        *,
        now_iso: str = "",
    ) -> float:
        validated_domain = _validate_domain(domain)
        if not isinstance(feedback, str) or feedback not in FEEDBACK_DELTAS:
            choices = ", ".join(FEEDBACK_KINDS)
            raise ValueError(f"Invalid feedback {feedback!r}; expected one of: {choices}")

        timestamp = now_iso.strip() if isinstance(now_iso, str) and now_iso.strip() else _utc_now_iso()
        if isinstance(now_iso, str) and now_iso.strip():
            _parse_iso_to_epoch(timestamp, "now_iso")

        delta = FEEDBACK_DELTAS[feedback]
        accepted_inc = 1 if feedback == "accepted" else 0
        ignored_inc = 1 if feedback == "ignored" else 0
        dismissed_inc = 1 if feedback == "dismissed" else 0

        with self._acquire(write=True) as conn:
            row = conn.execute(
                """
                SELECT threshold, accepted_count, ignored_count, dismissed_count
                FROM domain_thresholds
                WHERE domain = ?
                """,
                (validated_domain,),
            ).fetchone()
            if row is None:
                current_threshold = self._default_threshold
                accepted_count = accepted_inc
                ignored_count = ignored_inc
                dismissed_count = dismissed_inc
            else:
                current_threshold = float(row["threshold"])
                accepted_count = int(row["accepted_count"]) + accepted_inc
                ignored_count = int(row["ignored_count"]) + ignored_inc
                dismissed_count = int(row["dismissed_count"]) + dismissed_inc

            new_threshold = _clamp_threshold(current_threshold + delta)
            conn.execute(
                """
                INSERT INTO domain_thresholds (
                    domain, threshold, accepted_count, ignored_count, dismissed_count, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    threshold = excluded.threshold,
                    accepted_count = excluded.accepted_count,
                    ignored_count = excluded.ignored_count,
                    dismissed_count = excluded.dismissed_count,
                    updated_at = excluded.updated_at
                """,
                (
                    validated_domain,
                    new_threshold,
                    accepted_count,
                    ignored_count,
                    dismissed_count,
                    timestamp,
                ),
            )
        return new_threshold

    def commit_interruption(
        self,
        intent: TypedIntention,
        decision: GateDecision,
        *,
        now_iso: str,
        user_state: str = "normal",
    ) -> bool:
        """Atomically consume 1 unit of sliding 24h interruption budget.

        Returns True if the interruption was recorded, or False when budget is exhausted.
        """
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        if not isinstance(decision, GateDecision):
            raise TypeError("decision must be a GateDecision instance")
        validated_state = _validate_user_state(user_state)
        now_ts = _parse_iso_to_epoch(now_iso, "now_iso")
        with self._acquire(write=True) as conn:
            used = self._used_budget_with_conn(conn, now_ts)
            remaining = max(0, self._max_daily_budget - used)
            if remaining <= 0:
                return False
            conn.execute(
                """
                INSERT INTO interruption_log (
                    intent_id, domain, user_state, net_voi,
                    interruption_cost, threshold, cost_units, created_at, created_ts
                )
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    intent.intent_id,
                    intent.domain,
                    validated_state,
                    decision.net_voi,
                    decision.interruption_cost,
                    decision.threshold,
                    now_iso,
                    now_ts,
                ),
            )
            return True

    def evaluate(
        self,
        intent: TypedIntention,
        briefing: StagedBriefing,
        *,
        now_iso: str,
        user_state: str = "normal",
        commit_budget: bool = True,
    ) -> GateDecision:
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        if not isinstance(briefing, StagedBriefing):
            raise TypeError("briefing must be a StagedBriefing instance")
        if intent.intent_id != briefing.intent_id:
            raise ValueError(
                f"Mismatched intent_id: intent={intent.intent_id!r}, briefing={briefing.intent_id!r}"
            )

        validated_state = _validate_user_state(user_state)
        now_ts = _parse_iso_to_epoch(now_iso, "now_iso")
        interruption_cost = USER_STATE_COSTS[validated_state]
        threshold = self.get_threshold(intent.domain)
        net_voi = round(briefing.estimated_voi - interruption_cost, 6)

        # (1) Zero delta -> hold silent immediately.
        if not briefing.has_delta:
            return GateDecision(
                outcome="hold_silent",
                net_voi=net_voi,
                interruption_cost=interruption_cost,
                threshold=threshold,
                reason="no_delta_hold_silent",
            )

        # (2) Memory-Guided Review (MGR) card deduplication / cancellation check.
        review = self._reviewer.review(intent, briefing, now_iso=now_iso)
        if review.should_cancel:
            return GateDecision(
                outcome="self_cancel",
                net_voi=net_voi,
                interruption_cost=interruption_cost,
                threshold=threshold,
                reason=review.reason,
            )

        # (3) Break-seal check with atomic budget accounting inside a single DB transaction.
        can_break_seal = (
            net_voi >= threshold
            and intent.urgency >= DEFAULT_BREAK_SEAL_URGENCY_FLOOR
            and validated_state != "dnd"
        )
        budget_exhausted = False
        if can_break_seal:
            with self._acquire(write=commit_budget) as conn:
                used = self._used_budget_with_conn(conn, now_ts)
                remaining = max(0, self._max_daily_budget - used)
                if remaining > 0:
                    if commit_budget:
                        conn.execute(
                            """
                            INSERT INTO interruption_log (
                                intent_id, domain, user_state, net_voi,
                                interruption_cost, threshold, cost_units, created_at, created_ts
                            )
                            VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                            """,
                            (
                                intent.intent_id,
                                intent.domain,
                                validated_state,
                                net_voi,
                                interruption_cost,
                                threshold,
                                now_iso,
                                now_ts,
                            ),
                        )
                    return GateDecision(
                        outcome="break_seal",
                        net_voi=net_voi,
                        interruption_cost=interruption_cost,
                        threshold=threshold,
                        reason="voi_above_threshold_break_seal",
                    )
                budget_exhausted = True

        # (4) Non-intrusive fallback: whisper pool vs hold silent.
        if briefing.estimated_voi >= DEFAULT_WHISPER_VOI_FLOOR:
            if budget_exhausted:
                reason = "budget_exhausted_whisper_pool"
            elif validated_state == "dnd":
                reason = "dnd_suppressed_whisper_pool"
            elif intent.urgency < DEFAULT_BREAK_SEAL_URGENCY_FLOOR:
                reason = "low_urgency_whisper_pool"
            elif validated_state == "deep_flow":
                reason = "deep_flow_suppressed_whisper_pool"
            else:
                reason = "below_threshold_whisper_pool"
            return GateDecision(
                outcome="whisper_pool",
                net_voi=net_voi,
                interruption_cost=interruption_cost,
                threshold=threshold,
                reason=reason,
            )

        if budget_exhausted:
            reason = "budget_exhausted_hold_silent"
        elif validated_state == "dnd":
            reason = "dnd_suppressed_hold_silent"
        elif intent.urgency < DEFAULT_BREAK_SEAL_URGENCY_FLOOR:
            reason = "low_urgency_hold_silent"
        else:
            reason = "low_voi_hold_silent"
        return GateDecision(
            outcome="hold_silent",
            net_voi=net_voi,
            interruption_cost=interruption_cost,
            threshold=threshold,
            reason=reason,
        )


class _GateConnContext:
    def __init__(self, gate: VoICalibrationGate, *, write: bool) -> None:
        self._gate = gate
        self._write = write
        self._hub_cm: Any = None
        self._conn: sqlite3.Connection | None = None
        self._should_close = False

    def __enter__(self) -> sqlite3.Connection:
        if self._gate._hub is not None:
            self._hub_cm = (
                self._gate._hub.transaction()
                if self._write
                else self._gate._hub.locked()
            )
            return self._hub_cm.__enter__()
        conn, should_close = self._gate._connect()
        self._conn = conn
        self._should_close = should_close
        if self._write:
            conn.__enter__()
        return conn

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        if self._hub_cm is not None:
            return self._hub_cm.__exit__(exc_type, exc, tb)
        assert self._conn is not None
        try:
            if self._write:
                return self._conn.__exit__(exc_type, exc, tb)
            return False
        finally:
            if self._should_close:
                self._conn.close()


__all__ = [
    "DEFAULT_BREAK_SEAL_URGENCY_FLOOR",
    "DEFAULT_BUDGET_WINDOW_HOURS",
    "DEFAULT_MAX_DAILY_BUDGET",
    "DEFAULT_THRESHOLD",
    "DEFAULT_WHISPER_VOI_FLOOR",
    "FEEDBACK_DELTAS",
    "FEEDBACK_KINDS",
    "MAX_THRESHOLD",
    "MIN_THRESHOLD",
    "USER_STATES",
    "USER_STATE_COSTS",
    "CardBridgeProtocol",
    "MemoryGuidedReviewer",
    "ReviewResult",
    "VoICalibrationGate",
]
