"""Deterministic SQLite WAL intention cylinder state machine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
import hashlib
import json
import logging
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterable, Mapping, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from rasen_fuukin.core.contracts import (
    INTENTION_STATUSES,
    TriggerPin,
    TypedIntention,
)
from rasen_fuukin.cylinder.matcher import (
    pack_f32_vector,
    prospective_score,
    sparse_similarity,
    tokenize_mixed,
    unpack_f32_cosine,
)
from rasen_fuukin.storage import RasenSQLiteHub

logger = logging.getLogger(__name__)

_ACTIVE_PIN_STATUSES: tuple[str, ...] = ("formed", "watching")
_CANCELLABLE_STATUSES: tuple[str, ...] = ("formed", "watching", "staged")
_TERMINAL_STATUSES: frozenset[str] = frozenset(("enacted", "self_cancelled", "expired"))
TERMINAL_STATUSES: frozenset[str] = _TERMINAL_STATUSES
_STATUS_SET: frozenset[str] = frozenset(INTENTION_STATUSES)
_WHITESPACE_RE = re.compile(r"\s+")
_TIME_WINDOW_TS_KEYS: tuple[str, ...] = ("at", "start", "after", "due_at", "end", "before")
_EVENT_CUE_MATCH_MODES: frozenset[str] = frozenset(("exact", "prefix", "contains", "substring"))
_STATE_DELTA_OPS: frozenset[str] = frozenset(
    ("equals", "eq", "not_equals", "ne", "gt", "gte", "lt", "lte", "contains", "changed")
)

_SCHEMA_SQL = """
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
    embedding_dim INTEGER NOT NULL DEFAULT 0,
    fire_count INTEGER NOT NULL DEFAULT 0,
    last_fired_at TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_intentions_status ON intentions(status);
CREATE INDEX IF NOT EXISTS idx_intentions_domain_status ON intentions(domain, status);
CREATE INDEX IF NOT EXISTS idx_intentions_pin_kind_status ON intentions(pin_kind, status);
CREATE INDEX IF NOT EXISTS idx_intentions_last_fired_at ON intentions(last_fired_at);
CREATE INDEX IF NOT EXISTS idx_intentions_status_fire_count ON intentions(status, fire_count);

CREATE VIRTUAL TABLE IF NOT EXISTS cylinder_fts USING fts5(
    intent_id UNINDEXED,
    domain UNINDEXED,
    title_tokens,
    scope_tokens,
    tags_tokens,
    cancel_tokens,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS probe_snapshots (
    probe_key TEXT PRIMARY KEY,
    intent_id TEXT NOT NULL,
    target TEXT NOT NULL,
    value_json TEXT NOT NULL,
    value_digest TEXT NOT NULL,
    observed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transition_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    intent_id TEXT NOT NULL,
    from_status TEXT NOT NULL,
    to_status TEXT NOT NULL,
    reason TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    transitioned_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_transition_log_intent ON transition_log(intent_id, log_id);
"""


def _parse_iso(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("ISO timestamp must be a non-empty string")
    dt = datetime.fromisoformat(value.strip())
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_iso_preserve_tz(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("ISO timestamp must be a non-empty string")
    dt = datetime.fromisoformat(value.strip())
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


_OFFSET_TZ_RE = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


def _parse_cron_tz(tz_value: Any) -> str | timezone | ZoneInfo:
    if not isinstance(tz_value, str) or not tz_value.strip():
        raise ValueError(f"Invalid cron timezone: {tz_value!r}")
    tz_str = tz_value.strip()
    lower = tz_str.lower()
    if lower == "local":
        return "local"
    if lower in ("utc", "z"):
        return UTC
    offset_match = _OFFSET_TZ_RE.match(tz_str)
    if offset_match:
        sign = 1 if offset_match.group(1) == "+" else -1
        hours = int(offset_match.group(2))
        minutes = int(offset_match.group(3))
        if hours > 23 or minutes > 59:
            raise ValueError(f"Invalid cron timezone offset: {tz_value!r}")
        return timezone(timedelta(hours=sign * hours, minutes=sign * minutes))
    try:
        return ZoneInfo(tz_str)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"Invalid cron timezone: {tz_value!r}") from exc


def _resolve_cron_dt(base_dt: datetime, pred: Mapping[str, Any]) -> datetime:
    tz_raw = pred.get("tz", pred.get("timezone"))
    if tz_raw is None or (isinstance(tz_raw, str) and not tz_raw.strip()):
        return base_dt
    parsed_tz = _parse_cron_tz(tz_raw)
    if parsed_tz == "local":
        return base_dt.astimezone()
    return base_dt.astimezone(parsed_tz)


def _parse_cron_field(
    field: str,
    min_val: int,
    max_val: int,
    *,
    allow_seven_as_zero: bool = False,
) -> frozenset[int]:
    if not field:
        raise ValueError("Empty cron field")
    hi_limit = 7 if allow_seven_as_zero else max_val
    values: set[int] = set()
    for part in field.split(","):
        if not part:
            raise ValueError(f"Empty cron segment in field {field!r}")
        if "/" in part:
            pieces = part.split("/")
            if len(pieces) != 2 or not pieces[1].isdigit():
                raise ValueError(f"Invalid cron step in field {field!r}")
            base = pieces[0]
            step = int(pieces[1])
            if step <= 0:
                raise ValueError(f"Cron step must be positive in field {field!r}")
        else:
            base = part
            step = 1

        if base == "*":
            start, end = min_val, max_val
        elif "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise ValueError(f"Invalid cron range in field {field!r}")
            start, end = int(bounds[0]), int(bounds[1])
            if start < min_val or end > hi_limit or start > end:
                raise ValueError(f"Cron range out of bounds in field {field!r}")
        else:
            if not base.isdigit():
                raise ValueError(f"Invalid cron token in field {field!r}")
            num = int(base)
            if num < min_val or num > hi_limit:
                raise ValueError(f"Cron value out of bounds in field {field!r}")
            start = num
            end = max_val if "/" in part else num

        for val in range(start, end + 1, step):
            values.add(0 if (allow_seven_as_zero and val == 7) else val)

    if not values:
        raise ValueError(f"Cron field {field!r} resolved to empty set")
    return frozenset(values)


def _parse_cron_expr(
    expr: str,
) -> tuple[frozenset[int], frozenset[int], frozenset[int], frozenset[int], frozenset[int], bool, bool]:
    if not isinstance(expr, str) or not expr.strip():
        raise ValueError("Cron expression must be a non-empty string")
    fields = expr.strip().split()
    if len(fields) != 5:
        raise ValueError(f"Cron expression must have exactly 5 fields: {expr!r}")
    minutes = _parse_cron_field(fields[0], 0, 59)
    hours = _parse_cron_field(fields[1], 0, 23)
    doms = _parse_cron_field(fields[2], 1, 31)
    months = _parse_cron_field(fields[3], 1, 12)
    dows = _parse_cron_field(fields[4], 0, 6, allow_seven_as_zero=True)
    return minutes, hours, doms, months, dows, fields[2] == "*", fields[4] == "*"


def _cron_matches(expr: str, dt_local: datetime) -> bool:
    """Match a 5-field cron expression against dt_local at minute granularity."""
    minutes, hours, doms, months, dows, dom_wild, dow_wild = _parse_cron_expr(expr)
    if dt_local.minute not in minutes or dt_local.hour not in hours or dt_local.month not in months:
        return False
    cron_dow = (dt_local.weekday() + 1) % 7
    dom_ok = dt_local.day in doms
    dow_ok = cron_dow in dows
    if not dom_wild and not dow_wild:
        return dom_ok or dow_ok
    return dom_ok and dow_ok


def validate_pin(pin: TriggerPin) -> None:
    """Pre-validate TriggerPin timestamps and predicate mode/operator whitelists."""
    if not isinstance(pin, TriggerPin):
        raise TypeError("pin must be a TriggerPin instance")
    if pin.not_before is not None:
        _parse_iso(pin.not_before)
    if pin.expires_at is not None:
        _parse_iso(pin.expires_at)

    pred = pin.predicate
    if not isinstance(pred, Mapping):
        raise ValueError("pin.predicate must be a mapping")

    if pin.kind == "time_window":
        for key in _TIME_WINDOW_TS_KEYS:
            if key in pred and pred[key] is not None:
                _parse_iso(pred[key])
        if "cron" in pred and pred["cron"] is not None:
            _parse_cron_expr(pred["cron"])
        for tz_key in ("tz", "timezone"):
            if tz_key in pred and pred[tz_key] is not None and not (
                isinstance(pred[tz_key], str) and not pred[tz_key].strip()
            ):
                _parse_cron_tz(pred[tz_key])
    elif pin.kind == "event_cue":
        for key in ("match", "mode"):
            if key in pred and pred[key] is not None:
                raw_mode = pred[key]
                if not isinstance(raw_mode, str):
                    raise ValueError(f"Unsupported event_cue {key} mode: {raw_mode!r}")
                mode = raw_mode.strip().lower()
                if mode not in _EVENT_CUE_MATCH_MODES:
                    raise ValueError(f"Unsupported event_cue match mode: {mode!r}")
        for key in ("all_of", "any_of", "keywords"):
            if key in pred and pred[key] is not None:
                val = pred[key]
                if isinstance(val, (str, bytes)) or not isinstance(val, Iterable):
                    raise ValueError(f"event_cue {key!r} must be an iterable of phrases")
    elif pin.kind == "state_delta":
        if "op" in pred and pred["op"] is not None:
            raw_op = pred["op"]
            if not isinstance(raw_op, str):
                raise ValueError(f"Unsupported state_delta operator: {raw_op!r}")
            op = raw_op.strip().lower()
            if op not in _STATE_DELTA_OPS:
                raise ValueError(f"Unsupported state_delta operator: {op!r}")


def _try_parse_iso(value: str) -> datetime | None:
    try:
        return _parse_iso(value)
    except ValueError:
        return None


def _normalize_phrase(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text.strip()).lower()


def _canonical_json_and_digest(value: Any) -> tuple[str, str]:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    return encoded, digest


def _is_strict_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def _strict_equals(left: Any, right: Any) -> bool:
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    return left == right


def _tokens_str(text: str) -> str:
    return " ".join(tokenize_mixed(text))


class IntentionCylinder:
    """SQLite WAL state machine for prospective intentions and deterministic trigger evaluation."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        hub: RasenSQLiteHub | None = None,
        auto_migrate: bool = False,
        owns_hub: bool | None = None,
    ) -> None:
        if hub is not None:
            self._hub: RasenSQLiteHub = hub
            self._owns_hub: bool = bool(owns_hub) if owns_hub is not None else False
            self._is_memory = hub.is_memory
            self._db_path: Path | str = hub.db_path
        else:
            self._hub = RasenSQLiteHub(db_path, auto_migrate=auto_migrate)
            self._owns_hub = True if owns_hub is None else bool(owns_hub)
            self._is_memory = self._hub.is_memory
            self._db_path = self._hub.db_path

        self._conn = self._hub.connection
        with self._hub.transaction() as conn:
            stmt = ""
            for line in _SCHEMA_SQL.splitlines():
                stmt += line + "\n"
                if sqlite3.complete_statement(stmt):
                    conn.execute(stmt)
                    stmt = ""
            if stmt.strip():
                conn.execute(stmt)

    @property
    def hub(self) -> RasenSQLiteHub:
        return self._hub

    def close(self) -> None:
        if getattr(self, "_owns_hub", False) and getattr(self, "_hub", None) is not None:
            self._hub.checkpoint_and_close()
        self._conn = None  # type: ignore[assignment]

    def __enter__(self) -> IntentionCylinder:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _row_to_intention(self, row: sqlite3.Row) -> TypedIntention:
        pin = TriggerPin(
            kind=row["pin_kind"],
            target=row["pin_target"],
            predicate=json.loads(row["pin_predicate_json"]),
            not_before=row["pin_not_before"],
            expires_at=row["pin_expires_at"],
        )
        return TypedIntention(
            intent_id=row["intent_id"],
            domain=row["domain"],
            title=row["title"],
            scope=row["scope"],
            pin=pin,
            cancel_cues=tuple(json.loads(row["cancel_cues_json"])),
            tags=tuple(json.loads(row["tags_json"])),
            salience=float(row["salience"]),
            urgency=float(row["urgency"]),
            status=row["status"],
            source_card_id=row["source_card_id"],
            evidence_note=row["evidence_note"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _log_transition(
        self,
        intent_id: str,
        from_status: str,
        to_status: str,
        reason: str,
        transitioned_at: str,
        detail: Mapping[str, Any] | None = None,
    ) -> None:
        detail_json = json.dumps(dict(detail or {}), ensure_ascii=False, sort_keys=True)
        self._conn.execute(
            """
            INSERT INTO transition_log (
                intent_id, from_status, to_status, reason, detail_json, transitioned_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (intent_id, from_status, to_status, reason, detail_json, transitioned_at),
        )

    def _sync_fts(self, intent: TypedIntention) -> None:
        self._conn.execute("DELETE FROM cylinder_fts WHERE intent_id = ?", (intent.intent_id,))
        self._conn.execute(
            """
            INSERT INTO cylinder_fts (
                intent_id, domain, title_tokens, scope_tokens, tags_tokens, cancel_tokens
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                intent.intent_id,
                intent.domain,
                _tokens_str(intent.title),
                _tokens_str(intent.scope),
                _tokens_str(" ".join(intent.tags)),
                _tokens_str(" ".join(intent.cancel_cues)),
            ),
        )

    @staticmethod
    def validate_pin(pin: TriggerPin) -> None:
        validate_pin(pin)

    def upsert(
        self,
        intent: TypedIntention,
        embedding: Sequence[float] | None = None,
        allow_reopen: bool = False,
    ) -> TypedIntention:
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")

        pin_predicate_json = json.dumps(intent.pin.predicate, ensure_ascii=False, sort_keys=True)
        cancel_cues_json = json.dumps(list(intent.cancel_cues), ensure_ascii=False)
        tags_json = json.dumps(list(intent.tags), ensure_ascii=False)

        with self._hub.transaction():
            existing = self._conn.execute(
                "SELECT status, embedding_blob, embedding_dim FROM intentions WHERE intent_id = ?",
                (intent.intent_id,),
            ).fetchone()

            if (
                existing is not None
                and existing["status"] in _TERMINAL_STATUSES
                and not allow_reopen
            ):
                stored = self.get(intent.intent_id)
                assert stored is not None
                return stored

            if embedding is not None:
                blob = pack_f32_vector(embedding)
                embedding_blob: bytes | None = blob if blob else None
                embedding_dim = len(blob) // 4
            elif existing is not None:
                embedding_blob = existing["embedding_blob"]
                embedding_dim = int(existing["embedding_dim"])
            else:
                embedding_blob = None
                embedding_dim = 0

            self._conn.execute(
                """
                INSERT INTO intentions (
                    intent_id, domain, title, scope,
                    pin_kind, pin_target, pin_predicate_json, pin_not_before, pin_expires_at,
                    cancel_cues_json, tags_json, salience, urgency, status,
                    source_card_id, evidence_note, created_at, updated_at,
                    embedding_blob, embedding_dim
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(intent_id) DO UPDATE SET
                    domain = excluded.domain,
                    title = excluded.title,
                    scope = excluded.scope,
                    pin_kind = excluded.pin_kind,
                    pin_target = excluded.pin_target,
                    pin_predicate_json = excluded.pin_predicate_json,
                    pin_not_before = excluded.pin_not_before,
                    pin_expires_at = excluded.pin_expires_at,
                    cancel_cues_json = excluded.cancel_cues_json,
                    tags_json = excluded.tags_json,
                    salience = excluded.salience,
                    urgency = excluded.urgency,
                    status = excluded.status,
                    source_card_id = excluded.source_card_id,
                    evidence_note = excluded.evidence_note,
                    created_at = excluded.created_at,
                    updated_at = excluded.updated_at,
                    embedding_blob = excluded.embedding_blob,
                    embedding_dim = excluded.embedding_dim
                """,
                (
                    intent.intent_id,
                    intent.domain,
                    intent.title,
                    intent.scope,
                    intent.pin.kind,
                    intent.pin.target,
                    pin_predicate_json,
                    intent.pin.not_before,
                    intent.pin.expires_at,
                    cancel_cues_json,
                    tags_json,
                    intent.salience,
                    intent.urgency,
                    intent.status,
                    intent.source_card_id,
                    intent.evidence_note,
                    intent.created_at,
                    intent.updated_at,
                    embedding_blob,
                    embedding_dim,
                ),
            )
            self._sync_fts(intent)
            ts = intent.updated_at or intent.created_at
            if existing is None:
                self._log_transition(
                    intent.intent_id,
                    "",
                    intent.status,
                    "created",
                    ts,
                )
            elif existing["status"] != intent.status:
                self._log_transition(
                    intent.intent_id,
                    existing["status"],
                    intent.status,
                    "upsert_status_change",
                    ts,
                )

        stored = self.get(intent.intent_id)
        assert stored is not None
        return stored

    def get(self, intent_id: str) -> TypedIntention | None:
        with self._hub.locked():
            row = self._conn.execute(
                "SELECT * FROM intentions WHERE intent_id = ?",
                (intent_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_intention(row)

    def get_fire_stats(self, intent_id: str) -> dict[str, Any]:
        """Return ``fire_count`` and ``last_fired_at`` metadata for an intention."""
        with self._hub.locked():
            row = self._conn.execute(
                "SELECT fire_count, last_fired_at FROM intentions WHERE intent_id = ?",
                (intent_id,),
            ).fetchone()
        if row is None:
            return {"fire_count": 0, "last_fired_at": ""}
        return {
            "fire_count": int(row["fire_count"] or 0),
            "last_fired_at": str(row["last_fired_at"] or ""),
        }

    def list_intentions(
        self,
        *,
        status: str | Sequence[str] | None = None,
        domain: str | None = None,
        skip_corrupted: bool = False,
    ) -> list[TypedIntention]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            if isinstance(status, str):
                clauses.append("status = ?")
                params.append(status)
            else:
                statuses = list(status)
                if not statuses:
                    return []
                placeholders = ",".join("?" for _ in statuses)
                clauses.append(f"status IN ({placeholders})")
                params.extend(statuses)
        if domain is not None:
            clauses.append("domain = ?")
            params.append(domain)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._hub.locked():
            rows = self._conn.execute(
                f"SELECT * FROM intentions {where} ORDER BY urgency DESC, salience DESC, created_at ASC, intent_id ASC",
                params,
            ).fetchall()
        intentions: list[TypedIntention] = []
        for row in rows:
            try:
                intentions.append(self._row_to_intention(row))
            except (ValueError, TypeError, KeyError) as exc:
                if not skip_corrupted:
                    raise
                logger.warning("Skipping corrupted intention %s: %s", row["intent_id"], exc)
        return intentions

    def get_transitions(self, intent_id: str) -> list[dict[str, Any]]:
        with self._hub.locked():
            rows = self._conn.execute(
                "SELECT * FROM transition_log WHERE intent_id = ? ORDER BY log_id ASC",
                (intent_id,),
            ).fetchall()
        return [
            {
                "log_id": int(row["log_id"]),
                "intent_id": row["intent_id"],
                "from_status": row["from_status"],
                "to_status": row["to_status"],
                "reason": row["reason"],
                "detail": json.loads(row["detail_json"]),
                "transitioned_at": row["transitioned_at"],
            }
            for row in rows
        ]

    def record_probe_snapshot(
        self,
        target: str,
        value: Any,
        observed_at: str,
        *,
        intent_id: str = "",
    ) -> None:
        if not isinstance(target, str) or not target.strip():
            raise ValueError("target must be a non-empty string")
        _parse_iso(observed_at)
        value_json, value_digest = _canonical_json_and_digest(value)
        probe_key = f"{intent_id}::{target}" if intent_id else target
        with self._hub.transaction():
            self._conn.execute(
                """
                INSERT INTO probe_snapshots (
                    probe_key, intent_id, target, value_json, value_digest, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(probe_key) DO UPDATE SET
                    value_json = excluded.value_json,
                    value_digest = excluded.value_digest,
                    observed_at = excluded.observed_at
                """,
                (probe_key, intent_id, target, value_json, value_digest, observed_at),
            )

    def transition(
        self,
        intent_id: str,
        to_status: str,
        reason: str,
        now_iso: str,
        *,
        evidence_note: str | None = None,
        detail: Mapping[str, Any] | None = None,
    ) -> TypedIntention:
        if to_status not in _STATUS_SET:
            raise ValueError(f"Invalid target status: {to_status!r}")
        _parse_iso(now_iso)
        if to_status == "enacted":
            if evidence_note is None or not isinstance(evidence_note, str) or not evidence_note.strip():
                raise ValueError("evidence_note must be a non-empty string when marking enacted")

        with self._hub.transaction():
            row = self._conn.execute(
                "SELECT * FROM intentions WHERE intent_id = ?",
                (intent_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown intent_id: {intent_id}")

            old_status = row["status"]
            if old_status in _TERMINAL_STATUSES:
                raise ValueError(f"Cannot transition terminal intention {intent_id} ({old_status}) -> {to_status}")

            new_evidence = row["evidence_note"] if evidence_note is None else evidence_note.strip()
            if to_status == "staged":
                self._conn.execute(
                    """
                    UPDATE intentions
                    SET status = ?, evidence_note = ?, updated_at = ?,
                        fire_count = fire_count + 1, last_fired_at = ?
                    WHERE intent_id = ?
                    """,
                    (to_status, new_evidence, now_iso, now_iso, intent_id),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE intentions
                    SET status = ?, evidence_note = ?, updated_at = ?
                    WHERE intent_id = ?
                    """,
                    (to_status, new_evidence, now_iso, intent_id),
                )
            self._log_transition(
                intent_id,
                old_status,
                to_status,
                reason,
                now_iso,
                detail=detail,
            )

        updated = self.get(intent_id)
        assert updated is not None
        return updated

    def _eval_time_window(
        self,
        pin: TriggerPin,
        now_dt: datetime,
        *,
        cron_dt: datetime | None = None,
    ) -> bool:
        pred = pin.predicate
        start_raw = pred.get("start") or pred.get("after") or pred.get("at") or pred.get("due_at")
        end_raw = pred.get("end") or pred.get("before")

        has_bound = False
        if start_raw is not None:
            has_bound = True
            if now_dt < _parse_iso(str(start_raw)):
                return False
        if end_raw is not None:
            has_bound = True
            if now_dt > _parse_iso(str(end_raw)):
                return False

        cron_raw = pred.get("cron")
        if cron_raw is not None:
            eval_dt = _resolve_cron_dt(cron_dt if cron_dt is not None else now_dt, pred)
            if not _cron_matches(cron_raw, eval_dt):
                return False
            if not has_bound:
                if pin.not_before is not None and now_dt < _parse_iso(pin.not_before):
                    return False
                return True

        if has_bound:
            return True

        if pin.not_before is not None:
            return now_dt >= _parse_iso(pin.not_before)

        target_dt = _try_parse_iso(pin.target)
        if target_dt is not None:
            return now_dt >= target_dt
        return False

    def _eval_event_cue(self, pin: TriggerPin, events: Sequence[str]) -> bool:
        if not events:
            return False
        normalized_events = [_normalize_phrase(e) for e in events if isinstance(e, str) and e.strip()]
        if not normalized_events:
            return False
        event_set = set(normalized_events)

        pred = pin.predicate
        if "all_of" in pred:
            required = [_normalize_phrase(str(item)) for item in pred["all_of"]]
            return bool(required) and all(req in event_set for req in required)

        if "any_of" in pred or "keywords" in pred:
            raw_items = pred.get("any_of", pred.get("keywords", ()))
            needles = [_normalize_phrase(str(item)) for item in raw_items if str(item).strip()]
            mode = str(pred.get("match", pred.get("mode", "contains"))).lower()
            if mode == "exact":
                return any(needle in event_set for needle in needles)
            return any(needle in ev for needle in needles for ev in normalized_events)

        target_norm = _normalize_phrase(str(pred.get("event", pin.target)))
        mode = str(pred.get("match", pred.get("mode", "exact"))).lower()
        if mode == "exact":
            return target_norm in event_set
        if mode == "prefix":
            return any(ev.startswith(target_norm) for ev in normalized_events)
        if mode in ("contains", "substring"):
            return any(target_norm in ev for ev in normalized_events)
        raise ValueError(f"Unsupported event_cue match mode: {mode!r}")

    def _eval_state_delta(
        self,
        intent_id: str,
        pin: TriggerPin,
        state_map: Mapping[str, Any] | None,
        now_iso: str,
    ) -> bool:
        if state_map is None or pin.target not in state_map:
            return False

        current_val = state_map[pin.target]
        value_json, current_digest = _canonical_json_and_digest(current_val)
        scoped_key = f"{intent_id}::{pin.target}"

        prev_row = self._conn.execute(
            "SELECT value_digest FROM probe_snapshots WHERE probe_key = ?",
            (scoped_key,),
        ).fetchone()
        if prev_row is None:
            prev_row = self._conn.execute(
                "SELECT value_digest FROM probe_snapshots WHERE probe_key = ?",
                (pin.target,),
            ).fetchone()
        prev_digest: str | None = prev_row["value_digest"] if prev_row is not None else None

        pred = pin.predicate
        checks: list[bool] = []

        if "op" in pred:
            op = str(pred["op"]).lower()
            expected = pred.get("value", pred.get("threshold"))
            checks.append(self._eval_state_op(op, current_val, expected, current_digest, prev_digest, pred))
        else:
            has_explicit_cond = False
            for key in ("equals", "eq", "not_equals", "ne", "gt", "gte", "lt", "lte", "contains"):
                if key in pred:
                    has_explicit_cond = True
                    checks.append(
                        self._eval_state_op(key, current_val, pred[key], current_digest, prev_digest, pred)
                    )
            if "changed" in pred:
                has_explicit_cond = True
                want_changed = bool(pred["changed"])
                did_change = self._eval_state_op("changed", current_val, None, current_digest, prev_digest, pred)
                checks.append(did_change if want_changed else (prev_digest is not None and not did_change))
            if not has_explicit_cond:
                checks.append(self._eval_state_op("changed", current_val, None, current_digest, prev_digest, pred))

        self._conn.execute(
            """
            INSERT INTO probe_snapshots (
                probe_key, intent_id, target, value_json, value_digest, observed_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(probe_key) DO UPDATE SET
                value_json = excluded.value_json,
                value_digest = excluded.value_digest,
                observed_at = excluded.observed_at
            """,
            (scoped_key, intent_id, pin.target, value_json, current_digest, now_iso),
        )
        return bool(checks) and all(checks)

    def _eval_state_op(
        self,
        op: str,
        current_val: Any,
        expected: Any,
        current_digest: str,
        prev_digest: str | None,
        pred: Mapping[str, Any],
    ) -> bool:
        if op in ("equals", "eq"):
            return _strict_equals(current_val, expected)
        if op in ("not_equals", "ne"):
            return not _strict_equals(current_val, expected)
        if op == "gt":
            return _is_strict_number(current_val) and _is_strict_number(expected) and current_val > expected
        if op == "gte":
            return _is_strict_number(current_val) and _is_strict_number(expected) and current_val >= expected
        if op == "lt":
            return _is_strict_number(current_val) and _is_strict_number(expected) and current_val < expected
        if op == "lte":
            return _is_strict_number(current_val) and _is_strict_number(expected) and current_val <= expected
        if op == "contains":
            if isinstance(current_val, str) and isinstance(expected, str):
                return expected in current_val
            if isinstance(current_val, (list, tuple, set, dict)):
                return expected in current_val
            return False
        if op == "changed":
            if prev_digest is not None:
                return current_digest != prev_digest
            if "baseline" in pred:
                _, baseline_digest = _canonical_json_and_digest(pred["baseline"])
                return current_digest != baseline_digest
            return bool(pred.get("trigger_on_first", False))
        raise ValueError(f"Unsupported state_delta operator: {op!r}")

    @staticmethod
    def _resolve_repeat_cooldown_sec(
        predicate: Mapping[str, Any],
        default: float = 3600.0,
    ) -> float:
        raw: Any = None
        for key in ("cooldown_sec", "cooldown_seconds", "repeat_cooldown_sec"):
            if key in predicate and predicate[key] is not None:
                raw = predicate[key]
                break
        if raw is None or isinstance(raw, bool):
            return default
        try:
            value = float(raw)
        except (TypeError, ValueError):
            return default
        if value != value or value == float("inf") or value <= 0.0:
            return default
        return value

    def evaluate_due_pins(
        self,
        now_iso: str,
        *,
        events: Sequence[str] = (),
        state_map: Mapping[str, Any] | None = None,
        probe_targets: Iterable[str] = (),
    ) -> list[TypedIntention]:
        now_dt = _parse_iso(now_iso)
        cron_now_dt = _parse_iso_preserve_tz(now_iso)
        probe_target_set = frozenset(probe_targets)
        due_intentions: list[TypedIntention] = []
        with self._hub.transaction():
            rows = self._conn.execute(
                """
                SELECT * FROM intentions
                WHERE status IN ('formed', 'watching')
                ORDER BY urgency DESC, salience DESC, created_at ASC, intent_id ASC
                """
            ).fetchall()

            for row in rows:
                row_intent_id = str(row["intent_id"])
                row_status = str(row["status"])
                intent: TypedIntention | None = None
                try:
                    intent = self._row_to_intention(row)
                    pin = intent.pin

                    if pin.expires_at is not None and now_dt >= _parse_iso(pin.expires_at):
                        self._conn.execute(
                            "UPDATE intentions SET status = 'expired', updated_at = ? WHERE intent_id = ?",
                            (now_iso, intent.intent_id),
                        )
                        self._log_transition(
                            intent.intent_id,
                            intent.status,
                            "expired",
                            "pin_expired",
                            now_iso,
                            detail={"expires_at": pin.expires_at},
                        )
                        continue

                    validate_pin(pin)

                    if pin.not_before is not None and now_dt < _parse_iso(pin.not_before):
                        continue

                    if row_status == "watching" and bool(pin.predicate.get("repeatable")):
                        last_fired_raw = str(row["last_fired_at"] or "").strip()
                        if last_fired_raw:
                            cooldown_sec = self._resolve_repeat_cooldown_sec(pin.predicate)
                            try:
                                last_fired_dt = _parse_iso(last_fired_raw)
                            except ValueError:
                                last_fired_dt = None
                            if (
                                last_fired_dt is not None
                                and (now_dt - last_fired_dt).total_seconds() < cooldown_sec
                            ):
                                continue

                    matched = False
                    if pin.kind == "time_window":
                        matched = self._eval_time_window(pin, now_dt, cron_dt=cron_now_dt)
                    elif pin.kind == "event_cue":
                        matched = self._eval_event_cue(pin, events)
                    elif pin.kind == "state_delta":
                        if (
                            (state_map is None or pin.target not in state_map)
                            and pin.target in probe_target_set
                        ):
                            matched = True
                        else:
                            matched = self._eval_state_delta(intent.intent_id, pin, state_map, now_iso)
                except (ValueError, TypeError, KeyError) as exc:
                    err_detail = {"error_type": type(exc).__name__, "error": str(exc)}
                    if intent is not None:
                        self.transition(
                            intent.intent_id,
                            "self_cancelled",
                            "invalid_pin",
                            now_iso,
                            detail=err_detail,
                        )
                    else:
                        self._conn.execute(
                            "UPDATE intentions SET status = 'self_cancelled', updated_at = ? WHERE intent_id = ?",
                            (now_iso, row_intent_id),
                        )
                        self._log_transition(
                            row_intent_id,
                            row_status,
                            "self_cancelled",
                            "invalid_pin",
                            now_iso,
                            detail=err_detail,
                        )
                    continue

                if matched:
                    due_intentions.append(intent)

        return due_intentions

    def scan_self_cancellations(self, text: str, now_iso: str) -> list[TypedIntention]:
        _parse_iso(now_iso)
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        normalized_text = _normalize_phrase(text)
        if not normalized_text:
            return []

        placeholders = ",".join("?" for _ in _CANCELLABLE_STATUSES)
        cancelled_ids: list[str] = []
        with self._hub.transaction():
            rows = self._conn.execute(
                f"""
                SELECT * FROM intentions
                WHERE status IN ({placeholders})
                ORDER BY urgency DESC, salience DESC, created_at ASC, intent_id ASC
                """,
                _CANCELLABLE_STATUSES,
            ).fetchall()

            for row in rows:
                try:
                    intent = self._row_to_intention(row)
                except (ValueError, TypeError, KeyError) as exc:
                    logger.warning("Skipping corrupted intention %s during self-cancellation: %s", row["intent_id"], exc)
                    continue
                matched_cue: str | None = None
                for cue in intent.cancel_cues:
                    cue_norm = _normalize_phrase(cue)
                    if cue_norm and cue_norm in normalized_text:
                        matched_cue = cue
                        break
                if matched_cue is None:
                    continue

                self._conn.execute(
                    "UPDATE intentions SET status = 'self_cancelled', updated_at = ? WHERE intent_id = ?",
                    (now_iso, intent.intent_id),
                )
                self._log_transition(
                    intent.intent_id,
                    intent.status,
                    "self_cancelled",
                    "cancel_cue_matched",
                    now_iso,
                    detail={"matched_cue": matched_cue},
                )
                cancelled_ids.append(intent.intent_id)

        result: list[TypedIntention] = []
        for intent_id in cancelled_ids:
            updated = self.get(intent_id)
            if updated is not None:
                result.append(updated)
        return result

    def mark_enacted(self, intent_id: str, evidence_note: str, now_iso: str) -> TypedIntention:
        if not isinstance(intent_id, str) or not intent_id.strip():
            raise ValueError("intent_id must be a non-empty string")
        if not isinstance(evidence_note, str) or not evidence_note.strip():
            raise ValueError("evidence_note must be a non-empty string")
        return self.transition(
            intent_id,
            "enacted",
            "enacted_with_evidence",
            now_iso,
            evidence_note=evidence_note.strip(),
            detail={"evidence_note": evidence_note.strip()},
        )

    def search_fts(self, query: str, *, limit: int = 10) -> list[str]:
        tokens = list(dict.fromkeys(tokenize_mixed(query)))
        if not tokens or limit <= 0:
            return []
        fts_query = " OR ".join(f'"{tok}"' for tok in tokens)
        with self._hub.locked():
            rows = self._conn.execute(
                """
                SELECT intent_id
                FROM cylinder_fts
                WHERE cylinder_fts MATCH ?
                ORDER BY bm25(cylinder_fts)
                LIMIT ?
                """,
                (fts_query, int(limit)),
            ).fetchall()
        return [str(row["intent_id"]) for row in rows]

    def match_intentions(
        self,
        query: str,
        *,
        query_embedding: Sequence[float] | None = None,
        statuses: Sequence[str] = _CANCELLABLE_STATUSES,
        top_k: int = 10,
        salience_weight: float = 0.5,
        dense_weight: float = 0.5,
    ) -> list[tuple[TypedIntention, float]]:
        if not statuses or top_k <= 0:
            return []

        q_blob = pack_f32_vector(query_embedding) if query_embedding is not None else b""
        q_dim = len(q_blob) // 4
        has_text = bool(query and query.strip())

        placeholders = ",".join("?" for _ in statuses)
        with self._hub.locked():
            rows = self._conn.execute(
                f"SELECT * FROM intentions WHERE status IN ({placeholders})",
                tuple(statuses),
            ).fetchall()

        scored: list[tuple[TypedIntention, float]] = []
        for row in rows:
            intent = self._row_to_intention(row)
            doc_text = f"{intent.title} {intent.scope} {' '.join(intent.tags)}"
            s_sparse = sparse_similarity(query, doc_text) if has_text else 0.0

            row_blob = row["embedding_blob"]
            row_dim = int(row["embedding_dim"])
            if q_blob and row_blob and row_dim == q_dim:
                s_dense = unpack_f32_cosine(q_blob, row_blob)
                if has_text:
                    sim = (1.0 - dense_weight) * s_sparse + dense_weight * s_dense
                else:
                    sim = s_dense
            else:
                sim = s_sparse

            score = prospective_score(sim, intent.salience, weight=salience_weight)
            if score > 0.0:
                scored.append((intent, score))

        scored.sort(key=lambda item: (-item[1], -item[0].urgency, item[0].intent_id))
        return scored[:top_k]


__all__ = ["IntentionCylinder"]
