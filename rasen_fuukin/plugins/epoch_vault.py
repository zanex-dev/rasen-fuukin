"""Append-only SHA-256 verified epoch cold vault plugin for ``rasen-fuukin``.

Provides:
- ``EpochColdVault``: append-only external epoch archive with ``.staging`` atomic
  commits, two-way SHA-256 verification on disk read-back, SQLite WAL index
  (``epoch_index.db``), hard active-intention protection, safe removal of sealed
  terminal intentions and consumed monologues from the hot store, and lossless
  verified restoration with HMAC seal refresh callback support. Exposes **no**
  API to delete committed epochs.
- ``EpochVaultPlugin`` & ``create_plugin``: microkernel plugin registering the
  ``epoch`` CLI command (``scan`` | ``seal`` | ``verify`` | ``restore`` | ``list``).
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import threading
from typing import Any, Iterator

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.core.kernel import resolve_rasen_home
from rasen_fuukin.cylinder.matcher import tokenize_mixed

ENV_EPOCH_VAULT_DIR: str = "RASEN_FUUKIN_EPOCH_VAULT_DIR"
ELIGIBLE_TERMINAL_STATUSES: tuple[str, ...] = ("enacted", "self_cancelled", "expired")
PROTECTED_ACTIVE_STATUSES: frozenset[str] = frozenset(("formed", "watching", "staged"))
VAULT_SCHEMA_VERSION: int = 1
DEFAULT_OLDER_THAN_DAYS: int = 14

_ELIGIBLE_TERMINAL_SET: frozenset[str] = frozenset(ELIGIBLE_TERMINAL_STATUSES)
_CONSUMED_MONOLOGUE_STATUSES: frozenset[str] = frozenset(
    ("consumed", "surfaced", "dismissed", "expired", "archived")
)
_ACTIVE_MONOLOGUE_STATUSES: frozenset[str] = frozenset(
    ("pending", "active", "queued", "unconsumed", "watching", "staged", "formed")
)
_DEFAULT_MONOLOGUE_TABLES: tuple[str, ...] = (
    "monologues",
    "inner_monologues",
    "consumed_monologues",
)
_SAFE_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BYTES_MARKER_KEY: str = "__bytes_b64__"

__all__ = [
    "ENV_EPOCH_VAULT_DIR",
    "ELIGIBLE_TERMINAL_STATUSES",
    "PROTECTED_ACTIVE_STATUSES",
    "VAULT_SCHEMA_VERSION",
    "DEFAULT_OLDER_THAN_DAYS",
    "EpochVerificationError",
    "resolve_epoch_vault_dir",
    "EpochColdVault",
    "EpochVaultPlugin",
    "create_plugin",
]

_INDEX_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS epochs (
    epoch_id TEXT PRIMARY KEY,
    sealed_at TEXT NOT NULL,
    older_than_days INTEGER NOT NULL,
    intention_count INTEGER NOT NULL DEFAULT 0,
    monologue_count INTEGER NOT NULL DEFAULT 0,
    intentions_sha256 TEXT NOT NULL,
    monologues_sha256 TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    root_sha256 TEXT NOT NULL,
    rel_path TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS epoch_intentions (
    intent_id TEXT NOT NULL,
    epoch_id TEXT NOT NULL REFERENCES epochs(epoch_id),
    domain TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    sealed_at TEXT NOT NULL,
    PRIMARY KEY (intent_id, epoch_id)
);

CREATE INDEX IF NOT EXISTS idx_epoch_intentions_intent_id
    ON epoch_intentions(intent_id, sealed_at DESC);

CREATE TABLE IF NOT EXISTS epoch_monologues (
    monologue_id TEXT NOT NULL,
    epoch_id TEXT NOT NULL REFERENCES epochs(epoch_id),
    table_name TEXT NOT NULL,
    status TEXT NOT NULL,
    consumed_at TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    sealed_at TEXT NOT NULL,
    PRIMARY KEY (monologue_id, epoch_id)
);

CREATE INDEX IF NOT EXISTS idx_epoch_monologues_id
    ON epoch_monologues(monologue_id, sealed_at DESC);
"""


class EpochVerificationError(ValueError):
    """Raised when disk read-back or cold vault SHA-256 verification fails."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _resolve_now_dt(now_iso: str | None) -> datetime:
    if now_iso is None:
        return _utc_now()
    parsed = _parse_iso_utc(now_iso)
    if parsed is None:
        raise ValueError(f"Invalid now_iso timestamp: {now_iso!r}")
    return parsed


def _validate_older_than_days(older_than_days: int) -> int:
    if isinstance(older_than_days, bool) or not isinstance(older_than_days, int):
        raise TypeError("older_than_days must be an int")
    if older_than_days < 0:
        raise ValueError("older_than_days must be >= 0")
    return older_than_days


def _validate_sql_ident(name: str) -> str:
    if not isinstance(name, str) or not _SAFE_SQL_IDENT_RE.match(name):
        raise ValueError(f"Unsafe SQL identifier: {name!r}")
    return name


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_file_fsync(path: Path, data: bytes) -> None:
    with path.open("wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _build_jsonl_bytes(records: Sequence[Mapping[str, Any]]) -> bytes:
    if not records:
        return b""
    lines = [_canonical_json_bytes(rec) for rec in records]
    return b"\n".join(lines) + b"\n"


def _compute_root_sha256(manifest_body: Mapping[str, Any]) -> str:
    core = {
        "schema_version": int(manifest_body["schema_version"]),
        "epoch_id": str(manifest_body["epoch_id"]),
        "sealed_at": str(manifest_body["sealed_at"]),
        "older_than_days": int(manifest_body["older_than_days"]),
        "intention_count": int(manifest_body["intention_count"]),
        "monologue_count": int(manifest_body["monologue_count"]),
        "intention_ids": [str(iid) for iid in manifest_body["intention_ids"]],
        "monologue_ids": [str(mid) for mid in manifest_body["monologue_ids"]],
        "files": manifest_body["files"],
    }
    return _sha256_bytes(_canonical_json_bytes(core))


def _tokens_str(text: str) -> str:
    return " ".join(tokenize_mixed(text))


def _encode_sql_value(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {_BYTES_MARKER_KEY: base64.b64encode(bytes(value)).decode("ascii")}
    return value


def _decode_sql_value(value: Any) -> Any:
    if (
        isinstance(value, Mapping)
        and len(value) == 1
        and _BYTES_MARKER_KEY in value
        and isinstance(value[_BYTES_MARKER_KEY], str)
    ):
        return base64.b64decode(value[_BYTES_MARKER_KEY].encode("ascii"))
    return value


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def _row_to_typed_intention(row: sqlite3.Row) -> TypedIntention:
    predicate_raw = row["pin_predicate_json"]
    predicate = json.loads(predicate_raw) if isinstance(predicate_raw, str) and predicate_raw.strip() else {}
    cancel_raw = row["cancel_cues_json"]
    cancel_cues = tuple(json.loads(cancel_raw)) if isinstance(cancel_raw, str) and cancel_raw.strip() else ()
    tags_raw = row["tags_json"]
    tags = tuple(json.loads(tags_raw)) if isinstance(tags_raw, str) and tags_raw.strip() else ()
    pin = TriggerPin(
        kind=str(row["pin_kind"]),
        target=str(row["pin_target"]),
        predicate=predicate,
        not_before=row["pin_not_before"],
        expires_at=row["pin_expires_at"],
    )
    return TypedIntention(
        intent_id=str(row["intent_id"]),
        domain=str(row["domain"]),
        title=str(row["title"]),
        scope=str(row["scope"]),
        pin=pin,
        cancel_cues=cancel_cues,
        tags=tags,
        salience=float(row["salience"]),
        urgency=float(row["urgency"]),
        status=str(row["status"]),
        source_card_id=row["source_card_id"],
        evidence_note=str(row["evidence_note"] or ""),
        created_at=str(row["created_at"] or ""),
        updated_at=str(row["updated_at"] or ""),
    )


def resolve_epoch_vault_dir(
    engine: Any | None = None,
    *,
    vault_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the epoch cold vault directory from argument, env, or engine home."""
    if vault_dir is not None:
        return Path(vault_dir).expanduser().resolve()
    environ = os.environ if env is None else env
    raw = (environ.get(ENV_EPOCH_VAULT_DIR) or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    if engine is not None and getattr(engine, "home", None) is not None:
        return (Path(engine.home) / "epoch_vault").resolve()
    return (resolve_rasen_home(env=environ) / "epoch_vault").resolve()


class EpochColdVault:
    """Append-only, SHA-256 verified cold vault for terminal intentions and consumed monologues.

    Design invariants:
    - Active intentions (``formed`` / ``watching`` / ``staged``) are strictly protected
      and can never be selected or evicted.
    - All epoch commits write to ``.staging``, flush + fsync, perform two-way
      SHA-256 read-back verification before and after atomic directory placement,
      and only then remove archived terminal rows from the hot database.
    - Append-only: no API exists to delete committed epochs.
    """

    def __init__(
        self,
        db_path: Path | str,
        vault_dir: Path | str,
        *,
        seal_fn: Callable[[TypedIntention], Any] | None = None,
        verify_seal_fn: Callable[[TypedIntention], bool] | None = None,
        monologue_table: str | None = None,
    ) -> None:
        if seal_fn is not None and not callable(seal_fn):
            raise TypeError("seal_fn must be callable or None")
        if verify_seal_fn is not None and not callable(verify_seal_fn):
            raise TypeError("verify_seal_fn must be callable or None")
        if monologue_table is not None:
            _validate_sql_ident(monologue_table)

        self.db_path: Path = Path(db_path).expanduser().resolve()
        self.vault_dir: Path = Path(vault_dir).expanduser().resolve()
        self.staging_dir: Path = self.vault_dir / ".staging"
        self.epochs_dir: Path = self.vault_dir / "epochs"
        self.index_db_path: Path = self.vault_dir / "epoch_index.db"
        self._seal_fn: Callable[[TypedIntention], Any] | None = seal_fn
        if verify_seal_fn is None and seal_fn is not None:
            owner = getattr(seal_fn, "__self__", None)
            candidate_verify = getattr(owner, "verify", None)
            if callable(candidate_verify):
                verify_seal_fn = candidate_verify
        self._verify_seal_fn = verify_seal_fn
        self._monologue_table: str | None = monologue_table
        self._lock = threading.RLock()

        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.epochs_dir.mkdir(parents=True, exist_ok=True)
        self._init_index_db()

    @contextmanager
    def _open_hot_db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _open_index_db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.index_db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=FULL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
        finally:
            conn.close()

    def _init_index_db(self) -> None:
        with self._open_index_db() as conn:
            conn.executescript(_INDEX_SCHEMA_SQL)

    def _detect_monologue_schema(
        self,
        conn: sqlite3.Connection,
    ) -> tuple[str, str, list[str]] | None:
        candidates = (
            (self._monologue_table,)
            if self._monologue_table is not None
            else _DEFAULT_MONOLOGUE_TABLES
        )
        for tbl in candidates:
            if not _table_exists(conn, tbl):
                continue
            ident = _validate_sql_ident(tbl)
            cols_info = conn.execute(f'PRAGMA table_info("{ident}")').fetchall()
            if not cols_info:
                continue
            col_names = [str(r["name"]) for r in cols_info]
            pk_col: str | None = None
            for preferred in ("monologue_id", "id"):
                if preferred in col_names:
                    pk_col = preferred
                    break
            if pk_col is None:
                for r in cols_info:
                    if int(r["pk"] or 0) == 1:
                        pk_col = str(r["name"])
                        break
            if pk_col is None:
                continue
            return ident, _validate_sql_ident(pk_col), col_names
        return None

    def _is_monologue_consumed(self, row_dict: Mapping[str, Any]) -> tuple[bool, str]:
        status_val = row_dict.get("status")
        status_str = str(status_val).strip().lower() if isinstance(status_val, str) else ""
        if status_str in _ACTIVE_MONOLOGUE_STATUSES:
            return False, status_str

        consumed_at_raw = row_dict.get("consumed_at")
        has_consumed_at = isinstance(consumed_at_raw, str) and bool(consumed_at_raw.strip())
        consumed_flag = row_dict.get("consumed")
        if consumed_flag is None:
            consumed_flag = row_dict.get("is_consumed")
        has_consumed_flag = bool(consumed_flag) if consumed_flag is not None else False

        if status_str in _CONSUMED_MONOLOGUE_STATUSES:
            return True, status_str
        if has_consumed_at or has_consumed_flag:
            return True, status_str or "consumed"
        return False, status_str

    def _collect_candidates(
        self,
        conn: sqlite3.Connection,
        *,
        older_than_days: int,
        now_dt: datetime,
    ) -> dict[str, Any]:
        cutoff_dt = now_dt - timedelta(days=older_than_days)
        intent_records: list[dict[str, Any]] = []
        protected_active_count = 0
        skipped_recent_terminal_count = 0

        has_intentions = _table_exists(conn, "intentions")
        has_transitions = _table_exists(conn, "transition_log")
        has_probes = _table_exists(conn, "probe_snapshots")

        if has_intentions:
            rows = conn.execute(
                "SELECT * FROM intentions ORDER BY intent_id ASC"
            ).fetchall()
            for row in rows:
                status = str(row["status"])
                if status in PROTECTED_ACTIVE_STATUSES or status not in _ELIGIBLE_TERMINAL_SET:
                    if status in PROTECTED_ACTIVE_STATUSES:
                        protected_active_count += 1
                    continue

                ts_raw = row["updated_at"] or row["created_at"]
                ts_dt = _parse_iso_utc(ts_raw)
                if ts_dt is None or ts_dt > cutoff_dt:
                    skipped_recent_terminal_count += 1
                    continue

                intention = _row_to_typed_intention(row)
                intention_dict = intention.to_dict()
                payload_sha256 = _sha256_bytes(_canonical_json_bytes(intention_dict))

                emb_blob = row["embedding_blob"]
                emb_b64 = (
                    base64.b64encode(bytes(emb_blob)).decode("ascii")
                    if emb_blob is not None
                    else None
                )
                emb_dim = int(row["embedding_dim"] or 0)
                row_keys = set(row.keys())
                fire_count = int(row["fire_count"] or 0) if "fire_count" in row_keys else 0
                last_fired_at = (
                    str(row["last_fired_at"] or "") if "last_fired_at" in row_keys else ""
                )

                transitions: list[dict[str, Any]] = []
                if has_transitions:
                    t_rows = conn.execute(
                        """
                        SELECT intent_id, from_status, to_status, reason, detail_json, transitioned_at
                        FROM transition_log
                        WHERE intent_id = ?
                        ORDER BY log_id ASC
                        """,
                        (intention.intent_id,),
                    ).fetchall()
                    transitions = [dict(tr) for tr in t_rows]

                probes: list[dict[str, Any]] = []
                if has_probes:
                    p_rows = conn.execute(
                        """
                        SELECT probe_key, intent_id, target, value_json, value_digest, observed_at
                        FROM probe_snapshots
                        WHERE intent_id = ?
                        ORDER BY probe_key ASC
                        """,
                        (intention.intent_id,),
                    ).fetchall()
                    probes = [dict(pr) for pr in p_rows]

                intent_records.append(
                    {
                        "intent_id": intention.intent_id,
                        "intention": intention_dict,
                        "embedding_b64": emb_b64,
                        "embedding_dim": emb_dim,
                        "fire_count": fire_count,
                        "last_fired_at": last_fired_at,
                        "transition_logs": transitions,
                        "probe_snapshots": probes,
                        "payload_sha256": payload_sha256,
                    }
                )

        monologue_records: list[dict[str, Any]] = []
        monologue_schema = self._detect_monologue_schema(conn)
        if monologue_schema is not None:
            tbl, pk_col, col_names = monologue_schema
            m_rows = conn.execute(
                f'SELECT * FROM "{tbl}" ORDER BY "{pk_col}" ASC'
            ).fetchall()
            for m_row in m_rows:
                raw_map = {col: m_row[col] for col in col_names}
                is_consumed, norm_status = self._is_monologue_consumed(raw_map)
                if not is_consumed:
                    continue

                ts_candidate = (
                    raw_map.get("consumed_at")
                    or raw_map.get("updated_at")
                    or raw_map.get("created_at")
                )
                ts_dt = _parse_iso_utc(str(ts_candidate) if ts_candidate is not None else None)
                if ts_dt is None or ts_dt > cutoff_dt:
                    continue

                encoded_row = {col: _encode_sql_value(raw_map[col]) for col in col_names}
                payload_sha256 = _sha256_bytes(_canonical_json_bytes(encoded_row))
                monologue_id = str(raw_map[pk_col])
                monologue_records.append(
                    {
                        "monologue_id": monologue_id,
                        "table_name": tbl,
                        "pk_column": pk_col,
                        "status": norm_status,
                        "consumed_at": str(ts_candidate),
                        "row": encoded_row,
                        "payload_sha256": payload_sha256,
                    }
                )

        return {
            "cutoff_dt": cutoff_dt,
            "intent_records": intent_records,
            "monologue_records": monologue_records,
            "protected_active_count": protected_active_count,
            "skipped_recent_terminal_count": skipped_recent_terminal_count,
        }

    def scan_candidates(
        self,
        *,
        older_than_days: int = DEFAULT_OLDER_THAN_DAYS,
        now_iso: str | None = None,
    ) -> dict[str, Any]:
        """Dry-run scan of archivable terminal intentions and consumed monologues."""
        days = _validate_older_than_days(older_than_days)
        now_dt = _resolve_now_dt(now_iso)
        with self._lock, self._open_hot_db() as conn:
            collected = self._collect_candidates(conn, older_than_days=days, now_dt=now_dt)

        intent_ids = [rec["intent_id"] for rec in collected["intent_records"]]
        monologue_ids = [rec["monologue_id"] for rec in collected["monologue_records"]]
        return {
            "older_than_days": days,
            "now_iso": now_dt.isoformat(),
            "cutoff_iso": collected["cutoff_dt"].isoformat(),
            "eligible_intentions": len(intent_ids),
            "eligible_monologues": len(monologue_ids),
            "intention_ids": intent_ids,
            "monologue_ids": monologue_ids,
            "protected_active_count": collected["protected_active_count"],
            "skipped_recent_terminal_count": collected["skipped_recent_terminal_count"],
            "total_candidates": len(intent_ids) + len(monologue_ids),
        }

    def _verify_epoch_directory(
        self,
        epoch_dir: Path,
        *,
        expected_epoch_id: str | None = None,
        expected_intentions_sha256: str | None = None,
        expected_monologues_sha256: str | None = None,
        expected_manifest_sha256: str | None = None,
        expected_root_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Read back an epoch directory from disk and verify every SHA-256 invariant."""
        if not epoch_dir.is_dir():
            raise EpochVerificationError(f"Epoch directory missing: {epoch_dir}")

        manifest_path = epoch_dir / "manifest.json"
        intentions_path = epoch_dir / "intentions.jsonl"
        monologues_path = epoch_dir / "monologues.jsonl"

        for required_path in (manifest_path, intentions_path, monologues_path):
            if not required_path.is_file():
                raise EpochVerificationError(f"Missing epoch artifact: {required_path.name}")

        manifest_bytes = manifest_path.read_bytes()
        intentions_bytes = intentions_path.read_bytes()
        monologues_bytes = monologues_path.read_bytes()

        actual_manifest_sha = _sha256_bytes(manifest_bytes)
        actual_intentions_sha = _sha256_bytes(intentions_bytes)
        actual_monologues_sha = _sha256_bytes(monologues_bytes)

        if expected_manifest_sha256 is not None and actual_manifest_sha != expected_manifest_sha256:
            raise EpochVerificationError("manifest.json SHA-256 mismatch")
        if expected_intentions_sha256 is not None and actual_intentions_sha != expected_intentions_sha256:
            raise EpochVerificationError("intentions.jsonl SHA-256 mismatch")
        if expected_monologues_sha256 is not None and actual_monologues_sha != expected_monologues_sha256:
            raise EpochVerificationError("monologues.jsonl SHA-256 mismatch")

        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EpochVerificationError(f"Corrupt manifest.json: {exc}") from exc
        if not isinstance(manifest, dict):
            raise EpochVerificationError("manifest.json root must be a JSON object")

        required_manifest_keys = (
            "schema_version",
            "epoch_id",
            "sealed_at",
            "older_than_days",
            "intention_count",
            "monologue_count",
            "intention_ids",
            "monologue_ids",
            "files",
            "root_sha256",
        )
        for key in required_manifest_keys:
            if key not in manifest:
                raise EpochVerificationError(f"manifest.json missing key: {key}")

        if expected_epoch_id is not None and str(manifest["epoch_id"]) != expected_epoch_id:
            raise EpochVerificationError("manifest epoch_id mismatch")

        files_meta = manifest["files"]
        if not isinstance(files_meta, Mapping):
            raise EpochVerificationError("manifest files section must be an object")

        for fname, actual_bytes, actual_sha in (
            ("intentions.jsonl", intentions_bytes, actual_intentions_sha),
            ("monologues.jsonl", monologues_bytes, actual_monologues_sha),
        ):
            fmeta = files_meta.get(fname)
            if not isinstance(fmeta, Mapping):
                raise EpochVerificationError(f"manifest files missing {fname}")
            if int(fmeta.get("size", -1)) != len(actual_bytes):
                raise EpochVerificationError(f"{fname} size mismatch")
            if str(fmeta.get("sha256", "")) != actual_sha:
                raise EpochVerificationError(f"{fname} manifest SHA-256 mismatch")

        computed_root = _compute_root_sha256(manifest)
        if str(manifest["root_sha256"]) != computed_root:
            raise EpochVerificationError("manifest root_sha256 verification failed")
        if expected_root_sha256 is not None and computed_root != expected_root_sha256:
            raise EpochVerificationError("index root_sha256 mismatch")

        parsed_intentions: list[dict[str, Any]] = []
        if intentions_bytes:
            for line_no, raw_line in enumerate(intentions_bytes.splitlines(), start=1):
                try:
                    rec = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise EpochVerificationError(
                        f"Corrupt intentions.jsonl line {line_no}: {exc}"
                    ) from exc
                if not isinstance(rec, dict) or not isinstance(rec.get("intention"), Mapping):
                    raise EpochVerificationError(f"Invalid intention record at line {line_no}")
                try:
                    typed = TypedIntention.from_dict(rec["intention"])
                except Exception as exc:
                    raise EpochVerificationError(
                        f"Invalid TypedIntention payload at line {line_no}: {exc}"
                    ) from exc
                if typed.status not in _ELIGIBLE_TERMINAL_SET:
                    raise EpochVerificationError(
                        f"Non-terminal intention status {typed.status!r} at line {line_no}"
                    )
                if str(rec.get("intent_id")) != typed.intent_id:
                    raise EpochVerificationError(f"intent_id mismatch at line {line_no}")
                expected_payload_sha = _sha256_bytes(_canonical_json_bytes(rec["intention"]))
                if str(rec.get("payload_sha256", "")) != expected_payload_sha:
                    raise EpochVerificationError(f"intention payload_sha256 mismatch at line {line_no}")
                parsed_intentions.append(rec)

        if len(parsed_intentions) != int(manifest["intention_count"]):
            raise EpochVerificationError("intention_count mismatch")
        if [r["intent_id"] for r in parsed_intentions] != list(manifest["intention_ids"]):
            raise EpochVerificationError("intention_ids list mismatch")

        parsed_monologues: list[dict[str, Any]] = []
        if monologues_bytes:
            for line_no, raw_line in enumerate(monologues_bytes.splitlines(), start=1):
                try:
                    rec = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise EpochVerificationError(
                        f"Corrupt monologues.jsonl line {line_no}: {exc}"
                    ) from exc
                if not isinstance(rec, dict) or not isinstance(rec.get("row"), Mapping):
                    raise EpochVerificationError(f"Invalid monologue record at line {line_no}")
                expected_payload_sha = _sha256_bytes(_canonical_json_bytes(rec["row"]))
                if str(rec.get("payload_sha256", "")) != expected_payload_sha:
                    raise EpochVerificationError(f"monologue payload_sha256 mismatch at line {line_no}")
                parsed_monologues.append(rec)

        if len(parsed_monologues) != int(manifest["monologue_count"]):
            raise EpochVerificationError("monologue_count mismatch")
        if [r["monologue_id"] for r in parsed_monologues] != list(manifest["monologue_ids"]):
            raise EpochVerificationError("monologue_ids list mismatch")

        return {
            "manifest": manifest,
            "intentions": parsed_intentions,
            "monologues": parsed_monologues,
            "intentions_sha256": actual_intentions_sha,
            "monologues_sha256": actual_monologues_sha,
            "manifest_sha256": actual_manifest_sha,
            "root_sha256": computed_root,
        }

    def seal_epoch(
        self,
        *,
        older_than_days: int = DEFAULT_OLDER_THAN_DAYS,
        now_iso: str | None = None,
    ) -> dict[str, Any]:
        """Archive eligible terminal intentions and consumed monologues into a verified epoch."""
        days = _validate_older_than_days(older_than_days)
        now_dt = _resolve_now_dt(now_iso)
        sealed_at = now_dt.isoformat()

        with self._lock:
            with self._open_hot_db() as hot_conn:
                has_seals = _table_exists(hot_conn, "intention_seals")
                collected = self._collect_candidates(hot_conn, older_than_days=days, now_dt=now_dt)

            intent_records: list[dict[str, Any]] = collected["intent_records"]
            monologue_records: list[dict[str, Any]] = collected["monologue_records"]
            protected_active_count: int = collected["protected_active_count"]
            if (
                intent_records
                and has_seals
                and self._seal_fn is not None
                and self._verify_seal_fn is None
            ):
                raise ValueError(
                    "verify_seal_fn is required when archiving intentions with seal_fn "
                    "from a database containing intention_seals"
                )
            unverified_seal_ids: list[str] = []
            for rec in intent_records:
                if self._verify_seal_fn is not None:
                    rec["seal_verified"] = bool(
                        self._verify_seal_fn(TypedIntention.from_dict(rec["intention"]))
                    )
                else:
                    rec["seal_verified"] = None
                if rec["seal_verified"] is False:
                    unverified_seal_ids.append(rec["intent_id"])

            if not intent_records and not monologue_records:
                return {
                    "sealed": False,
                    "epoch_id": None,
                    "sealed_at": sealed_at,
                    "older_than_days": days,
                    "intention_count": 0,
                    "monologue_count": 0,
                    "intention_ids": [],
                    "monologue_ids": [],
                    "root_sha256": None,
                    "protected_active_count": protected_active_count,
                    "unverified_seal_ids": unverified_seal_ids,
                }

            epoch_id = f"ep_{now_dt.strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(4)}"
            intent_ids = [rec["intent_id"] for rec in intent_records]
            monologue_ids = [rec["monologue_id"] for rec in monologue_records]

            intentions_bytes = _build_jsonl_bytes(intent_records)
            monologues_bytes = _build_jsonl_bytes(monologue_records)
            intentions_sha256 = _sha256_bytes(intentions_bytes)
            monologues_sha256 = _sha256_bytes(monologues_bytes)

            manifest_body: dict[str, Any] = {
                "schema_version": VAULT_SCHEMA_VERSION,
                "epoch_id": epoch_id,
                "sealed_at": sealed_at,
                "older_than_days": days,
                "intention_count": len(intent_records),
                "monologue_count": len(monologue_records),
                "intention_ids": intent_ids,
                "monologue_ids": monologue_ids,
                "files": {
                    "intentions.jsonl": {
                        "size": len(intentions_bytes),
                        "sha256": intentions_sha256,
                    },
                    "monologues.jsonl": {
                        "size": len(monologues_bytes),
                        "sha256": monologues_sha256,
                    },
                },
            }
            root_sha256 = _compute_root_sha256(manifest_body)
            manifest_body["root_sha256"] = root_sha256
            manifest_bytes = _canonical_json_bytes(manifest_body) + b"\n"
            manifest_sha256 = _sha256_bytes(manifest_bytes)

            stage_dir = self.staging_dir / f"{epoch_id}_{secrets.token_hex(4)}"
            stage_dir.mkdir(parents=True, exist_ok=False)

            rel_path = f"epochs/{now_dt.strftime('%Y')}/{now_dt.strftime('%m')}/{epoch_id}"
            final_dir = self.vault_dir / rel_path
            if final_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)
                raise EpochVerificationError(f"Target epoch directory already exists: {final_dir}")

            try:
                _write_file_fsync(stage_dir / "intentions.jsonl", intentions_bytes)
                _write_file_fsync(stage_dir / "monologues.jsonl", monologues_bytes)
                _write_file_fsync(stage_dir / "manifest.json", manifest_bytes)

                # Two-way verification step 1: read back from .staging and verify SHA-256
                self._verify_epoch_directory(
                    stage_dir,
                    expected_epoch_id=epoch_id,
                    expected_intentions_sha256=intentions_sha256,
                    expected_monologues_sha256=monologues_sha256,
                    expected_manifest_sha256=manifest_sha256,
                    expected_root_sha256=root_sha256,
                )

                final_dir.parent.mkdir(parents=True, exist_ok=True)
                os.replace(stage_dir, final_dir)
            except Exception:
                if stage_dir.exists():
                    shutil.rmtree(stage_dir, ignore_errors=True)
                raise

            # Two-way verification step 2: read back from final immutable location
            self._verify_epoch_directory(
                final_dir,
                expected_epoch_id=epoch_id,
                expected_intentions_sha256=intentions_sha256,
                expected_monologues_sha256=monologues_sha256,
                expected_manifest_sha256=manifest_sha256,
                expected_root_sha256=root_sha256,
            )

            # Record committed epoch into SQLite WAL index
            with self._open_index_db() as idx_conn:
                idx_conn.execute("BEGIN IMMEDIATE;")
                try:
                    idx_conn.execute(
                        """
                        INSERT INTO epochs (
                            epoch_id, sealed_at, older_than_days,
                            intention_count, monologue_count,
                            intentions_sha256, monologues_sha256,
                            manifest_sha256, root_sha256, rel_path
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            epoch_id,
                            sealed_at,
                            days,
                            len(intent_records),
                            len(monologue_records),
                            intentions_sha256,
                            monologues_sha256,
                            manifest_sha256,
                            root_sha256,
                            rel_path,
                        ),
                    )
                    for line_no, rec in enumerate(intent_records, start=1):
                        intent_obj = rec["intention"]
                        idx_conn.execute(
                            """
                            INSERT INTO epoch_intentions (
                                intent_id, epoch_id, domain, title, status,
                                updated_at, payload_sha256, line_no, sealed_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                rec["intent_id"],
                                epoch_id,
                                intent_obj["domain"],
                                intent_obj["title"],
                                intent_obj["status"],
                                intent_obj.get("updated_at") or intent_obj.get("created_at") or "",
                                rec["payload_sha256"],
                                line_no,
                                sealed_at,
                            ),
                        )
                    for line_no, rec in enumerate(monologue_records, start=1):
                        idx_conn.execute(
                            """
                            INSERT INTO epoch_monologues (
                                monologue_id, epoch_id, table_name, status,
                                consumed_at, payload_sha256, line_no, sealed_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                rec["monologue_id"],
                                epoch_id,
                                rec["table_name"],
                                rec["status"],
                                rec["consumed_at"],
                                rec["payload_sha256"],
                                line_no,
                                sealed_at,
                            ),
                        )
                    idx_conn.execute("COMMIT;")
                except Exception:
                    idx_conn.execute("ROLLBACK;")
                    raise

            # Only after full cold-vault read-back verification + index commit,
            # remove sealed terminal rows from the hot database.
            removed_intentions = 0
            removed_monologues = 0
            with self._open_hot_db() as hot_conn:
                has_fts = _table_exists(hot_conn, "cylinder_fts")
                has_probes = _table_exists(hot_conn, "probe_snapshots")
                has_transitions = _table_exists(hot_conn, "transition_log")
                has_seals = _table_exists(hot_conn, "intention_seals")

                hot_conn.execute("BEGIN IMMEDIATE;")
                try:
                    for rec in intent_records:
                        intent_id = str(rec["intent_id"])
                        intent_obj = rec["intention"]
                        expected_status = str(intent_obj["status"])
                        expected_updated_at = str(intent_obj.get("updated_at") or "")
                        cur = hot_conn.execute(
                            """
                            DELETE FROM intentions
                            WHERE intent_id = ?
                              AND status = ?
                              AND COALESCE(updated_at, '') = ?
                            """,
                            (intent_id, expected_status, expected_updated_at),
                        )
                        if cur.rowcount > 0:
                            removed_intentions += cur.rowcount
                            if has_fts:
                                hot_conn.execute(
                                    "DELETE FROM cylinder_fts WHERE intent_id = ?",
                                    (intent_id,),
                                )
                            if has_probes:
                                hot_conn.execute(
                                    "DELETE FROM probe_snapshots WHERE intent_id = ?",
                                    (intent_id,),
                                )
                            if has_transitions:
                                hot_conn.execute(
                                    "DELETE FROM transition_log WHERE intent_id = ?",
                                    (intent_id,),
                                )
                            if has_seals:
                                hot_conn.execute(
                                    "DELETE FROM intention_seals WHERE intent_id = ?",
                                    (intent_id,),
                                )

                    for rec in monologue_records:
                        tbl = _validate_sql_ident(rec["table_name"])
                        pk_col = _validate_sql_ident(rec["pk_column"])
                        if _table_exists(hot_conn, tbl):
                            row_map = rec["row"]
                            where_clauses = [f'"{pk_col}" = ?']
                            params: list[Any] = [_decode_sql_value(row_map[pk_col])]
                            for guard_col in (
                                "status",
                                "updated_at",
                                "consumed_at",
                                "consumed",
                                "is_consumed",
                            ):
                                if guard_col in row_map and guard_col != pk_col:
                                    safe_col = _validate_sql_ident(guard_col)
                                    val = _decode_sql_value(row_map[guard_col])
                                    if val is None:
                                        where_clauses.append(f'"{safe_col}" IS NULL')
                                    else:
                                        where_clauses.append(f'"{safe_col}" = ?')
                                        params.append(val)
                            cur = hot_conn.execute(
                                f'DELETE FROM "{tbl}" WHERE {" AND ".join(where_clauses)}',
                                params,
                            )
                            removed_monologues += max(cur.rowcount, 0)
                    hot_conn.execute("COMMIT;")
                except Exception:
                    hot_conn.execute("ROLLBACK;")
                    raise

            return {
                "sealed": True,
                "epoch_id": epoch_id,
                "sealed_at": sealed_at,
                "older_than_days": days,
                "intention_count": len(intent_records),
                "monologue_count": len(monologue_records),
                "removed_intentions": removed_intentions,
                "removed_monologues": removed_monologues,
                "intention_ids": intent_ids,
                "monologue_ids": monologue_ids,
                "intentions_sha256": intentions_sha256,
                "monologues_sha256": monologues_sha256,
                "manifest_sha256": manifest_sha256,
                "root_sha256": root_sha256,
                "epoch_dir": str(final_dir),
                "rel_path": rel_path,
                "protected_active_count": protected_active_count,
                "unverified_seal_ids": unverified_seal_ids,
            }

    def list_epochs(self) -> list[dict[str, Any]]:
        """Return read-only metadata for all sealed epochs in chronological order."""
        with self._lock, self._open_index_db() as idx_conn:
            rows = idx_conn.execute(
                """
                SELECT epoch_id, sealed_at, older_than_days,
                       intention_count, monologue_count,
                       intentions_sha256, monologues_sha256,
                       manifest_sha256, root_sha256, rel_path
                FROM epochs
                ORDER BY sealed_at ASC, epoch_id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def verify_vault(self) -> dict[str, Any]:
        """Verify SHA-256 integrity of every indexed epoch and detect orphan epoch directories."""
        broken_epochs: list[str] = []
        details: dict[str, list[str]] = {}
        sealed_intentions = 0
        sealed_monologues = 0
        indexed_rel_paths: set[str] = set()

        with self._lock, self._open_index_db() as idx_conn:
            rows = idx_conn.execute(
                """
                SELECT epoch_id, sealed_at, older_than_days,
                       intention_count, monologue_count,
                       intentions_sha256, monologues_sha256,
                       manifest_sha256, root_sha256, rel_path
                FROM epochs
                ORDER BY sealed_at ASC, epoch_id ASC
                """
            ).fetchall()

            for row in rows:
                epoch_id = str(row["epoch_id"])
                rel_path = str(row["rel_path"]).replace("\\", "/")
                indexed_rel_paths.add(rel_path)
                epoch_dir = (self.vault_dir / rel_path).resolve()
                sealed_intentions += int(row["intention_count"])
                sealed_monologues += int(row["monologue_count"])

                errors: list[str] = []
                try:
                    epoch_dir.relative_to(self.vault_dir)
                except ValueError:
                    errors.append("rel_path escapes vault_dir")

                if not errors:
                    try:
                        verified = self._verify_epoch_directory(
                            epoch_dir,
                            expected_epoch_id=epoch_id,
                            expected_intentions_sha256=str(row["intentions_sha256"]),
                            expected_monologues_sha256=str(row["monologues_sha256"]),
                            expected_manifest_sha256=str(row["manifest_sha256"]),
                            expected_root_sha256=str(row["root_sha256"]),
                        )
                        if len(verified["intentions"]) != int(row["intention_count"]):
                            errors.append("indexed intention_count mismatch")
                        if len(verified["monologues"]) != int(row["monologue_count"]):
                            errors.append("indexed monologue_count mismatch")
                    except EpochVerificationError as exc:
                        errors.append(str(exc))

                if errors:
                    broken_epochs.append(epoch_id)
                    details[epoch_id] = errors

            # Detect unindexed/orphan epoch directories under epochs/
            if self.epochs_dir.is_dir():
                for manifest_file in sorted(self.epochs_dir.rglob("manifest.json")):
                    ep_dir = manifest_file.parent
                    rel = ep_dir.relative_to(self.vault_dir).as_posix()
                    if rel not in indexed_rel_paths:
                        orphan_id = ep_dir.name
                        if orphan_id not in broken_epochs:
                            broken_epochs.append(orphan_id)
                        details.setdefault(orphan_id, []).append(
                            f"unindexed epoch directory on disk: {rel}"
                        )

        return {
            "ok": len(broken_epochs) == 0,
            "epoch_count": len(rows),
            "sealed_intentions": sealed_intentions,
            "sealed_monologues": sealed_monologues,
            "broken_epochs": broken_epochs,
            "details": details,
        }

    def restore_epoch(self, epoch_id: str) -> dict[str, Any]:
        """Verify an epoch's SHA-256 chain and losslessly restore it into the hot database."""
        if not isinstance(epoch_id, str) or not epoch_id.strip():
            raise ValueError("epoch_id must be a non-empty string")

        with self._lock:
            with self._open_index_db() as idx_conn:
                row = idx_conn.execute(
                    """
                    SELECT epoch_id, intentions_sha256, monologues_sha256,
                           manifest_sha256, root_sha256, rel_path
                    FROM epochs
                    WHERE epoch_id = ?
                    """,
                    (epoch_id,),
                ).fetchone()

            if row is None:
                raise KeyError(f"Unknown epoch_id: {epoch_id}")

            epoch_dir = (self.vault_dir / str(row["rel_path"])).resolve()
            try:
                epoch_dir.relative_to(self.vault_dir)
            except ValueError as exc:
                raise EpochVerificationError("Epoch rel_path escapes vault_dir") from exc

            verified = self._verify_epoch_directory(
                epoch_dir,
                expected_epoch_id=epoch_id,
                expected_intentions_sha256=str(row["intentions_sha256"]),
                expected_monologues_sha256=str(row["monologues_sha256"]),
                expected_manifest_sha256=str(row["manifest_sha256"]),
                expected_root_sha256=str(row["root_sha256"]),
            )

            restored_typed: list[TypedIntention] = []
            skipped_reseal_ids: list[str] = []
            reseal_typed: list[TypedIntention] = []
            restored_monologue_ids: list[str] = []
            skipped_monologues: list[str] = []
            skipped_active: list[str] = []

            with self._open_hot_db() as hot_conn:
                has_fts = _table_exists(hot_conn, "cylinder_fts")
                has_probes = _table_exists(hot_conn, "probe_snapshots")
                has_transitions = _table_exists(hot_conn, "transition_log")
                has_seals = _table_exists(hot_conn, "intention_seals")
                intent_cols = {
                    str(col_row["name"])
                    for col_row in hot_conn.execute("PRAGMA table_info(intentions)").fetchall()
                }
                has_fire_tracking = (
                    "fire_count" in intent_cols and "last_fired_at" in intent_cols
                )

                hot_conn.execute("BEGIN IMMEDIATE;")
                try:
                    for rec in verified["intentions"]:
                        intention = TypedIntention.from_dict(rec["intention"])
                        existing = hot_conn.execute(
                            "SELECT status FROM intentions WHERE intent_id = ?",
                            (intention.intent_id,),
                        ).fetchone()
                        if (
                            existing is not None
                            and str(existing["status"]) in PROTECTED_ACTIVE_STATUSES
                        ):
                            skipped_active.append(intention.intent_id)
                            continue

                        emb_b64 = rec.get("embedding_b64")
                        emb_blob = (
                            base64.b64decode(emb_b64.encode("ascii"))
                            if isinstance(emb_b64, str) and emb_b64
                            else None
                        )
                        emb_dim = int(rec.get("embedding_dim") or 0)
                        fire_count = int(rec.get("fire_count") or 0)
                        last_fired_at = str(rec.get("last_fired_at") or "")

                        pin_predicate_json = json.dumps(
                            intention.pin.predicate, ensure_ascii=False, sort_keys=True
                        )
                        cancel_cues_json = json.dumps(
                            list(intention.cancel_cues), ensure_ascii=False
                        )
                        tags_json = json.dumps(list(intention.tags), ensure_ascii=False)

                        if existing is None:
                            if has_fire_tracking:
                                cur = hot_conn.execute(
                                    """
                                    INSERT OR IGNORE INTO intentions (
                                        intent_id, domain, title, scope,
                                        pin_kind, pin_target, pin_predicate_json,
                                        pin_not_before, pin_expires_at,
                                        cancel_cues_json, tags_json,
                                        salience, urgency, status,
                                        source_card_id, evidence_note,
                                        created_at, updated_at,
                                        embedding_blob, embedding_dim,
                                        fire_count, last_fired_at
                                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                    """,
                                    (
                                        intention.intent_id,
                                        intention.domain,
                                        intention.title,
                                        intention.scope,
                                        intention.pin.kind,
                                        intention.pin.target,
                                        pin_predicate_json,
                                        intention.pin.not_before,
                                        intention.pin.expires_at,
                                        cancel_cues_json,
                                        tags_json,
                                        intention.salience,
                                        intention.urgency,
                                        intention.status,
                                        intention.source_card_id,
                                        intention.evidence_note,
                                        intention.created_at,
                                        intention.updated_at,
                                        emb_blob,
                                        emb_dim,
                                        fire_count,
                                        last_fired_at,
                                    ),
                                )
                            else:
                                cur = hot_conn.execute(
                                    """
                                    INSERT OR IGNORE INTO intentions (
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
                                        intention.intent_id,
                                        intention.domain,
                                        intention.title,
                                        intention.scope,
                                        intention.pin.kind,
                                        intention.pin.target,
                                        pin_predicate_json,
                                        intention.pin.not_before,
                                        intention.pin.expires_at,
                                        cancel_cues_json,
                                        tags_json,
                                        intention.salience,
                                        intention.urgency,
                                        intention.status,
                                        intention.source_card_id,
                                        intention.evidence_note,
                                        intention.created_at,
                                        intention.updated_at,
                                        emb_blob,
                                        emb_dim,
                                    ),
                                )
                            if cur.rowcount <= 0:
                                skipped_active.append(intention.intent_id)
                                continue
                        else:
                            if has_fire_tracking:
                                cur = hot_conn.execute(
                                    """
                                    UPDATE intentions
                                    SET domain = ?, title = ?, scope = ?,
                                        pin_kind = ?, pin_target = ?, pin_predicate_json = ?,
                                        pin_not_before = ?, pin_expires_at = ?,
                                        cancel_cues_json = ?, tags_json = ?,
                                        salience = ?, urgency = ?, status = ?,
                                        source_card_id = ?, evidence_note = ?,
                                        created_at = ?, updated_at = ?,
                                        embedding_blob = ?, embedding_dim = ?,
                                        fire_count = ?, last_fired_at = ?
                                    WHERE intent_id = ?
                                      AND status NOT IN ('formed', 'watching', 'staged')
                                    """,
                                    (
                                        intention.domain,
                                        intention.title,
                                        intention.scope,
                                        intention.pin.kind,
                                        intention.pin.target,
                                        pin_predicate_json,
                                        intention.pin.not_before,
                                        intention.pin.expires_at,
                                        cancel_cues_json,
                                        tags_json,
                                        intention.salience,
                                        intention.urgency,
                                        intention.status,
                                        intention.source_card_id,
                                        intention.evidence_note,
                                        intention.created_at,
                                        intention.updated_at,
                                        emb_blob,
                                        emb_dim,
                                        fire_count,
                                        last_fired_at,
                                        intention.intent_id,
                                    ),
                                )
                            else:
                                cur = hot_conn.execute(
                                    """
                                    UPDATE intentions
                                    SET domain = ?, title = ?, scope = ?,
                                        pin_kind = ?, pin_target = ?, pin_predicate_json = ?,
                                        pin_not_before = ?, pin_expires_at = ?,
                                        cancel_cues_json = ?, tags_json = ?,
                                        salience = ?, urgency = ?, status = ?,
                                        source_card_id = ?, evidence_note = ?,
                                        created_at = ?, updated_at = ?,
                                        embedding_blob = ?, embedding_dim = ?
                                    WHERE intent_id = ?
                                      AND status NOT IN ('formed', 'watching', 'staged')
                                    """,
                                    (
                                        intention.domain,
                                        intention.title,
                                        intention.scope,
                                        intention.pin.kind,
                                        intention.pin.target,
                                        pin_predicate_json,
                                        intention.pin.not_before,
                                        intention.pin.expires_at,
                                        cancel_cues_json,
                                        tags_json,
                                        intention.salience,
                                        intention.urgency,
                                        intention.status,
                                        intention.source_card_id,
                                        intention.evidence_note,
                                        intention.created_at,
                                        intention.updated_at,
                                        emb_blob,
                                        emb_dim,
                                        intention.intent_id,
                                    ),
                                )
                            if cur.rowcount <= 0:
                                skipped_active.append(intention.intent_id)
                                continue

                        if has_fts:
                            hot_conn.execute(
                                "DELETE FROM cylinder_fts WHERE intent_id = ?",
                                (intention.intent_id,),
                            )
                            hot_conn.execute(
                                """
                                INSERT INTO cylinder_fts (
                                    intent_id, domain, title_tokens, scope_tokens,
                                    tags_tokens, cancel_tokens
                                ) VALUES (?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    intention.intent_id,
                                    intention.domain,
                                    _tokens_str(intention.title),
                                    _tokens_str(intention.scope),
                                    _tokens_str(" ".join(intention.tags)),
                                    _tokens_str(" ".join(intention.cancel_cues)),
                                ),
                            )

                        if has_probes:
                            for probe in rec.get("probe_snapshots") or ():
                                hot_conn.execute(
                                    """
                                    INSERT OR REPLACE INTO probe_snapshots (
                                        probe_key, intent_id, target,
                                        value_json, value_digest, observed_at
                                    ) VALUES (?, ?, ?, ?, ?, ?)
                                    """,
                                    (
                                        probe["probe_key"],
                                        probe["intent_id"],
                                        probe["target"],
                                        probe["value_json"],
                                        probe["value_digest"],
                                        probe["observed_at"],
                                    ),
                                )

                        if has_transitions:
                            for tr in rec.get("transition_logs") or ():
                                exists_row = hot_conn.execute(
                                    """
                                    SELECT 1 FROM transition_log
                                    WHERE intent_id = ?
                                      AND from_status = ?
                                      AND to_status = ?
                                      AND reason = ?
                                      AND transitioned_at = ?
                                    LIMIT 1
                                    """,
                                    (
                                        tr["intent_id"],
                                        tr["from_status"],
                                        tr["to_status"],
                                        tr["reason"],
                                        tr["transitioned_at"],
                                    ),
                                ).fetchone()
                                if exists_row is None:
                                    hot_conn.execute(
                                        """
                                        INSERT INTO transition_log (
                                            intent_id, from_status, to_status,
                                            reason, detail_json, transitioned_at
                                        ) VALUES (?, ?, ?, ?, ?, ?)
                                        """,
                                        (
                                            tr["intent_id"],
                                            tr["from_status"],
                                            tr["to_status"],
                                            tr["reason"],
                                            tr.get("detail_json", "{}"),
                                            tr["transitioned_at"],
                                        ),
                                    )

                        restored_typed.append(intention)
                        require_verified = self._verify_seal_fn is not None or has_seals
                        if (
                            rec.get("seal_verified") is True
                            if require_verified
                            else rec.get("seal_verified") is not False
                        ):
                            reseal_typed.append(intention)
                        elif self._seal_fn is not None:
                            skipped_reseal_ids.append(intention.intent_id)

                    for mrec in verified["monologues"]:
                        tbl = _validate_sql_ident(str(mrec["table_name"]))
                        if not _table_exists(hot_conn, tbl):
                            continue
                        row_map = mrec["row"]
                        cols = [_validate_sql_ident(str(k)) for k in row_map.keys()]
                        col_sql = ", ".join(f'"{c}"' for c in cols)
                        placeholders = ", ".join("?" for _ in cols)
                        values = [_decode_sql_value(row_map[c]) for c in cols]
                        cur = hot_conn.execute(
                            f'INSERT OR IGNORE INTO "{tbl}" ({col_sql}) VALUES ({placeholders})',
                            values,
                        )
                        if cur.rowcount > 0:
                            restored_monologue_ids.append(str(mrec["monologue_id"]))
                        else:
                            skipped_monologues.append(str(mrec["monologue_id"]))

                    hot_conn.execute("COMMIT;")
                except Exception:
                    hot_conn.execute("ROLLBACK;")
                    raise

            resealed_count = 0
            if self._seal_fn is not None:
                for intention in reseal_typed:
                    self._seal_fn(intention)
                    resealed_count += 1

            return {
                "ok": True,
                "epoch_id": epoch_id,
                "restored_intentions": len(restored_typed),
                "restored_monologues": len(restored_monologue_ids),
                "resealed_count": resealed_count,
                "skipped_reseal_ids": skipped_reseal_ids,
                "intention_ids": [item.intent_id for item in restored_typed],
                "monologue_ids": restored_monologue_ids,
                "skipped_monologues": skipped_monologues,
                "skipped_active": skipped_active,
                "skipped_active_count": len(skipped_active),
            }


class EpochVaultPlugin:
    """Microkernel plugin exposing the ``epoch`` CLI command for cold-vault archival."""

    name: str = "epoch_vault"
    version: str = "1.0.0"

    def register_cli(self, kernel: Any) -> None:
        help_text = "Append-only SHA-256 verified epoch cold vault (scan|seal|verify|restore|list)"
        if hasattr(kernel, "register_cli_command"):
            kernel.register_cli_command(
                "epoch",
                self.handle_cli,
                help_text=help_text,
                plugin_name=self.name,
            )
            return
        if hasattr(kernel, "register_cli"):
            kernel.register_cli(
                "epoch",
                self.handle_cli,
                help_text=help_text,
                plugin_name=self.name,
            )
            return
        raise AttributeError("Kernel does not expose a CLI registration method")

    def _build_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(prog="rasen epoch", add_help=True)
        sub = parser.add_subparsers(dest="action", required=True)

        def _add_common(sp: argparse.ArgumentParser) -> None:
            sp.add_argument("--db", dest="db_path", default=None)
            sp.add_argument("--vault-dir", dest="vault_dir", default=None)

        p_scan = sub.add_parser("scan")
        _add_common(p_scan)
        p_scan.add_argument("--older-than-days", type=int, default=DEFAULT_OLDER_THAN_DAYS)
        p_scan.add_argument("--now", dest="now_iso", default=None)

        p_seal = sub.add_parser("seal")
        _add_common(p_seal)
        p_seal.add_argument("--older-than-days", type=int, default=DEFAULT_OLDER_THAN_DAYS)
        p_seal.add_argument("--now", dest="now_iso", default=None)

        p_verify = sub.add_parser("verify")
        _add_common(p_verify)

        p_list = sub.add_parser("list")
        _add_common(p_list)

        p_restore = sub.add_parser("restore")
        _add_common(p_restore)
        p_restore.add_argument("epoch_id")

        return parser

    def _resolve_vault(
        self,
        *,
        db_path: str | None,
        vault_dir: str | None,
        engine: Any | None = None,
    ) -> EpochColdVault:
        resolved_db: Path
        if db_path is not None:
            resolved_db = Path(db_path).expanduser().resolve()
        elif engine is not None and getattr(engine, "db_path", None) is not None:
            resolved_db = Path(engine.db_path).expanduser().resolve()
        elif engine is not None and getattr(engine, "home", None) is not None:
            resolved_db = (Path(engine.home) / "rasen_fuukin.db").resolve()
        else:
            resolved_db = (resolve_rasen_home() / "rasen_fuukin.db").resolve()

        resolved_vault_dir = resolve_epoch_vault_dir(engine, vault_dir=vault_dir)
        seal_fn: Callable[[TypedIntention], Any] | None = None
        verify_seal_fn: Callable[[TypedIntention], bool] | None = None
        if engine is not None:
            seal_store = getattr(engine, "seals", None) or getattr(engine, "seal_store", None)
            if seal_store is not None and callable(getattr(seal_store, "seal", None)):
                seal_fn = seal_store.seal
                verify_seal_fn = getattr(seal_store, "verify", None)
        return EpochColdVault(resolved_db, resolved_vault_dir, seal_fn=seal_fn, verify_seal_fn=verify_seal_fn)

    def handle_cli(
        self,
        args: Sequence[str],
        *,
        engine: Any | None = None,
    ) -> dict[str, Any]:
        parser = self._build_parser()
        ns = parser.parse_args(list(args))
        vault = self._resolve_vault(
            db_path=ns.db_path,
            vault_dir=ns.vault_dir,
            engine=engine,
        )
        if ns.action == "scan":
            return vault.scan_candidates(
                older_than_days=ns.older_than_days,
                now_iso=ns.now_iso,
            )
        if ns.action == "seal":
            return vault.seal_epoch(
                older_than_days=ns.older_than_days,
                now_iso=ns.now_iso,
            )
        if ns.action == "verify":
            return vault.verify_vault()
        if ns.action == "list":
            epochs = vault.list_epochs()
            return {"ok": True, "epoch_count": len(epochs), "epochs": epochs}
        if ns.action == "restore":
            return vault.restore_epoch(ns.epoch_id)
        raise ValueError(f"Unsupported epoch action: {ns.action!r}")


def create_plugin() -> EpochVaultPlugin:
    """Factory entry point returning an ``EpochVaultPlugin`` instance."""
    return EpochVaultPlugin()
