"""Idempotent cold-start historical importer plugin for ``rasen-fuukin``.

Provides:
- ``RasenBootstrapImporter``: SHA-256 fingerprint-deduplicated importer for
  unfinished task pack cards (``.agents/tasks/*/PLAN.md``), stage handoff
  checkpoint drafts (``.agents/checkpoints/*.md``), and session JSONL
  transcripts (``transcript.jsonl``). Physically skips binary media files,
  ``.user_uploaded`` paths, and symlinks / Windows reparse points without
  dereferencing them.
- ``BootstrapImporterPlugin`` & ``create_plugin``: microkernel plugin
  registering the ``import`` CLI command (``tasks`` | ``checkpoints`` |
  ``transcript``).
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
from typing import Any

from rasen_fuukin.core.contracts import LOCKED_DOMAINS, TriggerPin, TypedIntention

PLUGIN_NAME: str = "bootstrap_importer"

BINARY_MEDIA_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".heic",
        ".heif",
        ".avif",
        ".tif",
        ".tiff",
        ".mp4",
        ".mkv",
        ".avi",
        ".mov",
        ".webm",
        ".flv",
        ".wmv",
        ".mp3",
        ".wav",
        ".flac",
        ".m4a",
        ".ogg",
        ".aac",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".7z",
        ".exe",
        ".dll",
        ".bin",
    }
)

_DOMAIN_SET: frozenset[str] = frozenset(LOCKED_DOMAINS)
_FILE_ATTRIBUTE_REPARSE_POINT: int = int(
    getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
)
_HEADING_H2_RE = re.compile(r"(?m)^(?=##\s+)")
_TABLE_SEP_CELL_RE = re.compile(r"^:?-{2,}:?$")
_CARD_ID_CLEAN_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_TAG_CLEAN_RE = re.compile(r"[^a-z0-9_\-\u4e00-\u9fff]+")
_USER_ROLE_TOKENS: frozenset[str] = frozenset(
    {
        "user",
        "human",
        "user_explicit",
        "user_message",
        "user_turn",
    }
)

_FINGERPRINT_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS rasen_import_fingerprints (
        fingerprint TEXT PRIMARY KEY,
        source_kind TEXT NOT NULL,
        source_ref TEXT NOT NULL,
        imported_at TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_rasen_import_fingerprints_source
        ON rasen_import_fingerprints(source_kind, source_ref)
    """,
)

_FINGERPRINT_SCHEMA_SQL = ";\n".join(stmt.strip() for stmt in _FINGERPRINT_SCHEMA_STATEMENTS) + ";\n"

__all__ = [
    "PLUGIN_NAME",
    "BINARY_MEDIA_EXTENSIONS",
    "compute_import_fingerprint",
    "RasenBootstrapImporter",
    "BootstrapImporterPlugin",
    "create_plugin",
]


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _normalize_turn_iso(raw_ts: str | None, fallback_iso: str) -> str:
    """Validate an imported turn timestamp, falling back to ``fallback_iso`` on bad ISO-8601."""
    if not isinstance(raw_ts, str):
        return fallback_iso
    text = raw_ts.strip()
    if not text:
        return fallback_iso
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return fallback_iso
    if parsed.tzinfo is None:
        return (
            parsed.replace(tzinfo=timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    return text


def _is_binary_media_path(path: Path) -> bool:
    return path.suffix.lower() in BINARY_MEDIA_EXTENSIONS


def _is_user_uploaded_path(path: Path) -> bool:
    for part in path.parts:
        lowered = part.lower()
        if lowered == ".user_uploaded" or ".user_uploaded" in lowered:
            return True
    return False


def _is_reparse_or_symlink(path: Path) -> bool:
    """Detect symlinks, junctions, and Windows reparse points without following them."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True

    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                return True
        except OSError:
            return True

    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True

    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
        return True
    return False


def _unsafe_path_reason(path: Path) -> str | None:
    if _is_reparse_or_symlink(path):
        return "reparse_point_or_symlink"
    if _is_user_uploaded_path(path):
        return "user_uploaded_blocked"
    if _is_binary_media_path(path):
        return "binary_media_extension"
    return None


def compute_import_fingerprint(
    source_kind: str,
    source_ref: str,
    *parts: Any,
) -> str:
    """Compute a deterministic SHA-256 deduplication fingerprint."""
    canonical = json.dumps(
        [str(source_kind), str(source_ref), *[str(item) for item in parts]],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _normalize_tag(raw: str) -> str:
    cleaned = _TAG_CLEAN_RE.sub("-", raw.strip().lower()).strip("-")
    return cleaned[:48]


def _normalize_id_segment(raw: str) -> str:
    cleaned = _CARD_ID_CLEAN_RE.sub("_", raw.strip()).strip("_")
    return cleaned[:80] or "item"


def _split_markdown_sections(markdown_text: str) -> list[str]:
    cleaned = markdown_text.strip()
    if not cleaned:
        return []
    parts = [part.strip() for part in _HEADING_H2_RE.split(cleaned) if part.strip()]
    if len(parts) >= 2:
        return parts
    return [cleaned]


def _parse_plan_table_rows(markdown_text: str) -> list[dict[str, str]]:
    """Parse task progress table rows from a PLAN.md document."""
    parsed_rows: list[dict[str, str]] = []
    for raw_line in markdown_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("|") or "|" not in line[1:]:
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 3:
            continue
        if all(_TABLE_SEP_CELL_RE.match(cell.replace(" ", "")) for cell in cells if cell):
            continue

        status_raw = cells[0].strip()
        status_lower = status_raw.lower()
        if status_lower not in {"[ ]", "[~]", "[x]"}:
            continue

        card_id = cells[1].strip().strip("`").strip()
        if not card_id:
            continue

        card_file = cells[2].strip().strip("`").strip()
        goal = cells[-1].strip() if len(cells) >= 4 else ""
        if not goal:
            goal = card_file or card_id

        parsed_rows.append(
            {
                "status": status_lower,
                "card_id": card_id,
                "card_file": card_file,
                "goal": goal,
            }
        )
    return parsed_rows


def _extract_text_content(value: Any) -> str:
    """Extract plain text from string, list-of-blocks, or mapping payload without binary blocks."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        chunks: list[str] = []
        for item in value:
            if isinstance(item, str):
                text = item.strip()
                if text:
                    chunks.append(text)
            elif isinstance(item, Mapping):
                block_type = str(item.get("type") or "").strip().lower()
                if block_type in {"image", "image_url", "audio", "video", "file", "binary"}:
                    continue
                for key in ("text", "content", "value", "message"):
                    candidate = item.get(key)
                    if isinstance(candidate, str) and candidate.strip():
                        chunks.append(candidate.strip())
                        break
        return "\n".join(chunks).strip()
    if isinstance(value, Mapping):
        for key in ("text", "content", "message", "body", "user_message", "prompt"):
            if key in value:
                extracted = _extract_text_content(value.get(key))
                if extracted:
                    return extracted
    return ""


def _parse_user_transcript_record(record: Any) -> tuple[str, str, str | None] | None:
    """Return ``(role_tag, content, timestamp)`` for USER_EXPLICIT / user turns, or ``None``.

    Returns ``("__non_user__", "", None)`` when the record is a valid non-user turn
    (assistant/system/tool/etc.) so callers can distinguish skipped non-user lines from
    malformed lines.
    """
    if not isinstance(record, Mapping):
        return None

    payload = record.get("payload")
    payload_map: Mapping[str, Any] = payload if isinstance(payload, Mapping) else {}
    message = record.get("message")
    message_map: Mapping[str, Any] = message if isinstance(message, Mapping) else {}

    # Direct USER_EXPLICIT shorthand keys
    for explicit_key in ("USER_EXPLICIT", "user_explicit"):
        if explicit_key in record:
            text = _extract_text_content(record.get(explicit_key))
            if not text:
                return None
            raw_ts = (
                record.get("timestamp")
                or record.get("created_at")
                or payload_map.get("timestamp")
            )
            ts = str(raw_ts).strip() if isinstance(raw_ts, str) and raw_ts.strip() else None
            return "user_explicit", text, ts

    role_candidates = (
        record.get("role"),
        record.get("speaker"),
        record.get("author"),
        record.get("sender"),
        record.get("type"),
        record.get("kind"),
        record.get("event_type"),
        record.get("source"),
        message_map.get("role"),
        payload_map.get("role"),
        payload_map.get("speaker"),
        payload_map.get("type"),
        payload_map.get("kind"),
        payload_map.get("source"),
    )

    normalized_roles: list[str] = []
    for candidate in role_candidates:
        if isinstance(candidate, str) and candidate.strip():
            normalized_roles.append(candidate.strip().lower())

    if not normalized_roles:
        return None

    matched_user_role: str | None = None
    for token in normalized_roles:
        if token in _USER_ROLE_TOKENS or "user_explicit" in token:
            matched_user_role = token
            break

    if matched_user_role is None:
        return "__non_user__", "", None

    content = ""
    for source_map in (record, message_map, payload_map):
        for key in ("content", "text", "message", "body", "user_message", "prompt"):
            if key in source_map:
                extracted = _extract_text_content(source_map.get(key))
                if extracted:
                    content = extracted
                    break
        if content:
            break

    if not content:
        return None

    raw_ts = (
        record.get("timestamp")
        or record.get("created_at")
        or message_map.get("timestamp")
        or payload_map.get("timestamp")
        or payload_map.get("created_at")
    )
    ts = str(raw_ts).strip() if isinstance(raw_ts, str) and raw_ts.strip() else None
    return matched_user_role, content, ts


class RasenBootstrapImporter:
    """Idempotent cold-start historical importer backed by ``rasen_import_fingerprints``."""

    def __init__(self, engine: Any) -> None:
        if engine is None:
            raise ValueError("engine must not be None")
        self._engine = engine
        self._lock = threading.RLock()
        self._fallback_mem_conn: sqlite3.Connection | None = None
        self._ensure_fingerprint_table()

    def _resolve_db_hub(self) -> Any | None:
        cylinder = getattr(self._engine, "cylinder", None)
        for candidate in (
            getattr(self._engine, "db_hub", None),
            getattr(self._engine, "_db_hub", None),
            getattr(cylinder, "db_hub", None) if cylinder is not None else None,
            getattr(cylinder, "_db_hub", None) if cylinder is not None else None,
            getattr(cylinder, "_hub", None) if cylinder is not None else None,
        ):
            if candidate is not None and callable(getattr(candidate, "transaction", None)):
                return candidate
        return None

    def _resolve_shared_conn(self) -> sqlite3.Connection | None:
        cylinder = getattr(self._engine, "cylinder", None)
        conn = getattr(cylinder, "_conn", None) if cylinder is not None else None
        if isinstance(conn, sqlite3.Connection):
            return conn
        direct_conn = getattr(self._engine, "_conn", None)
        if isinstance(direct_conn, sqlite3.Connection):
            return direct_conn
        return None

    @contextmanager
    def _fingerprint_conn(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            hub = self._resolve_db_hub()
            if hub is not None:
                with hub.transaction() as conn:
                    yield conn
                return

            shared = self._resolve_shared_conn()
            if shared is not None:
                cylinder = getattr(self._engine, "cylinder", None)
                ext_lock = (
                    getattr(cylinder, "_lock", None)
                    or getattr(cylinder, "lock", None)
                    or getattr(self._engine, "_lock", None)
                    or getattr(self._engine, "lock", None)
                )
                lock_ctx = ext_lock if ext_lock is not None else nullcontext()
                with lock_ctx:
                    if shared.in_transaction:
                        shared.execute("SAVEPOINT rasen_import_fp")
                        try:
                            yield shared
                        except BaseException:
                            shared.execute("ROLLBACK TO SAVEPOINT rasen_import_fp")
                            shared.execute("RELEASE SAVEPOINT rasen_import_fp")
                            raise
                        else:
                            shared.execute("RELEASE SAVEPOINT rasen_import_fp")
                    else:
                        with shared:
                            yield shared
                return

            raw_db_path = getattr(self._engine, "db_path", None)
            if raw_db_path is not None:
                raw_str = str(raw_db_path)
                is_mem = raw_str == ":memory:" or raw_str.startswith("file::memory:")
                if not is_mem:
                    db_file = Path(raw_db_path)
                    db_file.parent.mkdir(parents=True, exist_ok=True)
                    conn = sqlite3.connect(str(db_file))
                    conn.row_factory = sqlite3.Row
                    try:
                        conn.execute("PRAGMA busy_timeout = 5000")
                        conn.execute("PRAGMA journal_mode = WAL")
                        with conn:
                            yield conn
                    finally:
                        conn.close()
                    return

            if self._fallback_mem_conn is None:
                self._fallback_mem_conn = sqlite3.connect(
                    ":memory:", check_same_thread=False
                )
                self._fallback_mem_conn.row_factory = sqlite3.Row
            with self._fallback_mem_conn:
                yield self._fallback_mem_conn

    def _ensure_fingerprint_table(self) -> None:
        with self._fingerprint_conn() as conn:
            for stmt in _FINGERPRINT_SCHEMA_STATEMENTS:
                conn.execute(stmt)

    def _has_fingerprint(self, fingerprint: str) -> bool:
        with self._fingerprint_conn() as conn:
            row = conn.execute(
                "SELECT 1 FROM rasen_import_fingerprints WHERE fingerprint = ? LIMIT 1",
                (fingerprint,),
            ).fetchone()
        return row is not None

    def _record_fingerprint(
        self,
        fingerprint: str,
        source_kind: str,
        source_ref: str,
        imported_at: str,
    ) -> None:
        with self._fingerprint_conn() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO rasen_import_fingerprints (
                    fingerprint, source_kind, source_ref, imported_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (fingerprint, source_kind, source_ref, imported_at),
            )

    def _collect_safe_files(
        self,
        root_dir: Path,
        *,
        match_fn: Any,
    ) -> tuple[list[Path], int]:
        matched: list[Path] = []
        skipped_unsafe = 0

        def _walk(current: Path) -> None:
            nonlocal skipped_unsafe
            entries = sorted(current.iterdir(), key=lambda p: p.name.lower())
            for entry in entries:
                if _is_reparse_or_symlink(entry):
                    skipped_unsafe += 1
                    continue
                if _is_user_uploaded_path(entry):
                    skipped_unsafe += 1
                    continue
                if entry.is_dir():
                    _walk(entry)
                    continue
                if _is_binary_media_path(entry):
                    skipped_unsafe += 1
                    continue
                if entry.is_file() and match_fn(entry):
                    matched.append(entry)

        _walk(root_dir)
        return matched, skipped_unsafe

    # ------------------------------------------------------------------
    # 1. Task packs importer (.agents/tasks/**/PLAN.md)
    # ------------------------------------------------------------------

    def import_tasks_dir(
        self,
        tasks_dir: Path | str,
        *,
        now_iso: str | None = None,
        domain: str = "proj",
        origin_trust: str = "user_verified",
    ) -> dict[str, Any]:
        """Scan ``PLAN.md`` task tables and mint ``state_delta`` intentions for ``[ ]`` / ``[~]`` rows."""
        if domain not in _DOMAIN_SET:
            raise ValueError(f"Invalid domain {domain!r}; expected one of: {LOCKED_DOMAINS}")

        root_dir = Path(tasks_dir)
        unsafe_reason = _unsafe_path_reason(root_dir)
        if unsafe_reason is not None:
            return {
                "ok": True,
                "source_kind": "tasks_dir",
                "source_dir": str(root_dir),
                "files_scanned": 0,
                "imported": 0,
                "skipped_completed": 0,
                "skipped_duplicates": 0,
                "skipped_invalid": 0,
                "skipped_unsafe": 1,
                "skipped_reason": unsafe_reason,
                "intent_ids": [],
            }
        if not root_dir.exists() or not root_dir.is_dir():
            raise FileNotFoundError(f"Tasks directory not found: {root_dir}")

        ts = _utc_now_iso() if now_iso is None else now_iso
        plan_files, skipped_unsafe = self._collect_safe_files(
            root_dir,
            match_fn=lambda p: p.name.lower() == "plan.md",
        )

        imported = 0
        skipped_completed = 0
        skipped_duplicates = 0
        skipped_invalid = 0
        intent_ids: list[str] = []

        for plan_file in plan_files:
            rel_posix = plan_file.relative_to(root_dir).as_posix()
            pack_id = (
                plan_file.parent.name
                if plan_file.parent != root_dir
                else root_dir.name
            )
            raw_text = plan_file.read_text(encoding="utf-8", errors="replace")
            rows = _parse_plan_table_rows(raw_text)

            for row in rows:
                status_token = row["status"]
                if status_token == "[x]":
                    skipped_completed += 1
                    continue

                card_id = row["card_id"]
                card_file = row["card_file"]
                goal = row["goal"]
                if not card_id or not goal:
                    skipped_invalid += 1
                    continue

                source_ref = f"{rel_posix}:{card_id}"
                fingerprint = compute_import_fingerprint(
                    "tasks_dir",
                    source_ref,
                    pack_id,
                    card_id,
                    goal,
                )
                if self._has_fingerprint(fingerprint):
                    skipped_duplicates += 1
                    continue

                norm_pack = _normalize_id_segment(pack_id)
                norm_card = _normalize_id_segment(card_id)
                intent_id = f"task:{norm_pack}:{norm_card}"

                tag_candidates = [
                    "task_pack",
                    _normalize_tag(pack_id),
                    _normalize_tag(card_id),
                ]
                tags = tuple(dict.fromkeys(tag for tag in tag_candidates if tag))

                is_in_progress = status_token == "[~]"
                intention = TypedIntention(
                    intent_id=intent_id,
                    domain=domain,
                    title=f"[{card_id}] {goal}"[:160],
                    scope=(
                        f"Task pack {pack_id} ({rel_posix}) card {card_id}"
                        f" ({card_file or card_id}) status {status_token}: {goal}"
                    ),
                    pin=TriggerPin(
                        kind="state_delta",
                        target=f"task_pack:{norm_pack}:{norm_card}",
                        predicate={
                            "source_kind": "tasks_dir",
                            "pack_id": pack_id,
                            "card_id": card_id,
                            "card_file": card_file,
                            "plan_rel_path": rel_posix,
                            "task_status": status_token,
                        },
                    ),
                    cancel_cues=("[x]", card_id),
                    tags=tags,
                    salience=0.8 if is_in_progress else 0.7,
                    urgency=0.65 if is_in_progress else 0.55,
                    status="watching",
                    created_at=ts,
                    updated_at=ts,
                )
                stored = self._engine.commit_intention(
                    intention,
                    origin_trust=origin_trust,
                )
                self._record_fingerprint(fingerprint, "tasks_dir", source_ref, ts)
                imported += 1
                intent_ids.append(stored.intent_id)

        return {
            "ok": True,
            "source_kind": "tasks_dir",
            "source_dir": str(root_dir),
            "files_scanned": len(plan_files),
            "imported": imported,
            "skipped_completed": skipped_completed,
            "skipped_duplicates": skipped_duplicates,
            "skipped_invalid": skipped_invalid,
            "skipped_unsafe": skipped_unsafe,
            "intent_ids": intent_ids,
        }

    # ------------------------------------------------------------------
    # 2. Checkpoints drafts importer (.agents/checkpoints/*.md)
    # ------------------------------------------------------------------

    def import_checkpoints_dir(
        self,
        checkpoints_dir: Path | str,
        *,
        now_iso: str | None = None,
        domain: str = "proj",
        origin_trust: str = "user_verified",
        auto_compile: bool = True,
    ) -> dict[str, Any]:
        """Scan ``*.md`` checkpoint drafts and feed deduplicated sections into ``engine.ingest_turn``."""
        if domain not in _DOMAIN_SET:
            raise ValueError(f"Invalid domain {domain!r}; expected one of: {LOCKED_DOMAINS}")

        root_dir = Path(checkpoints_dir)
        unsafe_reason = _unsafe_path_reason(root_dir)
        if unsafe_reason is not None:
            return {
                "ok": True,
                "source_kind": "checkpoints_dir",
                "source_dir": str(root_dir),
                "files_scanned": 0,
                "imported": 0,
                "skipped_duplicates": 0,
                "skipped_unsafe": 1,
                "skipped_reason": unsafe_reason,
                "compiled_count": 0,
                "compiled_ids": [],
                "cancelled_ids": [],
                "blocked_count": 0,
            }
        if not root_dir.exists() or not root_dir.is_dir():
            raise FileNotFoundError(f"Checkpoints directory not found: {root_dir}")

        ts = _utc_now_iso() if now_iso is None else now_iso
        md_files, skipped_unsafe = self._collect_safe_files(
            root_dir,
            match_fn=lambda p: p.suffix.lower() == ".md",
        )

        imported = 0
        skipped_duplicates = 0
        compiled_ids: list[str] = []
        cancelled_ids: list[str] = []
        blocked_count = 0

        for md_file in md_files:
            rel_posix = md_file.relative_to(root_dir).as_posix()
            raw_text = md_file.read_text(encoding="utf-8", errors="replace")
            sections = _split_markdown_sections(raw_text)
            for idx, section in enumerate(sections, start=1):
                source_ref = f"{rel_posix}#sec{idx}"
                fingerprint = compute_import_fingerprint(
                    "checkpoints_dir",
                    source_ref,
                    section,
                )
                if self._has_fingerprint(fingerprint):
                    skipped_duplicates += 1
                    continue

                report = self._engine.ingest_turn(
                    section,
                    now_iso=ts,
                    origin_trust=origin_trust,
                    auto_compile=auto_compile,
                    domain=domain,
                )
                self._record_fingerprint(fingerprint, "checkpoints_dir", source_ref, ts)
                imported += 1
                compiled_ids.extend(report.get("compiled_ids") or ())
                cancelled_ids.extend(report.get("cancelled_ids") or ())
                blocked_count += int(report.get("blocked_count") or 0)

        return {
            "ok": True,
            "source_kind": "checkpoints_dir",
            "source_dir": str(root_dir),
            "files_scanned": len(md_files),
            "imported": imported,
            "skipped_duplicates": skipped_duplicates,
            "skipped_unsafe": skipped_unsafe,
            "compiled_count": len(compiled_ids),
            "compiled_ids": compiled_ids,
            "cancelled_ids": cancelled_ids,
            "blocked_count": blocked_count,
        }

    # ------------------------------------------------------------------
    # 3. Transcript JSONL importer
    # ------------------------------------------------------------------

    def import_transcript_jsonl(
        self,
        jsonl_path: Path | str,
        *,
        now_iso: str | None = None,
        domain: str | None = None,
        origin_trust: str = "user_verified",
        auto_compile: bool = True,
    ) -> dict[str, Any]:
        """Extract ``USER_EXPLICIT`` / ``user`` turns from a JSONL transcript and ingest deduplicated turns."""
        if domain is not None and domain not in _DOMAIN_SET:
            raise ValueError(f"Invalid domain {domain!r}; expected one of: {LOCKED_DOMAINS}")

        target = Path(jsonl_path)
        unsafe_reason = _unsafe_path_reason(target)
        if unsafe_reason is not None:
            return {
                "ok": True,
                "source_kind": "transcript_jsonl",
                "source_path": str(target),
                "imported": 0,
                "skipped_duplicates": 0,
                "skipped_non_user": 0,
                "skipped_invalid": 0,
                "skipped_unsafe": 1,
                "skipped_reason": unsafe_reason,
                "compiled_count": 0,
                "compiled_ids": [],
                "cancelled_ids": [],
                "blocked_count": 0,
            }
        if not target.exists() or not target.is_file():
            raise FileNotFoundError(f"Transcript JSONL file not found: {target}")

        ts = _utc_now_iso() if now_iso is None else now_iso
        imported = 0
        skipped_duplicates = 0
        skipped_non_user = 0
        skipped_invalid = 0
        compiled_ids: list[str] = []
        cancelled_ids: list[str] = []
        blocked_count = 0

        with target.open("r", encoding="utf-8", errors="replace") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                except json.JSONDecodeError:
                    skipped_invalid += 1
                    continue

                parsed = _parse_user_transcript_record(record)
                if parsed is None:
                    skipped_invalid += 1
                    continue

                role_tag, content, turn_ts = parsed
                if role_tag == "__non_user__":
                    skipped_non_user += 1
                    continue

                source_ref = f"{target.name}#L{line_no}"
                fingerprint = compute_import_fingerprint(
                    "transcript_jsonl",
                    source_ref,
                    role_tag,
                    content,
                )
                if self._has_fingerprint(fingerprint):
                    skipped_duplicates += 1
                    continue

                effective_ts = _normalize_turn_iso(turn_ts, ts)
                try:
                    report = self._engine.ingest_turn(
                        content,
                        now_iso=effective_ts,
                        origin_trust=origin_trust,
                        auto_compile=auto_compile,
                        domain=domain,
                    )
                except ValueError:
                    if effective_ts == ts:
                        raise
                    report = self._engine.ingest_turn(
                        content,
                        now_iso=ts,
                        origin_trust=origin_trust,
                        auto_compile=auto_compile,
                        domain=domain,
                    )
                self._record_fingerprint(
                    fingerprint,
                    "transcript_jsonl",
                    source_ref,
                    ts,
                )
                imported += 1
                compiled_ids.extend(report.get("compiled_ids") or ())
                cancelled_ids.extend(report.get("cancelled_ids") or ())
                blocked_count += int(report.get("blocked_count") or 0)

        return {
            "ok": True,
            "source_kind": "transcript_jsonl",
            "source_path": str(target),
            "imported": imported,
            "skipped_duplicates": skipped_duplicates,
            "skipped_non_user": skipped_non_user,
            "skipped_invalid": skipped_invalid,
            "skipped_unsafe": 0,
            "compiled_count": len(compiled_ids),
            "compiled_ids": compiled_ids,
            "cancelled_ids": cancelled_ids,
            "blocked_count": blocked_count,
        }


class BootstrapImporterPlugin:
    """Microkernel plugin exposing the ``import`` CLI command for historical cold-start ingestion."""

    name: str = PLUGIN_NAME
    version: str = "1.0.0"

    def register_cli(self, kernel: Any) -> None:
        help_text = (
            "Idempotent historical cold-start importer (tasks|checkpoints|transcript)"
        )
        if hasattr(kernel, "register_cli_command"):
            kernel.register_cli_command(
                "import",
                self.handle_cli,
                help_text=help_text,
                plugin_name=self.name,
            )
            return
        if hasattr(kernel, "register_cli"):
            kernel.register_cli(
                "import",
                self.handle_cli,
                help_text=help_text,
                plugin_name=self.name,
            )
            return
        raise AttributeError("Kernel does not expose a CLI registration method")

    def _build_subcommand_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(prog="rasen import", add_help=True)
        sub = parser.add_subparsers(dest="source", required=True)

        def _add_common(sp: argparse.ArgumentParser) -> None:
            sp.add_argument("--home", dest="home", default=None)
            sp.add_argument("--db", dest="db_path", default=None)
            sp.add_argument("--now", dest="now_iso", default=None)

        p_tasks = sub.add_parser("tasks")
        _add_common(p_tasks)
        p_tasks.add_argument("tasks_dir")
        p_tasks.add_argument("--domain", default="proj", choices=LOCKED_DOMAINS)

        p_ckpts = sub.add_parser("checkpoints")
        _add_common(p_ckpts)
        p_ckpts.add_argument("checkpoints_dir")
        p_ckpts.add_argument("--domain", default="proj", choices=LOCKED_DOMAINS)
        p_ckpts.add_argument("--no-compile", dest="auto_compile", action="store_false")

        p_trans = sub.add_parser("transcript")
        _add_common(p_trans)
        p_trans.add_argument("jsonl_path")
        p_trans.add_argument("--domain", default=None, choices=LOCKED_DOMAINS)
        p_trans.add_argument("--no-compile", dest="auto_compile", action="store_false")

        return parser

    def _build_combined_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(prog="rasen import", add_help=True)
        parser.add_argument("--home", dest="home", default=None)
        parser.add_argument("--db", dest="db_path", default=None)
        parser.add_argument("--now", dest="now_iso", default=None)
        parser.add_argument("--domain", default="proj", choices=LOCKED_DOMAINS)
        parser.add_argument("--no-compile", dest="auto_compile", action="store_false")
        parser.add_argument("--tasks-dir", dest="tasks_dir", default=None)
        parser.add_argument("--checkpoints-dir", dest="checkpoints_dir", default=None)
        parser.add_argument(
            "--transcript",
            "--transcript-jsonl",
            dest="jsonl_path",
            default=None,
        )
        return parser

    def _dispatch_subcommand(
        self,
        ns: argparse.Namespace,
        importer: RasenBootstrapImporter,
    ) -> dict[str, Any]:
        if ns.source == "tasks":
            return importer.import_tasks_dir(
                ns.tasks_dir,
                now_iso=ns.now_iso,
                domain=ns.domain,
            )
        if ns.source == "checkpoints":
            return importer.import_checkpoints_dir(
                ns.checkpoints_dir,
                now_iso=ns.now_iso,
                domain=ns.domain,
                auto_compile=ns.auto_compile,
            )
        if ns.source == "transcript":
            return importer.import_transcript_jsonl(
                ns.jsonl_path,
                now_iso=ns.now_iso,
                domain=ns.domain,
                auto_compile=ns.auto_compile,
            )
        raise ValueError(f"Unsupported import source: {ns.source!r}")

    def _dispatch_combined(
        self,
        ns: argparse.Namespace,
        importer: RasenBootstrapImporter,
    ) -> dict[str, Any]:
        reports: dict[str, dict[str, Any]] = {}
        if ns.tasks_dir:
            reports["tasks"] = importer.import_tasks_dir(
                ns.tasks_dir,
                now_iso=ns.now_iso,
                domain=ns.domain,
            )
        if ns.checkpoints_dir:
            reports["checkpoints"] = importer.import_checkpoints_dir(
                ns.checkpoints_dir,
                now_iso=ns.now_iso,
                domain=ns.domain,
                auto_compile=ns.auto_compile,
            )
        if ns.jsonl_path:
            reports["transcript"] = importer.import_transcript_jsonl(
                ns.jsonl_path,
                now_iso=ns.now_iso,
                domain=ns.domain,
                auto_compile=ns.auto_compile,
            )
        if not reports:
            raise ValueError(
                "At least one of --tasks-dir, --checkpoints-dir, or --transcript is required"
            )
        return {
            "ok": True,
            "sources": list(reports.keys()),
            "imported": sum(int(r.get("imported", 0)) for r in reports.values()),
            "skipped_duplicates": sum(
                int(r.get("skipped_duplicates", 0)) for r in reports.values()
            ),
            "skipped_unsafe": sum(
                int(r.get("skipped_unsafe", 0)) for r in reports.values()
            ),
            "reports": reports,
        }

    def handle_cli(
        self,
        args: Sequence[str],
        *,
        engine: Any | None = None,
    ) -> dict[str, Any]:
        arg_list = list(args)
        use_subcommand = bool(
            arg_list and arg_list[0] in {"tasks", "checkpoints", "transcript"}
        )
        parser = (
            self._build_subcommand_parser()
            if use_subcommand
            else self._build_combined_parser()
        )
        ns = parser.parse_args(arg_list)

        def _run(target_engine: Any) -> dict[str, Any]:
            importer = RasenBootstrapImporter(target_engine)
            if use_subcommand:
                return self._dispatch_subcommand(ns, importer)
            return self._dispatch_combined(ns, importer)

        if engine is not None:
            return _run(engine)

        from rasen_fuukin.engine import RasenEngine

        with RasenEngine(
            home=ns.home,
            db_path=ns.db_path,
            load_plugins=False,
        ) as owned_engine:
            return _run(owned_engine)


def create_plugin() -> BootstrapImporterPlugin:
    """Factory entry point returning a ``BootstrapImporterPlugin`` instance."""
    return BootstrapImporterPlugin()
