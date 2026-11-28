"""Safe read-only world probes plugin for rasen-fuukin.

Provides three read-only probes attachable to ``FuzetsuSandbox``:
- ``fs_snapshot``: File/directory digest or Markdown task checklist ``[x]`` count delta.
- ``sqlite_ro``: Read-only SQLite URI (``?mode=ro``) single-scalar query delta.
- ``loopback_json``: Strictly loopback-only HTTP(S) JSON endpoint delta with SSRF guard.
"""

from __future__ import annotations

from datetime import datetime, timezone
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import threading
from typing import Any, Mapping
import urllib.parse
import urllib.request

from rasen_fuukin.core.contracts import TypedIntention
from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.fuzetsu.sandbox import FuzetsuSandbox

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
BUILTIN_PROBE_TARGETS: tuple[str, ...] = ("fs_snapshot", "sqlite_ro", "loopback_json")

_MAX_FILE_HASH_BYTES: int = 4 * 1024 * 1024
_MAX_HTTP_RESPONSE_BYTES: int = 1 * 1024 * 1024
_MAX_HTTP_TIMEOUT_SEC: float = 5.0

_TASK_CHECKED_RE = re.compile(r"(?m)(?:^\s*[-*+]\s*\[[xX]\]|\|\s*\[[xX]\]\s*\|)")
_TASK_UNCHECKED_RE = re.compile(r"(?m)(?:^\s*[-*+]\s*\[\s\]|\|\s*\[\s\]\s*\|)")
_TASK_PROGRESS_RE = re.compile(r"(?m)(?:^\s*[-*+]\s*\[~\]|\|\s*\[~\]\s*\|)")

_FORBIDDEN_SQL_TOKENS_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|ATTACH|DETACH|PRAGMA|VACUUM|REPLACE|CREATE|REINDEX|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)\b",
    re.IGNORECASE,
)


def _canonical_digest(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _extract_voi(intent: TypedIntention, predicate: Mapping[str, Any]) -> float:
    raw = predicate.get("voi")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    return round(0.5 * (intent.salience + intent.urgency), 6)


def validate_loopback_url(url: str) -> urllib.parse.ParseResult:
    """Strictly validate that a URL targets a loopback HTTP(S) host to prevent SSRF."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("loopback_json url must be a non-empty string")
    raw = url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("loopback_json url contains forbidden control characters")

    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError(
            f"loopback_json only permits http/https schemes, got {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("loopback_json url must not contain embedded userinfo credentials")

    host = (parsed.hostname or "").strip().lower()
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"SSRF blocked: loopback_json host {host!r} is not in allowed loopback hosts "
            f"{sorted(ALLOWED_LOOPBACK_HOSTS)}"
        )
    # Touch port to ensure malformed ports fail fast with ValueError.
    _ = parsed.port
    return parsed


def _validate_sqlite_readonly_query(sql: str) -> str:
    if not isinstance(sql, str) or not sql.strip():
        raise ValueError("sqlite_ro query must be a non-empty SQL string")
    cleaned = sql.strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()
    if not cleaned:
        raise ValueError("sqlite_ro query must be a non-empty SQL string")
    if ";" in cleaned:
        raise ValueError("sqlite_ro permits only a single read-only SQL statement")
    if "--" in cleaned or "/*" in cleaned:
        raise ValueError("sqlite_ro rejects SQL comments for safety")
    upper_head = cleaned.lstrip().upper()
    if not (upper_head.startswith("SELECT ") or upper_head.startswith("WITH ")):
        raise ValueError("sqlite_ro only permits read-only SELECT/WITH queries")
    if _FORBIDDEN_SQL_TOKENS_RE.search(cleaned):
        raise ValueError("sqlite_ro rejected non-read-only SQL keyword")
    return cleaned


class _LoopbackOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that re-validates every hop against loopback SSRF rules."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_loopback_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ProbeStateCache:
    """Thread-safe snapshot cache with optional SQLite persistence via ``probe_snapshots``."""

    def __init__(self, hub: Any = None) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._hub = hub

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            existing = self._entries.get(key)
            if existing is not None:
                return dict(existing)
            if self._hub is None:
                return None
            if callable(getattr(self._hub, "fetchone", None)):
                row = self._hub.fetchone(
                    "SELECT value_json FROM probe_snapshots WHERE probe_key = ?",
                    (key,),
                )
            elif callable(getattr(self._hub, "locked", None)):
                with self._hub.locked() as conn:
                    row = conn.execute(
                        "SELECT value_json FROM probe_snapshots WHERE probe_key = ?",
                        (key,),
                    ).fetchone()
            else:
                row = self._hub.connection.execute(
                    "SELECT value_json FROM probe_snapshots WHERE probe_key = ?",
                    (key,),
                ).fetchone()
            if row is None:
                return None
            raw_json = row["value_json"] if isinstance(row, sqlite3.Row) else row[0]
            parsed = json.loads(raw_json)
            if not isinstance(parsed, dict):
                return None
            self._entries[key] = dict(parsed)
            return dict(parsed)

    def set(
        self,
        key: str,
        snapshot: Mapping[str, Any],
        *,
        intent_id: str = "",
        target: str = "",
    ) -> None:
        snapshot_copy = dict(snapshot)
        with self._lock:
            self._entries[key] = snapshot_copy
            if self._hub is None:
                return
            value_json = json.dumps(
                snapshot_copy,
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            )
            raw_digest = snapshot_copy.get("digest")
            value_digest = (
                raw_digest
                if isinstance(raw_digest, str) and raw_digest
                else _canonical_digest(snapshot_copy)
            )
            observed_at = _utc_now_iso()
            with self._hub.transaction() as conn:
                target_conn = conn if conn is not None else self._hub.connection
                target_conn.execute(
                    """
                    INSERT INTO probe_snapshots (
                        probe_key, intent_id, target, value_json, value_digest, observed_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(probe_key) DO UPDATE SET
                        intent_id = excluded.intent_id,
                        target = excluded.target,
                        value_json = excluded.value_json,
                        value_digest = excluded.value_digest,
                        observed_at = excluded.observed_at
                    """,
                    (key, intent_id, target, value_json, value_digest, observed_at),
                )

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def _hash_single_file(path: Path) -> tuple[str, int, int]:
    stat = path.stat()
    size = int(stat.st_size)
    mtime_ns = int(stat.st_mtime_ns)
    if size <= _MAX_FILE_HASH_BYTES:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    else:
        digest = hashlib.sha256(f"{size}:{mtime_ns}".encode("ascii")).hexdigest()
    return digest, size, mtime_ns


def _count_checklist_in_text(text: str) -> dict[str, int]:
    checked = len(_TASK_CHECKED_RE.findall(text))
    unchecked = len(_TASK_UNCHECKED_RE.findall(text))
    in_progress = len(_TASK_PROGRESS_RE.findall(text))
    return {
        "checked_count": checked,
        "unchecked_count": unchecked,
        "in_progress_count": in_progress,
        "total_tasks": checked + unchecked + in_progress,
    }


_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x400


def _is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if ``path`` is a symbolic link or Windows reparse point."""
    try:
        if path.is_symlink():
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
    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _is_posix_system_root_alias(node: Path) -> bool:
    """Allow standard OS root symlinks such as macOS ``/var -> private/var`` and ``/tmp -> private/tmp``."""
    if os.name == "nt":
        return False
    return node.parent == Path("/") and node.name in {"var", "tmp", "etc"}


def _reject_symlink_or_reparse_ancestors(path: Path, *, probe_name: str) -> Path:
    """Reject ``path`` if it or any ancestor component is a symlink or reparse point."""
    expanded = path.expanduser()
    candidate = (
        expanded if expanded.is_absolute() else Path(os.path.abspath(str(expanded)))
    )
    for node in (candidate, *candidate.parents):
        if node != candidate and _is_posix_system_root_alias(node):
            continue
        if _is_symlink_or_reparse_point(node):
            raise PermissionError(
                f"{probe_name} refuses symlink or reparse point: {node}"
            )
    return candidate


def _has_relative_symlink_or_reparse(entry: Path, root: Path) -> bool:
    """Return True if ``entry`` or any intermediate component below ``root`` is a symlink/reparse."""
    cur = entry
    while True:
        if _is_symlink_or_reparse_point(cur):
            return True
        if cur == root or cur.parent == cur:
            break
        cur = cur.parent
    return False


def _matches_dir_glob(rel_posix: str, name: str, glob_pattern: str) -> bool:
    norm_pat = glob_pattern.replace("\\", "/")
    if "/" not in norm_pat and "**" not in norm_pat:
        return fnmatch.fnmatch(name, norm_pat)
    return PurePosixPath(rel_posix).match(norm_pat)


def _iter_safe_dir_files(
    target_path: Path,
    *,
    glob_pattern: str,
    recursive: bool,
) -> list[Path]:
    """Enumerate regular files under ``target_path``, strictly skipping symlinks/reparse points."""
    matched: list[Path] = []
    if recursive:
        for dirpath, dirnames, filenames in os.walk(target_path, followlinks=False):
            base = Path(dirpath)
            dirnames[:] = [
                d
                for d in dirnames
                if not _is_symlink_or_reparse_point(base / d)
            ]
            for fname in filenames:
                fp = base / fname
                if _is_symlink_or_reparse_point(fp):
                    continue
                if _has_relative_symlink_or_reparse(fp, target_path):
                    continue
                rel_posix = fp.relative_to(target_path).as_posix()
                if _matches_dir_glob(rel_posix, fname, glob_pattern) and fp.is_file():
                    matched.append(fp)
    else:
        for entry in target_path.glob(glob_pattern):
            if _has_relative_symlink_or_reparse(entry, target_path):
                continue
            if entry.is_file():
                matched.append(entry)

    return sorted(matched, key=lambda p: p.relative_to(target_path).as_posix())


def _inspect_fs_target(
    target_path: Path,
    *,
    mode: str = "auto",
    glob_pattern: str = "*",
    recursive: bool = False,
) -> dict[str, Any]:
    if _is_symlink_or_reparse_point(target_path):
        raise PermissionError(
            f"fs_snapshot refuses symlink or reparse point: {target_path}"
        )
    if not target_path.exists():
        return {
            "exists": False,
            "kind": "missing",
            "path": str(target_path),
            "digest": _canonical_digest({"exists": False}),
            "file_count": 0,
            "checklist": None,
        }

    if target_path.is_file():
        file_digest, size, mtime_ns = _hash_single_file(target_path)
        checklist: dict[str, int] | None = None
        if mode == "task_checklist" or (
            mode == "auto" and target_path.suffix.lower() in {".md", ".markdown"}
        ):
            text = target_path.read_text(encoding="utf-8", errors="replace")
            counts = _count_checklist_in_text(text)
            if mode == "task_checklist" or counts["total_tasks"] > 0:
                checklist = counts
        return {
            "exists": True,
            "kind": "file",
            "path": str(target_path),
            "digest": file_digest,
            "size": size,
            "mtime_ns": mtime_ns,
            "file_count": 1,
            "checklist": checklist,
        }

    if target_path.is_dir():
        files = _iter_safe_dir_files(
            target_path,
            glob_pattern=glob_pattern,
            recursive=recursive,
        )
        manifest: list[dict[str, Any]] = []
        agg_checked = 0
        agg_unchecked = 0
        agg_progress = 0
        has_checklist = mode == "task_checklist"

        for file_path in files:
            rel = file_path.relative_to(target_path).as_posix()
            f_digest, f_size, _ = _hash_single_file(file_path)
            manifest.append({"rel": rel, "size": f_size, "digest": f_digest})
            if mode == "task_checklist" and file_path.suffix.lower() in {".md", ".markdown"}:
                text = file_path.read_text(encoding="utf-8", errors="replace")
                counts = _count_checklist_in_text(text)
                agg_checked += counts["checked_count"]
                agg_unchecked += counts["unchecked_count"]
                agg_progress += counts["in_progress_count"]

        checklist = (
            {
                "checked_count": agg_checked,
                "unchecked_count": agg_unchecked,
                "in_progress_count": agg_progress,
                "total_tasks": agg_checked + agg_unchecked + agg_progress,
            }
            if has_checklist
            else None
        )
        return {
            "exists": True,
            "kind": "dir",
            "path": str(target_path),
            "digest": _canonical_digest(manifest),
            "file_count": len(files),
            "checklist": checklist,
        }

    return {
        "exists": True,
        "kind": "other",
        "path": str(target_path),
        "digest": _canonical_digest({"kind": "other", "path": str(target_path)}),
        "file_count": 0,
        "checklist": None,
    }


def make_fs_snapshot_probe(state_cache: ProbeStateCache | None = None):
    """Create a read-only ``fs_snapshot`` probe callable."""
    cache = state_cache if state_cache is not None else ProbeStateCache()

    def _probe(intent: TypedIntention) -> dict[str, Any]:
        pred = intent.pin.predicate
        raw_path = pred.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("fs_snapshot predicate requires a non-empty 'path'")

        mode = str(pred.get("mode", "auto")).strip().lower()
        if mode not in {"auto", "fingerprint", "task_checklist"}:
            raise ValueError(f"Unsupported fs_snapshot mode: {mode!r}")

        glob_pattern = str(pred.get("glob", "*") or "*")
        recursive = bool(pred.get("recursive", False))
        trigger_on_first = bool(pred.get("trigger_on_first", False))

        safe_path = _reject_symlink_or_reparse_ancestors(
            Path(raw_path), probe_name="fs_snapshot"
        )
        resolved_path = safe_path.resolve()
        if _is_symlink_or_reparse_point(resolved_path):
            raise PermissionError(
                f"fs_snapshot refuses symlink or reparse point: {resolved_path}"
            )
        snapshot = _inspect_fs_target(
            resolved_path,
            mode=mode,
            glob_pattern=glob_pattern,
            recursive=recursive,
        )

        cache_key = f"fs_snapshot::{intent.intent_id}::{resolved_path}::{mode}::{glob_pattern}::{recursive}"
        prev = cache.get(cache_key)
        cache.set(
            cache_key,
            snapshot,
            intent_id=intent.intent_id,
            target=intent.pin.target,
        )

        current_checklist = snapshot["checklist"]
        prev_checklist = prev["checklist"] if prev is not None else None

        if mode == "task_checklist":
            current_marker: Any = (
                current_checklist["checked_count"] if current_checklist is not None else 0
            )
            if prev is not None:
                prev_marker: Any = (
                    prev_checklist["checked_count"] if prev_checklist is not None else 0
                )
                has_delta = current_marker != prev_marker
            elif "baseline" in pred:
                prev_marker = pred["baseline"]
                has_delta = current_marker != prev_marker
            else:
                prev_marker = None
                has_delta = trigger_on_first
            summary = (
                f"fs_snapshot checklist changed for {resolved_path.name}: "
                f"[x] {prev_marker} -> {current_marker}"
                if has_delta
                else f"fs_snapshot checklist steady for {resolved_path.name}: [x]={current_marker}"
            )
        else:
            current_marker = snapshot["digest"]
            if prev is not None:
                prev_marker = prev["digest"]
                has_delta = current_marker != prev_marker
            elif "baseline" in pred:
                prev_marker = pred["baseline"]
                has_delta = current_marker != prev_marker
            else:
                prev_marker = None
                has_delta = trigger_on_first

            if (
                has_delta
                and current_checklist is not None
                and prev_checklist is not None
                and current_checklist["checked_count"] != prev_checklist["checked_count"]
            ):
                summary = (
                    f"fs_snapshot task progress changed in {resolved_path.name}: "
                    f"[x] {prev_checklist['checked_count']} -> {current_checklist['checked_count']}"
                )
            elif has_delta:
                summary = f"fs_snapshot changed for {resolved_path.name} ({snapshot['kind']})"
            else:
                summary = f"fs_snapshot unchanged for {resolved_path.name}"

        facts: dict[str, Any] = {
            "probe": "fs_snapshot",
            "mode": mode,
            "path": str(resolved_path),
            "exists": snapshot["exists"],
            "kind": snapshot["kind"],
            "file_count": snapshot["file_count"],
            "digest": snapshot["digest"],
            "previous_digest": prev["digest"] if prev is not None else None,
            "checklist": current_checklist,
            "previous_checklist": prev_checklist,
        }
        return {
            "has_delta": has_delta,
            "summary": summary,
            "facts": facts,
            "voi": _extract_voi(intent, pred),
        }

    return _probe


def make_sqlite_ro_probe(state_cache: ProbeStateCache | None = None):
    """Create a read-only ``sqlite_ro`` URI (?mode=ro) scalar probe callable."""
    cache = state_cache if state_cache is not None else ProbeStateCache()

    def _probe(intent: TypedIntention) -> dict[str, Any]:
        pred = intent.pin.predicate
        raw_db = pred.get("db_path") or pred.get("path")
        raw_sql = pred.get("query") or pred.get("sql")
        if not isinstance(raw_db, str) or not raw_db.strip():
            raise ValueError("sqlite_ro predicate requires a non-empty 'db_path'")
        cleaned_sql = _validate_sqlite_readonly_query(str(raw_sql or ""))

        safe_db = _reject_symlink_or_reparse_ancestors(
            Path(raw_db), probe_name="sqlite_ro"
        )
        resolved_db = safe_db.resolve()
        if _is_symlink_or_reparse_point(resolved_db):
            raise PermissionError(
                f"sqlite_ro refuses symlink or reparse point: {resolved_db}"
            )
        if not resolved_db.is_file():
            raise FileNotFoundError(f"sqlite_ro database not found: {resolved_db}")

        params = pred.get("params", ())
        if isinstance(params, (str, bytes)) or not isinstance(params, (list, tuple)):
            raise ValueError("sqlite_ro 'params' must be a list or tuple")

        ro_uri = f"{resolved_db.as_uri()}?mode=ro"
        conn = sqlite3.connect(ro_uri, uri=True, timeout=2.0)
        try:
            conn.execute("PRAGMA query_only = ON")
            row = conn.execute(cleaned_sql, tuple(params)).fetchone()
            row_found = row is not None
            scalar_value = row[0] if row_found and len(row) > 0 else None
        finally:
            conn.close()

        trigger_on_first = bool(pred.get("trigger_on_first", False))
        value_digest = _canonical_digest({"row_found": row_found, "value": scalar_value})
        cache_key = f"sqlite_ro::{intent.intent_id}::{resolved_db}::{cleaned_sql}"
        prev = cache.get(cache_key)
        cache.set(
            cache_key,
            {"value": scalar_value, "row_found": row_found, "digest": value_digest},
            intent_id=intent.intent_id,
            target=intent.pin.target,
        )

        if prev is not None:
            previous_value = prev["value"]
            has_delta = value_digest != prev["digest"]
        elif "baseline" in pred:
            previous_value = pred["baseline"]
            has_delta = scalar_value != previous_value
        else:
            previous_value = None
            has_delta = trigger_on_first

        summary = (
            f"sqlite_ro scalar changed in {resolved_db.name}: {previous_value!r} -> {scalar_value!r}"
            if has_delta
            else f"sqlite_ro scalar steady in {resolved_db.name}: {scalar_value!r}"
        )
        facts: dict[str, Any] = {
            "probe": "sqlite_ro",
            "db_path": str(resolved_db),
            "uri": ro_uri,
            "query": cleaned_sql,
            "row_found": row_found,
            "value": scalar_value,
            "previous_value": previous_value,
        }
        return {
            "has_delta": has_delta,
            "summary": summary,
            "facts": facts,
            "voi": _extract_voi(intent, pred),
        }

    return _probe


def _resolve_json_path(payload: Any, json_path: str | None) -> Any:
    if not json_path:
        return payload
    current = payload
    for segment in json_path.split("."):
        part = segment.strip()
        if not part:
            continue
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(current):
                current = current[idx]
            else:
                return None
        else:
            return None
    return current


def make_loopback_json_probe(state_cache: ProbeStateCache | None = None):
    """Create a read-only ``loopback_json`` probe with strict loopback SSRF guard."""
    cache = state_cache if state_cache is not None else ProbeStateCache()

    def _probe(intent: TypedIntention) -> dict[str, Any]:
        pred = intent.pin.predicate
        raw_url = pred.get("url")
        parsed = validate_loopback_url(str(raw_url or ""))
        clean_url = parsed.geturl()

        raw_timeout = pred.get("timeout_sec", 2.0)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
            raise ValueError("loopback_json timeout_sec must be a positive number")
        timeout_sec = max(0.1, min(_MAX_HTTP_TIMEOUT_SEC, float(raw_timeout)))

        headers: dict[str, str] = {"Accept": "application/json", "User-Agent": "rasen-fuukin/probe"}
        extra_headers = pred.get("headers")
        if isinstance(extra_headers, Mapping):
            for k, v in extra_headers.items():
                if isinstance(k, str) and isinstance(v, str) and k.strip():
                    headers[k.strip()] = v

        req = urllib.request.Request(clean_url, headers=headers, method="GET")
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _LoopbackOnlyRedirectHandler(),
        )
        with opener.open(req, timeout=timeout_sec) as resp:
            status_code = int(getattr(resp, "status", 200))
            body_bytes = resp.read(_MAX_HTTP_RESPONSE_BYTES + 1)
            if len(body_bytes) > _MAX_HTTP_RESPONSE_BYTES:
                raise ValueError("loopback_json response exceeded 1 MiB safety limit")

        payload = json.loads(body_bytes.decode("utf-8"))
        json_path = pred.get("json_path") or pred.get("field")
        if json_path is not None and not isinstance(json_path, str):
            raise ValueError("loopback_json json_path must be a string")
        observed = _resolve_json_path(payload, json_path)
        observed_digest = _canonical_digest(observed)

        trigger_on_first = bool(pred.get("trigger_on_first", False))
        cache_key = f"loopback_json::{intent.intent_id}::{clean_url}::{json_path or ''}"
        prev = cache.get(cache_key)
        cache.set(
            cache_key,
            {"value": observed, "digest": observed_digest},
            intent_id=intent.intent_id,
            target=intent.pin.target,
        )

        if prev is not None:
            previous_value = prev["value"]
            has_delta = observed_digest != prev["digest"]
        elif "baseline" in pred:
            previous_value = pred["baseline"]
            has_delta = observed_digest != _canonical_digest(previous_value)
        else:
            previous_value = None
            has_delta = trigger_on_first

        summary = (
            f"loopback_json changed at {parsed.netloc}{parsed.path or '/'}"
            if has_delta
            else f"loopback_json steady at {parsed.netloc}{parsed.path or '/'}"
        )
        facts: dict[str, Any] = {
            "probe": "loopback_json",
            "url": clean_url,
            "host": parsed.hostname,
            "status_code": status_code,
            "json_path": json_path,
            "value": observed,
            "previous_value": previous_value,
            "digest": observed_digest,
        }
        return {
            "has_delta": has_delta,
            "summary": summary,
            "facts": facts,
            "voi": _extract_voi(intent, pred),
        }

    return _probe


def attach_builtin_probes(
    sandbox: FuzetsuSandbox,
    *,
    state_cache: ProbeStateCache | None = None,
    hub: Any = None,
    timeout_sec: float | None = None,
) -> tuple[str, ...]:
    """Attach ``fs_snapshot``, ``sqlite_ro``, and ``loopback_json`` onto a ``FuzetsuSandbox``."""
    if not isinstance(sandbox, FuzetsuSandbox):
        raise TypeError("sandbox must be a FuzetsuSandbox instance")
    cache = state_cache if state_cache is not None else ProbeStateCache(hub=hub)
    sandbox.register_probe(
        "fs_snapshot",
        make_fs_snapshot_probe(cache),
        read_only=True,
        timeout_sec=timeout_sec,
    )
    sandbox.register_probe(
        "sqlite_ro",
        make_sqlite_ro_probe(cache),
        read_only=True,
        timeout_sec=timeout_sec,
    )
    sandbox.register_probe(
        "loopback_json",
        make_loopback_json_probe(cache),
        read_only=True,
        timeout_sec=timeout_sec,
    )
    return BUILTIN_PROBE_TARGETS


class BuiltinProbesPlugin:
    """Official built-in plugin exposing safe read-only world probes."""

    name: str = "builtin_probes"

    def __init__(
        self,
        state_cache: ProbeStateCache | None = None,
        *,
        hub: Any = None,
    ) -> None:
        self.state_cache: ProbeStateCache = (
            state_cache if state_cache is not None else ProbeStateCache(hub=hub)
        )

    def attach(self, sandbox: FuzetsuSandbox, *, hub: Any = None) -> tuple[str, ...]:
        cache = self.state_cache if hub is None else ProbeStateCache(hub=hub)
        return attach_builtin_probes(sandbox, state_cache=cache)

    def register_cli(self, kernel: RasenKernel) -> None:
        kernel.register_cli(
            "probes",
            self._handle_cli,
            help_text="List built-in read-only world probes and SSRF/read-only safety rules.",
            plugin_name=self.name,
            replace=True,
        )

    def register_hooks(self, kernel: RasenKernel) -> None:
        kernel.register_hooks(
            "rasen.sandbox.attach",
            self._on_sandbox_attach,
            plugin_name=self.name,
        )

    def _on_sandbox_attach(self, payload: Any) -> tuple[str, ...] | None:
        sandbox = payload.get("sandbox") if isinstance(payload, Mapping) else payload
        if isinstance(sandbox, FuzetsuSandbox):
            return self.attach(sandbox)
        return None

    def _handle_cli(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {
            "plugin": self.name,
            "probes": list(BUILTIN_PROBE_TARGETS),
            "read_only": True,
            "allowed_loopback_hosts": sorted(ALLOWED_LOOPBACK_HOSTS),
        }


def create_plugin() -> BuiltinProbesPlugin:
    """Factory returning a fresh ``BuiltinProbesPlugin`` instance."""
    return BuiltinProbesPlugin()


__all__ = [
    "ALLOWED_LOOPBACK_HOSTS",
    "BUILTIN_PROBE_TARGETS",
    "BuiltinProbesPlugin",
    "ProbeStateCache",
    "attach_builtin_probes",
    "create_plugin",
    "make_fs_snapshot_probe",
    "make_loopback_json_probe",
    "make_sqlite_ro_probe",
    "validate_loopback_url",
]
