"""Win32 lock-free shared tail reader, 250s KV cooling piggyback, and 200K cliff radar."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
import errno
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Iterator, Mapping
import uuid

TAIL_READ_BYTES: int = 16 * 1024
DEFAULT_MAX_SYNC_BYTES: int = 4 * 1024 * 1024
HOT_GRACE_SEC: float = 5.0
COOLING_START_SEC: float = 190.0
CACHE_SAFE_TTL_SEC: float = 250.0
CLIFF_WARN_TOKENS: int = 180_000
CLIFF_HARD_TOKENS: int = 200_000

THERMAL_STATE_HOT: str = "HOT"
THERMAL_STATE_WARM: str = "WARM"
THERMAL_STATE_COOLING_WINDOW: str = "COOLING_WINDOW"
THERMAL_STATE_COLD: str = "COLD"

FILE_ATTRIBUTE_REPARSE_POINT: int = 0x400

_FORBIDDEN_MEDIA_SUFFIXES: frozenset[str] = frozenset(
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
    }
)
_FORBIDDEN_PATH_TOKEN: str = ".user_uploaded"
_CURSOR_FILENAME: str = "thermal_cursors.json"

_GENERIC_READ: int = 0x80000000
_FILE_SHARE_READ: int = 0x00000001
_FILE_SHARE_WRITE: int = 0x00000002
_FILE_SHARE_DELETE: int = 0x00000004
_OPEN_EXISTING: int = 3
_FILE_ATTRIBUTE_NORMAL: int = 0x00000080
_FILE_FLAG_OPEN_REPARSE_POINT: int = 0x00200000
_FILE_BEGIN: int = 0

_TOKEN_COUNT_KEYS: tuple[str, ...] = (
    "total_tokens",
    "context_tokens",
    "prompt_tokens",
    "input_tokens",
    "estimated_tokens",
)
_NESTED_TOKEN_CONTAINERS: tuple[str, ...] = (
    "usage",
    "token_usage",
    "usage_metadata",
    "usageMetadata",
    "metadata",
    "metrics",
)


def _is_forbidden_media_path(path: Path) -> bool:
    if path.suffix.lower() in _FORBIDDEN_MEDIA_SUFFIXES:
        return True
    for part in path.parts:
        if _FORBIDDEN_PATH_TOKEN in part.lower():
            return True
    return False


def has_reparse_or_symlink(path: Path | str) -> bool:
    """Return True if path is a symbolic link or Windows reparse point."""
    target = Path(path)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def _validate_safe_transcript_path(path: Path | str) -> Path:
    target = Path(path)
    if _is_forbidden_media_path(target):
        raise PermissionError(
            f"Refusing to access restricted media or upload path: {target.name}"
        )
    if has_reparse_or_symlink(target):
        raise PermissionError(
            f"Refusing to follow symlink or reparse point: {target.name}"
        )
    return target


def _compute_read_window(
    file_size: int,
    *,
    offset: int | None = None,
    max_bytes: int | None = None,
) -> tuple[int, int, bool]:
    """Compute (read_offset, to_read, truncated_head) for tail or range reads."""
    if file_size <= 0:
        return 0, 0, False

    if offset is not None:
        start = max(0, int(offset))
        if start >= file_size:
            return start, 0, False
        available = file_size - start
        if max_bytes is not None:
            if max_bytes <= 0:
                return start, 0, False
            to_read = min(available, int(max_bytes))
        else:
            to_read = available
        return start, to_read, False

    limit = TAIL_READ_BYTES if max_bytes is None else int(max_bytes)
    if limit <= 0:
        return file_size, 0, False

    truncated_head = file_size > limit
    if truncated_head:
        read_offset = file_size - limit - 1
        to_read = limit + 1
    else:
        read_offset = 0
        to_read = file_size
    return read_offset, to_read, truncated_head


def _read_raw_shared(
    path: Path,
    *,
    offset: int | None = None,
    max_bytes: int | None = None,
) -> tuple[bytes, int, bool]:
    """Read bytes without exclusive locking on Win32 or POSIX."""
    if sys.platform == "win32":
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        create_file = kernel32.CreateFileW
        create_file.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        create_file.restype = wintypes.HANDLE

        get_file_size_ex = kernel32.GetFileSizeEx
        get_file_size_ex.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_longlong),
        ]
        get_file_size_ex.restype = wintypes.BOOL

        set_file_pointer_ex = kernel32.SetFilePointerEx
        set_file_pointer_ex.argtypes = [
            wintypes.HANDLE,
            ctypes.c_longlong,
            ctypes.POINTER(ctypes.c_longlong),
            wintypes.DWORD,
        ]
        set_file_pointer_ex.restype = wintypes.BOOL

        read_file = kernel32.ReadFile
        read_file.argtypes = [
            wintypes.HANDLE,
            wintypes.LPVOID,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPVOID,
        ]
        read_file.restype = wintypes.BOOL

        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        invalid_handle = ctypes.c_void_p(-1).value
        share_mode = _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE
        flags = _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT

        handle = create_file(
            os.fspath(path),
            _GENERIC_READ,
            share_mode,
            None,
            _OPEN_EXISTING,
            flags,
            None,
        )
        if handle == invalid_handle or not handle:
            raise ctypes.WinError(ctypes.get_last_error())

        try:
            size_val = ctypes.c_longlong(0)
            if not get_file_size_ex(handle, ctypes.byref(size_val)):
                raise ctypes.WinError(ctypes.get_last_error())
            file_size = int(size_val.value)
            read_offset, to_read, truncated_head = _compute_read_window(
                file_size,
                offset=offset,
                max_bytes=max_bytes,
            )
            if to_read <= 0:
                return b"", file_size, False

            if read_offset > 0:
                new_pos = ctypes.c_longlong(0)
                if not set_file_pointer_ex(
                    handle,
                    ctypes.c_longlong(read_offset),
                    ctypes.byref(new_pos),
                    _FILE_BEGIN,
                ):
                    raise ctypes.WinError(ctypes.get_last_error())

            chunks: list[bytes] = []
            remaining = to_read
            while remaining > 0:
                buf = ctypes.create_string_buffer(remaining)
                bytes_read = wintypes.DWORD(0)
                ok = read_file(
                    handle,
                    buf,
                    remaining,
                    ctypes.byref(bytes_read),
                    None,
                )
                if not ok:
                    raise ctypes.WinError(ctypes.get_last_error())
                count = int(bytes_read.value)
                if count <= 0:
                    break
                chunks.append(buf.raw[:count])
                remaining -= count

            return b"".join(chunks), file_size, truncated_head
        finally:
            close_handle(handle)

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError(
                f"Refusing to follow symlink or reparse point: {path.name}"
            ) from exc
        raise

    try:
        file_size = int(os.fstat(fd).st_size)
        read_offset, to_read, truncated_head = _compute_read_window(
            file_size,
            offset=offset,
            max_bytes=max_bytes,
        )
        if to_read <= 0:
            return b"", file_size, False

        if read_offset > 0:
            os.lseek(fd, read_offset, os.SEEK_SET)

        chunks = []
        remaining = to_read
        while remaining > 0:
            piece = os.read(fd, remaining)
            if not piece:
                break
            chunks.append(piece)
            remaining -= len(piece)

        return b"".join(chunks), file_size, truncated_head
    finally:
        os.close(fd)


def read_tail_text(
    path: Path | str,
    *,
    max_bytes: int = TAIL_READ_BYTES,
) -> tuple[str, int, bool]:
    """Read complete lines from the tail of a transcript file without locking it."""
    target = _validate_safe_transcript_path(path)
    raw, file_size, truncated_head = _read_raw_shared(target, max_bytes=max_bytes)
    if truncated_head and raw:
        if raw[0:1] == b"\n":
            raw = raw[1:]
        else:
            newline_idx = raw.find(b"\n")
            if newline_idx >= 0:
                raw = raw[newline_idx + 1 :]
            else:
                raw = raw[1:]
    return raw.decode("utf-8", errors="replace"), file_size, truncated_head


def classify_thermal_state(idle_sec: float) -> str:
    """Classify idle seconds into HOT, WARM, COOLING_WINDOW, or COLD."""
    clamped = max(0.0, float(idle_sec))
    if clamped < HOT_GRACE_SEC:
        return THERMAL_STATE_HOT
    if clamped < COOLING_START_SEC:
        return THERMAL_STATE_WARM
    if clamped <= CACHE_SAFE_TTL_SEC:
        return THERMAL_STATE_COOLING_WINDOW
    return THERMAL_STATE_COLD


def _extract_tokens_from_mapping(payload: Mapping[str, Any]) -> int | None:
    best: int | None = None
    for key in _TOKEN_COUNT_KEYS:
        value = payload.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
            candidate = int(value)
            if best is None or candidate > best:
                best = candidate

    for container_key in _NESTED_TOKEN_CONTAINERS:
        nested = payload.get(container_key)
        if isinstance(nested, Mapping):
            nested_val = _extract_tokens_from_mapping(nested)
            if nested_val is not None and (best is None or nested_val > best):
                best = nested_val

    if best is None:
        in_tok = payload.get("input_tokens")
        out_tok = payload.get("output_tokens")
        if (
            isinstance(in_tok, (int, float))
            and isinstance(out_tok, (int, float))
            and not isinstance(in_tok, bool)
            and not isinstance(out_tok, bool)
        ):
            best = max(0, int(in_tok) + int(out_tok))
    return best


def estimate_context_tokens(tail_text: str, file_size: int) -> int:
    """Estimate session context token count from tail JSONL usage or file byte size."""
    for line in reversed(tail_text.splitlines()):
        stripped = line.strip()
        if not stripped or not stripped.startswith("{"):
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, Mapping):
            extracted = _extract_tokens_from_mapping(parsed)
            if extracted is not None:
                return extracted
    if file_size <= 0:
        return 0
    return max(1, int(file_size) // 4)


def _build_cliff_alert(estimated_tokens: int) -> dict[str, Any] | None:
    if estimated_tokens < CLIFF_WARN_TOKENS:
        return None
    is_critical = estimated_tokens >= CLIFF_HARD_TOKENS
    severity = "CRITICAL" if is_critical else "HIGH"
    priority = "P0" if is_critical else "P1"
    tokens_to_cliff = max(0, CLIFF_HARD_TOKENS - estimated_tokens)
    if is_critical:
        message = (
            f"Context cliff breached ({estimated_tokens:,} >= {CLIFF_HARD_TOKENS:,} tokens); "
            "trigger immediate handoff and flush."
        )
    else:
        message = (
            f"Approaching 200K context cliff ({estimated_tokens:,} / {CLIFF_HARD_TOKENS:,} tokens; "
            f"{tokens_to_cliff:,} remaining); prepare checkpoint handoff."
        )
    return {
        "severity": severity,
        "priority": priority,
        "estimated_tokens": estimated_tokens,
        "warn_threshold": CLIFF_WARN_TOKENS,
        "hard_threshold": CLIFF_HARD_TOKENS,
        "tokens_to_cliff": tokens_to_cliff,
        "message": message,
    }


_CURSOR_THREAD_LOCKS: dict[str, threading.RLock] = {}
_CURSOR_THREAD_LOCKS_GUARD = threading.Lock()
_CURSOR_LOCK_TIMEOUT_SEC: float = 5.0


def _get_cursor_thread_lock(lock_path: Path) -> threading.RLock:
    key = os.path.normcase(str(lock_path.resolve()))
    with _CURSOR_THREAD_LOCKS_GUARD:
        lock = _CURSOR_THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _CURSOR_THREAD_LOCKS[key] = lock
        return lock


@contextmanager
def _cursor_file_lock(
    cursor_path: Path,
    *,
    timeout_sec: float = _CURSOR_LOCK_TIMEOUT_SEC,
) -> Iterator[None]:
    """Acquire both process-local thread lock and cross-process file lock for cursor JSON."""
    cursor_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = cursor_path.parent / f".{cursor_path.name}.lock"
    thread_lock = _get_cursor_thread_lock(lock_path)
    with thread_lock:
        fh = lock_path.open("a+b")
        locked = False
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"\0")
                fh.flush()
            deadline = time.monotonic() + max(0.1, float(timeout_sec))
            if sys.platform == "win32":
                import msvcrt

                while True:
                    try:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(
                                f"Timed out acquiring cursor lock: {lock_path}"
                            )
                        time.sleep(0.01)
            else:
                import fcntl

                while True:
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(
                                f"Timed out acquiring cursor lock: {lock_path}"
                            )
                        time.sleep(0.01)
            yield
        finally:
            if locked:
                try:
                    if sys.platform == "win32":
                        import msvcrt

                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                fh.close()
            except OSError:
                pass


def _atomic_write_json(target_path: Path, payload: Mapping[str, Any]) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target_path.parent),
        prefix=f".{target_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                os.replace(tmp_path, target_path)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                if attempt < 4:
                    time.sleep(0.01 * (attempt + 1))
        if last_err is not None:
            raise last_err
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class ThermalRadar:
    """Lock-free transcript thermal state machine, KV cooling piggyback, and cliff radar."""

    def __init__(
        self,
        home: Path | str,
        *,
        clock: Callable[[], float] | None = None,
        max_sync_bytes: int = DEFAULT_MAX_SYNC_BYTES,
    ) -> None:
        if isinstance(max_sync_bytes, bool) or not isinstance(max_sync_bytes, int):
            raise TypeError("max_sync_bytes must be a positive integer")
        if max_sync_bytes <= 0:
            raise ValueError("max_sync_bytes must be > 0")
        self._max_sync_bytes = max_sync_bytes
        self.home: Path = Path(home)
        self.cursor_path: Path = self.home / _CURSOR_FILENAME
        self._clock: Callable[[], float] = clock if clock is not None else time.time

    def _now(self, now_epoch: float | None = None) -> float:
        return float(self._clock() if now_epoch is None else now_epoch)

    def _cursor_key(self, path: Path) -> str:
        return os.path.normcase(str(path.resolve()))

    def _load_cursors_unlocked(self) -> dict[str, dict[str, Any]]:
        if not self.cursor_path.exists():
            return {}
        try:
            raw = self.cursor_path.read_text(encoding="utf-8")
            if not raw.strip():
                return {}
            parsed = json.loads(raw)
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(parsed, dict):
            return {}
        cursors = parsed.get("cursors")
        if isinstance(cursors, dict):
            return {
                str(k): dict(v)
                for k, v in cursors.items()
                if isinstance(v, Mapping)
            }
        return {}

    def _load_cursors(self) -> dict[str, dict[str, Any]]:
        with _cursor_file_lock(self.cursor_path):
            return self._load_cursors_unlocked()

    def _save_cursors_unlocked(self, cursors: Mapping[str, Mapping[str, Any]]) -> None:
        payload = {
            "version": 1,
            "updated_at": round(self._now(), 3),
            "cursors": {str(k): dict(v) for k, v in cursors.items()},
        }
        _atomic_write_json(self.cursor_path, payload)

    def _save_cursors(self, cursors: Mapping[str, Mapping[str, Any]]) -> None:
        with _cursor_file_lock(self.cursor_path):
            merged = self._load_cursors_unlocked()
            for k, v in cursors.items():
                merged[str(k)] = dict(v)
            self._save_cursors_unlocked(merged)

    def _update_cursor_entry(
        self,
        key: str,
        entry: Mapping[str, Any],
        *,
        preserve_existing_offset: bool = False,
    ) -> None:
        with _cursor_file_lock(self.cursor_path):
            disk_cursors = self._load_cursors_unlocked()
            k = str(key)
            updated = dict(disk_cursors.get(k, {}))
            if preserve_existing_offset and "offset" in updated:
                existing_offset = updated["offset"]
                updated.update(dict(entry))
                updated["offset"] = existing_offset
            else:
                updated.update(dict(entry))
            disk_cursors[k] = updated
            self._save_cursors_unlocked(disk_cursors)

    def get_cursor(self, path: Path | str) -> dict[str, Any]:
        """Return persisted cursor metadata for ``path`` (empty dict if unseen)."""
        target = _validate_safe_transcript_path(path)
        cursors = self._load_cursors()
        return dict(cursors.get(self._cursor_key(target), {}))

    def probe_transcript(
        self,
        path: Path | str,
        *,
        now_epoch: float | None = None,
        persist: bool = False,
    ) -> dict[str, Any]:
        """Inspect transcript thermal state, KV cooling window, and 180K/200K context cliff."""
        target = _validate_safe_transcript_path(path)
        now = self._now(now_epoch)

        if not target.exists():
            return {
                "path": str(target),
                "exists": False,
                "file_size": 0,
                "mtime_epoch": None,
                "thermal_state": THERMAL_STATE_COLD,
                "idle_sec": CACHE_SAFE_TTL_SEC,
                "remaining_ttl_sec": 0.0,
                "estimated_tokens": 0,
                "cliff_warning": False,
                "cliff_critical": False,
                "cliff_level": "SAFE",
                "cliff_alert": None,
                "should_piggyback": False,
                "recommended_action": "MISSING",
                "cursor_offset": 0,
                "pending_bytes": 0,
            }

        st = os.lstat(target)
        mtime_epoch = float(st.st_mtime)
        idle_sec = max(0.0, now - mtime_epoch)
        thermal_state = classify_thermal_state(idle_sec)
        remaining_ttl_sec = max(0.0, CACHE_SAFE_TTL_SEC - idle_sec)
        should_piggyback = thermal_state == THERMAL_STATE_COOLING_WINDOW

        tail_text, file_size, _ = read_tail_text(target, max_bytes=TAIL_READ_BYTES)
        estimated_tokens = estimate_context_tokens(tail_text, file_size)
        cliff_warning = estimated_tokens >= CLIFF_WARN_TOKENS
        cliff_critical = estimated_tokens >= CLIFF_HARD_TOKENS
        cliff_level = (
            "CRITICAL" if cliff_critical else ("WARNING" if cliff_warning else "SAFE")
        )
        cliff_alert = _build_cliff_alert(estimated_tokens)

        cursors = self._load_cursors()
        cursor_key = self._cursor_key(target)
        saved_cursor = cursors.get(cursor_key, {})
        saved_offset = int(saved_cursor.get("offset", 0) or 0)
        pending_bytes = (
            file_size if file_size < saved_offset else max(0, file_size - saved_offset)
        )

        if persist:
            updated_cursor = dict(saved_cursor)
            updated_cursor.update(
                {
                    "path": str(target),
                    "offset": saved_offset,
                    "file_size": file_size,
                    "mtime_epoch": round(mtime_epoch, 3),
                    "last_sync_epoch": round(now, 3),
                    "thermal_state": thermal_state,
                    "estimated_tokens": estimated_tokens,
                    "cliff_warning": cliff_warning,
                    "cliff_critical": cliff_critical,
                }
            )
            self._update_cursor_entry(
                cursor_key,
                updated_cursor,
                preserve_existing_offset=True,
            )

        if cliff_critical:
            recommended_action = "HANDOFF_IMMEDIATELY"
        elif cliff_warning:
            recommended_action = "PREPARE_HANDOFF"
        elif should_piggyback:
            recommended_action = "PIGGYBACK_SYNC"
        elif thermal_state == THERMAL_STATE_HOT:
            recommended_action = "DEFER_HOT"
        else:
            recommended_action = "STANDBY"

        return {
            "path": str(target),
            "exists": True,
            "file_size": file_size,
            "mtime_epoch": mtime_epoch,
            "thermal_state": thermal_state,
            "idle_sec": idle_sec,
            "remaining_ttl_sec": remaining_ttl_sec,
            "estimated_tokens": estimated_tokens,
            "cliff_warning": cliff_warning,
            "cliff_critical": cliff_critical,
            "cliff_level": cliff_level,
            "cliff_alert": cliff_alert,
            "should_piggyback": should_piggyback,
            "recommended_action": recommended_action,
            "cursor_offset": saved_offset,
            "pending_bytes": pending_bytes,
        }

    def sync_if_opportune(
        self,
        path: Path | str,
        ingest_fn: Callable[[str], Any],
        *,
        now_epoch: float | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Incrementally tail-sync new transcript lines during COOLING_WINDOW or COLD."""
        if not callable(ingest_fn):
            raise TypeError("ingest_fn must be callable")

        probe = self.probe_transcript(path, now_epoch=now_epoch)
        target = Path(path)

        base_result: dict[str, Any] = {
            "path": probe["path"],
            "thermal_state": probe["thermal_state"],
            "idle_sec": probe["idle_sec"],
            "remaining_ttl_sec": probe["remaining_ttl_sec"],
            "estimated_tokens": probe["estimated_tokens"],
            "cliff_warning": probe["cliff_warning"],
            "cliff_critical": probe["cliff_critical"],
            "cliff_level": probe["cliff_level"],
            "cliff_alert": probe["cliff_alert"],
            "should_piggyback": probe["should_piggyback"],
            "forced": bool(force),
        }

        if not probe["exists"]:
            return {
                **base_result,
                "synced": False,
                "skipped_hot": False,
                "skipped_warm": False,
                "reason": "missing",
                "previous_offset": 0,
                "new_offset": 0,
                "bytes_read": 0,
                "lines_synced": 0,
                "cursor_reset": False,
                "ingest_result": None,
            }

        state = probe["thermal_state"]
        if state == THERMAL_STATE_HOT and not force:
            return {
                **base_result,
                "synced": False,
                "skipped_hot": True,
                "skipped_warm": False,
                "reason": "hot_session_active",
                "previous_offset": probe["cursor_offset"],
                "new_offset": probe["cursor_offset"],
                "bytes_read": 0,
                "lines_synced": 0,
                "cursor_reset": False,
                "ingest_result": None,
            }

        if state == THERMAL_STATE_WARM and not force:
            return {
                **base_result,
                "synced": False,
                "skipped_hot": False,
                "skipped_warm": True,
                "reason": "warm_waiting_for_cooling_window",
                "previous_offset": probe["cursor_offset"],
                "new_offset": probe["cursor_offset"],
                "bytes_read": 0,
                "lines_synced": 0,
                "cursor_reset": False,
                "ingest_result": None,
            }

        cursors = self._load_cursors()
        key = self._cursor_key(target)
        prev_entry = cursors.get(key, {})
        prev_offset = max(0, int(prev_entry.get("offset", 0) or 0))
        current_size = int(probe["file_size"])

        cursor_reset = False
        read_offset = prev_offset
        if current_size < prev_offset:
            read_offset = 0
            cursor_reset = True

        if current_size <= read_offset:
            return {
                **base_result,
                "synced": False,
                "skipped_hot": False,
                "skipped_warm": False,
                "reason": "no_new_data",
                "previous_offset": prev_offset,
                "new_offset": read_offset,
                "bytes_read": 0,
                "lines_synced": 0,
                "cursor_reset": cursor_reset,
                "ingest_result": None,
            }

        raw_delta, actual_size, _ = _read_raw_shared(target, offset=read_offset, max_bytes=self._max_sync_bytes)
        if not raw_delta:
            return {
                **base_result,
                "synced": False,
                "skipped_hot": False,
                "skipped_warm": False,
                "reason": "no_new_data",
                "previous_offset": prev_offset,
                "new_offset": read_offset,
                "bytes_read": 0,
                "lines_synced": 0,
                "cursor_reset": cursor_reset,
                "ingest_result": None,
            }

        last_nl = raw_delta.rfind(b"\n")
        if last_nl < 0:
            return {
                **base_result,
                "synced": False,
                "skipped_hot": False,
                "skipped_warm": False,
                "reason": "line_too_large" if len(raw_delta) == self._max_sync_bytes else "incomplete_line",
                "previous_offset": prev_offset,
                "new_offset": read_offset,
                "bytes_read": 0,
                "lines_synced": 0,
                "cursor_reset": cursor_reset,
                "ingest_result": None,
            }

        complete_bytes = raw_delta[: last_nl + 1]
        delta_text = complete_bytes.decode("utf-8", errors="replace")
        line_count = len([ln for ln in delta_text.splitlines() if ln.strip()])
        ingest_result = ingest_fn(delta_text)

        new_offset = read_offset + len(complete_bytes)
        self._update_cursor_entry(
            key,
            {
                "path": str(target.resolve()),
                "offset": new_offset,
                "file_size": actual_size,
                "mtime_epoch": probe["mtime_epoch"],
                "last_sync_epoch": round(self._now(now_epoch), 3),
                "thermal_state": state,
                "estimated_tokens": probe["estimated_tokens"],
                "cliff_warning": probe["cliff_warning"],
                "cliff_critical": probe["cliff_critical"],
            },
        )

        return {
            **base_result,
            "synced": True,
            "skipped_hot": False,
            "skipped_warm": False,
            "reason": "synced",
            "previous_offset": prev_offset,
            "new_offset": new_offset,
            "bytes_read": len(complete_bytes),
            "lines_synced": line_count,
            "cursor_reset": cursor_reset,
            "ingest_result": ingest_result,
        }


class ThermalRadarPlugin:
    """Optional plugin wrapping ThermalRadar for kernel registration."""

    name: str = "thermal_radar"
    version: str = "0.4.0"
    description: str = (
        "Win32 lock-free shared tail reader, 250s KV cache cooling piggyback, "
        "and 180K/200K context cliff radar."
    )

    def __init__(
        self,
        *,
        home: Path | str | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._home: Path | None = Path(home) if home is not None else None
        self._clock: Callable[[], float] | None = clock
        self._kernel: Any = None

    def register(self, kernel: Any) -> dict[str, Any]:
        """Attach plugin metadata to a kernel instance."""
        self._kernel = kernel
        if self._home is None:
            kernel_home = getattr(kernel, "home", None)
            if kernel_home is not None:
                self._home = Path(kernel_home)
        return {
            "plugin": self.name,
            "version": self.version,
            "home": str(self._home) if self._home is not None else None,
        }

    def create_radar(
        self,
        home: Path | str | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> ThermalRadar:
        """Instantiate a ThermalRadar bound to ``home`` or plugin default home."""
        resolved_home = Path(home) if home is not None else self._home
        if resolved_home is None:
            raise ValueError("home directory must be provided to create_radar")
        return ThermalRadar(
            resolved_home,
            clock=clock if clock is not None else self._clock,
        )

    def probe_transcript(
        self,
        path: Path | str,
        *,
        home: Path | str | None = None,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        return self.create_radar(home=home).probe_transcript(
            path,
            now_epoch=now_epoch,
        )

    def sync_if_opportune(
        self,
        path: Path | str,
        ingest_fn: Callable[[str], Any],
        *,
        home: Path | str | None = None,
        now_epoch: float | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        return self.create_radar(home=home).sync_if_opportune(
            path,
            ingest_fn,
            now_epoch=now_epoch,
            force=force,
        )


def create_plugin(
    *,
    home: Path | str | None = None,
    clock: Callable[[], float] | None = None,
) -> ThermalRadarPlugin:
    """Factory function returning a ThermalRadarPlugin instance."""
    return ThermalRadarPlugin(home=home, clock=clock)


__all__ = [
    "CACHE_SAFE_TTL_SEC",
    "CLIFF_HARD_TOKENS",
    "CLIFF_WARN_TOKENS",
    "COOLING_START_SEC",
    "FILE_ATTRIBUTE_REPARSE_POINT",
    "HOT_GRACE_SEC",
    "TAIL_READ_BYTES",
    "THERMAL_STATE_COLD",
    "THERMAL_STATE_COOLING_WINDOW",
    "THERMAL_STATE_HOT",
    "THERMAL_STATE_WARM",
    "ThermalRadar",
    "ThermalRadarPlugin",
    "classify_thermal_state",
    "create_plugin",
    "estimate_context_tokens",
    "has_reparse_or_symlink",
    "read_tail_text",
]
