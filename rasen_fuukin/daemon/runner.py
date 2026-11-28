"""Single-instance process mutex lock and zero-token fault-isolated daemon runner."""

from __future__ import annotations

import inspect
import json
import logging
import os
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

logger = logging.getLogger(__name__)

_ACTIVE_LOCKS_GUARD = threading.Lock()
_ACTIVE_LOCKS: dict[Path, str] = {}
_MAX_LOCK_ATTEMPTS = 4


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_pid_alive(pid: int) -> bool:
    """Return True if the given OS process ID is currently alive."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if pid == os.getpid():
        return True

    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        process_query_limited_information = 0x1000
        still_active = 259
        error_access_denied = 5

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        open_process = kernel32.OpenProcess
        open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_process.restype = wintypes.HANDLE

        get_exit_code_process = kernel32.GetExitCodeProcess
        get_exit_code_process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        get_exit_code_process.restype = wintypes.BOOL

        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        handle = open_process(process_query_limited_information, False, int(pid))
        if not handle:
            err = ctypes.get_last_error()
            return err == error_access_denied
        try:
            exit_code = wintypes.DWORD(0)
            if get_exit_code_process(handle, ctypes.byref(exit_code)):
                return int(exit_code.value) == still_active
            return True
        finally:
            close_handle(handle)

    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _read_lock_metadata(lock_path: Path) -> dict[str, Any] | None:
    try:
        raw = lock_path.read_text(encoding="utf-8")
    except OSError:
        return None
    if not raw.strip():
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


class DaemonAlreadyRunningError(RuntimeError):
    """Raised when a live daemon instance already holds the target lock file."""

    def __init__(
        self,
        message: str,
        *,
        lock_path: Path | None = None,
        pid: int | None = None,
    ) -> None:
        super().__init__(message)
        self.lock_path: Path | None = lock_path
        self.pid: int | None = pid


class SingleInstanceLock:
    """
    Cross-platform single-instance mutex lock backed by an atomic JSON lock file.

    Features:
    - Same-process duplicate-instance guard via an in-process registry.
    - Cross-process live-PID liveness probe (Win32 OpenProcess / POSIX os.kill(pid, 0)).
    - Automatic stale-lock recovery when the recorded PID is dead or the lock file is corrupt.
    """

    def __init__(self, lock_path: Path | str) -> None:
        self.lock_path: Path = Path(lock_path).expanduser().resolve()
        self._token: str = uuid.uuid4().hex
        self._acquired: bool = False
        self._started_at: str | None = None

    @property
    def is_acquired(self) -> bool:
        return self._acquired

    @property
    def started_at(self) -> str | None:
        return self._started_at

    def acquire(self) -> None:
        """Acquire the lock or raise DaemonAlreadyRunningError if a live instance holds it."""
        with _ACTIVE_LOCKS_GUARD:
            active_token = _ACTIVE_LOCKS.get(self.lock_path)
            if active_token is not None:
                if active_token == self._token and self._acquired:
                    return
                raise DaemonAlreadyRunningError(
                    f"Daemon lock {self.lock_path} is already held in this process (pid={os.getpid()})",
                    lock_path=self.lock_path,
                    pid=os.getpid(),
                )

            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            now_iso = _utc_now_iso()
            payload = {
                "pid": os.getpid(),
                "started_at": now_iso,
                "token": self._token,
            }
            encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")

            for _ in range(_MAX_LOCK_ATTEMPTS):
                try:
                    fd = os.open(
                        str(self.lock_path),
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        0o600,
                    )
                except FileExistsError:
                    existing = _read_lock_metadata(self.lock_path)
                    if existing is None:
                        import time

                        for _retry in range(3):
                            try:
                                stat_info = self.lock_path.stat()
                            except OSError:
                                break
                            if stat_info.st_size != 0 or (time.time() - stat_info.st_mtime) >= 0.5:
                                break
                            time.sleep(0.05)
                            existing = _read_lock_metadata(self.lock_path)
                            if existing is not None:
                                break
                    existing_pid = existing.get("pid") if existing is not None else None
                    if (
                        isinstance(existing_pid, int)
                        and not isinstance(existing_pid, bool)
                        and existing_pid > 0
                        and _is_pid_alive(existing_pid)
                    ):
                        raise DaemonAlreadyRunningError(
                            f"Daemon lock {self.lock_path} is already held by live PID {existing_pid}",
                            lock_path=self.lock_path,
                            pid=existing_pid,
                        )
                    # Stale or corrupted lock file left by a terminated process: reclaim it.
                    try:
                        self.lock_path.unlink()
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        raise DaemonAlreadyRunningError(
                            f"Unable to reclaim stale daemon lock {self.lock_path}: {exc}",
                            lock_path=self.lock_path,
                            pid=existing_pid if isinstance(existing_pid, int) else None,
                        ) from exc
                    continue

                try:
                    os.write(fd, encoded)
                    try:
                        os.fsync(fd)
                    except OSError:
                        pass
                finally:
                    os.close(fd)

                _ACTIVE_LOCKS[self.lock_path] = self._token
                self._acquired = True
                self._started_at = now_iso
                return

            raise DaemonAlreadyRunningError(
                f"Failed to acquire daemon lock {self.lock_path} after {_MAX_LOCK_ATTEMPTS} attempts",
                lock_path=self.lock_path,
            )

    def release(self) -> None:
        """Release the lock if currently owned by this instance."""
        with _ACTIVE_LOCKS_GUARD:
            if not self._acquired:
                return
            if _ACTIVE_LOCKS.get(self.lock_path) == self._token:
                _ACTIVE_LOCKS.pop(self.lock_path, None)

            existing = _read_lock_metadata(self.lock_path)
            should_unlink = False
            if existing is None:
                should_unlink = self.lock_path.exists()
            elif existing.get("token") == self._token:
                should_unlink = True
            elif existing.get("token") is None and existing.get("pid") == os.getpid():
                should_unlink = True

            if should_unlink:
                try:
                    self.lock_path.unlink()
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    logger.warning("Failed to remove daemon lock %s: %s", self.lock_path, exc)

            self._acquired = False
            self._started_at = None

    def __enter__(self) -> SingleInstanceLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def _invoke_idle_tick(
    engine: Any,
    *,
    now_iso: str,
    sync_cards: bool,
) -> Any:
    idle_tick = getattr(engine, "idle_tick")
    kwargs: dict[str, Any] = {
        "user_state": "auto",
        "sync_cards": sync_cards,
    }
    try:
        sig = inspect.signature(idle_tick)
        params = sig.parameters
        accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if accepts_kwargs or "now_iso" in params:
            kwargs["now_iso"] = now_iso
    except (TypeError, ValueError):
        kwargs["now_iso"] = now_iso
    return idle_tick(**kwargs)


def _execute_engine_step(
    engine: Any,
    *,
    now_iso: str,
    sync_cards: bool,
) -> tuple[Any, Any, list[dict[str, str]]]:
    """
    Run action_gate.expire_stale() and engine.idle_tick(...) with fault isolation.

    When executed from a worker thread against a file-backed engine whose SQLite
    connections belong to another thread, a short-lived thread-local engine view
    is created around the same database and shared state so SQLite thread affinity
    is respected without breaking in-memory or custom mock engines.
    """
    errors: list[dict[str, str]] = []
    expired_proposals: Any = None
    tick_result: Any = None

    owner_thread_id = getattr(engine, "_owner_thread_id", None)
    is_memory_db = getattr(engine, "_is_memory_db", True)
    dispatch_lock = getattr(engine, "_dispatch_lock", None)
    hub = getattr(engine, "db_hub", None)
    all_shared_hub = hub is not None and all(
        getattr(getattr(engine, m, None), "_hub", None) is hub
        for m in ("cylinder", "reservoir", "gate", "audit_ledger", "seals", "action_gate", "roi")
    )

    use_worker_engine = (
        not all_shared_hub
        and isinstance(owner_thread_id, int)
        and threading.get_ident() != owner_thread_id
        and not bool(is_memory_db)
        and getattr(engine, "db_path", None) is not None
        and getattr(engine, "kernel", None) is not None
    )

    def _run_on(target: Any) -> None:
        nonlocal expired_proposals, tick_result
        action_gate = getattr(target, "action_gate", None)
        expire_stale = getattr(action_gate, "expire_stale", None) if action_gate is not None else None
        if callable(expire_stale):
            try:
                expired_proposals = expire_stale()
            except Exception as exc:
                logger.warning("action_gate.expire_stale failed: %s", exc)
                errors.append({"stage": "action_gate.expire_stale", "error": repr(exc)})

        try:
            tick_result = _invoke_idle_tick(
                target,
                now_iso=now_iso,
                sync_cards=sync_cards,
            )
        except Exception as exc:
            logger.warning("engine.idle_tick failed: %s", exc)
            errors.append({"stage": "engine.idle_tick", "error": repr(exc)})

    def _run_locked() -> None:
        if not use_worker_engine:
            _run_on(engine)
            return

        worker = type(engine)(
            home=getattr(engine, "home", None),
            db_path=getattr(engine, "db_path", None),
            kernel=getattr(engine, "kernel", None),
            card_bridge=getattr(engine, "card_bridge", None),
            sandbox=getattr(engine, "sandbox", None),
            picker=getattr(engine, "picker", None),
            trust_guard=getattr(engine, "trust_guard", None),
            circuit_breaker=getattr(engine, "circuit_breaker", None),
            presence=getattr(engine, "presence", None),
            vault=getattr(engine, "vault", None),
            seals=getattr(engine, "seals", None),
            action_gate=getattr(engine, "action_gate", None),
            roi=getattr(engine, "roi", None),
            epoch_vault=getattr(engine, "epoch_vault", None),
            thermal_radar=getattr(engine, "thermal_radar", None),
            tray_controller=getattr(engine, "tray_controller", None),
            max_daily_budget=getattr(engine, "_max_daily_budget", 3),
            default_threshold=getattr(engine, "_default_threshold", 0.55),
            load_plugins=False,
        )
        try:
            _run_on(worker)
        finally:
            parent_shared_ids = {
                id(getattr(engine, shared_attr, None))
                for shared_attr in (
                    "db_hub",
                    "cylinder",
                    "reservoir",
                    "gate",
                    "audit_ledger",
                    "kernel",
                    "card_bridge",
                    "sandbox",
                    "picker",
                    "trust_guard",
                    "circuit_breaker",
                    "presence",
                    "vault",
                    "seals",
                    "action_gate",
                    "roi",
                    "epoch_vault",
                    "thermal_radar",
                    "tray_controller",
                )
                if getattr(engine, shared_attr, None) is not None
            }
            closed_ids: set[int] = set()
            for attr in ("cylinder", "reservoir", "gate", "audit_ledger", "db_hub"):
                component = getattr(worker, attr, None)
                if component is None:
                    continue
                comp_id = id(component)
                if comp_id in parent_shared_ids or comp_id in closed_ids:
                    continue
                close_fn = getattr(component, "close", None)
                if callable(close_fn):
                    closed_ids.add(comp_id)
                    try:
                        close_fn()
                    except Exception:
                        pass

    if dispatch_lock is not None and hasattr(dispatch_lock, "__enter__"):
        with dispatch_lock:
            _run_locked()
    else:
        _run_locked()

    return expired_proposals, tick_result, errors


class RasenDaemonRunner:
    """
    Zero-token background scheduler driving hooks, proposal expiry, and engine idle ticks.

    All hooks and engine stages are fault-isolated so an error in any single hook
    or tick never crashes the daemon loop.
    """

    def __init__(
        self,
        engine: Any,
        *,
        interval_sec: float = 15.0,
        sync_cards: bool = True,
        hooks: Sequence[Callable[[], Any]] = (),
        lock_path: Path | str | None = None,
    ) -> None:
        self.engine: Any = engine
        self.interval_sec: float = max(0.005, float(interval_sec))
        self.sync_cards: bool = bool(sync_cards)
        self._hooks: list[Callable[[], Any]] = []
        for hook in hooks:
            if not callable(hook):
                raise TypeError("Every hook must be callable")
            self._hooks.append(hook)

        self._instance_lock: SingleInstanceLock | None = (
            SingleInstanceLock(lock_path) if lock_path is not None else None
        )
        self._state_lock = threading.RLock()
        self._step_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._tick_count: int = 0
        self._last_result: dict[str, Any] | None = None
        self._last_error: str | None = None

    @property
    def is_running(self) -> bool:
        with self._state_lock:
            return self._thread is not None and self._thread.is_alive()

    @property
    def tick_count(self) -> int:
        with self._state_lock:
            return self._tick_count

    @property
    def last_result(self) -> dict[str, Any] | None:
        with self._state_lock:
            return self._last_result

    @property
    def last_error(self) -> str | None:
        with self._state_lock:
            return self._last_error

    @property
    def lock_path(self) -> Path | None:
        return self._instance_lock.lock_path if self._instance_lock is not None else None

    def add_hook(self, hook: Callable[[], Any]) -> None:
        """Register an additional zero-token pre-tick hook."""
        if not callable(hook):
            raise TypeError("hook must be callable")
        with self._state_lock:
            self._hooks.append(hook)

    def step_once(self, *, now_iso: str | None = None) -> dict[str, Any]:
        """
        Execute one fault-isolated zero-token daemon cycle:
          1. Run registered hooks (each isolated via try/except).
          2. Expire stale proposals via engine.action_gate.expire_stale().
          3. Drive engine.idle_tick(user_state="auto", sync_cards=self.sync_cards).
        """
        ts = (now_iso or "").strip() or _utc_now_iso()
        with self._state_lock:
            hooks_snapshot = list(self._hooks)

        with self._step_lock:
            hook_errors: list[dict[str, Any]] = []
            hooks_succeeded = 0
            for idx, hook in enumerate(hooks_snapshot):
                try:
                    hook()
                    hooks_succeeded += 1
                except Exception as exc:
                    hook_name = getattr(hook, "__name__", repr(hook))
                    logger.warning("Daemon hook[%d] %s failed: %s", idx, hook_name, exc)
                    hook_errors.append(
                        {
                            "index": idx,
                            "name": hook_name,
                            "error": repr(exc),
                        }
                    )

            expired_proposals, tick_result, errors = _execute_engine_step(
                self.engine,
                now_iso=ts,
                sync_cards=self.sync_cards,
            )

            with self._state_lock:
                self._tick_count += 1
                tick_num = self._tick_count
                report: dict[str, Any] = {
                    "ok": len(hook_errors) == 0 and len(errors) == 0,
                    "tick": tick_num,
                    "now_iso": ts,
                    "hooks_run": len(hooks_snapshot),
                    "hooks_succeeded": hooks_succeeded,
                    "hook_errors": hook_errors,
                    "expired_proposals": expired_proposals,
                    "tick_result": tick_result,
                    "errors": errors,
                }
                self._last_result = report
                if errors:
                    self._last_error = errors[-1]["error"]
                elif hook_errors:
                    self._last_error = hook_errors[-1]["error"]
                else:
                    self._last_error = None
                return report

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.step_once()
            except Exception as exc:  # pragma: no cover - defensive outer guard
                logger.warning("Unexpected daemon runner loop failure: %s", exc)
                with self._state_lock:
                    self._last_error = repr(exc)
            if self._stop_event.wait(self.interval_sec):
                break

    def start(self) -> None:
        """Acquire the single-instance lock (if configured) and start the daemon thread."""
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            if self._instance_lock is not None:
                self._instance_lock.acquire()
            self._stop_event.clear()
            thread = threading.Thread(
                target=self._run_loop,
                name="rasen-daemon-runner",
                daemon=True,
            )
            try:
                thread.start()
            except Exception:
                if self._instance_lock is not None:
                    self._instance_lock.release()
                raise
            self._thread = thread

    def stop(self, timeout: float = 3.0) -> None:
        """Signal the daemon thread to exit, wait up to timeout seconds, and release the lock."""
        with self._state_lock:
            self._stop_event.set()
            thread = self._thread

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.0, float(timeout)))

        with self._state_lock:
            if self._thread is not None and not self._thread.is_alive():
                self._thread = None
            if self._thread is None and self._instance_lock is not None:
                self._instance_lock.release()

    def __enter__(self) -> RasenDaemonRunner:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


__all__ = [
    "DaemonAlreadyRunningError",
    "RasenDaemonRunner",
    "SingleInstanceLock",
]
