"""Thread-safe shared SQLite WAL connection hub with reentrant transactions."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3
import threading
from typing import Any, Callable, Iterator, Sequence
from urllib.parse import urlparse

from rasen_fuukin.storage.migrations import SchemaMigrationStep, ensure_migrated


def _is_memory_target(raw_path: str) -> bool:
    if raw_path == ":memory:":
        return True
    if raw_path.startswith("file:"):
        parsed = urlparse(raw_path)
        if parsed.path == ":memory:" or "mode=memory" in (parsed.query or "").lower():
            return True
    return False


class RasenSQLiteHub:
    """Single-connection thread-safe SQLite hub using WAL + ``threading.RLock``.

    Eliminates multi-connection ``SQLITE_BUSY`` contention within a process by
    serializing access over a shared connection while supporting nested
    reentrant transactions via SQLite ``SAVEPOINT``.
    """

    def __init__(
        self,
        db_path: Path | str,
        *,
        auto_migrate: bool = True,
        busy_timeout_ms: int = 5000,
    ) -> None:
        raw_path = str(db_path).strip()
        if not raw_path:
            raise ValueError("db_path must not be empty")

        self._is_uri = raw_path.startswith("file:")
        self._is_memory = _is_memory_target(raw_path)
        self._db_path: Path | str = (
            raw_path if (self._is_memory or self._is_uri) else Path(db_path)
        )
        if not self._is_memory and not self._is_uri:
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._tx_depth = 0
        self._post_commit_stack: list[list[Callable[[], None]]] = []
        self._closed = False
        self._migration_report: dict[str, Any] | None = None

        self._conn: sqlite3.Connection | None = sqlite3.connect(
            str(self._db_path),
            timeout=max(1.0, busy_timeout_ms / 1000.0),
            isolation_level=None,
            check_same_thread=False,
            uri=self._is_uri,
        )
        self._conn.row_factory = sqlite3.Row
        self._configure_connection(busy_timeout_ms=busy_timeout_ms)

        if auto_migrate:
            try:
                self._migration_report = self.ensure_migrated()
            except Exception:
                self.checkpoint_and_close()
                raise

    def _configure_connection(self, *, busy_timeout_ms: int) -> None:
        conn = self._require_conn()
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
        conn.execute("PRAGMA foreign_keys = ON;")
        if not self._is_memory:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")

    def _require_conn(self) -> sqlite3.Connection:
        if self._closed or self._conn is None:
            raise sqlite3.ProgrammingError("Cannot operate on a closed RasenSQLiteHub.")
        return self._conn

    @property
    def db_path(self) -> Path | str:
        return self._db_path

    @property
    def is_memory(self) -> bool:
        return self._is_memory

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    @property
    def connection(self) -> sqlite3.Connection:
        with self._lock:
            return self._require_conn()

    @property
    def migration_report(self) -> dict[str, Any] | None:
        return self._migration_report

    @contextmanager
    def locked(self) -> Iterator[sqlite3.Connection]:
        """Acquire the reentrant hub lock and yield the underlying connection."""
        with self._lock:
            yield self._require_conn()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Reentrant transaction context (``BEGIN IMMEDIATE`` + nested ``SAVEPOINT``)."""
        with self._lock:
            conn = self._require_conn()
            depth = self._tx_depth
            use_savepoint = depth > 0 or conn.in_transaction
            sp_name = f"rasen_sp_{depth}" if use_savepoint else ""

            if use_savepoint:
                conn.execute(f"SAVEPOINT {sp_name};")
            else:
                conn.execute("BEGIN IMMEDIATE;")

            self._tx_depth = depth + 1
            self._post_commit_stack.append([])
            try:
                yield conn
            except BaseException:
                del self._post_commit_stack[depth:]
                if self._closed:
                    raise
                self._tx_depth = depth
                if use_savepoint:
                    try:
                        conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name};")
                        conn.execute(f"RELEASE SAVEPOINT {sp_name};")
                    except sqlite3.DatabaseError:
                        pass
                elif conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK;")
                    except sqlite3.DatabaseError:
                        pass
                raise
            else:
                if self._closed:
                    return
                self._tx_depth = depth
                callbacks = self._post_commit_stack.pop()
                if use_savepoint:
                    try:
                        if depth == 0 and callbacks:
                            raise sqlite3.OperationalError(
                                "Post-commit callbacks require a hub-managed outer transaction"
                            )
                        conn.execute(f"RELEASE SAVEPOINT {sp_name};")
                    except BaseException:
                        try:
                            conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name};")
                            conn.execute(f"RELEASE SAVEPOINT {sp_name};")
                        except sqlite3.DatabaseError:
                            pass
                        raise
                    if depth > 0:
                        self._post_commit_stack[-1].extend(callbacks)
                elif conn.in_transaction:
                    try:
                        conn.execute("COMMIT;")
                    except BaseException:
                        if conn.in_transaction:
                            try:
                                conn.execute("ROLLBACK;")
                            except sqlite3.DatabaseError:
                                pass
                        raise
                    errors = []
                    for callback in callbacks:
                        try:
                            callback()
                        except BaseException as exc:
                            errors.append(exc)
                    if len(errors) == 1:
                        raise errors[0]
                    if errors:
                        raise BaseExceptionGroup("Post-commit callbacks failed", errors)

    def on_post_commit(self, callback: Callable[[], None]) -> None:
        """Run after the outer hub commit, or immediately when no transaction is active."""
        if not callable(callback):
            raise TypeError("callback must be callable")
        with self._lock:
            conn = self._require_conn()
            if self._tx_depth == 0 and not conn.in_transaction:
                callback()
            elif self._post_commit_stack:
                self._post_commit_stack[-1].append(callback)
            else:
                raise sqlite3.OperationalError(
                    "Post-commit callbacks require a hub-managed outer transaction"
                )

    def execute(
        self,
        sql: str,
        params: Sequence[Any] | dict[str, Any] = (),
    ) -> sqlite3.Cursor:
        with self._lock:
            return self._require_conn().execute(sql, params)

    def executemany(
        self,
        sql: str,
        seq_of_params: Sequence[Sequence[Any] | dict[str, Any]],
    ) -> sqlite3.Cursor:
        with self._lock:
            return self._require_conn().executemany(sql, seq_of_params)

    def executescript(self, script: str) -> sqlite3.Cursor:
        with self._lock:
            conn = self._require_conn()
            if self._tx_depth > 0 or conn.in_transaction:
                raise sqlite3.OperationalError("Cannot run executescript inside an active transaction")
            return conn.executescript(script)

    def fetchone(
        self,
        sql: str,
        params: Sequence[Any] | dict[str, Any] = (),
    ) -> sqlite3.Row | None:
        with self._lock:
            return self._require_conn().execute(sql, params).fetchone()

    def fetchall(
        self,
        sql: str,
        params: Sequence[Any] | dict[str, Any] = (),
    ) -> list[sqlite3.Row]:
        with self._lock:
            return self._require_conn().execute(sql, params).fetchall()

    def ensure_migrated(
        self,
        *,
        steps: Sequence[SchemaMigrationStep] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            conn = self._require_conn()
            report = ensure_migrated(conn, self._db_path, steps=steps)
            self._migration_report = report
            return report

    def checkpoint_and_close(self) -> None:
        """Best-effort ``PRAGMA wal_checkpoint(TRUNCATE)`` then close connection."""
        with self._lock:
            if self._closed or self._conn is None:
                self._closed = True
                self._conn = None
                return

            conn = self._conn
            try:
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK;")
                    except sqlite3.DatabaseError:
                        pass
                if not self._is_memory:
                    try:
                        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                    except sqlite3.DatabaseError:
                        pass
            finally:
                try:
                    conn.close()
                finally:
                    self._conn = None
                    self._tx_depth = 0
                    self._post_commit_stack.clear()
                    self._closed = True

    def close(self) -> None:
        self.checkpoint_and_close()

    def __enter__(self) -> RasenSQLiteHub:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.checkpoint_and_close()
