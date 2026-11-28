"""Tamper-evident SHA-256 hash-chained SQLite audit ledger for rasen-fuukin."""

from __future__ import annotations

from contextlib import contextmanager
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator, Mapping

GENESIS_HASH: str = "0" * 64

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS security_audit_chain (
    seq INTEGER PRIMARY KEY,
    prev_hash TEXT NOT NULL,
    action TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    now_iso TEXT NOT NULL,
    entry_hash TEXT NOT NULL
)
"""


def compute_entry_hash(
    *,
    seq: int,
    prev_hash: str,
    action: str,
    subject_id: str,
    canonical_json: str,
    now_iso: str,
) -> str:
    """Compute SHA-256 chain seal over a single audit record."""
    payload = f"{seq}|{prev_hash}|{action}|{subject_id}|{canonical_json}|{now_iso}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _canonical_detail_json(detail: Mapping[str, Any]) -> str:
    if not isinstance(detail, Mapping):
        raise TypeError("detail must be a mapping")
    return json.dumps(
        dict(detail),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


class AuditChainLedger:
    """Append-only SHA-256 hash-chained audit ledger backed by SQLite."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        hub: "RasenSQLiteHub | None" = None,
    ) -> None:
        self._hub = hub
        self._mem_conn: sqlite3.Connection | None = None

        if self._hub is not None:
            self._is_memory = bool(getattr(self._hub, "is_memory", False))
            self._db_path = Path(str(self._hub.db_path))
            self._lock = self._hub.lock
            with self._hub.transaction() as conn:
                conn.execute(_CREATE_TABLE_SQL)
        else:
            raw_path = str(db_path)
            if not raw_path.strip():
                raise ValueError("db_path must be a non-empty path or ':memory:'")

            self._is_memory = raw_path == ":memory:"
            self._db_path = Path(raw_path) if not self._is_memory else Path(":memory:")
            self._lock = threading.RLock()

            if not self._is_memory:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
            else:
                self._mem_conn = sqlite3.connect(
                    ":memory:",
                    isolation_level=None,
                    check_same_thread=False,
                )

            with self._connection() as conn:
                conn.execute(_CREATE_TABLE_SQL)

    @property
    def db_path(self) -> Path:
        return self._db_path

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        if self._hub is not None:
            with self._hub.locked() as conn:
                yield conn
            return

        if self._is_memory:
            if self._mem_conn is None:
                raise RuntimeError("AuditChainLedger in-memory connection is closed")
            yield self._mem_conn
            return

        conn = sqlite3.connect(str(self._db_path), isolation_level=None)
        try:
            yield conn
        finally:
            conn.close()

    def close(self) -> None:
        """Close persistent in-memory SQLite connection if applicable."""
        if self._hub is not None:
            return
        with self._lock:
            if self._mem_conn is not None:
                self._mem_conn.close()
                self._mem_conn = None

    def append(
        self,
        action: str,
        subject_id: str,
        detail: Mapping[str, Any],
        *,
        now_iso: str,
    ) -> dict[str, Any]:
        """Append and hash-seal a new record in ``security_audit_chain``."""
        if not isinstance(action, str) or not action.strip():
            raise ValueError("action must be a non-empty string")
        if not isinstance(subject_id, str) or not subject_id.strip():
            raise ValueError("subject_id must be a non-empty string")
        if not isinstance(now_iso, str) or not now_iso.strip():
            raise ValueError("now_iso must be a non-empty string")

        canonical_json = _canonical_detail_json(detail)
        detail_copy = copy.deepcopy(dict(detail))

        if self._hub is not None:
            with self._hub.transaction() as conn:
                row = conn.execute(
                    "SELECT seq, entry_hash FROM security_audit_chain ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                if row is None:
                    seq = 1
                    prev_hash = GENESIS_HASH
                else:
                    seq = int(row[0]) + 1
                    prev_hash = str(row[1])

                entry_hash = compute_entry_hash(
                    seq=seq,
                    prev_hash=prev_hash,
                    action=action,
                    subject_id=subject_id,
                    canonical_json=canonical_json,
                    now_iso=now_iso,
                )

                conn.execute(
                    """
                    INSERT INTO security_audit_chain
                        (seq, prev_hash, action, subject_id, detail_json, now_iso, entry_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (seq, prev_hash, action, subject_id, canonical_json, now_iso, entry_hash),
                )
        else:
            with self._lock:
                with self._connection() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        row = conn.execute(
                            "SELECT seq, entry_hash FROM security_audit_chain ORDER BY seq DESC LIMIT 1"
                        ).fetchone()
                        if row is None:
                            seq = 1
                            prev_hash = GENESIS_HASH
                        else:
                            seq = int(row[0]) + 1
                            prev_hash = str(row[1])

                        entry_hash = compute_entry_hash(
                            seq=seq,
                            prev_hash=prev_hash,
                            action=action,
                            subject_id=subject_id,
                            canonical_json=canonical_json,
                            now_iso=now_iso,
                        )

                        conn.execute(
                            """
                            INSERT INTO security_audit_chain
                                (seq, prev_hash, action, subject_id, detail_json, now_iso, entry_hash)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (seq, prev_hash, action, subject_id, canonical_json, now_iso, entry_hash),
                        )
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise

        return {
            "seq": seq,
            "prev_hash": prev_hash,
            "action": action,
            "subject_id": subject_id,
            "detail": detail_copy,
            "detail_json": canonical_json,
            "now_iso": now_iso,
            "entry_hash": entry_hash,
        }

    def verify_chain(self) -> dict[str, Any]:
        """Verify continuity and SHA-256 seals across all audit entries."""
        with self._lock:
            with self._connection() as conn:
                rows = conn.execute(
                    """
                    SELECT seq, prev_hash, action, subject_id, detail_json, now_iso, entry_hash
                    FROM security_audit_chain
                    ORDER BY seq ASC
                    """
                ).fetchall()

        expected_prev = GENESIS_HASH
        checked = 0
        for idx, row in enumerate(rows):
            seq, prev_hash, action, subject_id, detail_json, now_iso, entry_hash = row
            expected_seq = idx + 1
            if seq != expected_seq:
                return {"ok": False, "checked": checked, "broken_seq": expected_seq}

            checked += 1
            if prev_hash != expected_prev:
                return {"ok": False, "checked": checked, "broken_seq": seq}

            expected_hash = compute_entry_hash(
                seq=seq,
                prev_hash=prev_hash,
                action=action,
                subject_id=subject_id,
                canonical_json=detail_json,
                now_iso=now_iso,
            )
            if entry_hash != expected_hash:
                return {"ok": False, "checked": checked, "broken_seq": seq}

            expected_prev = entry_hash

        return {"ok": True, "checked": checked, "broken_seq": None}

    def list_entries(self, *, limit: int | None = None) -> list[dict[str, Any]]:
        """Return ordered audit records for inspection."""
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0):
            raise ValueError("limit must be a non-negative integer or None")

        sql = (
            "SELECT seq, prev_hash, action, subject_id, detail_json, now_iso, entry_hash "
            "FROM security_audit_chain ORDER BY seq ASC"
        )
        params: tuple[Any, ...] = ()
        if limit is not None:
            sql += " LIMIT ?"
            params = (limit,)

        with self._lock:
            with self._connection() as conn:
                rows = conn.execute(sql, params).fetchall()

        entries: list[dict[str, Any]] = []
        for seq, prev_hash, action, subject_id, detail_json, now_iso, entry_hash in rows:
            entries.append(
                {
                    "seq": seq,
                    "prev_hash": prev_hash,
                    "action": action,
                    "subject_id": subject_id,
                    "detail": json.loads(detail_json),
                    "detail_json": detail_json,
                    "now_iso": now_iso,
                    "entry_hash": entry_hash,
                }
            )
        return entries
