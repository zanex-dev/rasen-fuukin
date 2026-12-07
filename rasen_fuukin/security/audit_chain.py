"""Tamper-evident SHA-256 hash-chained SQLite audit ledger for rasen-fuukin."""

from __future__ import annotations

from contextlib import contextmanager
from functools import partial
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import sys
import threading
import time
from typing import Any, Iterator, Mapping

GENESIS_HASH: str = "0" * 64
_ANCHOR_KEY_DOMAIN: bytes = b"rasen-audit-anchor"
_SIDECAR_LOCKS: dict[str, threading.Lock] = {}
_SIDECAR_LOCKS_GUARD = threading.Lock()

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

_CREATE_ANCHOR_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS security_audit_anchor (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    head_seq INTEGER NOT NULL,
    head_hash TEXT NOT NULL,
    mac TEXT NOT NULL
)
"""

_UPSERT_ANCHOR_SQL = """
INSERT INTO security_audit_anchor (id, head_seq, head_hash, mac)
VALUES (1, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    head_seq = excluded.head_seq,
    head_hash = excluded.head_hash,
    mac = excluded.mac
"""


def derive_audit_anchor_key(master_key: bytes) -> bytes:
    """Derive domain-separated HMAC key for audit chain anchoring."""
    return hmac.new(bytes(master_key), _ANCHOR_KEY_DOMAIN, hashlib.sha256).digest()


def compute_anchor_mac(anchor_key: bytes, head_seq: int, head_hash: str) -> str:
    """Compute HMAC-SHA256 over the audit chain head anchor ``seq|hash``."""
    msg = f"{head_seq}|{head_hash}".encode("utf-8")
    return hmac.new(anchor_key, msg, hashlib.sha256).hexdigest()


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
    payload = json.dumps(
        [seq, prev_hash, action, subject_id, canonical_json, now_iso],
        separators=(",", ":"), ensure_ascii=False,
    )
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
        vault: Any = None,
        vault_path: Path | str | None = None,
        anchor_key: bytes | None = None,
    ) -> None:
        self._hub = hub
        self._mem_conn: sqlite3.Connection | None = None
        self._vault = vault
        self._vault_path: Path | None = Path(vault_path) if vault_path is not None else None
        self._explicit_anchor_key: bytes | None = (
            bytes(anchor_key) if anchor_key is not None else None
        )
        self._vault_key_cache: tuple[str, int, int, bytes] | None = None
        self._allow_legacy_anchor_migration: bool = False

        if self._hub is not None:
            self._is_memory = bool(getattr(self._hub, "is_memory", False))
            self._db_path = Path(str(self._hub.db_path))
            self._lock = self._hub.lock
            with self._hub.transaction() as conn:
                self._allow_legacy_anchor_migration = self._detect_legacy_unanchored(conn)
                conn.execute(_CREATE_TABLE_SQL)
                conn.execute(_CREATE_ANCHOR_TABLE_SQL)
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
                self._allow_legacy_anchor_migration = self._detect_legacy_unanchored(conn)
                conn.execute(_CREATE_TABLE_SQL)
                conn.execute(_CREATE_ANCHOR_TABLE_SQL)

    def _sidecar_path(self) -> Path | None:
        if self._is_memory:
            return None
        return Path(f"{self._db_path}.audit_anchor")

    def _detect_legacy_unanchored(self, conn: sqlite3.Connection) -> bool:
        anchor_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_audit_anchor'"
        ).fetchone()
        if anchor_tbl is not None:
            return False
        chain_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_audit_chain'"
        ).fetchone()
        if chain_tbl is None:
            return False
        has_rows = conn.execute(
            "SELECT 1 FROM security_audit_chain LIMIT 1"
        ).fetchone()
        if has_rows is None:
            return False
        sidecar = self._sidecar_path()
        if sidecar is not None and sidecar.exists():
            return False
        return True

    def _write_sidecar_anchor(self, head_seq: int, head_hash: str, mac: str) -> None:
        sidecar = self._sidecar_path()
        if sidecar is None:
            return
        sidecar.parent.mkdir(parents=True, exist_ok=True)
        payload = (
            json.dumps(
                {"head_seq": int(head_seq), "head_hash": str(head_hash), "mac": str(mac)},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
            + "\n"
        ).encode("utf-8")
        tmp_path = sidecar.with_name(
            f".{sidecar.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        with _SIDECAR_LOCKS_GUARD:
            path_lock = _SIDECAR_LOCKS.setdefault(os.path.normcase(str(sidecar.resolve())), threading.Lock())
        with path_lock:
            anchor_key = self._resolve_anchor_key()
            state, existing = self._read_sidecar_anchor()
            if (anchor_key is not None and state == "ok" and existing[0] > head_seq
                    and hmac.compare_digest(compute_anchor_mac(anchor_key, existing[0], existing[1]).encode("ascii"), existing[2].encode("utf-8"))):
                return
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                try:
                    os.write(fd, payload)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
                for attempt in range(8):
                    try:
                        os.replace(tmp_path, sidecar)
                        break
                    except PermissionError:
                        if sys.platform != "win32" or attempt == 7:
                            raise
                        time.sleep(0.005 * (attempt + 1))
                try:
                    os.chmod(sidecar, 0o600)
                except OSError:
                    pass
            except Exception:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise

    def _read_sidecar_anchor(self) -> tuple[str, tuple[int, str, str] | None]:
        sidecar = self._sidecar_path()
        if sidecar is None or not sidecar.exists():
            return "missing", None
        raw = ""
        for attempt in range(8):
            try:
                raw = sidecar.read_text(encoding="utf-8")
                break
            except PermissionError:
                if sys.platform != "win32" or attempt == 7:
                    return "corrupt", None
                time.sleep(0.005 * (attempt + 1))
            except (OSError, UnicodeDecodeError):
                return "corrupt", None
        try:
            parsed = json.loads(raw)
        except ValueError:
            return "corrupt", None
        if not isinstance(parsed, dict):
            return "corrupt", None
        head_seq = parsed.get("head_seq")
        head_hash = parsed.get("head_hash")
        mac = parsed.get("mac")
        if (
            not isinstance(head_seq, int)
            or isinstance(head_seq, bool)
            or not isinstance(head_hash, str)
            or not isinstance(mac, str)
        ):
            return "corrupt", None
        return "ok", (head_seq, head_hash, mac)

    def _resolve_anchor_key(self) -> bytes | None:
        """Resolve derived HMAC anchor key from vault if available, else None."""
        if self._explicit_anchor_key is not None:
            return self._explicit_anchor_key

        if self._vault is not None:
            master_key = self._vault.get_or_create_master_key()
            return derive_audit_anchor_key(master_key)

        from rasen_fuukin.security.vault import (
            DEFAULT_VAULT_FILENAME,
            SecretVault,
            _HEX_64_RE,
            _MASTER_KEY_FIELD,
        )

        if self._vault_path is not None:
            master_key = SecretVault(self._vault_path).get_or_create_master_key()
            return derive_audit_anchor_key(master_key)

        if self._is_memory:
            return None

        candidate = self._db_path.parent / DEFAULT_VAULT_FILENAME
        if not candidate.exists():
            return None

        try:
            st = candidate.stat()
        except OSError:
            return None

        cache = self._vault_key_cache
        cand_key = str(candidate)
        if cache is not None and cache[0] == cand_key and cache[1] == st.st_mtime_ns and cache[2] == st.st_size:
            return cache[3]

        vault = SecretVault(candidate)
        data = vault.load(strict=True)
        existing = data.get(_MASTER_KEY_FIELD)
        if isinstance(existing, str) and _HEX_64_RE.fullmatch(existing):
            master_key = bytes.fromhex(existing)
        else:
            master_key = vault.get_or_create_master_key()
            try:
                st = candidate.stat()
            except OSError:
                pass
        derived = derive_audit_anchor_key(master_key)
        self._vault_key_cache = (cand_key, st.st_mtime_ns, st.st_size, derived)
        return derived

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

    def _check_append_anchor(self, conn: sqlite3.Connection, prev_seq: int, prev_hash: str, anchor_key: bytes | None) -> None:
        anchor = conn.execute(
            "SELECT head_seq, head_hash, mac FROM security_audit_anchor WHERE id = 1"
        ).fetchone()
        try:
            valid = (
                int(anchor[0]) == prev_seq and str(anchor[1]) == prev_hash
                and (anchor_key is None or hmac.compare_digest(
                    compute_anchor_mac(anchor_key, prev_seq, prev_hash), str(anchor[2])))
            ) if anchor is not None else (prev_seq == 0 or self._allow_legacy_anchor_migration)
            # Deferred writes survive only their active savepoints; rollback discards them.
            pending = self._hub is not None and any(
                isinstance(cb, partial) and cb.func == self._write_sidecar_anchor
                and cb.args[:2] == (prev_seq, prev_hash)
                for callbacks in self._hub._post_commit_stack for cb in callbacks
            )
            if anchor_key is not None and not self._is_memory and not pending:
                expected_mac = compute_anchor_mac(anchor_key, prev_seq, prev_hash)
                sidecar_valid = False
                for attempt in range(10):
                    state, data = self._read_sidecar_anchor()
                    if state == "missing":
                        sidecar_valid = prev_seq == 0 or self._allow_legacy_anchor_migration
                        if sidecar_valid or not valid or prev_seq == 0:
                            break
                    elif (
                        state == "ok"
                        and data is not None
                        and data[:2] == (prev_seq, prev_hash)
                        and hmac.compare_digest(expected_mac, data[2])
                    ):
                        sidecar_valid = True
                        break
                    else:
                        # Cross-process post-commit sidecar write may trail SQLite COMMIT by a few ms.
                        if not valid or (
                            state == "ok"
                            and data is not None
                            and data[0] >= prev_seq
                        ):
                            break
                    if attempt < 9:
                        time.sleep(0.01)
                valid = valid and sidecar_valid
        except (TypeError, ValueError):
            valid = False
        if not valid:
            raise ValueError("Audit chain head does not match authenticated anchor; refusing append")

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
        anchor_key = self._resolve_anchor_key()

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

                self._check_append_anchor(conn, seq - 1, prev_hash, anchor_key)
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
                mac = (
                    compute_anchor_mac(anchor_key, seq, entry_hash)
                    if anchor_key is not None
                    else ""
                )
                conn.execute(_UPSERT_ANCHOR_SQL, (seq, entry_hash, mac))
                if anchor_key is not None and not self._is_memory:
                    self._hub.on_post_commit(partial(self._write_sidecar_anchor, seq, entry_hash, mac))
                self._hub.on_post_commit(lambda: setattr(self, "_allow_legacy_anchor_migration", False))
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

                        self._check_append_anchor(conn, seq - 1, prev_hash, anchor_key)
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
                        mac = (
                            compute_anchor_mac(anchor_key, seq, entry_hash)
                            if anchor_key is not None
                            else ""
                        )
                        conn.execute(_UPSERT_ANCHOR_SQL, (seq, entry_hash, mac))
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
                if anchor_key is not None and not self._is_memory:
                    self._write_sidecar_anchor(seq, entry_hash, mac)
                self._allow_legacy_anchor_migration = False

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

    def _write_anchor(self, head_seq: int, head_hash: str, mac: str) -> None:
        if self._hub is not None:
            with self._hub.transaction() as conn:
                conn.execute(_CREATE_ANCHOR_TABLE_SQL)
                conn.execute(_UPSERT_ANCHOR_SQL, (head_seq, head_hash, mac))
        else:
            with self._lock:
                with self._connection() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.execute(_CREATE_ANCHOR_TABLE_SQL)
                        conn.execute(_UPSERT_ANCHOR_SQL, (head_seq, head_hash, mac))
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise

    def verify_chain(self) -> dict[str, Any]:
        """Verify continuity, SHA-256 seals, and head HMAC anchor across all audit entries."""
        anchor_key = self._resolve_anchor_key()
        anchored = anchor_key is not None

        with self._lock:
            with self._connection() as conn:
                rows = conn.execute(
                    """
                    SELECT seq, prev_hash, action, subject_id, detail_json, now_iso, entry_hash
                    FROM security_audit_chain
                    ORDER BY seq ASC
                    """
                ).fetchall()
                try:
                    anchor_row = conn.execute(
                        "SELECT head_seq, head_hash, mac FROM security_audit_anchor WHERE id = 1"
                    ).fetchone()
                except sqlite3.OperationalError:
                    anchor_row = None
            sidecar_state, sidecar_data = (
                self._read_sidecar_anchor()
                if (anchor_key is not None and not self._is_memory)
                else ("unused", None)
            )

        expected_prev = GENESIS_HASH
        checked = 0
        for idx, row in enumerate(rows):
            seq, prev_hash, action, subject_id, detail_json, now_iso, entry_hash = row
            expected_seq = idx + 1
            if seq != expected_seq:
                return {"ok": False, "checked": checked, "broken_seq": expected_seq, "anchored": anchored}

            checked += 1
            if prev_hash != expected_prev:
                return {"ok": False, "checked": checked, "broken_seq": seq, "anchored": anchored}

            expected_hash = compute_entry_hash(
                seq=seq,
                prev_hash=prev_hash,
                action=action,
                subject_id=subject_id,
                canonical_json=detail_json,
                now_iso=now_iso,
            )
            if entry_hash != expected_hash:
                return {"ok": False, "checked": checked, "broken_seq": seq, "anchored": anchored}

            expected_prev = entry_hash

        actual_seq = int(rows[-1][0]) if rows else 0
        actual_hash = str(rows[-1][6]) if rows else GENESIS_HASH

        if anchor_row is None:
            if rows:
                if self._allow_legacy_anchor_migration:
                    self._allow_legacy_anchor_migration = False
                    mac = (
                        compute_anchor_mac(anchor_key, actual_seq, actual_hash)
                        if anchor_key is not None
                        else ""
                    )
                    self._write_anchor(actual_seq, actual_hash, mac)
                    if anchor_key is not None and not self._is_memory:
                        self._write_sidecar_anchor(actual_seq, actual_hash, mac)
                    return {"ok": True, "checked": checked, "broken_seq": None, "anchored": anchored}
                return {
                    "ok": False,
                    "checked": checked,
                    "broken_seq": actual_seq,
                    "reason": "anchor_mismatch",
                    "anchored": anchored,
                }
            if anchor_key is not None and not self._is_memory and sidecar_state != "missing":
                broken = (
                    sidecar_data[0]
                    if sidecar_state == "ok" and sidecar_data is not None
                    else 0
                )
                return {
                    "ok": False,
                    "checked": checked,
                    "broken_seq": broken,
                    "reason": "anchor_mismatch",
                    "anchored": True,
                }
            return {"ok": True, "checked": checked, "broken_seq": None, "anchored": anchored}

        anchor_seq = int(anchor_row[0])
        anchor_hash = str(anchor_row[1])
        anchor_mac = str(anchor_row[2])

        if anchor_seq != actual_seq or anchor_hash != actual_hash:
            return {
                "ok": False,
                "checked": checked,
                "broken_seq": anchor_seq,
                "reason": "anchor_mismatch",
                "anchored": anchored,
            }

        if anchor_key is not None:
            expected_mac = compute_anchor_mac(anchor_key, actual_seq, actual_hash)
            if not anchor_mac or not hmac.compare_digest(expected_mac, anchor_mac):
                return {
                    "ok": False,
                    "checked": checked,
                    "broken_seq": anchor_seq,
                    "reason": "anchor_mismatch",
                    "anchored": True,
                }
            if not self._is_memory:
                if sidecar_state != "ok" or sidecar_data is None:
                    return {
                        "ok": False,
                        "checked": checked,
                        "broken_seq": actual_seq,
                        "reason": "anchor_mismatch",
                        "anchored": True,
                    }
                sc_seq, sc_hash, sc_mac = sidecar_data
                if (
                    sc_seq != actual_seq
                    or sc_hash != actual_hash
                    or not sc_mac
                    or not hmac.compare_digest(expected_mac, sc_mac)
                ):
                    return {
                        "ok": False,
                        "checked": checked,
                        "broken_seq": sc_seq,
                        "reason": "anchor_mismatch",
                        "anchored": True,
                    }
            return {"ok": True, "checked": checked, "broken_seq": None, "anchored": True}

        return {"ok": True, "checked": checked, "broken_seq": None, "anchored": False}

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
