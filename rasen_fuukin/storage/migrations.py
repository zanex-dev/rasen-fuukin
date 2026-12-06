"""Schema migration engine with ``PRAGMA user_version`` and ``.pre_mig.bak`` rollback."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import os
from pathlib import Path
import sqlite3
from typing import Any, Callable, Sequence
from urllib.parse import unquote, urlparse

CURRENT_SCHEMA_VERSION: int = 3

_FTS_SHADOW_SUFFIXES: tuple[str, ...] = (
    "_data",
    "_idx",
    "_content",
    "_docsize",
    "_config",
)


class SchemaMigrationError(RuntimeError):
    """Raised when schema version validation or forward migration fails."""


@dataclass(frozen=True, slots=True)
class SchemaMigrationStep:
    """Single forward schema migration step targeting a specific ``user_version``."""

    version: int
    name: str
    upgrade: Callable[[sqlite3.Connection], None]


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Read the current SQLite ``PRAGMA user_version`` integer."""
    row = conn.execute("PRAGMA user_version;").fetchone()
    return int(row[0]) if row is not None else 0


def _ensure_migrations_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        """
    )


def get_applied_migrations(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return applied rows from ``schema_migrations`` ordered by version."""
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations';"
    ).fetchone()
    if exists is None:
        return []
    rows = conn.execute(
        "SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC;"
    ).fetchall()
    return [
        {
            "version": int(row[0]),
            "name": str(row[1]),
            "applied_at": str(row[2]),
        }
        for row in rows
    ]


def _list_user_tables(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
          AND name NOT LIKE 'sqlite_%'
          AND name != 'schema_migrations';
        """
    ).fetchall()
    return {str(row[0]) for row in rows}


def _has_existing_rows(conn: sqlite3.Connection, tables: set[str]) -> bool:
    for table in sorted(tables):
        if any(table.endswith(suffix) for suffix in _FTS_SHADOW_SUFFIXES):
            continue
        safe_table = table.replace('"', '""')
        try:
            row = conn.execute(f'SELECT 1 FROM "{safe_table}" LIMIT 1;').fetchone()
        except sqlite3.DatabaseError:
            continue
        if row is not None:
            return True
    return False


def _resolve_file_db_path(
    conn: sqlite3.Connection,
    db_path: Path | str | None,
) -> Path | None:
    raw = str(db_path).strip() if db_path is not None else ""
    if not raw:
        try:
            rows = conn.execute("PRAGMA database_list;").fetchall()
            for row in rows:
                if len(row) >= 3 and str(row[1]) == "main":
                    raw = str(row[2] or "").strip()
                    break
        except sqlite3.DatabaseError:
            raw = ""

    if not raw or raw == ":memory:":
        return None
    if raw.startswith("file:"):
        parsed = urlparse(raw)
        if parsed.path == ":memory:" or "mode=memory" in (parsed.query or "").lower():
            return None
        fs_path = unquote(parsed.path)
        if os.name == "nt" and fs_path.startswith("/") and len(fs_path) >= 3 and fs_path[2] == ":":
            fs_path = fs_path[1:]
        if not fs_path:
            return None
        return Path(fs_path)
    return Path(raw)


def _create_pre_migration_backup(
    conn: sqlite3.Connection,
    db_file: Path,
    old_ver: int,
) -> Path:
    """Create a consistent SQLite snapshot backup with ``.pre_mig.bak`` suffix."""
    base_backup = Path(f"{db_file}.pre_mig.bak")
    backup_path = base_backup
    if backup_path.exists():
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        suffix = 0
        while True:
            tag = stamp if suffix == 0 else f"{stamp}_{suffix}"
            candidate = Path(f"{db_file}.v{old_ver}.{tag}.pre_mig.bak")
            if not candidate.exists():
                backup_path = candidate
                break
            suffix += 1

    tmp_path = Path(f"{backup_path}.tmp")
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    dst_conn: sqlite3.Connection | None = None
    try:
        dst_conn = sqlite3.connect(str(tmp_path))
        conn.backup(dst_conn)
        dst_conn.commit()
    except Exception:
        if dst_conn is not None:
            try:
                dst_conn.close()
            except Exception:
                pass
            dst_conn = None
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    finally:
        if dst_conn is not None:
            dst_conn.close()

    os.replace(tmp_path, backup_path)
    return backup_path


def _restore_from_backup(conn: sqlite3.Connection, backup_path: Path) -> None:
    """Restore ``conn`` page-for-page from ``backup_path`` via SQLite Online Backup API."""
    if conn.in_transaction:
        try:
            conn.execute("ROLLBACK;")
        except sqlite3.DatabaseError:
            pass

    src_conn: sqlite3.Connection | None = None
    try:
        src_conn = sqlite3.connect(str(backup_path))
        src_conn.backup(conn)
    finally:
        if src_conn is not None:
            src_conn.close()


def _migrate_v1_baseline(conn: sqlite3.Connection) -> None:
    """Create ``schema_migrations`` baseline table without mutating existing tables."""
    _ensure_migrations_table(conn)


def _migrate_v2_intentions_fire_tracking(conn: sqlite3.Connection) -> None:
    """Idempotently add fire-tracking columns and indexes to ``intentions``."""
    table_row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'intentions';"
    ).fetchone()
    if table_row is None:
        return

    cols = {
        str(row[1])
        for row in conn.execute("PRAGMA table_info(intentions);").fetchall()
    }
    if "fire_count" not in cols:
        conn.execute(
            "ALTER TABLE intentions ADD COLUMN fire_count INTEGER NOT NULL DEFAULT 0;"
        )
    if "last_fired_at" not in cols:
        conn.execute(
            "ALTER TABLE intentions ADD COLUMN last_fired_at TEXT NOT NULL DEFAULT '';"
        )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_intentions_last_fired_at "
        "ON intentions(last_fired_at);"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_intentions_status_fire_count "
        "ON intentions(status, fire_count);"
    )


def _migrate_v3_rebuild_cylinder_fts(conn: sqlite3.Connection) -> None:
    """Idempotently rebuild ``cylinder_fts`` using the Unicode-aware tokenizer."""
    tables = {
        str(row[0])
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name IN ('intentions', 'cylinder_fts');"
        ).fetchall()
    }
    if "intentions" not in tables or "cylinder_fts" not in tables:
        return

    import json
    from rasen_fuukin.cylinder.matcher import tokenize_mixed

    def _join_list_json(raw: Any) -> str:
        if not isinstance(raw, str) or not raw.strip():
            return ""
        try:
            parsed = json.loads(raw)
        except ValueError:
            return ""
        if isinstance(parsed, list):
            return " ".join(str(item) for item in parsed if item is not None)
        return ""

    def _tokens_str(text: Any) -> str:
        if not isinstance(text, str) or not text:
            return ""
        return " ".join(tokenize_mixed(text))

    rows = conn.execute(
        """
        SELECT intent_id, domain, title, scope, tags_json, cancel_cues_json
        FROM intentions
        ORDER BY intent_id ASC;
        """
    ).fetchall()

    conn.execute("DELETE FROM cylinder_fts;")
    for row in rows:
        conn.execute(
            """
            INSERT INTO cylinder_fts (
                intent_id, domain, title_tokens, scope_tokens, tags_tokens, cancel_tokens
            ) VALUES (?, ?, ?, ?, ?, ?);
            """,
            (
                str(row[0]),
                str(row[1]),
                _tokens_str(row[2]),
                _tokens_str(row[3]),
                _tokens_str(_join_list_json(row[4])),
                _tokens_str(_join_list_json(row[5])),
            ),
        )


DEFAULT_MIGRATION_STEPS: tuple[SchemaMigrationStep, ...] = (
    SchemaMigrationStep(
        version=1,
        name="baseline_schema_migrations",
        upgrade=_migrate_v1_baseline,
    ),
    SchemaMigrationStep(
        version=2,
        name="intentions_fire_tracking",
        upgrade=_migrate_v2_intentions_fire_tracking,
    ),
    SchemaMigrationStep(
        version=3,
        name="rebuild_cylinder_fts_unicode_tokenizer",
        upgrade=_migrate_v3_rebuild_cylinder_fts,
    ),
)


def _validate_steps(
    steps: Sequence[SchemaMigrationStep],
) -> tuple[SchemaMigrationStep, ...]:
    ordered = tuple(steps)
    prev_version = 0
    for step in ordered:
        if step.version <= 0:
            raise SchemaMigrationError(
                f"Migration version must be positive, got {step.version}"
            )
        if step.version <= prev_version:
            raise SchemaMigrationError(
                f"Migration steps must be strictly ascending: {step.version} after {prev_version}"
            )
        prev_version = step.version
    return ordered


def ensure_migrated(
    conn: sqlite3.Connection,
    db_path: Path | str | None = None,
    *,
    steps: Sequence[SchemaMigrationStep] | None = None,
) -> dict[str, Any]:
    """Ensure ``conn`` is migrated to the latest schema version.

    When upgrading an existing non-empty file database, a consistent
    ``.pre_mig.bak`` snapshot is created before applying pending steps.
    If any step fails, the database is automatically restored from the backup
    and ``SchemaMigrationError`` is raised.
    """
    ordered_steps = _validate_steps(
        DEFAULT_MIGRATION_STEPS if steps is None else steps
    )
    target_version = (
        ordered_steps[-1].version if ordered_steps else CURRENT_SCHEMA_VERSION
    )
    current_version = get_schema_version(conn)

    if current_version > target_version:
        raise SchemaMigrationError(
            f"Database schema version {current_version} is newer than supported "
            f"target version {target_version}."
        )

    if current_version == target_version:
        return {
            "previous_version": current_version,
            "current_version": current_version,
            "applied": [],
            "backup_path": None,
            "restored": False,
        }

    pending_steps = [s for s in ordered_steps if s.version > current_version]
    if not pending_steps:
        return {
            "previous_version": current_version,
            "current_version": current_version,
            "applied": [],
            "backup_path": None,
            "restored": False,
        }

    if conn.in_transaction:
        raise SchemaMigrationError("Cannot run schema migrations inside an active transaction.")

    db_file = _resolve_file_db_path(conn, db_path)
    user_tables = _list_user_tables(conn)
    has_existing_data = bool(user_tables) and _has_existing_rows(conn, user_tables)

    backup_path: Path | None = None
    if (
        db_file is not None
        and db_file.exists()
        and (has_existing_data or (bool(user_tables) and db_file.stat().st_size > 0))
    ):
        try:
            backup_path = _create_pre_migration_backup(conn, db_file, current_version)
        except Exception as exc:
            raise SchemaMigrationError(
                f"Failed to create pre-migration backup for {db_file}: {exc}"
            ) from exc

    applied: list[dict[str, Any]] = []
    prev_isolation = conn.isolation_level
    failed_step: SchemaMigrationStep | None = None
    try:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE;")
        for step in pending_steps:
            failed_step = step
            step.upgrade(conn)
            _ensure_migrations_table(conn)
            applied_at = _utc_now_iso()
            conn.execute(
                """
                INSERT OR REPLACE INTO schema_migrations (version, name, applied_at)
                VALUES (?, ?, ?);
                """,
                (step.version, step.name, applied_at),
            )
            conn.execute(f"PRAGMA user_version = {int(step.version)};")
            applied.append(
                {
                    "version": step.version,
                    "name": step.name,
                    "applied_at": applied_at,
                }
            )
        if conn.in_transaction:
            conn.execute("COMMIT;")
    except Exception as exc:
        if conn.in_transaction:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.DatabaseError:
                pass

        restore_error: Exception | None = None
        restored = False
        if backup_path is not None and backup_path.exists():
            try:
                _restore_from_backup(conn, backup_path)
                restored = True
            except Exception as r_exc:  # pragma: no cover - defensive guard
                restore_error = r_exc

        step_label = (
            f"v{failed_step.version} ({failed_step.name})"
            if failed_step is not None
            else "unknown"
        )
        msg = f"Schema migration failed at {step_label}: {exc}"
        if backup_path is not None:
            if restored:
                msg += f" [restored from {backup_path.name}]"
            else:
                msg += f" [restore from {backup_path.name} failed: {restore_error}]"
        raise SchemaMigrationError(msg) from exc
    finally:
        try:
            conn.isolation_level = prev_isolation
        except sqlite3.DatabaseError:
            pass

    return {
        "previous_version": current_version,
        "current_version": get_schema_version(conn),
        "applied": applied,
        "backup_path": str(backup_path) if backup_path is not None else None,
        "restored": False,
    }
