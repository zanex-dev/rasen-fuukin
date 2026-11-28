"""Unified SQLite WAL connection hub and idempotent schema migration gate."""

from rasen_fuukin.storage.migrations import (
    CURRENT_SCHEMA_VERSION,
    DEFAULT_MIGRATION_STEPS,
    SchemaMigrationError,
    SchemaMigrationStep,
    ensure_migrated,
    get_applied_migrations,
    get_schema_version,
)
from rasen_fuukin.storage.sqlite_pool import RasenSQLiteHub

__all__ = [
    "CURRENT_SCHEMA_VERSION",
    "DEFAULT_MIGRATION_STEPS",
    "RasenSQLiteHub",
    "SchemaMigrationError",
    "SchemaMigrationStep",
    "ensure_migrated",
    "get_applied_migrations",
    "get_schema_version",
]
