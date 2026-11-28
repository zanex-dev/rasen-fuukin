"""7-decimal Anti-ProactivityTax compute & attention ROI ledger plugin.

Quantifies background small-model expenditure (including L0 prompt cache
discounts) against flagship token savings and 200K context-cliff avoidance
achieved by dry-run staging, with integer nano-USD persistence and a
negative-ROI circuit-breaker alert.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
import sqlite3
from typing import TYPE_CHECKING, Any, Iterator, Mapping, Sequence

if TYPE_CHECKING:
    from rasen_fuukin.core.kernel import RasenKernel

PLUGIN_NAME: str = "roi_ledger"

USD_QUANT = Decimal("0.0000001")
NANO_PER_USD = Decimal("1000000000")
TOKENS_PER_MILLION = Decimal("1000000")
ROI_MULTIPLE_QUANT = Decimal("0.01")
TAX_ALERT_MIN_ENTRIES = 3

# Default unit prices in USD per 1,000,000 tokens (except cliff multiplier).
DEFAULT_PRICING: dict[str, Decimal] = {
    "flash_input": Decimal("0.15"),
    "flash_cached_l0": Decimal("0.0375"),
    "flash_output": Decimal("0.60"),
    "flagship_input": Decimal("2.50"),
    "cliff_200k_multiplier": Decimal("2.0"),
}

_ALLOWED_PRICING_KEYS: frozenset[str] = frozenset(DEFAULT_PRICING.keys())

_ROI_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS rasen_roi_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    role TEXT NOT NULL,
    intent_id TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    cached_l0_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    saved_flagship_tokens INTEGER NOT NULL DEFAULT 0,
    cliff_200k_avoided INTEGER NOT NULL DEFAULT 0,
    flash_cost_nano INTEGER NOT NULL DEFAULT 0,
    gross_saved_nano INTEGER NOT NULL DEFAULT 0,
    net_roi_nano INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rasen_roi_role_created
    ON rasen_roi_entries (role, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_rasen_roi_intent
    ON rasen_roi_entries (intent_id);

CREATE TABLE IF NOT EXISTS rasen_roi_pricing (
    key TEXT PRIMARY KEY,
    value_usd_per_million TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_nonneg_int(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return 0
    return parsed if parsed > 0 else 0


def _to_decimal(value: Any, *, field_name: str) -> Decimal:
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be a numeric value, got bool")
    try:
        dec = Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be a valid decimal: {value!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"{field_name} must be finite: {value!r}")
    return dec


def _usd_to_nano(amount_usd: Decimal) -> int:
    return int((amount_usd * NANO_PER_USD).to_integral_value(rounding=ROUND_HALF_UP))


def _nano_to_usd_decimal(amount_nano: int) -> Decimal:
    return Decimal(int(amount_nano)) / NANO_PER_USD


def _format_usd(amount_usd: Decimal) -> str:
    quantized = amount_usd.quantize(USD_QUANT, rounding=ROUND_HALF_UP)
    if quantized == Decimal("0"):
        quantized = Decimal("0.0000000")
    return f"{quantized:.7f}"


def _format_roi_multiple(gross_saved_nano: int, flash_cost_nano: int) -> str:
    if flash_cost_nano <= 0:
        return "inf" if gross_saved_nano > 0 else "0.00"
    ratio = Decimal(gross_saved_nano) / Decimal(flash_cost_nano)
    quantized = ratio.quantize(ROI_MULTIPLE_QUANT, rounding=ROUND_HALF_UP)
    if quantized == Decimal("0"):
        quantized = Decimal("0.00")
    return f"{quantized:.2f}"


def _compute_flash_cost_nano(
    *,
    prompt_tokens: int,
    cached_l0_tokens: int,
    completion_tokens: int,
    pricing: Mapping[str, Decimal],
) -> int:
    prompt = max(0, int(prompt_tokens))
    cached = max(0, int(cached_l0_tokens))
    completion = max(0, int(completion_tokens))
    if prompt > 0 and cached > prompt:
        cached = prompt
    uncached_prompt = max(0, prompt - cached)

    cost_usd = (
        Decimal(uncached_prompt) * pricing["flash_input"]
        + Decimal(cached) * pricing["flash_cached_l0"]
        + Decimal(completion) * pricing["flash_output"]
    ) / TOKENS_PER_MILLION
    return _usd_to_nano(cost_usd)


def _compute_gross_saved_nano(
    *,
    saved_flagship_tokens: int,
    cliff_200k_avoided: bool,
    pricing: Mapping[str, Decimal],
) -> int:
    saved = max(0, int(saved_flagship_tokens))
    multiplier = pricing["cliff_200k_multiplier"] if cliff_200k_avoided else Decimal("1")
    saved_usd = (Decimal(saved) * pricing["flagship_input"] * multiplier) / TOKENS_PER_MILLION
    return _usd_to_nano(saved_usd)


def _exec_ddl_statements(conn: sqlite3.Connection, script: str) -> None:
    """Execute DDL statements individually without triggering implicit COMMIT."""
    buf = ""
    for line in script.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        buf = f"{buf}\n{line}" if buf else line
        if sqlite3.complete_statement(buf):
            conn.execute(buf)
            buf = ""
    if buf.strip():
        conn.execute(buf)


class RoiLedger:
    """7-decimal USD compute & attention ROI ledger backed by SQLite."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        hub: "RasenSQLiteHub | None" = None,
    ) -> None:
        self._hub = hub
        self._memory_conn: sqlite3.Connection | None = None

        if self._hub is not None:
            self._is_memory: bool = bool(getattr(self._hub, "is_memory", False))
            self._db_target: str = str(self._hub.db_path)
            self.db_path: Path | str = ":memory:" if self._is_memory else Path(self._db_target)
        else:
            raw = str(db_path).strip()
            if not raw:
                raise ValueError("db_path must be a non-empty path")
            self._is_memory = raw == ":memory:"
            self._db_target = raw if self._is_memory else str(Path(raw).expanduser().resolve())
            self.db_path = ":memory:" if self._is_memory else Path(self._db_target)

            if not self._is_memory:
                Path(self._db_target).parent.mkdir(parents=True, exist_ok=True)
            else:
                self._memory_conn = sqlite3.connect(":memory:")
                self._memory_conn.row_factory = sqlite3.Row

        self._ensure_tables()

    @contextmanager
    def _connect(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        if self._hub is not None:
            if write:
                with self._hub.transaction() as conn:
                    yield conn
            else:
                with self._hub.locked() as conn:
                    yield conn
            return

        if self._is_memory:
            assert self._memory_conn is not None
            conn = self._memory_conn
            try:
                yield conn
                if write:
                    conn.commit()
            except Exception:
                if write:
                    conn.rollback()
                raise
            return

        conn = sqlite3.connect(self._db_target)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            if write:
                conn.commit()
        except Exception:
            if write:
                conn.rollback()
            raise
        finally:
            conn.close()

    def close(self) -> None:
        """Close persistent in-memory connection if open."""
        if self._hub is not None:
            return
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def _ensure_tables(self) -> None:
        with self._connect(write=True) as conn:
            if self._hub is not None:
                _exec_ddl_statements(conn, _ROI_SCHEMA_SQL)
            else:
                conn.executescript(_ROI_SCHEMA_SQL)

    def get_pricing(self) -> dict[str, Decimal]:
        """Return effective pricing table (defaults overlaid with persisted overrides)."""
        effective = dict(DEFAULT_PRICING)
        with self._connect(write=False) as conn:
            rows = conn.execute(
                "SELECT key, value_usd_per_million FROM rasen_roi_pricing"
            ).fetchall()
        for row in rows:
            key = str(row["key"])
            if key in _ALLOWED_PRICING_KEYS:
                effective[key] = Decimal(str(row["value_usd_per_million"]))
        return effective

    def set_pricing(self, **overrides: str | float | Decimal) -> dict[str, str]:
        """Persist pricing overrides (USD per 1M tokens; multiplier for 200K cliff)."""
        if not overrides:
            raise ValueError("At least one pricing override must be provided")

        validated: dict[str, Decimal] = {}
        for key, raw_value in overrides.items():
            if key not in _ALLOWED_PRICING_KEYS:
                allowed = ", ".join(sorted(_ALLOWED_PRICING_KEYS))
                raise ValueError(f"Unknown pricing key {key!r}; expected one of: {allowed}")
            dec = _to_decimal(raw_value, field_name=key)
            if key == "cliff_200k_multiplier":
                if dec < Decimal("1"):
                    raise ValueError("cliff_200k_multiplier must be >= 1")
            elif dec < Decimal("0"):
                raise ValueError(f"{key} must be non-negative")
            validated[key] = dec

        ts = _utc_now_iso()
        with self._connect(write=True) as conn:
            for key, dec in validated.items():
                conn.execute(
                    """
                    INSERT INTO rasen_roi_pricing (key, value_usd_per_million, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value_usd_per_million = excluded.value_usd_per_million,
                        updated_at = excluded.updated_at
                    """,
                    (key, str(dec), ts),
                )

        return {key: str(val) for key, val in self.get_pricing().items()}

    def record_event(
        self,
        role: str,
        *,
        prompt_tokens: int = 0,
        cached_l0_tokens: int = 0,
        completion_tokens: int = 0,
        saved_flagship_tokens: int = 0,
        cliff_200k_avoided: bool = False,
        intent_id: str = "",
        now_iso: str = "",
    ) -> dict[str, Any]:
        """Record a compute/savings event in integer nano-USD and return its 7-decimal view."""
        role_clean = str(role or "").strip()
        if not role_clean:
            raise ValueError("role must be a non-empty string")

        prompt = _safe_nonneg_int(prompt_tokens)
        cached = _safe_nonneg_int(cached_l0_tokens)
        if prompt > 0 and cached > prompt:
            cached = prompt
        completion = _safe_nonneg_int(completion_tokens)
        saved = _safe_nonneg_int(saved_flagship_tokens)
        cliff = bool(cliff_200k_avoided)
        intent = str(intent_id or "").strip()
        created_at = str(now_iso or "").strip() or _utc_now_iso()

        pricing = self.get_pricing()
        flash_cost_nano = _compute_flash_cost_nano(
            prompt_tokens=prompt,
            cached_l0_tokens=cached,
            completion_tokens=completion,
            pricing=pricing,
        )
        gross_saved_nano = _compute_gross_saved_nano(
            saved_flagship_tokens=saved,
            cliff_200k_avoided=cliff,
            pricing=pricing,
        )
        net_roi_nano = gross_saved_nano - flash_cost_nano

        with self._connect(write=True) as conn:
            cursor = conn.execute(
                """
                INSERT INTO rasen_roi_entries (
                    role,
                    intent_id,
                    prompt_tokens,
                    cached_l0_tokens,
                    completion_tokens,
                    saved_flagship_tokens,
                    cliff_200k_avoided,
                    flash_cost_nano,
                    gross_saved_nano,
                    net_roi_nano,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    role_clean,
                    intent,
                    prompt,
                    cached,
                    completion,
                    saved,
                    1 if cliff else 0,
                    flash_cost_nano,
                    gross_saved_nano,
                    net_roi_nano,
                    created_at,
                ),
            )
            entry_id = int(cursor.lastrowid or 0)

        return {
            "id": entry_id,
            "role": role_clean,
            "intent_id": intent,
            "prompt_tokens": prompt,
            "cached_l0_tokens": cached,
            "completion_tokens": completion,
            "saved_flagship_tokens": saved,
            "cliff_200k_avoided": cliff,
            "flash_cost_nano": flash_cost_nano,
            "gross_saved_nano": gross_saved_nano,
            "net_roi_nano": net_roi_nano,
            "flash_cost_usd": _format_usd(_nano_to_usd_decimal(flash_cost_nano)),
            "gross_saved_usd": _format_usd(_nano_to_usd_decimal(gross_saved_nano)),
            "net_roi_usd": _format_usd(_nano_to_usd_decimal(net_roi_nano)),
            "created_at": created_at,
        }

    def list_entries(
        self,
        *,
        role: str | None = None,
        intent_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Return recent ROI ledger entries ordered from newest to oldest."""
        clauses: list[str] = []
        params: list[Any] = []
        if role is not None and str(role).strip():
            clauses.append("role = ?")
            params.append(str(role).strip())
        if intent_id is not None and str(intent_id).strip():
            clauses.append("intent_id = ?")
            params.append(str(intent_id).strip())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, int(limit))
        params.append(safe_limit)

        with self._connect(write=False) as conn:
            rows = conn.execute(
                f"""
                SELECT
                    id, role, intent_id, prompt_tokens, cached_l0_tokens,
                    completion_tokens, saved_flagship_tokens, cliff_200k_avoided,
                    flash_cost_nano, gross_saved_nano, net_roi_nano, created_at
                FROM rasen_roi_entries
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()

        items: list[dict[str, Any]] = []
        for row in rows:
            flash_nano = int(row["flash_cost_nano"])
            saved_nano = int(row["gross_saved_nano"])
            net_nano = int(row["net_roi_nano"])
            items.append(
                {
                    "id": int(row["id"]),
                    "role": str(row["role"]),
                    "intent_id": str(row["intent_id"]),
                    "prompt_tokens": int(row["prompt_tokens"]),
                    "cached_l0_tokens": int(row["cached_l0_tokens"]),
                    "completion_tokens": int(row["completion_tokens"]),
                    "saved_flagship_tokens": int(row["saved_flagship_tokens"]),
                    "cliff_200k_avoided": bool(row["cliff_200k_avoided"]),
                    "flash_cost_nano": flash_nano,
                    "gross_saved_nano": saved_nano,
                    "net_roi_nano": net_nano,
                    "flash_cost_usd": _format_usd(_nano_to_usd_decimal(flash_nano)),
                    "gross_saved_usd": _format_usd(_nano_to_usd_decimal(saved_nano)),
                    "net_roi_usd": _format_usd(_nano_to_usd_decimal(net_nano)),
                    "created_at": str(row["created_at"]),
                }
            )
        return items

    def summary(self) -> dict[str, Any]:
        """Aggregate 7-decimal USD ROI metrics and Anti-ProactivityTax alert status."""
        with self._connect(write=False) as conn:
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS entries,
                    COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                    COALESCE(SUM(cached_l0_tokens), 0) AS cached_l0_tokens,
                    COALESCE(SUM(completion_tokens), 0) AS completion_tokens,
                    COALESCE(SUM(saved_flagship_tokens), 0) AS saved_flagship_tokens,
                    COALESCE(SUM(cliff_200k_avoided), 0) AS cliff_200k_avoided_count,
                    COALESCE(SUM(flash_cost_nano), 0) AS flash_cost_nano,
                    COALESCE(SUM(gross_saved_nano), 0) AS gross_saved_nano
                FROM rasen_roi_entries
                """
            ).fetchone()
            role_rows = conn.execute(
                """
                SELECT
                    role,
                    COUNT(*) AS entries,
                    COALESCE(SUM(saved_flagship_tokens), 0) AS saved_flagship_tokens,
                    COALESCE(SUM(cliff_200k_avoided), 0) AS cliff_200k_avoided_count,
                    COALESCE(SUM(flash_cost_nano), 0) AS flash_cost_nano,
                    COALESCE(SUM(gross_saved_nano), 0) AS gross_saved_nano
                FROM rasen_roi_entries
                GROUP BY role
                ORDER BY role ASC
                """
            ).fetchall()

        entries = int(agg["entries"]) if agg is not None else 0
        prompt_tokens = int(agg["prompt_tokens"]) if agg is not None else 0
        cached_l0_tokens = int(agg["cached_l0_tokens"]) if agg is not None else 0
        completion_tokens = int(agg["completion_tokens"]) if agg is not None else 0
        saved_flagship_tokens = int(agg["saved_flagship_tokens"]) if agg is not None else 0
        cliff_avoided_count = int(agg["cliff_200k_avoided_count"]) if agg is not None else 0
        flash_cost_nano = int(agg["flash_cost_nano"]) if agg is not None else 0
        gross_saved_nano = int(agg["gross_saved_nano"]) if agg is not None else 0
        net_roi_nano = gross_saved_nano - flash_cost_nano

        flash_cost_usd = _format_usd(_nano_to_usd_decimal(flash_cost_nano))
        gross_saved_usd = _format_usd(_nano_to_usd_decimal(gross_saved_nano))
        net_roi_usd = _format_usd(_nano_to_usd_decimal(net_roi_nano))
        roi_multiple = _format_roi_multiple(gross_saved_nano, flash_cost_nano)

        tax_alert = entries >= TAX_ALERT_MIN_ENTRIES and net_roi_nano < 0
        tax_alert_reason = ""
        if tax_alert:
            tax_alert_reason = (
                f"Anti-ProactivityTax alert: negative net ROI ({net_roi_usd} USD) "
                f"across {entries} entries (flash_cost={flash_cost_usd} USD, "
                f"gross_saved={gross_saved_usd} USD)."
            )

        by_role: dict[str, dict[str, Any]] = {}
        for row in role_rows:
            r_flash = int(row["flash_cost_nano"])
            r_saved = int(row["gross_saved_nano"])
            r_net = r_saved - r_flash
            by_role[str(row["role"])] = {
                "entries": int(row["entries"]),
                "saved_flagship_tokens": int(row["saved_flagship_tokens"]),
                "cliff_200k_avoided_count": int(row["cliff_200k_avoided_count"]),
                "flash_cost_nano": r_flash,
                "gross_saved_nano": r_saved,
                "net_roi_nano": r_net,
                "flash_cost_usd": _format_usd(_nano_to_usd_decimal(r_flash)),
                "gross_saved_usd": _format_usd(_nano_to_usd_decimal(r_saved)),
                "net_roi_usd": _format_usd(_nano_to_usd_decimal(r_net)),
                "roi_multiple": _format_roi_multiple(r_saved, r_flash),
            }

        pricing = {key: str(val) for key, val in self.get_pricing().items()}

        return {
            "entries": entries,
            "prompt_tokens": prompt_tokens,
            "cached_l0_tokens": cached_l0_tokens,
            "completion_tokens": completion_tokens,
            "saved_flagship_tokens": saved_flagship_tokens,
            "cliff_200k_avoided_count": cliff_avoided_count,
            "flash_cost_nano": flash_cost_nano,
            "gross_saved_nano": gross_saved_nano,
            "net_roi_nano": net_roi_nano,
            "flash_cost_usd": flash_cost_usd,
            "gross_saved_usd": gross_saved_usd,
            "net_roi_usd": net_roi_usd,
            "roi_multiple": roi_multiple,
            "tax_alert": tax_alert,
            "tax_alert_reason": tax_alert_reason,
            "by_role": by_role,
            "pricing": pricing,
        }


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rasen roi", add_help=False)
    sub = parser.add_subparsers(dest="action")

    sub.add_parser("summary", add_help=False)

    rec = sub.add_parser("record", add_help=False)
    rec.add_argument("--role", required=True)
    rec.add_argument("--prompt-tokens", type=int, default=0)
    rec.add_argument("--cached-l0-tokens", type=int, default=0)
    rec.add_argument("--completion-tokens", type=int, default=0)
    rec.add_argument("--saved-flagship-tokens", type=int, default=0)
    rec.add_argument("--cliff-200k-avoided", action="store_true", default=False)
    rec.add_argument("--intent-id", default="")
    rec.add_argument("--now-iso", default="")

    pricing = sub.add_parser("pricing", add_help=False)
    pricing.add_argument("--flash-input", default=None)
    pricing.add_argument("--flash-cached-l0", default=None)
    pricing.add_argument("--flash-output", default=None)
    pricing.add_argument("--flagship-input", default=None)
    pricing.add_argument("--cliff-200k-multiplier", default=None)

    return parser


class RoiLedgerPlugin:
    """Microkernel plugin exposing the ``roi`` CLI command and telemetry hook."""

    name: str = PLUGIN_NAME

    def __init__(self, db_path: Path | str | None = None) -> None:
        self._db_path: Path | str | None = db_path
        self._ledger: RoiLedger | None = None

    def get_ledger(self, kernel: RasenKernel | None = None) -> RoiLedger:
        """Lazily initialize and return the underlying RoiLedger instance."""
        if self._ledger is not None:
            return self._ledger
        if self._db_path is not None:
            target: Path | str = self._db_path
        elif kernel is not None:
            target = kernel.home / "rasen_fuukin.db"
        else:
            raise ValueError("db_path or kernel is required to initialize RoiLedger")
        self._ledger = RoiLedger(target)
        return self._ledger

    def register_cli(self, kernel: RasenKernel) -> None:
        """Register the ``roi`` CLI command on RasenKernel."""

        def _handle_roi_cli(args: Sequence[str] | None = None) -> dict[str, Any]:
            ledger = self.get_ledger(kernel)
            argv = list(args) if args is not None else []
            if not argv:
                return ledger.summary()

            parser = _build_cli_parser()
            parsed = parser.parse_args(argv)
            action = parsed.action or "summary"

            if action == "summary":
                return ledger.summary()

            if action == "record":
                return ledger.record_event(
                    parsed.role,
                    prompt_tokens=parsed.prompt_tokens,
                    cached_l0_tokens=parsed.cached_l0_tokens,
                    completion_tokens=parsed.completion_tokens,
                    saved_flagship_tokens=parsed.saved_flagship_tokens,
                    cliff_200k_avoided=parsed.cliff_200k_avoided,
                    intent_id=parsed.intent_id,
                    now_iso=parsed.now_iso,
                )

            if action == "pricing":
                overrides: dict[str, str] = {}
                for field_name in (
                    "flash_input",
                    "flash_cached_l0",
                    "flash_output",
                    "flagship_input",
                    "cliff_200k_multiplier",
                ):
                    val = getattr(parsed, field_name, None)
                    if val is not None:
                        overrides[field_name] = val
                if overrides:
                    return ledger.set_pricing(**overrides)
                return {k: str(v) for k, v in ledger.get_pricing().items()}

            raise ValueError(f"Unsupported roi action: {action!r}")

        kernel.register_cli(
            "roi",
            _handle_roi_cli,
            help_text="7-decimal Anti-ProactivityTax compute & attention ROI ledger",
            plugin_name=self.name,
        )

    def register_hooks(self, kernel: RasenKernel) -> None:
        """Register fault-isolated telemetry hook for recording ROI events."""

        def _on_roi_record(payload: Any) -> dict[str, Any] | None:
            if not isinstance(payload, Mapping):
                return None
            role = str(payload.get("role") or "").strip()
            if not role:
                return None
            ledger = self.get_ledger(kernel)
            return ledger.record_event(
                role,
                prompt_tokens=_safe_nonneg_int(payload.get("prompt_tokens")),
                cached_l0_tokens=_safe_nonneg_int(payload.get("cached_l0_tokens")),
                completion_tokens=_safe_nonneg_int(payload.get("completion_tokens")),
                saved_flagship_tokens=_safe_nonneg_int(payload.get("saved_flagship_tokens")),
                cliff_200k_avoided=bool(payload.get("cliff_200k_avoided", False)),
                intent_id=str(payload.get("intent_id") or ""),
                now_iso=str(payload.get("now_iso") or ""),
            )

        kernel.register_hooks("roi.record", _on_roi_record, plugin_name=self.name)


def create_plugin(db_path: Path | str | None = None) -> RoiLedgerPlugin:
    """Factory entry point for the ROI ledger plugin."""
    return RoiLedgerPlugin(db_path=db_path)


__all__ = [
    "DEFAULT_PRICING",
    "NANO_PER_USD",
    "PLUGIN_NAME",
    "RoiLedger",
    "RoiLedgerPlugin",
    "TAX_ALERT_MIN_ENTRIES",
    "TOKENS_PER_MILLION",
    "USD_QUANT",
    "create_plugin",
]
