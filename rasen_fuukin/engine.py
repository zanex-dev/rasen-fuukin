"""Unified prospective-intention engine facade for rasen-fuukin."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
import json
import math
import os
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import TYPE_CHECKING, Any
import uuid

from rasen_fuukin.bridges.win_tray import RasenTrayController
from rasen_fuukin.compiler import (
    PICKER_L0_SHA256,
    PICKER_L0_SYSTEM_PROMPT,
    CompilerRunnerProtocol,
    HttpOpenAICompatRunner,
    TorchPicker,
)
from rasen_fuukin.core.contracts import (
    INTENTION_STATUSES,
    LOCKED_DOMAINS,
    StagedBriefing,
    TriggerPin,
    TypedIntention,
    WhisperThought,
)
from rasen_fuukin.core.kernel import ENV_HOME, RasenKernel
from rasen_fuukin.cylinder.matcher import sparse_similarity
from rasen_fuukin.cylinder.store import (
    TERMINAL_STATUSES,
    IntentionCylinder,
    validate_pin,
)

DEFAULT_REPEATABLE_COOLDOWN_SEC: int = 3600
from rasen_fuukin.daemon import RasenDaemonRunner
from rasen_fuukin.fuzetsu.reservoir import ThoughtReservoir
from rasen_fuukin.fuzetsu.sandbox import FuzetsuSandbox, ProbeFn
from rasen_fuukin.gate.policy import (
    DEFAULT_MAX_DAILY_BUDGET,
    DEFAULT_THRESHOLD,
    FEEDBACK_KINDS,
    CardBridgeProtocol,
    VoICalibrationGate,
)
from rasen_fuukin.presence import FlowPresenceTracker
from rasen_fuukin.security import (
    AAD_INTENTION,
    DEFAULT_MAX_BUNDLE_BYTES,
    DEFAULT_VAULT_FILENAME,
    ORIGIN_TRUST_LEVELS,
    ActionProposalGate,
    AuditChainLedger,
    IntentionSealStore,
    OriginTrustGuard,
    RasenLoopbackServer,
    RunawayCircuitBreaker,
    SecretVault,
    SecurityPoisonError,
    export_safe_bundle,
    import_safe_bundle,
    sanitize_text,
    sign_canonical,
    verify_canonical,
)
from rasen_fuukin.storage import (
    CURRENT_SCHEMA_VERSION,
    RasenSQLiteHub,
    get_applied_migrations,
    get_schema_version,
)

if TYPE_CHECKING:
    from rasen_fuukin.plugins.epoch_vault import EpochColdVault
    from rasen_fuukin.plugins.roi_ledger import RoiLedger
    from rasen_fuukin.plugins.thermal_radar import ThermalRadar

DEFAULT_DB_FILENAME: str = "rasen_fuukin.db"
ENGINE_VERSION: str = "0.6.0"
_DOMAIN_SET: frozenset[str] = frozenset(LOCKED_DOMAINS)
_TERMINAL_STATUSES: frozenset[str] = frozenset({"enacted", "self_cancelled", "expired"})
_ROI_SAVED_TOKENS_BREAK_SEAL: int = 2_400
_ROI_SAVED_TOKENS_WHISPER_POOL: int = 1_600
_ROI_SAVED_TOKENS_SELF_CANCEL: int = 1_200


class _InMemoryIntentionSealStore(IntentionSealStore):
    """Persistent single-connection in-memory adapter for IntentionSealStore."""

    def __init__(self, master_key: bytes) -> None:
        if not isinstance(master_key, (bytes, bytearray)) or not master_key:
            raise ValueError("master_key must be non-empty bytes")
        self.db_path = Path(":memory:")
        self._master_key = bytes(master_key)
        self._lock = threading.Lock()
        self._mem_conn: sqlite3.Connection | None = sqlite3.connect(
            ":memory:", check_same_thread=False
        )
        self._mem_conn.execute(
            """
            CREATE TABLE IF NOT EXISTS intention_seals (
                intent_id TEXT PRIMARY KEY,
                hmac_hex TEXT NOT NULL,
                sealed_at TEXT NOT NULL
            )
            """
        )
        self._mem_conn.commit()

    def close(self) -> None:
        with self._lock:
            if self._mem_conn is not None:
                self._mem_conn.close()
                self._mem_conn = None

    def seal(self, intent: TypedIntention, *, now_iso: str = "") -> str:
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        if not isinstance(now_iso, str):
            raise TypeError("now_iso must be a string")
        sealed_at = now_iso or _utc_now_iso()
        hmac_hex = sign_canonical(
            intent.to_dict(),
            self._master_key,
            domain_tag=AAD_INTENTION,
        )
        with self._lock:
            assert self._mem_conn is not None
            self._mem_conn.execute(
                """
                INSERT INTO intention_seals (intent_id, hmac_hex, sealed_at)
                VALUES (?, ?, ?)
                ON CONFLICT(intent_id) DO UPDATE SET
                    hmac_hex = excluded.hmac_hex,
                    sealed_at = excluded.sealed_at
                """,
                (intent.intent_id, hmac_hex, sealed_at),
            )
            self._mem_conn.commit()
        return hmac_hex

    def verify(self, intent: TypedIntention) -> bool:
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        with self._lock:
            assert self._mem_conn is not None
            row = self._mem_conn.execute(
                "SELECT hmac_hex FROM intention_seals WHERE intent_id = ?",
                (intent.intent_id,),
            ).fetchone()
        if row is None or not isinstance(row[0], str):
            return False
        return verify_canonical(
            intent.to_dict(),
            row[0],
            self._master_key,
            domain_tag=AAD_INTENTION,
        )

    def verify_all(self, intentions: Sequence[TypedIntention]) -> dict[str, Any]:
        if isinstance(intentions, (str, bytes)) or not isinstance(intentions, Sequence):
            raise TypeError("intentions must be a Sequence of TypedIntention")
        items = list(intentions)
        for intent in items:
            if not isinstance(intent, TypedIntention):
                raise TypeError("all items in intentions must be TypedIntention")
        if not items:
            return {"ok": True, "checked": 0, "tampered_ids": []}
        with self._lock:
            assert self._mem_conn is not None
            rows = self._mem_conn.execute(
                "SELECT intent_id, hmac_hex FROM intention_seals"
            ).fetchall()
        seals_by_id = {
            intent_id: hmac_hex
            for intent_id, hmac_hex in rows
            if isinstance(intent_id, str) and isinstance(hmac_hex, str)
        }
        tampered_ids: list[str] = []
        for intent in items:
            stored_hex = seals_by_id.get(intent.intent_id)
            if stored_hex is None or not verify_canonical(
                intent.to_dict(),
                stored_hex,
                self._master_key,
                domain_tag=AAD_INTENTION,
            ):
                tampered_ids.append(intent.intent_id)
        return {
            "ok": len(tampered_ids) == 0,
            "checked": len(items),
            "tampered_ids": tampered_ids,
        }


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _iso_to_epoch(ts: str) -> float:
    dt = datetime.fromisoformat(ts.strip())
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


def _clamp_unit(value: Any, default: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    numeric = float(value)
    if numeric < 0.0:
        return 0.0
    if numeric > 1.0:
        return 1.0
    return numeric


def _clean_str_tuple(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, str):
        stripped = raw.strip()
        return (stripped,) if stripped else ()
    if isinstance(raw, Iterable):
        items: list[str] = []
        seen: set[str] = set()
        for entry in raw:
            if isinstance(entry, str) and entry.strip():
                val = entry.strip()
                if val not in seen:
                    seen.add(val)
                    items.append(val)
        return tuple(items)
    return ()


def _resolve_similarity_fn(matcher_provider: Any) -> Any:
    if matcher_provider is None:
        return sparse_similarity
    if callable(matcher_provider):
        return matcher_provider
    sim_attr = getattr(matcher_provider, "sparse_similarity", None)
    if callable(sim_attr):
        return sim_attr
    sim_attr = getattr(matcher_provider, "similarity", None)
    if callable(sim_attr):
        return sim_attr
    return sparse_similarity


class RasenEngine:
    """Unified facade combining RasenKernel, IntentionCylinder, FuzetsuSandbox, ThoughtReservoir, VoICalibrationGate, TorchPicker, and proactive security armor."""

    def __init__(
        self,
        *,
        home: Path | str | None = None,
        db_path: Path | str | None = None,
        kernel: RasenKernel | None = None,
        card_bridge: CardBridgeProtocol | None = None,
        sandbox: FuzetsuSandbox | None = None,
        picker: TorchPicker | None = None,
        compiler_runner: CompilerRunnerProtocol | None = None,
        trust_guard: OriginTrustGuard | None = None,
        circuit_breaker: RunawayCircuitBreaker | None = None,
        audit_ledger: AuditChainLedger | None = None,
        presence: FlowPresenceTracker | None = None,
        vault: SecretVault | None = None,
        vault_path: Path | str | None = None,
        seals: IntentionSealStore | None = None,
        action_gate: ActionProposalGate | None = None,
        tray_controller: RasenTrayController | None = None,
        roi: RoiLedger | None = None,
        epoch_vault: EpochColdVault | None = None,
        epoch_vault_dir: Path | str | None = None,
        thermal_radar: ThermalRadar | None = None,
        max_daily_budget: int = DEFAULT_MAX_DAILY_BUDGET,
        default_threshold: float = DEFAULT_THRESHOLD,
        default_timeout_sec: float = 3.0,
        load_plugins: bool = True,
        disable_plugins: bool | None = None,
        disabled_plugins: Iterable[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.kernel: RasenKernel = (
            kernel
            if kernel is not None
            else RasenKernel(
                home=home,
                env=env,
                disable_plugins=disable_plugins,
                disabled_plugins=disabled_plugins,
            )
        )
        self.home: Path = (
            Path(home).expanduser().resolve()
            if home is not None
            else self.kernel.home
        )
        if load_plugins:
            if not self.kernel.plugins_disabled:
                from importlib.metadata import entry_points
                from rasen_fuukin.plugins import register_builtin_plugins

                builtin_records = register_builtin_plugins(self.kernel)
                builtin_names = {rec.name.lower() for rec in builtin_records}

                def _external_entry_points(group: str) -> list[Any]:
                    return [
                        ep
                        for ep in entry_points(group=group)
                        if getattr(ep, "name", "").lower() not in builtin_names
                    ]

                self.kernel.load_plugins(entry_points_provider=_external_entry_points)
            else:
                self.kernel.load_plugins()

        if db_path is not None:
            raw_db = str(db_path)
            self._is_memory_db: bool = (
                raw_db == ":memory:" or raw_db.startswith("file::memory:")
            )
            self.db_path: Path | str = (
                raw_db
                if self._is_memory_db
                else Path(db_path).expanduser().resolve()
            )
        else:
            self._is_memory_db = False
            self.home.mkdir(parents=True, exist_ok=True)
            self.db_path = self.home / DEFAULT_DB_FILENAME

        self._max_daily_budget: int = max_daily_budget
        self._default_threshold: float = default_threshold

        self._auto_card_bridge: CardBridgeProtocol | None = None
        if (
            load_plugins
            and not self.kernel.plugins_disabled
            and "reiji_bridge" not in self.kernel.disabled_plugins
            and card_bridge is None
            and self.kernel.get_provider("card_bridge") is None
        ):
            probe_bridge: Any = None
            registered_bridge = False
            try:
                from rasen_fuukin.bridges.reiji import ReijiBridgePlugin, ReijiCardBridge

                env_map = env if env is not None else os.environ
                has_explicit_home = home is not None or kernel is not None
                reiji_env_home = str(env_map.get("REIJI_MAIGO_HOME", "") or "").strip()
                is_isolated_home = False
                if has_explicit_home and not reiji_env_home:
                    try:
                        is_isolated_home = (
                            self.home.expanduser().resolve()
                            != (Path.home() / ".rasen_fuukin").resolve()
                        )
                    except OSError:
                        is_isolated_home = True
                if is_isolated_home:
                    probe_bridge = ReijiCardBridge(home=self.home.parent / "reiji_maigo")
                else:
                    probe_bridge = ReijiCardBridge()
                if probe_bridge.is_available:
                    self.kernel.register_plugin(
                        ReijiBridgePlugin(bridge=probe_bridge),
                        name="reiji_bridge",
                        source="auto",
                    )
                    self._auto_card_bridge = probe_bridge
                    registered_bridge = True
            except Exception:
                pass
            finally:
                if not registered_bridge and probe_bridge is not None:
                    probe_close = getattr(probe_bridge, "close", None)
                    if callable(probe_close):
                        try:
                            probe_close()
                        except Exception:
                            pass

        self._explicit_card_bridge: CardBridgeProtocol | None = card_bridge
        if card_bridge is not None and self.kernel.get_provider("card_bridge") is None:
            self.kernel.register_providers(
                card_bridge=card_bridge,
                name="direct_card_bridge",
                default=True,
                replace=True,
            )

        self._similarity_fn = _resolve_similarity_fn(self.kernel.get_provider("matcher"))

        self.db_hub: RasenSQLiteHub = RasenSQLiteHub(self.db_path, auto_migrate=True)
        try:
            self.cylinder: IntentionCylinder = IntentionCylinder(self.db_path, hub=self.db_hub, owns_hub=True)
            self._owns_sandbox: bool = (sandbox is None)
            self.sandbox: FuzetsuSandbox = (
                sandbox if sandbox is not None else FuzetsuSandbox(default_timeout_sec=default_timeout_sec)
            )
            self.builtin_probes_attached: bool = False
            loaded_plugin_names = set(self.kernel.status().get("loaded_plugins", ()))
            if load_plugins and "builtin_probes" in loaded_plugin_names:
                from rasen_fuukin.plugins.probes import attach_builtin_probes

                attach_builtin_probes(self.sandbox, hub=self.db_hub)
                self.builtin_probes_attached = True

            self.reservoir: ThoughtReservoir = ThoughtReservoir(
                self.db_path, similarity_fn=self._similarity_fn, hub=self.db_hub,
            )
            self.gate: VoICalibrationGate = VoICalibrationGate(
                self.db_path,
                max_daily_budget=max_daily_budget,
                default_threshold=default_threshold,
                card_bridge=self.card_bridge,
                hub=self.db_hub,
            )
            self.trust_guard: OriginTrustGuard = trust_guard if trust_guard is not None else OriginTrustGuard()
            self.circuit_breaker: RunawayCircuitBreaker = (
                circuit_breaker if circuit_breaker is not None else RunawayCircuitBreaker()
            )
            has_explicit_home = (
                home is not None
                or kernel is not None
                or (env is not None and ENV_HOME in env)
                or (env is None and ENV_HOME in os.environ)
            )
            if vault is not None:
                self.vault: SecretVault = vault
            elif vault_path is not None:
                self.vault = SecretVault(vault_path)
            elif not has_explicit_home and db_path is not None and not self._is_memory_db:
                self.vault = SecretVault(Path(self.db_path).parent / DEFAULT_VAULT_FILENAME)
            else:
                self.vault = SecretVault(self.home / DEFAULT_VAULT_FILENAME)

            use_audit_vault = not self._is_memory_db or vault is not None or vault_path is not None
            self.audit_ledger: AuditChainLedger = (
                audit_ledger if audit_ledger is not None else AuditChainLedger(
                    self.db_path, hub=self.db_hub, vault=self.vault if use_audit_vault else None,
                )
            )
            self._audit_key_source = {
                "vault": self.audit_ledger._vault,
                "vault_path": self.audit_ledger._vault_path,
                "anchor_key": self.audit_ledger._explicit_anchor_key,
            }

            self.presence: FlowPresenceTracker = presence if presence is not None else FlowPresenceTracker()

            self._picker_auto_wired: bool = False
            if picker is not None:
                self.picker: TorchPicker = picker
            else:
                resolved_runner: CompilerRunnerProtocol | None = compiler_runner
                if resolved_runner is None:
                    flash_endpoint = (self.vault.get_secret("flash_endpoint") or "").strip()
                    if flash_endpoint:
                        flash_api_key = self.vault.get_secret("flash_api_key") or ""
                        flash_model = (
                            self.vault.get_secret("flash_model") or ""
                        ).strip() or "flash"
                        resolved_runner = HttpOpenAICompatRunner(
                            flash_endpoint,
                            api_key=flash_api_key,
                            model=flash_model,
                        )
                        self._picker_auto_wired = True
                    else:
                        kernel_runner = self.kernel.get_provider("compiler_runner")
                        if kernel_runner is not None:
                            resolved_runner = kernel_runner
                            self._picker_auto_wired = True
                self.picker = TorchPicker(runner=resolved_runner)

            raw_key = getattr(seals, "_master_key", None)
            if isinstance(raw_key, (bytes, bytearray)) and raw_key:
                self._master_key: bytes = bytes(raw_key)
            elif self._is_memory_db and not has_explicit_home and vault is None and vault_path is None:
                self._master_key = secrets.token_bytes(32)
            else:
                self._master_key = self.vault.get_or_create_master_key()
            self.seals: IntentionSealStore = (
                seals if seals is not None else IntentionSealStore(self.db_path, self._master_key, hub=self.db_hub)
            )

            self.action_gate: ActionProposalGate = (
                action_gate if action_gate is not None else ActionProposalGate(self.db_path, hub=self.db_hub)
            )
            from rasen_fuukin.plugins.epoch_vault import (
                ENV_EPOCH_VAULT_DIR,
                EpochColdVault,
                resolve_epoch_vault_dir,
            )
            from rasen_fuukin.plugins.roi_ledger import RoiLedger
            from rasen_fuukin.plugins.thermal_radar import ThermalRadar

            self.roi: RoiLedger = (
                roi if roi is not None else RoiLedger(self.db_path, hub=self.db_hub)
            )
            if epoch_vault is not None:
                self.epoch_vault: EpochColdVault | None = epoch_vault
            elif self._is_memory_db:
                self.epoch_vault = None
            else:
                env_map = os.environ if env is None else env
                env_vault = (env_map.get(ENV_EPOCH_VAULT_DIR) or "").strip()
                if epoch_vault_dir is not None:
                    resolved_epoch_dir = resolve_epoch_vault_dir(
                        self,
                        vault_dir=epoch_vault_dir,
                        env=env,
                    )
                elif env_vault:
                    resolved_epoch_dir = resolve_epoch_vault_dir(self, env=env)
                elif not has_explicit_home and db_path is not None:
                    resolved_epoch_dir = (Path(self.db_path).parent / "epoch_vault").resolve()
                else:
                    resolved_epoch_dir = resolve_epoch_vault_dir(self, env=env)
                self.epoch_vault = EpochColdVault(
                    self.db_path,
                    resolved_epoch_dir,
                    seal_fn=self.seals.seal,
                    verify_seal_fn=self.seals.verify,
                )

            if thermal_radar is not None:
                self.thermal_radar: ThermalRadar = thermal_radar
            elif not has_explicit_home and db_path is not None and not self._is_memory_db:
                self.thermal_radar = ThermalRadar(Path(self.db_path).parent)
            else:
                self.thermal_radar = ThermalRadar(self.home)
            self._last_thermal_snapshot: dict[str, Any] | None = None

            self.tray_controller: RasenTrayController | None = tray_controller
            self._owner_thread_id: int = threading.get_ident()
            self._dispatch_lock: threading.Lock = threading.Lock()
            self._warmup_matcher_graph()
        except BaseException:
            self.db_hub.checkpoint_and_close()
            if self._auto_card_bridge is not None:
                self._auto_card_bridge.close()
            raise

    def _warmup_matcher_graph(self) -> None:
        """Warm up the matcher co-occurrence graph from persisted intentions and thoughts."""
        for item in self.cylinder.list_intentions(
            status=("formed", "watching", "staged"), skip_corrupted=True
        ):
            self._observe_matcher_tags(item.tags)
        for item in self.reservoir.list_thoughts(status="pending"):
            self._observe_matcher_tags(item.tags)

    @property
    def card_bridge(self) -> CardBridgeProtocol | None:
        """Return explicit card bridge or live kernel card_bridge provider."""
        if self._explicit_card_bridge is not None:
            return self._explicit_card_bridge
        return self.kernel.get_provider("card_bridge")

    @card_bridge.setter
    def card_bridge(self, value: CardBridgeProtocol | None) -> None:
        self._explicit_card_bridge = value

    def close(self) -> None:
        """Close all underlying SQLite connections."""
        if self._owns_sandbox:
            self.sandbox.close()
        self.cylinder.close()
        self.reservoir.close()
        self.gate.close()
        self.audit_ledger.close()
        self.roi.close()
        seal_close = getattr(self.seals, "close", None)
        if callable(seal_close):
            seal_close()
        mem_conn = getattr(self.action_gate, "_mem_conn", None)
        if mem_conn is not None:
            try:
                mem_conn.close()
            finally:
                self.action_gate._mem_conn = None
        seen_bridges: set[int] = set()
        for bridge in (
            getattr(self, "_auto_card_bridge", None),
            getattr(self, "_explicit_card_bridge", None),
            self.kernel.get_provider("card_bridge"),
        ):
            if bridge is None or id(bridge) in seen_bridges:
                continue
            seen_bridges.add(id(bridge))
            bridge_close = getattr(bridge, "close", None)
            if callable(bridge_close):
                try:
                    bridge_close()
                except Exception:
                    pass
        self._auto_card_bridge = None
        if getattr(self, "db_hub", None) is not None:
            self.db_hub.checkpoint_and_close()

    def __enter__(self) -> RasenEngine:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def register_probe(
        self,
        target: str,
        fn: ProbeFn,
        *,
        read_only: bool = True,
    ) -> None:
        """Register a read-only probe onto the Fuzetsu sandbox."""
        self.sandbox.register_probe(target, fn, read_only=read_only)

    def _notify_card_bridge_resolved(
        self,
        intent: TypedIntention,
        *,
        now_iso: str,
    ) -> bool:
        """Best-effort reverse write-back to CardBridge when an intention is enacted."""
        bridge = self.card_bridge or self.kernel.get_provider("card_bridge")
        if bridge is None:
            return False
        fn = getattr(bridge, "record_intention_resolved", None)
        if not callable(fn):
            return False
        try:
            return bool(fn(intent.to_dict(), now_iso=now_iso))
        except Exception:
            return False

    def _observe_matcher_tags(self, tags: Sequence[str]) -> None:
        if len(tags) < 2:
            return
        matcher = self.kernel.get_provider("matcher")
        obs = getattr(matcher, "observe_cooccurrence", None)
        if callable(obs):
            try:
                obs(tags)
            except Exception:
                pass

    def commit_intention(
        self,
        intent: TypedIntention,
        *,
        embedding: Sequence[float] | None = None,
        origin_trust: str | None = None,
        allow_reopen: bool = False,
    ) -> TypedIntention:
        """Persist a prospective intention into the cylinder and emit commit hooks."""
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        ts = _utc_now_iso()
        normalized = replace(
            intent,
            created_at=intent.created_at or ts,
            updated_at=intent.updated_at or ts,
        )
        if origin_trust is not None:
            normalized = self.trust_guard.inspect_and_clamp(
                normalized,
                origin_trust=origin_trust,
            )
        validate_pin(normalized.pin)
        with self.db_hub.transaction():
            existing = self.cylinder.get(normalized.intent_id)
            if (
                existing is not None
                and existing.status in TERMINAL_STATUSES
                and not allow_reopen
            ):
                self.audit_ledger.append(
                    "commit_intention_skipped_terminal",
                    existing.intent_id,
                    {
                        "domain": existing.domain,
                        "status": existing.status,
                        "committed": False,
                        "reason": "terminal",
                        "origin_trust": origin_trust or "user_verified",
                    },
                    now_iso=ts,
                )
                return existing
            stored = self.cylinder.upsert(
                normalized,
                embedding=embedding,
                allow_reopen=allow_reopen,
            )
            self.seals.seal(stored, now_iso=stored.updated_at or ts)
            self.audit_ledger.append(
                "commit_intention",
                stored.intent_id,
                {
                    "domain": stored.domain,
                    "status": stored.status,
                    "origin_trust": origin_trust or "user_verified",
                },
                now_iso=stored.updated_at or ts,
            )
        self._observe_matcher_tags(stored.tags)
        self.kernel.hooks.emit("rasen.intention.committed", stored)
        return stored

    def resolve_intention(
        self,
        intent_id: str,
        *,
        status: str = "enacted",
        evidence_note: str = "",
        reason: str = "resolved",
        now_iso: str | None = None,
    ) -> TypedIntention:
        """Resolve an intention (enacted requires non-empty evidence_note)."""
        ts = _utc_now_iso() if now_iso is None else now_iso
        with self.db_hub.transaction():
            existing = self.cylinder.get(intent_id)
            had_valid_seal = existing is not None and self.seals.verify(existing)
            if status == "enacted":
                if (
                    existing is not None
                    and existing.status == "enacted"
                    and existing.evidence_note == "whisper_surfaced"
                ):
                    if not isinstance(evidence_note, str) or not evidence_note.strip():
                        raise ValueError(
                            "evidence_note must be a non-empty string when marking enacted"
                        )
                    updated = self.cylinder.upsert(
                        replace(
                            existing,
                            evidence_note=evidence_note.strip(),
                            updated_at=ts,
                        ),
                        allow_reopen=True,
                    )
                else:
                    updated = self.cylinder.mark_enacted(intent_id, evidence_note, ts)
            else:
                updated = self.cylinder.transition(
                    intent_id,
                    status,
                    reason,
                    ts,
                    evidence_note=evidence_note or None,
                )
            if had_valid_seal:
                self.seals.seal(updated, now_iso=ts)
            self.audit_ledger.append(
                "resolve_intention",
                updated.intent_id,
                {"status": updated.status, "reason": reason,
                 **({"seal_preserved_invalid": True} if not had_valid_seal else {})},
                now_iso=ts,
            )
        if updated.status == "enacted":
            self._notify_card_bridge_resolved(updated, now_iso=ts)
        self.kernel.hooks.emit("rasen.intention.resolved", updated)
        return updated

    def ingest_turn(
        self,
        content: str,
        *,
        now_iso: str | None = None,
        origin_trust: str = "user_verified",
        auto_compile: bool = True,
        domain: str | None = None,
    ) -> dict[str, Any]:
        """Sanitize, self-cancel, optionally compile intentions via TorchPicker + OriginTrustGuard, and audit."""
        if not isinstance(content, str):
            raise TypeError("content must be a string")
        if origin_trust not in ORIGIN_TRUST_LEVELS:
            raise ValueError(
                f"invalid origin_trust {origin_trust!r}; expected one of {ORIGIN_TRUST_LEVELS}"
            )
        ts = _utc_now_iso() if now_iso is None else now_iso

        sanitized_content, redacted_count = sanitize_text(content)
        with self.db_hub.transaction():
            valid_seal_ids = {
                item.intent_id for item in self.cylinder.list_intentions(
                    status=("formed", "watching", "staged"), skip_corrupted=True
                ) if self.seals.verify(item)
            }
            cancelled: list[TypedIntention] = list(
                self.cylinder.scan_self_cancellations(sanitized_content, ts)
            )
            for item in cancelled:
                if item.intent_id in valid_seal_ids:
                    self.seals.seal(item, now_iso=ts)
        cancelled_id_set: set[str] = {item.intent_id for item in cancelled}

        compiled: list[TypedIntention] = []
        blocked_poison: list[dict[str, Any]] = []
        compile_mode: str = "disabled"
        skipped_banter: bool = False

        if auto_compile:
            active_intentions = [
                item
                for item in self.cylinder.list_intentions(skip_corrupted=True)
                if item.status not in _TERMINAL_STATUSES
            ]
            compile_report = self.picker.compile_turn(
                sanitized_content,
                now_iso=ts,
                active_intentions=active_intentions,
                domain=domain,
            )
            compile_mode = compile_report.mode
            skipped_banter = compile_report.skipped_banter

            for resolved_id in compile_report.resolved_ids:
                if resolved_id in cancelled_id_set:
                    continue
                with self.db_hub.transaction():
                    existing = self.cylinder.get(resolved_id)
                    if existing is not None and existing.status not in _TERMINAL_STATUSES:
                        had_valid_seal = self.seals.verify(existing)
                        updated = self.cylinder.transition(
                            resolved_id,
                            "self_cancelled",
                            "compiler_semantic_cancel",
                            ts,
                            detail={"compiler_mode": compile_mode},
                        )
                        if had_valid_seal:
                            self.seals.seal(updated, now_iso=ts)
                        cancelled.append(updated)
                        cancelled_id_set.add(resolved_id)

            for candidate in compile_report.extracted:
                try:
                    guarded = self.trust_guard.inspect_and_clamp(
                        candidate,
                        origin_trust=origin_trust,
                    )
                except SecurityPoisonError as exc:
                    blocked_poison.append(
                        {
                            "intent_id": candidate.intent_id,
                            "title": candidate.title,
                            "origin_trust": origin_trust,
                            "reason": str(exc),
                        }
                    )
                    self.audit_ledger.append(
                        "poison_blocked",
                        candidate.intent_id,
                        {
                            "origin_trust": origin_trust,
                            "reason": str(exc),
                        },
                        now_iso=ts,
                    )
                    continue
                stored = self.commit_intention(guarded)
                compiled.append(stored)

            if compile_mode == "runner":
                est_cached_l0 = max(1, len(PICKER_L0_SYSTEM_PROMPT) // 4)
                est_prompt = (
                    est_cached_l0
                    + max(1, len(sanitized_content) // 4)
                    + len(active_intentions) * 24
                )
                est_completion = max(
                    32,
                    len(compile_report.extracted) * 64
                    + len(compile_report.resolved_ids) * 16,
                )
                self.roi.record_event(
                    "torchbearer",
                    prompt_tokens=est_prompt,
                    cached_l0_tokens=est_cached_l0,
                    completion_tokens=est_completion,
                    saved_flagship_tokens=0,
                    intent_id=compiled[0].intent_id if compiled else "",
                    now_iso=ts,
                )

        audit_entry = self.audit_ledger.append(
            "ingest_turn",
            f"turn_{uuid.uuid4().hex[:8]}",
            {
                "origin_trust": origin_trust,
                "redacted_count": redacted_count,
                "cancelled_ids": [item.intent_id for item in cancelled],
                "compiled_ids": [item.intent_id for item in compiled],
                "blocked_count": len(blocked_poison),
                "compiler_mode": compile_mode,
                "skipped_banter": skipped_banter,
            },
            now_iso=ts,
        )

        report: dict[str, Any] = {
            "now_iso": ts,
            "origin_trust": origin_trust,
            "redacted_count": redacted_count,
            "sanitized_content": sanitized_content,
            "cancelled_count": len(cancelled),
            "cancelled_ids": [item.intent_id for item in cancelled],
            "cancelled": [item.to_dict() for item in cancelled],
            "auto_compile": bool(auto_compile),
            "compiler_mode": compile_mode,
            "skipped_banter": skipped_banter,
            "compiled_count": len(compiled),
            "compiled_ids": [item.intent_id for item in compiled],
            "compiled": [item.to_dict() for item in compiled],
            "blocked_count": len(blocked_poison),
            "blocked_poison": blocked_poison,
            "audit_seq": audit_entry.get("seq"),
            "audit_hash": audit_entry.get("entry_hash") or audit_entry.get("hash"),
        }
        self.kernel.hooks.emit("rasen.turn.ingested", report)
        return report

    def sync_foresight_cards(
        self,
        *,
        now_iso: str | None = None,
    ) -> list[TypedIntention]:
        """Project foresight_until cards from CardBridge into time_window TriggerPin intentions."""
        bridge = self.card_bridge or self.kernel.get_provider("card_bridge")
        if bridge is None:
            return []
        ts = _utc_now_iso() if now_iso is None else now_iso

        try:
            raw_cards = bridge.list_foresight_cards(now_iso=ts)
        except Exception:
            return []

        projected: list[TypedIntention] = []
        for card in raw_cards or ():
            if not isinstance(card, Mapping):
                continue
            foresight_until = card.get("foresight_until")
            if not isinstance(foresight_until, str) or not foresight_until.strip():
                continue
            foresight_until = foresight_until.strip()

            card_id = str(card.get("card_id") or card.get("id") or "").strip()
            if not card_id:
                continue

            intent_id = f"foresight:{card_id}"
            raw_domain = str(card.get("domain") or "proj").strip()
            domain = raw_domain if raw_domain in _DOMAIN_SET else "proj"

            title = str(
                card.get("title")
                or card.get("foresight_note")
                or card.get("summary")
                or f"Foresight {card_id}"
            ).strip()
            scope = str(
                card.get("foresight_note")
                or card.get("summary")
                or card.get("title")
                or title
            ).strip()

            predicate: dict[str, Any] = {"end": foresight_until}
            not_before = card.get("not_before")
            if isinstance(not_before, str) and not_before.strip():
                not_before = not_before.strip()
                predicate["start"] = not_before
            else:
                not_before = None

            pin = TriggerPin(
                kind="time_window",
                target=f"card:{card_id}",
                predicate=predicate,
                not_before=not_before,
                expires_at=foresight_until,
            )

            tags = list(_clean_str_tuple(card.get("tags")))
            if "foresight" not in tags:
                tags.append("foresight")

            cancel_cues = _clean_str_tuple(card.get("cancel_cues"))
            salience = _clamp_unit(card.get("salience"), 0.7)
            urgency = _clamp_unit(card.get("urgency"), 0.55)

            with self.db_hub.transaction():
                cur = self.cylinder.get(intent_id)
                if cur is not None and not self.seals.verify(cur):
                    self.audit_ledger.append(
                        "tampered_intention_blocked", cur.intent_id,
                        {"domain": cur.domain, "status": cur.status, "action": "sync_foresight_cards"},
                        now_iso=ts,
                    )
                    continue
                if cur is not None and cur.status in _TERMINAL_STATUSES:
                    continue
                intention = TypedIntention(
                    intent_id=intent_id,
                    domain=domain,
                    title=title,
                    scope=scope,
                    pin=pin,
                    cancel_cues=cancel_cues,
                    tags=tuple(tags),
                    salience=salience,
                    urgency=urgency,
                    status=cur.status if cur is not None else "watching",
                    source_card_id=card_id,
                    created_at=cur.created_at if cur is not None else ts,
                    updated_at=ts,
                )
                stored = self.cylinder.upsert(intention)
                self.seals.seal(stored, now_iso=ts)
            self._observe_matcher_tags(stored.tags)
            projected.append(stored)

        self.kernel.hooks.emit(
            "rasen.foresight.synced",
            {"now_iso": ts, "synced_ids": [item.intent_id for item in projected]},
        )
        return projected

    def _stage_briefing(self, intent: TypedIntention, now_iso: str) -> StagedBriefing:
        stager = self.kernel.get_provider("stager")
        if stager is not None and hasattr(stager, "stage") and callable(stager.stage):
            return stager.stage(intent, now_iso)
        return self.sandbox.stage(intent, now_iso)

    def rearm_repeatable_staged(
        self,
        now_iso: str | None = None,
        *,
        default_cooldown_sec: float = DEFAULT_REPEATABLE_COOLDOWN_SEC,
        _require_strict_advance: bool = False,
    ) -> list[TypedIntention]:
        """Re-arm repeatable ``staged`` intentions back to ``watching`` after cooldown."""
        ts = _utc_now_iso() if now_iso is None else now_iso
        now_epoch = _iso_to_epoch(ts)
        staged_items = self.cylinder.list_intentions(status="staged", skip_corrupted=True)
        if not staged_items:
            return []

        if (
            isinstance(default_cooldown_sec, bool)
            or not isinstance(default_cooldown_sec, (int, float))
            or not math.isfinite(float(default_cooldown_sec))
            or float(default_cooldown_sec) <= 0.0
        ):
            effective_default_cd = float(DEFAULT_REPEATABLE_COOLDOWN_SEC)
        else:
            effective_default_cd = float(default_cooldown_sec)

        pending_intent_ids = {
            t.intent_id for t in self.reservoir.list_thoughts(status="pending")
        }
        rearmed: list[TypedIntention] = []
        for item in staged_items:
            pred = item.pin.predicate
            if not bool(pred.get("repeatable")):
                continue
            if item.intent_id in pending_intent_ids:
                continue
            if item.pin.expires_at is not None:
                try:
                    if now_epoch >= _iso_to_epoch(item.pin.expires_at):
                        continue
                except ValueError:
                    pass

            raw_cd = pred.get(
                "cooldown_sec",
                pred.get("cooldown_seconds", pred.get("repeat_cooldown_sec", effective_default_cd)),
            )
            if (
                isinstance(raw_cd, bool)
                or not isinstance(raw_cd, (int, float))
                or not math.isfinite(float(raw_cd))
                or float(raw_cd) <= 0.0
            ):
                cooldown_sec = effective_default_cd
            else:
                cooldown_sec = float(raw_cd)

            fire_stats = self.cylinder.get_fire_stats(item.intent_id)
            last_ts = fire_stats.get("last_fired_at") or item.updated_at or item.created_at
            if last_ts:
                try:
                    elapsed = now_epoch - _iso_to_epoch(last_ts)
                except ValueError:
                    elapsed = cooldown_sec
                if cooldown_sec > 0.0:
                    if elapsed < cooldown_sec:
                        continue
                elif _require_strict_advance:
                    if elapsed <= 0.0:
                        continue
                elif elapsed < 0.0:
                    continue

            with self.db_hub.transaction():
                cur = self.cylinder.get(item.intent_id)
                if cur is None or cur.status != "staged":
                    continue
                if not self.seals.verify(cur):
                    self.audit_ledger.append(
                        "tampered_intention_blocked", cur.intent_id,
                        {"domain": cur.domain, "status": cur.status, "action": "repeatable_rearm"},
                        now_iso=ts,
                    )
                    continue
                updated = self.cylinder.transition(
                    item.intent_id,
                    "watching",
                    "repeatable_staged_rearmed",
                    ts,
                    detail={"cooldown_sec": cooldown_sec},
                )
                self.seals.seal(updated, now_iso=ts)
                self.audit_ledger.append(
                    "repeatable_rearmed",
                    updated.intent_id,
                    {
                        "domain": updated.domain,
                        "reason": "repeatable_staged_rearmed",
                        "cooldown_sec": cooldown_sec,
                    },
                    now_iso=ts,
                )
            rearmed.append(updated)
        return rearmed

    def idle_tick(
        self,
        *,
        now_iso: str | None = None,
        user_state: str = "normal",
        events: Sequence[str] = (),
        state_map: Mapping[str, Any] | None = None,
        sync_cards: bool = False,
    ) -> dict[str, Any]:
        """Run one idle-time evaluation cycle: pins -> HMAC verify -> Fuzetsu staging -> VoI gate -> circuit breaker -> whisper/break_seal."""
        ts = _utc_now_iso() if now_iso is None else now_iso
        now_epoch = _iso_to_epoch(ts)
        resolved_user_state = (
            self.presence.infer_user_state() if user_state == "auto" else user_state
        )
        synced = self.sync_foresight_cards(now_iso=ts) if sync_cards else []
        rearmed_staged = self.rearm_repeatable_staged(
            now_iso=ts,
            _require_strict_advance=True,
        )

        with self.db_hub.transaction():
            pre_eval_active = self.cylinder.list_intentions(status=("formed", "watching"), skip_corrupted=True)
            pre_eval_valid_ids = {
                item.intent_id
                for item in pre_eval_active
                if self.seals.verify(item)
            }
            last_log_id = self.db_hub.fetchone("SELECT COALESCE(MAX(log_id), 0) FROM transition_log")[0]
            due_intentions = self.cylinder.evaluate_due_pins(
                ts,
                events=events,
                state_map=state_map,
                probe_targets=self.sandbox.registered_targets(),
            )
            if pre_eval_valid_ids:
                for term_item in self.cylinder.list_intentions(
                    status=("expired", "self_cancelled"), skip_corrupted=True
                ):
                    if term_item.intent_id in pre_eval_valid_ids:
                        self.seals.seal(term_item, now_iso=ts)
            for row in self.db_hub.fetchall(
                "SELECT t.intent_id, i.domain, i.status, t.detail_json FROM transition_log t "
                "JOIN intentions i ON i.intent_id = t.intent_id "
                "WHERE t.log_id > ? AND t.reason = 'invalid_pin' ORDER BY t.log_id",
                (last_log_id,),
            ):
                self.audit_ledger.append(
                    "pin_invalid_isolated", row["intent_id"],
                    {"domain": row["domain"], "status": row["status"], "reason": "invalid_pin",
                     "detail": json.loads(row["detail_json"])},
                    now_iso=ts,
                )

        break_seal: list[dict[str, Any]] = []
        whisper_pool: list[dict[str, Any]] = []
        hold_silent: list[dict[str, Any]] = []
        self_cancel: list[dict[str, Any]] = []
        circuit_breaker_tripped: list[str] = []
        tamper_blocked: list[dict[str, Any]] = []

        for intent in due_intentions:
            with self.db_hub.transaction():
                cur = self.cylinder.get(intent.intent_id)
                if cur is None or cur.status not in ("formed", "watching"):
                    continue
                if not self.seals.verify(cur):
                    self.audit_ledger.append(
                        "tamper_blocked",
                        cur.intent_id,
                        {
                            "domain": cur.domain,
                            "title": cur.title,
                            "reason": "hmac_seal_mismatch",
                        },
                        now_iso=ts,
                    )
                    tamper_blocked.append(
                        {
                            "intent_id": cur.intent_id,
                            "domain": cur.domain,
                            "title": cur.title,
                            "reason": "hmac_seal_mismatch",
                        }
                    )
                    continue
                intent = cur

            briefing = self._stage_briefing(intent, ts)
            decision = self.gate.evaluate(
                intent,
                briefing,
                now_iso=ts,
                user_state=resolved_user_state,
                commit_budget=False,
            )

            if decision.outcome == "self_cancel":
                with self.db_hub.transaction():
                    cur = self.cylinder.get(intent.intent_id)
                    if cur is None or cur.status not in ("formed", "watching"):
                        continue
                    if not self.seals.verify(cur):
                        blocked = {"intent_id": cur.intent_id, "domain": cur.domain, "status": cur.status, "action": "idle_tick"}
                        self.audit_ledger.append("tampered_intention_blocked", cur.intent_id, blocked, now_iso=ts)
                        tamper_blocked.append(blocked)
                        continue
                    updated = self.cylinder.transition(
                        intent.intent_id,
                        "self_cancelled",
                        decision.reason,
                        ts,
                        detail={"outcome": decision.outcome},
                    )
                    self.seals.seal(updated, now_iso=ts)
                    self.audit_ledger.append(
                        "self_cancel",
                        intent.intent_id,
                        {"domain": intent.domain, "reason": decision.reason},
                        now_iso=ts,
                    )
                    self.roi.record_event(
                        "self_cancel",
                        prompt_tokens=0,
                        cached_l0_tokens=0,
                        completion_tokens=0,
                        saved_flagship_tokens=_ROI_SAVED_TOKENS_SELF_CANCEL,
                        intent_id=intent.intent_id,
                        now_iso=ts,
                    )
                self_cancel.append(
                    {
                        "intent": updated.to_dict(),
                        "briefing": briefing.to_dict(),
                        "decision": decision.to_dict(),
                    }
                )
            elif decision.outcome == "break_seal":
                tray_payload: dict[str, Any] | None = None
                with self.db_hub.transaction():
                    cur = self.cylinder.get(intent.intent_id)
                    if cur is None or cur.status not in ("formed", "watching"):
                        continue
                    if not self.seals.verify(cur):
                        blocked = {"intent_id": cur.intent_id, "domain": cur.domain, "status": cur.status, "action": "idle_tick"}
                        self.audit_ledger.append("tampered_intention_blocked", cur.intent_id, blocked, now_iso=ts)
                        tamper_blocked.append(blocked)
                        continue
                    has_budget = self.gate.remaining_budget(ts) > 0
                    allowed = False
                    breaker_reason = ""
                    budget_committed = False
                    if has_budget:
                        allowed, breaker_reason = self.circuit_breaker.allow_break_seal(
                            intent.intent_id,
                            now_epoch,
                        )
                        if allowed:
                            budget_committed = self.gate.commit_interruption(
                                intent,
                                decision,
                                now_iso=ts,
                                user_state=resolved_user_state,
                            )
                    if allowed and budget_committed:
                        updated = self.cylinder.transition(
                            intent.intent_id,
                            "staged",
                            decision.reason,
                            ts,
                            detail={
                                "outcome": decision.outcome,
                                "net_voi": decision.net_voi,
                            },
                        )
                        self.seals.seal(updated, now_iso=ts)
                        self.audit_ledger.append(
                            "break_seal",
                            intent.intent_id,
                            {
                                "domain": intent.domain,
                                "net_voi": decision.net_voi,
                                "reason": decision.reason,
                            },
                            now_iso=ts,
                        )
                        self.roi.record_event(
                            "break_seal",
                            prompt_tokens=0,
                            cached_l0_tokens=0,
                            completion_tokens=0,
                            saved_flagship_tokens=_ROI_SAVED_TOKENS_BREAK_SEAL,
                            intent_id=intent.intent_id,
                            now_iso=ts,
                        )
                        entry = {
                            "intent": updated.to_dict(),
                            "briefing": briefing.to_dict(),
                            "decision": decision.to_dict(),
                        }
                        break_seal.append(entry)
                        if self.tray_controller is not None:
                            tray_payload = {
                                "intent_id": updated.intent_id,
                                "domain": updated.domain,
                                "title": updated.title,
                                "summary": briefing.delta_summary.strip() or updated.title,
                                "created_at": ts,
                            }
                    elif has_budget and not allowed:
                        circuit_breaker_tripped.append(intent.intent_id)
                        degraded_decision = replace(
                            decision,
                            outcome="whisper_pool",
                            reason=f"circuit_breaker_tripped:{breaker_reason}",
                        )
                        updated = self.cylinder.transition(
                            intent.intent_id,
                            "staged",
                            degraded_decision.reason,
                            ts,
                            detail={
                                "outcome": "whisper_pool",
                                "original_outcome": "break_seal",
                                "breaker_reason": breaker_reason,
                                "net_voi": decision.net_voi,
                            },
                        )
                        self.seals.seal(updated, now_iso=ts)
                        thought = WhisperThought(
                            thought_id=f"wt_{intent.intent_id}_{uuid.uuid4().hex[:8]}",
                            intent_id=intent.intent_id,
                            domain=intent.domain,
                            summary=briefing.delta_summary.strip() or intent.title,
                            staged_payload={
                                "briefing": briefing.to_dict(),
                                "decision": degraded_decision.to_dict(),
                                "circuit_breaker_tripped": True,
                                "breaker_reason": breaker_reason,
                            },
                            tags=intent.tags,
                            salience=_clamp_unit(max(intent.salience, briefing.estimated_voi), 0.5),
                            status="pending",
                            created_at=ts,
                        )
                        deposited = self.reservoir.deposit(thought)
                        self.audit_ledger.append(
                            "circuit_breaker_degraded",
                            intent.intent_id,
                            {
                                "domain": intent.domain,
                                "breaker_reason": breaker_reason,
                                "original_outcome": "break_seal",
                                "degraded_outcome": "whisper_pool",
                                "thought_id": deposited.thought_id,
                            },
                            now_iso=ts,
                        )
                        self.roi.record_event(
                            "whisper_pool",
                            prompt_tokens=0,
                            cached_l0_tokens=0,
                            completion_tokens=0,
                            saved_flagship_tokens=_ROI_SAVED_TOKENS_WHISPER_POOL,
                            intent_id=intent.intent_id,
                            now_iso=ts,
                        )
                        whisper_pool.append(
                            {
                                "intent": updated.to_dict(),
                                "briefing": briefing.to_dict(),
                                "decision": degraded_decision.to_dict(),
                                "thought": deposited.to_dict(),
                                "circuit_breaker_tripped": True,
                            }
                        )
                    else:
                        degraded_decision = replace(
                            decision,
                            outcome="whisper_pool",
                            reason="budget_exhausted_whisper_pool",
                        )
                        updated = self.cylinder.transition(
                            intent.intent_id,
                            "staged",
                            degraded_decision.reason,
                            ts,
                            detail={
                                "outcome": "whisper_pool",
                                "original_outcome": "break_seal",
                                "net_voi": decision.net_voi,
                            },
                        )
                        self.seals.seal(updated, now_iso=ts)
                        thought = WhisperThought(
                            thought_id=f"wt_{intent.intent_id}_{uuid.uuid4().hex[:8]}",
                            intent_id=intent.intent_id,
                            domain=intent.domain,
                            summary=briefing.delta_summary.strip() or intent.title,
                            staged_payload={
                                "briefing": briefing.to_dict(),
                                "decision": degraded_decision.to_dict(),
                            },
                            tags=intent.tags,
                            salience=_clamp_unit(max(intent.salience, briefing.estimated_voi), 0.5),
                            status="pending",
                            created_at=ts,
                        )
                        deposited = self.reservoir.deposit(thought)
                        self.audit_ledger.append(
                            "whisper_pool",
                            intent.intent_id,
                            {
                                "domain": intent.domain,
                                "reason": degraded_decision.reason,
                                "thought_id": deposited.thought_id,
                            },
                            now_iso=ts,
                        )
                        self.roi.record_event(
                            "whisper_pool",
                            prompt_tokens=0,
                            cached_l0_tokens=0,
                            completion_tokens=0,
                            saved_flagship_tokens=_ROI_SAVED_TOKENS_WHISPER_POOL,
                            intent_id=intent.intent_id,
                            now_iso=ts,
                        )
                        whisper_pool.append(
                            {
                                "intent": updated.to_dict(),
                                "briefing": briefing.to_dict(),
                                "decision": degraded_decision.to_dict(),
                                "thought": deposited.to_dict(),
                            }
                        )
                if tray_payload is not None and self.tray_controller is not None:
                    try:
                        self.tray_controller.notify_break_seal(tray_payload)
                    except Exception:
                        pass
            elif decision.outcome == "whisper_pool":
                with self.db_hub.transaction():
                    cur = self.cylinder.get(intent.intent_id)
                    if cur is None or cur.status not in ("formed", "watching"):
                        continue
                    if not self.seals.verify(cur):
                        blocked = {"intent_id": cur.intent_id, "domain": cur.domain, "status": cur.status, "action": "idle_tick"}
                        self.audit_ledger.append("tampered_intention_blocked", cur.intent_id, blocked, now_iso=ts)
                        tamper_blocked.append(blocked)
                        continue
                    updated = self.cylinder.transition(
                        intent.intent_id,
                        "staged",
                        decision.reason,
                        ts,
                        detail={
                            "outcome": decision.outcome,
                            "net_voi": decision.net_voi,
                        },
                    )
                    self.seals.seal(updated, now_iso=ts)
                    thought = WhisperThought(
                        thought_id=f"wt_{intent.intent_id}_{uuid.uuid4().hex[:8]}",
                        intent_id=intent.intent_id,
                        domain=intent.domain,
                        summary=briefing.delta_summary.strip() or intent.title,
                        staged_payload={
                            "briefing": briefing.to_dict(),
                            "decision": decision.to_dict(),
                        },
                        tags=intent.tags,
                        salience=_clamp_unit(max(intent.salience, briefing.estimated_voi), 0.5),
                        status="pending",
                        created_at=ts,
                    )
                    deposited = self.reservoir.deposit(thought)
                    self.audit_ledger.append(
                        "whisper_pool",
                        intent.intent_id,
                        {
                            "domain": intent.domain,
                            "thought_id": deposited.thought_id,
                            "net_voi": decision.net_voi,
                        },
                        now_iso=ts,
                    )
                    self.roi.record_event(
                        "whisper_pool",
                        prompt_tokens=0,
                        cached_l0_tokens=0,
                        completion_tokens=0,
                        saved_flagship_tokens=_ROI_SAVED_TOKENS_WHISPER_POOL,
                        intent_id=intent.intent_id,
                        now_iso=ts,
                    )
                whisper_pool.append(
                    {
                        "intent": updated.to_dict(),
                        "briefing": briefing.to_dict(),
                        "decision": decision.to_dict(),
                        "thought": deposited.to_dict(),
                    }
                )
            else:
                hold_silent.append(
                    {
                        "intent": intent.to_dict(),
                        "briefing": briefing.to_dict(),
                        "decision": decision.to_dict(),
                    }
                )

        report: dict[str, Any] = {
            "now_iso": ts,
            "user_state": resolved_user_state,
            "synced_count": len(synced),
            "rearmed_count": len(rearmed_staged),
            "due_count": len(due_intentions),
            "break_seal": break_seal,
            "whisper_pool": whisper_pool,
            "hold_silent": hold_silent,
            "self_cancel": self_cancel,
            "circuit_breaker_tripped": circuit_breaker_tripped,
            "tamper_blocked": tamper_blocked,
            "remaining_budget": self.gate.remaining_budget(ts),
        }
        self.kernel.hooks.emit("rasen.idle.tick", report)
        return report

    def verify_audit(self) -> dict[str, Any]:
        """Verify integrity of the tamper-evident SHA-256 security audit chain."""
        return self.audit_ledger.verify_chain()

    def sample_presence(self) -> dict[str, Any]:
        """Sample physical flow/idle presence without capturing private UI data."""
        return self.presence.sample().to_dict()

    def verify_seals(self) -> dict[str, Any]:
        """Verify row-level HMAC-SHA256 seals for all intentions in the cylinder."""
        return self.seals.verify_all(self.cylinder.list_intentions())

    def propose_action(
        self,
        intent_id: str,
        command: str,
        *,
        summary: str = "",
        now_epoch: float | None = None,
        ttl_sec: float | None = None,
    ) -> dict[str, Any]:
        """Classify and persist a proactive L0/L1/L2 action proposal."""
        result = self.action_gate.propose(
            intent_id,
            command,
            summary=summary,
            now_epoch=now_epoch,
            ttl_sec=ttl_sec,
        )
        ts = _utc_now_iso()
        self.audit_ledger.append(
            "action_proposed",
            result["proposal_id"],
            {
                "intent_id": result["intent_id"],
                "tier": result["tier"],
                "status": result["status"],
                "reason": result["reason"],
            },
            now_iso=ts,
        )
        self.kernel.hooks.emit("rasen.action.proposed", result)
        return result

    def decide_action(
        self,
        proposal_id: str,
        *,
        approve: bool,
        actor: str = "user",
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        """Approve or reject a pending L1 action proposal."""
        result = self.action_gate.decide(
            proposal_id,
            approve=approve,
            actor=actor,
            now_epoch=now_epoch,
        )
        ts = _utc_now_iso()
        self.audit_ledger.append(
            "action_decided",
            result["proposal_id"],
            {
                "intent_id": result["intent_id"],
                "tier": result["tier"],
                "status": result["status"],
                "actor": actor,
                "changed": bool(result.get("changed", False)),
            },
            now_iso=ts,
        )
        self.kernel.hooks.emit("rasen.action.decided", result)
        return result

    def list_action_proposals(self, *, status: str | None = "pending") -> list[dict[str, Any]]:
        """List action proposals filtered by status (or all when status is None)."""
        return self.action_gate.list_proposals(status=status)

    def export_bundle(self, bundle_path: Path | str) -> dict[str, Any]:
        """Export a consistent SQLite snapshot into a signed ZIP_STORED safe bundle."""
        if self._is_memory_db:
            raise ValueError("Cannot export a safe bundle from an in-memory database")
        result = export_safe_bundle(
            self.db_path,
            bundle_path,
            master_key=self._master_key,
        )
        self.audit_ledger.append(
            "bundle_exported",
            str(bundle_path),
            {"db_sha256": result["db_sha256"], "db_size": result["db_size"]},
            now_iso=_utc_now_iso(),
        )
        return result

    def import_bundle(
        self,
        bundle_path: Path | str,
        *,
        dest_db_path: Path | str | None = None,
        max_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        """Verify and safely materialize a signed ZIP_STORED intention bundle."""
        target = self.db_path if dest_db_path is None else dest_db_path
        raw_target = str(target)
        if raw_target == ":memory:" or raw_target.startswith("file::memory:"):
            raise ValueError("Cannot import a safe bundle into an in-memory database")

        replacing_self = (
            not self._is_memory_db
            and overwrite
            and Path(target).expanduser().resolve() == Path(self.db_path).expanduser().resolve()
        )
        old_auto_bridge = self._auto_card_bridge if replacing_self else None
        had_auto_bridge = old_auto_bridge is not None
        auto_bridge_home = (
            getattr(old_auto_bridge, "_home", None)
            if old_auto_bridge is not None
            else None
        )
        if auto_bridge_home is None and old_auto_bridge is not None:
            auto_bridge_home = getattr(old_auto_bridge, "home", None)
        if replacing_self:
            owns_sandbox = self._owns_sandbox
            self._owns_sandbox = False
            try:
                self.close()
            finally:
                self._owns_sandbox = owns_sandbox
        try:
            result = import_safe_bundle(
                bundle_path,
                target,
                master_key=self._master_key,
                max_bytes=max_bytes,
                overwrite=overwrite,
            )
        finally:
            if replacing_self:
                self.db_hub = RasenSQLiteHub(self.db_path, auto_migrate=True)
                self.cylinder = IntentionCylinder(
                    self.db_path,
                    hub=self.db_hub,
                    owns_hub=True,
                )
                if self.builtin_probes_attached:
                    from rasen_fuukin.plugins.probes import attach_builtin_probes

                    attach_builtin_probes(self.sandbox, hub=self.db_hub)
                if had_auto_bridge:
                    reconnected_bridge: Any = None
                    reconnected_ok = False
                    try:
                        from rasen_fuukin.bridges.reiji import ReijiCardBridge

                        if auto_bridge_home is not None:
                            reconnected_bridge = ReijiCardBridge(home=auto_bridge_home)
                        else:
                            reiji_env_home = str(
                                os.environ.get("REIJI_MAIGO_HOME", "") or ""
                            ).strip()
                            is_isolated_home = False
                            if not reiji_env_home:
                                try:
                                    is_isolated_home = (
                                        self.home.expanduser().resolve()
                                        != (Path.home() / ".rasen_fuukin").resolve()
                                    )
                                except OSError:
                                    is_isolated_home = True
                            if is_isolated_home:
                                reconnected_bridge = ReijiCardBridge(
                                    home=self.home.parent / "reiji_maigo"
                                )
                            else:
                                reconnected_bridge = ReijiCardBridge()
                        if reconnected_bridge.is_available:
                            self.kernel.register_providers(
                                card_bridge=reconnected_bridge,
                                name="reiji_bridge",
                                default=True,
                                replace=True,
                            )
                            self._auto_card_bridge = reconnected_bridge
                            if not isinstance(
                                getattr(type(self), "card_bridge", None), property
                            ):
                                if (
                                    self.card_bridge is old_auto_bridge
                                    or self.card_bridge is None
                                ):
                                    self.card_bridge = reconnected_bridge
                            reconnected_ok = True
                    except Exception:
                        pass
                    finally:
                        if not reconnected_ok and reconnected_bridge is not None:
                            close_fn = getattr(reconnected_bridge, "close", None)
                            if callable(close_fn):
                                try:
                                    close_fn()
                                except Exception:
                                    pass
                        if not reconnected_ok:
                            self._auto_card_bridge = None
                            if not isinstance(
                                getattr(type(self), "card_bridge", None), property
                            ):
                                if self.card_bridge is old_auto_bridge:
                                    self.card_bridge = None
                self.reservoir = ThoughtReservoir(
                    self.db_path,
                    similarity_fn=self._similarity_fn,
                    hub=self.db_hub,
                )
                active_card_bridge = (
                    self.card_bridge
                    if self.card_bridge is not None
                    else self.kernel.get_provider("card_bridge")
                )
                self.gate = VoICalibrationGate(
                    self.db_path,
                    max_daily_budget=self._max_daily_budget,
                    default_threshold=self._default_threshold,
                    card_bridge=active_card_bridge,
                    hub=self.db_hub,
                )
                self.audit_ledger = AuditChainLedger(
                    self.db_path, hub=self.db_hub, **self._audit_key_source,
                )
                self.seals = IntentionSealStore(
                    self.db_path,
                    self._master_key,
                    hub=self.db_hub,
                )
                self.action_gate = ActionProposalGate(self.db_path, hub=self.db_hub)
                from rasen_fuukin.plugins.roi_ledger import RoiLedger

                self.roi = RoiLedger(self.db_path, hub=self.db_hub)
                if self.epoch_vault is not None:
                    self.epoch_vault._seal_fn = self.seals.seal
                    self.epoch_vault._verify_seal_fn = self.seals.verify
        if replacing_self and result["status"] == "overwritten":
            import hmac
            import tempfile
            from rasen_fuukin.security.audit_chain import compute_anchor_mac

            anchor_key = self.audit_ledger._resolve_anchor_key()
            verification = self.audit_ledger.verify_chain()
            with self.db_hub.locked() as conn:
                anchor = conn.execute(
                    "SELECT a.head_seq, a.head_hash, a.mac FROM security_audit_anchor a "
                    "JOIN security_audit_chain c ON c.seq = a.head_seq AND c.entry_hash = a.head_hash "
                    "WHERE a.id = 1 AND c.seq = (SELECT MAX(seq) FROM security_audit_chain)"
                ).fetchone()
            if (verification.get("reason") == "anchor_mismatch" and anchor is not None
                    and verification["checked"] == anchor[0] and anchor_key is not None and hmac.compare_digest(
                compute_anchor_mac(anchor_key, anchor[0], anchor[1]), anchor[2],
            )):
                sidecar = self.audit_ledger._sidecar_path()
                fd, temporary = tempfile.mkstemp(dir=sidecar.parent, prefix=f".{sidecar.name}.", suffix=".tmp")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        json.dump(dict(zip(("head_seq", "head_hash", "mac"), anchor)), handle, sort_keys=True)
                        handle.write("\n")
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(temporary, sidecar)
                finally:
                    Path(temporary).unlink(missing_ok=True)
        return result

    def create_loopback_server(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        admin_token: str | None = None,
        require_admin_token: bool = True,
        quiet: bool = True,
    ) -> RasenLoopbackServer:
        """Create a loopback-only anti-replay HTTP server bound to this engine."""

        def _execute_on_engine(target_engine: RasenEngine, route: str, payload: dict[str, Any]) -> dict[str, Any]:
            if route == "cue":
                content = payload.get("content")
                if content is None:
                    content = payload.get("text")
                if isinstance(content, str) and content.strip():
                    return target_engine.ingest_turn(
                        content,
                        now_iso=payload.get("now_iso"),
                        origin_trust=str(payload.get("origin_trust") or "untrusted_external"),
                        auto_compile=bool(payload.get("auto_compile", True)),
                        domain=payload.get("domain"),
                    )
                raw_events = payload.get("events")
                events: list[str] = []
                if isinstance(raw_events, list):
                    events.extend(str(item) for item in raw_events if isinstance(item, str) and item.strip())
                single_event = payload.get("event")
                if isinstance(single_event, str) and single_event.strip():
                    events.append(single_event.strip())
                if not events and payload.get("state_map") is None:
                    raise ValueError("cue payload requires 'content', 'text', 'event', 'events', or 'state_map'")
                return target_engine.idle_tick(
                    now_iso=payload.get("now_iso"),
                    user_state=str(payload.get("user_state") or "auto"),
                    events=tuple(events),
                    state_map=payload.get("state_map"),
                    sync_cards=bool(payload.get("sync_cards", False)),
                )
            if route == "tick":
                raw_events = payload.get("events") or ()
                events_tuple = tuple(
                    str(item) for item in raw_events if isinstance(item, str) and item.strip()
                )
                return target_engine.idle_tick(
                    now_iso=payload.get("now_iso"),
                    user_state=str(payload.get("user_state") or "auto"),
                    events=events_tuple,
                    state_map=payload.get("state_map"),
                    sync_cards=bool(payload.get("sync_cards", False)),
                )
            raise ValueError(f"unsupported loopback dispatch route: {route}")

        def _dispatch(route: str, payload: dict[str, Any]) -> dict[str, Any]:
            with self._dispatch_lock:
                all_shared_hub = all(
                    getattr(mod, "_hub", None) is self.db_hub
                    for mod in (
                        self.cylinder,
                        self.reservoir,
                        self.gate,
                        self.audit_ledger,
                        self.seals,
                        self.action_gate,
                        self.roi,
                    )
                )
                if (
                    all_shared_hub
                    or threading.get_ident() == self._owner_thread_id
                    or self._is_memory_db
                ):
                    return _execute_on_engine(self, route, payload)
                worker = RasenEngine(
                    home=self.home,
                    db_path=self.db_path,
                    kernel=self.kernel,
                    card_bridge=self.card_bridge,
                    sandbox=self.sandbox,
                    picker=self.picker,
                    trust_guard=self.trust_guard,
                    circuit_breaker=self.circuit_breaker,
                    presence=self.presence,
                    vault=self.vault,
                    seals=self.seals,
                    action_gate=self.action_gate,
                    tray_controller=self.tray_controller,
                    roi=self.roi,
                    epoch_vault=self.epoch_vault,
                    thermal_radar=self.thermal_radar,
                    max_daily_budget=self._max_daily_budget,
                    default_threshold=self._default_threshold,
                    load_plugins=False,
                )
                try:
                    return _execute_on_engine(worker, route, payload)
                finally:
                    worker.cylinder.close()
                    worker.reservoir.close()
                    worker.gate.close()
                    worker.audit_ledger.close()
                    worker.db_hub.checkpoint_and_close()

        return RasenLoopbackServer(
            host=host,
            port=port,
            admin_token=admin_token,
            dispatch_fn=_dispatch,
            approval_gate=self.action_gate,
            require_admin_token=require_admin_token,
            quiet=quiet,
        )

    def _finish_surfaced_intention(self, intent_id: str, now_iso: str) -> TypedIntention | None:
        """Settle a staged parent inside the transaction that consumed its last whisper."""
        parent = self.cylinder.get(intent_id)
        if parent is None or parent.status != "staged":
            return None
        if not self.seals.verify(parent):
            self.audit_ledger.append(
                "tampered_intention_blocked", parent.intent_id,
                {"domain": parent.domain, "status": parent.status, "action": "finish_surfaced_intention"},
                now_iso=now_iso,
            )
            return None
        if parent.pin.predicate.get("repeatable"):
            rearmed = self.cylinder.transition(
                intent_id,
                "watching",
                "repeatable_whisper_consumed",
                now_iso,
                detail={"trigger": "whisper_surfaced"},
            )
            self.seals.seal(rearmed, now_iso=now_iso)
            self.audit_ledger.append(
                "repeatable_rearmed",
                intent_id,
                {"domain": rearmed.domain, "reason": "repeatable_whisper_consumed"},
                now_iso=now_iso,
            )
            return None

        enacted = self.cylinder.mark_enacted(intent_id, "whisper_surfaced", now_iso)
        self.seals.seal(enacted, now_iso=now_iso)
        self.audit_ledger.append(
            "resolve_intention",
            intent_id,
            {"status": "enacted", "reason": "whisper_surfaced"},
            now_iso=now_iso,
        )
        return enacted

    def act_on_whisper(self, thought_id: str, feedback: str) -> dict[str, Any] | None:
        """Record feedback for one pending whisper and settle accepted staged parents."""
        if feedback not in FEEDBACK_KINDS:
            raise ValueError(f"Invalid feedback {feedback!r}; expected one of: {FEEDBACK_KINDS}")
        ts = _utc_now_iso()
        enacted = None
        with self.db_hub.transaction():
            if feedback == "ignored":
                thought = self.reservoir.get(thought_id)
                if thought is None or thought.status != "pending":
                    return None
            else:
                status = "surfaced" if feedback == "accepted" else "dismissed"
                thought = self.reservoir.resolve_thought(thought_id, status=status, now_iso=ts)
                if thought is None:
                    return None

            # Persist feedback before writing the audit anchor. Emit the hook after commit.
            payload = self._store_feedback(thought.domain, feedback, ts)
            if feedback == "accepted" and not any(
                item.intent_id == thought.intent_id
                for item in self.reservoir.list_thoughts(status="pending")
            ):
                enacted = self._finish_surfaced_intention(thought.intent_id, ts)

        if enacted is not None:
            self._notify_card_bridge_resolved(enacted, now_iso=ts)
            self.kernel.hooks.emit("rasen.intention.resolved", enacted)
        self.kernel.hooks.emit("rasen.gate.feedback", payload)
        return {**payload, "thought": thought.to_dict()}

    def whisper_for_context(
        self,
        context_text: str,
        *,
        domain: str | None = None,
        top_k: int = 3,
        min_score: float = 0.12,
        consume: bool = True,
        now_iso: str | None = None,
    ) -> list[dict[str, Any]]:
        """Surface pending whisper thoughts relevant to the current conversation context."""
        resolved_notifications: list[TypedIntention] = []
        candidate_limit = top_k
        # Keep ranked alternatives when another consumer wins before the write transaction.
        if consume and isinstance(top_k, int) and not isinstance(top_k, bool) and top_k > 0:
            candidate_limit = max(top_k, self.db_hub.fetchone(
                "SELECT COUNT(*) FROM whisper_thoughts WHERE status = 'pending'"
            )[0])
        candidates = self.reservoir.surface_for_context(
            context_text, domain=domain, top_k=candidate_limit, min_score=min_score, consume=False,
        )
        hits = candidates
        if consume and candidates:
            ts = _utc_now_iso() if now_iso is None else now_iso
            hits = []
            with self.db_hub.transaction():
                for thought, score in candidates:
                    surfaced = self.reservoir.resolve_thought(thought.thought_id, status="surfaced", now_iso=ts)
                    if surfaced is not None:
                        hits.append((surfaced, score))
                        if len(hits) == top_k:
                            break
                if hits:
                    consumed_intent_ids = list(
                        dict.fromkeys(thought.intent_id for thought, _ in hits)
                    )
                    remaining_pending_ids = {
                        t.intent_id for t in self.reservoir.list_thoughts(status="pending")
                    }
                    for iid in consumed_intent_ids:
                        if iid in remaining_pending_ids:
                            continue
                        enacted = self._finish_surfaced_intention(iid, ts)
                        if enacted is not None:
                            resolved_notifications.append(enacted)
            for enacted in resolved_notifications:
                self._notify_card_bridge_resolved(enacted, now_iso=ts)
                self.kernel.hooks.emit("rasen.intention.resolved", enacted)
        results: list[dict[str, Any]] = []
        for thought, score in hits:
            entry = thought.to_dict()
            entry["score"] = round(float(score), 6)
            results.append(entry)
        return results

    def migrate_database(self) -> dict[str, Any]:
        """Run idempotent forward SQLite schema migrations on the shared hub."""
        report = self.db_hub.ensure_migrated()
        with self.db_hub.locked() as conn:
            applied = get_applied_migrations(conn)
        return {
            "ok": True,
            **report,
            "target_version": CURRENT_SCHEMA_VERSION,
            "applied_migrations": applied,
        }

    def schema_status(self) -> dict[str, Any]:
        """Inspect current SQLite ``PRAGMA user_version`` and applied migrations."""
        with self.db_hub.locked() as conn:
            current_ver = get_schema_version(conn)
            applied = get_applied_migrations(conn)
        return {
            "ok": True,
            "current_version": current_ver,
            "target_version": CURRENT_SCHEMA_VERSION,
            "up_to_date": current_ver >= CURRENT_SCHEMA_VERSION,
            "applied_migrations": applied,
        }

    def record_feedback(
        self,
        domain: str,
        feedback: str,
        *,
        now_iso: str | None = None,
    ) -> dict[str, Any]:
        """Record user acceptance/ignore/dismiss feedback and calibrate domain threshold."""
        ts = _utc_now_iso() if now_iso is None else now_iso
        payload = self._store_feedback(domain, feedback, ts)
        self.kernel.hooks.emit("rasen.gate.feedback", payload)
        return payload

    def _store_feedback(self, domain: str, feedback: str, now_iso: str) -> dict[str, Any]:
        threshold = self.gate.record_feedback(domain, feedback, now_iso=now_iso)
        return {
            "domain": domain,
            "feedback": feedback,
            "threshold": threshold,
            "updated_at": now_iso,
        }

    def probe_transcript(
        self,
        path: Path | str,
        *,
        now_epoch: float | None = None,
        persist: bool = False,
    ) -> dict[str, Any]:
        """Inspect transcript thermal state, 250s KV cooling window, and 200K cliff."""
        result = self.thermal_radar.probe_transcript(
            path,
            now_epoch=now_epoch,
            persist=persist,
        )
        self._last_thermal_snapshot = dict(result)
        return result

    def sync_transcript(
        self,
        path: Path | str,
        *,
        now_epoch: float | None = None,
        force: bool = False,
        origin_trust: str = "user_verified",
        auto_compile: bool = True,
        domain: str | None = None,
    ) -> dict[str, Any]:
        """Opportunistically tail-sync a transcript into ingest_turn when cooling/cold."""
        result = self.thermal_radar.sync_if_opportune(
            path,
            lambda text: self.ingest_turn(
                text,
                origin_trust=origin_trust,
                auto_compile=auto_compile,
                domain=domain,
            ),
            now_epoch=now_epoch,
            force=force,
        )
        self._last_thermal_snapshot = dict(result)
        return result

    def create_daemon_runner(
        self,
        *,
        interval_sec: float = 15.0,
        sync_cards: bool = True,
        hooks: Sequence[Callable[[], Any]] = (),
        lock_path: Path | str | None = None,
    ) -> RasenDaemonRunner:
        """Create a zero-token fault-isolated daemon runner bound to this engine."""
        resolved_lock = lock_path
        if resolved_lock is None and not self._is_memory_db:
            resolved_lock = self.home / "rasen_daemon.lock"
        return RasenDaemonRunner(
            self,
            interval_sec=interval_sec,
            sync_cards=sync_cards,
            hooks=hooks,
            lock_path=resolved_lock,
        )

    def _cold_vault_summary(self) -> dict[str, Any]:
        if self.epoch_vault is None:
            return {
                "available": False,
                "vault_dir": None,
                "ok": True,
                "epoch_count": 0,
                "sealed_intentions": 0,
                "sealed_monologues": 0,
                "broken_epochs": [],
                "details": {},
            }
        verified = self.epoch_vault.verify_vault()
        return {
            "available": True,
            "vault_dir": str(self.epoch_vault.vault_dir),
            **verified,
        }

    def _thermal_summary(self) -> dict[str, Any]:
        from rasen_fuukin.plugins.thermal_radar import (
            CACHE_SAFE_TTL_SEC,
            CLIFF_HARD_TOKENS,
            CLIFF_WARN_TOKENS,
            COOLING_START_SEC,
            THERMAL_STATE_COLD,
            THERMAL_STATE_COOLING_WINDOW,
            THERMAL_STATE_HOT,
            classify_thermal_state,
        )

        cursors: dict[str, dict[str, Any]] = {}
        cursor_path = self.thermal_radar.cursor_path
        if cursor_path.is_file():
            try:
                parsed = json.loads(cursor_path.read_text(encoding="utf-8"))
                if isinstance(parsed, Mapping) and isinstance(parsed.get("cursors"), Mapping):
                    cursors = {
                        str(k): dict(v)
                        for k, v in parsed["cursors"].items()
                        if isinstance(v, Mapping)
                    }
            except (OSError, json.JSONDecodeError):
                cursors = {}

        snap: dict[str, Any] | None = self._last_thermal_snapshot
        if snap is not None:
            thermal_state = str(snap.get("thermal_state", THERMAL_STATE_COLD))
            idle_sec = float(snap.get("idle_sec", CACHE_SAFE_TTL_SEC) or 0.0)
            remaining_ttl_sec = max(0.0, float(snap.get("remaining_ttl_sec", 0.0) or 0.0))
            estimated_tokens = int(snap.get("estimated_tokens", 0) or 0)
            cliff_warning = bool(snap.get("cliff_warning", False))
            cliff_critical = bool(snap.get("cliff_critical", False))
            cliff_level = str(
                snap.get(
                    "cliff_level",
                    "CRITICAL" if cliff_critical else ("WARNING" if cliff_warning else "SAFE"),
                )
            )
            should_piggyback = bool(snap.get("should_piggyback", False))
            recommended_action = str(snap.get("recommended_action", "STANDBY"))
        elif cursors:
            latest = max(
                cursors.values(),
                key=lambda item: float(item.get("last_sync_epoch", 0.0) or 0.0),
            )
            estimated_tokens = int(latest.get("estimated_tokens", 0) or 0)
            cliff_warning = bool(latest.get("cliff_warning", estimated_tokens >= CLIFF_WARN_TOKENS))
            cliff_critical = bool(latest.get("cliff_critical", estimated_tokens >= CLIFF_HARD_TOKENS))
            cliff_level = "CRITICAL" if cliff_critical else ("WARNING" if cliff_warning else "SAFE")
            mtime_raw = latest.get("mtime_epoch")
            mtime_epoch: float | None = None
            if mtime_raw is not None:
                try:
                    mtime_epoch = float(mtime_raw)
                except (TypeError, ValueError):
                    mtime_epoch = None
            if mtime_epoch is not None:
                now_epoch = self.thermal_radar._now()
                idle_sec = max(0.0, now_epoch - mtime_epoch)
                thermal_state = classify_thermal_state(idle_sec)
                remaining_ttl_sec = max(0.0, CACHE_SAFE_TTL_SEC - idle_sec)
                should_piggyback = thermal_state == THERMAL_STATE_COOLING_WINDOW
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
            else:
                thermal_state = str(latest.get("thermal_state", THERMAL_STATE_COLD))
                idle_sec = CACHE_SAFE_TTL_SEC if thermal_state == THERMAL_STATE_COLD else 0.0
                remaining_ttl_sec = 0.0
                should_piggyback = False
                recommended_action = "STANDBY"
        else:
            thermal_state = THERMAL_STATE_COLD
            idle_sec = CACHE_SAFE_TTL_SEC
            remaining_ttl_sec = 0.0
            estimated_tokens = 0
            cliff_warning = False
            cliff_critical = False
            cliff_level = "SAFE"
            should_piggyback = False
            recommended_action = "STANDBY"

        return {
            "thermal_state": thermal_state,
            "idle_sec": round(idle_sec, 3),
            "remaining_ttl_sec": round(remaining_ttl_sec, 3),
            "cache_safe_ttl_sec": CACHE_SAFE_TTL_SEC,
            "cooling_start_sec": COOLING_START_SEC,
            "cliff_warn_tokens": CLIFF_WARN_TOKENS,
            "cliff_hard_tokens": CLIFF_HARD_TOKENS,
            "estimated_tokens": estimated_tokens,
            "cliff_warning": cliff_warning,
            "cliff_critical": cliff_critical,
            "cliff_level": cliff_level,
            "should_piggyback": should_piggyback,
            "recommended_action": recommended_action,
            "tracked_sessions": len(cursors),
            "cursor_path": str(cursor_path),
        }

    def status(
        self, *, now_iso: str | None = None, include_integrity: bool = True,
    ) -> dict[str, Any]:
        """Return a structured pulse snapshot of the rasen-fuukin engine."""
        ts = _utc_now_iso() if now_iso is None else now_iso
        intentions = self.cylinder.list_intentions()
        by_status: dict[str, int] = {status: 0 for status in INTENTION_STATUSES}
        for item in intentions:
            by_status[item.status] = by_status.get(item.status, 0) + 1
        pending_whispers = self.reservoir.list_thoughts(status="pending")
        with self.db_hub.locked() as conn:
            schema_ver = get_schema_version(conn)
        return {
            "version": ENGINE_VERSION,
            "home": str(self.home),
            "db_path": str(self.db_path),
            "schema_version": schema_ver,
            "now_iso": ts,
            "intentions_total": len(intentions),
            "intentions_by_status": by_status,
            "pending_whispers": len(pending_whispers),
            "remaining_budget": self.gate.remaining_budget(ts),
            "max_daily_budget": self.gate.max_daily_budget,
            "domain_thresholds": self.gate.get_all_thresholds(),
            "card_bridge_connected": (
                self.card_bridge is not None
                or self.kernel.get_provider("card_bridge") is not None
            ),
            "builtin_probes_attached": self.builtin_probes_attached,
            "picker_auto_wired": self._picker_auto_wired,
            "compiler_l0_sha256": PICKER_L0_SHA256,
            **({"audit": self.verify_audit(), "seals": self.verify_seals()} if include_integrity else {}),
            "pending_approvals": len(self.action_gate.list_proposals(status="pending")),
            "tray_attached": self.tray_controller is not None,
            "economics": self.roi.summary(),
            "cold_vault": self._cold_vault_summary(),
            "thermal": self._thermal_summary(),
            "kernel": self.kernel.status(),
        }

    def render_pulse_banner(self, *, now_iso: str | None = None) -> str:
        """Render an industrial-grade multi-line pulse telemetry banner."""
        from rasen_fuukin.plugins.thermal_radar import (
            CACHE_SAFE_TTL_SEC,
            CLIFF_HARD_TOKENS,
            THERMAL_STATE_COLD,
        )

        info = self.status(now_iso=now_iso)
        audit_info = info.get("audit", {})
        seals_info = info.get("seals", {})
        econ = info.get("economics", {})
        vault_info = info.get("cold_vault", {})
        thermal = info.get("thermal", {})
        kernel_info = info.get("kernel", {})
        by_status = info.get("intentions_by_status", {})
        active_count = (
            int(by_status.get("formed", 0))
            + int(by_status.get("watching", 0))
            + int(by_status.get("staged", 0))
        )
        loaded_plugins = list(kernel_info.get("loaded_plugins", ()))
        plugins_label = ", ".join(loaded_plugins) if loaded_plugins else "(none)"

        rule = "=" * 76
        sep = "-" * 76
        lines = [
            rule,
            f"Rasen-Fuukin v{info.get('version', ENGINE_VERSION)} | PULSE DECK @ {info['now_iso']}",
            sep,
            f"Home: {info['home']}",
            f"DB: {info['db_path']}",
            (
                f"Intentions: {info['intentions_total']} (active={active_count} "
                f"staged={int(by_status.get('staged', 0))}) | "
                f"Pending Whispers: {info['pending_whispers']} | "
                f"Pending Approvals: {info.get('pending_approvals', 0)}"
            ),
            (
                f"Attention Budget: {info['remaining_budget']}/{info['max_daily_budget']} | "
                f"Plugins ({len(loaded_plugins)}): {plugins_label}"
            ),
            (
                f"Audit Chain: ok={audit_info.get('ok')} checked={audit_info.get('checked')} | "
                f"Seals: ok={seals_info.get('ok')} checked={seals_info.get('checked')} | "
                f"Builtin Probes: {info.get('builtin_probes_attached')}"
            ),
            (
                f"ROI Ledger: net={econ.get('net_roi_usd', '0.0000000')} USD "
                f"(saved={econ.get('gross_saved_usd', '0.0000000')} / "
                f"cost={econ.get('flash_cost_usd', '0.0000000')} | "
                f"multiple={econ.get('roi_multiple', '0.00')}x | "
                f"tax_alert={econ.get('tax_alert', False)})"
            ),
            (
                f"Cold Vault: available={vault_info.get('available', False)} "
                f"ok={vault_info.get('ok', True)} | "
                f"epochs={vault_info.get('epoch_count', 0)} | "
                f"sealed_intentions={vault_info.get('sealed_intentions', 0)} | "
                f"sealed_monologues={vault_info.get('sealed_monologues', 0)}"
            ),
            (
                f"Thermal Radar: state={thermal.get('thermal_state', THERMAL_STATE_COLD)} | "
                f"KV TTL={float(thermal.get('remaining_ttl_sec', 0.0)):.1f}s/"
                f"{float(thermal.get('cache_safe_ttl_sec', CACHE_SAFE_TTL_SEC)):.0f}s | "
                f"tokens={int(thermal.get('estimated_tokens', 0)):,}/"
                f"{int(thermal.get('cliff_hard_tokens', CLIFF_HARD_TOKENS)):,} "
                f"({thermal.get('cliff_level', 'SAFE')}) | "
                f"tracked={thermal.get('tracked_sessions', 0)}"
            ),
            rule,
        ]
        return "\n".join(lines)


__all__ = [
    "DEFAULT_DB_FILENAME",
    "ENGINE_VERSION",
    "RasenEngine",
]
