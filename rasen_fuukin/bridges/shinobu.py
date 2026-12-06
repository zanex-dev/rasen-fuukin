"""Zero-dependency duck-typed plugin bridge for ShinobuKernel.

Never imports ``shinobu_core`` at module top level so ``rasen_fuukin`` stays
100% standalone when ``shinobu_core`` is not installed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import queue
import sqlite3
import threading
import time
from typing import Any, Callable
import uuid
import weakref

_LOGGER = logging.getLogger(__name__)

from rasen_fuukin.bridges.reiji import ReijiCardBridge
from rasen_fuukin.core.contracts import (
    INTENTION_STATUSES,
    LOCKED_DOMAINS,
    PIN_KINDS,
    TriggerPin,
    TypedIntention,
)
from rasen_fuukin.engine import RasenEngine
from rasen_fuukin.gate.policy import USER_STATES
from rasen_fuukin.security.guard import ORIGIN_TRUST_LEVELS


@dataclass(slots=True)
class _DuckToolSpec:
    """Fallback ToolSpec-compatible carrier used when shinobu_core is absent."""

    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., str]

    def to_schema(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": dict(self.parameters),
        }


def _resolve_tool_spec_cls() -> type[Any]:
    """Lazily import shinobu_core.protocol.engine.ToolSpec if available."""
    try:
        from shinobu_core.protocol.engine import ToolSpec  # type: ignore[import-not-found]
    except ImportError:
        return _DuckToolSpec
    return ToolSpec


def build_rasen_tool_specs(
    engine: RasenEngine,
    *,
    include_v2: bool = False,
) -> list[dict[str, Any]]:
    """Build canonical tool definitions shared by ShinobuPlugin and Stdio MCP."""

    def handle_commit_intent(
        *,
        domain: str,
        title: str,
        scope: str,
        pin_kind: str = "time_window",
        pin_target: str = "clock",
        pin_predicate: dict[str, Any] | None = None,
        not_before: str | None = None,
        expires_at: str | None = None,
        cancel_cues: list[str] | None = None,
        tags: list[str] | None = None,
        salience: float = 0.6,
        urgency: float = 0.5,
        intent_id: str | None = None,
        source_card_id: str | None = None,
        origin_trust: str | None = None,
    ) -> dict[str, Any]:
        resolved_id = (
            intent_id.strip()
            if isinstance(intent_id, str) and intent_id.strip()
            else f"intent_{uuid.uuid4().hex[:10]}"
        )
        pin = TriggerPin(
            kind=pin_kind,
            target=pin_target,
            predicate=dict(pin_predicate or {}),
            not_before=not_before,
            expires_at=expires_at,
        )
        intent = TypedIntention(
            intent_id=resolved_id,
            domain=domain,
            title=title,
            scope=scope,
            pin=pin,
            cancel_cues=tuple(cancel_cues or ()),
            tags=tuple(tags or ()),
            salience=float(salience),
            urgency=float(urgency),
            source_card_id=source_card_id,
        )
        stored = engine.commit_intention(intent, origin_trust=origin_trust)
        return {"ok": True, "intention": stored.to_dict()}

    def handle_whisper_surface(
        *,
        context_text: str,
        domain: str | None = None,
        top_k: int = 3,
        min_score: float = 0.12,
        consume: bool = True,
    ) -> dict[str, Any]:
        whispers = engine.whisper_for_context(
            context_text,
            domain=domain,
            top_k=int(top_k),
            min_score=float(min_score),
            consume=bool(consume),
        )
        return {"ok": True, "count": len(whispers), "whispers": whispers}

    def handle_idle_tick(
        *,
        now_iso: str | None = None,
        user_state: str = "normal",
        events: list[str] | None = None,
        state_map: dict[str, Any] | None = None,
        sync_cards: bool = False,
    ) -> dict[str, Any]:
        report = engine.idle_tick(
            now_iso=now_iso,
            user_state=user_state,
            events=tuple(events or ()),
            state_map=state_map,
            sync_cards=bool(sync_cards),
        )
        return {"ok": True, "report": report}

    def handle_resolve_intent(
        *,
        intent_id: str,
        status: str = "enacted",
        evidence_note: str = "",
        reason: str = "resolved",
        now_iso: str | None = None,
    ) -> dict[str, Any]:
        updated = engine.resolve_intention(
            intent_id,
            status=status,
            evidence_note=evidence_note,
            reason=reason,
            now_iso=now_iso,
        )
        return {"ok": True, "intention": updated.to_dict()}

    def handle_pulse(*, now_iso: str | None = None) -> dict[str, Any]:
        return {"ok": True, "status": engine.status(now_iso=now_iso)}

    def handle_ingest_turn(
        *,
        content: str,
        now_iso: str | None = None,
        origin_trust: str = "user_verified",
        auto_compile: bool = True,
        domain: str | None = None,
    ) -> dict[str, Any]:
        report = engine.ingest_turn(
            content,
            now_iso=now_iso,
            origin_trust=origin_trust,
            auto_compile=bool(auto_compile),
            domain=domain,
        )
        return {"ok": True, "report": report}

    def handle_verify_audit() -> dict[str, Any]:
        verification = engine.verify_audit()
        return {"ok": bool(verification.get("ok")), "audit": verification}

    base_specs: list[dict[str, Any]] = [
        {
            "name": "rasen_commit_intent",
            "description": "Commit or update a typed prospective intention with a declarative trigger pin.",
            "parameters": {
                "type": "object",
                "properties": {
                    "intent_id": {"type": "string", "description": "Optional stable intention ID."},
                    "domain": {"type": "string", "enum": list(LOCKED_DOMAINS)},
                    "title": {"type": "string"},
                    "scope": {"type": "string"},
                    "pin_kind": {"type": "string", "enum": list(PIN_KINDS), "default": "time_window"},
                    "pin_target": {"type": "string", "default": "clock"},
                    "pin_predicate": {"type": "object", "default": {}},
                    "not_before": {"type": "string"},
                    "expires_at": {"type": "string"},
                    "cancel_cues": {"type": "array", "items": {"type": "string"}},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "salience": {"type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.6},
                    "urgency": {"type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.5},
                    "source_card_id": {"type": "string"},
                    "origin_trust": {"type": "string", "enum": list(ORIGIN_TRUST_LEVELS)},
                },
                "required": ["domain", "title", "scope"],
            },
            "handler": handle_commit_intent,
        },
        {
            "name": "rasen_whisper_surface",
            "description": "Surface deferred subconscious whisper thoughts matching the current context.",
            "parameters": {
                "type": "object",
                "properties": {
                    "context_text": {"type": "string"},
                    "domain": {"type": "string", "enum": list(LOCKED_DOMAINS)},
                    "top_k": {"type": "integer", "minimum": 1, "default": 3},
                    "min_score": {"type": "number", "default": 0.12},
                    "consume": {"type": "boolean", "default": True},
                },
                "required": ["context_text"],
            },
            "handler": handle_whisper_surface,
        },
        {
            "name": "rasen_idle_tick",
            "description": "Evaluate due trigger pins, run Fuzetsu read-only staging, and apply the VoI gate.",
            "parameters": {
                "type": "object",
                "properties": {
                    "now_iso": {"type": "string"},
                    "user_state": {"type": "string", "enum": list(TICK_USER_STATES), "default": "normal"},
                    "events": {"type": "array", "items": {"type": "string"}},
                    "state_map": {"type": "object"},
                    "sync_cards": {"type": "boolean", "default": False},
                },
            },
            "handler": handle_idle_tick,
        },
        {
            "name": "rasen_resolve_intent",
            "description": "Mark an intention enacted (requires non-empty evidence_note) or transition its status.",
            "parameters": {
                "type": "object",
                "properties": {
                    "intent_id": {"type": "string"},
                    "status": {"type": "string", "enum": list(INTENTION_STATUSES), "default": "enacted"},
                    "evidence_note": {"type": "string", "default": ""},
                    "reason": {"type": "string", "default": "resolved"},
                    "now_iso": {"type": "string"},
                },
                "required": ["intent_id"],
            },
            "handler": handle_resolve_intent,
        },
        {
            "name": "rasen_pulse",
            "description": "Inspect rasen-fuukin pulse status, intention counts, whisper pool, and attention budget.",
            "parameters": {
                "type": "object",
                "properties": {
                    "now_iso": {"type": "string"},
                },
            },
            "handler": handle_pulse,
        },
    ]
    if not include_v2:
        return base_specs

    return base_specs + [
        {
            "name": "rasen_ingest_turn",
            "description": "Sanitize a conversational turn, run self-cancellation, optionally compile new intentions via TorchPicker with OriginTrustGuard, and record to the audit chain.",
            "parameters": {
                "type": "object",
                "properties": {
                    "content": {"type": "string"},
                    "now_iso": {"type": "string"},
                    "origin_trust": {
                        "type": "string",
                        "enum": list(ORIGIN_TRUST_LEVELS),
                        "default": "user_verified",
                    },
                    "auto_compile": {"type": "boolean", "default": True},
                    "domain": {"type": "string", "enum": list(LOCKED_DOMAINS)},
                },
                "required": ["content"],
            },
            "handler": handle_ingest_turn,
        },
        {
            "name": "rasen_verify_audit",
            "description": "Verify the SHA-256 tamper-evident security audit hash chain.",
            "parameters": {
                "type": "object",
                "properties": {},
            },
            "handler": handle_verify_audit,
        },
    ]


def _extract_message_text(message: Mapping[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, Sequence) and not isinstance(content, (str, bytes)):
        parts: list[str] = []
        for chunk in content:
            if isinstance(chunk, str) and chunk.strip():
                parts.append(chunk.strip())
            elif isinstance(chunk, Mapping):
                for key in ("text", "content"):
                    val = chunk.get(key)
                    if isinstance(val, str) and val.strip():
                        parts.append(val.strip())
                        break
        return "\n".join(parts)
    return ""


def _extract_context_from_messages(messages: Sequence[Mapping[str, Any]]) -> str:
    for msg in reversed(messages):
        if not isinstance(msg, Mapping):
            continue
        if str(msg.get("role") or "").strip().lower() == "user":
            text = _extract_message_text(msg)
            if text:
                return text
    for msg in reversed(messages):
        if not isinstance(msg, Mapping):
            continue
        if str(msg.get("role") or "").strip().lower() != "system":
            text = _extract_message_text(msg)
            if text:
                return text
    return ""


def _format_whisper_block(whispers: Sequence[Mapping[str, Any]]) -> str:
    lines: list[str] = []
    for item in whispers:
        if not isinstance(item, Mapping):
            continue
        intent_id = str(item.get("intent_id") or "").strip()
        domain_val = str(item.get("domain") or "").strip()
        title = str(item.get("title") or "").strip()
        detail = str(
            item.get("staged_summary")
            or item.get("summary")
            or item.get("whisper_text")
            or item.get("scope")
            or item.get("text")
            or ""
        ).strip()
        prefix_bits = [bit for bit in (intent_id, domain_val) if bit]
        prefix = f"[{' | '.join(prefix_bits)}] " if prefix_bits else ""
        if title and detail and detail != title:
            lines.append(f"- {prefix}{title}: {detail}")
        elif title:
            lines.append(f"- {prefix}{title}")
        elif detail:
            lines.append(f"- {prefix}{detail}")
    if not lines:
        return ""
    return "\n".join(["[Rasen-Fuukin Subconscious Whispers]", *lines])


class RasenShinobuPlugin:
    """Duck-typed ShinobuPlugin exposing Rasen-Fuukin tools, CLI, and hooks."""

    name: str = "rasen_fuukin"
    superseded_builtin_tools: tuple[str, ...] = ("schedule_reminder", "list_reminders")

    def __init__(
        self,
        *,
        home: Path | str | None = None,
        db_path: Path | str | None = None,
        engine: RasenEngine | None = None,
        card_bridge: Any = None,
        load_plugins: bool = True,
        include_v2: bool = False,
        on_break_seal: Callable[[dict[str, Any]], Any] | None = None,
        prefer_global_home: bool = False,
        sensor_interval_sec: float = 15.0,
        async_ingest: bool | None = None,
        ingest_queue_maxsize: int = 256,
    ) -> None:
        if isinstance(ingest_queue_maxsize, bool) or not isinstance(ingest_queue_maxsize, int):
            raise TypeError("ingest_queue_maxsize must be a positive integer")
        if ingest_queue_maxsize <= 0:
            raise ValueError("ingest_queue_maxsize must be > 0")
        self._home: Path | str | None = home
        self._db_path: Path | str | None = db_path
        self._engine: RasenEngine | None = engine
        self._owns_engine: bool = engine is None
        self._card_bridge: Any = card_bridge
        self._load_plugins: bool = bool(load_plugins)
        self._include_v2: bool = bool(include_v2)
        self._on_break_seal: Callable[[dict[str, Any]], Any] | None = on_break_seal
        self._prefer_global_home: bool = bool(prefer_global_home)
        self._sensor_interval_sec: float = max(0.0, float(sensor_interval_sec))
        self._async_ingest: bool = (engine is None) if async_ingest is None else bool(async_ingest)
        self._ingest_queue_maxsize = ingest_queue_maxsize
        self._ingest_queue: queue.Queue[Callable[[], None]] | None = None
        self._ingest_dropped_count: int = 0
        self._ingest_failed_count: int = 0
        self._last_ingest_error: str = ""
        self._ingest_stop_event = threading.Event()
        self._ingest_thread: threading.Thread | None = None
        self._orphan_ingest_thread: threading.Thread | None = None
        self._ingest_lock = threading.Lock()
        self._engine_lock = threading.RLock()
        self._closed: bool = False

    def _ensure_ingest_worker(self) -> queue.Queue[Callable[[], None]] | None:
        with self._ingest_lock:
            if self._closed:
                return None
            if self._ingest_queue is None:
                self._ingest_queue = queue.Queue(maxsize=self._ingest_queue_maxsize)
            if self._ingest_thread is None or not self._ingest_thread.is_alive():
                work_queue = self._ingest_queue

                def _worker() -> None:
                    while not self._ingest_stop_event.is_set() or not work_queue.empty():
                        try:
                            task = work_queue.get(timeout=0.05)
                        except queue.Empty:
                            continue
                        try:
                            task()
                        except Exception as exc:
                            _LOGGER.warning("RasenShinobuPlugin async ingest task failed: %s", exc)
                            with self._ingest_lock:
                                self._ingest_failed_count += 1
                                self._last_ingest_error = f"{type(exc).__name__}: {exc}"
                        finally:
                            work_queue.task_done()

                self._ingest_thread = threading.Thread(
                    target=_worker,
                    name="rasen-shinobu-ingest",
                    daemon=True,
                )
                self._ingest_thread.start()
            return self._ingest_queue

    def _submit_async_ingest(self, fn: Callable[[], None]) -> bool:
        work_queue = self._ensure_ingest_worker()
        if work_queue is None:
            return False
        with self._ingest_lock:
            if self._closed:
                return False
            try:
                work_queue.put_nowait(fn)
            except queue.Full:
                self._ingest_dropped_count += 1
                _LOGGER.warning("RasenShinobuPlugin async ingest queue full; task dropped")
                return False
            return True

    def ingest_stats(self) -> dict[str, Any]:
        with self._ingest_lock:
            return {
                "queued": self._ingest_queue.qsize() if self._ingest_queue is not None else 0,
                "maxsize": self._ingest_queue_maxsize,
                "dropped_count": self._ingest_dropped_count,
                "failed_count": self._ingest_failed_count,
                "last_error": self._last_ingest_error,
            }

    def _drain_ingest_worker(self, timeout: float = 20.0) -> bool:
        with self._ingest_lock:
            self._closed = True
            self._ingest_stop_event.set()
            worker_thread = self._ingest_thread
            orphan_thread = self._orphan_ingest_thread
            if orphan_thread is not None and not orphan_thread.is_alive():
                self._orphan_ingest_thread = None
                orphan_thread = None
        threads_to_join: list[threading.Thread] = []
        if orphan_thread is not None:
            threads_to_join.append(orphan_thread)
        if worker_thread is not None and worker_thread is not orphan_thread:
            threads_to_join.append(worker_thread)

        deadline = time.monotonic() + max(0.0, float(timeout))
        still_alive: threading.Thread | None = None
        for thread in threads_to_join:
            if thread.is_alive() and thread is not threading.current_thread():
                remaining = max(0.0, deadline - time.monotonic())
                thread.join(timeout=remaining)
            if thread.is_alive():
                still_alive = thread

        with self._ingest_lock:
            if still_alive is not None:
                self._orphan_ingest_thread = still_alive
                return False
            if self._orphan_ingest_thread is not None and not self._orphan_ingest_thread.is_alive():
                self._orphan_ingest_thread = None
            return self._orphan_ingest_thread is None

    def get_engine(self, kernel: Any = None) -> RasenEngine:
        """Lazily initialize or return the bound RasenEngine."""
        with self._engine_lock:
            if self._closed:
                raise RuntimeError("RasenShinobuPlugin is closed")
            if self._engine is None:
                resolved_home = self._home
                resolved_card_bridge = self._card_bridge
                env_home = os.environ.get("RASEN_FUUKIN_HOME", "").strip()
                kernel_home = getattr(kernel, "home", None) if kernel is not None else None
                kernel_home_path = Path(kernel_home) if kernel_home is not None else None
                if (
                    resolved_home is None
                    and not env_home
                    and kernel_home_path is not None
                ):
                    isolated_env = os.environ.get("SHINOBU_ISOLATED_PLUGIN_HOMES", "").strip().lower()
                    force_isolated = isolated_env in {"1", "true", "yes", "on"}
                    is_prod_shinobu_home = False
                    if not force_isolated:
                        try:
                            is_prod_shinobu_home = (
                                kernel_home_path.expanduser().resolve()
                                == (Path.home() / ".shinobu").resolve()
                            )
                        except OSError:
                            is_prod_shinobu_home = False
                    if self._prefer_global_home or is_prod_shinobu_home:
                        resolved_home = None
                    else:
                        resolved_home = kernel_home_path / "rasen_fuukin"
                if (
                    kernel_home_path is not None
                    and resolved_home is not None
                    and Path(resolved_home) == kernel_home_path / "rasen_fuukin"
                    and resolved_card_bridge is None
                ):
                    sibling_reiji_home = kernel_home_path / "reiji_maigo"
                    sibling_reiji_db = sibling_reiji_home / "reiji_maigo.db"
                    try:
                        if sibling_reiji_db.is_file() and sibling_reiji_db.stat().st_size > 4096:
                            resolved_card_bridge = ReijiCardBridge(
                                home=sibling_reiji_home,
                                db_path=sibling_reiji_db,
                            )
                    except OSError:
                        pass
                engine = RasenEngine(
                    home=resolved_home,
                    db_path=self._db_path,
                    card_bridge=resolved_card_bridge,
                    load_plugins=self._load_plugins,
                )
                if self._closed:
                    engine.close()
                    raise RuntimeError("RasenShinobuPlugin is closed")
                self._engine = engine
                self._owns_engine = True
            return self._engine

    def close(self, *, timeout: float = 20.0) -> None:
        """Drain async ingest queue and close the managed RasenEngine if owned."""
        drained = self._drain_ingest_worker(timeout=timeout)
        with self._engine_lock:
            self._closed = True
            if not drained:
                _LOGGER.warning(
                    "RasenShinobuPlugin.close() timed out waiting for ingest worker; "
                    "deferring engine close while worker thread is still alive."
                )
                return
            if self._engine is not None and self._owns_engine:
                engine = self._engine
                self._engine = None
                engine.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def build_tools(self, kernel: Any = None) -> list[Any]:
        """Construct the Rasen-Fuukin tools as ToolSpec-compatible objects."""
        spec_cls = _resolve_tool_spec_cls()
        engine = self.get_engine(kernel)
        specs: list[Any] = []
        for entry in build_rasen_tool_specs(engine, include_v2=self._include_v2):
            raw_handler = entry["handler"]

            def _make_json_handler(fn: Callable[..., dict[str, Any]]) -> Callable[..., str]:
                def _wrapped(**kwargs: Any) -> str:
                    result = fn(**kwargs)
                    return json.dumps(result, ensure_ascii=False)

                return _wrapped

            specs.append(
                spec_cls(
                    name=entry["name"],
                    description=entry["description"],
                    parameters=entry["parameters"],
                    handler=_make_json_handler(raw_handler),
                )
            )
        return specs

    def register_tools(self, kernel: Any) -> list[Any]:
        """Register the five Rasen-Fuukin tools onto a host kernel."""
        tools = self.build_tools(kernel)
        if hasattr(kernel, "register_tools") and callable(kernel.register_tools):
            kernel.register_tools(tools)
        elif hasattr(kernel, "register_tool") and callable(kernel.register_tool):
            for tool in tools:
                kernel.register_tool(tool)
        return tools

    def register_cli(self, subparsers: Any) -> Any:
        """Register a `rasen` subcommand on a host argparse subparsers group."""
        if subparsers is None or not hasattr(subparsers, "add_parser"):
            return None
        parser = subparsers.add_parser(
            "rasen",
            help="Inspect Rasen-Fuukin prospective engine status, tick, or whisper pool.",
        )
        parser.add_argument(
            "action",
            nargs="?",
            choices=("status", "tick", "whisper"),
            default="status",
            help="Sub-action to execute (default: status).",
        )
        parser.add_argument("--context", default="", help="Context text for whisper surfacing.")
        parser.add_argument("--user-state", default="normal", choices=TICK_USER_STATES)
        parser.add_argument("--json", action="store_true", help="Emit JSON output.")

        def _dispatch(args: Any) -> int:
            engine = self.get_engine()
            action = getattr(args, "action", "status")
            as_json = bool(getattr(args, "json", False))
            if action == "tick":
                payload = engine.idle_tick(user_state=getattr(args, "user_state", "normal"))
            elif action == "whisper":
                payload = {
                    "whispers": engine.whisper_for_context(getattr(args, "context", "")),
                }
            else:
                payload = engine.status()
            if as_json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(json.dumps(payload, ensure_ascii=False))
            return 0

        parser.set_defaults(func=_dispatch)
        return parser

    def inject_trailing_whispers(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        context_text: str | None = None,
        domain: str | None = None,
        top_k: int = 2,
        min_score: float = 0.12,
        consume: bool = True,
    ) -> list[dict[str, Any]]:
        """Deep-copy a message sequence and append matching whispers at the tail.

        Strictly preserves ``messages[0]`` (L0 system prefix) and never mutates
        the caller's input sequence or message dictionaries.
        """
        cloned: list[dict[str, Any]] = [copy.deepcopy(dict(msg)) for msg in messages]
        resolved_context = (
            context_text.strip()
            if isinstance(context_text, str) and context_text.strip()
            else _extract_context_from_messages(cloned)
        )
        if not resolved_context:
            return cloned

        engine = self.get_engine()
        whispers = engine.whisper_for_context(
            resolved_context,
            domain=domain,
            top_k=max(1, int(top_k)),
            min_score=float(min_score),
            consume=bool(consume),
        )
        if not whispers:
            return cloned

        whisper_text = _format_whisper_block(whispers)
        if not whisper_text:
            return cloned

        cloned.append(
            {
                "role": "user",
                "name": "rasen_whisper",
                "content": whisper_text,
                "metadata": {
                    "source": "rasen_fuukin",
                    "kind": "trailing_whisper",
                    "count": len(whispers),
                    "intent_ids": [
                        str(w.get("intent_id"))
                        for w in whispers
                        if isinstance(w, Mapping) and w.get("intent_id")
                    ],
                },
            }
        )
        return cloned

    def _dispatch_break_seals(
        self,
        report: Any,
        *,
        bus: Any = None,
    ) -> list[dict[str, Any]]:
        """Emit ``rasen.break_seal`` on host bus and invoke ``on_break_seal``."""
        if not isinstance(report, Mapping):
            return []
        raw_items = report.get("break_seal")
        if not isinstance(raw_items, Sequence) or isinstance(raw_items, (str, bytes)):
            return []
        dispatched: list[dict[str, Any]] = []
        for raw_item in raw_items:
            item: dict[str, Any] = (
                copy.deepcopy(dict(raw_item))
                if isinstance(raw_item, Mapping)
                else {"value": raw_item}
            )
            dispatched.append(item)
            if bus is not None and hasattr(bus, "emit") and callable(bus.emit):
                try:
                    bus.emit("rasen.break_seal", copy.deepcopy(item))
                except Exception:
                    pass
            if callable(self._on_break_seal):
                try:
                    self._on_break_seal(copy.deepcopy(item))
                except Exception:
                    pass
        return dispatched

    @staticmethod
    def _extract_data(payload: Any, kwargs: dict[str, Any]) -> dict[str, Any]:
        if isinstance(payload, Mapping):
            merged = dict(payload)
            merged.update(kwargs)
            return merged
        if payload is not None and hasattr(payload, "payload"):
            inner = getattr(payload, "payload", None)
            if isinstance(inner, Mapping):
                merged = dict(inner)
                for top_key in ("episode_id", "ts"):
                    top_val = getattr(payload, top_key, None)
                    if top_val is not None and merged.get(top_key) is None:
                        merged[top_key] = top_val
                merged.update(kwargs)
                return merged
        return dict(kwargs)

    @staticmethod
    def _format_break_seal_text(items: Sequence[Mapping[str, Any]]) -> str:
        lines: list[str] = []
        for item in items:
            briefing = item.get("briefing")
            briefing_map = briefing if isinstance(briefing, Mapping) else {}
            intent = item.get("intent")
            intent_map = intent if isinstance(intent, Mapping) else {}
            candidates = (
                item.get("message"),
                item.get("text"),
                briefing_map.get("delta_summary"),
                briefing_map.get("summary"),
                intent_map.get("title"),
                item.get("title"),
                item.get("summary"),
                item.get("intent_id"),
            )
            label_str = ""
            for candidate in candidates:
                if candidate is not None:
                    text = str(candidate).strip()
                    if text:
                        label_str = text
                        break
            if label_str:
                lines.append(label_str)
        if not lines:
            return f"Rasen-Fuukin: {len(items)} intention(s) broke seal."
        if len(lines) == 1:
            return lines[0]
        return "\n".join(f"- {line}" for line in lines)

    def register_sensors(self, kernel: Any) -> dict[str, Callable[[], Any]]:
        """Register a throttled heartbeat sensor emitting break-seal bubble events."""
        last_tick_mono: float | None = None
        if kernel is None:
            kernel_ref: Callable[[], Any] = lambda: None
        else:
            try:
                kernel_ref = weakref.ref(kernel)
            except TypeError:
                kernel_ref = lambda _k=kernel: _k

        def _sensor_tick() -> Any:
            nonlocal last_tick_mono
            if self._closed:
                return None
            now_mono = time.monotonic()
            if (
                last_tick_mono is not None
                and self._sensor_interval_sec > 0.0
                and (now_mono - last_tick_mono) < self._sensor_interval_sec
            ):
                return None
            last_tick_mono = now_mono

            live_kernel = kernel_ref()
            try:
                engine = self.get_engine(live_kernel)
            except RuntimeError as exc:
                if self._closed or "closed" in str(exc).lower():
                    return None
                raise
            try:
                report = engine.idle_tick(user_state="auto", sync_cards=True)
            except (RuntimeError, sqlite3.ProgrammingError) as exc:
                if self._closed or "closed" in str(exc).lower():
                    return None
                raise
            host_bus = getattr(live_kernel, "hooks", None) if live_kernel is not None else None
            dispatched = self._dispatch_break_seals(report, bus=host_bus)
            if not dispatched:
                return None

            bubble_payload: dict[str, Any] = {
                "text": self._format_break_seal_text(dispatched),
                "source": self.name,
                "items": dispatched,
            }
            event_cls: Any = None
            try:
                from shinobu_core.protocol.events import Event as _ProtocolEvent  # type: ignore[import-not-found]
                event_cls = _ProtocolEvent
            except ImportError:
                try:
                    from shinobu_core.runtime.events import Event as _RuntimeEvent  # type: ignore[import-not-found]
                    event_cls = _RuntimeEvent
                except ImportError:
                    event_cls = None
            if event_cls is None:
                return [
                    {
                        "kind": "bubble",
                        "payload": bubble_payload,
                    }
                ]
            return event_cls(kind="bubble", payload=bubble_payload)

        if kernel is not None and hasattr(kernel, "register_sensor") and callable(kernel.register_sensor):
            kernel.register_sensor(self.name, _sensor_tick)
        return {self.name: _sensor_tick}

    def register_hooks(self, bus: Any, kernel: Any = None) -> list[Any]:
        """Attach trailing whisper, turn self-cancellation, idle tick, and session pulse hooks onto a host HookBus."""
        def _eng() -> RasenEngine:
            return self.get_engine(kernel if kernel is not None else getattr(bus, "kernel", None))

        def _on_before_turn(payload: Any = None, **kwargs: Any) -> dict[str, Any]:
            data = self._extract_data(payload, kwargs)
            raw_messages = data.get("messages")
            explicit_context = data.get("context_text")
            if not (isinstance(explicit_context, str) and explicit_context.strip()):
                explicit_context = None
                for key in ("user_message", "prompt", "content", "text"):
                    val = data.get(key)
                    if isinstance(val, str) and val.strip():
                        explicit_context = val.strip()
                        break
            domain_val = data.get("domain")
            domain_str = (
                domain_val.strip()
                if isinstance(domain_val, str) and domain_val.strip()
                else None
            )
            top_k_val = int(data.get("top_k", 2))
            min_score_val = float(data.get("min_score", 0.12))
            consume_val = bool(data.get("consume", True))

            if isinstance(raw_messages, Sequence) and not isinstance(raw_messages, (str, bytes)):
                _eng()
                updated_messages = self.inject_trailing_whispers(
                    raw_messages,
                    context_text=explicit_context,
                    domain=domain_str,
                    top_k=top_k_val,
                    min_score=min_score_val,
                    consume=consume_val,
                )
                injected = len(updated_messages) > len(raw_messages)
                return {
                    "ok": True,
                    "injected": injected,
                    "messages": updated_messages,
                    "whisper_message": updated_messages[-1] if injected else None,
                }

            if not explicit_context:
                return {"ok": True, "injected": False, "whispers": []}
            whispers = _eng().whisper_for_context(
                explicit_context,
                domain=domain_str,
                top_k=max(1, top_k_val),
                min_score=min_score_val,
                consume=consume_val,
            )
            return {
                "ok": True,
                "injected": bool(whispers),
                "whispers": whispers,
            }

        def _on_done(payload: Any = None, **kwargs: Any) -> dict[str, Any]:
            data = self._extract_data(payload, kwargs)
            user_texts: list[str] = []
            assistant_texts: list[str] = []
            top_role = str(data.get("role") or "").strip().lower()
            for key in ("user_message", "prompt", "assistant_message", "response", "reply", "content", "text"):
                val = data.get(key)
                if isinstance(val, str) and val.strip():
                    cleaned = val.strip()
                    if key in ("user_message", "prompt"):
                        user_texts.append(cleaned)
                    elif key in ("assistant_message", "response", "reply", "text"):
                        assistant_texts.append(cleaned)
                    elif top_role == "assistant":
                        assistant_texts.append(cleaned)
                    else:
                        user_texts.append(cleaned)
            raw_turns = data.get("turns")
            if isinstance(raw_turns, list):
                for item in raw_turns:
                    if isinstance(item, Mapping):
                        c = item.get("content")
                        if isinstance(c, str) and c.strip():
                            cleaned = c.strip()
                            item_role = str(item.get("role") or "").strip().lower()
                            if item_role == "assistant":
                                assistant_texts.append(cleaned)
                            else:
                                user_texts.append(cleaned)
            user_text = "\n".join(user_texts)
            assistant_text = "\n".join(assistant_texts)
            if not user_text and not assistant_text:
                return {"cancelled_count": 0, "cancelled_ids": []}

            now_iso = data.get("now_iso")
            effective_async_ingest = (
                self._async_ingest
                if "async_ingest" not in data or data.get("async_ingest") is None
                else bool(data.get("async_ingest"))
            )

            if user_text and effective_async_ingest:
                eng = _eng()

                def _run_async() -> None:
                    eng.ingest_turn(
                        user_text,
                        now_iso=now_iso,
                        origin_trust="user_verified",
                        auto_compile=True,
                    )
                    if assistant_text:
                        eng.ingest_turn(
                            assistant_text,
                            now_iso=now_iso,
                            origin_trust="assistant",
                            auto_compile=False,
                        )

                queued = self._submit_async_ingest(_run_async)
                return {
                    "queued": queued,
                    "async_ingest": True,
                    "cancelled_count": 0,
                    "cancelled_ids": [],
                }

            eng = _eng()
            user_res: dict[str, Any] | None = None
            assistant_res: dict[str, Any] | None = None
            if user_text:
                user_res = eng.ingest_turn(
                    user_text,
                    now_iso=now_iso,
                    origin_trust="user_verified",
                    auto_compile=True,
                )
            if assistant_text:
                assistant_res = eng.ingest_turn(
                    assistant_text,
                    now_iso=now_iso,
                    origin_trust="assistant",
                    auto_compile=False,
                )
            if user_res is not None and assistant_res is not None:
                merged_ids: list[str] = []
                for cid in list(user_res.get("cancelled_ids") or ()) + list(
                    assistant_res.get("cancelled_ids") or ()
                ):
                    if cid not in merged_ids:
                        merged_ids.append(cid)
                merged = dict(user_res)
                merged["cancelled_ids"] = merged_ids
                merged["cancelled_count"] = len(merged_ids)
                merged["assistant_ingest"] = assistant_res
                return merged
            return user_res if user_res is not None else (assistant_res or {"cancelled_count": 0, "cancelled_ids": []})

        def _on_schedule_created(payload: Any = None, **kwargs: Any) -> dict[str, Any]:
            data = self._extract_data(payload, kwargs)
            inner = data.get("payload") if isinstance(data.get("payload"), Mapping) else {}
            title = str(
                data.get("title")
                or data.get("label")
                or data.get("message")
                or data.get("text")
                or data.get("content")
                or data.get("summary")
                or inner.get("label")
                or inner.get("message")
                or ""
            ).strip()
            if not title:
                return {"committed": False, "reason": "empty_title"}
            scope = str(
                data.get("scope")
                or data.get("description")
                or data.get("message")
                or inner.get("description")
                or inner.get("message")
                or title
            ).strip()
            at = str(
                data.get("at")
                or data.get("trigger_at")
                or data.get("fire_at")
                or data.get("remind_at")
                or data.get("due_at")
                or data.get("scheduled_at")
                or data.get("time")
                or ""
            ).strip()
            raw_id = str(
                data.get("intent_id")
                or data.get("schedule_id")
                or data.get("reminder_id")
                or data.get("id")
                or ""
            ).strip()
            if raw_id:
                intent_id = raw_id if raw_id.startswith("sched_") or data.get("intent_id") else f"sched_{raw_id}"
            else:
                intent_id = f"sched_{uuid.uuid4().hex[:12]}"
            target = str(
                data.get("target")
                or data.get("schedule_id")
                or data.get("reminder_id")
                or data.get("id")
                or "schedule"
            ).strip()
            predicate: dict[str, Any] = {}
            if at:
                predicate["at"] = at
            cron_expr = str(data.get("cron") or "").strip()
            if cron_expr:
                predicate["cron"] = cron_expr
                predicate["repeatable"] = True
                predicate["cooldown_sec"] = 60
                tz_val = str(data.get("tz") or data.get("timezone") or "").strip()
                if tz_val:
                    predicate["tz"] = tz_val
            if not predicate:
                predicate["at"] = str(
                    data.get("now_iso") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                )
            intention = TypedIntention(
                intent_id=intent_id[:96],
                domain="life",
                title=title[:120],
                scope=scope[:500],
                pin=TriggerPin(
                    kind="time_window",
                    target=target[:80] or "schedule",
                    predicate=predicate,
                ),
            )
            _eng().commit_intention(intention)
            return {
                "committed": True,
                "intent_id": intention.intent_id,
                "domain": "life",
            }

        def _on_memory_search(payload: Any = None, **kwargs: Any) -> list[dict[str, Any]]:
            data = self._extract_data(payload, kwargs)
            query = str(
                data.get("query")
                or data.get("q")
                or data.get("text")
                or data.get("keyword")
                or ""
            ).strip()
            raw_limit = data.get("limit", data.get("top_k", 5))
            try:
                limit = max(1, min(int(raw_limit), 50))
            except (TypeError, ValueError):
                limit = 5

            eng = _eng()
            candidates: list[Any] = []
            list_fn = getattr(eng, "list_intentions", None)
            if callable(list_fn):
                try:
                    candidates = list(list_fn(status="active"))
                except TypeError:
                    candidates = list(list_fn())
            else:
                cyl = getattr(eng, "cylinder", None)
                cyl_list = (
                    getattr(cyl, "list_active", None)
                    or getattr(cyl, "list_intentions", None)
                    or getattr(cyl, "list_all", None)
                )
                if callable(cyl_list):
                    candidates = list(cyl_list())

            inactive_statuses = {
                "completed",
                "cancelled",
                "canceled",
                "expired",
                "abandoned",
                "resolved",
                "archived",
                "done",
                "enacted",
                "self_cancelled",
            }
            q_lower = query.lower()
            tokens = [tok for tok in q_lower.split() if tok]
            scored: list[tuple[int, int, dict[str, Any]]] = []
            for idx, item in enumerate(candidates):
                status = str(getattr(item, "status", "active") or "active").strip().lower()
                if status in inactive_statuses:
                    continue
                intent_id = str(getattr(item, "intent_id", "") or "")
                title = str(getattr(item, "title", "") or "")
                scope = str(getattr(item, "scope", "") or "")
                domain = str(getattr(item, "domain", "") or "")
                pin_target = str(getattr(getattr(item, "pin", None), "target", "") or "")
                haystack = f"{title} {scope} {domain} {intent_id} {pin_target}".lower()
                if not q_lower:
                    score = 1
                else:
                    score = 0
                    if q_lower in haystack:
                        score += 10
                    for tok in tokens:
                        if tok in haystack:
                            score += 2
                    if score == 0:
                        continue
                scored.append(
                    (
                        -score,
                        idx,
                        {
                            "source": "intention",
                            "id": intent_id,
                            "content": f"{title}: {scope}",
                        },
                    )
                )
            scored.sort(key=lambda entry: (entry[0], entry[1]))
            return [entry[2] for entry in scored[:limit]]

        if bus is None:
            bus_ref: Callable[[], Any] = lambda: None
        else:
            try:
                bus_ref = weakref.ref(bus)
            except TypeError:
                bus_ref = lambda _b=bus: _b

        def _on_idle_tick(payload: Any = None, **kwargs: Any) -> dict[str, Any]:
            data = self._extract_data(payload, kwargs)
            report = _eng().idle_tick(
                now_iso=data.get("now_iso"),
                user_state=str(data.get("user_state") or "normal"),
                events=tuple(data.get("events") or ()),
                state_map=data.get("state_map"),
                sync_cards=bool(data.get("sync_cards", False)),
            )
            self._dispatch_break_seals(report, bus=bus_ref())
            return report

        def _on_session_start(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
            return _eng().status()

        hook_bindings = (
            ("before_turn", _on_before_turn),
            ("done", _on_done),
            ("schedule_created", _on_schedule_created),
            ("memory_search", _on_memory_search),
            ("rasen.idle.tick", _on_idle_tick),
            ("rasen.session.start", _on_session_start),
        )

        registrations: list[Any] = []
        if hasattr(bus, "on") and callable(bus.on):
            for event_name, fn in hook_bindings:
                registrations.append(bus.on(event_name, fn))
        elif hasattr(bus, "register") and callable(bus.register):
            for event_name, fn in hook_bindings:
                bus.register(event_name, fn, plugin_name=self.name)
        return registrations


TICK_USER_STATES: tuple[str, ...] = ("auto", *USER_STATES)


def create_plugin(
    home: Path | str | None = None,
    *,
    db_path: Path | str | None = None,
    engine: RasenEngine | None = None,
    card_bridge: Any = None,
    load_plugins: bool = True,
    include_v2: bool = False,
    on_break_seal: Callable[[dict[str, Any]], Any] | None = None,
    prefer_global_home: bool = False,
    sensor_interval_sec: float = 15.0,
    async_ingest: bool | None = None,
) -> RasenShinobuPlugin:
    """Factory creating a standalone, duck-typed Rasen-Fuukin plugin for ShinobuKernel."""
    return RasenShinobuPlugin(
        home=home,
        db_path=db_path,
        engine=engine,
        card_bridge=card_bridge,
        load_plugins=load_plugins,
        include_v2=include_v2,
        on_break_seal=on_break_seal,
        prefer_global_home=prefer_global_home,
        sensor_interval_sec=sensor_interval_sec,
        async_ingest=async_ingest,
    )


__all__ = [
    "RasenShinobuPlugin",
    "TICK_USER_STATES",
    "build_rasen_tool_specs",
    "create_plugin",
]
