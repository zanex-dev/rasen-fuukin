"""Zero top-level UI coupling bridge mounting Rasen-Fuukin onto a desktop star panel.

Uses pure duck-typing against any host exposing optional UI registration slots:
  - ``add_tab(tab_id, title, build_tab, *, on_select=..., on_refresh=...)``
  - ``format_header_badge(fn)``
  - ``add_radar_markers(fn)``
  - ``on_radar_state_changed(fn)``

``tkinter`` is strictly imported lazily inside ``_build_tk_tab`` so headless CLI,
server, and unit-test environments never incur a GUI import overhead.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
import json
import logging
from pathlib import Path
import sys
from typing import Any
import uuid

from rasen_fuukin.core.contracts import LOCKED_DOMAINS, TriggerPin, TypedIntention
from rasen_fuukin.daemon.runner import _is_pid_alive, _read_lock_metadata
from rasen_fuukin.engine import RasenEngine

logger = logging.getLogger(__name__)

PLUGIN_NAME: str = "rasen_fuukin"
PLUGIN_DESCRIPTION: str = "Rasen-Fuukin proactive intention cylinder & whisper reservoir deck"

TAB_ID: str = "rasen"
TAB_TITLE: str = "🎼 螺旋风琴"

# 致敬『存在转生自在式』深空夜蓝 × 湛蓝(Azur) × 绯红火粉配色:
THEME: dict[str, str] = {
    "bg_root": "#0f172a",
    "bg_card": "#1e293b",
    "bg_panel": "#0b1220",
    "fg_primary": "#f8fafc",
    "fg_muted": "#94a3b8",
    "accent_azur": "#38bdf8",
    "accent_crimson": "#f43f5e",
    "accent_emerald": "#10b981",
    "border": "#334155",
}

ACTIVE_INTENTION_STATUSES: tuple[str, ...] = ("formed", "watching", "staged")

_FEEDBACK_ALIASES: dict[str, str] = {
    "accept": "accepted",
    "accepted": "accepted",
    "ignore": "ignored",
    "ignored": "ignored",
    "dismiss": "dismissed",
    "dismissed": "dismissed",
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _clamp_unit(value: Any, default: float = 0.0) -> float:
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return default
    if numeric < 0.0:
        return 0.0
    if numeric > 1.0:
        return 1.0
    return round(numeric, 4)


def _summarize_intention(item: Any) -> dict[str, Any]:
    if isinstance(item, Mapping):
        pin = item.get("pin") if isinstance(item.get("pin"), Mapping) else {}
        return {
            "intent_id": str(item.get("intent_id", "")),
            "title": str(item.get("title", "")),
            "domain": str(item.get("domain", "proj")),
            "status": str(item.get("status", "watching")),
            "salience": _clamp_unit(item.get("salience", 0.5), 0.5),
            "urgency": _clamp_unit(item.get("urgency", 0.5), 0.5),
            "pin_kind": str(pin.get("kind", "")),
            "pin_target": str(pin.get("target", "")),
            "updated_at": str(item.get("updated_at", "")),
        }

    pin = getattr(item, "pin", None)
    return {
        "intent_id": str(getattr(item, "intent_id", "")),
        "title": str(getattr(item, "title", "")),
        "domain": str(getattr(item, "domain", "proj")),
        "status": str(getattr(item, "status", "watching")),
        "salience": _clamp_unit(getattr(item, "salience", 0.5), 0.5),
        "urgency": _clamp_unit(getattr(item, "urgency", 0.5), 0.5),
        "pin_kind": str(getattr(pin, "kind", "")) if pin is not None else "",
        "pin_target": str(getattr(pin, "target", "")) if pin is not None else "",
        "updated_at": str(getattr(item, "updated_at", "")),
    }


def _summarize_whisper(thought: Any) -> dict[str, Any]:
    if isinstance(thought, Mapping):
        return {
            "thought_id": str(thought.get("thought_id", "")),
            "intent_id": str(thought.get("intent_id", "")),
            "domain": str(thought.get("domain", "proj")),
            "summary": str(thought.get("summary", "")),
            "salience": _clamp_unit(thought.get("salience", 0.5), 0.5),
            "status": str(thought.get("status", "pending")),
            "created_at": str(thought.get("created_at", "")),
        }
    return {
        "thought_id": str(getattr(thought, "thought_id", "")),
        "intent_id": str(getattr(thought, "intent_id", "")),
        "domain": str(getattr(thought, "domain", "proj")),
        "summary": str(getattr(thought, "summary", "")),
        "salience": _clamp_unit(getattr(thought, "salience", 0.5), 0.5),
        "status": str(getattr(thought, "status", "pending")),
        "created_at": str(getattr(thought, "created_at", "")),
    }


class StarPanelBridgePlugin:
    """Duck-typed desktop star-panel bridge for Rasen-Fuukin."""

    plugin_name: str = PLUGIN_NAME
    plugin_description: str = PLUGIN_DESCRIPTION
    tab_id: str = TAB_ID
    tab_title: str = TAB_TITLE
    theme: dict[str, str] = THEME

    def __init__(
        self,
        *,
        home: Path | str | None = None,
        engine: RasenEngine | None = None,
    ) -> None:
        self._home: Path | None = Path(home) if home is not None else None
        self._engine: RasenEngine | None = engine
        self._owns_engine: bool = engine is None
        self._ui_refresh_hooks: list[Callable[[], Any]] = []
        self._last_radar_state: dict[str, Any] = {}
        self._radar_updated_at: str = ""
        self._radar_events_count: int = 0
        self._in_radar_tick = False
        self._security_summary: dict[str, Any] | None = None

    @property
    def engine(self) -> RasenEngine:
        if self._engine is None:
            self._engine = RasenEngine(home=self._home)
            self._owns_engine = True
        return self._engine

    def close(self) -> None:
        """Close the internally owned RasenEngine if one was created by this bridge."""
        if self._owns_engine and self._engine is not None:
            self._engine.close()
            self._engine = None
            self._security_summary = None

    def add_refresh_listener(self, fn: Callable[[], Any]) -> None:
        """Register a headless or UI callback invoked whenever panel state mutates."""
        if callable(fn) and fn not in self._ui_refresh_hooks:
            self._ui_refresh_hooks.append(fn)

    def _trigger_ui_refresh(self, *_args: Any, **_kwargs: Any) -> int:
        refreshed = 0
        alive_hooks: list[Callable[[], Any]] = []
        for hook in list(self._ui_refresh_hooks):
            try:
                hook()
                alive_hooks.append(hook)
                refreshed += 1
            except Exception as exc:  # noqa: BLE001 — drop destroyed/stale UI hooks
                logger.debug("Dropping stale Rasen star-panel refresh hook: %s", exc)
        self._ui_refresh_hooks = alive_hooks
        return refreshed

    def refresh(self) -> int:
        """Public trigger invoking all registered UI refresh hooks."""
        return self._trigger_ui_refresh()

    def _daemon_snapshot(self, home: Path) -> dict[str, Any]:
        lock_path = home / "rasen_daemon.lock"
        try:
            metadata = _read_lock_metadata(lock_path) or {}
        except UnicodeError:
            metadata = {}
        pid = metadata.get("pid")
        return {
            "running": _is_pid_alive(pid),
            "pid": pid if type(pid) is int and pid > 0 else None,
            "started_at": metadata.get("started_at"),
        }

    def collect_deck_snapshot(self, *, now_iso: str | None = None) -> dict[str, Any]:
        """Collect a JSON-serializable state snapshot for the Rasen-Fuukin deck."""
        ts = _utc_now_iso() if now_iso is None else now_iso
        eng = self.engine
        status = eng.status(now_iso=ts, include_integrity=False)
        security = self._security_summary or self.verify_security()
        approvals = [row for row in eng.list_action_proposals() if row["tier"] == "L1"]

        raw_intentions = list(eng.cylinder.list_intentions())
        intent_summaries = [_summarize_intention(item) for item in raw_intentions]
        intent_summaries.sort(
            key=lambda row: (
                0 if row["status"] == "staged" else (1 if row["status"] in ACTIVE_INTENTION_STATUSES else 2),
                -row["salience"],
                row["intent_id"],
            )
        )

        by_status: dict[str, int] = dict(status.get("intentions_by_status", {}))
        active_items = [row for row in intent_summaries if row["status"] in ACTIVE_INTENTION_STATUSES]
        staged_count = int(by_status.get("staged", 0))
        watching_count = int(by_status.get("watching", 0))

        raw_whispers = list(eng.reservoir.list_thoughts(status="pending"))
        whisper_summaries = [_summarize_whisper(item) for item in raw_whispers]
        whisper_summaries.sort(key=lambda row: (-row["salience"], row["thought_id"]))

        remaining_budget = max(0, int(status.get("remaining_budget", 0)))
        max_daily_budget = max(0, int(status.get("max_daily_budget", 0)))
        used_budget = max(0, max_daily_budget - remaining_budget)
        budget_ratio = (
            _clamp_unit(remaining_budget / max_daily_budget, 0.0)
            if max_daily_budget > 0
            else 0.0
        )

        thresholds = {
            str(domain): round(float(val), 4)
            for domain, val in dict(status.get("domain_thresholds", {})).items()
        }

        raw_econ = dict(status.get("economics", {}))
        economics_block = {
            "entries": int(raw_econ.get("entries", 0) or 0),
            "flash_cost_usd": str(raw_econ.get("flash_cost_usd", "0.0000000")),
            "gross_saved_usd": str(raw_econ.get("gross_saved_usd", "0.0000000")),
            "net_roi_usd": str(raw_econ.get("net_roi_usd", "0.0000000")),
            "roi_multiple": str(raw_econ.get("roi_multiple", "0.00")),
            "saved_flagship_tokens": int(raw_econ.get("saved_flagship_tokens", 0) or 0),
            "cliff_200k_avoided_count": int(raw_econ.get("cliff_200k_avoided_count", 0) or 0),
            "tax_alert": bool(raw_econ.get("tax_alert", False)),
            "tax_alert_reason": str(raw_econ.get("tax_alert_reason", "")),
        }

        raw_vault = dict(status.get("cold_vault", {}))
        cold_vault_block = {
            "available": bool(raw_vault.get("available", False)),
            "ok": bool(raw_vault.get("ok", True)),
            "epoch_count": int(raw_vault.get("epoch_count", 0) or 0),
            "sealed_intentions": int(raw_vault.get("sealed_intentions", 0) or 0),
            "sealed_monologues": int(raw_vault.get("sealed_monologues", 0) or 0),
            "broken_epochs": list(raw_vault.get("broken_epochs", [])),
            "vault_dir": raw_vault.get("vault_dir"),
        }

        raw_thermal = dict(status.get("thermal", {}))
        cache_safe_ttl_sec = float(raw_thermal.get("cache_safe_ttl_sec", 250.0) or 250.0)
        remaining_ttl_sec = max(0.0, float(raw_thermal.get("remaining_ttl_sec", 0.0) or 0.0))
        cooling_fraction = _clamp_unit(
            remaining_ttl_sec / cache_safe_ttl_sec if cache_safe_ttl_sec > 0.0 else 0.0,
            0.0,
        )
        thermal_block = {
            "thermal_state": str(raw_thermal.get("thermal_state", "COLD")),
            "idle_sec": float(raw_thermal.get("idle_sec", 0.0) or 0.0),
            "remaining_ttl_sec": round(remaining_ttl_sec, 3),
            "cache_safe_ttl_sec": cache_safe_ttl_sec,
            "cooling_start_sec": float(raw_thermal.get("cooling_start_sec", 190.0) or 190.0),
            "cooling_fraction": cooling_fraction,
            "estimated_tokens": int(raw_thermal.get("estimated_tokens", 0) or 0),
            "cliff_warn_tokens": int(raw_thermal.get("cliff_warn_tokens", 180_000) or 180_000),
            "cliff_hard_tokens": int(raw_thermal.get("cliff_hard_tokens", 200_000) or 200_000),
            "cliff_level": str(raw_thermal.get("cliff_level", "SAFE")),
            "cliff_warning": bool(raw_thermal.get("cliff_warning", False)),
            "cliff_critical": bool(raw_thermal.get("cliff_critical", False)),
            "should_piggyback": bool(raw_thermal.get("should_piggyback", False)),
            "recommended_action": str(raw_thermal.get("recommended_action", "STANDBY")),
            "tracked_sessions": int(raw_thermal.get("tracked_sessions", 0) or 0),
        }

        radar_state = dict(self._last_radar_state)
        radar_block = {
            **thermal_block,
            "last_state": radar_state,
            "updated_at": self._radar_updated_at,
            "events_count": self._radar_events_count,
            "phase": radar_state.get("phase", "idle"),
            "remaining_ttl_sec": radar_state.get("remaining_ttl_sec", thermal_block["remaining_ttl_sec"]),
        }

        return {
            "plugin": PLUGIN_NAME,
            "tab_id": TAB_ID,
            "tab_title": TAB_TITLE,
            "now_iso": str(status.get("now_iso", ts)),
            "home": str(status.get("home", "")),
            "db_path": str(status.get("db_path", "")),
            "intentions": {
                "total": int(status.get("intentions_total", len(intent_summaries))),
                "active_count": len(active_items),
                "watching_count": watching_count,
                "staged_count": staged_count,
                "by_status": by_status,
                "active_items": active_items,
                "items": intent_summaries,
            },
            "whispers": {
                "pending_count": len(whisper_summaries),
                "items": whisper_summaries,
            },
            "budget": {
                "remaining": remaining_budget,
                "max_daily": max_daily_budget,
                "used": used_budget,
                "ratio": budget_ratio,
                "exhausted": max_daily_budget > 0 and remaining_budget <= 0,
            },
            "thresholds": thresholds,
            "economics": economics_block,
            "cold_vault": cold_vault_block,
            "thermal": thermal_block,
            "radar": radar_block,
            "daemon": self._daemon_snapshot(eng.home),
            "approvals": {"pending_count": len(approvals), "items": approvals},
            "audit": dict(security["audit"]),
            "seals": dict(security["seals"]),
            "security_checked_at": security["checked_at"],
            "card_bridge_connected": bool(status.get("card_bridge_connected", False)),
            "kernel": dict(status.get("kernel", {})),
        }

    # Compatibility alias mirroring sister bridges
    collect_deck_state = collect_deck_snapshot

    def build_header_badge(self, *, now_iso: str | None = None) -> str:
        """Format a compact status badge for the host star-panel header."""
        return self._format_header_badge(self.collect_deck_snapshot(now_iso=now_iso))

    @staticmethod
    def _format_header_badge(snap: Mapping[str, Any]) -> str:
        active = snap["intentions"]["active_count"]
        staged = snap["intentions"]["staged_count"]
        whispers = snap["whispers"]["pending_count"]
        rem = snap["budget"]["remaining"]
        cap = snap["budget"]["max_daily"]

        parts = [f"🎼 音筒:{active}", f"耳语:{whispers}", f"预算:{rem}/{cap}"]
        badge = " | ".join(parts)
        if staged > 0:
            badge = f"{badge} · 破封:{staged}"
        if snap["budget"]["exhausted"]:
            badge = f"{badge} [静默]"
        return badge

    def _header_badge_callback(self, *_args: Any, **_kwargs: Any) -> str:
        now_iso = _kwargs.get("now_iso") if isinstance(_kwargs.get("now_iso"), str) else None
        return self.build_header_badge(now_iso=now_iso)

    def build_radar_markers(self, *, now_iso: str | None = None) -> list[dict[str, Any]]:
        """Generate normalized radial dial markers for the host star-panel radar."""
        snap = self.collect_deck_snapshot(now_iso=now_iso)
        budget = snap["budget"]
        whispers = snap["whispers"]
        thermal = snap["thermal"]
        active_items = snap["intentions"]["active_items"]

        thermal_color = (
            THEME["accent_crimson"]
            if thermal["cliff_critical"] or thermal["cliff_warning"]
            else (
                THEME["accent_emerald"]
                if thermal["should_piggyback"]
                else THEME["accent_azur"]
            )
        )

        markers: list[dict[str, Any]] = [
            {
                "id": "rasen:budget",
                "kind": "budget",
                "label": f"打扰预算 {budget['remaining']}/{budget['max_daily']}",
                "fraction": float(budget["ratio"]),
                "color": (
                    THEME["accent_crimson"]
                    if budget["exhausted"]
                    else THEME["accent_emerald"]
                ),
                "detail": dict(budget),
            },
            {
                "id": "rasen:whispers",
                "kind": "whisper",
                "label": f"耳语蓄水池 ({whispers['pending_count']})",
                "fraction": _clamp_unit(whispers["pending_count"] / 5.0, 0.0),
                "color": THEME["accent_azur"],
                "detail": {"pending_count": whispers["pending_count"]},
            },
            {
                "id": "rasen:thermal",
                "kind": "thermal",
                "label": (
                    f"余温雷达 {thermal['thermal_state']} "
                    f"({thermal['remaining_ttl_sec']:.0f}s/{thermal['cache_safe_ttl_sec']:.0f}s)"
                ),
                "fraction": float(thermal["cooling_fraction"]),
                "color": thermal_color,
                "detail": dict(thermal),
            },
        ]

        for item in active_items[:4]:
            is_staged = item["status"] == "staged"
            markers.append(
                {
                    "id": f"rasen:intent:{item['intent_id']}",
                    "kind": "intention",
                    "label": f"[{item['status']}] {item['title']}",
                    "fraction": float(item["salience"]),
                    "color": (
                        THEME["accent_crimson"] if is_staged else THEME["accent_azur"]
                    ),
                    "detail": {
                        "intent_id": item["intent_id"],
                        "domain": item["domain"],
                        "status": item["status"],
                        "salience": item["salience"],
                        "urgency": item["urgency"],
                    },
                }
            )

        return markers

    def _radar_markers_callback(
        self, state: Any = None, ttl_sec: float | None = None, **kwargs: Any,
    ) -> list[dict[str, Any]]:
        if state is not None:
            return [{
                "fraction": 190.0 / float(ttl_sec or 250.0),
                "color": THEME["accent_azur"],
                "tag": "rasen_cooldown",
            }]
        now_iso = kwargs.get("now_iso") if isinstance(kwargs.get("now_iso"), str) else None
        return self.build_radar_markers(now_iso=now_iso)

    def _on_radar_state_changed(self, state: Any = None, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        if state is not None:
            to_dict = getattr(state, "to_dict", None)
            if isinstance(state, Mapping):
                reading = dict(state)
            elif callable(to_dict):
                reading = dict(to_dict())
            elif is_dataclass(state) and not isinstance(state, type):
                reading = asdict(state)
            else:
                reading = {"state": str(state)}
            if "remaining_sec" in reading:
                reading.setdefault("remaining_ttl_sec", reading["remaining_sec"])
            self._last_radar_state = reading
        self._radar_updated_at = _utc_now_iso()
        self._radar_events_count += 1
        was_in_radar_tick = self._in_radar_tick
        self._in_radar_tick = True
        try:
            self._trigger_ui_refresh()
        finally:
            self._in_radar_tick = was_in_radar_tick
        return {
            "last_state": dict(self._last_radar_state),
            "updated_at": self._radar_updated_at,
            "events_count": self._radar_events_count,
        }

    def resolve_intention(
        self,
        intent_id: str,
        *,
        status: str = "enacted",
        evidence_note: str = "",
        reason: str = "resolved_from_star_panel",
        now_iso: str | None = None,
    ) -> dict[str, Any]:
        """One-click intention resolution from the star panel, refreshing bound views."""
        effective_note = evidence_note.strip() if isinstance(evidence_note, str) else ""
        if status == "enacted" and not effective_note:
            effective_note = (reason or "").strip() or "resolved_from_star_panel"
        updated = self.engine.resolve_intention(
            intent_id,
            status=status,
            evidence_note=effective_note,
            reason=reason,
            now_iso=now_iso,
        )
        payload = updated.to_dict() if hasattr(updated, "to_dict") else _summarize_intention(updated)
        self._trigger_ui_refresh()
        return payload

    def record_feedback(
        self,
        domain: str,
        feedback: str,
        *,
        now_iso: str | None = None,
    ) -> dict[str, Any]:
        """Record user feedback (accepted/ignored/dismissed) and refresh bound views."""
        normalized = _FEEDBACK_ALIASES.get(feedback.strip().lower(), feedback) if isinstance(feedback, str) else feedback
        payload = self.engine.record_feedback(domain, normalized, now_iso=now_iso)
        self._trigger_ui_refresh()
        return payload

    def surface_whispers(
        self,
        context_text: str,
        *,
        domain: str | None = None,
        top_k: int = 3,
        min_score: float = 0.12,
        consume: bool = False,
    ) -> list[dict[str, Any]]:
        """Query or consume pending whispers for the given context string."""
        hits = self.engine.whisper_for_context(
            context_text,
            domain=domain,
            top_k=top_k,
            min_score=min_score,
            consume=consume,
        )
        if consume and hits:
            self._trigger_ui_refresh()
        return hits

    def act_on_whisper(self, thought_id: str, feedback: str) -> dict[str, Any] | None:
        """Apply feedback to one selected whisper and refresh when it changes."""
        normalized = _FEEDBACK_ALIASES.get(feedback.strip().lower(), feedback)
        result = self.engine.act_on_whisper(thought_id, normalized)
        if result is not None:
            self._trigger_ui_refresh()
        return result

    def quick_ingest(
        self, text: str, *, domain: str = "proj", pin_direct: bool = False,
    ) -> dict[str, Any]:
        """Compile text with the picker or commit an immediately due time pin."""
        if not isinstance(text, str) or not text.strip():
            raise ValueError("请输入要拾火或钉入的内容")
        if domain not in LOCKED_DOMAINS:
            raise ValueError(f"Invalid domain {domain!r}; expected one of: {LOCKED_DOMAINS}")
        text = text.strip()
        if pin_direct:
            intent = self.engine.commit_intention(
                TypedIntention(
                    intent_id=f"intent_{uuid.uuid4().hex}",
                    domain=domain,
                    title=text,
                    scope=TAB_ID,
                    pin=TriggerPin("time_window", "clock", {}, not_before=_utc_now_iso()),
                ),
                origin_trust="user_verified",
            )
            result = {"ok": True, "intention": intent.to_dict()}
        else:
            result = self.engine.ingest_turn(text, domain=domain)
        self._trigger_ui_refresh()
        return result

    def run_manual_tick(self) -> dict[str, Any]:
        result = self.engine.idle_tick()
        self._trigger_ui_refresh()
        return result

    def decide_proposal(self, proposal_id: str, *, approve: bool) -> dict[str, Any]:
        result = self.engine.decide_action(proposal_id, approve=approve, actor="star_panel")
        self._trigger_ui_refresh()
        return result

    def verify_security(self) -> dict[str, Any]:
        """Recheck the audit chain and seals and cache the results for the deck."""
        eng = self.engine
        audit = eng.verify_audit()
        seals = eng.verify_seals()
        self._security_summary = {"audit": audit, "seals": seals, "checked_at": _utc_now_iso()}
        result = {"audit": dict(audit), "seals": dict(seals), "checked_at": self._security_summary["checked_at"]}
        return result

    def _status_lines(self, *_args: Any, **_kwargs: Any) -> list[str]:
        snap = self.collect_deck_snapshot()
        daemon = snap["daemon"]
        daemon_status = f"运行中 PID {daemon['pid']}" if daemon["running"] else "未运行"
        return [
            f"  ● 螺旋风琴  {self._format_header_badge(snap)} | "
            f"Daemon {daemon_status} | L1 待审批 {snap['approvals']['pending_count']}"
        ]

    def register_hooks(self, bus: Any, kernel: Any = None) -> list[Any]:
        """Attach the status renderer to a host bus or a Rasen kernel."""
        event = "render_status_lines"
        on = getattr(bus, "on", None)
        if callable(on):
            return [on(event, self._status_lines)]
        register = getattr(bus, "register", None)
        if not callable(register):
            register = getattr(bus, "register_hooks", None)
        if callable(register):
            register(event, self._status_lines)
        return []

    @staticmethod
    def _configure_cli(parser: argparse.ArgumentParser) -> None:
        parser.add_argument(
            "action", nargs="?", default="status",
            choices=("status", "tick", "resolve", "approve", "reject"),
        )
        parser.add_argument("target_id", nargs="?", help="意图或审批 ID")
        parser.add_argument("--json", action="store_true", help="格式化 JSON 输出")

    def register_cli(self, subparsers: Any) -> Any:
        """Register `rasen` on the host CLI or local kernel."""
        add_parser = getattr(subparsers, "add_parser", None)
        if callable(add_parser):
            parser = add_parser("rasen", help="查看或操作螺旋风琴控制台")
            self._configure_cli(parser)
            parser.set_defaults(func=self._print_cli_result)
            return parser
        register = getattr(subparsers, "register_cli", None)
        if callable(register):
            return register("rasen", self.handle_cli, help_text="查看或操作螺旋风琴控制台")
        return None

    def _cli_result(self, args: argparse.Namespace) -> dict[str, Any]:
        action = args.action
        target_id = args.target_id
        if action in ("status", "tick"):
            if target_id is not None:
                raise ValueError(f"rasen {action} 不接受目标 ID")
            return self.collect_deck_snapshot() if action == "status" else self.run_manual_tick()
        if not target_id:
            raise ValueError(f"rasen {action} 需要目标 ID")
        if action == "resolve":
            return self.resolve_intention(target_id)
        if action in ("approve", "reject"):
            return self.decide_proposal(target_id, approve=action == "approve")
        raise ValueError(f"未知的 rasen 操作 {action!r}")

    def _print_cli_result(self, args: argparse.Namespace) -> int:
        try:
            result = self._cli_result(args)
        except (KeyError, ValueError) as exc:
            print(f"rasen {args.action} 失败：{exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, ensure_ascii=False, indent=2 if args.json else None))
        return 0

    def handle_cli(
        self, cmd: str | Sequence[str] | None = None, args: argparse.Namespace | None = None,
    ) -> dict[str, Any] | int | None:
        if args is not None:
            return self._print_cli_result(args) if cmd == TAB_ID else None
        parser = argparse.ArgumentParser(prog=TAB_ID)
        self._configure_cli(parser)
        argv = [cmd] if isinstance(cmd, str) else list(cmd or ())
        return self._cli_result(parser.parse_args(argv))

    def _build_tk_tab(self, parent: Any) -> Any:
        """Lazily import tkinter and construct the Rasen-Fuukin star-panel tab."""
        import tkinter as tk  # Lazy GUI import — zero top-level tkinter coupling
        from threading import Thread, get_ident

        ui_thread = get_ident()
        action_busy = False

        root_frame = tk.Frame(parent, bg=THEME["bg_root"], padx=10, pady=8)
        root_frame.pack(fill="both", expand=True)

        # Header row
        header = tk.Frame(root_frame, bg=THEME["bg_root"])
        header.pack(fill="x", pady=(0, 6))

        tk.Label(
            header,
            text=f"{TAB_TITLE} · 存在转生自在式",
            fg=THEME["accent_azur"],
            bg=THEME["bg_root"],
            font=("Segoe UI", 11, "bold"),
        ).pack(side="left")

        status_var = tk.StringVar(master=root_frame, value="就绪")
        summary_var = tk.StringVar(master=root_frame, value="加载中...")
        radar_var = tk.StringVar(master=root_frame, value="雷达: idle")
        metrics_var = tk.StringVar(master=root_frame)

        # Metrics card
        metrics_card = tk.Frame(
            root_frame,
            bg=THEME["bg_card"],
            highlightbackground=THEME["border"],
            highlightthickness=1,
            padx=8,
            pady=6,
        )
        metrics_card.pack(fill="x", pady=(0, 8))

        tk.Label(
            metrics_card,
            textvariable=summary_var,
            fg=THEME["fg_primary"],
            bg=THEME["bg_card"],
            font=("Consolas", 9, "bold"),
            anchor="w",
        ).pack(fill="x")

        tk.Label(
            metrics_card,
            textvariable=radar_var,
            fg=THEME["fg_muted"],
            bg=THEME["bg_card"],
            font=("Consolas", 8),
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        tk.Label(
            metrics_card,
            textvariable=metrics_var,
            fg=THEME["fg_muted"],
            bg=THEME["bg_card"],
            font=("Consolas", 8),
            anchor="w",
        ).pack(fill="x")

        ingest_bar = tk.Frame(root_frame, bg=THEME["bg_root"])
        ingest_bar.pack(fill="x", pady=(0, 8))
        ingest_entry = tk.Entry(
            ingest_bar,
            bg=THEME["bg_panel"],
            fg=THEME["fg_primary"],
            insertbackground=THEME["fg_primary"],
            relief="flat",
        )
        ingest_entry.pack(side="left", fill="x", expand=True, ipady=3)

        # Intentions cylinder card
        intent_card = tk.Frame(
            root_frame,
            bg=THEME["bg_card"],
            highlightbackground=THEME["accent_azur"],
            highlightthickness=1,
            padx=8,
            pady=6,
        )
        intent_card.pack(fill="both", expand=True, pady=(0, 8))

        intent_title_var = tk.StringVar(master=root_frame, value="活跃音筒意图 (0)")
        tk.Label(
            intent_card,
            textvariable=intent_title_var,
            fg=THEME["accent_azur"],
            bg=THEME["bg_card"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x")

        intent_listbox = tk.Listbox(
            intent_card,
            height=5,
            bg=THEME["bg_panel"],
            fg=THEME["fg_primary"],
            selectbackground=THEME["accent_azur"],
            selectforeground=THEME["bg_root"],
            exportselection=False,
            borderwidth=0,
            highlightthickness=0,
            font=("Consolas", 9),
        )
        intent_listbox.pack(fill="both", expand=True, pady=(4, 6))

        intent_actions = tk.Frame(intent_card, bg=THEME["bg_card"])
        intent_actions.pack(fill="x")

        # Whisper reservoir card
        whisper_card = tk.Frame(
            root_frame,
            bg=THEME["bg_card"],
            highlightbackground=THEME["accent_crimson"],
            highlightthickness=1,
            padx=8,
            pady=6,
        )
        whisper_card.pack(fill="both", expand=True, pady=(0, 8))

        whisper_title_var = tk.StringVar(master=root_frame, value="耳语蓄水池 (0)")
        tk.Label(
            whisper_card,
            textvariable=whisper_title_var,
            fg=THEME["accent_crimson"],
            bg=THEME["bg_card"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x")

        whisper_listbox = tk.Listbox(
            whisper_card,
            height=4,
            bg=THEME["bg_panel"],
            fg=THEME["fg_primary"],
            selectbackground=THEME["accent_crimson"],
            selectforeground=THEME["fg_primary"],
            exportselection=False,
            borderwidth=0,
            highlightthickness=0,
            font=("Consolas", 9),
        )
        whisper_listbox.pack(fill="both", expand=True, pady=(4, 6))

        feedback_actions = tk.Frame(whisper_card, bg=THEME["bg_card"])
        feedback_actions.pack(fill="x")

        approval_card = tk.Frame(
            root_frame,
            bg=THEME["bg_card"],
            highlightbackground=THEME["border"],
            highlightthickness=1,
            padx=8,
            pady=6,
        )
        approval_card.pack(fill="both", expand=True)
        approval_title_var = tk.StringVar(master=root_frame, value="L1 待审批 (0)")
        tk.Label(
            approval_card,
            textvariable=approval_title_var,
            fg=THEME["accent_azur"],
            bg=THEME["bg_card"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x")
        proposal_listbox = tk.Listbox(
            approval_card,
            height=3,
            bg=THEME["bg_panel"],
            fg=THEME["fg_primary"],
            selectbackground=THEME["accent_azur"],
            selectforeground=THEME["bg_root"],
            exportselection=False,
            borderwidth=0,
            highlightthickness=0,
            font=("Consolas", 9),
        )
        proposal_listbox.pack(fill="both", expand=True, pady=(4, 6))
        approval_actions = tk.Frame(approval_card, bg=THEME["bg_card"])
        approval_actions.pack(fill="x")

        list_rows: dict[tk.Listbox, list[dict[str, Any]]] = {
            intent_listbox: [],
            whisper_listbox: [],
            proposal_listbox: [],
        }

        def _selected_row(listbox: tk.Listbox) -> dict[str, Any] | None:
            selection = listbox.curselection()
            return list_rows[listbox][selection[0]] if selection else None

        def _replace_rows(
            listbox: tk.Listbox,
            rows: list[dict[str, Any]],
            id_key: str,
            render: Callable[[dict[str, Any]], str],
        ) -> None:
            selected_row = _selected_row(listbox)
            selected_id = selected_row[id_key] if selected_row is not None else None
            listbox.delete(0, tk.END)
            list_rows[listbox] = rows
            for index, row in enumerate(rows):
                listbox.insert(tk.END, render(row))
                if row[id_key] == selected_id:
                    listbox.selection_set(index)
                    listbox.selection_anchor(index)
                    listbox.activate(index)
                    listbox.see(index)

        def _render_radar(reading: Mapping[str, Any]) -> None:
            remaining = reading.get("remaining_ttl_sec", reading.get("remaining_sec", 0.0))
            ttl = reading.get("cache_safe_ttl_sec", 250.0)
            try:
                countdown = f"{float(remaining):.0f}s/{float(ttl):.0f}s"
            except (TypeError, ValueError):
                countdown = "—"
            radar_var.set(
                f"雷达: {reading.get('phase', 'idle')}/{reading.get('thermal_state', 'COLD')} "
                f"({countdown})"
            )

        def _refresh() -> None:
            try:
                if get_ident() != ui_thread:
                    root_frame.after(0, _refresh)
                    return
                if not root_frame.winfo_exists():
                    return
            except (tk.TclError, RuntimeError):
                return
            if getattr(self, "_in_radar_tick", False):
                _render_radar(self._last_radar_state)
                return

            snap = self.collect_deck_snapshot()
            summary_var.set(self._format_header_badge(snap))
            _render_radar(snap["radar"])

            econ = snap.get("economics", {})
            cv = snap.get("cold_vault", {})
            metrics_var.set(
                f"净收益: {econ.get('net_roi_usd', '0.0000000')} USD | "
                f"冷库: {cv.get('epoch_count', 0)}纪元/{cv.get('sealed_intentions', 0)}意图 | "
                f"记忆桥: {'已连接' if snap['card_bridge_connected'] else '独立模式'}"
            )

            active_items = snap["intentions"]["active_items"]
            intent_title_var.set(
                f"活跃音筒意图 ({len(active_items)} / 总计 {snap['intentions']['total']})"
            )
            _replace_rows(
                intent_listbox,
                active_items,
                "intent_id",
                lambda row: (
                    f"[{row['status']}] {row['intent_id']} · ({row['domain']}) "
                    f"{row['title']} [S={row['salience']:.2f}]"
                ),
            )

            whisper_items = snap["whispers"]["items"]
            whisper_title_var.set(f"耳语蓄水池 ({len(whisper_items)})")
            _replace_rows(
                whisper_listbox,
                whisper_items,
                "thought_id",
                lambda row: f"({row['domain']}) {row['summary']} [S={row['salience']:.2f}]",
            )

            approval_items = snap["approvals"]["items"]
            approval_title_var.set(f"L1 待审批 ({len(approval_items)})")
            _replace_rows(
                proposal_listbox,
                approval_items,
                "proposal_id",
                lambda row: f"{row['proposal_id']} · {row['summary'] or row['command']}",
            )

        def _resolve_selected(target_status: str = "enacted") -> dict[str, Any] | None:
            selected = _selected_row(intent_listbox)
            if selected is None:
                status_var.set("请先选择一条活跃音筒意图")
                return None
            intent_id = selected["intent_id"]
            try:
                res = self.resolve_intention(intent_id, status=target_status)
                status_var.set(f"已将 {intent_id} 核销为 {res.get('status', target_status)}")
                return res
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"核销失败: {exc}")
                return None

        def _feedback_selected(feedback: str) -> dict[str, Any] | None:
            selected = _selected_row(whisper_listbox)
            if selected is None:
                status_var.set("请先选择一条耳语")
                return None
            try:
                res = self.act_on_whisper(selected["thought_id"], feedback)
                if res is None:
                    status_var.set("所选耳语已处理")
                    _refresh()
                    return None
                status_var.set(
                    f"域 {selected['domain']} 反馈 {res['feedback']} → 新阈值 {res['threshold']}"
                )
                return res
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"反馈记录失败: {exc}")
                return None

        def _run_async_action(
            busy_label: str, work_fn: Callable[[], Any],
            on_success: Callable[[], Any], on_error: Callable[[Exception], Any],
        ) -> None:
            nonlocal action_busy
            if action_busy:
                return
            try:
                if not root_frame.winfo_exists():
                    return
                status_var.set(busy_label)
            except tk.TclError:
                return
            action_busy = True

            def _work() -> None:
                nonlocal action_busy
                try:
                    work_fn()
                except Exception as exc:  # noqa: BLE001 — report action failures on Tk
                    callback = lambda error=exc: on_error(error)
                else:
                    callback = on_success

                def _finish() -> None:
                    nonlocal action_busy
                    try:
                        if root_frame.winfo_exists():
                            callback()
                            _refresh()
                    except tk.TclError:
                        logger.debug("Rasen tab destroyed during action completion")
                    finally:
                        action_busy = False

                try:
                    root_frame.after(0, _finish)
                except (tk.TclError, RuntimeError):
                    action_busy = False
                    logger.debug("Rasen tab unavailable after background action")

            Thread(target=_work, daemon=True).start()

        def _ingest(pin_direct: bool) -> None:
            text = ingest_entry.get()
            def _success() -> None:
                ingest_entry.delete(0, tk.END)
                status_var.set("已钉入意图" if pin_direct else "已完成拾火处理")
            _run_async_action(
                "正在钉入..." if pin_direct else "正在拾火...",
                lambda: self.quick_ingest(text, pin_direct=pin_direct), _success,
                lambda exc: status_var.set(f"录入失败: {exc}"),
            )

        def _manual_tick() -> None:
            _run_async_action(
                "Tick 执行中...", self.run_manual_tick,
                lambda: status_var.set("Tick 已完成"),
                lambda exc: status_var.set(f"Tick 执行失败: {exc}"),
            )

        def _decide_selected(approve: bool) -> None:
            selected = _selected_row(proposal_listbox)
            if selected is None:
                status_var.set("请先选择一条 L1 审批")
                return
            proposal_id = selected["proposal_id"]
            try:
                result = self.decide_proposal(proposal_id, approve=approve)
                status_var.set(f"审批 {proposal_id} → {result['status']}")
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"审批失败: {exc}")

        def _show_details(listbox: tk.Listbox, kind: str) -> tk.Text | None:
            selected = _selected_row(listbox)
            if selected is None:
                status_var.set("请先选择要查看的条目")
                return None
            titles = {"intentions": "意图详情", "whispers": "耳语详情", "approvals": "L1 审批详情"}
            dialog = tk.Toplevel(root_frame, bg=THEME["bg_root"], padx=10, pady=8)
            dialog.title(titles[kind])
            scrollbar = tk.Scrollbar(dialog)
            scrollbar.pack(side="right", fill="y")
            detail = tk.Text(
                dialog,
                width=66,
                height=16,
                wrap="word",
                bg=THEME["bg_panel"],
                fg=THEME["fg_primary"],
                relief="flat",
                padx=8,
                pady=6,
                yscrollcommand=scrollbar.set,
            )
            scrollbar.configure(command=detail.yview)
            detail.pack(side="left", fill="both", expand=True)
            detail.insert("1.0", json.dumps(selected, ensure_ascii=False, indent=2))
            detail.configure(state="disabled")
            return detail

        def _action_button(
            bar: tk.Frame, label: str, command: Callable[[], Any], *, side: str = "left",
        ) -> None:
            tk.Button(
                bar,
                text=label,
                command=command,
                bg=THEME["bg_panel"],
                fg=THEME["accent_azur"],
                relief="flat",
                padx=8,
                pady=2,
            ).pack(side=side, padx=4)

        _action_button(ingest_bar, "拾火", lambda: _ingest(False))
        _action_button(ingest_bar, "钉入", lambda: _ingest(True))
        _action_button(approval_actions, "批准", lambda: _decide_selected(True))
        _action_button(approval_actions, "拒绝", lambda: _decide_selected(False))
        _action_button(approval_actions, "详情", lambda: _show_details(proposal_listbox, "approvals"))
        _action_button(intent_actions, "详情", lambda: _show_details(intent_listbox, "intentions"), side="right")
        _action_button(feedback_actions, "详情", lambda: _show_details(whisper_listbox, "whispers"), side="right")

        tk.Button(
            intent_actions,
            text="✓ 一键核销",
            command=lambda: _resolve_selected("enacted"),
            bg=THEME["accent_emerald"],
            fg=THEME["bg_root"],
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            intent_actions,
            text="⊘ 自消归档",
            command=lambda: _resolve_selected("self_cancelled"),
            bg=THEME["accent_crimson"],
            fg=THEME["fg_primary"],
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="left")

        tk.Button(
            feedback_actions,
            text="✓ 采纳",
            command=lambda: _feedback_selected("accepted"),
            bg=THEME["accent_emerald"],
            fg=THEME["bg_root"],
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="left", padx=(0, 4))

        tk.Button(
            feedback_actions,
            text="· 忽略",
            command=lambda: _feedback_selected("ignored"),
            bg=THEME["bg_panel"],
            fg=THEME["accent_azur"],
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="left", padx=(0, 4))

        tk.Button(
            feedback_actions,
            text="✕ 驳回",
            command=lambda: _feedback_selected("dismissed"),
            bg=THEME["accent_crimson"],
            fg=THEME["fg_primary"],
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="left")

        tk.Button(
            header,
            text="↻ 刷新",
            command=_refresh,
            bg=THEME["bg_card"],
            fg=THEME["accent_azur"],
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="right")

        _action_button(header, "Tick", _manual_tick, side="right")

        tk.Label(
            root_frame,
            textvariable=status_var,
            fg=THEME["fg_muted"],
            bg=THEME["bg_root"],
            font=("Segoe UI", 8),
            anchor="w",
        ).pack(fill="x", pady=(6, 0))

        self.add_refresh_listener(_refresh)
        _refresh()

        root_frame._rasen_refresh = _refresh  # type: ignore[attr-defined]
        root_frame._rasen_resolve_selected = _resolve_selected  # type: ignore[attr-defined]
        root_frame._rasen_feedback_selected = _feedback_selected  # type: ignore[attr-defined]
        root_frame._rasen_intent_listbox = intent_listbox  # type: ignore[attr-defined]
        root_frame._rasen_whisper_listbox = whisper_listbox  # type: ignore[attr-defined]
        root_frame._rasen_status_var = status_var  # type: ignore[attr-defined]
        root_frame._rasen_radar_var = radar_var  # type: ignore[attr-defined]
        root_frame._rasen_show_details = _show_details  # type: ignore[attr-defined]
        return root_frame

    build_tab = _build_tk_tab

    def register_ui(self, ui_host: Any) -> dict[str, Any]:
        """Safely attach UI surfaces to any duck-typed host exposing optional slots."""
        mounted: dict[str, Any] = {
            "plugin": PLUGIN_NAME,
            "tab_id": TAB_ID,
            "tab_title": TAB_TITLE,
            "add_tab": False,
            "format_header_badge": False,
            "add_radar_markers": False,
            "on_radar_state_changed": False,
        }

        add_tab = getattr(ui_host, "add_tab", None)
        if callable(add_tab):
            try:
                add_tab(
                    TAB_ID,
                    TAB_TITLE,
                    self._build_tk_tab,
                    on_select=self._trigger_ui_refresh,
                    on_refresh=self._trigger_ui_refresh,
                )
            except TypeError:
                add_tab(TAB_ID, TAB_TITLE, self._build_tk_tab)
            mounted["add_tab"] = True

        format_header_badge = getattr(ui_host, "format_header_badge", None)
        if callable(format_header_badge):
            format_header_badge(self._header_badge_callback)
            mounted["format_header_badge"] = True

        add_radar_markers = getattr(ui_host, "add_radar_markers", None)
        if callable(add_radar_markers):
            add_radar_markers(self._radar_markers_callback)
            mounted["add_radar_markers"] = True

        on_radar_state_changed = getattr(ui_host, "on_radar_state_changed", None)
        if callable(on_radar_state_changed):
            on_radar_state_changed(self._on_radar_state_changed)
            mounted["on_radar_state_changed"] = True

        return mounted

    def register_tabs(self, ui_host: Any) -> dict[str, Any]:
        """Compatibility alias for hosts invoking ``register_tabs(ui_host)``."""
        return self.register_ui(ui_host)


def create_plugin(
    home: Path | str | None = None,
    *,
    engine: RasenEngine | None = None,
) -> StarPanelBridgePlugin:
    """Factory returning a configured :class:`StarPanelBridgePlugin` instance."""
    return StarPanelBridgePlugin(home=home, engine=engine)


__all__ = [
    "ACTIVE_INTENTION_STATUSES",
    "PLUGIN_DESCRIPTION",
    "PLUGIN_NAME",
    "StarPanelBridgePlugin",
    "TAB_ID",
    "TAB_TITLE",
    "THEME",
    "create_plugin",
]
