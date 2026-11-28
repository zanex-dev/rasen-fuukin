"""Tests for bidirectional Shinobu and Reiji bridges in rasen-fuukin."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
from typing import Any

from rasen_fuukin.bridges.reiji import ReijiCardBridge
from rasen_fuukin.bridges.shinobu import create_plugin
from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.core.kernel import HookBus
from rasen_fuukin.engine import RasenEngine


@dataclass
class _MockHostEvent:
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)
    episode_id: str | None = None
    ts: float | None = None


class _MockShinobuKernel:
    def __init__(self, home: Path) -> None:
        self.home = home
        self.tools: dict[str, Any] = {}
        self.sensors: dict[str, Any] = {}

    def register_tools(self, tools: list[Any]) -> None:
        for tool in tools:
            self.tools[tool.name] = tool

    def register_sensor(self, name: str, fn: Any) -> None:
        self.sensors[name] = fn


class _MockReijiAppendTurnEngine:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def append_turn(
        self,
        session_id: str,
        role: str,
        content: str,
        *,
        origin_trust: str = "user_verified",
        sanitize: bool = True,
    ) -> dict[str, Any]:
        entry = {
            "session_id": session_id,
            "role": role,
            "content": content,
            "origin_trust": origin_trust,
            "sanitize": sanitize,
        }
        self.calls.append(entry)
        return entry


class _MockReijiRecordTurnOnlyEngine:
    def __init__(self) -> None:
        self.records: list[tuple[str, str, str]] = []

    def record_turn(self, session_id: str, role: str, content: str) -> None:
        self.records.append((session_id, role, content))


class _MockReijiReadOnlyEngine:
    def list_cards(self) -> list[dict[str, Any]]:
        return []


class _MockReijiFailingWriteEngine:
    def append_turn(self, *_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("disk full")


class TestShinobuBidirectionalBridge(unittest.TestCase):
    """Verify trailing whisper injection, break-seal notifications, hook hygiene, and tool flags."""

    def _seed_whisper_intent(self, engine: RasenEngine) -> None:
        engine.commit_intention(
            TypedIntention(
                intent_id="whisper_kv_1",
                domain="research",
                title="Share KV cache latency table",
                scope="Surface KV cache latency benchmark when discussing KV throughput",
                pin=TriggerPin(
                    kind="time_window",
                    target="kv_bench",
                    predicate={"at": "2026-11-28T09:00:00Z"},
                ),
                tags=("kv", "cache", "benchmark", "latency"),
                salience=0.85,
                urgency=0.30,
            )
        )
        report = engine.idle_tick(
            now_iso="2026-11-28T10:00:00Z",
            user_state="normal",
        )
        self.assertEqual(len(report["whisper_pool"]), 1)

    def test_inject_trailing_whispers_preserves_l0_system_prefix_and_deep_copies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            plugin = create_plugin(engine=engine, load_plugins=False)
            try:
                self._seed_whisper_intent(engine)

                original_messages: list[dict[str, Any]] = [
                    {
                        "role": "system",
                        "content": "L0 immutable system prefix v1",
                        "metadata": {"layer": "L0", "tags": ["immutable"]},
                    },
                    {
                        "role": "user",
                        "content": "Let us review KV cache benchmark latency numbers",
                    },
                ]
                snapshot = copy.deepcopy(original_messages)

                updated = plugin.inject_trailing_whispers(
                    original_messages,
                    domain="research",
                    top_k=2,
                )

                # Original messages are never mutated
                self.assertEqual(original_messages, snapshot)
                # L0 system prefix is untouched and deep-copied
                self.assertEqual(len(updated), 3)
                self.assertEqual(updated[0], snapshot[0])
                self.assertIsNot(updated[0], original_messages[0])
                self.assertIsNot(updated[0]["metadata"], original_messages[0]["metadata"])
                self.assertEqual(updated[1], snapshot[1])

                # Trailing whisper block is appended at the tail
                tail = updated[-1]
                self.assertEqual(tail["role"], "user")
                self.assertEqual(tail["name"], "rasen_whisper")
                self.assertIn("[Rasen-Fuukin Subconscious Whispers]", tail["content"])
                self.assertIn("Share KV cache latency table", tail["content"])
                self.assertEqual(tail["metadata"]["kind"], "trailing_whisper")
                self.assertEqual(tail["metadata"]["intent_ids"], ["whisper_kv_1"])

                # Mutating returned messages cannot leak back into caller input
                updated[0]["metadata"]["tags"].append("mutated")
                self.assertEqual(original_messages[0]["metadata"]["tags"], ["immutable"])

                # Second call when whisper pool is consumed returns deep copy without trailing block
                updated_again = plugin.inject_trailing_whispers(
                    original_messages,
                    domain="research",
                )
                self.assertEqual(len(updated_again), 2)
                self.assertEqual(updated_again, snapshot)
                self.assertIsNot(updated_again[0], original_messages[0])
            finally:
                engine.close()

    def test_before_turn_hook_appends_trailing_whisper_without_polluting_l0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            plugin = create_plugin(engine=engine, load_plugins=False)
            try:
                self._seed_whisper_intent(engine)
                bus = HookBus()
                plugin.register_hooks(bus)

                messages = [
                    {"role": "system", "content": "Immutable L0 prompt"},
                    {"role": "user", "content": "Show me the KV cache benchmark latency"},
                ]
                snapshot = copy.deepcopy(messages)

                res = bus.emit("before_turn", {"messages": messages, "domain": "research"})
                self.assertTrue(res.ok)
                hook_out = res.results[0]
                self.assertTrue(hook_out["ok"])
                self.assertTrue(hook_out["injected"])
                self.assertEqual(len(hook_out["messages"]), 3)
                self.assertEqual(hook_out["messages"][0], snapshot[0])
                self.assertEqual(messages, snapshot)
                self.assertIn("Share KV cache latency table", hook_out["whisper_message"]["content"])
            finally:
                engine.close()

    def test_idle_tick_emits_break_seal_on_host_bus_and_invokes_callback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            callback_items: list[dict[str, Any]] = []
            bus_items: list[dict[str, Any]] = []
            plugin = create_plugin(
                engine=engine,
                load_plugins=False,
                on_break_seal=lambda item: callback_items.append(item),
            )
            try:
                engine.commit_intention(
                    TypedIntention(
                        intent_id="urgent_seal_1",
                        domain="infra",
                        title="Production TLS cert expires in 15 minutes",
                        scope="Immediately alert operator to renew production TLS certificate",
                        pin=TriggerPin(
                            kind="time_window",
                            target="tls_cert",
                            predicate={"at": "2026-11-28T09:00:00Z"},
                        ),
                        salience=0.98,
                        urgency=0.98,
                    )
                )
                bus = HookBus()
                bus.register("rasen.break_seal", lambda item: bus_items.append(item))
                plugin.register_hooks(bus)

                res = bus.emit(
                    "rasen.idle.tick",
                    {"now_iso": "2026-11-28T10:00:00Z", "user_state": "normal"},
                )
                self.assertTrue(res.ok)
                report = res.results[0]
                self.assertEqual(len(report["break_seal"]), 1)
                self.assertEqual(len(bus_items), 1)
                self.assertEqual(len(callback_items), 1)
                self.assertEqual(bus_items[0]["intent"]["intent_id"], "urgent_seal_1")
                self.assertEqual(callback_items[0]["intent"]["intent_id"], "urgent_seal_1")
                self.assertEqual(bus_items[0]["decision"]["outcome"], "break_seal")
            finally:
                engine.close()

    def test_idle_tick_whisper_only_does_not_emit_break_seal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            callback_items: list[dict[str, Any]] = []
            bus_items: list[dict[str, Any]] = []
            plugin = create_plugin(
                engine=engine,
                load_plugins=False,
                on_break_seal=lambda item: callback_items.append(item),
            )
            try:
                engine.commit_intention(
                    TypedIntention(
                        intent_id="soft_whisper_1",
                        domain="research",
                        title="Low urgency note",
                        scope="Defer to whisper pool",
                        pin=TriggerPin(
                            kind="time_window",
                            target="note",
                            predicate={"at": "2026-11-28T09:00:00Z"},
                        ),
                        salience=0.80,
                        urgency=0.25,
                    )
                )
                bus = HookBus()
                bus.register("rasen.break_seal", lambda item: bus_items.append(item))
                plugin.register_hooks(bus)

                res = bus.emit(
                    "rasen.idle.tick",
                    {"now_iso": "2026-11-28T10:00:00Z", "user_state": "normal"},
                )
                self.assertTrue(res.ok)
                self.assertEqual(len(res.results[0]["break_seal"]), 0)
                self.assertEqual(len(res.results[0]["whisper_pool"]), 1)
                self.assertEqual(bus_items, [])
                self.assertEqual(callback_items, [])
            finally:
                engine.close()

    def test_broken_callback_does_not_abort_idle_tick_or_bus_emit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            bus_items: list[dict[str, Any]] = []

            def _exploding_cb(_item: dict[str, Any]) -> None:
                raise RuntimeError("ui toast crashed")

            plugin = create_plugin(
                engine=engine,
                load_plugins=False,
                on_break_seal=_exploding_cb,
            )
            try:
                engine.commit_intention(
                    TypedIntention(
                        intent_id="urgent_seal_2",
                        domain="infra",
                        title="Critical alert",
                        scope="Urgent outage alert",
                        pin=TriggerPin(
                            kind="time_window",
                            target="outage",
                            predicate={"at": "2026-11-28T09:00:00Z"},
                        ),
                        salience=0.98,
                        urgency=0.98,
                    )
                )
                bus = HookBus()
                bus.register("rasen.break_seal", lambda item: bus_items.append(item))
                plugin.register_hooks(bus)

                res = bus.emit(
                    "rasen.idle.tick",
                    {"now_iso": "2026-11-28T10:00:00Z", "user_state": "normal"},
                )
                self.assertTrue(res.ok)
                self.assertEqual(len(res.results[0]["break_seal"]), 1)
                self.assertEqual(len(bus_items), 1)
            finally:
                engine.close()

    def test_register_hooks_no_turn_ingested_self_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            plugin = create_plugin(engine=engine, load_plugins=False)
            try:
                engine.commit_intention(
                    TypedIntention(
                        intent_id="cancel_no_loop",
                        domain="proj",
                        title="Check deployment",
                        scope="Verify deployment status",
                        pin=TriggerPin(
                            kind="time_window",
                            target="deploy",
                            predicate={"at": "2026-11-29T09:00:00Z"},
                        ),
                        cancel_cues=("deployment verified",),
                    )
                )
                # Bind directly to engine's own HookBus to verify no self-loop on rasen.turn.ingested
                shared_bus = engine.kernel.hooks
                ingest_calls = 0
                orig_ingest = engine.ingest_turn

                def _counting_ingest(*args: Any, **kwargs: Any) -> dict[str, Any]:
                    nonlocal ingest_calls
                    ingest_calls += 1
                    return orig_ingest(*args, **kwargs)

                engine.ingest_turn = _counting_ingest  # type: ignore[method-assign]

                plugin.register_hooks(shared_bus)

                # Emitting rasen.turn.ingested directly must NOT re-trigger _on_done
                ingested_res = shared_bus.emit(
                    "rasen.turn.ingested",
                    {"user_message": "deployment verified"},
                )
                self.assertTrue(ingested_res.ok)
                self.assertEqual(ingest_calls, 0)

                # Emitting done runs ingest_turn exactly once with no recursion
                done_res = shared_bus.emit(
                    "done",
                    {"user_message": "All checks green, deployment verified!"},
                )
                self.assertTrue(done_res.ok)
                self.assertEqual(ingest_calls, 1)
                self.assertEqual(done_res.results[0]["cancelled_ids"], ["cancel_no_loop"])
            finally:
                engine.close()

    def test_include_v2_defaults_false_and_exposes_seven_tools_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kernel_default = _MockShinobuKernel(home=Path(tmp) / "default_home")
            plugin_default = create_plugin(load_plugins=False)
            kernel_v2 = _MockShinobuKernel(home=Path(tmp) / "v2_home")
            plugin_v2 = create_plugin(load_plugins=False, include_v2=True)
            try:
                base_tools = plugin_default.register_tools(kernel_default)
                self.assertEqual(
                    {t.name for t in base_tools},
                    {
                        "rasen_commit_intent",
                        "rasen_whisper_surface",
                        "rasen_idle_tick",
                        "rasen_resolve_intent",
                        "rasen_pulse",
                    },
                )

                v2_tools = plugin_v2.register_tools(kernel_v2)
                self.assertEqual(
                    {t.name for t in v2_tools},
                    {
                        "rasen_commit_intent",
                        "rasen_whisper_surface",
                        "rasen_idle_tick",
                        "rasen_resolve_intent",
                        "rasen_pulse",
                        "rasen_ingest_turn",
                        "rasen_verify_audit",
                    },
                )
            finally:
                plugin_default.close()
                plugin_v2.close()

    def test_dataclass_event_unwrap_and_assistant_only_done_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp), load_plugins=False)
            try:
                self._seed_whisper_intent(engine)
                engine.commit_intention(
                    TypedIntention(
                        intent_id="cancel_guard_1",
                        domain="proj",
                        title="Verify release deployment",
                        scope="Check deployment logs",
                        pin=TriggerPin(
                            kind="time_window",
                            target="release_deploy",
                            predicate={"at": "2026-11-28T09:00:00Z"},
                        ),
                        cancel_cues=("deployment verified",),
                    )
                )

                plugin = create_plugin(engine=engine, load_plugins=False)
                extracted = plugin._extract_data(
                    _MockHostEvent(
                        kind="done",
                        payload={"text": "hello"},
                        episode_id="ep-42",
                        ts=1732790000.0,
                    ),
                    {},
                )
                self.assertEqual(extracted["text"], "hello")
                self.assertEqual(extracted["episode_id"], "ep-42")
                self.assertEqual(extracted["ts"], 1732790000.0)

                bus = HookBus()
                plugin.register_hooks(bus)

                # before_turn unwraps dataclass Event payload
                before_res = bus.emit(
                    "before_turn",
                    _MockHostEvent(
                        kind="before_turn",
                        payload={"user_message": "Let us inspect KV cache latency benchmark"},
                        episode_id="ep-42",
                        ts=1732790001.0,
                    ),
                )
                self.assertTrue(before_res.ok)
                self.assertTrue(before_res.results[0]["injected"])

                # Record ingest_turn calls to verify trust and auto_compile separation
                recorded_calls: list[dict[str, Any]] = []
                original_ingest = engine.ingest_turn

                def _recording_ingest(turn_text: str, **kwargs: Any) -> dict[str, Any]:
                    recorded_calls.append({"turn_text": turn_text, "kwargs": dict(kwargs)})
                    return original_ingest(turn_text, **kwargs)

                engine.ingest_turn = _recording_ingest  # type: ignore[method-assign]

                # Assistant-only dataclass Event must downgrade origin_trust and disable auto_compile
                assistant_done = bus.emit(
                    "done",
                    _MockHostEvent(
                        kind="done",
                        payload={"text": "明天记得提醒我发布热修复版本。"},
                        episode_id="ep-42",
                        ts=1732790002.0,
                    ),
                )
                self.assertTrue(assistant_done.ok)
                self.assertEqual(len(recorded_calls), 1)
                self.assertEqual(recorded_calls[0]["kwargs"].get("origin_trust"), "assistant")
                self.assertIs(recorded_calls[0]["kwargs"].get("auto_compile"), False)
                self.assertEqual(assistant_done.results[0]["origin_trust"], "assistant")
                self.assertIs(assistant_done.results[0]["auto_compile"], False)
                self.assertEqual(assistant_done.results[0]["compiler_mode"], "disabled")
                self.assertEqual(assistant_done.results[0]["compiled_count"], 0)

                # User-bearing dataclass Event splits user and assistant into separate ingest_turn calls
                user_done = bus.emit(
                    "done",
                    _MockHostEvent(
                        kind="done",
                        payload={
                            "user_message": "All checks green, deployment verified!",
                            "reply": "Great, marking done.",
                        },
                        episode_id="ep-42",
                        ts=1732790003.0,
                    ),
                )
                self.assertTrue(user_done.ok)
                self.assertEqual(len(recorded_calls), 3)
                self.assertEqual(
                    recorded_calls[1]["turn_text"],
                    "All checks green, deployment verified!",
                )
                self.assertEqual(recorded_calls[1]["kwargs"].get("origin_trust"), "user_verified")
                self.assertIs(recorded_calls[1]["kwargs"].get("auto_compile"), True)
                self.assertEqual(recorded_calls[2]["turn_text"], "Great, marking done.")
                self.assertEqual(recorded_calls[2]["kwargs"].get("origin_trust"), "assistant")
                self.assertIs(recorded_calls[2]["kwargs"].get("auto_compile"), False)
                self.assertEqual(user_done.results[0]["origin_trust"], "user_verified")
                self.assertIs(user_done.results[0]["auto_compile"], True)
                self.assertEqual(user_done.results[0]["cancelled_ids"], ["cancel_guard_1"])
            finally:
                engine.close()

    def test_register_sensors_throttles_and_emits_break_seal_bubble(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kernel = _MockShinobuKernel(home=Path(tmp) / "kernel_home")
            engine = RasenEngine(home=Path(tmp) / "engine_home", load_plugins=False)
            try:
                tick_calls: list[dict[str, Any]] = []
                tick_reports: list[dict[str, Any]] = [
                    {
                        "break_seal": [
                            {
                                "intent_id": "urgent_1",
                                "title": "Server certificate expires soon",
                                "message": "Renew TLS cert before midnight",
                            }
                        ]
                    },
                    {"break_seal": []},
                    {
                        "break_seal": [
                            {
                                "intent_id": "urgent_2",
                                "title": "Rotate API token",
                            }
                        ]
                    },
                ]

                def _stub_idle_tick(**kwargs: Any) -> dict[str, Any]:
                    tick_calls.append(dict(kwargs))
                    return tick_reports.pop(0) if tick_reports else {"break_seal": []}

                engine.idle_tick = _stub_idle_tick  # type: ignore[method-assign]

                captured_callbacks: list[dict[str, Any]] = []
                plugin = create_plugin(
                    engine=engine,
                    load_plugins=False,
                    on_break_seal=captured_callbacks.append,
                    sensor_interval_sec=30.0,
                )
                self.assertEqual(
                    plugin.superseded_builtin_tools,
                    ("schedule_reminder", "list_reminders"),
                )
                sensor_map = plugin.register_sensors(kernel)
                self.assertIsInstance(sensor_map, dict)
                self.assertIn("rasen_fuukin", sensor_map)
                sensor_fn = sensor_map["rasen_fuukin"]
                self.assertIn("rasen_fuukin", kernel.sensors)
                self.assertIs(kernel.sensors["rasen_fuukin"], sensor_fn)

                fake_core = types.ModuleType("shinobu_core")
                fake_protocol = types.ModuleType("shinobu_core.protocol")
                fake_protocol_events = types.ModuleType("shinobu_core.protocol.events")
                fake_protocol_events.Event = _MockHostEvent  # type: ignore[attr-defined]
                fake_runtime = types.ModuleType("shinobu_core.runtime")
                fake_runtime_events = types.ModuleType("shinobu_core.runtime.events")
                fake_runtime_events.Event = _MockHostEvent  # type: ignore[attr-defined]

                # Verify nested break-seal text formatting priority
                self.assertEqual(
                    plugin._format_break_seal_text(
                        [
                            {
                                "intent": {"intent_id": "nested_1", "title": "Intent Title"},
                                "briefing": {
                                    "delta_summary": "Delta update ready",
                                    "summary": "Briefing summary",
                                },
                            }
                        ]
                    ),
                    "Delta update ready",
                )
                self.assertEqual(
                    plugin._format_break_seal_text(
                        [
                            {
                                "intent": {"intent_id": "nested_2", "title": "Intent Title"},
                                "briefing": {"summary": "Briefing summary"},
                            }
                        ]
                    ),
                    "Briefing summary",
                )
                self.assertEqual(
                    plugin._format_break_seal_text(
                        [
                            {
                                "intent": {"intent_id": "nested_3", "title": "Intent Title"},
                                "briefing": {},
                            }
                        ]
                    ),
                    "Intent Title",
                )

                with patch("rasen_fuukin.bridges.shinobu.time.monotonic", side_effect=[100.0, 110.0, 131.0, 165.0]):
                    with patch.dict(
                        sys.modules,
                        {
                            "shinobu_core": None,
                            "shinobu_core.protocol": None,
                            "shinobu_core.protocol.events": None,
                            "shinobu_core.runtime": None,
                            "shinobu_core.runtime.events": None,
                        },
                    ):
                        first_event = sensor_fn()
                        self.assertIsInstance(first_event, list)
                        self.assertEqual(len(first_event), 1)
                        self.assertIsInstance(first_event[0], dict)
                        self.assertEqual(first_event[0]["kind"], "bubble")
                        self.assertEqual(first_event[0]["payload"]["source"], "rasen_fuukin")
                        self.assertEqual(first_event[0]["payload"]["text"], "Renew TLS cert before midnight")
                        self.assertEqual(len(first_event[0]["payload"]["items"]), 1)
                        self.assertEqual(len(tick_calls), 1)
                        self.assertEqual(tick_calls[0], {"user_state": "auto", "sync_cards": True})
                        self.assertEqual(len(captured_callbacks), 1)

                        # Within 30s interval -> throttled silently
                        second_event = sensor_fn()
                        self.assertIsNone(second_event)
                        self.assertEqual(len(tick_calls), 1)

                        # Past 30s interval with empty break_seal -> calls idle_tick and stays silent
                        third_event = sensor_fn()
                        self.assertIsNone(third_event)
                        self.assertEqual(len(tick_calls), 2)

                    # When shinobu_core.protocol.events.Event is importable, returns Event instance
                    with patch.dict(
                        sys.modules,
                        {
                            "shinobu_core": fake_core,
                            "shinobu_core.protocol": fake_protocol,
                            "shinobu_core.protocol.events": fake_protocol_events,
                            "shinobu_core.runtime": fake_runtime,
                            "shinobu_core.runtime.events": fake_runtime_events,
                        },
                    ):
                        fourth_event = sensor_fn()
                        self.assertIsInstance(fourth_event, _MockHostEvent)
                        self.assertEqual(fourth_event.kind, "bubble")
                        self.assertEqual(fourth_event.payload["source"], "rasen_fuukin")
                        self.assertEqual(fourth_event.payload["text"], "Rotate API token")
                        self.assertEqual(len(tick_calls), 3)
            finally:
                engine.close()

    def test_get_engine_prefer_global_home_and_sibling_reiji_db(self) -> None:
        import os

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("RASEN_FUUKIN_HOME", None)
            os.environ.pop("SHINOBU_ISOLATED_PLUGIN_HOMES", None)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)

                # 1) prefer_global_home=True skips kernel.home/rasen_fuukin
                kernel_global = _MockShinobuKernel(home=root / "k_global")
                plugin_global = create_plugin(load_plugins=False, prefer_global_home=True)
                with patch("rasen_fuukin.bridges.shinobu.RasenEngine") as mock_engine_cls:
                    plugin_global.get_engine(kernel_global)
                    mock_engine_cls.assert_called_once()
                    self.assertIsNone(mock_engine_cls.call_args.kwargs["home"])
                    self.assertIsNone(mock_engine_cls.call_args.kwargs["card_bridge"])

                # 2) Sibling reiji_maigo.db <= 4096 bytes stays on default global bridge (None)
                kernel_small = _MockShinobuKernel(home=root / "k_small")
                small_db = kernel_small.home / "reiji_maigo" / "reiji_maigo.db"
                small_db.parent.mkdir(parents=True, exist_ok=True)
                small_db.write_bytes(b"0" * 4096)
                plugin_small = create_plugin(load_plugins=False)
                with patch("rasen_fuukin.bridges.shinobu.RasenEngine") as mock_engine_cls:
                    plugin_small.get_engine(kernel_small)
                    mock_engine_cls.assert_called_once()
                    self.assertEqual(
                        mock_engine_cls.call_args.kwargs["home"],
                        kernel_small.home / "rasen_fuukin",
                    )
                    self.assertIsNone(mock_engine_cls.call_args.kwargs["card_bridge"])

                # 3) Sibling reiji_maigo.db > 4096 bytes binds sibling ReijiCardBridge
                kernel_large = _MockShinobuKernel(home=root / "k_large")
                large_db = kernel_large.home / "reiji_maigo" / "reiji_maigo.db"
                large_db.parent.mkdir(parents=True, exist_ok=True)
                large_db.write_bytes(b"1" * 4097)
                plugin_large = create_plugin(load_plugins=False)
                with patch("rasen_fuukin.bridges.shinobu.RasenEngine") as mock_engine_cls:
                    plugin_large.get_engine(kernel_large)
                    mock_engine_cls.assert_called_once()
                    self.assertEqual(
                        mock_engine_cls.call_args.kwargs["home"],
                        kernel_large.home / "rasen_fuukin",
                    )
                    bridge = mock_engine_cls.call_args.kwargs["card_bridge"]
                    self.assertIsInstance(bridge, ReijiCardBridge)

                # 4) Production ~/.shinobu defaults to global ~/.rasen_fuukin (home=None)
                prod_home = (Path.home() / ".shinobu").resolve()
                kernel_prod = _MockShinobuKernel(home=prod_home)
                plugin_prod = create_plugin(load_plugins=False)
                with patch.dict(
                    os.environ,
                    {"RASEN_FUUKIN_HOME": "", "SHINOBU_ISOLATED_PLUGIN_HOMES": ""},
                    clear=False,
                ):
                    with patch("rasen_fuukin.bridges.shinobu.RasenEngine") as mock_engine_cls:
                        plugin_prod.get_engine(kernel_prod)
                        mock_engine_cls.assert_called_once()
                        self.assertIsNone(mock_engine_cls.call_args.kwargs["home"])
                        self.assertIsNone(mock_engine_cls.call_args.kwargs["card_bridge"])

                # 5) SHINOBU_ISOLATED_PLUGIN_HOMES=1 forces isolated dir even under ~/.shinobu
                plugin_prod_isolated = create_plugin(load_plugins=False)
                with patch.dict(
                    os.environ,
                    {"RASEN_FUUKIN_HOME": "", "SHINOBU_ISOLATED_PLUGIN_HOMES": "1"},
                    clear=False,
                ):
                    with patch("rasen_fuukin.bridges.shinobu.RasenEngine") as mock_engine_cls:
                        plugin_prod_isolated.get_engine(kernel_prod)
                        mock_engine_cls.assert_called_once()
                        self.assertEqual(
                            mock_engine_cls.call_args.kwargs["home"],
                            prod_home / "rasen_fuukin",
                        )

            # 6) Temporary directory kernel.home remains isolated under kernel.home/rasen_fuukin
            kernel_tmp = _MockShinobuKernel(home=root / "k_isolated_tmp")
            plugin_tmp = create_plugin(load_plugins=False)
            with patch.dict(
                os.environ,
                {"RASEN_FUUKIN_HOME": "", "SHINOBU_ISOLATED_PLUGIN_HOMES": ""},
                clear=False,
            ):
                with patch("rasen_fuukin.bridges.shinobu.RasenEngine") as mock_engine_cls:
                    plugin_tmp.get_engine(kernel_tmp)
                    mock_engine_cls.assert_called_once()
                    self.assertEqual(
                        mock_engine_cls.call_args.kwargs["home"],
                        kernel_tmp.home / "rasen_fuukin",
                    )

    def test_done_splits_user_and_assistant_without_compiling_assistant_reply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            plugin = create_plugin(engine=engine, load_plugins=False)
            try:
                calls: list[tuple[str, str, bool]] = []
                orig_ingest = engine.ingest_turn

                def _spy_ingest(
                    text: str,
                    *,
                    now_iso: str | None = None,
                    origin_trust: str = "user_verified",
                    auto_compile: bool = True,
                    **kwargs: Any,
                ) -> dict[str, Any]:
                    calls.append((text, origin_trust, auto_compile))
                    return orig_ingest(
                        text,
                        now_iso=now_iso,
                        origin_trust=origin_trust,
                        auto_compile=auto_compile,
                        **kwargs,
                    )

                engine.ingest_turn = _spy_ingest  # type: ignore[method-assign]
                bus = engine.kernel.hooks
                plugin.register_hooks(bus)

                before_count = engine.status().get("active_intentions", 0)
                res = bus.emit(
                    "done",
                    {
                        "user_message": "好的知道了，谢谢",
                        "assistant_message": "没问题！明天下午三点我一定提醒你去开项目评审会。",
                    },
                )
                self.assertTrue(res.ok)
                self.assertEqual(len(calls), 2)
                self.assertEqual(calls[0], ("好的知道了，谢谢", "user_verified", True))
                self.assertEqual(
                    calls[1],
                    ("没问题！明天下午三点我一定提醒你去开项目评审会。", "assistant", False),
                )
                # Ensure assistant phrasing was never passed under user_verified or compiled
                self.assertNotIn("提醒你去开项目评审会", calls[0][0])
                self.assertEqual(engine.status().get("active_intentions", 0), before_count)

                calls.clear()
                res_turns = bus.emit(
                    "done",
                    {
                        "turns": [
                            {"role": "user", "content": "先喝口水"},
                            {"role": "assistant", "content": "记得晚上十点前提交周报"},
                        ]
                    },
                )
                self.assertTrue(res_turns.ok)
                self.assertEqual(len(calls), 2)
                self.assertEqual(calls[0], ("先喝口水", "user_verified", True))
                self.assertEqual(calls[1], ("记得晚上十点前提交周报", "assistant", False))
            finally:
                plugin.close()
                engine.close()

    def test_done_async_ingest_drains_on_close(self) -> None:
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            plugin_default_async = create_plugin(home=Path(tmp) / "p_async", load_plugins=False)
            self.assertTrue(plugin_default_async._async_ingest)
            plugin_default_async.close()

            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            plugin_sync = create_plugin(engine=engine, load_plugins=False)
            self.assertFalse(plugin_sync._async_ingest)
            plugin_sync.close()

            plugin = create_plugin(engine=engine, load_plugins=False, async_ingest=True)
            try:
                engine.commit_intention(
                    TypedIntention(
                        intent_id="cancel_async_1",
                        domain="proj",
                        title="Check async deployment",
                        scope="Verify async drain on close",
                        pin=TriggerPin(
                            kind="time_window",
                            target="async_deploy",
                            predicate={"at": "2026-11-29T09:00:00Z"},
                        ),
                        cancel_cues=("async deployment verified",),
                    )
                )
                started = threading.Event()
                release = threading.Event()
                recorded: list[tuple[str, str, bool]] = []
                orig_ingest = engine.ingest_turn

                def _gated_ingest(
                    text: str,
                    *,
                    now_iso: str | None = None,
                    origin_trust: str = "user_verified",
                    auto_compile: bool = True,
                    **kwargs: Any,
                ) -> dict[str, Any]:
                    started.set()
                    release.wait(timeout=3.0)
                    recorded.append((text, origin_trust, auto_compile))
                    return orig_ingest(
                        text,
                        now_iso=now_iso,
                        origin_trust=origin_trust,
                        auto_compile=auto_compile,
                        **kwargs,
                    )

                engine.ingest_turn = _gated_ingest  # type: ignore[method-assign]
                bus = engine.kernel.hooks
                plugin.register_hooks(bus)

                res = bus.emit(
                    "done",
                    {
                        "user_message": "All done, async deployment verified!",
                        "assistant_message": "收到，已完成校验。",
                    },
                )
                self.assertTrue(res.ok)
                self.assertTrue(res.results[0]["queued"])
                self.assertTrue(res.results[0]["async_ingest"])
                # Worker picked up the task without blocking caller
                self.assertTrue(started.wait(timeout=2.0))
                self.assertEqual(recorded, [])

                release.set()
                plugin.close()

                self.assertEqual(len(recorded), 2)
                self.assertEqual(recorded[0][1:], ("user_verified", True))
                self.assertEqual(recorded[1][1:], ("assistant", False))
                fetched = engine.cylinder.get("cancel_async_1")
                self.assertIsNotNone(fetched)
                self.assertEqual(getattr(fetched, "status", None), "self_cancelled")
            finally:
                release.set()
                plugin.close()
                engine.close()

    def test_schedule_created_and_memory_search_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            plugin = create_plugin(engine=engine, load_plugins=False)
            try:
                bus = engine.kernel.hooks
                plugin.register_hooks(bus)

                sched_res = bus.emit(
                    "schedule_created",
                    {
                        "id": "lunch_42",
                        "title": "吃午饭提醒",
                        "description": "十二点半去吃午饭并散步",
                        "at": "2026-11-29T12:30:00Z",
                    },
                )
                self.assertTrue(sched_res.ok)
                payload = sched_res.results[0]
                self.assertTrue(payload["committed"])
                self.assertEqual(payload["domain"], "life")
                intent_id = payload["intent_id"]

                stored = engine.cylinder.get(intent_id)
                self.assertIsNotNone(stored)
                self.assertEqual(stored.domain, "life")
                self.assertEqual(stored.pin.kind, "time_window")
                self.assertEqual(stored.pin.predicate.get("at"), "2026-11-29T12:30:00Z")

                search_res = bus.emit("memory_search", {"query": "午饭", "limit": 5})
                self.assertTrue(search_res.ok)
                hits = search_res.results[0]
                self.assertIsInstance(hits, list)
                self.assertTrue(
                    any(
                        h == {
                            "source": "intention",
                            "id": intent_id,
                            "content": "吃午饭提醒: 十二点半去吃午饭并散步",
                        }
                        for h in hits
                    )
                )
            finally:
                plugin.close()
                engine.close()

    def test_schedule_created_host_label_and_nested_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(home=Path(tmp) / "rasen", load_plugins=False)
            plugin = create_plugin(engine=engine, load_plugins=False)
            try:
                bus = engine.kernel.hooks
                plugin.register_hooks(bus)

                sched_res = bus.emit(
                    "schedule_created",
                    {
                        "id": 42,
                        "trigger_at": "2026-12-01T08:00:00Z",
                        "label": "评审会",
                        "payload": {"message": "带材料"},
                    },
                )
                self.assertTrue(sched_res.ok)
                payload = sched_res.results[0]
                self.assertTrue(payload["committed"])
                self.assertEqual(payload["intent_id"], "sched_42")
                self.assertEqual(payload["domain"], "life")

                stored = engine.cylinder.get("sched_42")
                self.assertIsNotNone(stored)
                self.assertEqual(stored.title, "评审会")
                self.assertEqual(stored.scope, "带材料")
                self.assertEqual(stored.pin.predicate.get("at"), "2026-12-01T08:00:00Z")

                search_res = bus.emit("memory_search", {"query": "评审会", "limit": 5})
                self.assertTrue(search_res.ok)
                hits = search_res.results[0]
                self.assertTrue(
                    any(
                        h == {
                            "source": "intention",
                            "id": "sched_42",
                            "content": "评审会: 带材料",
                        }
                        for h in hits
                    )
                )
            finally:
                plugin.close()
                engine.close()

    def test_close_skips_engine_close_when_worker_not_drained(self) -> None:
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            plugin = create_plugin(home=Path(tmp) / "rasen", load_plugins=False)
            engine = plugin.get_engine()
            release = threading.Event()
            started = threading.Event()

            def _blocked_worker() -> None:
                started.set()
                release.wait(timeout=5.0)

            worker = threading.Thread(target=_blocked_worker, daemon=True)
            worker.start()
            self.assertTrue(started.wait(timeout=2.0))
            plugin._ingest_thread = worker

            try:
                plugin.close(timeout=0.05)
                self.assertIs(plugin._engine, engine)
            finally:
                release.set()
                worker.join(timeout=2.0)
                plugin.close(timeout=2.0)
                self.assertIsNone(plugin._engine)

    def test_register_hooks_lazy_engine_isolation_before_register_tools(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_home = tmp_path / "fake_user_home"
            fake_home.mkdir(parents=True, exist_ok=True)
            isolated_home = tmp_path / "shinobu_isolated"
            isolated_home.mkdir(parents=True, exist_ok=True)
            isolated_home_direct = tmp_path / "shinobu_direct_kernel"
            isolated_home_direct.mkdir(parents=True, exist_ok=True)

            clean_env = dict(os.environ)
            clean_env.pop("RASEN_FUUKIN_HOME", None)

            with (
                patch.object(Path, "home", return_value=fake_home),
                patch.dict(os.environ, clean_env, clear=True),
            ):
                bus = HookBus()
                kernel_tmp = _MockShinobuKernel(home=isolated_home)
                plugin = create_plugin(load_plugins=False, async_ingest=False)
                bus_direct = HookBus()
                kernel_direct = _MockShinobuKernel(home=isolated_home_direct)
                plugin_direct = create_plugin(load_plugins=False, async_ingest=False)
                try:
                    plugin.register_hooks(bus)
                    self.assertIsNone(plugin._engine)
                    self.assertFalse((fake_home / ".rasen_fuukin").exists())

                    plugin.register_tools(kernel_tmp)
                    done_res = bus.emit(
                        "done",
                        {
                            "user_message": "下次发布前提醒我检查回滚脚本",
                            "async_ingest": False,
                        },
                    )
                    self.assertTrue(done_res.ok)
                    self.assertIsNotNone(plugin._engine)
                    self.assertTrue(
                        plugin._engine.home.resolve().is_relative_to(isolated_home.resolve())
                    )
                    self.assertFalse((fake_home / ".rasen_fuukin").exists())

                    plugin_direct.register_hooks(bus_direct, kernel=kernel_direct)
                    self.assertIsNone(plugin_direct._engine)
                    start_res = bus_direct.emit("rasen.session.start", {})
                    self.assertTrue(start_res.ok)
                    self.assertIsNotNone(plugin_direct._engine)
                    self.assertTrue(
                        plugin_direct._engine.home.resolve().is_relative_to(
                            isolated_home_direct.resolve()
                        )
                    )
                    self.assertFalse((fake_home / ".rasen_fuukin").exists())
                finally:
                    plugin.close()
                    plugin_direct.close()

    def test_memory_search_filters_enacted_and_self_cancelled_intentions(self) -> None:
        class _StubSearchEngine:
            def __init__(self, items: list[Any]) -> None:
                self._items = items

            def list_intentions(self) -> list[Any]:
                return list(self._items)

        items = [
            types.SimpleNamespace(
                intent_id="int_active_1",
                title="发版前检查回滚脚本",
                scope="确认回滚脚本与告警阈值",
                domain="work",
                status="active",
                pin=types.SimpleNamespace(target="release"),
            ),
            types.SimpleNamespace(
                intent_id="int_enacted_1",
                title="发版前检查回滚脚本（已执行）",
                scope="已兑现的回滚脚本检查",
                domain="work",
                status="enacted",
                pin=types.SimpleNamespace(target="release"),
            ),
            types.SimpleNamespace(
                intent_id="int_self_cancelled_1",
                title="发版前检查回滚脚本（已自消解）",
                scope="用户自发完成的回滚脚本检查",
                domain="work",
                status="self_cancelled",
                pin=types.SimpleNamespace(target="release"),
            ),
        ]
        stub_engine = _StubSearchEngine(items)
        plugin = create_plugin(engine=stub_engine, load_plugins=False)
        bus = HookBus()
        try:
            plugin.register_hooks(bus)
            search_res = bus.emit("memory_search", {"query": "回滚脚本", "limit": 10})
            self.assertTrue(search_res.ok)
            hits = search_res.results[0]
            self.assertEqual(
                hits,
                [
                    {
                        "source": "intention",
                        "id": "int_active_1",
                        "content": "发版前检查回滚脚本: 确认回滚脚本与告警阈值",
                    }
                ],
            )
        finally:
            plugin.close()

    def test_isolated_engine_reiji_bridge_no_escape_and_windows_cleanup(self) -> None:
        import os
        import sqlite3

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            global_reiji = (Path.home() / ".reiji_maigo").resolve()

            # 1) Isolated home without sibling reiji_maigo must not escape to global ~/.reiji_maigo
            with patch.dict(os.environ, {"REIJI_MAIGO_HOME": ""}, clear=False):
                engine_isolated = RasenEngine(
                    home=root / "only_rasen" / "rasen_fuukin",
                    load_plugins=True,
                    disable_plugins=False,
                )
                try:
                    bridge = engine_isolated.card_bridge
                    if bridge is not None:
                        bridge_home = getattr(bridge, "home", None)
                        if bridge_home is not None:
                            self.assertNotEqual(Path(bridge_home).resolve(), global_reiji)
                finally:
                    engine_isolated.close()

            # 2) Isolated home with sibling reiji_maigo uses sibling bridge and closes cleanly on Windows
            sibling_reiji_dir = root / "pair" / "reiji_maigo"
            sibling_reiji_dir.mkdir(parents=True, exist_ok=True)
            has_reiji_pkg = False
            try:
                from reiji_maigo import ReijiEngine  # type: ignore[import-not-found]

                seed_reiji = ReijiEngine(home=sibling_reiji_dir)
                seed_reiji.close()
                has_reiji_pkg = True
            except Exception:
                sibling_db = sibling_reiji_dir / "reiji_maigo.db"
                conn = sqlite3.connect(str(sibling_db))
                try:
                    conn.execute(
                        "CREATE TABLE IF NOT EXISTS cards ("
                        "card_id TEXT PRIMARY KEY, title TEXT, summary TEXT, updated_at TEXT)"
                    )
                    conn.commit()
                finally:
                    conn.close()

            with patch.dict(os.environ, {"REIJI_MAIGO_HOME": ""}, clear=False):
                engine_pair = RasenEngine(
                    home=root / "pair" / "rasen_fuukin",
                    load_plugins=True,
                    disable_plugins=False,
                )
                try:
                    bridge = engine_pair.card_bridge
                    if has_reiji_pkg:
                        self.assertIsNotNone(bridge)
                    if bridge is not None:
                        bridge_home = getattr(bridge, "home", None)
                        if bridge_home is not None:
                            self.assertEqual(
                                Path(bridge_home).resolve(),
                                sibling_reiji_dir.resolve(),
                            )
                    report = engine_pair.idle_tick(sync_cards=True)
                    self.assertIsInstance(report, dict)
                finally:
                    engine_pair.close()


class TestReijiBidirectionalBridge(unittest.TestCase):
    """Verify ReijiCardBridge.record_intention_resolved write-back and graceful degradation."""

    def test_record_intention_resolved_uses_append_turn_with_expected_contract(self) -> None:
        mock_engine = _MockReijiAppendTurnEngine()
        bridge = ReijiCardBridge(engine=mock_engine)

        ok = bridge.record_intention_resolved(
            {
                "intent_id": "int_reiji_1",
                "domain": "proj",
                "title": "Publish v0.5.0 release notes",
                "status": "enacted",
                "evidence_note": "Release notes merged in commit abc1234.",
                "source_card_id": "card_42",
            },
            now_iso="2026-11-28T20:00:00Z",
        )
        self.assertTrue(ok)
        self.assertEqual(len(mock_engine.calls), 1)
        call = mock_engine.calls[0]
        self.assertEqual(call["session_id"], "rasen:resolved")
        self.assertEqual(call["role"], "assistant")
        self.assertEqual(call["origin_trust"], "assistant")
        self.assertTrue(call["sanitize"])
        self.assertIn("int_reiji_1", call["content"])
        self.assertIn("enacted", call["content"])
        self.assertIn("Publish v0.5.0 release notes", call["content"])
        self.assertIn("Release notes merged in commit abc1234.", call["content"])
        self.assertIn("2026-11-28T20:00:00Z", call["content"])

    def test_record_intention_resolved_accepts_typed_intention_and_falls_back_to_record_turn(
        self,
    ) -> None:
        mock_engine = _MockReijiRecordTurnOnlyEngine()
        bridge = ReijiCardBridge(engine=mock_engine)
        intent = TypedIntention(
            intent_id="int_reiji_2",
            domain="research",
            title="Archive ablation table",
            scope="Save final ablation table",
            pin=TriggerPin(
                kind="time_window",
                target="ablation",
                predicate={"at": "2026-11-28T09:00:00Z"},
            ),
            status="enacted",
            evidence_note="Archived to docs/ablation.md",
        )

        ok = bridge.record_intention_resolved(intent, now_iso="2026-11-28T20:05:00Z")  # type: ignore[arg-type]
        self.assertTrue(ok)
        self.assertEqual(len(mock_engine.records), 1)
        session_id, role, content = mock_engine.records[0]
        self.assertEqual(session_id, "rasen:resolved")
        self.assertEqual(role, "assistant")
        self.assertIn("int_reiji_2", content)
        self.assertIn("Archive ablation table", content)
        self.assertIn("Archived to docs/ablation.md", content)

    def test_record_intention_resolved_degrades_gracefully_without_raising(self) -> None:
        ro_bridge = ReijiCardBridge(engine=_MockReijiReadOnlyEngine())
        self.assertFalse(
            ro_bridge.record_intention_resolved(
                {"intent_id": "int_ro", "title": "Read only", "status": "enacted"}
            )
        )

        failing_bridge = ReijiCardBridge(engine=_MockReijiFailingWriteEngine())
        self.assertFalse(
            failing_bridge.record_intention_resolved(
                {"intent_id": "int_fail", "title": "Fail write", "status": "enacted"}
            )
        )

        mock_engine = _MockReijiAppendTurnEngine()
        empty_bridge = ReijiCardBridge(engine=mock_engine)
        self.assertFalse(empty_bridge.record_intention_resolved({}))
        self.assertEqual(len(mock_engine.calls), 0)

    def test_record_intention_resolved_with_real_reiji_engine_if_installed(self) -> None:
        engine_cls: Any = None
        for mod_name, cls_name in (
            ("reiji_maigo.engine", "ReijiMemoryEngine"),
            ("reiji_maigo", "ReijiMemoryEngine"),
            ("reiji_maigo", "ReijiEngine"),
        ):
            try:
                mod = __import__(mod_name, fromlist=[cls_name])
                engine_cls = getattr(mod, cls_name, None)
                if engine_cls is not None:
                    break
            except ImportError:
                continue
        if engine_cls is None:
            self.skipTest("reiji_maigo not installed in current Python environment")

        with tempfile.TemporaryDirectory() as tmp:
            reiji_engine = engine_cls(home=Path(tmp) / "reiji_home")
            try:
                bridge = ReijiCardBridge(engine=reiji_engine)
                ok = bridge.record_intention_resolved(
                    {
                        "intent_id": "int_real_reiji_1",
                        "domain": "proj",
                        "title": "Verify real Reiji write-back",
                        "status": "enacted",
                        "evidence_note": "Persisted into real Reiji SQLite turn log.",
                    },
                    now_iso="2026-11-28T20:10:00Z",
                )
                self.assertTrue(ok)
            finally:
                if hasattr(reiji_engine, "close") and callable(reiji_engine.close):
                    reiji_engine.close()


class TestShinobuPluginEngineLockAndClose(unittest.TestCase):
    """Verify RLock-guarded lazy engine initialization and closed-plugin non-resurrection."""

    def test_concurrent_get_engine_initializes_single_instance(self) -> None:
        import threading
        import time

        with tempfile.TemporaryDirectory() as tmp:
            plugin = create_plugin(home=Path(tmp) / "rasen_concurrent", load_plugins=False)
            created: list[Any] = []
            barrier = threading.Barrier(4)
            results: list[Any] = []
            errors: list[BaseException] = []

            class _SlowDummyEngine:
                def __init__(self, **_kwargs: Any) -> None:
                    time.sleep(0.03)
                    self.closed = False
                    created.append(self)

                def close(self) -> None:
                    self.closed = True

            def _worker() -> None:
                try:
                    barrier.wait(timeout=3.0)
                    results.append(plugin.get_engine())
                except BaseException as exc:  # pragma: no cover - assertion target
                    errors.append(exc)

            try:
                with patch("rasen_fuukin.bridges.shinobu.RasenEngine", _SlowDummyEngine):
                    threads = [threading.Thread(target=_worker) for _ in range(4)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join(timeout=5.0)
                self.assertEqual(errors, [])
                self.assertEqual(len(created), 1)
                self.assertEqual(len(results), 4)
                self.assertTrue(all(item is created[0] for item in results))
            finally:
                plugin.close()
                if created:
                    self.assertTrue(created[0].closed)

    def test_close_prevents_resurrecting_engine_from_late_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Closing before any lazy init blocks subsequent get_engine() without constructing RasenEngine
            plugin_unused = create_plugin(home=Path(tmp) / "unused", load_plugins=False)
            plugin_unused.close()
            with patch("rasen_fuukin.bridges.shinobu.RasenEngine") as mock_engine_cls:
                with self.assertRaisesRegex(RuntimeError, "closed"):
                    plugin_unused.get_engine()
                mock_engine_cls.assert_not_called()
            self.assertIsNone(plugin_unused._engine)

            # 2) Closing after lazy init shuts down engine and prevents resurrection on late hooks
            plugin_used = create_plugin(home=Path(tmp) / "used", load_plugins=False, async_ingest=False)
            engine = plugin_used.get_engine()
            self.assertIsNotNone(engine)
            plugin_used.close()
            self.assertIsNone(plugin_used._engine)
            with patch("rasen_fuukin.bridges.shinobu.RasenEngine") as mock_engine_cls:
                with self.assertRaisesRegex(RuntimeError, "closed"):
                    plugin_used.get_engine()
                mock_engine_cls.assert_not_called()
            self.assertIsNone(plugin_used._engine)


if __name__ == "__main__":
    unittest.main()
