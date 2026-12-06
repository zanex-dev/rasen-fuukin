"""Headless unit tests for the Rasen-Fuukin desktop star-panel UI bridge."""

from __future__ import annotations

import ast
import argparse
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any, Callable
import unittest
from unittest.mock import Mock, patch

from rasen_fuukin.bridges import star_panel
from rasen_fuukin.bridges.star_panel import (
    PLUGIN_NAME,
    StarPanelBridgePlugin,
    TAB_ID,
    TAB_TITLE,
    THEME,
    create_plugin,
)
from rasen_fuukin.core.contracts import TriggerPin, TypedIntention, WhisperThought
from rasen_fuukin.core.kernel import HookBus, RasenKernel
from rasen_fuukin.daemon.runner import SingleInstanceLock
from rasen_fuukin.engine import RasenEngine

BRIDGE_FILE = Path(star_panel.__file__).resolve()


class _FullMockUiHost:
    """Headless duck-typed star-panel host recording all registered slots."""

    def __init__(self) -> None:
        self.tabs: list[dict[str, Any]] = []
        self.badge_callbacks: list[Callable[..., Any]] = []
        self.radar_marker_callbacks: list[Callable[..., Any]] = []
        self.radar_state_callbacks: list[Callable[..., Any]] = []

    def add_tab(
        self,
        tab_id: str,
        title: str,
        build_tab: Callable[[Any], Any],
        *,
        on_select: Callable[..., Any] | None = None,
        on_refresh: Callable[..., Any] | None = None,
    ) -> None:
        self.tabs.append(
            {
                "tab_id": tab_id,
                "title": title,
                "build_tab": build_tab,
                "on_select": on_select,
                "on_refresh": on_refresh,
            }
        )

    def format_header_badge(self, fn: Callable[..., Any]) -> None:
        self.badge_callbacks.append(fn)

    def add_radar_markers(self, fn: Callable[..., Any]) -> None:
        self.radar_marker_callbacks.append(fn)

    def on_radar_state_changed(self, fn: Callable[..., Any]) -> None:
        self.radar_state_callbacks.append(fn)


class _MinimalThreeArgHost:
    """Legacy host whose add_tab accepts only 3 positional parameters."""

    def __init__(self) -> None:
        self.tabs: list[tuple[str, str, Callable[[Any], Any]]] = []

    def add_tab(
        self,
        tab_id: str,
        title: str,
        build_tab: Callable[[Any], Any],
    ) -> None:
        self.tabs.append((tab_id, title, build_tab))


class TestStarPanelBridge(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.engine = RasenEngine(home=self.home, max_daily_budget=4)
        self.plugin = create_plugin(engine=self.engine)

    def tearDown(self) -> None:
        self.plugin.close()
        self.engine.close()
        self._tmp.cleanup()

    def _seed_intention_and_whisper(self) -> tuple[TypedIntention, WhisperThought]:
        intent = TypedIntention(
            intent_id="int_star_001",
            domain="infra",
            title="Verify staging rollback drill",
            scope="release",
            pin=TriggerPin(
                kind="time_window",
                target="release_window",
                predicate={"due": True},
                not_before="2026-11-28T00:00:00+00:00",
            ),
            salience=0.82,
            urgency=0.75,
            status="watching",
            created_at="2026-11-28T00:00:00+00:00",
            updated_at="2026-11-28T00:00:00+00:00",
        )
        committed = self.engine.commit_intention(intent)

        whisper = WhisperThought(
            thought_id="wt_star_001",
            intent_id=committed.intent_id,
            domain="infra",
            summary="Staging rollback checklist has 2 pending checks",
            staged_payload={"source": "unit_test"},
            tags=("rollback", "staging"),
            salience=0.78,
            status="pending",
            created_at="2026-11-28T01:00:00+00:00",
        )
        deposited = self.engine.reservoir.deposit(whisper)
        return committed, deposited

    def test_constants_theme_and_zero_top_level_tkinter(self) -> None:
        self.assertEqual(PLUGIN_NAME, "rasen_fuukin")
        self.assertEqual(TAB_ID, "rasen")
        self.assertEqual(TAB_TITLE, "🎼 螺旋风琴")
        self.assertEqual(THEME["bg_root"], "#0f172a")
        self.assertEqual(THEME["bg_card"], "#1e293b")
        self.assertEqual(THEME["fg_primary"], "#f8fafc")
        self.assertEqual(THEME["accent_azur"], "#38bdf8")
        self.assertEqual(THEME["accent_crimson"], "#f43f5e")
        self.assertEqual(THEME["accent_emerald"], "#10b981")

        # AST check: no top-level tkinter import
        tree = ast.parse(BRIDGE_FILE.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name.split(".")[0], "tkinter")
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotEqual(node.module.split(".")[0], "tkinter")

        # Subprocess isolation check: importing bridge does not load tkinter
        repo_root = BRIDGE_FILE.parents[2]
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; import rasen_fuukin.bridges.star_panel; "
                "assert 'tkinter' not in sys.modules, 'tkinter leaked on import'",
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)

    def test_register_ui_and_register_tabs_duck_typing(self) -> None:
        host = _FullMockUiHost()
        mounted = self.plugin.register_ui(host)

        self.assertEqual(mounted["plugin"], PLUGIN_NAME)
        self.assertEqual(mounted["tab_id"], TAB_ID)
        self.assertEqual(mounted["tab_title"], TAB_TITLE)
        self.assertTrue(mounted["add_tab"])
        self.assertTrue(mounted["format_header_badge"])
        self.assertTrue(mounted["add_radar_markers"])
        self.assertTrue(mounted["on_radar_state_changed"])

        self.assertEqual(len(host.tabs), 1)
        self.assertEqual(host.tabs[0]["tab_id"], "rasen")
        self.assertEqual(host.tabs[0]["title"], "🎼 螺旋风琴")
        self.assertTrue(callable(host.tabs[0]["build_tab"]))
        self.assertTrue(callable(host.tabs[0]["on_select"]))
        self.assertTrue(callable(host.tabs[0]["on_refresh"]))

        # Compatibility alias register_tabs
        host_alias = _FullMockUiHost()
        mounted_alias = self.plugin.register_tabs(host_alias)
        self.assertTrue(mounted_alias["add_tab"])
        self.assertEqual(len(host_alias.tabs), 1)

        # Legacy 3-argument add_tab fallback
        minimal_host = _MinimalThreeArgHost()
        mounted_min = self.plugin.register_ui(minimal_host)
        self.assertTrue(mounted_min["add_tab"])
        self.assertFalse(mounted_min["format_header_badge"])
        self.assertFalse(mounted_min["add_radar_markers"])
        self.assertFalse(mounted_min["on_radar_state_changed"])
        self.assertEqual(len(minimal_host.tabs), 1)

        # Empty object host degrades cleanly
        empty_mounted = self.plugin.register_ui(object())
        self.assertFalse(empty_mounted["add_tab"])
        self.assertFalse(empty_mounted["format_header_badge"])

    def test_snapshot_badge_radar_markers_and_radar_state_refresh(self) -> None:
        self._seed_intention_and_whisper()
        host = _FullMockUiHost()
        self.plugin.register_ui(host)

        refresh_ticks: list[int] = []
        self.plugin.add_refresh_listener(lambda: refresh_ticks.append(1))

        snap = self.plugin.collect_deck_snapshot(now_iso="2026-11-28T02:00:00+00:00")
        self.assertEqual(snap["intentions"]["total"], 1)
        self.assertEqual(snap["intentions"]["active_count"], 1)
        self.assertEqual(snap["whispers"]["pending_count"], 1)
        self.assertEqual(snap["budget"]["remaining"], 4)
        self.assertEqual(snap["budget"]["max_daily"], 4)
        self.assertFalse(snap["budget"]["exhausted"])

        badge = host.badge_callbacks[0](now_iso="2026-11-28T02:00:00+00:00")
        self.assertIn("🎼 音筒:1", badge)
        self.assertIn("耳语:1", badge)
        self.assertIn("预算:4/4", badge)

        markers = host.radar_marker_callbacks[0](now_iso="2026-11-28T02:00:00+00:00")
        marker_ids = {m["id"] for m in markers}
        self.assertIn("rasen:budget", marker_ids)
        self.assertIn("rasen:whispers", marker_ids)
        self.assertIn("rasen:intent:int_star_001", marker_ids)
        for m in markers:
            self.assertGreaterEqual(m["fraction"], 0.0)
            self.assertLessEqual(m["fraction"], 1.0)
            self.assertIn(m["color"], THEME.values())

        # Trigger host radar state update & tab on_refresh hook
        radar_res = host.radar_state_callbacks[0]({"phase": "cooldown", "remaining_ttl_sec": 45})
        self.assertEqual(radar_res["last_state"]["phase"], "cooldown")
        self.assertEqual(radar_res["events_count"], 1)
        self.assertEqual(len(refresh_ticks), 1)

        host.tabs[0]["on_refresh"]()
        self.assertEqual(len(refresh_ticks), 2)

        snap_after = self.plugin.collect_deck_snapshot()
        self.assertEqual(snap_after["radar"]["last_state"]["phase"], "cooldown")
        self.assertEqual(snap_after["radar"]["events_count"], 1)

    def test_one_click_resolve_feedback_and_whisper_actions(self) -> None:
        self._seed_intention_and_whisper()
        refresh_count = 0

        def _on_refresh() -> None:
            nonlocal refresh_count
            refresh_count += 1

        self.plugin.add_refresh_listener(_on_refresh)

        # 1. Feedback calibration (supports short alias and canonical value)
        fb_dismiss = self.plugin.record_feedback("infra", "dismiss")
        self.assertEqual(fb_dismiss["domain"], "infra")
        self.assertEqual(fb_dismiss["feedback"], "dismissed")
        self.assertEqual(refresh_count, 1)

        fb_accept = self.plugin.record_feedback("infra", "accepted")
        self.assertEqual(fb_accept["feedback"], "accepted")
        self.assertLess(fb_accept["threshold"], fb_dismiss["threshold"])
        self.assertEqual(refresh_count, 2)

        # 2. Preview & consume whispers
        preview_hits = self.plugin.surface_whispers(
            "staging rollback checklist",
            domain="infra",
            consume=False,
        )
        self.assertEqual(len(preview_hits), 1)
        self.assertEqual(refresh_count, 2)  # preview does not mutate state

        consumed_hits = self.plugin.surface_whispers(
            "staging rollback checklist",
            domain="infra",
            consume=True,
        )
        self.assertEqual(len(consumed_hits), 1)
        self.assertEqual(refresh_count, 3)

        snap_mid = self.plugin.collect_deck_snapshot()
        self.assertEqual(snap_mid["whispers"]["pending_count"], 0)

        # 3. One-click resolve intention
        resolved = self.plugin.resolve_intention(
            "int_star_001",
            status="enacted",
            evidence_note="Verified on staging",
        )
        self.assertEqual(resolved["status"], "enacted")
        self.assertEqual(refresh_count, 4)

        snap_end = self.plugin.collect_deck_snapshot()
        self.assertEqual(snap_end["intentions"]["active_count"], 0)
        self.assertEqual(snap_end["intentions"]["by_status"]["enacted"], 1)

    def test_one_click_resolve_default_enacted_without_evidence_note(self) -> None:
        self._seed_intention_and_whisper()
        refresh_count = 0

        def _on_refresh() -> None:
            nonlocal refresh_count
            refresh_count += 1

        self.plugin.add_refresh_listener(_on_refresh)

        resolved = self.plugin.resolve_intention("int_star_001")
        self.assertEqual(resolved["status"], "enacted")
        self.assertEqual(refresh_count, 1)

        snap_end = self.plugin.collect_deck_snapshot()
        self.assertEqual(snap_end["intentions"]["active_count"], 0)
        self.assertEqual(snap_end["intentions"]["by_status"]["enacted"], 1)

    def test_radar_dataclass_and_host_markers_use_no_snapshot(self) -> None:
        @dataclass(slots=True)
        class CacheRadarState:
            phase: str
            remaining_sec: float

        host = _FullMockUiHost()
        self.plugin.register_ui(host)
        observed_flags = []
        self.plugin.add_refresh_listener(lambda: observed_flags.append(self.plugin._in_radar_tick))
        state = CacheRadarState("cooldown", 42.5)
        with patch.object(self.plugin, "collect_deck_snapshot", side_effect=AssertionError):
            reading = host.radar_state_callbacks[0](state)
            markers = host.radar_marker_callbacks[0](state, 300)
        self.assertEqual(reading["last_state"], {
            "phase": "cooldown", "remaining_sec": 42.5, "remaining_ttl_sec": 42.5,
        })
        self.assertEqual(observed_flags, [True])
        self.assertFalse(self.plugin._in_radar_tick)
        self.assertEqual(len(markers), 1)
        self.assertEqual(markers[0]["tag"], "rasen_cooldown")
        self.assertAlmostEqual(markers[0]["fraction"], 190.0 / 300)

        serializable = Mock()
        serializable.to_dict.return_value = {"phase": "warm", "remaining_sec": 0}
        reading = self.plugin._on_radar_state_changed(serializable)
        self.assertEqual(reading["last_state"]["remaining_ttl_sec"], 0)

    def test_resolve_thought_updates_only_pending_row(self) -> None:
        _, thought = self._seed_intention_and_whisper()
        ts = "2026-11-28T03:00:00+00:00"
        with self.assertRaises(ValueError):
            self.engine.reservoir.resolve_thought(thought.thought_id, status="pending")
        self.assertIsNone(self.engine.reservoir.resolve_thought("missing"))
        resolved = self.engine.reservoir.resolve_thought(thought.thought_id, now_iso=ts)
        self.assertEqual(resolved, replace(thought, status="surfaced"))
        self.assertIsNone(self.engine.reservoir.resolve_thought(thought.thought_id, status="dismissed"))
        with self.engine.db_hub.locked() as conn:
            row = conn.execute(
                "SELECT status, surfaced_at FROM whisper_thoughts WHERE thought_id = ?",
                (thought.thought_id,),
            ).fetchone()
        self.assertEqual(tuple(row), ("surfaced", ts))

    def test_accept_waits_for_last_pending_whisper_and_enacts_parent(self) -> None:
        intent, thought = self._seed_intention_and_whisper()
        self.engine.commit_intention(replace(intent, status="staged"))
        second = self.engine.reservoir.deposit(replace(thought, thought_id="wt_second"))
        self.plugin.act_on_whisper(thought.thought_id, "accept")
        self.assertEqual(self.engine.reservoir.get(thought.thought_id).status, "surfaced")
        self.assertEqual(self.engine.cylinder.get(intent.intent_id).status, "staged")
        self.assertEqual(self.engine.reservoir.get(second.thought_id).status, "pending")

        with patch.object(self.engine, "_notify_card_bridge_resolved") as notify:
            result = self.plugin.act_on_whisper(second.thought_id, "accepted")
            notify.assert_called_once()
        self.assertEqual(result["feedback"], "accepted")
        self.assertEqual(self.engine.cylinder.get(intent.intent_id).evidence_note, "whisper_surfaced")
        self.assertEqual(self.engine.cylinder.get(intent.intent_id).status, "enacted")
        self.assertTrue(self.engine.verify_seals()["ok"])
        self.assertTrue(self.engine.verify_audit()["ok"])
        with patch.object(self.engine.gate, "record_feedback", side_effect=AssertionError):
            self.assertIsNone(self.plugin.act_on_whisper(second.thought_id, "accepted"))

    def test_whisper_dismiss_ignore_and_repeatable_rearm(self) -> None:
        intent, thought = self._seed_intention_and_whisper()
        self.engine.commit_intention(replace(
            intent, status="staged",
            pin=replace(intent.pin, predicate={"repeatable": True}),
        ))
        second = self.engine.reservoir.deposit(replace(thought, thought_id="wt_second"))
        self.plugin.act_on_whisper(thought.thought_id, "ignored")
        self.assertEqual(self.engine.reservoir.get(thought.thought_id).status, "pending")
        self.plugin.act_on_whisper(thought.thought_id, "dismissed")
        self.assertEqual(self.engine.reservoir.get(thought.thought_id).status, "dismissed")
        self.assertEqual(self.engine.cylinder.get(intent.intent_id).status, "staged")
        self.plugin.act_on_whisper(second.thought_id, "accepted")
        self.assertEqual(self.engine.cylinder.get(intent.intent_id).status, "watching")
        self.assertTrue(self.engine.verify_seals()["ok"])
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_failed_feedback_rolls_back_whisper_and_parent(self) -> None:
        intent, thought = self._seed_intention_and_whisper()
        self.engine.commit_intention(replace(intent, status="staged"))
        with patch.object(self.engine.gate, "record_feedback", side_effect=RuntimeError("test failure")):
            with self.assertRaisesRegex(RuntimeError, "test failure"):
                self.plugin.act_on_whisper(thought.thought_id, "accepted")
        self.assertEqual(self.engine.reservoir.get(thought.thought_id).status, "pending")
        self.assertEqual(self.engine.cylinder.get(intent.intent_id).status, "staged")
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_quick_ingest_tick_and_l1_decisions(self) -> None:
        with patch.object(self.engine, "ingest_turn", wraps=self.engine.ingest_turn) as ingest:
            self.plugin.quick_ingest("请记得明天核对备份", domain="life")
        self.assertEqual(ingest.call_args.kwargs["domain"], "life")
        with self.assertRaises(ValueError):
            self.plugin.quick_ingest("   ", pin_direct=True)
        pinned = self.plugin.quick_ingest("核对备份", domain="infra", pin_direct=True)["intention"]
        self.assertEqual(pinned["domain"], "infra")
        with patch.object(self.engine, "idle_tick", wraps=self.engine.idle_tick) as tick:
            self.assertIn("due_count", self.plugin.run_manual_tick())
        tick.assert_called_once()

        first = self.engine.propose_action(pinned["intent_id"], "mkdir example")
        second = self.engine.propose_action(pinned["intent_id"], "mkdir another_example")
        snap = self.plugin.collect_deck_snapshot()
        self.assertEqual({row["proposal_id"] for row in snap["approvals"]["items"]}, {
            first["proposal_id"], second["proposal_id"],
        })
        self.assertEqual(self.plugin.decide_proposal(first["proposal_id"], approve=True)["status"], "approved")
        self.assertEqual(self.plugin.decide_proposal(second["proposal_id"], approve=False)["status"], "rejected")
        self.assertEqual(self.plugin.collect_deck_snapshot()["approvals"]["pending_count"], 0)

    def test_read_only_daemon_probe_and_cached_integrity(self) -> None:
        lock_path = self.home / "rasen_daemon.lock"
        self.assertFalse(self.plugin.collect_deck_snapshot()["daemon"]["running"])
        lock = SingleInstanceLock(lock_path)
        lock.acquire()
        try:
            daemon = self.plugin.collect_deck_snapshot()["daemon"]
            self.assertTrue(daemon["running"])
            self.assertEqual(daemon["pid"], os.getpid())
            self.assertTrue(daemon["started_at"])
        finally:
            lock.release()
        lock_path.write_text("invalid pid metadata", encoding="utf-8")
        self.assertFalse(self.plugin.collect_deck_snapshot()["daemon"]["running"])
        self.assertEqual(lock_path.read_text(encoding="utf-8"), "invalid pid metadata")
        checked = self.plugin.verify_security()
        self.assertTrue(checked["audit"]["ok"])
        self.assertTrue(checked["seals"]["ok"])
        with patch.object(self.engine, "verify_audit", side_effect=AssertionError), patch.object(
            self.engine, "verify_seals", side_effect=AssertionError,
        ):
            self.assertEqual(self.plugin.collect_deck_snapshot()["audit"], checked["audit"])

    def test_host_cli_hooks_and_clean_room(self) -> None:
        intent, _ = self._seed_intention_and_whisper()
        bus = HookBus()
        self.plugin.register_hooks(bus)
        result = bus.emit("render_status_lines")
        self.assertTrue(result.ok)
        self.assertTrue(any("螺旋风琴" in line for line in result.results[0]))

        host_bus = Mock(spec=["on"])
        self.plugin.register_hooks(host_bus)
        self.assertEqual(host_bus.on.call_args.args[0], "render_status_lines")

        host_cli = argparse.ArgumentParser()
        self.plugin.register_cli(host_cli.add_subparsers(required=True))
        ns = host_cli.parse_args(["rasen", "resolve", intent.intent_id])
        with patch("builtins.print") as output:
            self.assertEqual(ns.func(ns), 0)
        self.assertEqual(json.loads(output.call_args.args[0])["status"], "enacted")

        kernel = RasenKernel()
        self.plugin.register_cli(kernel)
        self.assertIn("budget", kernel.get_cli_command("rasen").handler(["status"]))
        proposal = self.engine.propose_action(intent.intent_id, "mkdir example")
        decision = self.plugin.handle_cli(["reject", proposal["proposal_id"]])
        self.assertEqual(decision["status"], "rejected")
        with self.assertRaises(ValueError):
            self.plugin.handle_cli(["approve"])

        forbidden = ("acerola" + "_orion", "orion" + "_private", "shinobu" + "_private", "App" + "Data")
        for source in (BRIDGE_FILE, Path(__file__)):
            contents = source.read_text(encoding="utf-8").casefold()
            for name in forbidden:
                self.assertNotIn(name.casefold(), contents)

    def test_one_click_resolve_whitespace_evidence_falls_back_to_reason(self) -> None:
        self._seed_intention_and_whisper()
        refresh_count = 0

        def _on_refresh() -> None:
            nonlocal refresh_count
            refresh_count += 1

        self.plugin.add_refresh_listener(_on_refresh)

        resolved = self.plugin.resolve_intention(
            "int_star_001",
            status="enacted",
            evidence_note="   ",
            reason="quick_panel_ack",
        )
        self.assertEqual(resolved["status"], "enacted")
        self.assertEqual(refresh_count, 1)

        snap_end = self.plugin.collect_deck_snapshot()
        self.assertEqual(snap_end["intentions"]["active_count"], 0)
        self.assertEqual(snap_end["intentions"]["by_status"]["enacted"], 1)

    def test_factory_creates_self_owned_engine_from_home(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            plugin = create_plugin(home=td)
            try:
                self.assertIsInstance(plugin, StarPanelBridgePlugin)
                snap = plugin.collect_deck_snapshot()
                self.assertEqual(snap["intentions"]["total"], 0)
                self.assertEqual(Path(snap["home"]).resolve(), Path(td).resolve())
            finally:
                plugin.close()

    def test_tk_tab_packs_root_frame_into_parent(self) -> None:
        script = (
            "from pathlib import Path\n"
            "import tempfile\n"
            "import tkinter as tk\n"
            "from unittest.mock import patch\n"
            "try:\n"
            "    root = tk.Tk()\n"
            "    root.withdraw()\n"
            "except Exception as exc:\n"
            "    raise SystemExit(f'SKIP:{exc}')\n"
            "from rasen_fuukin.bridges.star_panel import create_plugin\n"
            "class _Host:\n"
            "    def __init__(self):\n"
            "        self.tabs = []\n"
            "    def add_tab(self, tab_id, title, build_tab, **kw):\n"
            "        self.tabs.append({'tab_id': tab_id, 'build_tab': build_tab})\n"
            "with tempfile.TemporaryDirectory() as tmp:\n"
            "    plugin = create_plugin(home=Path(tmp) / 'rasen_tk_home')\n"
            "    try:\n"
            "        host = _Host()\n"
            "        plugin.register_ui(host)\n"
            "        from rasen_fuukin.core.contracts import WhisperThought\n"
            "        pinned = plugin.quick_ingest('Check the local backup', pin_direct=True)['intention']\n"
            "        iid = pinned['intent_id']\n"
            "        for tid in ('whisper_a', 'whisper_b'):\n"
            "            plugin.engine.reservoir.deposit(WhisperThought(\n"
            "                tid, iid, 'proj', tid, {}, (), 0.5))\n"
            "        frame = host.tabs[0]['build_tab'](root)\n"
            "        root.update_idletasks()\n"
            "        assert frame.winfo_manager() == 'pack', f'expected pack, got {frame.winfo_manager()!r}'\n"
            "        intents = frame._rasen_intent_listbox\n"
            "        whispers = frame._rasen_whisper_listbox\n"
            "        intents.selection_set(0)\n"
            "        whispers.selection_set(1)\n"
            "        with patch.object(plugin, 'collect_deck_snapshot', side_effect=AssertionError):\n"
            "            for remaining in (42, 41, 40):\n"
            "                plugin._on_radar_state_changed({'phase': 'cooldown', 'remaining_sec': remaining})\n"
            "        assert '40s' in frame._rasen_radar_var.get()\n"
            "        assert intents.curselection() == (0,) and whispers.curselection() == (1,)\n"
            "        frame._rasen_refresh()\n"
            "        assert intents.curselection() == (0,) and whispers.curselection() == (1,)\n"
            "        assert frame._rasen_feedback_selected('dismissed')['feedback'] == 'dismissed'\n"
            "        assert plugin.engine.reservoir.get('whisper_b').status == 'dismissed'\n"
            "        assert frame._rasen_feedback_selected('accepted') is None\n"
            "        assert plugin.engine.reservoir.get('whisper_a').status == 'pending'\n"
            "        details = frame._rasen_show_details(intents, 'intentions')\n"
            "        assert details.cget('state') == 'disabled' and iid in details.get('1.0', tk.END)\n"
            "    finally:\n"
            "        plugin.close()\n"
            "        try:\n"
            "            root.destroy()\n"
            "        except Exception:\n"
            "            pass\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 and "SKIP:" in (proc.stderr or ""):
            self.skipTest(proc.stderr.strip())
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")


if __name__ == "__main__":
    unittest.main()
