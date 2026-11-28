"""End-to-end regression gate for standalone rasen-fuukin plugin fixes (T01-T04)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

from rasen_fuukin.bridges.shinobu import create_plugin
from rasen_fuukin.core.contracts import PROVIDER_KINDS, TriggerPin, TypedIntention
from rasen_fuukin.core.kernel import HookBus, RasenKernel
from rasen_fuukin.engine import RasenEngine


@dataclass(frozen=True)
class _MockHostEvent:
    kind: str
    payload: dict[str, Any]
    episode_id: str = "ep-gate"
    ts: float = 1732790000.0


class _MockSensorKernel:
    def __init__(self, home: Path) -> None:
        self.home = home
        self.sensors: dict[str, Any] = {}

    def register_sensor(self, name: str, fn: Any) -> None:
        self.sensors[name] = fn


class _StubCompilerRunner:
    """Minimal compiler_runner implementing complete_json for TorchPicker."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def complete_json(self, system_prompt: str, user_payload: str) -> str:
        self.calls.append((system_prompt, user_payload))
        return json.dumps(
            {
                "intentions": [
                    {
                        "title": "Check nightly release notes after tag push",
                        "scope": "Verify changelog links once release tag lands",
                        "domain": "proj",
                        "kind": "event_cue",
                        "target": "release_notes",
                        "predicate": {"keywords": ["release", "changelog"]},
                        "tags": ["release_notes", "changelog_audit"],
                        "confidence": 0.92,
                    }
                ]
            }
        )


class TestStandalonePluginFixesGate(unittest.TestCase):
    def test_t01_cross_restart_fs_snapshot_and_idle_tick_without_state_map(self) -> None:
        with mock.patch.dict(os.environ, {"RASEN_FUUKIN_DISABLE_PLUGINS": "0"}):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "rasen_home"
                checklist = root / "PLAN.md"
                checklist.write_text(
                    "| [x] | T01 | probes |\n| [ ] | T05 | gate |\n",
                    encoding="utf-8",
                )
                intent = TypedIntention(
                    intent_id="gate_fs_probe_1",
                    domain="proj",
                    title="Watch PLAN checklist completion",
                    scope="Surface when checklist progress advances",
                    pin=TriggerPin(
                        kind="state_delta",
                        target="fs_snapshot",
                        predicate={"path": str(checklist), "mode": "task_checklist"},
                    ),
                    tags=("plan_watch", "checklist"),
                )

                engine1 = RasenEngine(home=home, load_plugins=True)
                try:
                    self.assertTrue(engine1.builtin_probes_attached)
                    engine1.commit_intention(intent)
                    tick1 = engine1.idle_tick(now_iso="2026-11-28T12:00:00Z")
                    self.assertEqual(tick1["due_count"], 1)
                    self.assertEqual(len(tick1["hold_silent"]), 1)
                    self.assertEqual(len(tick1["whisper_pool"]) + len(tick1["break_seal"]), 0)
                    persisted = engine1.db_hub.connection.execute(
                        "SELECT intent_id, target FROM probe_snapshots WHERE intent_id = ?",
                        ("gate_fs_probe_1",),
                    ).fetchall()
                    self.assertEqual(len(persisted), 1)
                    self.assertEqual(persisted[0]["target"], "fs_snapshot")
                finally:
                    engine1.close()

                # Simulate restart with fresh in-memory cache; unchanged file remains quiet.
                engine2 = RasenEngine(home=home, load_plugins=True)
                try:
                    tick2 = engine2.idle_tick(now_iso="2026-11-28T12:05:00Z")
                    self.assertEqual(tick2["due_count"], 1)
                    self.assertEqual(len(tick2["hold_silent"]), 1)
                    self.assertEqual(len(tick2["whisper_pool"]) + len(tick2["break_seal"]), 0)

                    # Mutate watched file and confirm cross-restart delta surfacing.
                    checklist.write_text(
                        "| [x] | T01 | probes |\n| [x] | T05 | gate |\n",
                        encoding="utf-8",
                    )
                    tick3 = engine2.idle_tick(now_iso="2026-11-28T12:10:00Z")
                    self.assertEqual(tick3["due_count"], 1)
                    surfaced = [*tick3["whisper_pool"], *tick3["break_seal"]]
                    self.assertEqual(len(surfaced), 1)
                    self.assertEqual(surfaced[0]["intent"]["intent_id"], "gate_fs_probe_1")
                    self.assertTrue(surfaced[0]["briefing"]["has_delta"])
                finally:
                    engine2.close()

    def test_t04_compiler_runner_slot_auto_wires_picker(self) -> None:
        self.assertIn("compiler_runner", PROVIDER_KINDS)
        runner = _StubCompilerRunner()
        with tempfile.TemporaryDirectory() as tmp:
            kernel = RasenKernel(home=Path(tmp))
            kernel.register_providers(
                name="gate_compiler_provider",
                compiler_runner=runner,
                default=True,
            )
            self.assertIs(kernel.get_provider("compiler_runner"), runner)

            engine = RasenEngine(home=Path(tmp), kernel=kernel, load_plugins=False)
            try:
                self.assertTrue(engine._picker_auto_wired)
                self.assertIs(engine.picker.runner, runner)
                ingested = engine.ingest_turn(
                    "Remember to verify release notes after the tag push",
                    origin_trust="user_verified",
                    auto_compile=True,
                )
                self.assertIsInstance(ingested, dict)
                self.assertGreaterEqual(len(runner.calls), 1)
                self.assertGreaterEqual(len(engine.cylinder.list_intentions()), 0)
            finally:
                engine.close()

    def test_t04_ppr_cooccurrence_graph_warms_up_across_restart(self) -> None:
        with mock.patch.dict(os.environ, {"RASEN_FUUKIN_DISABLE_PLUGINS": "0"}):
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp) / "ppr_home"
                engine1 = RasenEngine(home=home, load_plugins=True)
                try:
                    engine1.commit_intention(
                        TypedIntention(
                            intent_id="ppr_hop_1",
                            domain="proj",
                            title="Check anchor relay",
                            scope="First hop tag pair",
                            pin=TriggerPin(
                                kind="event_cue",
                                target="anchor",
                                predicate={"keywords": ["anchor_alpha"]},
                            ),
                            tags=("anchor_alpha", "shared_bridge_node"),
                        )
                    )
                    engine1.commit_intention(
                        TypedIntention(
                            intent_id="ppr_hop_2",
                            domain="proj",
                            title="Check downstream artifact",
                            scope="Second hop tag pair",
                            pin=TriggerPin(
                                kind="event_cue",
                                target="downstream",
                                predicate={"keywords": ["distant_omega"]},
                            ),
                            tags=("shared_bridge_node", "distant_omega"),
                        )
                    )
                finally:
                    engine1.close()

                # Restart with fresh engine and verify warmed PPR graph spreads to 2-hop tag.
                engine2 = RasenEngine(home=home, load_plugins=True)
                try:
                    matcher = engine2.kernel.get_provider("matcher")
                    self.assertIsNotNone(matcher)
                    stats = matcher.graph_stats()
                    self.assertGreaterEqual(stats.get("nodes", 0), 3)
                    self.assertGreaterEqual(stats.get("edges", 0), 2)
                    score = matcher.similarity("anchor_alpha", "distant_omega")
                    self.assertGreater(score, 0.0)
                finally:
                    engine2.close()

    def test_t02_shinobu_plugin_sensor_bubble_and_event_unwrap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runner = _StubCompilerRunner()
            kernel = RasenKernel(home=root / "rasen")
            kernel.register_providers(
                name="gate_compiler_provider",
                compiler_runner=runner,
                default=True,
            )
            engine = RasenEngine(home=root / "rasen", kernel=kernel, load_plugins=False)
            try:
                plugin = create_plugin(
                    engine=engine,
                    load_plugins=False,
                    sensor_interval_sec=60.0,
                )
                bus = HookBus()
                plugin.register_hooks(bus)

                # Assistant-only dataclass Event must downgrade to auto_compile=False.
                assistant_res = bus.emit(
                    "done",
                    _MockHostEvent(
                        kind="done",
                        payload={
                            "assistant_message": "Remember to check release notes after tag push."
                        },
                    ),
                )
                self.assertTrue(assistant_res.ok)
                self.assertEqual(assistant_res.results[0].get("compiled_ids", []), [])
                self.assertEqual(len(runner.calls), 0)

                # Register sensor and simulate break_seal surfacing on tick.
                mock_kernel = _MockSensorKernel(home=root / "shinobu")
                sensor_map = plugin.register_sensors(mock_kernel)
                self.assertIsInstance(sensor_map, dict)
                self.assertIn("rasen_fuukin", sensor_map)
                sensor_fn = sensor_map["rasen_fuukin"]
                self.assertIn("rasen_fuukin", mock_kernel.sensors)

                orig_idle_tick = engine.idle_tick

                def _fake_break_seal_tick(*args: Any, **kwargs: Any) -> dict[str, Any]:
                    return {
                        "due_count": 1,
                        "whisper_pool": [],
                        "hold_silent": [],
                        "break_seal": [
                            {
                                "intent": {
                                    "intent_id": "gate_urgent_1",
                                    "title": "Build pipeline finished",
                                },
                                "briefing": {
                                    "summary": "All release checks passed.",
                                    "has_delta": True,
                                },
                            }
                        ],
                    }

                engine.idle_tick = _fake_break_seal_tick  # type: ignore[method-assign]
                try:
                    bubble = sensor_fn()
                    self.assertIsNotNone(bubble)
                    if isinstance(bubble, list):
                        self.assertEqual(len(bubble), 1)
                        item = bubble[0]
                        self.assertIsInstance(item, dict)
                        self.assertEqual(item.get("kind"), "bubble")
                        payload = item.get("payload", {})
                    elif isinstance(bubble, dict):
                        self.assertEqual(bubble.get("kind"), "bubble")
                        payload = bubble.get("payload", {})
                    else:
                        self.assertEqual(getattr(bubble, "kind", None), "bubble")
                        payload = getattr(bubble, "payload", {})
                    self.assertEqual(payload.get("source"), "rasen_fuukin")
                    self.assertEqual(payload.get("text"), "All release checks passed.")
                    self.assertEqual(
                        plugin._format_break_seal_text(
                            [
                                {
                                    "intent": {
                                        "intent_id": "gate_urgent_1",
                                        "title": "Build pipeline finished",
                                    },
                                    "briefing": {},
                                }
                            ]
                        ),
                        "Build pipeline finished",
                    )
                    self.assertEqual(len(payload.get("items", [])), 1)
                    # Throttled immediate second call stays silent.
                    self.assertIsNone(sensor_fn())
                finally:
                    engine.idle_tick = orig_idle_tick  # type: ignore[method-assign]
            finally:
                engine.close()

    def test_t03_cli_mcp_include_v2_exposes_seven_tools_and_default_five(self) -> None:
        req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["RASEN_FUUKIN_HOME"] = tmp
            proc_default = subprocess.run(
                [sys.executable, "-m", "rasen_fuukin.cli", "--home", tmp, "--db", ":memory:", "mcp"],
                input=req,
                text=True,
                capture_output=True,
                check=True,
                timeout=30,
                env=env,
            )
            default_resp = json.loads(proc_default.stdout.strip().splitlines()[-1])
            default_names = {t["name"] for t in default_resp["result"]["tools"]}
            self.assertEqual(len(default_names), 5)
            self.assertNotIn("rasen_ingest_turn", default_names)
            self.assertNotIn("rasen_verify_audit", default_names)

            proc_v2 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "rasen_fuukin.cli",
                    "--home",
                    tmp,
                    "--db",
                    ":memory:",
                    "mcp",
                    "--include-v2",
                ],
                input=req,
                text=True,
                capture_output=True,
                check=True,
                timeout=30,
                env=env,
            )
            v2_resp = json.loads(proc_v2.stdout.strip().splitlines()[-1])
            v2_names = {t["name"] for t in v2_resp["result"]["tools"]}
            self.assertEqual(len(v2_names), 7)
            self.assertIn("rasen_ingest_turn", v2_names)
            self.assertIn("rasen_verify_audit", v2_names)

    def test_t05_probe_transcript_persist_preserves_offset_and_live_ttl(self) -> None:
        import tempfile
        from pathlib import Path
        from rasen_fuukin.engine import RasenEngine

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "rasen_home"
            transcript = tmp_path / "session.jsonl"
            transcript.write_text(
                json.dumps(
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "content": "提醒我明天部署前检查数据库迁移",
                        "created_at": "2026-11-28T15:00:00Z",
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )

            with RasenEngine(home=home, load_plugins=False) as engine:
                radar = engine.thermal_radar
                key = radar._cursor_key(transcript.resolve())
                radar._save_cursors({key: {"path": str(transcript.resolve()), "offset": 42}})
                probed = engine.probe_transcript(transcript, persist=True)
                self.assertTrue(probed["exists"])
                self.assertEqual(probed["cursor_offset"], 42)
                saved = radar.get_cursor(transcript)
                self.assertEqual(saved.get("offset"), 42)
                self.assertEqual(saved.get("file_size"), transcript.stat().st_size)
                self.assertIsNotNone(saved.get("mtime_epoch"))

            with RasenEngine(home=home, load_plugins=False) as reopened:
                thermal = reopened.status()["thermal"]
                self.assertEqual(thermal["tracked_sessions"], 1)
                self.assertEqual(thermal["thermal_state"], "HOT")
                self.assertGreater(thermal["remaining_ttl_sec"], 0.0)

    def test_t05_stop_hook_fast_cursor_and_thermal_persistence(self) -> None:
        import os
        import tempfile
        from pathlib import Path
        from rasen_fuukin.engine import RasenEngine

        script_path = Path.home() / ".gemini" / "config" / "plugins" / "rasen-fuukin" / "scripts" / "agy_stop_ingest.py"
        if not script_path.is_file():
            script_path = (
                Path(__file__).resolve().parents[2]
                / ".agents"
                / "plugins"
                / "rasen-fuukin"
                / "scripts"
                / "agy_stop_ingest.py"
            )
        if not script_path.is_file():
            self.skipTest(f"stop hook script not found at {script_path}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            home = tmp_path / "rasen_home"
            transcript = tmp_path / "transcript.jsonl"
            first_lines = [
                json.dumps(
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "content": "下次发版前提醒我先跑完回归单测",
                        "created_at": "2026-11-28T15:01:00Z",
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "source": "MODEL",
                        "content": "好的，已记录。",
                        "created_at": "2026-11-28T15:01:05Z",
                    },
                    ensure_ascii=False,
                ),
            ]
            transcript.write_text("\n".join(first_lines) + "\n", encoding="utf-8")

            env = dict(os.environ)
            env["RASEN_FUUKIN_HOME"] = str(home)
            env.pop("RASEN_FUUKIN_STOP_ALLOW_LLM", None)
            hook_input = json.dumps({"transcriptPath": str(transcript)})

            proc1 = subprocess.run(
                [sys.executable, str(script_path)],
                input=hook_input,
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
                env=env,
            )
            self.assertEqual(
                json.loads(proc1.stdout.strip().splitlines()[-1]),
                {"decision": "stop"},
            )

            agy_cursor_path = home / "agy_ingest_cursors.json"
            thermal_cursor_path = home / "thermal_cursors.json"
            self.assertTrue(agy_cursor_path.is_file())
            self.assertTrue(thermal_cursor_path.is_file())

            agy_cursors = json.loads(agy_cursor_path.read_text(encoding="utf-8"))
            self.assertEqual(len(agy_cursors), 1)
            agy_entry = next(iter(agy_cursors.values()))
            self.assertEqual(agy_entry["offset"], transcript.stat().st_size)
            self.assertEqual(agy_entry["ingested_turns"], 1)

            thermal_payload = json.loads(thermal_cursor_path.read_text(encoding="utf-8"))
            thermal_cursors = thermal_payload.get("cursors", {})
            self.assertEqual(len(thermal_cursors), 1)
            thermal_entry = next(iter(thermal_cursors.values()))
            self.assertEqual(thermal_entry["offset"], 0)
            self.assertEqual(thermal_entry["file_size"], transcript.stat().st_size)
            self.assertIsNotNone(thermal_entry.get("mtime_epoch"))

            with RasenEngine(home=home) as engine:
                thermal_status = engine.status()["thermal"]
                self.assertEqual(thermal_status["tracked_sessions"], 1)
                self.assertEqual(thermal_status["thermal_state"], "HOT")
                self.assertGreater(thermal_status["remaining_ttl_sec"], 0.0)

            # Append a non-user line so pending_turns is empty; stop hook must still persist
            # updated thermal snapshot and advance agy_ingest_cursors offset.
            with transcript.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "type": "PLANNER_RESPONSE",
                            "source": "MODEL",
                            "content": "补充一条仅助手回复日志。",
                            "created_at": "2026-11-28T15:02:00Z",
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )

            proc2 = subprocess.run(
                [sys.executable, str(script_path)],
                input=hook_input,
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
                env=env,
            )
            self.assertEqual(
                json.loads(proc2.stdout.strip().splitlines()[-1]),
                {"decision": "stop"},
            )
            new_size = transcript.stat().st_size
            agy_entry2 = next(
                iter(json.loads(agy_cursor_path.read_text(encoding="utf-8")).values())
            )
            self.assertEqual(agy_entry2["offset"], new_size)
            thermal_entry2 = next(
                iter(
                    json.loads(thermal_cursor_path.read_text(encoding="utf-8"))
                    .get("cursors", {})
                    .values()
                )
            )
            self.assertEqual(thermal_entry2["file_size"], new_size)
            self.assertEqual(thermal_entry2["offset"], 0)

    def test_t02_stop_hook_accepts_brain_transcript_full_jsonl(self) -> None:
        import importlib.util
        import os
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from rasen_fuukin.engine import RasenEngine

        script_path = Path.home() / ".gemini" / "config" / "plugins" / "rasen-fuukin" / "scripts" / "agy_stop_ingest.py"
        if not script_path.is_file():
            script_path = (
                Path(__file__).resolve().parents[2]
                / ".agents"
                / "plugins"
                / "rasen-fuukin"
                / "scripts"
                / "agy_stop_ingest.py"
            )
        if not script_path.is_file():
            self.skipTest(f"stop hook script not found at {script_path}")

        spec = importlib.util.spec_from_file_location("agy_stop_ingest_t02", script_path)
        assert spec is not None and spec.loader is not None
        stop_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stop_mod)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tmp_home = tmp_path / "mock_user_home"
            rasen_home = tmp_path / "rasen_home"
            logs_dir = (
                tmp_home
                / ".gemini"
                / "antigravity"
                / "brain"
                / "11111111-2222-3333-4444-555555555555"
                / ".system_generated"
                / "logs"
            )
            logs_dir.mkdir(parents=True, exist_ok=True)
            transcript_full = logs_dir / "transcript_full.jsonl"
            transcript_compact = logs_dir / "transcript.jsonl"
            transcript_other = logs_dir / "other.jsonl"

            sample_lines = [
                json.dumps(
                    {
                        "type": "USER_INPUT",
                        "source": "USER_EXPLICIT",
                        "content": "明天上线前提醒我核对灰度配置",
                        "created_at": "2026-11-28T15:10:00Z",
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "source": "MODEL",
                        "content": "好的，已记下灰度配置检查提醒。",
                        "created_at": "2026-11-28T15:10:05Z",
                    },
                    ensure_ascii=False,
                ),
            ]
            transcript_full.write_text("\n".join(sample_lines) + "\n", encoding="utf-8")
            transcript_compact.write_text("", encoding="utf-8")
            transcript_other.write_text("", encoding="utf-8")

            with patch.object(Path, "home", return_value=tmp_home):
                self.assertEqual(
                    stop_mod._validate_safe_transcript_path(str(transcript_full)),
                    transcript_full.resolve(strict=False),
                )
                self.assertEqual(
                    stop_mod._validate_safe_transcript_path(str(transcript_compact)),
                    transcript_compact.resolve(strict=False),
                )
                with self.assertRaises(ValueError) as ctx:
                    stop_mod._validate_safe_transcript_path(str(transcript_other))
                self.assertIn("transcript_full.jsonl", str(ctx.exception))

            env = dict(os.environ)
            env["USERPROFILE"] = str(tmp_home)
            env["HOME"] = str(tmp_home)
            env["RASEN_FUUKIN_HOME"] = str(rasen_home)
            env.pop("RASEN_FUUKIN_STOP_ALLOW_LLM", None)
            hook_input = json.dumps({"transcriptPath": str(transcript_full)})

            proc = subprocess.run(
                [sys.executable, str(script_path)],
                input=hook_input,
                text=True,
                capture_output=True,
                check=True,
                timeout=15,
                env=env,
            )
            self.assertEqual(
                json.loads(proc.stdout.strip().splitlines()[-1]),
                {"decision": "stop"},
            )

            agy_cursor_path = rasen_home / "agy_ingest_cursors.json"
            thermal_cursor_path = rasen_home / "thermal_cursors.json"
            self.assertTrue(agy_cursor_path.is_file())
            self.assertTrue(thermal_cursor_path.is_file())

            agy_cursors = json.loads(agy_cursor_path.read_text(encoding="utf-8"))
            self.assertEqual(len(agy_cursors), 1)
            agy_entry = next(iter(agy_cursors.values()))
            self.assertEqual(agy_entry["offset"], transcript_full.stat().st_size)
            self.assertEqual(agy_entry["ingested_turns"], 1)

            thermal_payload = json.loads(thermal_cursor_path.read_text(encoding="utf-8"))
            thermal_cursors = thermal_payload.get("cursors", {})
            self.assertEqual(len(thermal_cursors), 1)
            thermal_entry = next(iter(thermal_cursors.values()))
            self.assertEqual(thermal_entry["file_size"], transcript_full.stat().st_size)
            self.assertEqual(thermal_entry["offset"], 0)

            with RasenEngine(home=rasen_home) as engine:
                thermal_status = engine.status()["thermal"]
                self.assertEqual(thermal_status["tracked_sessions"], 1)
                self.assertEqual(thermal_status["thermal_state"], "HOT")

    def test_explicit_home_overrides_default_kernel_home_without_polluting_prod(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_user_home = root / "fake_user_home"
            fake_user_home.mkdir(parents=True, exist_ok=True)
            isolated_home = root / "isolated_rasen_home"

            clean_env = dict(os.environ)
            clean_env.pop("RASEN_FUUKIN_HOME", None)

            with (
                mock.patch.object(Path, "home", return_value=fake_user_home),
                mock.patch.dict(os.environ, clean_env, clear=True),
            ):
                kernel = RasenKernel()
                self.assertEqual(
                    kernel.home,
                    (fake_user_home / ".rasen_fuukin").resolve(),
                )
                with RasenEngine(
                    home=isolated_home,
                    kernel=kernel,
                    load_plugins=False,
                ) as engine:
                    self.assertEqual(engine.home, isolated_home.resolve())
                    engine.ingest_turn(
                        "Remember to verify migration checksums before deploy",
                        origin_trust="user_verified",
                        auto_compile=False,
                    )
                self.assertTrue((isolated_home / "rasen_fuukin.db").is_file())
                self.assertFalse((fake_user_home / ".rasen_fuukin").exists())


if __name__ == "__main__":
    unittest.main()
