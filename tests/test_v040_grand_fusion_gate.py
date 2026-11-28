"""v0.4.0 Grand Fusion Gate: 6 built-in plugins, ROI, Epoch Vault, Thermal Radar, Daemon, Star Panel, Pulse Banner & Dual-Mode."""

from __future__ import annotations

import ast
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]
import unittest

import rasen_fuukin
from rasen_fuukin import (
    BUILTIN_PLUGIN_FACTORIES,
    CACHE_SAFE_TTL_SEC,
    CLIFF_HARD_TOKENS,
    CLIFF_WARN_TOKENS,
    ENGINE_VERSION,
    DaemonAlreadyRunningError,
    EpochColdVault,
    RasenDaemonRunner,
    RasenEngine,
    RasenKernel,
    RoiLedger,
    SingleInstanceLock,
    StarPanelBridgePlugin,
    ThermalRadar,
    TriggerPin,
    TypedIntention,
    register_builtin_plugins,
)
from rasen_fuukin.bridges.mcp_stdio import SERVER_VERSION
from rasen_fuukin.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_BUILTIN_PLUGINS = {
    "builtin_probes",
    "pm_bench",
    "companion",
    "roi_ledger",
    "epoch_vault",
    "thermal_radar",
    "hybrid_matcher",
    "bootstrap_importer",
}


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        code = cli_main(argv)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestV040GrandFusionGate(unittest.TestCase):
    def test_v040_version_exports_and_dual_mode_6_plugins(self) -> None:
        self.assertEqual(rasen_fuukin.__version__, "0.6.0")
        self.assertEqual(ENGINE_VERSION, "0.6.0")
        self.assertEqual(SERVER_VERSION, "0.6.0")

        pyproject_raw = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        if tomllib is not None:
            pyproject = tomllib.loads(pyproject_raw)
            project = pyproject["project"]
            self.assertEqual(project["version"], "0.6.0")
            self.assertEqual(project["dependencies"], [])
            self.assertEqual(
                set(project["entry-points"]["rasen_fuukin.plugins"].keys()),
                EXPECTED_BUILTIN_PLUGINS,
            )
        else:
            self.assertIn('version = "0.6.0"', pyproject_raw)
            self.assertIn("dependencies = []", pyproject_raw)
        self.assertEqual(set(BUILTIN_PLUGIN_FACTORIES.keys()), EXPECTED_BUILTIN_PLUGINS)

        with tempfile.TemporaryDirectory() as tmp:
            bare_kernel = RasenKernel(home=tmp, disable_plugins=True)
            self.assertEqual(register_builtin_plugins(bare_kernel), [])
            self.assertEqual(bare_kernel.status()["loaded_plugins"], [])

            full_kernel = RasenKernel(home=tmp, disable_plugins=False)
            records = register_builtin_plugins(full_kernel)
            self.assertEqual(len(records), 8)
            self.assertEqual({r.name for r in records}, EXPECTED_BUILTIN_PLUGINS)
            self.assertTrue(all(r.status == "loaded" for r in records))
            self.assertEqual(
                set(full_kernel.status()["loaded_plugins"]),
                EXPECTED_BUILTIN_PLUGINS,
            )

    def test_engine_grand_fusion_roi_epoch_thermal_and_pulse_banner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home_dir = root / "home"
            transcript = root / "session.jsonl"
            now_epoch = 1_760_000_220.0
            transcript.write_text(
                json.dumps(
                    {
                        "role": "user",
                        "content": "请提醒我明天下午检查版本封板",
                        "usage": {"total_tokens": 185_000},
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            os.utime(transcript, (now_epoch - 210.0, now_epoch - 210.0))

            with RasenEngine(home=home_dir, disable_plugins=False) as engine:
                self.assertIsInstance(engine.roi, RoiLedger)
                self.assertIsInstance(engine.epoch_vault, EpochColdVault)
                self.assertIsInstance(engine.thermal_radar, ThermalRadar)

                # 1. ROI ledger 7-decimal accounting
                entry = engine.roi.record_event(
                    "fuzetsu",
                    prompt_tokens=4_000,
                    cached_l0_tokens=3_000,
                    completion_tokens=400,
                    saved_flagship_tokens=8_000,
                    cliff_200k_avoided=True,
                    intent_id="int_old",
                )
                self.assertEqual(len(entry["net_roi_usd"].split(".")[1]), 7)
                self.assertGreater(entry["net_roi_nano"], 0)

                # 2. Epoch cold vault: active protected, old terminal sealed & losslessly restored with HMAC reseal
                active = TypedIntention(
                    intent_id="int_active",
                    domain="proj",
                    title="Keep watching active release gate",
                    scope="repo:rasen",
                    pin=TriggerPin(kind="time_window", target="clock", predicate={}),
                    status="watching",
                    created_at="2026-09-01T00:00:00Z",
                    updated_at="2026-09-01T00:00:00Z",
                )
                old_terminal = TypedIntention(
                    intent_id="int_old",
                    domain="proj",
                    title="Old completed milestone",
                    scope="repo:rasen",
                    pin=TriggerPin(kind="time_window", target="clock", predicate={}),
                    status="enacted",
                    evidence_note="verified",
                    created_at="2026-09-01T00:00:00Z",
                    updated_at="2026-09-01T00:00:00Z",
                )
                engine.commit_intention(active)
                engine.commit_intention(old_terminal)

                assert engine.epoch_vault is not None
                scan = engine.epoch_vault.scan_candidates(
                    older_than_days=14,
                    now_iso="2026-11-28T00:00:00Z",
                )
                self.assertEqual(scan["intention_ids"], ["int_old"])
                self.assertEqual(scan["protected_active_count"], 1)

                sealed = engine.epoch_vault.seal_epoch(
                    older_than_days=14,
                    now_iso="2026-11-28T00:00:00Z",
                )
                self.assertTrue(sealed["sealed"])
                self.assertIsNone(engine.cylinder.get("int_old"))
                self.assertIsNotNone(engine.cylinder.get("int_active"))

                # 3. Thermal radar probe (COOLING_WINDOW + 185K cliff WARNING)
                probe = engine.probe_transcript(transcript, now_epoch=now_epoch)
                self.assertEqual(probe["thermal_state"], "COOLING_WINDOW")
                self.assertAlmostEqual(probe["remaining_ttl_sec"], 40.0, places=1)
                self.assertTrue(probe["cliff_warning"])
                self.assertEqual(probe["cliff_level"], "WARNING")

                # 4. Engine status & industrial pulse banner
                st = engine.status(now_iso="2026-11-28T19:40:00Z")
                self.assertEqual(st["version"], "0.6.0")
                self.assertEqual(st["economics"]["entries"], 1)
                self.assertEqual(st["economics"]["net_roi_usd"], entry["net_roi_usd"])
                self.assertTrue(st["cold_vault"]["available"])
                self.assertTrue(st["cold_vault"]["ok"])
                self.assertEqual(st["cold_vault"]["epoch_count"], 1)
                self.assertEqual(st["cold_vault"]["sealed_intentions"], 1)
                self.assertEqual(st["thermal"]["thermal_state"], "COOLING_WINDOW")
                self.assertEqual(st["thermal"]["cache_safe_ttl_sec"], CACHE_SAFE_TTL_SEC)
                self.assertEqual(st["thermal"]["cliff_warn_tokens"], CLIFF_WARN_TOKENS)
                self.assertEqual(st["thermal"]["cliff_hard_tokens"], CLIFF_HARD_TOKENS)

                banner = engine.render_pulse_banner(now_iso="2026-11-28T19:40:00Z")
                self.assertIn("Rasen-Fuukin v0.6.0", banner)
                self.assertIn(entry["net_roi_usd"], banner)
                self.assertIn("Cold Vault:", banner)
                self.assertIn("epochs=1", banner)
                self.assertIn("Thermal Radar:", banner)
                self.assertIn("COOLING_WINDOW", banner)
                self.assertIn("/250s", banner)

                # 5. Restore epoch verifies automatic HMAC reseal callback
                restored = engine.epoch_vault.restore_epoch(sealed["epoch_id"])
                self.assertTrue(restored["ok"])
                self.assertEqual(restored["restored_intentions"], 1)
                self.assertEqual(restored["resealed_count"], 1)
                self.assertIsNotNone(engine.cylinder.get("int_old"))
                seals_check = engine.verify_seals()
                self.assertTrue(seals_check["ok"])
                self.assertEqual(seals_check["checked"], 2)

                # 6. Star panel bridge snapshot & radar markers
                bridge = StarPanelBridgePlugin(engine=engine)
                snap = bridge.collect_deck_snapshot(now_iso="2026-11-28T19:40:00Z")
                self.assertEqual(snap["economics"]["net_roi_usd"], entry["net_roi_usd"])
                self.assertEqual(snap["cold_vault"]["epoch_count"], 1)
                self.assertEqual(snap["cold_vault"]["sealed_intentions"], 1)
                self.assertEqual(snap["thermal"]["thermal_state"], "COOLING_WINDOW")
                self.assertEqual(snap["thermal"]["cache_safe_ttl_sec"], 250.0)
                self.assertAlmostEqual(snap["thermal"]["remaining_ttl_sec"], 40.0, places=1)
                self.assertGreater(snap["thermal"]["cooling_fraction"], 0.0)
                self.assertEqual(snap["radar"]["thermal_state"], "COOLING_WINDOW")
                markers = bridge.build_radar_markers(now_iso="2026-11-28T19:40:00Z")
                marker_ids = {m["id"] for m in markers}
                self.assertIn("rasen:budget", marker_ids)
                self.assertIn("rasen:whispers", marker_ids)
                self.assertIn("rasen:thermal", marker_ids)

    def test_cli_v040_roi_epoch_radar_and_daemon_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home_dir = str(root / "home")
            transcript = root / "chat.jsonl"
            now_epoch = 1_760_000_300.0
            transcript.write_text(
                json.dumps(
                    {
                        "role": "user",
                        "content": "下周记得检查部署清单",
                        "usage": {"total_tokens": 205_000},
                    },
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            os.utime(transcript, (now_epoch - 220.0, now_epoch - 220.0))

            # 1. roi set-pricing -> record -> status
            code, out, err = _run_cli(
                [
                    "--home",
                    home_dir,
                    "--json",
                    "roi",
                    "set-pricing",
                    "--flagship-input",
                    "3.00",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["pricing"]["flagship_input"], "3.00")

            code, out, err = _run_cli(
                [
                    "--home",
                    home_dir,
                    "--json",
                    "roi",
                    "record",
                    "--role",
                    "torchbearer",
                    "--prompt-tokens",
                    "2000",
                    "--cached-l0-tokens",
                    "1500",
                    "--completion-tokens",
                    "200",
                    "--saved-flagship-tokens",
                    "6000",
                    "--cliff-200k-avoided",
                ]
            )
            self.assertEqual(code, 0, err)
            rec = json.loads(out)
            self.assertGreater(rec["net_roi_nano"], 0)

            code, out, err = _run_cli(["--home", home_dir, "--json", "roi", "status"])
            self.assertEqual(code, 0, err)
            roi_st = json.loads(out)
            self.assertEqual(roi_st["entries"], 1)
            self.assertEqual(len(roi_st["net_roi_usd"].split(".")[1]), 7)

            # 2. Seed an old terminal intention, then run epoch scan|seal|verify|restore
            with RasenEngine(home=home_dir) as eng:
                eng.commit_intention(
                    TypedIntention(
                        intent_id="cli_old_1",
                        domain="infra",
                        title="Archived release check",
                        scope="infra:ci",
                        pin=TriggerPin(kind="time_window", target="clock", predicate={}),
                        status="enacted",
                        evidence_note="done",
                        created_at="2026-08-01T00:00:00Z",
                        updated_at="2026-08-01T00:00:00Z",
                    )
                )

            code, out, err = _run_cli(
                [
                    "--home",
                    home_dir,
                    "--json",
                    "epoch",
                    "scan",
                    "--older-than-days",
                    "14",
                    "--now",
                    "2026-11-28T00:00:00Z",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["intention_ids"], ["cli_old_1"])

            code, out, err = _run_cli(
                [
                    "--home",
                    home_dir,
                    "--json",
                    "epoch",
                    "seal",
                    "--older-than-days",
                    "14",
                    "--now",
                    "2026-11-28T00:00:00Z",
                ]
            )
            self.assertEqual(code, 0, err)
            sealed = json.loads(out)
            self.assertTrue(sealed["sealed"])
            epoch_id = sealed["epoch_id"]

            code, out, err = _run_cli(["--home", home_dir, "--json", "epoch", "verify"])
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["ok"])

            code, out, err = _run_cli(
                ["--home", home_dir, "--json", "epoch", "restore", epoch_id]
            )
            self.assertEqual(code, 0, err)
            restored = json.loads(out)
            self.assertEqual(restored["restored_intentions"], 1)
            self.assertEqual(restored["resealed_count"], 1)

            code, out, err = _run_cli(["--home", home_dir, "--json", "vault", "verify-seals"])
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["ok"])

            # 3. radar probe & sync
            code, out, err = _run_cli(
                [
                    "--home",
                    home_dir,
                    "--json",
                    "radar",
                    "probe",
                    str(transcript),
                    "--now-epoch",
                    str(now_epoch),
                ]
            )
            self.assertEqual(code, 0, err)
            probe = json.loads(out)
            self.assertEqual(probe["thermal_state"], "COOLING_WINDOW")
            self.assertTrue(probe["cliff_critical"])

            code, out, err = _run_cli(
                [
                    "--home",
                    home_dir,
                    "--json",
                    "radar",
                    "sync",
                    str(transcript),
                    "--now-epoch",
                    str(now_epoch),
                ]
            )
            self.assertEqual(code, 0, err)
            sync_res = json.loads(out)
            self.assertTrue(sync_res["synced"])
            self.assertGreater(sync_res["bytes_read"], 0)

            # 4. daemon run-once & start (--max-ticks 1) + single-instance lock contention
            code, out, err = _run_cli(["--home", home_dir, "--json", "daemon", "run-once"])
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["ok"])

            lock_file = root / "daemon.lock"
            code, out, err = _run_cli(
                [
                    "--home",
                    home_dir,
                    "--json",
                    "daemon",
                    "start",
                    "--interval",
                    "0.01",
                    "--max-ticks",
                    "1",
                    "--lock-path",
                    str(lock_file),
                ]
            )
            self.assertEqual(code, 0, err)
            dm_res = json.loads(out)
            self.assertTrue(dm_res["ok"])
            self.assertGreaterEqual(dm_res["ticks"], 1)
            self.assertFalse(lock_file.exists())

            with SingleInstanceLock(lock_file):
                code, _out, err = _run_cli(
                    [
                        "--home",
                        home_dir,
                        "daemon",
                        "start",
                        "--interval",
                        "0.01",
                        "--max-ticks",
                        "1",
                        "--lock-path",
                        str(lock_file),
                    ]
                )
                self.assertEqual(code, 2)
                self.assertIn("Error:", err)

            # 5. status pulse banner human output
            code, out, err = _run_cli(["--home", home_dir, "status"])
            self.assertEqual(code, 0, err)
            self.assertIn("Rasen-Fuukin v0.6.0", out)
            self.assertIn("ROI Ledger:", out)
            self.assertIn("Cold Vault:", out)
            self.assertIn("Thermal Radar:", out)

    def test_v040_clean_room_zero_leak_and_wintypes_guard(self) -> None:
        forbidden_tokens = [
            "C:" + "\\Users\\",
            "/Users" + "/",
            "orion" + "_private",
            "shinobu" + "_private",
        ]
        src_root = REPO_ROOT / "rasen_fuukin"
        for py_file in sorted(src_root.rglob("*.py")):
            text = py_file.read_text(encoding="utf-8")
            for token in forbidden_tokens:
                self.assertNotIn(token, text, f"Forbidden literal leaked in {py_file}")

            tree = ast.parse(text, filename=str(py_file))
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module == "ctypes":
                    names = [alias.name for alias in node.names]
                    self.assertNotIn(
                        "wintypes",
                        names,
                        f"Top-level ctypes.wintypes import forbidden in {py_file}",
                    )


if __name__ == "__main__":
    unittest.main()
