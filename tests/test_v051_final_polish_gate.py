"""v0.5.1 Final Polish Gate: 7/7 Shared Hub, Auto Reiji Bridge, Dual-Order CLI & Banner v5."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import rasen_fuukin
from rasen_fuukin.bridges import ReijiCardBridge
from rasen_fuukin.bridges.mcp_stdio import SERVER_VERSION
from rasen_fuukin.cli import build_parser, main as cli_main
from rasen_fuukin.engine import ENGINE_VERSION, RasenEngine


REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


class _FakeAvailableReijiBridge(ReijiCardBridge):
    """Deterministic in-memory ReijiCardBridge stub for auto-probe tests."""

    def __init__(self, *, available: bool = True) -> None:
        self._available = available

    @property
    def is_available(self) -> bool:
        return self._available

    def list_foresight_cards(
        self,
        *,
        domain: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        return []

    def recall_for_intention(
        self,
        intent: Any,
        *,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        return []

    def record_intention_resolved(
        self,
        intent: Any,
        *,
        now_iso: str | None = None,
    ) -> bool:
        return True


class TestV051FinalPolishGate(unittest.TestCase):
    def test_v051_version_metadata_and_banner_v5_finalization(self) -> None:
        self.assertEqual(rasen_fuukin.__version__, "0.6.0")
        self.assertEqual(ENGINE_VERSION, "0.6.0")
        self.assertEqual(SERVER_VERSION, "0.6.0")

        pyproject_raw = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        if tomllib is not None:
            pyproject = tomllib.loads(pyproject_raw)
            self.assertEqual(pyproject["project"]["version"], "0.6.0")
            self.assertEqual(pyproject["project"]["dependencies"], [])
        else:
            self.assertIn('version = "0.6.0"', pyproject_raw)
            self.assertIn("dependencies = []", pyproject_raw)

        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        readme_head = readme_text[:1000]
        self.assertIn("v0.6.0", readme_head)
        self.assertIn("Version-0.6.0", readme_head)
        self.assertNotIn("banner.svg", readme_text)
        self.assertFalse((REPO_ROOT / "assets" / "banner.svg").exists())

        data_uri_marker = "data:" + "image/"
        scan_exts = {".py", ".md", ".toml", ".yml", ".yaml", ".svg", ".json"}
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in scan_exts:
                continue
            rel_parts = path.relative_to(REPO_ROOT).parts
            if any(p in {"_versions", ".git", "__pycache__"} or p.endswith(".egg-info") for p in rel_parts):
                continue
            self.assertNotIn(data_uri_marker, path.read_text(encoding="utf-8", errors="ignore"), str(path))

    def test_engine_wires_all_7_sqlite_modules_to_single_shared_hub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=tmp, disable_plugins=True) as engine:
                hub = engine.db_hub
                modules = (
                    engine.cylinder,
                    engine.reservoir,
                    engine.gate,
                    engine.audit_ledger,
                    engine.seals,
                    engine.action_gate,
                    engine.roi,
                )
                for mod in modules:
                    self.assertIs(getattr(mod, "_hub", None), hub)

                conn_ids = {id(hub.connection)}
                for mod in modules:
                    mod_hub = getattr(mod, "_hub", None)
                    self.assertIsNotNone(mod_hub)
                    conn_ids.add(id(mod_hub.connection))
                self.assertEqual(len(conn_ids), 1)

                # Exercise writes across all 7 modules through the unified hub.
                ingest = engine.ingest_turn(
                    "Remember to verify the release tag tomorrow.",
                    now_iso="2026-11-28T10:00:00Z",
                    domain="proj",
                )
                self.assertIn("compiled", ingest)
                proposal = engine.propose_action(
                    intent_id="hub-test",
                    command="git status",
                    summary="check git status",
                )
                self.assertIn("proposal_id", proposal)
                roi_entry = engine.roi.record_event(
                    "fuzetsu",
                    prompt_tokens=100,
                    saved_flagship_tokens=500,
                )
                self.assertIn("net_roi_usd", roi_entry)
                self.assertTrue(engine.verify_audit()["ok"])
                self.assertTrue(engine.verify_seals()["ok"])
            self.assertTrue(engine.db_hub._closed)

        # In-memory DB also shares 7/7 on one hub connection.
        with RasenEngine(db_path=":memory:", disable_plugins=True) as mem_engine:
            hub = mem_engine.db_hub
            for mod in (
                mem_engine.cylinder,
                mem_engine.reservoir,
                mem_engine.gate,
                mem_engine.audit_ledger,
                mem_engine.seals,
                mem_engine.action_gate,
                mem_engine.roi,
            ):
                self.assertIs(getattr(mod, "_hub", None), hub)
        self.assertTrue(mem_engine.db_hub._closed)

    def test_reiji_bridge_auto_probe_respects_plugin_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Auto-wires when load_plugins=True and bridge is available.
            with mock.patch(
                "rasen_fuukin.bridges.reiji.ReijiCardBridge",
                return_value=_FakeAvailableReijiBridge(available=True),
            ):
                with RasenEngine(home=Path(tmp) / "auto", disable_plugins=False, load_plugins=True) as engine:
                    st = engine.status()
                    self.assertTrue(st["card_bridge_connected"])
                    self.assertIsNotNone(engine.card_bridge)
                    self.assertIn("reiji_bridge", st["kernel"]["loaded_plugins"])

            # 2. Bare-core disable_plugins=True blocks auto-probe.
            with mock.patch(
                "rasen_fuukin.bridges.reiji.ReijiCardBridge",
                return_value=_FakeAvailableReijiBridge(available=True),
            ):
                with RasenEngine(home=Path(tmp) / "bare", disable_plugins=True, load_plugins=True) as engine:
                    st = engine.status()
                    self.assertFalse(st["card_bridge_connected"])
                    self.assertIsNone(engine.card_bridge)
                    self.assertNotIn("reiji_bridge", st["kernel"]["loaded_plugins"])

            # 3. ENV disable switch (RASEN_FUUKIN_DISABLE_PLUGINS=1) blocks auto-probe.
            with mock.patch.dict(os.environ, {"RASEN_FUUKIN_DISABLE_PLUGINS": "1"}):
                with mock.patch(
                    "rasen_fuukin.bridges.reiji.ReijiCardBridge",
                    return_value=_FakeAvailableReijiBridge(available=True),
                ):
                    with RasenEngine(home=Path(tmp) / "env_bare", load_plugins=True) as engine:
                        st = engine.status()
                        self.assertFalse(st["card_bridge_connected"])
                        self.assertIsNone(engine.card_bridge)

            # 4. Individual plugin disable (reiji_bridge) blocks auto-probe.
            with mock.patch.dict(
                os.environ,
                {"RASEN_FUUKIN_DISABLE_PLUGINS": "0", "RASEN_FUUKIN_DISABLED_PLUGINS": "reiji_bridge"},
            ):
                with mock.patch(
                    "rasen_fuukin.bridges.reiji.ReijiCardBridge",
                    return_value=_FakeAvailableReijiBridge(available=True),
                ):
                    with RasenEngine(home=Path(tmp) / "per_plugin", load_plugins=True) as engine:
                        st = engine.status()
                        self.assertFalse(st["card_bridge_connected"])
                        self.assertIsNone(engine.card_bridge)

            # 5. Unavailable bridge degrades gracefully.
            with mock.patch(
                "rasen_fuukin.bridges.reiji.ReijiCardBridge",
                return_value=_FakeAvailableReijiBridge(available=False),
            ):
                with RasenEngine(home=Path(tmp) / "unavail", disable_plugins=False, load_plugins=True) as engine:
                    st = engine.status()
                    self.assertFalse(st["card_bridge_connected"])
                    self.assertIsNone(engine.card_bridge)

    def test_cli_dual_order_global_flags_for_top_and_nested_subcommands(self) -> None:
        parser = build_parser()

        # Parser-level coverage across primary and nested subcommands.
        samples = [
            ["status", "--json", "--home", "/tmp/h1", "--db", "/tmp/d1", "--disable-plugins"],
            ["--json", "--home", "/tmp/h1", "status"],
            ["bench", "run", "--json"],
            ["bench", "list-cases", "--json"],
            ["companion", "mcp-config", "--json"],
            ["vault", "list-keys", "--home", "/tmp/h1", "--json"],
            ["approvals", "list", "--home", "/tmp/h1", "--json"],
            ["roi", "status", "--home", "/tmp/h1", "--json"],
            ["epoch", "verify", "--home", "/tmp/h1", "--json"],
            ["radar", "probe", "dummy.jsonl", "--home", "/tmp/h1", "--json"],
            ["daemon", "run-once", "--home", "/tmp/h1", "--json"],
            ["migrate", "--status", "--home", "/tmp/h1", "--json"],
        ]
        for argv in samples:
            ns = parser.parse_args(argv)
            self.assertTrue(ns.json, f"--json lost for argv={argv}")

        # End-to-end CLI execution with trailing --json / --home flags.
        with tempfile.TemporaryDirectory() as tmp:
            rc1, out1, err1 = _run_cli(["status", "--home", tmp, "--json", "--disable-plugins"])
            self.assertEqual(rc1, 0, err1)
            payload1 = json.loads(out1)
            self.assertEqual(payload1["version"], "0.6.0")
            self.assertFalse(payload1["card_bridge_connected"])

            rc2, out2, err2 = _run_cli(["--home", tmp, "--json", "--disable-plugins", "status"])
            self.assertEqual(rc2, 0, err2)
            payload2 = json.loads(out2)
            self.assertEqual(payload2["version"], "0.6.0")

            rc3, out3, err3 = _run_cli(["bench", "list-cases", "--json"])
            self.assertEqual(rc3, 0, err3)
            self.assertTrue(json.loads(out3)["ok"])

            rc4, out4, err4 = _run_cli(["roi", "status", "--home", tmp, "--json", "--disable-plugins"])
            self.assertEqual(rc4, 0, err4)
            self.assertIn("net_roi_usd", json.loads(out4))

            rc5, out5, err5 = _run_cli(["vault", "list-keys", "--home", tmp, "--json", "--disable-plugins"])
            self.assertEqual(rc5, 0, err5)
            self.assertEqual(json.loads(out5)["keys"], [])


if __name__ == "__main__":
    unittest.main()
