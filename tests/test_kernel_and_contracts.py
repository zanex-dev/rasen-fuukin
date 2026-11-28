"""Unit tests for rasen-fuukin contracts and three-slot fault-isolated microkernel."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import json
import math
import os
from pathlib import Path
import tempfile
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]
import unittest
from unittest import mock

import rasen_fuukin
from rasen_fuukin.core import (
    ENV_DISABLE_PLUGINS,
    ENV_DISABLED_PLUGINS,
    ENV_HOME,
    GATE_OUTCOMES,
    INTENTION_STATUSES,
    LOCKED_DOMAINS,
    PIN_KINDS,
    PLUGIN_ENTRY_POINT_GROUP,
    PROVIDER_KINDS,
    GateDecision,
    HookBus,
    RasenKernel,
    StagedBriefing,
    TriggerPin,
    TypedIntention,
    WhisperThought,
    get_disabled_plugin_names,
    is_plugins_disabled,
    resolve_rasen_home,
)


class _FakeEntryPoint:
    def __init__(self, name: str, loader) -> None:
        self.name = name
        self._loader = loader

    def load(self):
        return self._loader()


class TestContracts(unittest.TestCase):
    def test_locked_constants(self) -> None:
        self.assertEqual(LOCKED_DOMAINS, ("proj", "infra", "research", "companion", "life"))
        self.assertEqual(PIN_KINDS, ("time_window", "state_delta", "event_cue"))
        self.assertEqual(
            INTENTION_STATUSES,
            ("formed", "watching", "staged", "enacted", "self_cancelled", "expired"),
        )
        self.assertEqual(
            GATE_OUTCOMES,
            ("break_seal", "whisper_pool", "hold_silent", "self_cancel"),
        )
        self.assertEqual(
            PROVIDER_KINDS,
            ("matcher", "card_bridge", "stager", "compiler_runner"),
        )
        self.assertEqual(rasen_fuukin.__version__, "0.6.0")

    def test_all_contracts_frozen_slots_and_json_roundtrip(self) -> None:
        raw_pred = {"branch": "main", "min_commits": 1}
        pin = TriggerPin(
            kind="state_delta",
            target="repo:demo",
            predicate=raw_pred,
            not_before="2026-11-28T00:00:00Z",
            expires_at="2026-12-01T00:00:00Z",
        )
        raw_pred["branch"] = "mutated"
        self.assertEqual(pin.predicate["branch"], "main")

        intention = TypedIntention(
            intent_id="int_001",
            domain="proj",
            title="Check CI green before merge",
            scope="repo:demo",
            pin=pin,
            cancel_cues=("pr_merged", "pr_closed"),
            tags=("ci", "release"),
            salience=0.8,
            urgency=0.6,
            status="watching",
            source_card_id="card_42",
            evidence_note="observed flaky test",
            created_at="2026-11-28T14:00:00Z",
            updated_at="2026-11-28T14:05:00Z",
        )
        briefing = StagedBriefing(
            intent_id="int_001",
            has_delta=True,
            delta_summary="CI passed on latest commit",
            raw_facts={"run_id": 99, "status": "green"},
            estimated_voi=0.72,
            staged_at="2026-11-28T14:10:00Z",
        )
        whisper = WhisperThought(
            thought_id="wh_001",
            intent_id="int_001",
            domain="proj",
            summary="CI is now green on repo:demo",
            staged_payload={"run_id": 99},
            tags=("ci",),
            salience=0.75,
            status="pending",
            created_at="2026-11-28T14:11:00Z",
        )
        decision = GateDecision(
            outcome="whisper_pool",
            net_voi=0.32,
            interruption_cost=0.40,
            threshold=0.65,
            reason="below break_seal threshold",
        )

        for obj in (pin, intention, briefing, whisper, decision):
            self.assertFalse(hasattr(obj, "__dict__"))
            encoded = json.dumps(obj.to_dict())
            decoded = json.loads(encoded)
            rebuilt = type(obj).from_dict(decoded)
            self.assertEqual(rebuilt, obj)

        with self.assertRaises(FrozenInstanceError):
            pin.target = "other"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            intention.status = "staged"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            briefing.has_delta = False  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            whisper.summary = "changed"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            decision.outcome = "break_seal"  # type: ignore[misc]

        d = briefing.to_dict()
        d["raw_facts"]["run_id"] = 12345
        self.assertEqual(briefing.raw_facts["run_id"], 99)

    def test_contract_validation_rejects_invalid_inputs(self) -> None:
        valid_pin = TriggerPin(kind="event_cue", target="mail:inbox", predicate={"from": "alice"})

        with self.assertRaises(ValueError):
            TriggerPin(kind="unknown", target="x", predicate={})
        with self.assertRaises(ValueError):
            TriggerPin(kind="time_window", target="  ", predicate={})
        with self.assertRaises(TypeError):
            TriggerPin(kind="time_window", target="x", predicate="bad")  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            TypedIntention("i1", "invalid_domain", "t", "s", valid_pin)
        with self.assertRaises(ValueError):
            TypedIntention("i1", "proj", "t", "s", valid_pin, status="bogus")
        with self.assertRaises(ValueError):
            TypedIntention("i1", "proj", "t", "s", valid_pin, salience=1.2)
        with self.assertRaises(ValueError):
            TypedIntention("i1", "proj", "t", "s", valid_pin, urgency=-0.1)
        with self.assertRaises(TypeError):
            TypedIntention("i1", "proj", "t", "s", valid_pin, salience=True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            TypedIntention("i1", "proj", "t", "s", valid_pin, tags="single_str")  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            StagedBriefing("i1", "yes", "sum", {}, 0.5, "now")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            StagedBriefing("i1", True, "sum", {}, math.nan, "now")

        with self.assertRaises(ValueError):
            WhisperThought("w1", "i1", "bad_domain", "sum", {}, (), 0.5)
        with self.assertRaises(ValueError):
            WhisperThought("w1", "i1", "life", "sum", {}, (), 1.5)

        with self.assertRaises(ValueError):
            GateDecision("unknown", 0.1, 0.2, 0.5, "bad")
        with self.assertRaises(ValueError):
            GateDecision("hold_silent", 0.1, -0.5, 0.5, "negative cost")
        with self.assertRaises(ValueError):
            GateDecision("hold_silent", math.inf, 0.2, 0.5, "inf voi")


class TestHookBus(unittest.TestCase):
    def test_priority_order_and_fault_isolation(self) -> None:
        bus = HookBus()
        seen: list[str] = []

        def first(payload):
            seen.append(f"first:{payload}")
            return "r1"

        def broken(payload):
            seen.append(f"broken:{payload}")
            raise RuntimeError("boom")

        def last(payload):
            seen.append(f"last:{payload}")
            return "r3"

        bus.register("on_stage", last, plugin_name="p_last", priority=200)
        bus.register("on_stage", first, plugin_name="p_first", priority=10)
        bus.register("on_stage", broken, plugin_name="p_broken", priority=50)

        with self.assertLogs("rasen_fuukin.core.kernel", level="WARNING"):
            res = bus.emit("on_stage", "evt")

        self.assertEqual(seen, ["first:evt", "broken:evt", "last:evt"])
        self.assertEqual(res.results, ("r1", "r3"))
        self.assertFalse(res.ok)
        self.assertEqual(len(res.errors), 1)
        self.assertEqual(res.errors[0].plugin_name, "p_broken")
        self.assertIn("RuntimeError: boom", res.errors[0].error)

        removed = bus.unregister_plugin("p_broken")
        self.assertEqual(removed, 1)
        res2 = bus.emit("on_stage", "evt2")
        self.assertTrue(res2.ok)
        self.assertEqual(res2.results, ("r1", "r3"))


class TestRasenKernel(unittest.TestCase):
    def test_env_helpers_and_home_resolution(self) -> None:
        default_home = resolve_rasen_home(env={})
        self.assertEqual(default_home, (Path.home() / ".rasen_fuukin").resolve())

        env_home = resolve_rasen_home(env={ENV_HOME: "~/custom_rasen_home"})
        self.assertEqual(env_home, Path("~/custom_rasen_home").expanduser().resolve())

        explicit_home = resolve_rasen_home("./override_home", env={ENV_HOME: "~/ignored"})
        self.assertEqual(explicit_home, Path("./override_home").resolve())

        self.assertTrue(is_plugins_disabled({ENV_DISABLE_PLUGINS: "1"}))
        self.assertTrue(is_plugins_disabled({ENV_DISABLE_PLUGINS: "TRUE"}))
        self.assertFalse(is_plugins_disabled({ENV_DISABLE_PLUGINS: "0"}))
        self.assertEqual(
            get_disabled_plugin_names({ENV_DISABLED_PLUGINS: "Alpha, beta; Gamma  delta"}),
            frozenset({"alpha", "beta", "gamma", "delta"}),
        )

    def test_three_slots_and_provider_registry(self) -> None:
        kernel = RasenKernel(env={}, disable_plugins=True)
        matcher = object()
        bridge = object()
        stager = object()
        compiler_runner = lambda system_prompt, user_payload: "{}"

        kernel.register_cli("watch", lambda: 0, help_text="Watch intentions")
        kernel.register_hooks("on_gate", lambda p: p)
        kernel.register_providers(
            matcher=matcher,
            card_bridge=bridge,
            stager=stager,
            compiler_runner=compiler_runner,
            default=True,
        )

        self.assertIsNotNone(kernel.get_cli_command("watch"))
        self.assertEqual(kernel.get_provider("matcher"), matcher)
        self.assertEqual(kernel.get_provider("card_bridge"), bridge)
        self.assertEqual(kernel.get_provider("stager"), stager)
        self.assertEqual(kernel.get_provider("compiler_runner"), compiler_runner)

        with self.assertRaises(ValueError):
            kernel.register_providers("unknown_kind", "x", object())
        with self.assertRaises(ValueError):
            kernel.get_provider("unknown_kind")

    def test_compiler_runner_provider_auto_wires_engine(self) -> None:
        from rasen_fuukin.engine import RasenEngine

        class _FakeCompilerRunner:
            def complete_json(self, system_prompt: str, user_payload: str) -> str:
                return '{"kind": "thought", "summary": "ok", "tags": ["alpha"]}'

        fake_runner = _FakeCompilerRunner()
        explicit_runner = _FakeCompilerRunner()

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "rasen.db"
            kernel = RasenKernel(home=tmp, env={}, disable_plugins=True)
            kernel.register_providers(
                compiler_runner=fake_runner,
                plugin_name="external_runner_plugin",
                default=True,
            )
            engine = RasenEngine(
                db_path=db_path,
                home=tmp,
                kernel=kernel,
                load_plugins=False,
            )
            try:
                self.assertTrue(engine._picker_auto_wired)
                runner = getattr(engine.picker, "runner", None) or getattr(
                    engine.picker, "_runner", None
                )
                self.assertIs(runner, fake_runner)
            finally:
                close_fn = getattr(engine, "close", None)
                if callable(close_fn):
                    close_fn()

            engine_explicit = RasenEngine(
                db_path=db_path,
                home=tmp,
                kernel=kernel,
                compiler_runner=explicit_runner,
                load_plugins=False,
            )
            try:
                self.assertFalse(engine_explicit._picker_auto_wired)
                runner = getattr(engine_explicit.picker, "runner", None) or getattr(
                    engine_explicit.picker, "_runner", None
                )
                self.assertIs(runner, explicit_runner)
            finally:
                close_fn = getattr(engine_explicit, "close", None)
                if callable(close_fn):
                    close_fn()

            bare_kernel = RasenKernel(home=tmp, env={}, disable_plugins=True)
            engine_bare = RasenEngine(
                db_path=db_path,
                home=tmp,
                kernel=bare_kernel,
                load_plugins=False,
            )
            try:
                self.assertFalse(engine_bare._picker_auto_wired)
            finally:
                close_fn = getattr(engine_bare, "close", None)
                if callable(close_fn):
                    close_fn()

    def test_engine_startup_warms_up_ppr_cooccurrence_graph(self) -> None:
        from rasen_fuukin.engine import RasenEngine

        pin = TriggerPin(
            kind="event_cue",
            target="topic:ppr_warmup",
            predicate={"cue": "restart"},
            not_before="2026-11-28T00:00:00Z",
            expires_at="2026-12-05T00:00:00Z",
        )
        intent_a = TypedIntention(
            intent_id="int_ppr_a",
            domain="research",
            title="Link alpha to bridge",
            scope="ppr:demo",
            pin=pin,
            cancel_cues=(),
            tags=("qzxalpha", "qzxbridge"),
            salience=0.8,
            urgency=0.5,
            status="watching",
            source_card_id=None,
            evidence_note="",
            created_at="2026-11-28T10:00:00Z",
            updated_at="2026-11-28T10:00:00Z",
        )
        intent_b = TypedIntention(
            intent_id="int_ppr_b",
            domain="research",
            title="Link bridge to omega",
            scope="ppr:demo",
            pin=pin,
            cancel_cues=(),
            tags=("qzxbridge", "qzxomega"),
            salience=0.8,
            urgency=0.5,
            status="staged",
            source_card_id=None,
            evidence_note="",
            created_at="2026-11-28T10:01:00Z",
            updated_at="2026-11-28T10:01:00Z",
        )

        with mock.patch.dict(os.environ, {"RASEN_FUUKIN_DISABLE_PLUGINS": "0"}), tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "rasen.db"
            engine1 = RasenEngine(db_path=db_path, home=tmp, load_plugins=True)
            try:
                engine1.cylinder.upsert(intent_a)
                engine1.cylinder.upsert(intent_b)
            finally:
                close_fn = getattr(engine1, "close", None)
                if callable(close_fn):
                    close_fn()

            # Simulate restart: fresh engine with new HybridRasenMatcher instance
            engine2 = RasenEngine(db_path=db_path, home=tmp, load_plugins=True)
            try:
                matcher = engine2.kernel.get_provider("matcher")
                self.assertIsNotNone(matcher)
                score = engine2._similarity_fn("qzxalpha", "qzxomega")
                unrelated = engine2._similarity_fn("qzxalpha", "qzxunrelated")
                self.assertGreater(score, 0.0)
                self.assertEqual(unrelated, 0.0)
            finally:
                close_fn = getattr(engine2, "close", None)
                if callable(close_fn):
                    close_fn()

            # Verify startup warmup replays persisted multi-tag records into any matcher provider
            observed: list[tuple[str, ...]] = []

            class _SpyMatcher:
                def observe_cooccurrence(self, tags) -> None:
                    observed.append(tuple(tags))

            spy_kernel = RasenKernel(home=tmp, env={}, disable_plugins=True)
            spy_kernel.register_providers(matcher=_SpyMatcher(), default=True)
            engine3 = RasenEngine(
                db_path=db_path,
                home=tmp,
                kernel=spy_kernel,
                load_plugins=False,
            )
            try:
                self.assertIn(("qzxalpha", "qzxbridge"), observed)
                self.assertIn(("qzxbridge", "qzxomega"), observed)
            finally:
                close_fn = getattr(engine3, "close", None)
                if callable(close_fn):
                    close_fn()

    def test_plugin_rollback_on_failure(self) -> None:
        kernel = RasenKernel(env={}, disable_plugins=True)

        class BrokenPlugin:
            name = "broken_plugin"

            def register_cli(self, k: RasenKernel) -> None:
                k.register_cli("broken_cmd", lambda: None)

            def register_hooks(self, k: RasenKernel) -> None:
                k.register_hooks("on_tick", lambda p: p)

            def register_providers(self, k: RasenKernel) -> None:
                k.register_providers("matcher", "broken_matcher", object())
                raise RuntimeError("stager init failed")

        with self.assertLogs("rasen_fuukin.core.kernel", level="WARNING"):
            rec = kernel.register_plugin(BrokenPlugin())

        self.assertEqual(rec.status, "failed")
        self.assertIn("RuntimeError: stager init failed", rec.error or "")
        self.assertIsNone(kernel.get_cli_command("broken_cmd"))
        self.assertEqual(kernel.hooks.events(), ())
        self.assertIsNone(kernel.get_provider("matcher", "broken_matcher"))
        self.assertEqual(len(kernel.load_errors), 1)

    def test_load_plugins_bare_kernel_and_selective_disable(self) -> None:
        called = False

        def ep_provider(group: str):
            nonlocal called
            called = True
            self.assertEqual(group, PLUGIN_ENTRY_POINT_GROUP)
            return []

        bare = RasenKernel(env={ENV_DISABLE_PLUGINS: "1"})
        self.assertTrue(bare.plugins_disabled)
        self.assertEqual(bare.load_plugins(entry_points_provider=ep_provider), ())
        self.assertFalse(called)

        class GoodPlugin:
            def register_cli(self, k: RasenKernel) -> None:
                k.register_cli("good_cmd", lambda: "ok")

            def register_providers(self, k: RasenKernel) -> None:
                k.register_providers("stager", "good_stager", {"ok": True})

        eps = [
            _FakeEntryPoint("good_plug", lambda: GoodPlugin),
            _FakeEntryPoint("skip_me", lambda: GoodPlugin),
            _FakeEntryPoint("bad_load", lambda: (_ for _ in ()).throw(ImportError("missing dep"))),
        ]

        kernel = RasenKernel(
            env={
                ENV_DISABLE_PLUGINS: "0",
                ENV_DISABLED_PLUGINS: "SKIP_ME",
            }
        )
        with self.assertLogs("rasen_fuukin.core.kernel", level="WARNING"):
            records = kernel.load_plugins(entry_points_provider=lambda _g: eps)

        by_name = {rec.name: rec for rec in records}
        self.assertEqual(by_name["good_plug"].status, "loaded")
        self.assertEqual(by_name["skip_me"].status, "skipped")
        self.assertEqual(by_name["bad_load"].status, "failed")
        self.assertEqual(kernel.get_provider("stager", "good_stager"), {"ok": True})

        snap = kernel.status()
        self.assertEqual(snap["loaded_plugins"], ["good_plug"])
        self.assertEqual(snap["skipped_plugins"], ["skip_me"])
        self.assertIn("bad_load", snap["failed_plugins"])
        self.assertEqual(snap["cli_commands"], ["good_cmd"])

    def test_packaging_and_license_metadata(self) -> None:
        root = Path(__file__).resolve().parent.parent
        pyproject_raw = (root / "pyproject.toml").read_text(encoding="utf-8")
        if tomllib is not None:
            pyproject = tomllib.loads(pyproject_raw)
            self.assertEqual(pyproject["project"]["dependencies"], [])
            self.assertEqual(pyproject["project"]["scripts"]["rasen"], "rasen_fuukin.cli:main")
            self.assertEqual(
                pyproject["project"]["entry-points"]["shinobu.plugins"]["rasen_fuukin"],
                "rasen_fuukin.bridges.shinobu:create_plugin",
            )
        else:
            self.assertIn("dependencies = []", pyproject_raw)
            self.assertIn('rasen = "rasen_fuukin.cli:main"', pyproject_raw)
            self.assertIn('rasen_fuukin = "rasen_fuukin.bridges.shinobu:create_plugin"', pyproject_raw)
        license_text = (root / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("PolyForm Noncommercial License 1.0.0", license_text)


if __name__ == "__main__":
    unittest.main()
