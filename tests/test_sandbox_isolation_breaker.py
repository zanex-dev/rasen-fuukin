"""Black-box isolation, circuit and lifecycle contracts for Fuzetsu."""

import json
import threading
import time
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from rasen_fuukin.core import TriggerPin, TypedIntention
from rasen_fuukin.engine import RasenEngine
from rasen_fuukin.fuzetsu import FuzetsuSandbox

NOW = "2026-12-07T00:00:00Z"


def intent(target="ci"):
    return TypedIntention(intent_id="i", domain="proj", title="Check", scope="test",
                          pin=TriggerPin(kind="state_delta", target=target, predicate={}))


class SandboxIsolationTests(unittest.TestCase):
    def setUp(self):
        self.sandboxes, self.events = [], []
        self.pool = ThreadPoolExecutor(max_workers=8)

    def tearDown(self):
        for event in self.events:
            event.set()
        self.pool.shutdown(wait=True)
        for sandbox in self.sandboxes:
            self.idle(sandbox)
            sandbox.close()

    def sandbox(self, **kwargs):
        sandbox = FuzetsuSandbox(**kwargs)
        self.sandboxes.append(sandbox)
        return sandbox

    def event(self):
        event = threading.Event()
        self.events.append(event)
        return event

    def idle(self, sandbox):
        deadline = time.monotonic() + 2
        while sandbox.inflight_counts()["total"] and time.monotonic() < deadline:
            time.sleep(0.001)
        self.assertEqual(sandbox.inflight_counts()["total"], 0)

    def check(self, sandbox, status, target="ci"):
        result = sandbox.stage(intent(target), NOW)
        self.assertEqual(result.raw_facts["probe_status"], status)
        self.assertEqual((result.has_delta, result.delta_summary, result.estimated_voi), (False, "", 0.0))
        return result.raw_facts

    def test_invalid_facts_never_escape(self):
        sandbox = self.sandbox()
        cycle = {}; cycle["self"] = cycle
        deep = {}
        for _ in range(7):
            deep = {"x": deep}
        for facts in ({"x": threading.Lock()}, cycle, deep, {"x": list(range(1024))},
                      {"x": "x" * 65536}, {"x": b"a"}, {"x": {1}}, {"x": (1,)},
                      {"x": float("nan")}, {"x": float("inf")}, {1: "x"}, {"x": "\ud800"}):
            sandbox.register_probe("ci", lambda _, facts=facts: {"facts": facts})
            result = self.check(sandbox, "invalid_result")
            self.assertTrue({"target", "phase", "reason", "error"} <= result.keys())
        for payload in ({"facts": []}, {"has_delta": 1}, {"summary": "\ud800"},
                        {"summary": "\u4e2d" * 22000}, {"has_delta": True, "voi": True},
                        {"has_delta": True, "voi": float("inf")}):
            sandbox.register_probe("ci", lambda _, payload=payload: payload)
            self.check(sandbox, "invalid_result")

    def test_limits_shared_values_and_unforgeable_detached_status(self):
        sandbox = self.sandbox(max_fact_depth=1, max_fact_items=8, max_fact_bytes=1024)
        sandbox.register_probe("ci", lambda _: {"facts": {"x": "x" * 1016}, "summary": "s" * 1024})
        self.assertEqual(len(json.dumps(sandbox.stage(intent(), NOW).raw_facts, separators=(",", ":"))), 1024)
        shared = [1]
        sandbox = self.sandbox(max_fact_items=8)
        def probe(snapshot):
            object.__setattr__(snapshot, "intent_id", "other")
            return {"facts": {"a": shared, "b": shared, "probe_status": "timeout"}}
        sandbox.register_probe("ci", probe)
        result = sandbox.stage(intent(), NOW)
        shared.append(2)
        self.assertEqual(result.raw_facts, {"a": [1], "b": [1], "probe_status": "timeout"})
        snapshot = sandbox.status()
        self.assertEqual((snapshot["totals"]["ok"], snapshot["totals"]["timeout"]), (1, 0))
        json.dumps(snapshot, allow_nan=False)
        snapshot["targets"]["ci"]["stats"]["ok"] = 99
        self.assertEqual(sandbox.status()["targets"]["ci"]["stats"]["ok"], 1)
        self.assertEqual(result.intent_id, "i")
        with RasenEngine(db_path=":memory:", sandbox=sandbox, load_plugins=False) as engine:
            engine.commit_intention(intent())
            self.assertEqual(engine.idle_tick(now_iso=NOW)["hold_silent"][0]["briefing"]["intent_id"], "i")
        shared.extend([3, 4])
        self.check(sandbox, "invalid_result")

    def test_snapshot_and_fact_iteration_share_worker_timeout(self):
        for phase in ("snapshot", "facts"):
            release, entered = self.event(), self.event()
            class Blocking(dict):
                def __deepcopy__(self, memo):
                    entered.set(); release.wait()
                    return {}
                def items(self):
                    entered.set(); release.wait()
                    return super().items()
            sandbox = self.sandbox(default_timeout_sec=0.03)
            item = intent()
            if phase == "snapshot":
                item.pin.predicate["slow"] = Blocking()
            sandbox.register_probe("ci", lambda _: {"facts": Blocking()} if phase == "facts" else {})
            future = self.pool.submit(sandbox.stage, item, NOW)
            self.assertTrue(entered.wait(1))
            self.assertEqual(future.result(0.5).raw_facts["probe_status"], "timeout")
            release.set(); self.idle(sandbox)

    def test_snapshot_cancellation_prevents_probe_start(self):
        for operation in ("close", "unregister_probe", "timeout"):
            release, entered = self.event(), self.event()
            class Blocking(dict):
                def __deepcopy__(self, memo):
                    entered.set()
                    release.wait()
                    return {}
            sandbox = self.sandbox(default_timeout_sec=0.1)
            item = intent()
            item.pin.predicate["slow"] = Blocking()
            probe = Mock(return_value={})
            sandbox.register_probe("ci", probe)
            future = self.pool.submit(sandbox.stage, item, NOW)
            self.assertTrue(entered.wait(1))
            if operation != "timeout":
                getattr(sandbox, operation)(*(["ci"] if operation == "unregister_probe" else []))
            self.assertEqual(future.result(1).raw_facts["probe_status"],
                             "timeout" if operation == "timeout" else "cancelled")
            release.set()
            self.idle(sandbox)
            probe.assert_not_called()

    def test_injected_clock_never_holds_sandbox_lock(self):
        for operation in ("status", "stage", "finish"):
            entered, release = self.event(), self.event()
            def clock():
                if not entered.is_set() and (operation != "finish" or threading.current_thread().name == "fuzetsu-probe"):
                    entered.set()
                    release.wait()
                return 100.0
            sandbox = self.sandbox(clock=clock, default_timeout_sec=1)
            sandbox.register_probe("ci", lambda _: {})
            sandbox.register_probe("other", lambda _: {})
            future = self.pool.submit(sandbox.status if operation == "status" else sandbox.stage,
                                      *(() if operation == "status" else (intent(), NOW)))
            try:
                self.assertTrue(entered.wait(1))
                other = self.pool.submit(sandbox.stage, intent("other"), NOW)
                self.assertFalse(other.result(0.5).has_delta)
                self.pool.submit(sandbox.close).result(0.5)
            finally:
                release.set()
            future.result(1)

    def test_clock_error_during_finish_releases_worker_and_wakes_waiter(self):
        def clock():
            if threading.current_thread().name == "fuzetsu-probe":
                raise RuntimeError("broken clock")
            return 100.0
        sandbox = self.sandbox(clock=clock, timeout_circuit_threshold=1)
        sandbox.register_probe("ci", Mock(side_effect=ValueError("probe failed")))
        future = self.pool.submit(sandbox.stage, intent(), NOW)
        facts = future.result(1).raw_facts
        self.assertEqual((facts["probe_status"], facts["phase"], facts["error_type"]),
                         ("error", "clock", "RuntimeError"))
        self.idle(sandbox)
        sandbox.close()

    def test_woken_stage_never_calls_injected_clock_again(self):
        for outcome in ("ok", "cancelled"):
            with self.subTest(outcome=outcome):
                clock_release, probe_release, entered = self.event(), self.event(), self.event()
                calls = [0]
                def clock():
                    if threading.current_thread().name != "fuzetsu-probe":
                        calls[0] += 1
                        if calls[0] > 1:
                            clock_release.wait()
                    return 100.0
                def probe(_):
                    entered.set()
                    if outcome != "ok":
                        probe_release.wait()
                    return {}
                sandbox = self.sandbox(clock=clock, default_timeout_sec=0.1)
                sandbox.register_probe("ci", probe)
                future = self.pool.submit(sandbox.stage, intent(), NOW)
                try:
                    self.assertTrue(entered.wait(1))
                    if outcome == "cancelled":
                        sandbox.close()
                    facts = future.result(0.5).raw_facts
                    self.assertEqual(facts.get("probe_status", "ok"), outcome)
                    self.assertEqual(calls[0], 1)
                finally:
                    sandbox.close()
                    clock_release.set()
                    probe_release.set()
                self.idle(sandbox)

    def test_timeout_longer_than_cooldown_keeps_full_cooldown(self):
        for mode in ("default", "advancing", "raising"):
            with self.subTest(mode=mode):
                release = self.event()
                now, reads = [100.0], [0]
                def clock():
                    if threading.current_thread().name != "fuzetsu-probe":
                        reads[0] += 1
                        if mode == "raising" and reads[0] == 2:
                            raise RuntimeError("timeout clock failed")
                    return now[0]
                def probe(_):
                    if mode == "advancing":
                        now[0] += 1.0
                    release.wait()
                    return {}
                sandbox = self.sandbox(default_timeout_sec=0.15, timeout_circuit_threshold=1,
                                       timeout_circuit_cooldown_sec=0.1,
                                       clock=time.monotonic if mode == "default" else clock)
                probe_calls = Mock(side_effect=probe)
                sandbox.register_probe("ci", probe_calls)
                try:
                    self.check(sandbox, "timeout")
                    facts = self.check(sandbox, "circuit_open")
                    self.assertGreater(facts["remaining_sec"], 0)
                    self.assertEqual(probe_calls.call_count, 1)
                    if mode != "default":
                        self.assertAlmostEqual(facts["remaining_sec"], 0.1)
                        self.assertEqual(reads[0], 3)
                finally:
                    release.set()
                    self.idle(sandbox)

    def test_circuit_budget_and_unique_half_open_success(self):
        now, block = [100.0], [self.event()]
        entered = self.event()
        sandbox = self.sandbox(default_timeout_sec=0.2, max_inflight=2, max_inflight_per_target=2,
                               timeout_circuit_threshold=2, clock=lambda: now[0])
        def probe(_):
            entered.set(); block[0].wait()
            return {}
        sandbox.register_probe("ci", probe)
        self.check(sandbox, "timeout"); self.check(sandbox, "timeout")
        with patch("rasen_fuukin.fuzetsu.sandbox.threading.Thread.start") as start:
            self.assertEqual(self.check(sandbox, "circuit_open")["remaining_sec"], 30)
            start.assert_not_called()
        now[0] += 30
        self.check(sandbox, "busy")
        self.assertFalse(sandbox.status()["targets"]["ci"]["half_open_inflight"])
        block[0].set(); self.idle(sandbox)
        block[0] = self.event(); entered.clear()
        trial = self.pool.submit(sandbox.stage, intent(), NOW)
        self.assertTrue(entered.wait(1))
        competitors = [self.pool.submit(self.check, sandbox, "circuit_open") for _ in range(6)]
        self.assertTrue(all(f.result(1)["remaining_sec"] == 0 for f in competitors))
        self.assertTrue(sandbox.status()["targets"]["ci"]["half_open_inflight"])
        block[0].set()
        self.assertFalse(trial.result(1).has_delta)
        state = sandbox.status()["targets"]["ci"]
        self.assertEqual((state["circuit_state"], state["consecutive_timeouts"]), ("closed", 0))

    def test_half_open_failures_reopen_full_cooldown(self):
        now, mode, release = [0.0], ["timeout"], self.event()
        sandbox = self.sandbox(default_timeout_sec=0.03, timeout_circuit_threshold=1, clock=lambda: now[0])
        def probe(_):
            if mode[0] == "timeout":
                release.wait()
            if mode[0] == "error":
                raise TypeError("one invocation")
            return None
        sandbox.register_probe("ci", probe)
        self.check(sandbox, "timeout")
        release.set(); self.idle(sandbox)
        for outcome in ("error", "invalid_result", "timeout"):
            now[0] += 30; mode[0] = outcome; release.clear()
            self.check(sandbox, outcome)
            state = sandbox.status()["targets"]["ci"]
            self.assertEqual((state["circuit_state"], state["remaining_sec"]), ("open", 30))
            self.assertEqual(state["consecutive_timeouts"], int(outcome == "timeout"))

    def test_cooperative_cancellation_and_closed_priority(self):
        for operation in ("timeout", "unregister_probe", "close"):
            entered, observed, release = self.event(), self.event(), self.event()
            sandbox = self.sandbox(default_timeout_sec=0.03 if operation == "timeout" else 1)
            def probe(_, cancel):
                entered.set()
                if cancel.wait(1):
                    observed.set()
                release.wait()
                return {}
            sandbox.register_probe("ci", probe, cooperative=True)
            future = self.pool.submit(sandbox.stage, intent(), NOW)
            self.assertTrue(entered.wait(1))
            if operation != "timeout":
                getattr(sandbox, operation)(*(["ci"] if operation == "unregister_probe" else []))
            expected = "timeout" if operation == "timeout" else "cancelled"
            self.assertEqual(future.result(0.5).raw_facts["probe_status"], expected)
            self.assertTrue(observed.wait(1))
            sandbox.unregister_probe("ci"); sandbox.close(); sandbox.close()
            release.set(); self.idle(sandbox)
            self.assertEqual(sandbox.status()["totals"][expected], 1)
            self.check(sandbox, "closed", "missing")
            self.assertRaisesRegex(RuntimeError, "FuzetsuSandbox is closed", sandbox.register_probe, "ci", lambda _: {})

    def test_registration_generation_and_unregistered_fallback(self):
        old, entered, stuck = self.event(), self.event(), self.event()
        sandbox = self.sandbox(timeout_circuit_threshold=1)
        def original(_):
            entered.set(); old.wait()
            return {}
        sandbox.register_probe("ci", original)
        future = self.pool.submit(sandbox.stage, intent(), NOW)
        self.assertTrue(entered.wait(1))
        sandbox.register_probe("ci", lambda _: stuck.wait(), timeout_sec=0.03)
        self.check(sandbox, "timeout")
        old.set(); self.assertFalse(future.result(1).has_delta)
        self.assertEqual(sandbox.status()["targets"]["ci"]["circuit_state"], "open")
        self.assertTrue(sandbox.unregister_probe("ci"))
        self.assertFalse(sandbox.unregister_probe("ci"))
        self.assertEqual(sandbox.stage(intent(), NOW).raw_facts["probe_status"], "default_ready")

    def test_parameter_validation_and_hostile_exception_formatting(self):
        for name, minimum in (("max_fact_depth", 1), ("max_fact_items", 8), ("max_fact_bytes", 1024),
                              ("timeout_circuit_threshold", 1)):
            for value, error in ((True, TypeError), (1.5, TypeError), (minimum - 1, ValueError)):
                self.assertRaises(error, FuzetsuSandbox, **{name: value})
        for value in (True, 0, float("inf"), float("nan")):
            self.assertRaises((TypeError, ValueError), FuzetsuSandbox, timeout_circuit_cooldown_sec=value)
        self.assertRaises(TypeError, FuzetsuSandbox, clock=None)
        sandbox = self.sandbox(timeout_circuit_threshold=1)
        self.assertRaises(TypeError, sandbox.register_probe, "ci", lambda _: {}, cooperative=1)
        class BadText(str):
            def encode(self, *args, **kwargs):
                raise RuntimeError("bad encoder")
        class BadError(TypeError):
            def __str__(self):
                if self.args:
                    return self.args[0]
                raise RuntimeError("bad formatter")
        for exc in (BadError(), BadError(BadText("\u4e2d" * 300)), TypeError("\u4e2d" * 300)):
            probe = Mock(side_effect=exc)
            sandbox.register_probe("ci", probe)
            self.assertLessEqual(len(self.check(sandbox, "error")["error"].encode("utf-8")), 256)
            probe.assert_called_once_with(intent())
            self.assertEqual((sandbox.status()["totals"]["timeout"], sandbox.status()["circuits"]), (0, {}))

    def test_engine_owns_only_its_default_sandbox(self):
        shared = self.sandbox()
        for supplied in (None, shared):
            with RasenEngine(db_path=":memory:", sandbox=supplied, load_plugins=False) as engine:
                sandbox = engine.sandbox
            self.assertEqual(sandbox.status()["closed"], supplied is None)
        with tempfile.TemporaryDirectory() as home:
            with RasenEngine(home=home, load_plugins=False) as engine:
                sandbox = engine.sandbox
                bundle = Path(home) / "backup.zip"
                engine.export_bundle(bundle)
                engine.import_bundle(bundle, overwrite=True)
                self.assertIs(engine.sandbox, sandbox)
                with self.assertRaises(FileNotFoundError):
                    engine.import_bundle(Path(home) / "missing.zip", overwrite=True)
                self.assertFalse(sandbox.status()["closed"])
            self.assertTrue(sandbox.status()["closed"])

    def test_hostile_str_subclass_target_never_blocks_lock_or_escapes_deepcopy(self):
        block = threading.Event()
        self.addCleanup(block.set)

        class BlockingStr(str):
            def __deepcopy__(self, memo):
                block.wait(2.0)
                return str.__str__(self)

        class RaisingStr(str):
            def __deepcopy__(self, memo):
                raise RuntimeError("target deepcopy escaped worker")

        for cls in (BlockingStr, RaisingStr):
            with self.subTest(cls=cls.__name__):
                sandbox = self.sandbox(default_timeout_sec=0.02)
                sandbox.register_probe("ci", lambda _i, cancel: (cancel.wait(0.5), {})[1], cooperative=True)
                hostile_intent = TypedIntention(
                    intent_id=cls("intent_hostile"),
                    domain="proj",
                    title=cls("title"),
                    scope=cls("scope"),
                    pin=TriggerPin(kind="state_delta", target=cls("ci"), predicate={}),
                    created_at=NOW,
                    updated_at=NOW,
                )
                t0 = time.monotonic()
                briefing = sandbox.stage(hostile_intent, cls(NOW))
                elapsed = time.monotonic() - t0
                self.assertEqual(briefing.raw_facts["probe_status"], "timeout")
                self.assertIs(type(briefing.raw_facts["target"]), str)
                self.assertLess(elapsed, 0.25)
                self.assertEqual(sandbox.status()["totals"]["timeout"], 1)

    def test_shared_string_amplification_fails_fast_without_large_allocation(self):
        import tracemalloc

        sandbox = self.sandbox(max_fact_bytes=65536)
        chunk = "a" * 65500
        sandbox.register_probe("ci", lambda _: {"has_delta": True, "summary": "ok", "facts": {"x": [chunk] * 512}})
        tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            briefing = sandbox.stage(intent(), NOW)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(briefing.raw_facts["probe_status"], "invalid_result")
        self.assertLess(peak, 1024 * 1024)
