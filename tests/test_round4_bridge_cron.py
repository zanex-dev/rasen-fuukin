"""Round-4 T08 tests: lazy sensor engine, orphan ingest close, cron eval, env isolation."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from rasen_fuukin.bridges.shinobu import RasenShinobuPlugin
from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.cylinder.store import _cron_matches, validate_pin
from rasen_fuukin.engine import RasenEngine


class _MiniBus:
    def __init__(self) -> None:
        self.handlers: dict[str, object] = {}

    def on(self, event_name: str, fn: object) -> str:
        self.handlers[event_name] = fn
        return event_name


class TestRound4BridgeCron(unittest.TestCase):
    def test_register_sensors_is_lazy_and_quiet_after_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = RasenShinobuPlugin(
                home=Path(tmp) / "sensor_lazy",
                load_plugins=False,
                sensor_interval_sec=0.0,
            )
            sensors = plugin.register_sensors(None)
            self.assertIsNone(plugin._engine)

            tick = sensors[plugin.name]
            self.assertIsNone(tick())
            self.assertIsNotNone(plugin._engine)

            plugin.close()
            self.assertIsNone(tick())

    def test_sensor_quiet_when_external_engine_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = RasenEngine(home=Path(tmp) / "ext_closed", load_plugins=False)
            plugin = RasenShinobuPlugin(engine=eng, load_plugins=False, sensor_interval_sec=0.0)
            tick = plugin.register_sensors(None)[plugin.name]
            self.assertIsNone(tick())
            eng.close()
            self.assertIsNone(tick())

    def test_close_retains_orphan_ingest_thread_until_drained(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = RasenShinobuPlugin(
                home=Path(tmp) / "orphan_close",
                load_plugins=False,
                async_ingest=True,
            )
            engine = plugin.get_engine(None)
            started = threading.Event()
            release = threading.Event()

            def _slow_task() -> None:
                started.set()
                release.wait(timeout=5.0)

            self.assertTrue(plugin._submit_async_ingest(_slow_task))
            self.assertTrue(started.wait(timeout=2.0))

            try:
                with self.assertLogs("rasen_fuukin.bridges.shinobu", level="WARNING") as cm1:
                    plugin.close(timeout=0.05)
                self.assertTrue(any("deferring engine close" in msg for msg in cm1.output))
                self.assertIsNotNone(plugin._orphan_ingest_thread)
                self.assertIs(plugin._engine, engine)

                with self.assertLogs("rasen_fuukin.bridges.shinobu", level="WARNING") as cm2:
                    plugin.close(timeout=0.05)
                self.assertTrue(any("deferring engine close" in msg for msg in cm2.output))
                self.assertIsNotNone(plugin._orphan_ingest_thread)
                self.assertIs(plugin._engine, engine)
            finally:
                release.set()

            plugin.close(timeout=2.0)
            self.assertIsNone(plugin._orphan_ingest_thread)
            self.assertIsNone(plugin._engine)

    def test_cron_matches_and_validate_pin(self) -> None:
        # 2026-12-01 is Tuesday (weekday()=1 -> cron dow=2)
        tue_9am = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        tue_915 = datetime(2026, 12, 1, 9, 15, tzinfo=timezone.utc)
        # 2026-12-06 is Sunday (weekday()=6 -> cron dow=0 and 7)
        sun_9am = datetime(2026, 12, 6, 9, 0, tzinfo=timezone.utc)

        self.assertTrue(_cron_matches("0 9 * * *", tue_9am))
        self.assertFalse(_cron_matches("0 9 * * *", tue_915))
        self.assertTrue(_cron_matches("*/15 9 * * 1-5", tue_915))
        self.assertFalse(_cron_matches("*/15 9 * * 1-5", sun_9am))
        self.assertTrue(_cron_matches("0,15 9 1,6 12 *", tue_915))
        self.assertTrue(_cron_matches("0 9 * * 0", sun_9am))
        self.assertTrue(_cron_matches("0 9 * * 7", sun_9am))
        self.assertTrue(_cron_matches("0 9 * * 5-7", sun_9am))

        validate_pin(TriggerPin(kind="time_window", target="sched", predicate={"cron": "*/5 9-17 * * 1-5"}))
        for bad in ("not a cron", "0 9 * *", "60 9 * * *", "0 24 * * *", "0 9 * * 8", "*/0 9 * * *"):
            with self.assertRaises(ValueError):
                validate_pin(TriggerPin(kind="time_window", target="sched", predicate={"cron": bad}))

    def test_schedule_created_cron_fires_and_rearms_without_3600_floor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = RasenEngine(home=Path(tmp) / "cron_sched", load_plugins=False)
            try:
                bus = _MiniBus()
                plugin = RasenShinobuPlugin(engine=eng, load_plugins=False)
                plugin.register_hooks(bus)
                handler = bus.handlers["schedule_created"]
                res = handler({"title": "daily standup", "cron": "0 9 * * *", "id": "standup1"})
                self.assertTrue(res["committed"])

                stored = eng.cylinder.get(res["intent_id"])
                self.assertIsNotNone(stored)
                self.assertEqual(stored.pin.predicate.get("cron"), "0 9 * * *")
                self.assertTrue(stored.pin.predicate.get("repeatable"))
                self.assertEqual(stored.pin.predicate.get("cooldown_sec"), 60)

                # Non-matching minute does not fire
                rep_miss = eng.idle_tick(now_iso="2026-12-01T09:01:00Z")
                self.assertEqual(
                    len(rep_miss["break_seal"]) + len(rep_miss["whisper_pool"]) + len(rep_miss["hold_silent"]),
                    0,
                )

                # Matching minute fires
                rep_hit1 = eng.idle_tick(now_iso="2026-12-01T09:00:00Z")
                total1 = len(rep_hit1["break_seal"]) + len(rep_hit1["whisper_pool"]) + len(rep_hit1["hold_silent"])
                self.assertEqual(total1, 1)

                # High-frequency cron with cooldown_sec=60 rearms after 60s (not blocked by 3600s floor)
                eng.commit_intention(
                    TypedIntention(
                        intent_id="cron_every_2m",
                        domain="life",
                        title="Every two minutes",
                        scope="Heartbeat check",
                        pin=TriggerPin(
                            kind="time_window",
                            target="hb",
                            predicate={"cron": "*/2 * * * *", "repeatable": True, "cooldown_sec": 60},
                        ),
                        urgency=0.95,
                        salience=0.95,
                    )
                )
                hit_a = eng.idle_tick(now_iso="2026-12-01T10:00:00Z", user_state="idle")
                self.assertTrue(any(x["intent"]["intent_id"] == "cron_every_2m" for x in hit_a["break_seal"]))
                hit_b = eng.idle_tick(now_iso="2026-12-01T10:02:00Z", user_state="idle")
                self.assertTrue(any(x["intent"]["intent_id"] == "cron_every_2m" for x in hit_b["break_seal"]))
            finally:
                eng.close()

    def test_cron_timezone_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = RasenEngine(home=Path(tmp) / "cron_tz", load_plugins=False)
            try:
                eng.commit_intention(
                    TypedIntention(
                        intent_id="cron_plus8",
                        domain="life",
                        title="Morning +08:00",
                        scope="Timezone check",
                        pin=TriggerPin(
                            kind="time_window",
                            target="tz_check",
                            predicate={"cron": "0 9 * * *", "tz": "+08:00", "repeatable": True, "cooldown_sec": 60},
                        ),
                        urgency=0.95,
                        salience=0.95,
                    )
                )
                # 01:00Z == 09:00+08:00 -> should match
                due_hit = eng.cylinder.evaluate_due_pins("2026-12-01T01:00:00Z")
                self.assertEqual([item.intent_id for item in due_hit], ["cron_plus8"])
                # 09:00Z == 17:00+08:00 -> should not match
                due_miss = eng.cylinder.evaluate_due_pins("2026-12-01T09:00:00Z")
                self.assertEqual(due_miss, [])
            finally:
                eng.close()

    def test_bridge_env_isolation_with_rasen_home_set(self) -> None:
        try:
            from tests import test_bidirectional_bridges as bridge_tests
        except ImportError:
            import test_bidirectional_bridges as bridge_tests  # type: ignore[import-not-found]

        loader = unittest.defaultTestLoader
        target_name = "test_get_engine_prefer_global_home_and_sibling_reiji_db"
        suite = unittest.TestSuite()
        for group in loader.loadTestsFromModule(bridge_tests):
            for case in group:
                if getattr(case, "_testMethodName", "") == target_name:
                    suite.addTest(case)
        self.assertEqual(suite.countTestCases(), 1)

        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"RASEN_FUUKIN_HOME": str(Path(tmp) / "forced_env")}, clear=False):
                result = unittest.TestResult()
                suite.run(result)
                self.assertTrue(result.wasSuccessful(), msg=f"errors={result.errors}, failures={result.failures}")
                self.assertEqual(result.testsRun, 1)


if __name__ == "__main__":
    unittest.main()
