"""Black-box regressions for HTTP cleanup, Chinese durations and inflight budgets."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import gc
import io
import threading
import time
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
import warnings

from rasen_fuukin.compiler import CompilerRunnerError, HttpOpenAICompatRunner, TorchPicker
from rasen_fuukin.core import TriggerPin, TypedIntention
from rasen_fuukin.fuzetsu import FuzetsuSandbox
from rasen_fuukin.plugins.probes import make_loopback_json_probe

NOW = "2026-12-06T23:45:00+08:00"


def _intent(target="ci", predicate=None):
    return TypedIntention(
        intent_id="wave1b2", domain="proj", title="Check build", scope="release",
        pin=TriggerPin(kind="state_delta", target=target, predicate=predicate or {}),
        salience=0.8, urgency=0.6,
    )


class Wave1B2Tests(unittest.TestCase):
    def assert_idle(self, sandbox):
        deadline = time.monotonic() + 2
        while sandbox.inflight_counts()["total"] and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(sandbox.inflight_counts()["by_target"], {})
        self.assertEqual(sandbox.inflight_counts()["total"], 0)

    def test_http_errors_close_wrapped_and_exposed_streams_without_gc_warnings(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            for consumer in ("runner", "probe"):
                for separate_fp in (False, True):
                    with self.subTest(consumer=consumer, separate_fp=separate_fp):
                        body = io.BytesIO(b"failure")
                        fp = io.BytesIO(b"exposed") if separate_fp else body
                        error = HTTPError("http://127.0.0.1/status", 503, "Unavailable", {}, body)
                        error.fp = fp
                        opener = Mock(side_effect=error)
                        with patch.object(error, "close", wraps=error.close) as close:
                            if consumer == "runner":
                                runner = HttpOpenAICompatRunner(error.url, opener=opener)
                                with self.assertRaisesRegex(CompilerRunnerError, "HTTP error 503: Unavailable") as raised:
                                    runner.complete_json("system", "{}")
                                self.assertIs(raised.exception.__cause__, error)
                                del runner
                            else:
                                with patch("rasen_fuukin.plugins.probes.urllib.request.build_opener", return_value=Mock(open=opener)):
                                    with self.assertRaises(HTTPError) as raised:
                                        make_loopback_json_probe()(_intent("loopback_json", {"url": error.url}))
                                self.assertIs(raised.exception, error)
                            close.assert_called_once_with()
                        self.assertTrue(body.closed)
                        self.assertTrue(fp.closed)
                        del error, opener, raised, close
                        gc.collect()
            self.assertEqual(caught, [])

    def test_chinese_relative_times_have_exact_offsets_and_windows(self):
        now = datetime.fromisoformat(NOW)
        for text, offset in (
            ("半小时后提醒我开会", timedelta(minutes=30)),
            ("三天后记得交周报", timedelta(days=3)),
            ("两小时后检查构建", timedelta(hours=2)),
            ("两小时后检查部署", timedelta(hours=2)),
            ("3天后提醒复盘", timedelta(days=3)),
            ("3天后提交报告", timedelta(days=3)),
        ):
            with self.subTest(text=text):
                report = TorchPicker().compile_turn(text, now_iso=NOW)
                self.assertEqual(len(report.extracted), 1)
                pin = report.extracted[0].pin
                self.assertEqual(pin.kind, "time_window")
                self.assertEqual(datetime.fromisoformat(pin.not_before), now + offset)
                window = max(timedelta(hours=1), min(offset, timedelta(hours=24)))
                self.assertEqual(datetime.fromisoformat(pin.expires_at), now + offset + window)
                self.assertEqual(pin.predicate["window_start"], pin.not_before)
                self.assertEqual(pin.predicate["window_end"], pin.expires_at)

    def test_inflight_limit_validation(self):
        for field in ("max_inflight", "max_inflight_per_target"):
            for value, error in ((True, TypeError), (1.5, TypeError), ("2", TypeError), (None, TypeError), (0, ValueError), (-1, ValueError)):
                with self.subTest(field=field, value=value), self.assertRaises(error):
                    FuzetsuSandbox(**{field: value})
        with self.assertRaises(ValueError):
            FuzetsuSandbox(max_inflight=1, max_inflight_per_target=2)

    def test_timeouts_keep_slots_until_workers_finish_and_unregistration_keeps_budget(self):
        sandbox = FuzetsuSandbox(default_timeout_sec=0.05, max_inflight=3, max_inflight_per_target=2)
        release = threading.Event()
        def probe(_):
            release.wait()
            return {"has_delta": False, "facts": {"probe_status": "ok"}}
        sandbox.register_probe("ci", probe)
        sandbox.register_probe("other", probe)
        try:
            for _ in range(2):
                self.assertEqual(sandbox.stage(_intent(), NOW).raw_facts["probe_status"], "timeout")
            with patch("rasen_fuukin.fuzetsu.sandbox.threading.Thread.start") as start:
                busy = sandbox.stage(_intent(), NOW)
                start.assert_not_called()
            self.assertEqual(busy.raw_facts, {"probe_status": "busy", "target": "ci", "inflight_total": 2, "inflight_target": 2, "max_inflight": 3, "max_inflight_per_target": 2})
            self.assertEqual((busy.has_delta, busy.delta_summary, busy.estimated_voi, busy.staged_at), (False, "", 0.0, NOW))
            self.assertEqual(sandbox.stage(_intent("other"), NOW).raw_facts["probe_status"], "timeout")
            with patch("rasen_fuukin.fuzetsu.sandbox.threading.Thread.start") as start:
                busy = sandbox.stage(_intent("other"), NOW)
                start.assert_not_called()
            self.assertEqual((busy.raw_facts["inflight_total"], busy.raw_facts["inflight_target"]), (3, 1))
            snapshot = sandbox.inflight_counts()
            self.assertEqual(snapshot, {"total": 3, "by_target": {"ci": 2, "other": 1}, "max_inflight": 3, "max_inflight_per_target": 2})
            snapshot["by_target"].clear()
            self.assertEqual(sandbox.inflight_counts()["by_target"], {"ci": 2, "other": 1})
            self.assertTrue(sandbox.unregister_probe("ci"))
            self.assertFalse(sandbox.unregister_probe("ci"))
            self.assertEqual(sandbox.stage(_intent(), NOW).raw_facts["probe_status"], "default_ready")
            sandbox.register_probe("ci", probe)
            self.assertEqual(sandbox.stage(_intent(), NOW).raw_facts["probe_status"], "busy")
        finally:
            release.set()
            self.assert_idle(sandbox)
        self.assertEqual(sandbox.stage(_intent(), NOW).raw_facts["probe_status"], "ok")
        self.assert_idle(sandbox)

    def test_worker_error_invalid_result_and_thread_start_failure_release_slots(self):
        sandbox = FuzetsuSandbox(max_inflight=2, max_inflight_per_target=2)
        sandbox.register_probe("ci", Mock(side_effect=RuntimeError("probe failed")))
        self.assertEqual(sandbox.stage(_intent(), NOW).raw_facts["probe_status"], "error")
        self.assert_idle(sandbox)
        sandbox.register_probe("ci", lambda _: None)
        self.assertEqual(sandbox.stage(_intent(), NOW).raw_facts["probe_status"], "invalid_result")
        self.assert_idle(sandbox)
        with patch("rasen_fuukin.fuzetsu.sandbox.threading.Thread.start", side_effect=RuntimeError("cannot start")):
            with self.assertRaisesRegex(RuntimeError, "cannot start"):
                sandbox.stage(_intent(), NOW)
        self.assert_idle(sandbox)

    def test_simultaneous_callers_share_one_atomic_target_budget(self):
        sandbox = FuzetsuSandbox(default_timeout_sec=0.05, max_inflight=3, max_inflight_per_target=2)
        release = threading.Event()
        barrier = threading.Barrier(9)
        def probe(_):
            release.wait()
            return {"has_delta": False}
        def stage(_):
            barrier.wait(timeout=2)
            return sandbox.stage(_intent(), NOW).raw_facts["probe_status"]
        sandbox.register_probe("ci", probe)
        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                futures = [pool.submit(stage, i) for i in range(8)]
                barrier.wait(timeout=2)
                statuses = [future.result(timeout=2) for future in futures]
            self.assertEqual(statuses.count("timeout"), 2)
            self.assertEqual(statuses.count("busy"), 6)
            self.assertEqual(sandbox.inflight_counts()["total"], 2)
        finally:
            release.set()
            self.assert_idle(sandbox)
