from __future__ import annotations

import ctypes
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from rasen_fuukin.bridges.win_tray import (
    HeadlessTraySink,
    RasenTrayController,
    RasenWinTray,
)
from rasen_fuukin.compiler.picker import (
    TorchPicker,
    _MAX_RELATIVE_DAYS,
    _resolve_time_expression,
)
from rasen_fuukin.daemon.runner import (
    RasenDaemonRunner,
    _execute_engine_step,
)
from rasen_fuukin.engine import RasenEngine


class _FakeFunc:
    def __init__(self, impl):
        self._impl = impl
        self.argtypes = None
        self.restype = None
        self.calls: list[tuple] = []

    def __call__(self, *args):
        self.calls.append(args)
        return self._impl(*args)


class _FakeUser32:
    def __init__(
        self,
        *,
        register_result: int = 1,
        register_last_error: int = 0,
        create_hwnd: int = 0x1234,
        get_message_result: int = 0,
    ) -> None:
        self._register_result = register_result
        self._register_last_error = register_last_error
        self._create_hwnd = create_hwnd
        self._get_message_result = get_message_result
        self.unregistered: list[tuple[str, int]] = []

        self.RegisterWindowMessageW = _FakeFunc(lambda name: 0xC001)
        self.DefWindowProcW = _FakeFunc(lambda hwnd, msg, w, l: 0)
        self.RegisterClassW = _FakeFunc(self._register_class)
        self.UnregisterClassW = _FakeFunc(self._unregister_class)
        self.CreateWindowExW = _FakeFunc(lambda *args: self._create_hwnd)
        self.DestroyWindow = _FakeFunc(lambda hwnd: 1)
        self.PostQuitMessage = _FakeFunc(lambda code: None)
        self.GetSystemMetrics = _FakeFunc(lambda idx: 16)
        self.LoadImageW = _FakeFunc(lambda *args: 0)
        self.LoadIconW = _FakeFunc(lambda *args: 0x5678)
        self.DestroyIcon = _FakeFunc(lambda hicon: 1)
        self.GetMessageW = _FakeFunc(lambda *args: self._get_message_result)
        self.TranslateMessage = _FakeFunc(lambda *args: 1)
        self.DispatchMessageW = _FakeFunc(lambda *args: 0)
        self.CreatePopupMenu = _FakeFunc(lambda: 1)
        self.AppendMenuW = _FakeFunc(lambda *args: 1)
        self.DestroyMenu = _FakeFunc(lambda *args: 1)
        self.GetCursorPos = _FakeFunc(lambda *args: 1)
        self.SetForegroundWindow = _FakeFunc(lambda *args: 1)
        self.TrackPopupMenu = _FakeFunc(lambda *args: 0)
        self.PostMessageW = _FakeFunc(lambda *args: 1)

    def __getattr__(self, name: str):
        fn = _FakeFunc(lambda *args: 1)
        setattr(self, name, fn)
        return fn

    def _register_class(self, _wc_ptr):
        ctypes.set_last_error(self._register_last_error)
        return self._register_result

    def _unregister_class(self, class_name, hinst):
        self.unregistered.append((class_name, hinst))
        return 1


class _FakeKernel32:
    def __init__(self) -> None:
        self.GetModuleHandleW = _FakeFunc(lambda _name: 0x400000)


class _FakeShell32:
    def __init__(self) -> None:
        self.Shell_NotifyIconW = _FakeFunc(lambda *args: 1)


def _patch_win32_dlls(user32: _FakeUser32, kernel32: _FakeKernel32, shell32: _FakeShell32):
    def _fake_windll(name: str, use_last_error: bool = False):
        mapping = {
            "user32": user32,
            "kernel32": kernel32,
            "shell32": shell32,
        }
        return mapping[name.lower()]

    return mock.patch("rasen_fuukin.bridges.win_tray.ctypes.WinDLL", side_effect=_fake_windll)


@unittest.skipUnless(sys.platform == "win32", "Win32 tray internals require Windows ctypes.wintypes")
class TestWinTrayRound5Fixes(unittest.TestCase):
    def test_register_class_fatal_error_aborts_immediately_without_create_window(self) -> None:
        user32 = _FakeUser32(register_result=0, register_last_error=5, create_hwnd=0x1234)
        kernel32 = _FakeKernel32()
        shell32 = _FakeShell32()

        sink = RasenWinTray(class_name="RasenTestFatalClass")
        with _patch_win32_dlls(user32, kernel32, shell32):
            sink._thread_main()

        self.assertIsNotNone(user32.UnregisterClassW.argtypes)
        self.assertIsNotNone(user32.UnregisterClassW.restype)
        self.assertTrue(sink._started.is_set())
        self.assertEqual(len(user32.CreateWindowExW.calls), 0)
        self.assertEqual(user32.unregistered, [])
        self.assertIsNone(sink._wndproc_ref)

    def test_register_class_already_exists_proceeds_and_unregisters_on_exit(self) -> None:
        user32 = _FakeUser32(register_result=0, register_last_error=1410, create_hwnd=0x2222)
        kernel32 = _FakeKernel32()
        shell32 = _FakeShell32()

        sink = RasenWinTray(class_name="RasenTestAlreadyExists")
        with _patch_win32_dlls(user32, kernel32, shell32):
            sink._thread_main()

        self.assertTrue(sink._started.is_set())
        self.assertEqual(len(user32.CreateWindowExW.calls), 1)
        self.assertEqual(user32.unregistered, [("RasenTestAlreadyExists", 0x400000)])
        self.assertIsNone(sink._wndproc_ref)

    def test_create_window_failure_unregisters_class(self) -> None:
        user32 = _FakeUser32(register_result=1, create_hwnd=0)
        kernel32 = _FakeKernel32()
        shell32 = _FakeShell32()

        sink = RasenWinTray(class_name="RasenTestCreateFail")
        with _patch_win32_dlls(user32, kernel32, shell32):
            sink._thread_main()

        self.assertTrue(sink._started.is_set())
        self.assertEqual(user32.unregistered, [("RasenTestCreateFail", 0x400000)])
        self.assertIsNone(sink._wndproc_ref)

    def test_message_loop_exit_unregisters_class_and_clears_wndproc(self) -> None:
        user32 = _FakeUser32(register_result=1, create_hwnd=0x3333, get_message_result=0)
        kernel32 = _FakeKernel32()
        shell32 = _FakeShell32()

        sink = RasenWinTray(class_name="RasenTestNormalExit")
        with _patch_win32_dlls(user32, kernel32, shell32):
            sink._thread_main()

        self.assertTrue(sink._started.is_set())
        self.assertEqual(user32.unregistered, [("RasenTestNormalExit", 0x400000)])
        self.assertIsNone(sink._wndproc_ref)
        self.assertFalse(sink._active)
        self.assertEqual(sink._hwnd, 0)

    def test_tray_controller_stops_failed_native_sink_before_headless_fallback(self) -> None:
        events: list[str] = []

        class _FailingNativeSink:
            def start(self) -> bool:
                events.append("native_start")
                return False

            def stop(self) -> None:
                events.append("native_stop")

            def update_tooltip(self, tooltip: str) -> bool:
                return True

            def show_balloon(self, title: str, message: str, icon: str = "info") -> bool:
                return True

        controller = RasenTrayController(headless=True)
        controller._sink = _FailingNativeSink()
        controller._headless = False

        ok = controller.start()
        self.assertTrue(ok)
        self.assertEqual(events, ["native_start", "native_stop"])
        self.assertTrue(controller._headless)
        self.assertIsInstance(controller._sink, HeadlessTraySink)
        controller.stop()


class TestDaemonRunnerRound5Fixes(unittest.TestCase):
    def test_stop_keeps_instance_lock_when_thread_join_times_out(self) -> None:
        release_calls: list[str] = []

        class _FakeLock:
            def release(self) -> None:
                release_calls.append("released")

        blocker = threading.Event()
        runner = RasenDaemonRunner.__new__(RasenDaemonRunner)
        runner._state_lock = threading.Lock()
        runner._stop_event = threading.Event()
        runner._instance_lock = _FakeLock()

        t = threading.Thread(target=blocker.wait, daemon=True)
        t.start()
        runner._thread = t

        try:
            # Thread is still blocked -> join times out -> lock MUST NOT be released
            runner.stop(timeout=0.02)
            self.assertIsNotNone(runner._thread)
            self.assertTrue(t.is_alive())
            self.assertEqual(release_calls, [])

            # Now unblock thread -> second stop waits for exit -> lock MUST be released
            blocker.set()
            runner.stop(timeout=1.0)
            self.assertIsNone(runner._thread)
            self.assertEqual(release_calls, ["released"])
        finally:
            blocker.set()
            t.join(timeout=1.0)

    def test_execute_engine_step_worker_does_not_close_parent_shared_components(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tray = RasenTrayController(headless=True)
            tray.start()
            engine = RasenEngine(home=tmpdir, tray_controller=tray, load_plugins=False)
            try:
                shared_close_counts: dict[str, int] = {}
                patches = []
                for attr in (
                    "card_bridge",
                    "seals",
                    "action_gate",
                    "roi",
                    "epoch_vault",
                    "thermal_radar",
                    "tray_controller",
                ):
                    comp = getattr(engine, attr, None)
                    if comp is not None and callable(getattr(comp, "close", None)):
                        shared_close_counts[attr] = 0
                        orig_close = comp.close

                        def _make_spy(name: str, fn):
                            def _spy(*a, **kw):
                                shared_close_counts[name] += 1
                                return fn(*a, **kw)

                            return _spy

                        p = mock.patch.object(comp, "close", side_effect=_make_spy(attr, orig_close))
                        p.start()
                        patches.append(p)

                worker_close_calls: list[int] = []
                orig_engine_close = RasenEngine.close

                def _spy_engine_close(self_eng, *a, **kw):
                    if self_eng is not engine:
                        worker_close_calls.append(id(self_eng))
                    return orig_engine_close(self_eng, *a, **kw)

                errors: list[BaseException] = []

                def _run_in_worker_thread() -> None:
                    try:
                        _execute_engine_step(
                            engine,
                            now_iso="2026-11-29T10:00:00+00:00",
                            sync_cards=False,
                        )
                    except BaseException as exc:  # pragma: no cover
                        errors.append(exc)

                try:
                    with mock.patch.object(RasenEngine, "close", _spy_engine_close):
                        t = threading.Thread(target=_run_in_worker_thread)
                        t.start()
                        t.join(timeout=5.0)
                        self.assertFalse(t.is_alive())
                finally:
                    for p in patches:
                        p.stop()

                self.assertEqual(errors, [])
                self.assertEqual(worker_close_calls, [])
                for name, cnt in shared_close_counts.items():
                    self.assertEqual(cnt, 0, f"shared parent component {name} was closed by worker!")
            finally:
                engine.close()
                tray.stop()


class TestPickerRound5Fixes(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 11, 29, 10, 0, 0, tzinfo=timezone.utc)
        self.picker = TorchPicker()

    def test_invalid_clock_minutes_and_hours_are_skipped_safely(self) -> None:
        cases = [
            "明天8点75分提醒我开会",
            "2026年12月1日8点75分提醒我提交报告",
            "明天25点提醒我检查日志",
            "tomorrow at 3:75pm remind me to check logs",
            "tomorrow at 25:00 remind me to deploy",
        ]
        for clause in cases:
            with self.subTest(clause=clause):
                self.assertIsNone(_resolve_time_expression(clause, self.now))
                # End-to-end compile_turn must also not raise
                self.picker.compile_turn(clause, now_iso=self.now.isoformat())

        # ISO date with out-of-range time must never raise ValueError
        for iso_clause in ("2026-12-01 25:75 check deploy", "2026-12-01 08:75 check deploy"):
            with self.subTest(clause=iso_clause):
                self.picker.compile_turn(iso_clause, now_iso=self.now.isoformat())

    def test_huge_relative_duration_is_clamped_without_overflow(self) -> None:
        cases = [
            "999999999天后提醒我检查证书",
            "999999999999999分钟后提醒我喝水",
            "999999999周后提醒我复盘",
            "in 999999999 days remind me to rotate keys",
            "in 999999999999999 mins check build",
            "in 999999999 weeks audit cluster",
        ]
        max_dt = self.now + timedelta(days=_MAX_RELATIVE_DAYS)
        for clause in cases:
            with self.subTest(clause=clause):
                resolved = _resolve_time_expression(clause, self.now)
                self.assertIsNotNone(resolved)
                _, start_dt, end_dt, _, _ = resolved
                self.assertLessEqual(start_dt, max_dt)
                self.assertGreater(end_dt, start_dt)
                # End-to-end compile_turn must not crash
                self.picker.compile_turn(clause, now_iso=self.now.isoformat())

    def test_relative_duration_overflow_near_datetime_max_is_caught(self) -> None:
        extreme_now = datetime(9998, 1, 1, 0, 0, tzinfo=timezone.utc)
        self.assertIsNone(_resolve_time_expression("999999999天后提醒我", extreme_now))
        self.assertIsNone(_resolve_time_expression("in 999999999 days remind me", extreme_now))

    def test_valid_clock_and_relative_expressions_still_parse(self) -> None:
        res_zh = _resolve_time_expression("明天下午3点半提醒我开会", self.now)
        self.assertIsNotNone(res_zh)
        self.assertEqual((res_zh[1].hour, res_zh[1].minute), (15, 30))

        res_en = _resolve_time_expression("tomorrow at 3:30pm remind me", self.now)
        self.assertIsNotNone(res_en)
        self.assertEqual((res_en[1].hour, res_en[1].minute), (15, 30))

        res_rel = _resolve_time_expression("2小时后提醒我喝水", self.now)
        self.assertIsNotNone(res_rel)
        self.assertEqual(res_rel[1], self.now + timedelta(hours=2))


if __name__ == "__main__":
    unittest.main()
