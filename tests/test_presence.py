"""Tests for zero-privacy physical flow and presence sensing."""

from __future__ import annotations

import ctypes
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import math
import types
import unittest
from unittest.mock import patch

from rasen_fuukin.gate.policy import USER_STATES as POLICY_USER_STATES
from rasen_fuukin.presence import (
    FlowPresenceTracker,
    PresenceSnapshot,
    USER_STATES,
    get_system_idle_seconds,
)


def _ts_utc8(year: int, month: int, day: int, hour: int, minute: int = 0, second: int = 0) -> float:
    tz = timezone(timedelta(hours=8))
    return datetime(year, month, day, hour, minute, second, tzinfo=tz).timestamp()


def _make_fake_windll(*, dw_time: int, tick64: int, ok: int = 1) -> types.SimpleNamespace:
    class _FakeUser32:
        @staticmethod
        def GetLastInputInfo(ptr: object) -> int:
            # ctypes.byref(lii) returns a CArgObject whose _obj is the Structure
            struct_obj = getattr(ptr, "_obj")
            struct_obj.dwTime = dw_time & 0xFFFFFFFF
            return ok

    class _FakeKernel32:
        class _GetTickCount64:
            restype = None

            def __call__(self) -> int:
                return tick64

        def __init__(self) -> None:
            self.GetTickCount64 = self._GetTickCount64()

    return types.SimpleNamespace(user32=_FakeUser32(), kernel32=_FakeKernel32())


class TestGetSystemIdleSeconds(unittest.TestCase):
    def test_win32_normal_elapsed(self) -> None:
        fake = _make_fake_windll(dw_time=10_000, tick64=12_345)
        with patch("rasen_fuukin.presence.tracker.sys.platform", "win32"):
            with patch.object(ctypes, "windll", fake, create=True):
                self.assertEqual(get_system_idle_seconds(), 2.345)

    def test_win32_32bit_wrap_around(self) -> None:
        # 49.7-day 32-bit rollover: dwTime near 2^32 - 1, tick64 past 2^32.
        fake = _make_fake_windll(dw_time=0xFFFFFF00, tick64=0x1000000F4)
        with patch("rasen_fuukin.presence.tracker.sys.platform", "win32"):
            with patch.object(ctypes, "windll", fake, create=True):
                self.assertEqual(get_system_idle_seconds(), 0.5)

    def test_win32_multi_epoch_wrap_around(self) -> None:
        fake = _make_fake_windll(dw_time=0xFFFFFE00, tick64=0x200000200)
        with patch("rasen_fuukin.presence.tracker.sys.platform", "win32"):
            with patch.object(ctypes, "windll", fake, create=True):
                self.assertEqual(get_system_idle_seconds(), 1.024)

    def test_win32_subsecond_race_clamps_to_zero(self) -> None:
        # dwTime slightly ahead of tick64 produces 0xFFFFFFCE >= 0xFFFFF000.
        fake = _make_fake_windll(dw_time=1050, tick64=1000)
        with patch("rasen_fuukin.presence.tracker.sys.platform", "win32"):
            with patch.object(ctypes, "windll", fake, create=True):
                self.assertEqual(get_system_idle_seconds(), 0.0)

    def test_win32_api_failure_returns_none(self) -> None:
        fake = _make_fake_windll(dw_time=0, tick64=1000, ok=0)
        with patch("rasen_fuukin.presence.tracker.sys.platform", "win32"):
            with patch.object(ctypes, "windll", fake, create=True):
                self.assertIsNone(get_system_idle_seconds())

    def test_non_windows_degrades_to_none(self) -> None:
        for plat in ("linux", "darwin"):
            with patch("rasen_fuukin.presence.tracker.sys.platform", plat):
                self.assertIsNone(get_system_idle_seconds())


class TestFlowPresenceTracker(unittest.TestCase):
    def test_user_states_align_with_gate_policy(self) -> None:
        self.assertEqual(USER_STATES, POLICY_USER_STATES)

    def test_four_state_transitions_and_boundaries(self) -> None:
        base = _ts_utc8(2026, 11, 28, 14, 0, 0)
        now = base
        idle_val: float | None = 1.0

        tracker = FlowPresenceTracker(
            idle_window_sec=180.0,
            away_dnd_sec=3600.0,
            deep_flow_streak_sec=120.0,
            flow_max_idle_sec=10.0,
            quiet_hours=(1, 6),
            idle_fn=lambda: idle_val,
            clock=lambda: now,
            tz_offset_hours=8.0,
        )

        # Initial active sample -> normal, streak=0
        snap0 = tracker.sample()
        self.assertEqual(snap0.user_state, "normal")
        self.assertEqual(snap0.raw_state, "active")
        self.assertEqual(snap0.idle_sec, 1.0)
        self.assertEqual(snap0.active_streak_sec, 0.0)
        self.assertEqual(snap0.local_hour, 14)

        # Just below deep_flow_streak_sec -> still normal
        now = base + 119.999
        idle_val = 2.0
        snap1 = tracker.sample()
        self.assertEqual(snap1.user_state, "normal")
        self.assertEqual(snap1.active_streak_sec, 119.999)

        # Reaches deep_flow_streak_sec at exact flow_max_idle_sec -> deep_flow
        now = base + 120.0
        idle_val = 10.0
        snap2 = tracker.sample()
        self.assertEqual(snap2.user_state, "deep_flow")
        self.assertEqual(snap2.raw_state, "active")
        self.assertEqual(snap2.active_streak_sec, 120.0)

        # Short pause above flow_max_idle_sec but below idle_window_sec -> normal, streak preserved
        now = base + 150.0
        idle_val = 10.001
        snap3 = tracker.sample()
        self.assertEqual(snap3.user_state, "normal")
        self.assertEqual(snap3.raw_state, "active")
        self.assertEqual(snap3.active_streak_sec, 150.0)

        # Resume input before idle_window_sec -> returns to deep_flow immediately
        now = base + 160.0
        idle_val = 0.5
        self.assertEqual(tracker.infer_user_state(), "deep_flow")

        # Hit idle_window_sec boundary -> idle and resets active streak
        now = base + 400.0
        idle_val = 180.0
        snap4 = tracker.sample()
        self.assertEqual(snap4.user_state, "idle")
        self.assertEqual(snap4.raw_state, "away")
        self.assertEqual(snap4.active_streak_sec, 0.0)

        # Hit away_dnd_sec boundary -> dnd and keeps active streak at 0
        now = base + 4000.0
        idle_val = 3600.0
        snap5 = tracker.sample()
        self.assertEqual(snap5.user_state, "dnd")
        self.assertEqual(snap5.raw_state, "away")
        self.assertEqual(snap5.active_streak_sec, 0.0)

        # Return to activity -> starts fresh streak at 0 -> normal
        now = base + 4010.0
        idle_val = 0.2
        snap6 = tracker.sample()
        self.assertEqual(snap6.user_state, "normal")
        self.assertEqual(snap6.raw_state, "active")
        self.assertEqual(snap6.active_streak_sec, 0.0)

    def test_quiet_hours_standard_and_overnight(self) -> None:
        # Standard daytime-excluded quiet window (1, 6)
        now = _ts_utc8(2026, 11, 28, 0, 59, 59)
        tracker = FlowPresenceTracker(
            quiet_hours=(1, 6),
            idle_fn=lambda: 0.5,
            clock=lambda: now,
            tz_offset_hours=8.0,
        )
        self.assertEqual(tracker.infer_user_state(), "normal")

        # 01:00 -> dnd even with active input and deep streak
        now = _ts_utc8(2026, 11, 28, 1, 0, 0)
        snap = tracker.sample()
        self.assertEqual(snap.user_state, "dnd")
        self.assertEqual(snap.raw_state, "active")
        self.assertEqual(snap.local_hour, 1)

        # 05:59 -> still dnd
        now = _ts_utc8(2026, 11, 28, 5, 59, 59)
        self.assertEqual(tracker.infer_user_state(), "dnd")

        # 06:00 -> quiet window ends
        now = _ts_utc8(2026, 11, 28, 6, 0, 0)
        self.assertEqual(tracker.infer_user_state(), "deep_flow")

        # Overnight wrap window (23, 6)
        now2 = _ts_utc8(2026, 11, 28, 22, 59, 0)
        overnight = FlowPresenceTracker(
            quiet_hours=(23, 6),
            idle_fn=lambda: 1.0,
            clock=lambda: now2,
            tz_offset_hours=8.0,
        )
        self.assertEqual(overnight.infer_user_state(), "normal")
        now2 = _ts_utc8(2026, 11, 28, 23, 0, 0)
        self.assertEqual(overnight.infer_user_state(), "dnd")
        now2 = _ts_utc8(2026, 11, 29, 0, 30, 0)
        self.assertEqual(overnight.infer_user_state(), "dnd")
        now2 = _ts_utc8(2026, 11, 29, 6, 0, 0)
        self.assertEqual(overnight.infer_user_state(), "deep_flow")

        # Disabled quiet_hours (None or empty start==end)
        no_quiet = FlowPresenceTracker(
            quiet_hours=None,
            idle_fn=lambda: 1.0,
            clock=lambda: _ts_utc8(2026, 11, 28, 3, 0, 0),
        )
        self.assertEqual(no_quiet.infer_user_state(), "normal")

        empty_quiet = FlowPresenceTracker(
            quiet_hours=(3, 3),
            idle_fn=lambda: 1.0,
            clock=lambda: _ts_utc8(2026, 11, 28, 3, 0, 0),
        )
        self.assertEqual(empty_quiet.infer_user_state(), "normal")

    def test_unavailable_or_bad_idle_telemetry_degrades_gracefully(self) -> None:
        daytime = _ts_utc8(2026, 11, 28, 12, 0, 0)
        night = _ts_utc8(2026, 11, 28, 2, 0, 0)

        tracker_none = FlowPresenceTracker(
            idle_fn=lambda: None,
            clock=lambda: daytime,
        )
        snap = tracker_none.sample()
        self.assertEqual(snap.user_state, "normal")
        self.assertEqual(snap.raw_state, "unknown")
        self.assertIsNone(snap.idle_sec)
        self.assertEqual(snap.active_streak_sec, 0.0)

        # Quiet hours still force dnd when idle telemetry is unavailable
        tracker_night_none = FlowPresenceTracker(
            idle_fn=lambda: None,
            clock=lambda: night,
        )
        self.assertEqual(tracker_night_none.infer_user_state(), "dnd")

        # Exception / NaN / inf / bool from idle_fn degrade to unknown/normal
        def _boom() -> float | None:
            raise RuntimeError("sensor unavailable")

        self.assertEqual(
            FlowPresenceTracker(idle_fn=_boom, clock=lambda: daytime).sample().raw_state,
            "unknown",
        )
        for bad in (math.nan, math.inf, -math.inf, True, "bad"):
            snap_bad = FlowPresenceTracker(
                idle_fn=lambda v=bad: v,  # type: ignore[misc,return-value]
                clock=lambda: daytime,
            ).sample()
            self.assertEqual(snap_bad.user_state, "normal")
            self.assertEqual(snap_bad.raw_state, "unknown")
            self.assertIsNone(snap_bad.idle_sec)

    def test_snapshot_immutable_to_dict_reset_and_clock_rewind(self) -> None:
        now = _ts_utc8(2026, 11, 28, 10, 0, 0)
        tracker = FlowPresenceTracker(
            deep_flow_streak_sec=60.0,
            idle_fn=lambda: 0.0,
            clock=lambda: now,
        )
        snap = tracker.sample()
        self.assertIsInstance(snap, PresenceSnapshot)
        self.assertEqual(
            snap.to_dict(),
            {
                "user_state": "normal",
                "raw_state": "active",
                "idle_sec": 0.0,
                "active_streak_sec": 0.0,
                "local_hour": 10,
                "sampled_at": round(now, 3),
            },
        )
        with self.assertRaises(FrozenInstanceError):
            snap.user_state = "idle"  # type: ignore[misc]

        now += 65.0
        self.assertEqual(tracker.infer_user_state(), "deep_flow")

        tracker.reset()
        self.assertEqual(tracker.sample().active_streak_sec, 0.0)

        # Clock rewind resets session_start without negative streak
        now -= 30.0
        self.assertEqual(tracker.sample().active_streak_sec, 0.0)

    def test_invalid_parameters_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            FlowPresenceTracker(idle_window_sec=0.0)
        with self.assertRaises(ValueError):
            FlowPresenceTracker(away_dnd_sec=-10.0)
        with self.assertRaises(ValueError):
            FlowPresenceTracker(deep_flow_streak_sec=-1.0)
        with self.assertRaises(ValueError):
            FlowPresenceTracker(flow_max_idle_sec=math.nan)
        with self.assertRaises(ValueError):
            FlowPresenceTracker(tz_offset_hours=25.0)
        with self.assertRaises(ValueError):
            FlowPresenceTracker(quiet_hours=(1,))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
