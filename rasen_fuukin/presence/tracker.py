"""Zero-privacy OS idle sampling and continuous-flow user state tracker.

Collects strictly numeric/enum presence signals via OS keyboard/mouse idle
timers without inspecting window titles, process names, clipboard contents,
or screen pixels.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math
import sys
import threading
import time
from typing import Any, Callable

USER_STATES: tuple[str, ...] = ("idle", "normal", "deep_flow", "dnd")
RAW_STATES: tuple[str, ...] = ("active", "away", "unknown")


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint),
        ("dwTime", ctypes.c_uint32),
    ]


def get_system_idle_seconds() -> float | None:
    """Return OS keyboard/mouse idle duration in seconds on Windows.

    Uses ``user32.GetLastInputInfo`` together with ``kernel32.GetTickCount64``
    with 32-bit wrap-around handling. Returns ``None`` on non-Windows platforms
    or when the Win32 call fails.
    """
    if sys.platform != "win32":
        return None
    try:
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return None
        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        ok = windll.user32.GetLastInputInfo(ctypes.byref(lii))
        if not ok:
            return None
        get_tick64 = windll.kernel32.GetTickCount64
        try:
            get_tick64.restype = ctypes.c_uint64
        except Exception:
            pass
        tick64 = int(get_tick64())
        elapsed_ms = (tick64 - int(lii.dwTime)) & 0xFFFFFFFF
        # Guard against sub-second race where dwTime is slightly ahead of tick64.
        if elapsed_ms >= 0xFFFFF000:
            return 0.0
        return round(elapsed_ms / 1000.0, 3)
    except Exception:
        return None


def _coerce_non_negative_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    return max(0.0, num)


def _validate_positive_finite(name: str, value: float) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a positive finite number")
    num = float(value)
    if not math.isfinite(num) or num <= 0.0:
        raise ValueError(f"{name} must be a positive finite number")
    return num


def _validate_non_negative_finite(name: str, value: float) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a non-negative finite number")
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        raise ValueError(f"{name} must be a non-negative finite number")
    return num


def _validate_quiet_hours(
    quiet_hours: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if quiet_hours is None:
        return None
    if not isinstance(quiet_hours, tuple) or len(quiet_hours) != 2:
        raise ValueError("quiet_hours must be a 2-tuple of integers or None")
    start, end = quiet_hours
    if isinstance(start, bool) or isinstance(end, bool):
        raise ValueError("quiet_hours bounds must be integers")
    if not isinstance(start, int) or not isinstance(end, int):
        raise ValueError("quiet_hours bounds must be integers")
    return (start % 24, end % 24)


def _is_hour_in_window(hour: int, window: tuple[int, int]) -> bool:
    start = int(window[0]) % 24
    end = int(window[1]) % 24
    h = int(hour) % 24
    if start == end:
        return False
    if start < end:
        return start <= h < end
    return h >= start or h < end


@dataclass(frozen=True, slots=True)
class PresenceSnapshot:
    """Immutable sanitized snapshot of local user flow/presence state."""

    user_state: str
    raw_state: str
    idle_sec: float | None
    active_streak_sec: float
    local_hour: int
    sampled_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_state": self.user_state,
            "raw_state": self.raw_state,
            "idle_sec": self.idle_sec,
            "active_streak_sec": self.active_streak_sec,
            "local_hour": self.local_hour,
            "sampled_at": self.sampled_at,
        }


class FlowPresenceTracker:
    """Tracks continuous active streaks and maps them to four user states.

    States emitted in ``PresenceSnapshot.user_state``:
        - ``"dnd"``: inside ``quiet_hours`` or ``idle_sec >= away_dnd_sec``
        - ``"idle"``: ``idle_sec >= idle_window_sec``
        - ``"deep_flow"``: ``idle_sec <= flow_max_idle_sec`` and
          ``active_streak_sec >= deep_flow_streak_sec``
        - ``"normal"``: all other cases, including unavailable idle telemetry
    """

    def __init__(
        self,
        *,
        idle_window_sec: float = 180.0,
        away_dnd_sec: float = 3600.0,
        deep_flow_streak_sec: float = 120.0,
        flow_max_idle_sec: float = 10.0,
        quiet_hours: tuple[int, int] | None = (1, 6),
        idle_fn: Callable[[], float | None] | None = None,
        clock: Callable[[], float] | None = None,
        tz_offset_hours: float = 8.0,
    ) -> None:
        self._idle_window_sec = _validate_positive_finite(
            "idle_window_sec", idle_window_sec
        )
        self._away_dnd_sec = _validate_positive_finite(
            "away_dnd_sec", away_dnd_sec
        )
        self._deep_flow_streak_sec = _validate_non_negative_finite(
            "deep_flow_streak_sec", deep_flow_streak_sec
        )
        self._flow_max_idle_sec = _validate_non_negative_finite(
            "flow_max_idle_sec", flow_max_idle_sec
        )
        self._quiet_hours = _validate_quiet_hours(quiet_hours)

        if isinstance(tz_offset_hours, bool):
            raise ValueError("tz_offset_hours must be within [-24, 24]")
        tz_hours = float(tz_offset_hours)
        if not math.isfinite(tz_hours) or tz_hours < -24.0 or tz_hours > 24.0:
            raise ValueError("tz_offset_hours must be within [-24, 24]")

        self._idle_fn: Callable[[], float | None] = (
            idle_fn if idle_fn is not None else get_system_idle_seconds
        )
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._tz: timezone = timezone(timedelta(hours=tz_hours))
        self._lock = threading.RLock()
        self._session_start: float | None = None

    def reset(self) -> None:
        """Reset accumulated continuous active streak state."""
        with self._lock:
            self._session_start = None

    def _classify_user_state(
        self,
        *,
        idle_sec: float | None,
        active_streak_sec: float,
        local_hour: int,
    ) -> str:
        if self._quiet_hours is not None and _is_hour_in_window(
            local_hour, self._quiet_hours
        ):
            return "dnd"
        if idle_sec is None:
            return "normal"
        if idle_sec >= self._away_dnd_sec:
            return "dnd"
        if idle_sec >= self._idle_window_sec:
            return "idle"
        if (
            idle_sec <= self._flow_max_idle_sec
            and active_streak_sec >= self._deep_flow_streak_sec
        ):
            return "deep_flow"
        return "normal"

    def sample(self) -> PresenceSnapshot:
        """Collect one sanitized presence snapshot and classify user state."""
        now = float(self._clock())
        local_hour = int(datetime.fromtimestamp(now, tz=self._tz).hour)

        raw_idle: Any = None
        try:
            raw_idle = self._idle_fn()
        except Exception:
            raw_idle = None
        idle_sec = _coerce_non_negative_float(raw_idle)

        away_cutoff = min(self._idle_window_sec, self._away_dnd_sec)
        with self._lock:
            if idle_sec is None:
                self._session_start = None
                raw_state = "unknown"
                active_streak_sec = 0.0
            elif idle_sec >= away_cutoff:
                self._session_start = None
                raw_state = "away"
                active_streak_sec = 0.0
            else:
                raw_state = "active"
                if self._session_start is None or now < self._session_start:
                    self._session_start = now
                active_streak_sec = round(max(0.0, now - self._session_start), 3)

        user_state = self._classify_user_state(
            idle_sec=idle_sec,
            active_streak_sec=active_streak_sec,
            local_hour=local_hour,
        )
        return PresenceSnapshot(
            user_state=user_state,
            raw_state=raw_state,
            idle_sec=round(idle_sec, 3) if idle_sec is not None else None,
            active_streak_sec=active_streak_sec,
            local_hour=local_hour,
            sampled_at=round(now, 3),
        )

    def infer_user_state(self) -> str:
        """Sample once and return only the inferred four-state label."""
        return self.sample().user_state
