# -*- coding: utf-8 -*-
"""Zero-dependency native Win32 system tray and silent break-seal balloon notifier.

Provides:
- ``TrayNotification``: Immutable normalized break-seal notification record.
- ``HeadlessTraySink``: Cross-platform / test-safe in-memory tray sink.
- ``RasenWinTray``: Pure stdlib ctypes Win32 system tray with ``NIF_INFO | NIIF_NOSOUND``,
  ``TaskbarCreated`` auto-reattach, and a dedicated daemon message pump.
- ``RasenTrayController``: Unified facade with safe text truncation, DND suppression,
  menu action routing (accept / dismiss / toggle DND), and graceful headless fallback.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Mapping, Sequence
import ctypes
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import sys
import threading
from typing import Any

IS_WIN32 = sys.platform == "win32"

MAX_TOOLTIP_LEN = 127
MAX_BALLOON_TITLE_LEN = 63
MAX_BALLOON_BODY_LEN = 255

WM_NULL = 0x0000
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_APP = 0x8000
WM_TRAY_CALLBACK = WM_APP + 101

WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
WM_CONTEXTMENU = 0x007B

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002

NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004
NIF_INFO = 0x00000010

NIIF_INFO = 0x00000001
NIIF_NOSOUND = 0x00000010

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x00000010
SM_CXSMICON = 49
SM_CYSMICON = 50
IDI_APPLICATION = 32512

MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800
TPM_LEFTALIGN = 0x0000
TPM_BOTTOMALIGN = 0x0020
TPM_RIGHTBUTTON = 0x0002
TPM_NONOTIFY = 0x0080
TPM_RETURNCMD = 0x0100

MenuSpec = tuple[str, Callable[[], Any]] | None

if IS_WIN32:
    from ctypes import wintypes

    WNDPROC = ctypes.WINFUNCTYPE(
        ctypes.c_ssize_t,
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
    )

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    class POINT(ctypes.Structure):
        _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeoutOrVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", ctypes.c_byte * 16),
            ("hBalloonIcon", wintypes.HICON),
        ]


def truncate_tray_text(text: Any, max_len: int) -> str:
    """Normalize control chars and truncate safely to fit Win32 wide char buffers."""
    if max_len <= 0:
        return ""
    raw = "" if text is None else str(text)
    cleaned = " ".join(raw.replace("\x00", "").split())
    if len(cleaned) <= max_len:
        return cleaned
    if max_len == 1:
        return cleaned[:1]
    prefix = cleaned[: max_len - 1].rstrip()
    return f"{prefix}…"


def build_balloon_info_flags(*, silent: bool = True) -> int:
    """Return Win32 NOTIFYICONDATAW.dwInfoFlags for a tray balloon."""
    return (NIIF_INFO | NIIF_NOSOUND) if silent else NIIF_INFO


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True, slots=True)
class TrayNotification:
    """Immutable record of a formatted break-seal tray notification."""

    intent_id: str
    domain: str
    title: str
    body: str
    silent: bool = True
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "domain": self.domain,
            "title": self.title,
            "body": self.body,
            "silent": self.silent,
            "created_at": self.created_at,
        }


class HeadlessTraySink:
    """In-memory cross-platform and test-safe tray sink."""

    def __init__(self, *, tooltip: str = "Rasen-Fuukin · 螺旋风琴", max_balloons: int = 128) -> None:
        self._lock = threading.RLock()
        self._tooltip = truncate_tray_text(tooltip, MAX_TOOLTIP_LEN)
        self._active = False
        self._start_count = 0
        self._stop_count = 0
        self._balloons: deque[dict[str, Any]] = deque(maxlen=max(1, int(max_balloons)))

    @property
    def active(self) -> bool:
        with self._lock:
            return self._active

    @property
    def tooltip(self) -> str:
        with self._lock:
            return self._tooltip

    @property
    def start_count(self) -> int:
        with self._lock:
            return self._start_count

    @property
    def stop_count(self) -> int:
        with self._lock:
            return self._stop_count

    @property
    def balloons(self) -> tuple[dict[str, Any], ...]:
        with self._lock:
            return tuple(dict(entry) for entry in self._balloons)

    def start(self) -> bool:
        with self._lock:
            if not self._active:
                self._active = True
                self._start_count += 1
            return True

    def stop(self) -> None:
        with self._lock:
            if self._active:
                self._active = False
                self._stop_count += 1

    def update_tooltip(self, tooltip: str) -> bool:
        with self._lock:
            self._tooltip = truncate_tray_text(tooltip, MAX_TOOLTIP_LEN)
            return True

    def notify_balloon(self, title: str, message: str, *, silent: bool = True) -> bool:
        safe_title = truncate_tray_text(title, MAX_BALLOON_TITLE_LEN)
        safe_body = truncate_tray_text(message, MAX_BALLOON_BODY_LEN)
        with self._lock:
            self._balloons.append(
                {
                    "title": safe_title,
                    "body": safe_body,
                    "silent": bool(silent),
                    "dw_info_flags": build_balloon_info_flags(silent=bool(silent)),
                }
            )
        return True

    def clear(self) -> None:
        with self._lock:
            self._balloons.clear()


class RasenWinTray:
    """Zero-dependency native Win32 system tray icon running on a daemon message pump."""

    def __init__(
        self,
        *,
        class_name: str = "RasenFuukinTrayWindow",
        tooltip: str = "Rasen-Fuukin · 螺旋风琴",
        ico_path: str | Path | None = None,
        on_open: Callable[[], Any] | None = None,
        menu_builder: Callable[[], Sequence[MenuSpec]] | None = None,
        dispatch_ui: Callable[[Callable[[], Any]], None] | None = None,
    ) -> None:
        self.class_name = class_name or "RasenFuukinTrayWindow"
        self._tooltip = truncate_tray_text(tooltip, MAX_TOOLTIP_LEN)
        resolved_ico = Path(ico_path) if ico_path else None
        self.ico_path = str(resolved_ico) if resolved_ico and resolved_ico.is_file() else ""
        self._on_open = on_open
        self._menu_builder = menu_builder or (lambda: ())
        self._dispatch_ui = dispatch_ui or self._default_dispatch

        self._hwnd: int = 0
        self._hicon: int = 0
        self._owns_icon = False
        self._started = threading.Event()
        self._active = False
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._wndproc_ref: object | None = None
        self._msg_taskbar_created: int = 0

    @staticmethod
    def _default_dispatch(callback: Callable[[], Any]) -> None:
        def _runner() -> None:
            try:
                callback()
            except Exception:
                pass

        threading.Thread(target=_runner, name="RasenTrayCallback", daemon=True).start()

    @property
    def active(self) -> bool:
        with self._lock:
            return self._active

    @property
    def tooltip(self) -> str:
        with self._lock:
            return self._tooltip

    def start(self, timeout: float = 2.0) -> bool:
        if not IS_WIN32:
            return False
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self._active
            self._started.clear()
            self._thread = threading.Thread(
                target=self._thread_main,
                name=f"Tray-{self.class_name}",
                daemon=True,
            )
            self._thread.start()
        self._started.wait(timeout=timeout)
        with self._lock:
            return self._active

    def update_tooltip(self, tooltip: str) -> bool:
        safe_tip = truncate_tray_text(tooltip, MAX_TOOLTIP_LEN)
        with self._lock:
            self._tooltip = safe_tip
            hwnd = self._hwnd
            is_active = self._active
        if not IS_WIN32 or not hwnd or not is_active:
            return False
        try:
            shell32 = ctypes.WinDLL("shell32", use_last_error=True)
            shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
            shell32.Shell_NotifyIconW.restype = wintypes.BOOL
            nid = self._make_nid(NIF_TIP)
            return bool(shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)))
        except Exception:
            return False

    def notify_balloon(self, title: str, message: str, *, silent: bool = True) -> bool:
        if not IS_WIN32:
            return False
        with self._lock:
            hwnd = self._hwnd
            is_active = self._active
        if not hwnd or not is_active:
            return False
        try:
            shell32 = ctypes.WinDLL("shell32", use_last_error=True)
            shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
            shell32.Shell_NotifyIconW.restype = wintypes.BOOL
            nid = self._make_nid(NIF_INFO)
            nid.szInfoTitle = truncate_tray_text(title, MAX_BALLOON_TITLE_LEN)
            nid.szInfo = truncate_tray_text(message, MAX_BALLOON_BODY_LEN)
            nid.dwInfoFlags = build_balloon_info_flags(silent=bool(silent))
            return bool(shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)))
        except Exception:
            return False

    def stop(self) -> None:
        if not IS_WIN32:
            return
        with self._lock:
            hwnd = self._hwnd
            thread = self._thread
        if hwnd:
            try:
                user32 = ctypes.WinDLL("user32", use_last_error=True)
                user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
                user32.PostMessageW.restype = wintypes.BOOL
                user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
            except Exception:
                pass
        if thread is not None and thread.is_alive() and threading.current_thread() is not thread:
            thread.join(timeout=1.5)

    def _make_nid(self, flags: int) -> Any:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = flags
        nid.uCallbackMessage = WM_TRAY_CALLBACK
        nid.hIcon = self._hicon
        nid.szTip = self._tooltip
        return nid

    def _thread_main(self) -> None:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)

        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE
        user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        user32.RegisterWindowMessageW.restype = wintypes.UINT
        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.DefWindowProcW.restype = ctypes.c_ssize_t
        user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
        user32.RegisterClassW.restype = wintypes.ATOM
        user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
        user32.UnregisterClassW.restype = wintypes.BOOL
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            wintypes.HMENU,
            wintypes.HINSTANCE,
            wintypes.LPVOID,
        ]
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.DestroyWindow.argtypes = [wintypes.HWND]
        user32.DestroyWindow.restype = wintypes.BOOL
        user32.PostQuitMessage.argtypes = [ctypes.c_int]
        user32.PostQuitMessage.restype = None
        user32.GetSystemMetrics.argtypes = [ctypes.c_int]
        user32.GetSystemMetrics.restype = ctypes.c_int
        user32.LoadImageW.argtypes = [
            wintypes.HINSTANCE,
            wintypes.LPCWSTR,
            wintypes.UINT,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        user32.LoadImageW.restype = wintypes.HANDLE
        user32.LoadIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR]
        user32.LoadIconW.restype = wintypes.HICON
        user32.DestroyIcon.argtypes = [wintypes.HICON]
        user32.DestroyIcon.restype = wintypes.BOOL
        user32.CreatePopupMenu.argtypes = []
        user32.CreatePopupMenu.restype = wintypes.HMENU
        user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
        user32.AppendMenuW.restype = wintypes.BOOL
        user32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
        user32.SetMenuDefaultItem.restype = wintypes.BOOL
        user32.DestroyMenu.argtypes = [wintypes.HMENU]
        user32.DestroyMenu.restype = wintypes.BOOL
        user32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
        user32.GetCursorPos.restype = wintypes.BOOL
        user32.SetForegroundWindow.argtypes = [wintypes.HWND]
        user32.SetForegroundWindow.restype = wintypes.BOOL
        user32.TrackPopupMenu.argtypes = [
            wintypes.HMENU,
            wintypes.UINT,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            wintypes.LPVOID,
        ]
        user32.TrackPopupMenu.restype = wintypes.BOOL
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.PostMessageW.restype = wintypes.BOOL
        user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        user32.GetMessageW.restype = wintypes.BOOL
        user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.TranslateMessage.restype = wintypes.BOOL
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.DispatchMessageW.restype = ctypes.c_ssize_t

        shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
        shell32.Shell_NotifyIconW.restype = wintypes.BOOL

        self._msg_taskbar_created = int(user32.RegisterWindowMessageW("TaskbarCreated") or 0)
        hinst = kernel32.GetModuleHandleW(None)

        def _add_tray_icon() -> bool:
            nid = self._make_nid(NIF_MESSAGE | NIF_ICON | NIF_TIP)
            return bool(shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))

        def _remove_tray_icon() -> None:
            if self._hwnd:
                nid = self._make_nid(0)
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))

        def _show_popup_menu(hwnd: int) -> None:
            items = list(self._menu_builder())
            if not items:
                return
            hmenu = user32.CreatePopupMenu()
            if not hmenu:
                return
            callbacks: dict[int, Callable[[], Any]] = {}
            try:
                cmd_id = 1001
                first_cmd = 0
                for spec in items:
                    if spec is None:
                        user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
                    else:
                        label, cb = spec
                        user32.AppendMenuW(hmenu, MF_STRING, cmd_id, label)
                        callbacks[cmd_id] = cb
                        if first_cmd == 0:
                            first_cmd = cmd_id
                        cmd_id += 1
                if first_cmd:
                    user32.SetMenuDefaultItem(hmenu, first_cmd, 0)
                pt = POINT()
                user32.GetCursorPos(ctypes.byref(pt))
                user32.SetForegroundWindow(hwnd)
                chosen = int(
                    user32.TrackPopupMenu(
                        hmenu,
                        TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        None,
                    )
                )
                user32.PostMessageW(hwnd, WM_NULL, 0, 0)
                if chosen in callbacks:
                    self._dispatch_ui(callbacks[chosen])
            finally:
                user32.DestroyMenu(hmenu)

        def _wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            if self._msg_taskbar_created and msg == self._msg_taskbar_created:
                with self._lock:
                    self._active = _add_tray_icon()
                return 0
            if msg == WM_TRAY_CALLBACK:
                ev = int(lparam) & 0xFFFF
                if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    if self._on_open is not None:
                        self._dispatch_ui(self._on_open)
                    return 0
                if ev in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    _show_popup_menu(hwnd)
                    return 0
            if msg == WM_CLOSE:
                _remove_tray_icon()
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                _remove_tray_icon()
                user32.PostQuitMessage(0)
                return 0
            return int(user32.DefWindowProcW(hwnd, msg, wparam, lparam))

        self._wndproc_ref = WNDPROC(_wnd_proc)
        wc = WNDCLASSW()
        wc.lpfnWndProc = self._wndproc_ref  # type: ignore[assignment]
        wc.hInstance = hinst
        wc.lpszClassName = self.class_name
        atom = user32.RegisterClassW(ctypes.byref(wc))
        if not atom:
            if ctypes.get_last_error() != 1410:  # ERROR_CLASS_ALREADY_EXISTS
                self._wndproc_ref = None
                self._started.set()
                return

        hicon = 0
        try:
            hwnd = user32.CreateWindowExW(
                0,
                self.class_name,
                f"{self.class_name}_Host",
                0,
                0,
                0,
                0,
                0,
                None,
                None,
                hinst,
                None,
            )
            if not hwnd:
                self._started.set()
                return

            if self.ico_path:
                cx = max(16, int(user32.GetSystemMetrics(SM_CXSMICON) or 16))
                cy = max(16, int(user32.GetSystemMetrics(SM_CYSMICON) or 16))
                hicon = int(user32.LoadImageW(None, self.ico_path, IMAGE_ICON, cx, cy, LR_LOADFROMFILE) or 0)
                if hicon:
                    self._owns_icon = True
            if not hicon:
                hicon = int(user32.LoadIconW(None, ctypes.cast(IDI_APPLICATION, wintypes.LPCWSTR)) or 0)

            with self._lock:
                self._hwnd = int(hwnd)
                self._hicon = int(hicon)
                self._active = _add_tray_icon()
            self._started.set()

            msg = wintypes.MSG()
            while int(user32.GetMessageW(ctypes.byref(msg), None, 0, 0)) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            with self._lock:
                self._active = False
                self._hwnd = 0
            if self._owns_icon and hicon:
                user32.DestroyIcon(hicon)
                self._owns_icon = False
            try:
                user32.UnregisterClassW(self.class_name, hinst)
            except Exception:
                pass
            self._wndproc_ref = None
            self._started.set()


class RasenTrayController:
    """High-level silent break-seal tray controller with graceful headless fallback."""

    def __init__(
        self,
        *,
        tooltip: str = "Rasen-Fuukin · 螺旋风琴",
        headless: bool | None = None,
        on_feedback: Callable[[str, str], Any] | None = None,
        on_toggle_dnd: Callable[[bool], Any] | None = None,
        class_name: str = "RasenFuukinTrayWindow",
        ico_path: str | Path | None = None,
        max_history: int = 128,
    ) -> None:
        self._lock = threading.RLock()
        self._base_tooltip = truncate_tray_text(tooltip, MAX_TOOLTIP_LEN)
        self._on_feedback = on_feedback
        self._on_toggle_dnd = on_toggle_dnd
        self._class_name = class_name
        self._ico_path = ico_path
        self._max_history = max(1, int(max_history))

        self._headless = (not IS_WIN32) if headless is None else (bool(headless) or not IS_WIN32)
        self._dnd_enabled = False
        self._suppressed_count = 0
        self._notifications: deque[TrayNotification] = deque(maxlen=self._max_history)
        self._last_notification: TrayNotification | None = None

        self._sink: HeadlessTraySink | RasenWinTray
        if self._headless:
            self._sink = HeadlessTraySink(tooltip=self._base_tooltip, max_balloons=self._max_history)
        else:
            self._sink = RasenWinTray(
                class_name=self._class_name,
                tooltip=self._base_tooltip,
                ico_path=self._ico_path,
                menu_builder=self._build_menu_specs,
            )

    def __enter__(self) -> "RasenTrayController":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    @property
    def is_headless(self) -> bool:
        with self._lock:
            return self._headless

    @property
    def active(self) -> bool:
        with self._lock:
            return self._sink.active

    @property
    def dnd_enabled(self) -> bool:
        with self._lock:
            return self._dnd_enabled

    @property
    def tooltip(self) -> str:
        with self._lock:
            return self._sink.tooltip

    @property
    def suppressed_count(self) -> int:
        with self._lock:
            return self._suppressed_count

    @property
    def last_notification(self) -> TrayNotification | None:
        with self._lock:
            return self._last_notification

    @property
    def notifications(self) -> tuple[TrayNotification, ...]:
        with self._lock:
            return tuple(self._notifications)

    @property
    def sink(self) -> HeadlessTraySink | RasenWinTray:
        with self._lock:
            return self._sink

    def _effective_tooltip(self) -> str:
        if self._dnd_enabled:
            suffix = " [DND]"
            base = truncate_tray_text(self._base_tooltip, MAX_TOOLTIP_LEN - len(suffix))
            return f"{base}{suffix}"
        return self._base_tooltip

    def _build_menu_specs(self) -> list[MenuSpec]:
        dnd_label = "退出免打扰 (DND)" if self._dnd_enabled else "开启免打扰 (DND)"
        return [
            ("采纳最近破封提案", lambda: self.trigger_menu_action("accept_last")),
            ("少烦我（忽略最近提案）", lambda: self.trigger_menu_action("dismiss_last")),
            None,
            (dnd_label, lambda: self.trigger_menu_action("toggle_dnd")),
            None,
            ("退出托盘", self.stop),
        ]

    def start(self) -> bool:
        with self._lock:
            sink = self._sink
        started = sink.start()
        if not started and not self._headless:
            try:
                sink.stop()
            except Exception:
                pass
            fallback = HeadlessTraySink(tooltip=self._effective_tooltip(), max_balloons=self._max_history)
            fallback.start()
            with self._lock:
                self._sink = fallback
                self._headless = True
            return True
        return bool(started)

    def stop(self) -> None:
        with self._lock:
            sink = self._sink
        sink.stop()

    def update_tooltip(self, tooltip: str) -> bool:
        with self._lock:
            self._base_tooltip = truncate_tray_text(tooltip, MAX_TOOLTIP_LEN)
            effective = self._effective_tooltip()
            sink = self._sink
        return sink.update_tooltip(effective)

    def clear_notifications(self) -> None:
        with self._lock:
            self._notifications.clear()
            self._last_notification = None
            if isinstance(self._sink, HeadlessTraySink):
                self._sink.clear()

    def notify_break_seal(self, item: Mapping[str, Any], *, silent: bool = True) -> TrayNotification:
        intent_id = str(item.get("intent_id") or item.get("id") or "").strip()
        domain = str(item.get("domain") or "proj").strip() or "proj"
        raw_title = item.get("title") or item.get("headline") or f"[{domain}] 破封提案"
        raw_body = (
            item.get("body")
            or item.get("message")
            or item.get("summary")
            or item.get("reason")
            or item.get("detail")
            or ""
        )
        created_at = str(item.get("created_at") or item.get("timestamp") or "").strip() or _utc_now_iso()

        title = truncate_tray_text(raw_title, MAX_BALLOON_TITLE_LEN)
        body = truncate_tray_text(raw_body, MAX_BALLOON_BODY_LEN)
        note = TrayNotification(
            intent_id=intent_id,
            domain=domain,
            title=title,
            body=body,
            silent=bool(silent),
            created_at=created_at,
        )

        with self._lock:
            self._notifications.append(note)
            self._last_notification = note
            dnd = self._dnd_enabled
            sink = self._sink
            if dnd:
                self._suppressed_count += 1

        if not dnd:
            sink.notify_balloon(note.title, note.body, silent=note.silent)
        return note

    def trigger_menu_action(self, action: str, *, domain: str = "proj") -> dict[str, Any]:
        normalized = str(action or "").strip().lower()
        with self._lock:
            last = self._last_notification

        if normalized in ("accept_last", "dismiss_last"):
            feedback_kind = "accept" if normalized == "accept_last" else "dismiss"
            requested_domain = str(domain or "").strip()
            if last is not None and (not requested_domain or requested_domain == "proj") and last.domain:
                resolved_domain = last.domain
            else:
                resolved_domain = requested_domain or (last.domain if last is not None and last.domain else "proj")
            intent_id = last.intent_id if last is not None else ""
            callback_called = False
            callback_result: Any = None
            if self._on_feedback is not None:
                callback_called = True
                try:
                    callback_result = self._on_feedback(resolved_domain, feedback_kind)
                except Exception as exc:
                    return {
                        "ok": False,
                        "action": normalized,
                        "domain": resolved_domain,
                        "intent_id": intent_id,
                        "feedback": feedback_kind,
                        "dnd": self.dnd_enabled,
                        "callback_called": True,
                        "callback_result": None,
                        "error": str(exc),
                    }
            return {
                "ok": True,
                "action": normalized,
                "domain": resolved_domain,
                "intent_id": intent_id,
                "feedback": feedback_kind,
                "dnd": self.dnd_enabled,
                "callback_called": callback_called,
                "callback_result": callback_result,
            }

        if normalized == "toggle_dnd":
            with self._lock:
                self._dnd_enabled = not self._dnd_enabled
                new_dnd = self._dnd_enabled
                effective_tip = self._effective_tooltip()
                sink = self._sink
            sink.update_tooltip(effective_tip)
            callback_called = False
            callback_result = None
            if self._on_toggle_dnd is not None:
                callback_called = True
                try:
                    callback_result = self._on_toggle_dnd(new_dnd)
                except Exception as exc:
                    return {
                        "ok": False,
                        "action": normalized,
                        "domain": str(domain or "proj").strip() or "proj",
                        "intent_id": last.intent_id if last is not None else "",
                        "dnd": new_dnd,
                        "callback_called": True,
                        "callback_result": None,
                        "error": str(exc),
                    }
            return {
                "ok": True,
                "action": normalized,
                "domain": str(domain or "proj").strip() or "proj",
                "intent_id": last.intent_id if last is not None else "",
                "dnd": new_dnd,
                "callback_called": callback_called,
                "callback_result": callback_result,
            }

        return {
            "ok": False,
            "action": normalized,
            "domain": str(domain or "proj").strip() or "proj",
            "intent_id": last.intent_id if last is not None else "",
            "dnd": self.dnd_enabled,
            "callback_called": False,
            "callback_result": None,
            "error": f"unsupported_action:{normalized}",
        }


__all__ = [
    "IS_WIN32",
    "MAX_BALLOON_BODY_LEN",
    "MAX_BALLOON_TITLE_LEN",
    "MAX_TOOLTIP_LEN",
    "NIF_ICON",
    "NIF_INFO",
    "NIF_MESSAGE",
    "NIF_TIP",
    "NIIF_INFO",
    "NIIF_NOSOUND",
    "HeadlessTraySink",
    "MenuSpec",
    "RasenTrayController",
    "RasenWinTray",
    "TrayNotification",
    "build_balloon_info_flags",
    "truncate_tray_text",
]
