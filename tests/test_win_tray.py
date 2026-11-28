# -*- coding: utf-8 -*-
"""Unit tests for the zero-dependency Win32 tray and silent break-seal notifier."""

from __future__ import annotations

import ast
from pathlib import Path
import sys
import unittest
from unittest import mock

from rasen_fuukin.bridges import win_tray
from rasen_fuukin.bridges.win_tray import (
    MAX_BALLOON_BODY_LEN,
    MAX_BALLOON_TITLE_LEN,
    MAX_TOOLTIP_LEN,
    NIF_INFO,
    NIIF_INFO,
    NIIF_NOSOUND,
    HeadlessTraySink,
    RasenTrayController,
    RasenWinTray,
    TrayNotification,
    build_balloon_info_flags,
    truncate_tray_text,
)


class TestTrayFormattingAndFlags(unittest.TestCase):
    def test_truncate_tray_text_limits_and_sanitization(self) -> None:
        self.assertEqual(truncate_tray_text("hello\x00\n  world\t!", 63), "hello world !")
        self.assertEqual(truncate_tray_text("abcdef", 0), "")
        self.assertEqual(truncate_tray_text("abcdef", 1), "a")

        long_title = "破封提案-" + ("风琴" * 50)
        cut_title = truncate_tray_text(long_title, MAX_BALLOON_TITLE_LEN)
        self.assertLessEqual(len(cut_title), MAX_BALLOON_TITLE_LEN)
        self.assertTrue(cut_title.endswith("…"))

        long_body = "摘要内容 " + ("细节" * 200)
        cut_body = truncate_tray_text(long_body, MAX_BALLOON_BODY_LEN)
        self.assertLessEqual(len(cut_body), MAX_BALLOON_BODY_LEN)
        self.assertTrue(cut_body.endswith("…"))

    def test_balloon_flags_honor_silent_flag(self) -> None:
        self.assertEqual(NIF_INFO, 0x00000010)
        self.assertEqual(NIIF_NOSOUND, 0x00000010)
        self.assertEqual(build_balloon_info_flags(silent=True), NIIF_INFO | NIIF_NOSOUND)
        self.assertEqual(build_balloon_info_flags(silent=False), NIIF_INFO)

    def test_top_level_ast_does_not_import_wintypes_unconditionally(self) -> None:
        src_path = Path(win_tray.__file__).resolve()
        tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module == "ctypes":
                imported = {alias.name for alias in node.names}
                self.assertNotIn("wintypes", imported)
        if sys.platform == "win32":
            fields = dict(win_tray.NOTIFYICONDATAW._fields_)
            self.assertEqual(fields["szTip"]._length_, 128)
            self.assertEqual(fields["szInfo"]._length_, 256)
            self.assertEqual(fields["szInfoTitle"]._length_, 64)
            nid = win_tray.NOTIFYICONDATAW()
            nid.szTip = truncate_tray_text("T" * 300, MAX_TOOLTIP_LEN)
            nid.szInfoTitle = truncate_tray_text("H" * 200, MAX_BALLOON_TITLE_LEN)
            nid.szInfo = truncate_tray_text("B" * 500, MAX_BALLOON_BODY_LEN)
            self.assertEqual(len(nid.szTip), MAX_TOOLTIP_LEN)
            self.assertEqual(len(nid.szInfoTitle), MAX_BALLOON_TITLE_LEN)
            self.assertEqual(len(nid.szInfo), MAX_BALLOON_BODY_LEN)


class TestRasenTrayControllerHeadless(unittest.TestCase):
    def test_lifecycle_and_context_manager(self) -> None:
        tray = RasenTrayController(tooltip="  Rasen-Fuukin \n Tray  ", headless=True)
        self.assertTrue(tray.is_headless)
        self.assertIsInstance(tray.sink, HeadlessTraySink)
        self.assertFalse(tray.active)
        self.assertEqual(tray.tooltip, "Rasen-Fuukin Tray")

        with tray as active_tray:
            self.assertIs(active_tray, tray)
            self.assertTrue(tray.active)
            # Idempotent start while already active.
            self.assertTrue(tray.start())
            self.assertEqual(tray.sink.start_count, 1)  # type: ignore[union-attr]

        self.assertFalse(tray.active)
        self.assertEqual(tray.sink.stop_count, 1)  # type: ignore[union-attr]

    def test_notify_break_seal_truncates_and_records_headless_queue(self) -> None:
        tray = RasenTrayController(headless=True, max_history=2)
        tray.start()
        try:
            n1 = tray.notify_break_seal(
                {
                    "intent_id": "int-001",
                    "domain": "code",
                    "title": "标题" * 40,
                    "body": "正文内容\n" * 80,
                }
            )
            self.assertIsInstance(n1, TrayNotification)
            self.assertEqual(n1.intent_id, "int-001")
            self.assertEqual(n1.domain, "code")
            self.assertTrue(n1.silent)
            self.assertTrue(bool(n1.created_at))
            self.assertLessEqual(len(n1.title), MAX_BALLOON_TITLE_LEN)
            self.assertLessEqual(len(n1.body), MAX_BALLOON_BODY_LEN)

            n2 = tray.notify_break_seal(
                {
                    "id": "int-002",
                    "domain": "ops",
                    "headline": "运维巡检破封",
                    "summary": "发现磁盘使用率突破阈值",
                    "created_at": "2026-11-28T10:00:00+00:00",
                },
                silent=False,
            )
            self.assertEqual(n2.intent_id, "int-002")
            self.assertEqual(n2.title, "运维巡检破封")
            self.assertEqual(n2.body, "发现磁盘使用率突破阈值")
            self.assertEqual(n2.created_at, "2026-11-28T10:00:00+00:00")
            self.assertFalse(n2.silent)

            n3 = tray.notify_break_seal({"intent_id": "int-003", "reason": "第三条触发滚动淘汰"})
            self.assertEqual(n3.domain, "proj")
            self.assertEqual([n.intent_id for n in tray.notifications], ["int-002", "int-003"])
            self.assertEqual(tray.last_notification, n3)

            assert isinstance(tray.sink, HeadlessTraySink)
            self.assertEqual(len(tray.sink.balloons), 2)
            self.assertEqual(tray.sink.balloons[0]["dw_info_flags"], NIIF_INFO)
            self.assertEqual(tray.sink.balloons[1]["dw_info_flags"], NIIF_INFO | NIIF_NOSOUND)
        finally:
            tray.stop()

    def test_menu_action_routing_accept_dismiss_and_dnd(self) -> None:
        feedback_calls: list[tuple[str, str]] = []
        dnd_calls: list[bool] = []

        tray = RasenTrayController(
            tooltip="Rasen-Fuukin · 螺旋风琴",
            headless=True,
            on_feedback=lambda dom, kind: feedback_calls.append((dom, kind)) or f"{dom}:{kind}",
            on_toggle_dnd=lambda enabled: dnd_calls.append(enabled) or enabled,
        )
        tray.start()
        try:
            tray.notify_break_seal(
                {"intent_id": "int-99", "domain": "research", "title": "新文献", "body": "匹配研究线索"}
            )

            res_accept = tray.trigger_menu_action("accept_last")
            self.assertTrue(res_accept["ok"])
            self.assertEqual(res_accept["domain"], "research")
            self.assertEqual(res_accept["intent_id"], "int-99")
            self.assertEqual(res_accept["feedback"], "accept")
            self.assertTrue(res_accept["callback_called"])
            self.assertEqual(res_accept["callback_result"], "research:accept")

            res_dismiss = tray.trigger_menu_action("dismiss_last", domain="explicit_dom")
            self.assertTrue(res_dismiss["ok"])
            self.assertEqual(res_dismiss["domain"], "explicit_dom")
            self.assertEqual(res_dismiss["feedback"], "dismiss")
            self.assertEqual(feedback_calls, [("research", "accept"), ("explicit_dom", "dismiss")])

            # Toggle DND ON -> suppresses balloon delivery while keeping history record.
            res_dnd_on = tray.trigger_menu_action("toggle_dnd")
            self.assertTrue(res_dnd_on["ok"])
            self.assertTrue(res_dnd_on["dnd"])
            self.assertTrue(tray.dnd_enabled)
            self.assertTrue(tray.tooltip.endswith("[DND]"))
            self.assertLessEqual(len(tray.tooltip), MAX_TOOLTIP_LEN)

            assert isinstance(tray.sink, HeadlessTraySink)
            before_balloons = len(tray.sink.balloons)
            suppressed_note = tray.notify_break_seal(
                {"intent_id": "int-100", "domain": "research", "title": "静音期间", "body": "不应弹气泡"}
            )
            self.assertEqual(suppressed_note.intent_id, "int-100")
            self.assertEqual(len(tray.sink.balloons), before_balloons)
            self.assertEqual(tray.suppressed_count, 1)
            self.assertEqual(tray.last_notification, suppressed_note)

            # Toggle DND OFF -> resumes balloon delivery.
            res_dnd_off = tray.trigger_menu_action("toggle_dnd")
            self.assertTrue(res_dnd_off["ok"])
            self.assertFalse(res_dnd_off["dnd"])
            self.assertEqual(dnd_calls, [True, False])
            self.assertFalse(tray.tooltip.endswith("[DND]"))

            tray.notify_break_seal({"intent_id": "int-101", "title": "恢复提示", "body": "重新允许无声气泡"})
            self.assertEqual(len(tray.sink.balloons), before_balloons + 1)

            # Unsupported action returns clean error dict.
            res_bad = tray.trigger_menu_action("unknown_cmd")
            self.assertFalse(res_bad["ok"])
            self.assertIn("unsupported_action", res_bad["error"])
        finally:
            tray.stop()

    def test_callback_errors_are_contained(self) -> None:
        def _boom_feedback(_dom: str, _kind: str) -> None:
            raise RuntimeError("feedback-failed")

        def _boom_dnd(_enabled: bool) -> None:
            raise ValueError("dnd-failed")

        tray = RasenTrayController(
            headless=True,
            on_feedback=_boom_feedback,
            on_toggle_dnd=_boom_dnd,
        )
        res_fb = tray.trigger_menu_action("accept_last", domain="proj")
        self.assertFalse(res_fb["ok"])
        self.assertEqual(res_fb["error"], "feedback-failed")

        res_dnd = tray.trigger_menu_action("toggle_dnd")
        self.assertFalse(res_dnd["ok"])
        self.assertEqual(res_dnd["error"], "dnd-failed")

    def test_non_win32_platform_auto_degrades_to_headless(self) -> None:
        with mock.patch.object(win_tray, "IS_WIN32", False):
            raw_win = RasenWinTray()
            self.assertFalse(raw_win.start())
            self.assertFalse(raw_win.notify_balloon("t", "b"))
            raw_win.stop()

            tray = RasenTrayController(headless=None)
            self.assertTrue(tray.is_headless)
            self.assertIsInstance(tray.sink, HeadlessTraySink)
            self.assertTrue(tray.start())
            note = tray.notify_break_seal({"intent_id": "cross-1", "title": "跨平台", "body": "安全降级"})
            self.assertEqual(note.intent_id, "cross-1")
            tray.stop()


if __name__ == "__main__":
    unittest.main()
