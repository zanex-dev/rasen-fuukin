"""Tests for rasen_fuukin.plugins.thermal_radar."""

from __future__ import annotations

import ast
import inspect
import json
import os
from pathlib import Path
import stat
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.plugins import thermal_radar
from rasen_fuukin.plugins.thermal_radar import (
    CACHE_SAFE_TTL_SEC,
    CLIFF_HARD_TOKENS,
    CLIFF_WARN_TOKENS,
    COOLING_START_SEC,
    FILE_ATTRIBUTE_REPARSE_POINT,
    ThermalRadar,
    ThermalRadarPlugin,
    classify_thermal_state,
    create_plugin,
    has_reparse_or_symlink,
    read_tail_text,
)


class TestThermalRadarSecurity(unittest.TestCase):
    """Media suffix, upload token, symlink, and reparse-point guards."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.radar = ThermalRadar(self.root / "home")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_forbidden_media_suffixes_rejected(self) -> None:
        media_names = [
            "photo.jpg",
            "avatar.PNG",
            "clip.mp4",
            "voice.wav",
            "track.mp3",
            "frame.webp",
            "anim.gif",
            "movie.mkv",
        ]
        for filename in media_names:
            target = self.root / filename
            target.write_bytes(b"binary-placeholder")
            with self.subTest(filename=filename):
                with self.assertRaises(PermissionError):
                    read_tail_text(target)
                with self.assertRaises(PermissionError):
                    self.radar.probe_transcript(target)
                with self.assertRaises(PermissionError):
                    self.radar.sync_if_opportune(target, lambda text: text, force=True)

    def test_user_uploaded_path_token_rejected(self) -> None:
        upload_dir = self.root / ".user_uploaded"
        upload_dir.mkdir(parents=True, exist_ok=True)
        transcript = upload_dir / "session.jsonl"
        transcript.write_text('{"role":"user","content":"hi"}\n', encoding="utf-8")

        with self.assertRaises(PermissionError):
            self.radar.probe_transcript(transcript)
        with self.assertRaises(PermissionError):
            self.radar.sync_if_opportune(transcript, lambda text: text, force=True)

    def test_symlink_and_reparse_point_rejected(self) -> None:
        transcript = self.root / "session.jsonl"
        transcript.write_text('{"role":"user","content":"hello"}\n', encoding="utf-8")

        fake_symlink_stat = SimpleNamespace(
            st_mode=stat.S_IFLNK | 0o777,
            st_file_attributes=0,
        )
        with mock.patch("os.lstat", return_value=fake_symlink_stat):
            self.assertTrue(has_reparse_or_symlink(transcript))
            with self.assertRaises(PermissionError):
                self.radar.probe_transcript(transcript)

        fake_reparse_stat = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT,
        )
        with mock.patch("os.lstat", return_value=fake_reparse_stat):
            self.assertTrue(has_reparse_or_symlink(transcript))
            with self.assertRaises(PermissionError):
                self.radar.sync_if_opportune(
                    transcript,
                    lambda text: text,
                    force=True,
                )

    def test_wintypes_import_guarded_by_win32_check(self) -> None:
        source = inspect.getsource(thermal_radar)
        tree = ast.parse(source)

        def is_win32_guard(node: ast.AST) -> bool:
            if not isinstance(node, ast.If):
                return False
            test = node.test
            return (
                isinstance(test, ast.Compare)
                and isinstance(test.left, ast.Attribute)
                and isinstance(test.left.value, ast.Name)
                and test.left.value.id == "sys"
                and test.left.attr == "platform"
                and len(test.ops) == 1
                and isinstance(test.ops[0], ast.Eq)
                and len(test.comparators) == 1
                and isinstance(test.comparators[0], ast.Constant)
                and test.comparators[0].value == "win32"
            )

        found_wintypes_import = False

        def walk(node: ast.AST, inside_win32_if: bool) -> None:
            nonlocal found_wintypes_import
            if isinstance(node, ast.ImportFrom) and node.module == "ctypes":
                if any(alias.name == "wintypes" for alias in node.names):
                    found_wintypes_import = True
                    self.assertTrue(
                        inside_win32_if,
                        "from ctypes import wintypes must be inside if sys.platform == 'win32'",
                    )
            next_inside = inside_win32_if or is_win32_guard(node)
            for child in ast.iter_child_nodes(node):
                walk(child, next_inside)

        walk(tree, False)
        self.assertTrue(found_wintypes_import)


class TestThermalStatesAndSync(unittest.TestCase):
    """Four-tier thermal state machine, lock-free tail read, and cooling piggyback."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.transcript = self.root / "transcript.jsonl"
        self.transcript.write_text(
            '{"turn":1,"text":"initial line"}\n',
            encoding="utf-8",
        )
        self.base_mtime = 1_700_000_000.0
        os.utime(self.transcript, (self.base_mtime, self.base_mtime))
        self.radar = ThermalRadar(self.home, clock=lambda: self.base_mtime)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_four_tier_thermal_state_classification(self) -> None:
        self.assertEqual(CACHE_SAFE_TTL_SEC, 250.0)
        self.assertEqual(COOLING_START_SEC, 190.0)
        self.assertEqual(classify_thermal_state(-1.0), "HOT")
        self.assertEqual(classify_thermal_state(0.0), "HOT")
        self.assertEqual(classify_thermal_state(4.99), "HOT")
        self.assertEqual(classify_thermal_state(5.0), "WARM")
        self.assertEqual(classify_thermal_state(189.99), "WARM")
        self.assertEqual(classify_thermal_state(190.0), "COOLING_WINDOW")
        self.assertEqual(classify_thermal_state(225.0), "COOLING_WINDOW")
        self.assertEqual(classify_thermal_state(250.0), "COOLING_WINDOW")
        self.assertEqual(classify_thermal_state(250.01), "COLD")

    def test_probe_transcript_all_four_states(self) -> None:
        cases = [
            (2.0, "HOT", 248.0, False),
            (60.0, "WARM", 190.0, False),
            (205.0, "COOLING_WINDOW", 45.0, True),
            (300.0, "COLD", 0.0, False),
        ]
        for idle_sec, expected_state, expected_ttl, expected_piggyback in cases:
            with self.subTest(idle_sec=idle_sec, expected_state=expected_state):
                probe = self.radar.probe_transcript(
                    self.transcript,
                    now_epoch=self.base_mtime + idle_sec,
                )
                self.assertEqual(probe["thermal_state"], expected_state)
                self.assertAlmostEqual(probe["idle_sec"], idle_sec, places=2)
                self.assertAlmostEqual(
                    probe["remaining_ttl_sec"],
                    expected_ttl,
                    places=2,
                )
                self.assertEqual(probe["should_piggyback"], expected_piggyback)
                self.assertFalse(probe["cliff_warning"])

    def test_hot_never_preempts_unless_forced(self) -> None:
        ingested: list[str] = []
        res_hot = self.radar.sync_if_opportune(
            self.transcript,
            ingested.append,
            now_epoch=self.base_mtime + 1.5,
        )
        self.assertFalse(res_hot["synced"])
        self.assertTrue(res_hot["skipped_hot"])
        self.assertEqual(res_hot["thermal_state"], "HOT")
        self.assertEqual(ingested, [])
        self.assertFalse((self.home / "thermal_cursors.json").exists())

        res_warm = self.radar.sync_if_opportune(
            self.transcript,
            ingested.append,
            now_epoch=self.base_mtime + 120.0,
        )
        self.assertFalse(res_warm["synced"])
        self.assertFalse(res_warm["skipped_hot"])
        self.assertTrue(res_warm["skipped_warm"])
        self.assertEqual(ingested, [])

        res_forced = self.radar.sync_if_opportune(
            self.transcript,
            ingested.append,
            now_epoch=self.base_mtime + 1.0,
            force=True,
        )
        self.assertTrue(res_forced["synced"])
        self.assertFalse(res_forced["skipped_hot"])
        self.assertEqual(len(ingested), 1)
        self.assertIn("initial line", ingested[0])

    def test_cooling_window_and_cold_incremental_sync_with_cursor_persistence(self) -> None:
        ingested: list[str] = []

        first = self.radar.sync_if_opportune(
            self.transcript,
            ingested.append,
            now_epoch=self.base_mtime + 210.0,
        )
        self.assertTrue(first["synced"])
        self.assertTrue(first["should_piggyback"])
        self.assertEqual(first["thermal_state"], "COOLING_WINDOW")
        self.assertEqual(first["lines_synced"], 1)
        self.assertEqual(len(ingested), 1)
        self.assertTrue((self.home / "thermal_cursors.json").exists())

        # No new data -> no duplicate ingestion
        noop = self.radar.sync_if_opportune(
            self.transcript,
            ingested.append,
            now_epoch=self.base_mtime + 220.0,
        )
        self.assertFalse(noop["synced"])
        self.assertEqual(noop["reason"], "no_new_data")
        self.assertEqual(len(ingested), 1)

        # Append new lines and sync during COLD state
        with self.transcript.open("a", encoding="utf-8") as handle:
            handle.write('{"turn":2,"text":"second line"}\n')
            handle.write('{"turn":3,"text":"third line"}\n')
        os.utime(self.transcript, (self.base_mtime, self.base_mtime))

        second = self.radar.sync_if_opportune(
            self.transcript,
            ingested.append,
            now_epoch=self.base_mtime + 400.0,
        )
        self.assertTrue(second["synced"])
        self.assertEqual(second["thermal_state"], "COLD")
        self.assertEqual(second["lines_synced"], 2)
        self.assertEqual(len(ingested), 2)
        self.assertNotIn("initial line", ingested[1])
        self.assertIn("second line", ingested[1])
        self.assertIn("third line", ingested[1])

        # Cursor resets when file is truncated/rotated
        self.transcript.write_text('{"turn":1,"text":"rotated"}\n', encoding="utf-8")
        os.utime(self.transcript, (self.base_mtime, self.base_mtime))
        third = self.radar.sync_if_opportune(
            self.transcript,
            ingested.append,
            now_epoch=self.base_mtime + 200.0,
        )
        self.assertTrue(third["synced"])
        self.assertTrue(third["cursor_reset"])
        self.assertIn("rotated", ingested[2])

    def test_failed_ingest_does_not_advance_cursor(self) -> None:
        def failing_ingest(_delta: str) -> None:
            raise RuntimeError("transient sink failure")

        with self.assertRaises(RuntimeError):
            self.radar.sync_if_opportune(
                self.transcript,
                failing_ingest,
                now_epoch=self.base_mtime + 215.0,
            )

        self.assertEqual(self.radar.get_cursor(self.transcript), {})

    def test_lock_free_shared_tail_read_while_writer_open(self) -> None:
        live_path = self.root / "live_writer.jsonl"
        with live_path.open("w+", encoding="utf-8") as writer:
            for idx in range(120):
                writer.write(json.dumps({"line": idx, "pad": "x" * 160}) + "\n")
            writer.flush()

            text, file_size, truncated = read_tail_text(live_path, max_bytes=1024)
            self.assertTrue(truncated)
            self.assertGreater(file_size, 1024)
            lines = [ln for ln in text.splitlines() if ln.strip()]
            self.assertGreater(len(lines), 0)
            # First returned line must be a complete valid JSON object
            first_obj = json.loads(lines[0])
            last_obj = json.loads(lines[-1])
            self.assertEqual(last_obj["line"], 119)
            self.assertGreater(first_obj["line"], 0)

            # Also verify sync_if_opportune reads cleanly while writer handle is open
            writer.write(json.dumps({"line": 120, "pad": "tail"}) + "\n")
            writer.flush()
            captured: list[str] = []
            sync_res = self.radar.sync_if_opportune(
                live_path,
                captured.append,
                now_epoch=time.time() + 210.0,
            )
            self.assertTrue(sync_res["synced"])
            self.assertIn('"line": 120', captured[0])


class TestCliffWarningAndPlugin(unittest.TestCase):
    """180K/200K context cliff warning and ThermalRadarPlugin factory."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.radar = ThermalRadar(self.home)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_180k_and_200k_cliff_warnings_from_usage_metadata(self) -> None:
        self.assertEqual(CLIFF_WARN_TOKENS, 180_000)
        self.assertEqual(CLIFF_HARD_TOKENS, 200_000)

        safe_file = self.root / "safe.jsonl"
        safe_file.write_text(
            json.dumps({"usage": {"total_tokens": 120_000}}) + "\n",
            encoding="utf-8",
        )
        safe_probe = self.radar.probe_transcript(safe_file, now_epoch=time.time() + 200.0)
        self.assertEqual(safe_probe["estimated_tokens"], 120_000)
        self.assertFalse(safe_probe["cliff_warning"])
        self.assertFalse(safe_probe["cliff_critical"])
        self.assertEqual(safe_probe["cliff_level"], "SAFE")
        self.assertIsNone(safe_probe["cliff_alert"])

        warn_file = self.root / "warn.jsonl"
        warn_file.write_text(
            json.dumps({"usage": {"prompt_tokens": 185_000}}) + "\n",
            encoding="utf-8",
        )
        warn_probe = self.radar.probe_transcript(warn_file, now_epoch=time.time() + 200.0)
        self.assertEqual(warn_probe["estimated_tokens"], 185_000)
        self.assertTrue(warn_probe["cliff_warning"])
        self.assertFalse(warn_probe["cliff_critical"])
        self.assertEqual(warn_probe["cliff_level"], "WARNING")
        self.assertIsNotNone(warn_probe["cliff_alert"])
        self.assertEqual(warn_probe["cliff_alert"]["severity"], "HIGH")
        self.assertEqual(warn_probe["cliff_alert"]["tokens_to_cliff"], 15_000)

        hard_file = self.root / "hard.jsonl"
        hard_file.write_text(
            json.dumps({"usage": {"total_tokens": 204_500}}) + "\n",
            encoding="utf-8",
        )
        hard_probe = self.radar.probe_transcript(hard_file, now_epoch=time.time() + 200.0)
        self.assertEqual(hard_probe["estimated_tokens"], 204_500)
        self.assertTrue(hard_probe["cliff_warning"])
        self.assertTrue(hard_probe["cliff_critical"])
        self.assertEqual(hard_probe["cliff_level"], "CRITICAL")
        self.assertEqual(hard_probe["cliff_alert"]["severity"], "CRITICAL")
        self.assertEqual(hard_probe["cliff_alert"]["priority"], "P0")
        self.assertEqual(hard_probe["recommended_action"], "HANDOFF_IMMEDIATELY")

    def test_cliff_warning_from_raw_byte_size_heuristic(self) -> None:
        large_file = self.root / "large_raw.log"
        # 740,000 bytes / 4 = 185,000 estimated tokens (>= 180K warn threshold)
        large_file.write_bytes(b"a" * 740_000)
        probe = self.radar.probe_transcript(large_file, now_epoch=time.time() + 200.0)
        self.assertEqual(probe["estimated_tokens"], 185_000)
        self.assertTrue(probe["cliff_warning"])
        self.assertFalse(probe["cliff_critical"])

    def test_create_plugin_and_kernel_registration(self) -> None:
        plugin = create_plugin(home=self.home)
        self.assertIsInstance(plugin, ThermalRadarPlugin)
        self.assertEqual(plugin.name, "thermal_radar")

        kernel = RasenKernel(home=self.home)
        record = kernel.register_plugin(plugin, name="thermal_radar", source="builtin")
        self.assertEqual(record.name, "thermal_radar")
        reg_info = plugin.register(kernel)
        self.assertEqual(reg_info["plugin"], "thermal_radar")

        transcript = self.root / "plugin_probe.jsonl"
        transcript.write_text('{"usage":{"total_tokens":190000}}\n', encoding="utf-8")
        probe = plugin.probe_transcript(transcript, now_epoch=time.time() + 210.0)
        self.assertTrue(probe["cliff_warning"])
        self.assertTrue(probe["should_piggyback"])

        missing_probe = plugin.probe_transcript(self.root / "missing.jsonl")
        self.assertFalse(missing_probe["exists"])
        self.assertFalse(missing_probe["cliff_warning"])


if __name__ == "__main__":
    unittest.main()
