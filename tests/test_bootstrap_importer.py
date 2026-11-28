"""Tests for rasen_fuukin.plugins.bootstrap_importer cold-start historical importer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.engine import RasenEngine
from rasen_fuukin.plugins.bootstrap_importer import (
    PLUGIN_NAME,
    BootstrapImporterPlugin,
    RasenBootstrapImporter,
    create_plugin,
)


class TestRasenBootstrapImporter(unittest.TestCase):
    """Verify idempotent cold-start importing, filtering, deduplication, and safety skips."""

    def test_import_tasks_dir_mints_unfinished_skips_completed_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            tasks_root = root / "tasks"
            pack_dir = tasks_root / "20261128_demo_pack"
            pack_dir.mkdir(parents=True)

            plan_md = "\n".join(
                [
                    "# Task Pack Demo",
                    "",
                    "## Task Progress",
                    "",
                    "| Status | ID | Card | Deps | Group | Model | Goal |",
                    "|---|---|---|---|---|---|---|",
                    "| [ ] | T01 | `T01_pending.md` | - | P1 | high | Wire telemetry collector |",
                    "| [~] | T02 | `T02_wip.md` | T01 | P2 | high | Harden cold importer |",
                    "| [x] | T03 | `T03_done.md` | - | P1 | standard | Already shipped feature |",
                    "| [X] | T04 | `T04_done_upper.md` | - | P1 | standard | Completed uppercase row |",
                ]
            )
            (pack_dir / "PLAN.md").write_text(plan_md, encoding="utf-8")

            with RasenEngine(home=root / "rasen_home", load_plugins=False) as engine:
                importer = RasenBootstrapImporter(engine)
                first = importer.import_tasks_dir(
                    tasks_root,
                    now_iso="2026-11-28T10:00:00Z",
                )
                self.assertTrue(first["ok"])
                self.assertEqual(first["files_scanned"], 1)
                self.assertEqual(first["imported"], 2)
                self.assertEqual(first["skipped_completed"], 2)
                self.assertEqual(first["skipped_duplicates"], 0)
                self.assertEqual(first["skipped_unsafe"], 0)
                self.assertEqual(
                    first["intent_ids"],
                    [
                        "task:20261128_demo_pack:T01",
                        "task:20261128_demo_pack:T02",
                    ],
                )

                t01 = engine.cylinder.get("task:20261128_demo_pack:T01")
                t02 = engine.cylinder.get("task:20261128_demo_pack:T02")
                t03 = engine.cylinder.get("task:20261128_demo_pack:T03")
                self.assertIsNotNone(t01)
                self.assertIsNotNone(t02)
                self.assertIsNone(t03)
                assert t01 is not None and t02 is not None
                self.assertEqual(t01.pin.kind, "state_delta")
                self.assertEqual(t01.cancel_cues, ("[x]", "T01"))
                self.assertEqual(t02.pin.kind, "state_delta")
                self.assertEqual(t02.cancel_cues, ("[x]", "T02"))

                # Second import must be 100% deduplicated via SHA-256 fingerprints
                second = importer.import_tasks_dir(
                    tasks_root,
                    now_iso="2026-11-28T10:05:00Z",
                )
                self.assertEqual(second["imported"], 0)
                self.assertEqual(second["skipped_completed"], 2)
                self.assertEqual(second["skipped_duplicates"], 2)
                self.assertEqual(second["intent_ids"], [])
                self.assertEqual(len(engine.cylinder.list_intentions()), 2)

    def test_import_tasks_dir_memory_db_persistence(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            pack_dir = root / "tasks" / "mem_pack"
            pack_dir.mkdir(parents=True)
            (pack_dir / "PLAN.md").write_text(
                "| 状态 | 编号 | 任务卡 | 目标 |\n"
                "|---|---|---|---|\n"
                "| [ ] | T09 | `T09.md` | Check memory db dedup |\n",
                encoding="utf-8",
            )

            with RasenEngine(db_path=":memory:", load_plugins=False) as engine:
                importer = RasenBootstrapImporter(engine)
                r1 = importer.import_tasks_dir(root / "tasks", now_iso="2026-11-28T11:00:00Z")
                r2 = importer.import_tasks_dir(root / "tasks", now_iso="2026-11-28T11:01:00Z")
                self.assertEqual(r1["imported"], 1)
                self.assertEqual(r2["imported"], 0)
                self.assertEqual(r2["skipped_duplicates"], 1)

    def test_import_checkpoints_dir_ingests_markdown_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            ckpt_dir = root / "checkpoints"
            ckpt_dir.mkdir(parents=True)
            (ckpt_dir / "stage_01.md").write_text(
                "# Stage Handoff\n\n"
                "## Next Commitment\n"
                "明天提醒我检查发布回归测试并同步版本记录。\n\n"
                "## Notes\n"
                "Remember tomorrow to verify telemetry rollup metrics.\n",
                encoding="utf-8",
            )

            with RasenEngine(home=root / "rasen_home", load_plugins=False) as engine:
                importer = RasenBootstrapImporter(engine)
                first = importer.import_checkpoints_dir(
                    ckpt_dir,
                    now_iso="2026-11-28T12:00:00Z",
                )
                self.assertTrue(first["ok"])
                self.assertEqual(first["files_scanned"], 1)
                self.assertGreaterEqual(first["imported"], 2)
                self.assertEqual(first["skipped_duplicates"], 0)
                self.assertEqual(first["skipped_unsafe"], 0)

                second = importer.import_checkpoints_dir(
                    ckpt_dir,
                    now_iso="2026-11-28T12:05:00Z",
                )
                self.assertEqual(second["imported"], 0)
                self.assertEqual(second["skipped_duplicates"], first["imported"])

    def test_import_transcript_jsonl_filters_user_turns_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            jsonl_path = root / "transcript.jsonl"
            lines = [
                json.dumps(
                    {
                        "role": "user",
                        "content": "明天提醒我复查部署回滚脚本。",
                        "timestamp": "2026-11-28T09:00:00Z",
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {
                        "type": "USER_EXPLICIT",
                        "message": {"content": [{"type": "text", "text": "Remind me next Monday to audit cold vault."}]},
                        "timestamp": "2026-11-28T09:05:00Z",
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {
                        "role": "assistant",
                        "content": "Sure, I will note that down.",
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {
                        "role": "tool",
                        "content": "command output should be ignored",
                    },
                    ensure_ascii=False,
                ),
                "{malformed json line",
            ]
            jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            with RasenEngine(home=root / "rasen_home", load_plugins=False) as engine:
                importer = RasenBootstrapImporter(engine)
                first = importer.import_transcript_jsonl(
                    jsonl_path,
                    now_iso="2026-11-28T13:00:00Z",
                )
                self.assertTrue(first["ok"])
                self.assertEqual(first["imported"], 2)
                self.assertEqual(first["skipped_non_user"], 2)
                self.assertEqual(first["skipped_invalid"], 1)
                self.assertEqual(first["skipped_duplicates"], 0)
                self.assertEqual(first["skipped_unsafe"], 0)

                second = importer.import_transcript_jsonl(
                    jsonl_path,
                    now_iso="2026-11-28T13:05:00Z",
                )
                self.assertEqual(second["imported"], 0)
                self.assertEqual(second["skipped_duplicates"], 2)
                self.assertEqual(second["skipped_non_user"], 2)
                self.assertEqual(second["skipped_invalid"], 1)

    def test_skips_binary_media_user_uploaded_and_symlinks_without_dereferencing(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            ckpt_dir = root / "checkpoints"
            ckpt_dir.mkdir(parents=True)

            # Safe markdown file
            (ckpt_dir / "safe.md").write_text(
                "明天提醒我核验安全扫描报告。", encoding="utf-8"
            )
            # Binary media files
            (ckpt_dir / "screenshot.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
            (ckpt_dir / "clip.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42")
            # .user_uploaded folder and file
            uploaded_dir = ckpt_dir / ".user_uploaded"
            uploaded_dir.mkdir()
            (uploaded_dir / "secret.md").write_text(
                "MUST NEVER BE READ", encoding="utf-8"
            )
            (ckpt_dir / "note.user_uploaded.md").write_text(
                "MUST NEVER BE READ", encoding="utf-8"
            )

            # External secret target that a symlink points to
            outside_secret = root / "outside_secret.md"
            outside_secret.write_text("OUTSIDE SECRET", encoding="utf-8")
            link_path = ckpt_dir / "escape_link.md"
            symlink_created = False
            try:
                os.symlink(outside_secret, link_path)
                symlink_created = True
            except OSError:
                # Windows without Developer Mode / symlink privilege: simulate via mock below
                pass

            with RasenEngine(home=root / "rasen_home", load_plugins=False) as engine:
                importer = RasenBootstrapImporter(engine)
                res = importer.import_checkpoints_dir(
                    ckpt_dir,
                    now_iso="2026-11-28T14:00:00Z",
                )
                self.assertEqual(res["files_scanned"], 1)
                self.assertEqual(res["imported"], 1)
                expected_unsafe = 5 if symlink_created else 4
                self.assertEqual(res["skipped_unsafe"], expected_unsafe)

                # Direct binary media / .user_uploaded transcript targets must be skipped safely
                media_res = importer.import_transcript_jsonl(ckpt_dir / "screenshot.png")
                self.assertEqual(media_res["imported"], 0)
                self.assertEqual(media_res["skipped_unsafe"], 1)
                self.assertEqual(media_res["skipped_reason"], "binary_media_extension")

                uploaded_res = importer.import_transcript_jsonl(uploaded_dir / "secret.md")
                self.assertEqual(uploaded_res["imported"], 0)
                self.assertEqual(uploaded_res["skipped_unsafe"], 1)
                self.assertEqual(uploaded_res["skipped_reason"], "user_uploaded_blocked")

                # Explicit reparse-point / symlink physical skip test (portable across Windows perms)
                fake_reparse = root / "reparse_transcript.jsonl"
                fake_reparse.write_text('{"role":"user","content":"should skip"}\n', encoding="utf-8")
                with patch(
                    "rasen_fuukin.plugins.bootstrap_importer._is_reparse_or_symlink",
                    side_effect=lambda p: Path(p) == fake_reparse,
                ):
                    rep_res = importer.import_transcript_jsonl(fake_reparse)
                    self.assertEqual(rep_res["imported"], 0)
                    self.assertEqual(rep_res["skipped_unsafe"], 1)
                    self.assertEqual(rep_res["skipped_reason"], "reparse_point_or_symlink")

    def test_plugin_registers_import_cli_and_dispatches(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            pack_dir = root / "tasks" / "cli_pack"
            pack_dir.mkdir(parents=True)
            (pack_dir / "PLAN.md").write_text(
                "| Status | ID | Card | Goal |\n"
                "|---|---|---|---|\n"
                "| [ ] | T01 | `T01_cli.md` | Verify CLI import |\n",
                encoding="utf-8",
            )
            ckpt_dir = root / "checkpoints"
            ckpt_dir.mkdir(parents=True)
            (ckpt_dir / "handoff.md").write_text(
                "明天提醒我核对发布包完整性。",
                encoding="utf-8",
            )

            plugin = create_plugin()
            self.assertIsInstance(plugin, BootstrapImporterPlugin)
            self.assertEqual(plugin.name, PLUGIN_NAME)

            kernel = RasenKernel(home=root / "kernel_home", disable_plugins=False)
            record = kernel.register_plugin(plugin)
            self.assertEqual(record.status, "loaded")
            cmd_spec = kernel.get_cli_command("import")
            self.assertIsNotNone(cmd_spec)
            assert cmd_spec is not None

            engine_home = root / "engine_home"
            with RasenEngine(home=engine_home, load_plugins=False) as engine:
                res = cmd_spec.handler(
                    ["tasks", str(root / "tasks"), "--now", "2026-11-28T15:00:00Z"],
                    engine=engine,
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["imported"], 1)
                self.assertEqual(res["intent_ids"], ["task:cli_pack:T01"])

            # Combined flags mode across a fresh restarted engine instance (verifying persistence + dedup)
            combined = cmd_spec.handler(
                [
                    "--home",
                    str(engine_home),
                    "--tasks-dir",
                    str(root / "tasks"),
                    "--checkpoints-dir",
                    str(ckpt_dir),
                    "--now",
                    "2026-11-28T15:05:00Z",
                ]
            )
            self.assertTrue(combined["ok"])
            self.assertEqual(combined["sources"], ["tasks", "checkpoints"])
            self.assertEqual(combined["reports"]["tasks"]["imported"], 0)
            self.assertEqual(combined["reports"]["tasks"]["skipped_duplicates"], 1)
            self.assertEqual(combined["reports"]["checkpoints"]["imported"], 1)


if __name__ == "__main__":
    unittest.main()
