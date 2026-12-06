"""Unit tests for rasen_fuukin.compiler (TorchPicker + narrow-semantic runners)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
import json
import unittest
import urllib.error
from unittest.mock import Mock

from rasen_fuukin.compiler import (
    CallableCompilerRunner,
    CompileReport,
    CompilerRunnerError,
    CompilerRunnerProtocol,
    HttpOpenAICompatRunner,
    PICKER_L0_SHA256,
    PICKER_L0_SYSTEM_PROMPT,
    TorchPicker,
)
from rasen_fuukin.core.contracts import TriggerPin, TypedIntention


NOW_ISO = "2026-11-28T14:30:00+08:00"


class _FakeHttpResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self, size: int = -1) -> bytes:
        return self._body if size < 0 else self._body[:size]

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class TestTorchPickerL0AndBanterGate(unittest.TestCase):
    def test_l0_prompt_hash_lock(self) -> None:
        expected = hashlib.sha256(PICKER_L0_SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:12]
        self.assertEqual(len(PICKER_L0_SHA256), 12)
        self.assertEqual(PICKER_L0_SHA256, expected)
        picker = TorchPicker()
        self.assertEqual(picker.l0_sha256, PICKER_L0_SHA256)

    def test_banter_gate_skips_chitchat_without_invoking_runner(self) -> None:
        calls = 0

        def _never_called(system_prompt: str, user_payload: str) -> dict:
            nonlocal calls
            calls += 1
            return {"extracted": [], "resolved_ids": []}

        picker = TorchPicker(runner=CallableCompilerRunner(_never_called))
        for utterance in ("哈哈", "收到", "ok", "好的，谢谢！", "haha nice!", "   ", "。。。"):
            report = picker.compile_turn(utterance, now_iso=NOW_ISO)
            self.assertIsInstance(report, CompileReport)
            self.assertTrue(report.skipped_banter, f"Expected banter skip for {utterance!r}")
            self.assertEqual(report.extracted, ())
            self.assertEqual(report.resolved_ids, ())
            self.assertEqual(report.mode, "heuristic")
        self.assertEqual(calls, 0)

    def test_substantive_statement_not_marked_as_banter(self) -> None:
        picker = TorchPicker()
        report = picker.compile_turn(
            "微内核架构将通用白帽底座与私有扩展物理隔离。",
            now_iso=NOW_ISO,
        )
        self.assertFalse(report.skipped_banter)
        self.assertEqual(report.extracted, ())
        self.assertEqual(report.resolved_ids, ())
        self.assertEqual(report.mode, "heuristic")


class TestTorchPickerHeuristicExtraction(unittest.TestCase):
    def setUp(self) -> None:
        self.picker = TorchPicker(default_domain="proj")

    def test_relative_duration_boundaries_and_fallback(self):
        from rasen_fuukin.compiler.picker import _duration_to_timedelta, _zh_duration_to_timedelta

        for convert, unit in ((_duration_to_timedelta, "minutes"), (_zh_duration_to_timedelta, "分钟")):
            for amount in (float("nan"), float("inf"), float("-inf"), -3, 0, 0.00000000001):
                with self.subTest(convert=convert.__name__, amount=amount):
                    self.assertIsNone(convert(amount, unit))
        invalid = ("-3小时后提醒我开会", "负三小时后提醒我开会", "负半小时后提醒我开会",
                   "−3小时后提醒我开会", "二十三小时后提醒我开会", "0小时后提醒我开会",
                   "0.00000000001分钟后提醒我", "in -3 hours remind me", "-3 hours later",
                   "in 0 minutes remind me", "in 0.00000000001 minutes remind me")
        valid = (("半小时后提醒我开会", 30), ("三天后记得交周报", 4320),
                 ("两小时后检查部署", 120), ("3天后提交报告", 4320),
                 ("1.5小时后提醒我", 90), ("20分钟后检查", 20),
                 ("in 30 minutes remind me", 30), ("IN 30 MINUTES remind me", 30),
                 ("999999天后提醒我", 3650 * 1440))
        for runner, mode in ((None, "heuristic"), (Mock(complete_json=Mock(side_effect=RuntimeError("offline"))), "fallback")):
            picker = TorchPicker(runner=runner)
            for text in invalid:
                with self.subTest(mode=mode, text=text):
                    report = picker.compile_turn(text, now_iso=NOW_ISO)
                    self.assertEqual(report.mode, mode)
                    self.assertEqual(report.extracted, ())
            for text, minutes in valid:
                with self.subTest(mode=mode, text=text):
                    report = picker.compile_turn(text, now_iso=NOW_ISO)
                    self.assertEqual(len(report.extracted), 1)
                    self.assertEqual(report.extracted[0].pin.not_before,
                                     (datetime.fromisoformat(NOW_ISO) + timedelta(minutes=minutes)).isoformat())

    def test_local_completion_statements_and_independent_future_actions(self):
        rejected = ("已经完成了三天后要交的周报", "已经完成了两小时后要检查的部署",
                    "已完成三天后要交的周报", "搞定了两小时后要发的邮件",
                    "三天后要交的周报已经做完了", "三天后要交的周报已经完成了",
                    "两小时后要检查的部署已经搞定了", "完成了三天后要交的周报")
        preserved = (("周报尚未完成，三天后提醒我提交", "三天后", "提交"),
                     ("已完成的报告明天归档", "明天", "归档"),
                     ("明天提醒我检查是否已经完成部署", "明天", "检查"),
                     ("Dec 1, 2026 submit report", "Dec 1, 2026", "submit report"),
                     ("记得完成三天后要交的周报", "三天后", "周报"),
                     ("请完成明天要交的报告", "明天", "报告"),
                     ("帮我完成两小时后要发的邮件", "两小时后", "邮件"),
                     ("计划完成三天后要交的周报", "三天后", "周报"))
        old = TypedIntention(intent_id="old", domain="proj", title="提交周报", scope="test",
                             pin=TriggerPin(kind="time_window", target="clock", predicate={}), status="watching")
        for runner in (None, Mock(complete_json=Mock(side_effect=RuntimeError("offline")))):
            picker = TorchPicker(runner=runner)
            for text in rejected:
                with self.subTest(text=text, fallback=runner is not None):
                    self.assertEqual(picker.compile_turn(text, now_iso=NOW_ISO).extracted, ())
            for text, expression, action in preserved:
                with self.subTest(text=text, fallback=runner is not None):
                    report = picker.compile_turn(text, now_iso=NOW_ISO)
                    self.assertEqual(report.mode, "heuristic" if runner is None else "fallback")
                    self.assertEqual(len(report.extracted), 1)
                    self.assertEqual(report.extracted[0].pin.predicate["expression"], expression)
                    self.assertIn(action, report.extracted[0].title)
            for separator in ("。", "，"):
                report = picker.compile_turn("周报已经完成了" + separator + "三天后提醒我写下周周报",
                                             now_iso=NOW_ISO, active_intentions=(old,))
                self.assertEqual(report.resolved_ids, ("old",))
                self.assertEqual(len(report.extracted), 1)
                self.assertIn("写下周周报", report.extracted[0].title)
            report = picker.compile_turn("当部署完成时提醒我检查监控", now_iso=NOW_ISO)
            self.assertEqual(report.extracted[0].pin.kind, "state_delta")

    def test_extract_time_window_zh_and_en(self) -> None:
        # Chinese relative day + clock
        r_tomorrow = self.picker.compile_turn("明天下午3点提醒我提交周报", now_iso=NOW_ISO)
        self.assertFalse(r_tomorrow.skipped_banter)
        self.assertEqual(r_tomorrow.mode, "heuristic")
        self.assertEqual(len(r_tomorrow.extracted), 1)
        item = r_tomorrow.extracted[0]
        self.assertEqual(item.domain, "proj")
        self.assertEqual(item.pin.kind, "time_window")
        self.assertEqual(item.pin.not_before, "2026-11-29T15:00:00+08:00")
        self.assertEqual(item.pin.expires_at, "2026-11-29T17:00:00+08:00")
        self.assertIn("已提交", item.cancel_cues)

        # Chinese weekend
        r_weekend = self.picker.compile_turn("周末帮我整理实验日志", now_iso=NOW_ISO, domain="research")
        self.assertEqual(len(r_weekend.extracted), 1)
        self.assertEqual(r_weekend.extracted[0].domain, "research")
        self.assertEqual(r_weekend.extracted[0].pin.kind, "time_window")
        self.assertIsNotNone(r_weekend.extracted[0].pin.not_before)
        self.assertGreater(len(r_weekend.extracted[0].cancel_cues), 0)

        # English relative duration ("in 2 hours")
        r_hours = self.picker.compile_turn(
            "Remind me in 2 hours to deploy the hotfix",
            now_iso=NOW_ISO,
            domain="infra",
        )
        self.assertEqual(len(r_hours.extracted), 1)
        en_item = r_hours.extracted[0]
        self.assertEqual(en_item.domain, "infra")
        self.assertEqual(en_item.pin.kind, "time_window")
        self.assertEqual(en_item.pin.not_before, "2026-11-28T16:30:00+08:00")
        self.assertIn("deployed", en_item.cancel_cues)

        # Explicit ISO date ("2026-12-01")
        r_date = self.picker.compile_turn("2026-12-01 提交架构评审文档", now_iso=NOW_ISO)
        self.assertEqual(len(r_date.extracted), 1)
        self.assertEqual(r_date.extracted[0].pin.kind, "time_window")
        self.assertEqual(r_date.extracted[0].pin.not_before, "2026-12-01T09:00:00+08:00")
        self.assertEqual(r_date.extracted[0].pin.expires_at, "2026-12-01T23:59:59+08:00")

    def test_extract_state_delta_zh_and_en(self) -> None:
        r_zh_done = self.picker.compile_turn("当 CI 构建完成时提醒我验收", now_iso=NOW_ISO)
        self.assertEqual(len(r_zh_done.extracted), 1)
        zh_item = r_zh_done.extracted[0]
        self.assertEqual(zh_item.pin.kind, "state_delta")
        self.assertEqual(zh_item.pin.target, "CI 构建")
        self.assertEqual(zh_item.pin.predicate["change_type"], "completed")
        self.assertTrue(len(zh_item.cancel_cues) > 0)

        r_zh_update = self.picker.compile_turn("等 SDK 更新后通知我升级依赖", now_iso=NOW_ISO)
        self.assertEqual(len(r_zh_update.extracted), 1)
        self.assertEqual(r_zh_update.extracted[0].pin.kind, "state_delta")
        self.assertEqual(r_zh_update.extracted[0].pin.target, "SDK")
        self.assertEqual(r_zh_update.extracted[0].pin.predicate["change_type"], "updated")

        r_en = self.picker.compile_turn(
            "When the gateway config changes, remind me to reload the worker",
            now_iso=NOW_ISO,
        )
        self.assertEqual(len(r_en.extracted), 1)
        en_item = r_en.extracted[0]
        self.assertEqual(en_item.pin.kind, "state_delta")
        self.assertEqual(en_item.pin.target, "gateway config")
        self.assertEqual(en_item.pin.predicate["change_type"], "changed")
        self.assertTrue(len(en_item.cancel_cues) > 0)

    def test_extract_event_cue_zh_and_en_and_multi_clause(self) -> None:
        r_zh = self.picker.compile_turn(
            "下次聊到缓存策略提醒我补充基准测试",
            now_iso=NOW_ISO,
        )
        self.assertEqual(len(r_zh.extracted), 1)
        zh_item = r_zh.extracted[0]
        self.assertEqual(zh_item.pin.kind, "event_cue")
        self.assertEqual(zh_item.pin.target, "缓存策略")
        self.assertEqual(zh_item.pin.predicate["topic"], "缓存策略")
        self.assertIn("已补充", zh_item.cancel_cues)
        self.assertIn("缓存策略已完成", zh_item.cancel_cues)

        r_en = self.picker.compile_turn(
            "Next time we discuss deployment, remind me to rotate the API keys",
            now_iso=NOW_ISO,
        )
        self.assertEqual(len(r_en.extracted), 1)
        en_item = r_en.extracted[0]
        self.assertEqual(en_item.pin.kind, "event_cue")
        self.assertEqual(en_item.pin.target, "deployment")
        self.assertIn("rotated", en_item.cancel_cues)

        # Multi-clause turn extracts multiple distinct intentions
        r_multi = self.picker.compile_turn(
            "明天提醒我发周报。下次聊到限流提醒我核对阈值。",
            now_iso=NOW_ISO,
        )
        self.assertEqual(len(r_multi.extracted), 2)
        kinds = [item.pin.kind for item in r_multi.extracted]
        self.assertEqual(kinds, ["time_window", "event_cue"])


class TestSemanticSelfCancellation(unittest.TestCase):
    def setUp(self) -> None:
        self.picker = TorchPicker()
        self.active = (
            TypedIntention(
                intent_id="int_report",
                domain="proj",
                title="提交周报",
                scope="proj:time_window",
                pin=TriggerPin(kind="time_window", target="clock", predicate={}),
                cancel_cues=("已提交", "提交完成", "周报已完成"),
                status="watching",
            ),
            TypedIntention(
                intent_id="int_cache",
                domain="infra",
                title="Fix cache leak",
                scope="infra:event_cue",
                pin=TriggerPin(kind="event_cue", target="cache", predicate={"topic": "cache"}),
                cancel_cues=("fixed", "cache done", "resolved"),
                status="watching",
            ),
            TypedIntention(
                intent_id="int_closed",
                domain="proj",
                title="提交周报旧版",
                scope="proj:time_window",
                pin=TriggerPin(kind="time_window", target="clock", predicate={}),
                cancel_cues=("已提交",),
                status="self_cancelled",
            ),
        )

    def test_self_cancel_zh_targets_only_matching_active_intention(self) -> None:
        report = self.picker.compile_turn(
            "周报我刚刚已经提交了",
            now_iso=NOW_ISO,
            active_intentions=self.active,
        )
        self.assertFalse(report.skipped_banter)
        self.assertEqual(report.resolved_ids, ("int_report",))

    def test_self_cancel_en_matches_completion_signal(self) -> None:
        report = self.picker.compile_turn(
            "I already fixed the cache leak earlier today.",
            now_iso=NOW_ISO,
            active_intentions=self.active,
        )
        self.assertEqual(report.resolved_ids, ("int_cache",))

    def test_negative_completion_does_not_resolve(self) -> None:
        r_zh = self.picker.compile_turn(
            "周报还没提交，明天再交",
            now_iso=NOW_ISO,
            active_intentions=self.active,
        )
        self.assertEqual(r_zh.resolved_ids, ())
        self.assertEqual(len(r_zh.extracted), 1)
        self.assertEqual(r_zh.extracted[0].pin.kind, "time_window")

        r_en = self.picker.compile_turn(
            "I haven't fixed the cache leak yet.",
            now_iso=NOW_ISO,
            active_intentions=self.active,
        )
        self.assertEqual(r_en.resolved_ids, ())


class TestRunnerModeAndLosslessFallback(unittest.TestCase):
    def test_callable_runner_mode_and_l0_prefix_injection(self) -> None:
        seen_prompts: list[str] = []
        seen_payloads: list[dict] = []

        def _fake_llm(system_prompt: str, user_payload: str) -> str:
            seen_prompts.append(system_prompt)
            seen_payloads.append(json.loads(user_payload))
            # Return markdown-fenced JSON with one extracted item and one valid + one hallucinated ID
            body = {
                "extracted": [
                    {
                        "title": "Check benchmark regression",
                        "domain": "research",
                        "pin": {
                            "kind": "state_delta",
                            "target": "nightly_bench",
                            "predicate": {"change_type": "completed"},
                        },
                        "salience": 0.85,
                        "urgency": 0.7,
                    }
                ],
                "resolved_ids": ["int_active_1", "int_hallucinated"],
            }
            return f"```json\n{json.dumps(body)}\n```"

        runner = CallableCompilerRunner(_fake_llm)
        self.assertIsInstance(runner, CompilerRunnerProtocol)
        picker = TorchPicker(runner=runner, default_domain="proj")

        active = (
            TypedIntention(
                intent_id="int_active_1",
                domain="proj",
                title="Send release notes",
                scope="proj:time_window",
                pin=TriggerPin(kind="time_window", target="clock", predicate={}),
                status="watching",
            ),
        )
        report = picker.compile_turn(
            "Release notes are out; once nightly_bench finishes, check benchmark regression.",
            now_iso=NOW_ISO,
            active_intentions=active,
        )

        self.assertEqual(report.mode, "runner")
        self.assertFalse(report.skipped_banter)
        self.assertEqual(seen_prompts, [PICKER_L0_SYSTEM_PROMPT])
        self.assertEqual(seen_payloads[0]["now_iso"], NOW_ISO)
        self.assertEqual(len(report.extracted), 1)
        self.assertEqual(report.extracted[0].domain, "research")
        self.assertEqual(report.extracted[0].pin.kind, "state_delta")
        self.assertIn("checked", report.extracted[0].cancel_cues)
        # Hallucinated IDs are filtered out
        self.assertEqual(report.resolved_ids, ("int_active_1",))

    def test_runner_exception_and_bad_schema_fall_back_losslessly(self) -> None:
        active = (
            TypedIntention(
                intent_id="int_report",
                domain="proj",
                title="提交周报",
                scope="proj:time_window",
                pin=TriggerPin(kind="time_window", target="clock", predicate={}),
                cancel_cues=("已提交",),
                status="watching",
            ),
        )

        # Case 1: Runner raises TimeoutError
        def _boom(system_prompt: str, user_payload: str) -> dict:
            raise TimeoutError("simulated upstream timeout")

        picker_timeout = TorchPicker(runner=CallableCompilerRunner(_boom))
        report_timeout = picker_timeout.compile_turn(
            "周报已经提交了。明天提醒我检查监控告警。",
            now_iso=NOW_ISO,
            active_intentions=active,
        )
        self.assertEqual(report_timeout.mode, "fallback")
        self.assertFalse(report_timeout.skipped_banter)
        self.assertEqual(report_timeout.resolved_ids, ("int_report",))
        self.assertEqual(len(report_timeout.extracted), 1)
        self.assertEqual(report_timeout.extracted[0].pin.kind, "time_window")

        # Case 2: Runner returns malformed schema (invalid pin kind)
        def _bad_schema(system_prompt: str, user_payload: str) -> dict:
            return {
                "extracted": [{"title": "bad", "pin": {"kind": "unknown_kind", "target": "x"}}],
                "resolved_ids": [],
            }

        picker_bad = TorchPicker(runner=CallableCompilerRunner(_bad_schema))
        report_bad = picker_bad.compile_turn(
            "Next time we discuss memory leaks, remind me to profile allocations",
            now_iso=NOW_ISO,
        )
        self.assertEqual(report_bad.mode, "fallback")
        self.assertEqual(len(report_bad.extracted), 1)
        self.assertEqual(report_bad.extracted[0].pin.kind, "event_cue")
        self.assertEqual(report_bad.extracted[0].pin.target, "memory leaks")

    def test_http_openai_compat_runner_request_parse_and_error(self) -> None:
        captured: dict = {}

        def _fake_opener(request, timeout: float = 10.0) -> _FakeHttpResponse:
            captured["url"] = request.full_url
            captured["timeout"] = timeout
            captured["headers"] = dict(request.header_items())
            captured["body"] = json.loads(request.data.decode("utf-8"))
            response_envelope = {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "extracted": [
                                        {
                                            "title": "Rotate TLS certificate",
                                            "pin": {
                                                "kind": "time_window",
                                                "target": "clock",
                                                "predicate": {"expression": "2026-12-01"},
                                                "not_before": "2026-12-01T09:00:00+08:00",
                                            },
                                        }
                                    ],
                                    "resolved_ids": [],
                                }
                            )
                        }
                    }
                ]
            }
            return _FakeHttpResponse(json.dumps(response_envelope).encode("utf-8"))

        runner = HttpOpenAICompatRunner(
            "https://example.invalid/v1/chat/completions",
            api_key="sk-secret-value",
            model="flash",
            timeout_sec=5.5,
            opener=_fake_opener,
        )
        self.assertNotIn("sk-secret-value", repr(runner))

        picker = TorchPicker(runner=runner, default_domain="infra")
        report = picker.compile_turn("2026-12-01 rotate TLS certificate", now_iso=NOW_ISO)
        self.assertEqual(report.mode, "runner")
        self.assertEqual(len(report.extracted), 1)
        self.assertEqual(report.extracted[0].title, "Rotate TLS certificate")
        self.assertEqual(captured["url"], "https://example.invalid/v1/chat/completions")
        self.assertEqual(captured["timeout"], 5.5)
        self.assertEqual(captured["headers"].get("Authorization"), "Bearer sk-secret-value")
        self.assertEqual(captured["body"]["model"], "flash")
        self.assertEqual(captured["body"]["messages"][0]["content"], PICKER_L0_SYSTEM_PROMPT)

        # Transport error raises CompilerRunnerError and triggers fallback in TorchPicker
        def _failing_opener(request, timeout: float = 10.0):
            raise urllib.error.URLError("connection refused")

        failing_runner = HttpOpenAICompatRunner(
            "https://example.invalid/v1/chat/completions",
            opener=_failing_opener,
        )
        with self.assertRaises(CompilerRunnerError):
            failing_runner.complete_json(PICKER_L0_SYSTEM_PROMPT, "{}")

        fallback_picker = TorchPicker(runner=failing_runner)
        fallback_report = fallback_picker.compile_turn("in 2 hours check metrics", now_iso=NOW_ISO)
        self.assertEqual(fallback_report.mode, "fallback")
        self.assertEqual(len(fallback_report.extracted), 1)
        self.assertEqual(fallback_report.extracted[0].pin.kind, "time_window")

    def test_custom_str_and_fenced_json_runner_produces_runner_mode(self) -> None:
        from rasen_fuukin.compiler.runner import CompilerRunnerProtocol

        class _RawStrRunner:
            def __init__(self, payload: str) -> None:
                self._payload = payload

            def complete_json(self, system_prompt: str, user_payload: str) -> str:
                return self._payload

        active = (
            TypedIntention(
                intent_id="int_old_task",
                domain="proj",
                title="整理发布说明",
                scope="proj:event_cue",
                pin=TriggerPin(kind="event_cue", target="release", predicate={}),
                status="watching",
            ),
        )

        # Case 1: Custom runner returns raw JSON string directly
        raw_payload = json.dumps(
            {
                "extracted": [
                    {
                        "title": "核对线上告警阈值",
                        "pin": {
                            "kind": "time_window",
                            "target": "clock",
                            "predicate": {"expression": "tomorrow"},
                            "not_before": "2026-12-01T09:00:00+08:00",
                        },
                    }
                ],
                "resolved_ids": ["int_old_task"],
            },
            ensure_ascii=False,
        )
        raw_runner = _RawStrRunner(raw_payload)
        self.assertIsInstance(raw_runner, CompilerRunnerProtocol)
        picker_raw = TorchPicker(runner=raw_runner, default_domain="proj")
        report_raw = picker_raw.compile_turn(
            "发布说明整理好了，明天提醒我核对线上告警阈值。",
            now_iso=NOW_ISO,
            active_intentions=active,
        )
        self.assertEqual(report_raw.mode, "runner")
        self.assertEqual(report_raw.resolved_ids, ("int_old_task",))
        self.assertEqual(len(report_raw.extracted), 1)
        self.assertEqual(report_raw.extracted[0].title, "核对线上告警阈值")
        self.assertEqual(report_raw.extracted[0].pin.kind, "time_window")

        # Case 2: Custom runner returns Markdown ```json fenced string
        fenced_payload = (
            "Here is the compiled intention:\n```json\n"
            + json.dumps(
                {
                    "extracted": [
                        {
                            "title": "复盘缓存穿透指标",
                            "pin": {
                                "kind": "event_cue",
                                "target": "cache audit",
                                "predicate": {"keywords": ["cache", "audit"]},
                            },
                        }
                    ],
                    "resolved_ids": [],
                },
                ensure_ascii=False,
            )
            + "\n```\n"
        )
        fenced_runner = _RawStrRunner(fenced_payload)
        picker_fenced = TorchPicker(runner=fenced_runner, default_domain="infra")
        report_fenced = picker_fenced.compile_turn(
            "下次做 cache audit 时提醒我复盘缓存穿透指标。",
            now_iso=NOW_ISO,
        )
        self.assertEqual(report_fenced.mode, "runner")
        self.assertEqual(len(report_fenced.extracted), 1)
        self.assertEqual(report_fenced.extracted[0].title, "复盘缓存穿透指标")
        self.assertEqual(report_fenced.extracted[0].pin.kind, "event_cue")
        self.assertEqual(report_fenced.extracted[0].pin.target, "cache audit")


if __name__ == "__main__":
    unittest.main()
