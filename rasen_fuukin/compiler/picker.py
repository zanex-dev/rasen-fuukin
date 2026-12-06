"""TorchPicker dual-mode prospective intention compiler (heuristic + narrow runner)."""

from __future__ import annotations

import calendar
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import json
import math
import re
from typing import Any

from rasen_fuukin.core.contracts import (
    LOCKED_DOMAINS,
    PIN_KINDS,
    TriggerPin,
    TypedIntention,
)

from .runner import CompilerRunnerProtocol, parse_json_object


PICKER_L0_SYSTEM_PROMPT: str = (
    "You are TorchPicker, the immutable L0 prospective intention compiler for rasen-fuukin.\n"
    "Given one user turn, current ISO-8601 timestamp (now_iso), default_domain, and active_intentions, "
    "return STRICT JSON with exactly two keys: {\"extracted\": [...], \"resolved_ids\": [...]}.\n"
    "Rules:\n"
    "1. Extract ONLY actionable future commitments, scheduled reminders (time_window), "
    "conditional state transitions (state_delta), or topic-cued follow-ups (event_cue).\n"
    "2. Ignore banter, acknowledgements, and pure past/static statements.\n"
    "3. Each extracted item MUST include title, pin {kind, target, predicate, not_before, expires_at}, "
    "domain in (proj|infra|research|companion|life), cancel_cues (completion/negation phrases), "
    "tags, salience (0..1), urgency (0..1).\n"
    "4. Include an active intention's intent_id in resolved_ids ONLY when the turn clearly confirms "
    "it is completed, superseded, or cancelled (never when it is still pending or negated).\n"
    "5. Output raw JSON only with no markdown or commentary."
)

PICKER_L0_SHA256: str = hashlib.sha256(
    PICKER_L0_SYSTEM_PROMPT.encode("utf-8")
).hexdigest()[:12]

_VALID_MODES: frozenset[str] = frozenset(("heuristic", "runner", "fallback"))
_ACTIVE_STATUSES: frozenset[str] = frozenset(("formed", "watching", "staged"))
_DOMAIN_SET: frozenset[str] = frozenset(LOCKED_DOMAINS)
_PIN_KIND_SET: frozenset[str] = frozenset(PIN_KINDS)

# ---------------------------------------------------------------------------
# Banter / Chitchat Gate tables
# ---------------------------------------------------------------------------

_BANTER_TOKENS: frozenset[str] = frozenset(
    {
        # Chinese short acknowledgements / reactions / greetings
        "哈哈",
        "哈哈哈",
        "哈哈哈哈",
        "呵呵",
        "嘿嘿",
        "嘻嘻",
        "笑死",
        "收到",
        "收到啦",
        "收到了",
        "好的",
        "好滴",
        "好哒",
        "好呀",
        "好嘞",
        "好",
        "好的好的",
        "嗯",
        "嗯嗯",
        "嗯好",
        "哦",
        "哦哦",
        "噢",
        "哇",
        "行",
        "行吧",
        "可以",
        "可以的",
        "没问题",
        "了解",
        "明白",
        "明白啦",
        "知道了",
        "知道啦",
        "谢谢",
        "谢谢啦",
        "感谢",
        "多谢",
        "辛苦了",
        "早安",
        "晚安",
        "早上好",
        "下午好",
        "晚上好",
        "你好",
        "嗨",
        "哈喽",
        "在吗",
        "再见",
        "拜拜",
        "赞",
        "牛",
        "厉害",
        "棒",
        "太好了",
        "666",
        "ok的",
        "好吧",
        # English short acknowledgements / reactions / greetings
        "ok",
        "okay",
        "k",
        "kk",
        "yes",
        "yep",
        "yeah",
        "yup",
        "no",
        "nope",
        "nah",
        "sure",
        "gotcha",
        "roger",
        "ack",
        "thanks",
        "thx",
        "ty",
        "np",
        "cool",
        "nice",
        "great",
        "awesome",
        "lol",
        "lmao",
        "haha",
        "hahaha",
        "hehe",
        "hi",
        "hello",
        "hey",
        "yo",
        "bye",
        "goodbye",
        "gn",
        "gm",
        "noted",
        "understood",
        "fine",
        "alright",
        "cheers",
        "copy",
        "wow",
        "true",
        "right",
        "indeed",
    }
)

_BANTER_PHRASES: frozenset[str] = frozenset(
    {
        "got it",
        "thank you",
        "good morning",
        "good night",
        "good afternoon",
        "good evening",
        "sounds good",
        "all right",
        "copy that",
        "no problem",
        "you're welcome",
        "see you",
        "talk soon",
        "makes sense",
        "ok thanks",
        "okay thanks",
        "哈哈 好的",
        "好的 谢谢",
        "收到 谢谢",
        "谢谢 收到",
    }
)

_BANTER_EDGE_PUNCT_RE = re.compile(r"[\s!！?？。.,，、;；:：~～…\-—'\"()（）\[\]【】]+")
_BANTER_LAUGH_RE = re.compile(r"^(?:哈+|呵+|嘿+|嘻+|ha(?:ha)+|he(?:he)+|lo+l+)$", re.IGNORECASE)
_HAS_WORD_CHAR_RE = re.compile(r"[A-Za-z0-9\u4e00-\u9fff]")
_HAS_CJK_RE = re.compile(r"[\u4e00-\u9fff]")

# ---------------------------------------------------------------------------
# Clause splitting & Heuristic Pin regexes
# ---------------------------------------------------------------------------

_CLAUSE_SPLIT_RE = re.compile(r"(?:[。！？；\n]+|(?<!\d)\.(?!\d)\s+|;\s+)")

# 1. Event Cue (topic-triggered follow-ups)
_ZH_EVENT_CUE_RE = re.compile(
    r"(?:下次|下回|以后|之后|后续|回头)?(?:再)?(?:聊到|提到|谈到|说到|讨论到?|涉及到?)"
    r"\s*(?P<topic>[^，。！？；,.!?;]{1,32}?)"
    r"(?=(?:的?时候|时|提醒|告诉|记得|别忘|帮我|叫我|顺便|说一声|要|[，。！？；,.!?;]|$))"
    r"(?:的?时候|时)?[，,\s]*(?P<rest>.*)"
)

_EN_EVENT_CUE_RE = re.compile(
    r"(?:next\s+time\s+(?:we|you|i)\s+(?:discuss|talk\s+about|mention|bring\s+up|touch\s+on|revisit|cover)"
    r"|when(?:ever)?\s+(?:we|you|i)\s+(?:discuss|talk\s+about|mention|bring\s+up|revisit))"
    r"\s+(?P<topic>[^,.!?;]{1,48}?)"
    r"(?=(?:\s*,|\s+remind\s+me|\s+let\s+me\s+know|\s+tell\s+me|\s+ping\s+me|\s+remember\s+to|[.!?;]|$))"
    r"[,.\s]*(?P<rest>.*)",
    re.IGNORECASE,
)

_EN_EVENT_COMES_UP_RE = re.compile(
    r"(?:when|whenever|if)\s+(?P<topic>[A-Za-z0-9_.\-/ ]{2,40}?)\s+comes\s+up\b[,.\s]*(?P<rest>.*)",
    re.IGNORECASE,
)

# 2. State Delta (conditional state transition triggers)
_ZH_STATE_DELTA_RE = re.compile(
    r"(?:当|等到?|一旦|只要|如果)\s*(?P<target>[^，。！？；,.!?;]{1,36}?)"
    r"(?P<verb>完成|结束|跑完|通过|失败|更新|变更|变动|变化|发布|上线|合入|合并|就绪|准备好|修复|恢复|到货|降价|出结果|有进展)"
    r"(?:了|后|之后|时|的时候)?[，,\s]*(?P<rest>.*)"
)

_EN_STATE_DELTA_RE = re.compile(
    r"(?:when|once|after|as\s+soon\s+as|if)\s+(?P<target>[A-Za-z0-9_.\-/ ]{1,42}?)\s+"
    r"(?P<verb>changes?|updates?|is\s+updated|are\s+updated|finishes?|completes?|is\s+completed|"
    r"is\s+done|are\s+done|is\s+ready|are\s+ready|passes?|fails?|merges?|is\s+merged|"
    r"deploys?|is\s+deployed|ships?|releases?|is\s+released|drops?|recovers?)\b[,.\s]*(?P<rest>.*)",
    re.IGNORECASE,
)

_EN_STATE_UPON_RE = re.compile(
    r"(?:on|upon)\s+(?P<target>[A-Za-z0-9_.\-/ ]{1,32}?)\s+"
    r"(?P<verb>change|update|completion|release|deployment|failure)\b[,.\s]*(?P<rest>.*)",
    re.IGNORECASE,
)

# 3. Time Window (explicit dates / relative durations / named windows)
_ISO_DATE_RE = re.compile(
    r"(?P<year>20\d{2})[-/](?P<month>0?[1-9]|1[0-2])[-/](?P<day>0?[1-9]|[12]\d|3[01])"
    r"(?:[T\s](?P<hour>[01]?\d|2[0-3]):(?P<minute>[0-5]\d))?"
)

_ZH_DATE_RE = re.compile(
    r"(?:(?P<year>20\d{2})年)?(?P<month>1[0-2]|0?[1-9])月(?P<day>3[01]|[12]\d|0?[1-9])[日号]"
    r"(?:\s*(?P<period>早上|上午|中午|下午|晚上)?\s*(?P<hour>\d{1,2})点(?:(?P<minute>\d{1,2})分|(?P<half>半))?)?"
)

_EN_MONTHS: dict[str, int] = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}

_EN_MONTH_DATE_RE = re.compile(
    r"\b(?P<month>jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|"
    r"jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
    r"\s+(?P<day>[12]?\d|3[01])(?:st|nd|rd|th)?(?:,\s*(?P<year>20\d{2}))?\b",
    re.IGNORECASE,
)

_EN_IN_DURATION_RE = re.compile(
    r"(?<![\w.+−-])\bin\s+(?P<amount>\d+(?:\.\d+)?|half\s+an?|an?)\s+"
    r"(?P<unit>minutes?|mins?|hours?|hrs?|days?|weeks?)\b",
    re.IGNORECASE,
)

_ZH_NUM_MAP: dict[str, float] = {
    "半": 0.5,
    "一": 1.0,
    "二": 2.0,
    "两": 2.0,
    "三": 3.0,
    "四": 4.0,
    "五": 5.0,
    "六": 6.0,
    "七": 7.0,
    "八": 8.0,
    "九": 9.0,
    "十": 10.0,
}

_ZH_AFTER_DURATION_RE = re.compile(
    r"(?<![\d.＋+−负零〇半一二两三四五六七八九十百千万亿-])"
    r"(?P<amount>\d+(?:\.\d+)?|[半一二两三四五六七八九十])\s*"
    r"(?P<unit>分钟|个小时|小时|天|周|星期)[之以]?后"
)

_ZH_NAMED_TIME_RE = re.compile(
    r"(?P<base>明天|明日|后天|今晚|今天晚上|今天下午|下周末|这周末|本周末|周末|"
    r"下(?:周|星期)[一二三四五六日天]?|下个月|稍后|待会儿?)"
    r"(?:\s*(?P<period>早上|上午|中午|下午|晚上)?\s*(?P<hour>\d{1,2})点(?:(?P<minute>\d{1,2})分|(?P<half>半))?)?"
)

_EN_NAMED_TIME_RE = re.compile(
    r"\b(?P<base>tomorrow|tonight|later\s+today|this\s+evening|this\s+afternoon|"
    r"next\s+weekend|this\s+weekend|weekend|next\s+week|next\s+month|"
    r"next\s+(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday))\b"
    r"(?:\s*(?:(?P<period>morning|afternoon|evening|night)|"
    r"at\s+(?P<hour>\d{1,2})(?::(?P<minute>\d{2}))?\s*(?P<ampm>am|pm)?))?",
    re.IGNORECASE,
)

_ZH_WEEKDAY_MAP: dict[str, int] = {
    "一": 0,
    "二": 1,
    "三": 2,
    "四": 3,
    "五": 4,
    "六": 5,
    "日": 6,
    "天": 6,
}

_EN_WEEKDAY_MAP: dict[str, int] = {
    "monday": 0,
    "tuesday": 1,
    "wednesday": 2,
    "thursday": 3,
    "friday": 4,
    "saturday": 5,
    "sunday": 6,
}

# ---------------------------------------------------------------------------
# Cancel-cue derivation & Semantic Self-Cancellation tables
# ---------------------------------------------------------------------------

_ZH_VERB_CANCEL_MAP: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("提交", "递交", "交"), ("已提交", "提交完成", "交完了")),
    (("发送", "发给", "发一下", "发"), ("已发送", "已经发了", "发完了")),
    (("修复", "修好", "修"), ("已修复", "修好了", "修复完成")),
    (("更新", "升级"), ("已更新", "更新完成", "已升级")),
    (("部署", "上线", "发布", "发版"), ("已部署", "已上线", "已发布")),
    (("审查", "评审", "检查", "核对", "验收"), ("已检查", "已评审", "验收完成")),
    (("写", "补充", "整理", "准备", "起草"), ("已写完", "已补充", "准备好了")),
    (("购买", "买", "下单"), ("已购买", "买好了", "已下单")),
    (("联系", "回复", "确认", "同步", "通知"), ("已回复", "已确认", "已同步")),
    (("合并", "合入"), ("已合并", "已合入")),
    (("测试", "跑测", "验证"), ("已测试", "测试通过", "已验证")),
    (("清理", "删除", "移除"), ("已清理", "已删除")),
    (("轮换", "重置", "更换"), ("已轮换", "已重置", "已更换")),
)

_EN_VERB_CANCEL_MAP: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("send",), ("sent", "already sent")),
    (("submit",), ("submitted", "already submitted")),
    (("fix", "resolve"), ("fixed", "resolved", "already fixed")),
    (("update", "upgrade"), ("updated", "upgraded")),
    (("deploy", "release", "ship"), ("deployed", "released", "shipped")),
    (("review", "check", "verify", "audit"), ("reviewed", "checked", "verified")),
    (("write", "draft", "prepare"), ("written", "drafted", "prepared")),
    (("buy", "order", "purchase"), ("bought", "ordered", "purchased")),
    (("merge",), ("merged", "already merged")),
    (("test",), ("tested", "tests passed")),
    (("rotate", "reset"), ("rotated", "reset")),
    (("clean", "delete", "remove"), ("cleaned", "deleted", "removed")),
    (("reply", "contact", "confirm", "sync", "notify"), ("replied", "confirmed", "synced")),
)

_GENERIC_CANCEL_CUES: frozenset[str] = frozenset(
    {
        "已完成",
        "完成了",
        "搞定了",
        "不用了",
        "取消",
        "算了",
        "done",
        "completed",
        "finished",
        "already done",
        "cancelled",
        "canceled",
        "never mind",
        "skip",
    }
)

_NEGATIVE_COMPLETION_RE = re.compile(
    r"(?:还没|还未|尚未|未完成|没完成|没有完成|没做完|没搞定|没交|没发|没修|没合并|没部署|"
    r"not\s+(?:yet|done|finished|completed|fixed|sent|merged|deployed)|"
    r"haven['’]?t\s+(?:done|finished|completed|fixed|sent|submitted|merged|deployed|updated)|"
    r"hasn['’]?t\s+(?:finished|completed|passed|merged|deployed|updated)|"
    r"still\s+(?:working|pending|waiting))",
    re.IGNORECASE,
)

_COMPLETION_SIGNAL_RE = re.compile(
    r"(?:已经|已完成|完成了|搞定了|做完了|弄好了|解决了|交完了|发完了|修好了|合入了|合并了|"
    r"上线了|部署了|发布了|取消了?|不用了|不需要了|作废|算了|不必了|不用再|别提醒|"
    r"\b(?:done|completed|finished|fixed|resolved|sent|submitted|merged|deployed|shipped|"
    r"updated|rotated|verified|checked|cancelled|canceled|never\s*mind|no\s+longer\s+need|"
    r"forget\s+about|drop\s+it|already\s+(?:did|done|sent|fixed|merged|submitted|updated|deployed|checked))\b)",
    re.IGNORECASE,
)

_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "a",
        "an",
        "to",
        "for",
        "of",
        "in",
        "on",
        "at",
        "by",
        "with",
        "about",
        "me",
        "my",
        "we",
        "you",
        "it",
        "is",
        "are",
        "be",
        "and",
        "or",
        "remind",
        "reminder",
        "remember",
        "next",
        "time",
        "when",
        "once",
        "please",
        "clock",
        "state",
        "conversation",
        "proj",
        "infra",
        "research",
        "companion",
        "life",
        "time_window",
        "state_delta",
        "event_cue",
        "提醒",
        "提醒我",
        "记得",
        "别忘了",
        "帮我",
        "一下",
        "那个",
        "这个",
        "事情",
        "明天",
        "今天",
        "周末",
        "下次",
    }
)

_ZH_CHANGE_TYPE_MAP: dict[str, str] = {
    "完成": "completed",
    "结束": "completed",
    "跑完": "completed",
    "通过": "passed",
    "失败": "failed",
    "更新": "updated",
    "变更": "changed",
    "变动": "changed",
    "变化": "changed",
    "发布": "released",
    "上线": "deployed",
    "合入": "merged",
    "合并": "merged",
    "就绪": "ready",
    "准备好": "ready",
    "修复": "fixed",
    "恢复": "recovered",
    "到货": "available",
    "降价": "price_drop",
    "出结果": "completed",
    "有进展": "updated",
}

_BOILERPLATE_PREFIX_RE = re.compile(
    r"^(?:请|麻烦|帮我|记得|别忘了|不要忘了|提醒我|告诉我|叫我|顺便|另外|还有|"
    r"please\s+|remember\s+to\s+|remind\s+me\s+to\s+|let\s+me\s+know\s+to\s+|"
    r"tell\s+me\s+to\s+|ping\s+me\s+to\s+|don't\s+forget\s+to\s+)+",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class CompileReport:
    """Structured result emitted by ``TorchPicker.compile_turn``."""

    skipped_banter: bool
    extracted: tuple[TypedIntention, ...]
    resolved_ids: tuple[str, ...]
    mode: str  # "heuristic" | "runner" | "fallback"

    def __post_init__(self) -> None:
        if not isinstance(self.skipped_banter, bool):
            raise TypeError("skipped_banter must be a bool")
        if self.mode not in _VALID_MODES:
            choices = ", ".join(sorted(_VALID_MODES))
            raise ValueError(f"Invalid mode {self.mode!r}; expected one of: {choices}")
        extracted_tuple = tuple(self.extracted)
        for item in extracted_tuple:
            if not isinstance(item, TypedIntention):
                raise TypeError("extracted must contain TypedIntention instances")
        object.__setattr__(self, "extracted", extracted_tuple)
        resolved_tuple = tuple(self.resolved_ids)
        for item in resolved_tuple:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("resolved_ids must contain non-empty strings")
        object.__setattr__(self, "resolved_ids", resolved_tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "skipped_banter": self.skipped_banter,
            "extracted": [item.to_dict() for item in self.extracted],
            "resolved_ids": list(self.resolved_ids),
            "mode": self.mode,
        }


class TorchPicker:
    """Dual-mode prospective intention compiler with banter gate & lossless fallback."""

    def __init__(
        self,
        runner: CompilerRunnerProtocol | None = None,
        *,
        default_domain: str = "proj",
    ) -> None:
        if runner is not None and not callable(getattr(runner, "complete_json", None)):
            raise TypeError("runner must implement complete_json(system_prompt, user_payload)")
        if not isinstance(default_domain, str) or default_domain not in _DOMAIN_SET:
            choices = ", ".join(LOCKED_DOMAINS)
            raise ValueError(
                f"Invalid default_domain {default_domain!r}; expected one of: {choices}"
            )
        self._runner = runner
        self._default_domain = default_domain

    @property
    def runner(self) -> CompilerRunnerProtocol | None:
        return self._runner

    @property
    def default_domain(self) -> str:
        return self._default_domain

    @property
    def l0_sha256(self) -> str:
        return PICKER_L0_SHA256

    def compile_turn(
        self,
        text: str,
        *,
        now_iso: str,
        active_intentions: Sequence[TypedIntention] = (),
        domain: str | None = None,
    ) -> CompileReport:
        """Compile a single conversational turn into extracted intentions & resolutions."""
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        now_dt = _parse_iso_datetime(now_iso)
        if domain is not None:
            if not isinstance(domain, str) or domain not in _DOMAIN_SET:
                choices = ", ".join(LOCKED_DOMAINS)
                raise ValueError(f"Invalid domain {domain!r}; expected one of: {choices}")
            effective_domain = domain
        else:
            effective_domain = self._default_domain

        active_list = _validate_active_intentions(active_intentions)

        # 1. Fast zero-token banter gate (never invokes runner)
        if _is_pure_banter(text, active_list):
            return CompileReport(
                skipped_banter=True,
                extracted=(),
                resolved_ids=(),
                mode="heuristic",
            )

        # 2. Pure deterministic heuristic mode
        if self._runner is None:
            extracted, resolved = _compile_heuristic(
                text=text,
                now_dt=now_dt,
                now_iso=now_iso,
                active_intentions=active_list,
                domain=effective_domain,
            )
            return CompileReport(
                skipped_banter=False,
                extracted=extracted,
                resolved_ids=resolved,
                mode="heuristic",
            )

        # 3. Narrow-semantic runner mode with lossless heuristic fallback
        user_payload = _build_runner_payload(
            text=text,
            now_iso=now_iso,
            default_domain=effective_domain,
            active_intentions=active_list,
        )
        try:
            raw_result = self._runner.complete_json(PICKER_L0_SYSTEM_PROMPT, user_payload)
            extracted, resolved = _parse_runner_output(
                raw_result=raw_result,
                text=text,
                now_iso=now_iso,
                effective_domain=effective_domain,
                explicit_domain=domain,
                active_intentions=active_list,
            )
            return CompileReport(
                skipped_banter=False,
                extracted=extracted,
                resolved_ids=resolved,
                mode="runner",
            )
        except Exception:
            extracted, resolved = _compile_heuristic(
                text=text,
                now_dt=now_dt,
                now_iso=now_iso,
                active_intentions=active_list,
                domain=effective_domain,
            )
            return CompileReport(
                skipped_banter=False,
                extracted=extracted,
                resolved_ids=resolved,
                mode="fallback",
            )


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _parse_iso_datetime(now_iso: str) -> datetime:
    if not isinstance(now_iso, str) or not now_iso.strip():
        raise ValueError("now_iso must be a non-empty ISO-8601 timestamp string")
    normalized = now_iso.strip()
    try:
        return datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Invalid now_iso timestamp: {now_iso!r}") from exc


def _validate_active_intentions(
    active_intentions: Sequence[TypedIntention],
) -> tuple[TypedIntention, ...]:
    items = tuple(active_intentions)
    for item in items:
        if not isinstance(item, TypedIntention):
            raise TypeError("active_intentions must contain TypedIntention instances")
    return items


def _is_pure_banter(text: str, active_intentions: Sequence[TypedIntention]) -> bool:
    stripped = text.strip()
    if not stripped or not _HAS_WORD_CHAR_RE.search(stripped):
        return True

    # Never skip as banter if text carries an explicit completion signal for an active intention
    if active_intentions and _COMPLETION_SIGNAL_RE.search(stripped):
        return False

    lowered = stripped.lower()
    cleaned = _BANTER_EDGE_PUNCT_RE.sub(" ", lowered).strip()
    if not cleaned:
        return True
    if cleaned in _BANTER_TOKENS or cleaned in _BANTER_PHRASES:
        return True
    if _BANTER_LAUGH_RE.match(cleaned):
        return True

    # Compound short banter like "收到，谢谢！" or "haha ok!"
    if len(cleaned) <= 24:
        parts = [part for part in cleaned.split(" ") if part]
        if parts and all(
            part in _BANTER_TOKENS or bool(_BANTER_LAUGH_RE.match(part))
            for part in parts
        ):
            return True

    return False


def _compile_heuristic(
    *,
    text: str,
    now_dt: datetime,
    now_iso: str,
    active_intentions: Sequence[TypedIntention],
    domain: str,
) -> tuple[tuple[TypedIntention, ...], tuple[str, ...]]:
    resolved_ids = _detect_resolved_ids(text, active_intentions)

    extracted: list[TypedIntention] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for raw_clause in _split_clauses(text):
        clause = raw_clause.strip()
        if not clause:
            continue
        intention = _extract_clause_intention(
            clause=clause,
            now_dt=now_dt,
            now_iso=now_iso,
            domain=domain,
        )
        if intention is None:
            continue
        dedupe_key = (
            intention.pin.kind,
            intention.pin.target.lower(),
            intention.title.lower(),
        )
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)
        extracted.append(intention)

    return tuple(extracted), resolved_ids


def _split_clauses(text: str) -> list[str]:
    parts = [part.strip() for part in _CLAUSE_SPLIT_RE.split(text) if part.strip()]
    return parts if parts else ([text.strip()] if text.strip() else [])


def _extract_clause_intention(
    *,
    clause: str,
    now_dt: datetime,
    now_iso: str,
    domain: str,
) -> TypedIntention | None:
    # Priority 1: Event Cue ("下次聊到...提醒我", "next time we discuss ...")
    event_item = _try_extract_event_cue(clause, now_iso, domain)
    if event_item is not None:
        return event_item

    # Priority 2: State Delta ("当...完成时", "等...更新", "when ... changes")
    state_item = _try_extract_state_delta(clause, now_iso, domain)
    if state_item is not None:
        return state_item

    # Priority 3: Time Window ("明天", "周末", "in 2 hours", "2026-12-01")
    time_item = _try_extract_time_window(clause, now_dt, now_iso, domain)
    if time_item is not None:
        return time_item

    return None


def _try_extract_event_cue(
    clause: str,
    now_iso: str,
    domain: str,
) -> TypedIntention | None:
    match = _ZH_EVENT_CUE_RE.search(clause)
    if match:
        topic = _clean_fragment(match.group("topic"))
        rest = _clean_fragment(match.group("rest"))
        if topic:
            title = _derive_title(rest, fallback=f"聊到{topic}时跟进")
            keywords = _extract_keywords(f"{topic} {title}")
            pin = TriggerPin(
                kind="event_cue",
                target=topic,
                predicate={
                    "topic": topic,
                    "keywords": list(keywords or (topic,)),
                    "cue_phrase": match.group(0).strip()[:80],
                },
            )
            return _build_intention(
                domain=domain,
                title=title,
                pin=pin,
                clause=clause,
                now_iso=now_iso,
                salience=0.65,
                urgency=0.5,
                source_tag="compiler:heuristic",
            )

    match = _EN_EVENT_CUE_RE.search(clause) or _EN_EVENT_COMES_UP_RE.search(clause)
    if match:
        topic = _clean_fragment(match.group("topic"))
        rest = _clean_fragment(match.group("rest"))
        if topic:
            title = _derive_title(rest, fallback=f"Follow up on {topic}")
            keywords = _extract_keywords(f"{topic} {title}")
            pin = TriggerPin(
                kind="event_cue",
                target=topic,
                predicate={
                    "topic": topic,
                    "keywords": list(keywords or (topic,)),
                    "cue_phrase": match.group(0).strip()[:80],
                },
            )
            return _build_intention(
                domain=domain,
                title=title,
                pin=pin,
                clause=clause,
                now_iso=now_iso,
                salience=0.65,
                urgency=0.5,
                source_tag="compiler:heuristic",
            )

    return None


def _try_extract_state_delta(
    clause: str,
    now_iso: str,
    domain: str,
) -> TypedIntention | None:
    match = _ZH_STATE_DELTA_RE.search(clause)
    if match:
        target = _clean_fragment(match.group("target"))
        verb = match.group("verb").strip()
        rest = _clean_fragment(match.group("rest"))
        if target:
            change_type = _ZH_CHANGE_TYPE_MAP.get(verb, "changed")
            title = _derive_title(rest, fallback=f"{target}{verb}后跟进")
            keywords = _extract_keywords(f"{target} {title}")
            pin = TriggerPin(
                kind="state_delta",
                target=target,
                predicate={
                    "condition": f"{target}{verb}",
                    "change_type": change_type,
                    "keywords": list(keywords or (target,)),
                },
            )
            return _build_intention(
                domain=domain,
                title=title,
                pin=pin,
                clause=clause,
                now_iso=now_iso,
                salience=0.7,
                urgency=0.65,
                source_tag="compiler:heuristic",
            )

    match = _EN_STATE_DELTA_RE.search(clause) or _EN_STATE_UPON_RE.search(clause)
    if match:
        target = _strip_leading_article(_clean_fragment(match.group("target")))
        verb = match.group("verb").strip().lower()
        rest = _clean_fragment(match.group("rest"))
        if target:
            change_type = _normalize_en_change_type(verb)
            title = _derive_title(rest, fallback=f"Act when {target} {verb}")
            keywords = _extract_keywords(f"{target} {title}")
            pin = TriggerPin(
                kind="state_delta",
                target=target,
                predicate={
                    "condition": f"{target} {verb}",
                    "change_type": change_type,
                    "keywords": list(keywords or (target,)),
                },
            )
            return _build_intention(
                domain=domain,
                title=title,
                pin=pin,
                clause=clause,
                now_iso=now_iso,
                salience=0.7,
                urgency=0.65,
                source_tag="compiler:heuristic",
            )

    return None


def _try_extract_time_window(
    clause: str,
    now_dt: datetime,
    now_iso: str,
    domain: str,
) -> TypedIntention | None:
    resolved = _resolve_time_expression(clause, now_dt)
    if resolved is None:
        return None

    expr, start_dt, end_dt, urgency, remainder = resolved
    before, _, after = clause.partition(expr)
    before = re.split(r"[，,]", before)[-1]
    after = re.split(r"[，,]", after)[0]
    if not _NEGATIVE_COMPLETION_RE.search(before + after) and (
        re.search(r"(?:(?:已经|已)(?:完成|做完|搞定)了?|(?:完成|做完|搞定)了)\s*$", before)
        or re.search(r"^(?:要.*?的|的).*?(?:已经|已)(?:完成|做完|搞定)了?\s*$", after)
    ):
        return None
    not_before = start_dt.isoformat()
    expires_at = end_dt.isoformat()
    title = _derive_title(remainder, fallback=clause)
    pin = TriggerPin(
        kind="time_window",
        target="clock",
        predicate={
            "expression": expr,
            "window_start": not_before,
            "window_end": expires_at,
        },
        not_before=not_before,
        expires_at=expires_at,
    )
    return _build_intention(
        domain=domain,
        title=title,
        pin=pin,
        clause=clause,
        now_iso=now_iso,
        salience=0.7,
        urgency=urgency,
        source_tag="compiler:heuristic",
    )


def _resolve_time_expression(
    clause: str,
    now_dt: datetime,
) -> tuple[str, datetime, datetime, float, str] | None:
    tz = now_dt.tzinfo

    # 1. Explicit ISO date (e.g. 2026-12-01 or 2026-12-01 15:30)
    match = _ISO_DATE_RE.search(clause)
    if match:
        year = int(match.group("year"))
        month = int(match.group("month"))
        day = int(match.group("day"))
        if _valid_ymd(year, month, day):
            hour_s = match.group("hour")
            minute_s = match.group("minute")
            try:
                if hour_s is not None:
                    hour = int(hour_s)
                    minute = int(minute_s)
                    if not (0 <= hour <= 23 and 0 <= minute <= 59):
                        raise ValueError(f"invalid clock time: {hour}:{minute}")
                    start_dt = datetime(year, month, day, hour, minute, tzinfo=tz)
                    end_dt = start_dt + timedelta(hours=2)
                else:
                    start_dt = datetime(year, month, day, 9, 0, tzinfo=tz)
                    end_dt = datetime(year, month, day, 23, 59, 59, tzinfo=tz)
            except (ValueError, OverflowError):
                pass
            else:
                remainder = _remove_span(clause, match.span())
                return match.group(0), start_dt, end_dt, 0.65, remainder

    # 2. Chinese explicit month/day (e.g. 12月1日 / 2026年12月1日下午3点)
    match = _ZH_DATE_RE.search(clause)
    if match:
        year = int(match.group("year")) if match.group("year") else now_dt.year
        month = int(match.group("month"))
        day = int(match.group("day"))
        if not match.group("year") and (month, day) < (now_dt.month, now_dt.day):
            year += 1
        if _valid_ymd(year, month, day):
            try:
                start_dt, end_dt = _apply_zh_clock(
                    year,
                    month,
                    day,
                    tz,
                    match.group("period"),
                    match.group("hour"),
                    match.group("minute"),
                    match.group("half"),
                )
            except (ValueError, OverflowError):
                pass
            else:
                remainder = _remove_span(clause, match.span())
                return match.group(0), start_dt, end_dt, 0.65, remainder

    # 3. English explicit month/day (e.g. Dec 1 / December 1, 2026)
    match = _EN_MONTH_DATE_RE.search(clause)
    if match:
        month = _EN_MONTHS[match.group("month").lower()]
        day = int(match.group("day"))
        year = int(match.group("year")) if match.group("year") else now_dt.year
        if not match.group("year") and (month, day) < (now_dt.month, now_dt.day):
            year += 1
        if _valid_ymd(year, month, day):
            start_dt = datetime(year, month, day, 9, 0, tzinfo=tz)
            end_dt = datetime(year, month, day, 23, 59, 59, tzinfo=tz)
            remainder = _remove_span(clause, match.span())
            return match.group(0), start_dt, end_dt, 0.65, remainder

    # 4. English relative duration ("in 2 hours", "in 30 mins", "in 3 days")
    match = _EN_IN_DURATION_RE.search(clause)
    if match:
        try:
            amount_raw = match.group("amount").lower()
            if amount_raw.startswith("half"):
                amount = 0.5
            elif amount_raw in ("a", "an"):
                amount = 1.0
            else:
                amount = float(amount_raw)
            delta = _duration_to_timedelta(amount, match.group("unit").lower())
            if delta is None:
                return None
            start_dt = now_dt + delta
            window = max(timedelta(hours=1), min(delta, timedelta(hours=24)))
            end_dt = start_dt + window
        except (OverflowError, ValueError):
            pass
        else:
            urgency = 0.8 if delta <= timedelta(hours=4) else 0.65
            remainder = _remove_span(clause, match.span())
            return match.group(0), start_dt, end_dt, urgency, remainder

    # 5. Chinese relative duration ("2小时后", "半小时后", "三天后")
    match = _ZH_AFTER_DURATION_RE.search(clause)
    if match:
        try:
            amount_raw = match.group("amount")
            amount = _ZH_NUM_MAP[amount_raw] if amount_raw in _ZH_NUM_MAP else float(amount_raw)
            delta = _zh_duration_to_timedelta(amount, match.group("unit"))
            if delta is None:
                return None
            start_dt = now_dt + delta
            window = max(timedelta(hours=1), min(delta, timedelta(hours=24)))
            end_dt = start_dt + window
        except (OverflowError, ValueError):
            pass
        else:
            urgency = 0.8 if delta <= timedelta(hours=4) else 0.65
            remainder = _remove_span(clause, match.span())
            return match.group(0), start_dt, end_dt, urgency, remainder

    # 6. Chinese named relative windows ("明天", "周末", "下周三", "今晚")
    match = _ZH_NAMED_TIME_RE.search(clause)
    if match:
        base = match.group("base")
        try:
            start_dt, end_dt, urgency = _resolve_zh_named_window(
                base=base,
                now_dt=now_dt,
                period=match.group("period"),
                hour_s=match.group("hour"),
                minute_s=match.group("minute"),
                half_s=match.group("half"),
            )
        except (ValueError, OverflowError):
            pass
        else:
            remainder = _remove_span(clause, match.span())
            return match.group(0), start_dt, end_dt, urgency, remainder

    # 7. English named relative windows ("tomorrow", "weekend", "next week", "tonight")
    match = _EN_NAMED_TIME_RE.search(clause)
    if match:
        base = re.sub(r"\s+", " ", match.group("base").lower()).strip()
        try:
            start_dt, end_dt, urgency = _resolve_en_named_window(
                base=base,
                now_dt=now_dt,
                period=match.group("period"),
                hour_s=match.group("hour"),
                minute_s=match.group("minute"),
                ampm=match.group("ampm"),
            )
        except (ValueError, OverflowError):
            pass
        else:
            remainder = _remove_span(clause, match.span())
            return match.group(0), start_dt, end_dt, urgency, remainder

    return None


def _valid_ymd(year: int, month: int, day: int) -> bool:
    return 1 <= month <= 12 and 1 <= day <= calendar.monthrange(year, month)[1]


_MAX_RELATIVE_DAYS = 3650


def _duration_to_timedelta(amount: float, unit: str) -> timedelta | None:
    if not math.isfinite(amount) or amount <= 0:
        return None
    if unit.startswith("min"):
        delta = timedelta(minutes=min(amount, _MAX_RELATIVE_DAYS * 24 * 60))
    elif unit.startswith(("hour", "hr")):
        delta = timedelta(hours=min(amount, _MAX_RELATIVE_DAYS * 24))
    elif unit.startswith("day"):
        delta = timedelta(days=min(amount, _MAX_RELATIVE_DAYS))
    else:
        delta = timedelta(weeks=min(amount, _MAX_RELATIVE_DAYS / 7))
    return delta if delta > timedelta(0) else None


def _zh_duration_to_timedelta(amount: float, unit: str) -> timedelta | None:
    if not math.isfinite(amount) or amount <= 0:
        return None
    if unit == "分钟":
        delta = timedelta(minutes=min(amount, _MAX_RELATIVE_DAYS * 24 * 60))
    elif unit in ("小时", "个小时"):
        delta = timedelta(hours=min(amount, _MAX_RELATIVE_DAYS * 24))
    elif unit == "天":
        delta = timedelta(days=min(amount, _MAX_RELATIVE_DAYS))
    else:
        delta = timedelta(weeks=min(amount, _MAX_RELATIVE_DAYS / 7))
    return delta if delta > timedelta(0) else None


def _apply_zh_clock(
    year: int,
    month: int,
    day: int,
    tz: Any,
    period: str | None,
    hour_s: str | None,
    minute_s: str | None,
    half_s: str | None,
) -> tuple[datetime, datetime]:
    if hour_s is not None:
        hour = int(hour_s)
        minute = 30 if half_s else (int(minute_s) if minute_s else 0)
        if period in ("下午", "晚上") and 1 <= hour <= 11:
            hour += 12
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            raise ValueError(f"invalid clock time: {hour}:{minute}")
        start_dt = datetime(year, month, day, hour, minute, tzinfo=tz)
        return start_dt, start_dt + timedelta(hours=2)

    if period == "中午":
        start_dt = datetime(year, month, day, 12, 0, tzinfo=tz)
        return start_dt, datetime(year, month, day, 14, 0, tzinfo=tz)
    if period == "下午":
        start_dt = datetime(year, month, day, 14, 0, tzinfo=tz)
        return start_dt, datetime(year, month, day, 18, 0, tzinfo=tz)
    if period == "晚上":
        start_dt = datetime(year, month, day, 19, 0, tzinfo=tz)
        return start_dt, datetime(year, month, day, 23, 59, 59, tzinfo=tz)

    start_dt = datetime(year, month, day, 9, 0, tzinfo=tz)
    return start_dt, datetime(year, month, day, 23, 59, 59, tzinfo=tz)


def _resolve_zh_named_window(
    *,
    base: str,
    now_dt: datetime,
    period: str | None,
    hour_s: str | None,
    minute_s: str | None,
    half_s: str | None,
) -> tuple[datetime, datetime, float]:
    tz = now_dt.tzinfo
    if base in ("稍后", "待会", "待会儿"):
        start_dt = now_dt + timedelta(hours=1)
        return start_dt, start_dt + timedelta(hours=2), 0.75
    if base in ("今晚", "今天晚上"):
        start_dt = datetime(now_dt.year, now_dt.month, now_dt.day, 19, 0, tzinfo=tz)
        if start_dt < now_dt:
            start_dt = now_dt + timedelta(minutes=30)
        end_dt = datetime(now_dt.year, now_dt.month, now_dt.day, 23, 59, 59, tzinfo=tz)
        return start_dt, max(end_dt, start_dt + timedelta(hours=1)), 0.75
    if base == "今天下午":
        start_dt = datetime(now_dt.year, now_dt.month, now_dt.day, 14, 0, tzinfo=tz)
        if start_dt < now_dt:
            start_dt = now_dt + timedelta(minutes=30)
        end_dt = datetime(now_dt.year, now_dt.month, now_dt.day, 18, 30, tzinfo=tz)
        return start_dt, max(end_dt, start_dt + timedelta(hours=1)), 0.75
    if base in ("明天", "明日"):
        target = now_dt + timedelta(days=1)
        s, e = _apply_zh_clock(target.year, target.month, target.day, tz, period, hour_s, minute_s, half_s)
        return s, e, 0.7
    if base == "后天":
        target = now_dt + timedelta(days=2)
        s, e = _apply_zh_clock(target.year, target.month, target.day, tz, period, hour_s, minute_s, half_s)
        return s, e, 0.6
    if base in ("周末", "这周末", "本周末", "下周末"):
        days_to_sat = (5 - now_dt.weekday()) % 7
        if base == "下周末":
            days_to_sat += 7 if days_to_sat > 0 else 7
        sat = now_dt + timedelta(days=days_to_sat)
        sun = sat + timedelta(days=1)
        s = datetime(sat.year, sat.month, sat.day, 9, 0, tzinfo=tz)
        e = datetime(sun.year, sun.month, sun.day, 23, 59, 59, tzinfo=tz)
        return s, e, 0.55
    if base.startswith(("下周", "下星期")):
        days_to_next_mon = 7 - now_dt.weekday()
        suffix = base[-1]
        if suffix in _ZH_WEEKDAY_MAP:
            target = now_dt + timedelta(days=days_to_next_mon + _ZH_WEEKDAY_MAP[suffix])
            s, e = _apply_zh_clock(target.year, target.month, target.day, tz, period, hour_s, minute_s, half_s)
            return s, e, 0.55
        mon = now_dt + timedelta(days=days_to_next_mon)
        sun = mon + timedelta(days=6)
        s = datetime(mon.year, mon.month, mon.day, 9, 0, tzinfo=tz)
        e = datetime(sun.year, sun.month, sun.day, 23, 59, 59, tzinfo=tz)
        return s, e, 0.55
    # 下个月
    next_month = 1 if now_dt.month == 12 else now_dt.month + 1
    next_year = now_dt.year + 1 if now_dt.month == 12 else now_dt.year
    last_day = calendar.monthrange(next_year, next_month)[1]
    s = datetime(next_year, next_month, 1, 9, 0, tzinfo=tz)
    e = datetime(next_year, next_month, last_day, 23, 59, 59, tzinfo=tz)
    return s, e, 0.45


def _resolve_en_named_window(
    *,
    base: str,
    now_dt: datetime,
    period: str | None,
    hour_s: str | None,
    minute_s: str | None,
    ampm: str | None,
) -> tuple[datetime, datetime, float]:
    tz = now_dt.tzinfo

    def _apply_en_clock(target: datetime) -> tuple[datetime, datetime]:
        if hour_s is not None:
            hour = int(hour_s)
            minute = int(minute_s) if minute_s else 0
            if ampm:
                ap = ampm.lower()
                if ap == "pm" and hour < 12:
                    hour += 12
                elif ap == "am" and hour == 12:
                    hour = 0
            if not (0 <= hour <= 23 and 0 <= minute <= 59):
                raise ValueError(f"invalid clock time: {hour}:{minute}")
            s = datetime(target.year, target.month, target.day, hour, minute, tzinfo=tz)
            return s, s + timedelta(hours=2)
        if period:
            p = period.lower()
            if p == "morning":
                return (
                    datetime(target.year, target.month, target.day, 9, 0, tzinfo=tz),
                    datetime(target.year, target.month, target.day, 12, 0, tzinfo=tz),
                )
            if p == "afternoon":
                return (
                    datetime(target.year, target.month, target.day, 14, 0, tzinfo=tz),
                    datetime(target.year, target.month, target.day, 18, 0, tzinfo=tz),
                )
            return (
                datetime(target.year, target.month, target.day, 19, 0, tzinfo=tz),
                datetime(target.year, target.month, target.day, 23, 59, 59, tzinfo=tz),
            )
        return (
            datetime(target.year, target.month, target.day, 9, 0, tzinfo=tz),
            datetime(target.year, target.month, target.day, 23, 59, 59, tzinfo=tz),
        )

    if base in ("later today", "this afternoon"):
        start_dt = max(
            now_dt + timedelta(minutes=30),
            datetime(now_dt.year, now_dt.month, now_dt.day, 14, 0, tzinfo=tz),
        )
        end_dt = datetime(now_dt.year, now_dt.month, now_dt.day, 19, 0, tzinfo=tz)
        return start_dt, max(end_dt, start_dt + timedelta(hours=1)), 0.75
    if base in ("tonight", "this evening"):
        start_dt = max(
            now_dt + timedelta(minutes=30),
            datetime(now_dt.year, now_dt.month, now_dt.day, 19, 0, tzinfo=tz),
        )
        end_dt = datetime(now_dt.year, now_dt.month, now_dt.day, 23, 59, 59, tzinfo=tz)
        return start_dt, max(end_dt, start_dt + timedelta(hours=1)), 0.75
    if base == "tomorrow":
        s, e = _apply_en_clock(now_dt + timedelta(days=1))
        return s, e, 0.7
    if base in ("weekend", "this weekend", "next weekend"):
        days_to_sat = (5 - now_dt.weekday()) % 7
        if base == "next weekend":
            days_to_sat += 7
        sat = now_dt + timedelta(days=days_to_sat)
        sun = sat + timedelta(days=1)
        return (
            datetime(sat.year, sat.month, sat.day, 9, 0, tzinfo=tz),
            datetime(sun.year, sun.month, sun.day, 23, 59, 59, tzinfo=tz),
            0.55,
        )
    if base == "next week":
        days_to_mon = 7 - now_dt.weekday()
        mon = now_dt + timedelta(days=days_to_mon)
        sun = mon + timedelta(days=6)
        return (
            datetime(mon.year, mon.month, mon.day, 9, 0, tzinfo=tz),
            datetime(sun.year, sun.month, sun.day, 23, 59, 59, tzinfo=tz),
            0.55,
        )
    if base == "next month":
        next_month = 1 if now_dt.month == 12 else now_dt.month + 1
        next_year = now_dt.year + 1 if now_dt.month == 12 else now_dt.year
        last_day = calendar.monthrange(next_year, next_month)[1]
        return (
            datetime(next_year, next_month, 1, 9, 0, tzinfo=tz),
            datetime(next_year, next_month, last_day, 23, 59, 59, tzinfo=tz),
            0.45,
        )
    # next <weekday>
    day_name = base.split(" ", 1)[1]
    days_to_next_mon = 7 - now_dt.weekday()
    target = now_dt + timedelta(days=days_to_next_mon + _EN_WEEKDAY_MAP[day_name])
    s, e = _apply_en_clock(target)
    return s, e, 0.55


def _build_intention(
    *,
    domain: str,
    title: str,
    pin: TriggerPin,
    clause: str,
    now_iso: str,
    salience: float,
    urgency: float,
    source_tag: str,
    cancel_cues: Sequence[str] | None = None,
    tags: Sequence[str] | None = None,
    intent_id: str | None = None,
    scope: str | None = None,
) -> TypedIntention:
    clean_title = title.strip()[:120]
    derived_cues = (
        _normalize_str_tuple(cancel_cues)
        if cancel_cues
        else derive_cancel_cues(clean_title, pin.target, pin.kind)
    )
    if not derived_cues:
        derived_cues = derive_cancel_cues(clean_title, pin.target, pin.kind)

    final_id = (
        intent_id.strip()
        if isinstance(intent_id, str) and intent_id.strip()
        else _make_intent_id(domain, pin.kind, pin.target, clean_title, now_iso)
    )
    final_scope = (
        scope.strip()
        if isinstance(scope, str) and scope.strip()
        else f"{domain}:{pin.kind}"
    )

    tag_list: list[str] = []
    for t in (pin.kind, source_tag, *(tags or ())):
        if isinstance(t, str) and t.strip() and t.strip() not in tag_list:
            tag_list.append(t.strip())

    return TypedIntention(
        intent_id=final_id,
        domain=domain,
        title=clean_title,
        scope=final_scope,
        pin=pin,
        cancel_cues=derived_cues,
        tags=tuple(tag_list),
        salience=_clamp_unit(salience),
        urgency=_clamp_unit(urgency),
        status="watching",
        evidence_note=clause.strip()[:240],
        created_at=now_iso,
        updated_at=now_iso,
    )


def derive_cancel_cues(title: str, target: str, pin_kind: str) -> tuple[str, ...]:
    """Derive completion/cancellation antonym cues for a compiled intention."""
    combined = f"{title} {target}"
    is_cjk = bool(_HAS_CJK_RE.search(combined))
    lowered = combined.lower()

    cues: list[str] = []

    def _add(cue: str) -> None:
        cleaned = cue.strip()
        if cleaned and cleaned not in cues:
            cues.append(cleaned)

    if is_cjk:
        for triggers, completions in _ZH_VERB_CANCEL_MAP:
            if any(tok in combined for tok in triggers):
                for comp in completions:
                    _add(comp)
        if target and target not in ("clock", "state", "conversation") and len(target) <= 20:
            _add(f"{target}已完成")
            _add(f"取消{target}")
        if pin_kind == "state_delta" and target and target != "state":
            _add(f"{target}已取消")
        _add("已完成")
        _add("搞定了")
        _add("不用了")
    else:
        words = set(re.findall(r"[a-z]+", lowered))
        for triggers, completions in _EN_VERB_CANCEL_MAP:
            if any(tok in words for tok in triggers):
                for comp in completions:
                    _add(comp)
        if target and target not in ("clock", "state", "conversation") and len(target) <= 30:
            _add(f"{target} done")
            _add(f"cancel {target}")
        _add("done")
        _add("completed")
        _add("cancelled")

    return tuple(cues[:10])


def _detect_resolved_ids(
    text: str,
    active_intentions: Sequence[TypedIntention],
) -> tuple[str, ...]:
    if not active_intentions:
        return ()

    stripped = text.strip()
    if not stripped or _NEGATIVE_COMPLETION_RE.search(stripped):
        return ()

    lowered = stripped.lower()
    has_completion = bool(_COMPLETION_SIGNAL_RE.search(stripped))
    resolved: list[str] = []

    for item in active_intentions:
        if item.status not in _ACTIVE_STATUSES:
            continue
        if _intention_is_resolved_by_text(item, stripped, lowered, has_completion):
            if item.intent_id not in resolved:
                resolved.append(item.intent_id)

    return tuple(resolved)


def _intention_is_resolved_by_text(
    intention: TypedIntention,
    text: str,
    lowered_text: str,
    has_completion: bool,
) -> bool:
    # 1. Explicit intent_id reference + completion/cancellation signal
    if intention.intent_id.lower() in lowered_text and has_completion:
        return True

    salient_tokens = _intention_salient_tokens(intention)
    topic_overlap = _has_topic_overlap(salient_tokens, text, lowered_text)

    # 2. Match explicit cancel_cues
    for cue in intention.cancel_cues:
        cue_low = cue.strip().lower()
        if not cue_low:
            continue
        matched = _cue_matches_text(cue_low, lowered_text)
        if not matched:
            continue
        if cue_low in _GENERIC_CANCEL_CUES:
            if topic_overlap:
                return True
        else:
            # Specific cue (e.g., "已提交", "already sent", "周报已完成")
            if topic_overlap or len(cue_low) >= 4 or _HAS_CJK_RE.search(cue_low):
                # Avoid cross-resolving an unrelated intention that merely shares a verb
                # if salient tokens exist and none overlap? Only accept bare 3-char verb cue
                # like "已提交" when topic overlaps OR when the cue itself contains topic words.
                if topic_overlap or not salient_tokens or len(cue_low) >= 5:
                    return True

    # 3. Topic overlap combined with a general completion/cancellation phrase
    if has_completion and topic_overlap:
        return True

    return False


def _cue_matches_text(cue_low: str, lowered_text: str) -> bool:
    if cue_low in lowered_text:
        if cue_low.isascii():
            return bool(re.search(rf"\b{re.escape(cue_low)}\b", lowered_text))
        return True
    # Chinese flexibility: "已提交" also matches "已经提交"
    if cue_low.startswith("已") and len(cue_low) >= 2:
        alt = "已经" + cue_low[1:]
        if alt in lowered_text:
            return True
    return False


def _intention_salient_tokens(intention: TypedIntention) -> tuple[str, ...]:
    parts = [intention.title]
    if intention.pin.target not in ("clock", "state", "conversation"):
        parts.append(intention.pin.target)
    for tag in intention.tags:
        if not tag.startswith("compiler:") and tag not in _PIN_KIND_SET:
            parts.append(tag)
    return _extract_keywords(" ".join(parts))


def _has_topic_overlap(
    salient_tokens: Sequence[str],
    text: str,
    lowered_text: str,
) -> bool:
    for token in salient_tokens:
        tok_low = token.lower()
        if tok_low.isascii():
            if len(tok_low) >= 2 and re.search(rf"\b{re.escape(tok_low)}\b", lowered_text):
                return True
        else:
            if tok_low in text:
                return True
            # Allow 2-char CJK bi-gram overlap for compound nouns like "缓存策略" vs "缓存"
            if len(tok_low) >= 4:
                for idx in range(0, len(tok_low) - 1, 2):
                    chunk = tok_low[idx : idx + 2]
                    if len(chunk) == 2 and chunk not in _STOPWORDS and chunk in text:
                        return True
    return False


def _extract_keywords(text: str) -> tuple[str, ...]:
    tokens: list[str] = []
    # English/identifier words
    for word in re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,}", text):
        low = word.lower()
        if low not in _STOPWORDS and low not in tokens:
            tokens.append(low)
    # CJK segments (strip common functional particles/verbs at edges)
    for seg in re.findall(r"[\u4e00-\u9fff]{2,}", text):
        cleaned = re.sub(
            r"^(?:提醒我|告诉我|帮我|记得|别忘了|不要忘了|下次|明天|今天|已经|提交|发送|修复|检查|更新|部署|核对|补充|跟进|聊到|提到|谈到)",
            "",
            seg,
        )
        cleaned = re.sub(r"(?:提醒我|的时候|之后|完成|一下|了|的|吧|吗|呢|时|后)$", "", cleaned)
        candidate = cleaned if len(cleaned) >= 2 else seg
        if candidate not in _STOPWORDS and candidate not in tokens:
            tokens.append(candidate)
    return tuple(tokens[:8])


def _build_runner_payload(
    *,
    text: str,
    now_iso: str,
    default_domain: str,
    active_intentions: Sequence[TypedIntention],
) -> str:
    payload = {
        "now_iso": now_iso,
        "default_domain": default_domain,
        "text": text,
        "active_intentions": [
            {
                "intent_id": item.intent_id,
                "domain": item.domain,
                "title": item.title,
                "pin_kind": item.pin.kind,
                "pin_target": item.pin.target,
                "cancel_cues": list(item.cancel_cues),
                "status": item.status,
            }
            for item in active_intentions
            if item.status in _ACTIVE_STATUSES
        ],
    }
    return json.dumps(payload, ensure_ascii=False)


def _parse_runner_output(
    *,
    raw_result: Any,
    text: str,
    now_iso: str,
    effective_domain: str,
    explicit_domain: str | None,
    active_intentions: Sequence[TypedIntention],
) -> tuple[tuple[TypedIntention, ...], tuple[str, ...]]:
    parsed_map = (
        raw_result if isinstance(raw_result, Mapping) else parse_json_object(raw_result)
    )
    if "extracted" not in parsed_map and "resolved_ids" not in parsed_map:
        raise ValueError("Runner result must contain 'extracted' or 'resolved_ids'")

    raw_extracted = parsed_map.get("extracted", [])
    raw_resolved = parsed_map.get("resolved_ids", [])

    if not isinstance(raw_extracted, list):
        raise ValueError("Runner 'extracted' field must be a list")
    if not isinstance(raw_resolved, list):
        raise ValueError("Runner 'resolved_ids' field must be a list")

    parsed_extracted: list[TypedIntention] = []
    for entry in raw_extracted:
        if not isinstance(entry, Mapping):
            raise ValueError("Each extracted entry must be a mapping")
        pin_raw = entry.get("pin")
        if not isinstance(pin_raw, Mapping):
            raise ValueError("Each extracted entry must include a 'pin' mapping")
        pin_kind = pin_raw.get("kind")
        if not isinstance(pin_kind, str) or pin_kind not in _PIN_KIND_SET:
            raise ValueError(f"Invalid runner pin.kind: {pin_kind!r}")
        pin_target = pin_raw.get("target")
        if not isinstance(pin_target, str) or not pin_target.strip():
            raise ValueError("Runner pin.target must be a non-empty string")
        predicate = pin_raw.get("predicate", {})
        if not isinstance(predicate, Mapping):
            raise ValueError("Runner pin.predicate must be a mapping")

        pin = TriggerPin(
            kind=pin_kind,
            target=pin_target.strip(),
            predicate=dict(predicate),
            not_before=_optional_clean_str(pin_raw.get("not_before")),
            expires_at=_optional_clean_str(pin_raw.get("expires_at")),
        )

        title = entry.get("title")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("Runner extracted entry must include a non-empty 'title'")

        raw_domain = entry.get("domain")
        if explicit_domain is not None:
            item_domain = explicit_domain
        elif isinstance(raw_domain, str) and raw_domain in _DOMAIN_SET:
            item_domain = raw_domain
        else:
            item_domain = effective_domain

        raw_cues = entry.get("cancel_cues")
        if raw_cues is not None and (isinstance(raw_cues, (str, bytes)) or not isinstance(raw_cues, list)):
            raise ValueError("Runner cancel_cues must be a list of strings")

        raw_tags = entry.get("tags")
        if raw_tags is not None and (isinstance(raw_tags, (str, bytes)) or not isinstance(raw_tags, list)):
            raise ValueError("Runner tags must be a list of strings")

        salience = float(entry.get("salience", 0.65))
        urgency = float(entry.get("urgency", 0.55))

        intention = _build_intention(
            domain=item_domain,
            title=title.strip(),
            pin=pin,
            clause=str(entry.get("evidence_note") or text),
            now_iso=now_iso,
            salience=salience,
            urgency=urgency,
            source_tag="compiler:runner",
            cancel_cues=raw_cues,
            tags=raw_tags,
            intent_id=_optional_clean_str(entry.get("intent_id")),
            scope=_optional_clean_str(entry.get("scope")),
        )
        parsed_extracted.append(intention)

    valid_active_ids = {
        item.intent_id for item in active_intentions if item.status in _ACTIVE_STATUSES
    }
    parsed_resolved: list[str] = []
    for rid in raw_resolved:
        if not isinstance(rid, str):
            raise ValueError("Runner resolved_ids entries must be strings")
        cleaned_id = rid.strip()
        if cleaned_id in valid_active_ids and cleaned_id not in parsed_resolved:
            parsed_resolved.append(cleaned_id)

    return tuple(parsed_extracted), tuple(parsed_resolved)


def _normalize_en_change_type(verb: str) -> str:
    if any(k in verb for k in ("finish", "complet", "done")):
        return "completed"
    if "updat" in verb:
        return "updated"
    if "pass" in verb:
        return "passed"
    if "fail" in verb:
        return "failed"
    if "merg" in verb:
        return "merged"
    if "deploy" in verb or "ship" in verb:
        return "deployed"
    if "releas" in verb:
        return "released"
    if "ready" in verb:
        return "ready"
    if "recover" in verb:
        return "recovered"
    if "drop" in verb:
        return "dropped"
    return "changed"


def _clean_fragment(text: str) -> str:
    return text.strip(" \t\r\n,，.。;；:：!！?？-—")


def _strip_leading_article(text: str) -> str:
    cleaned = re.sub(r"^(?:the|a|an|our|my)\s+", "", text.strip(), flags=re.IGNORECASE)
    return cleaned.strip() or text.strip()


def _remove_span(text: str, span: tuple[int, int]) -> str:
    left = text[: span[0]].strip()
    right = text[span[1] :].strip()
    joined = f"{left} {right}".strip() if (left and right) else (left or right)
    return _clean_fragment(joined)


def _derive_title(candidate: str, *, fallback: str) -> str:
    cleaned = _BOILERPLATE_PREFIX_RE.sub("", _clean_fragment(candidate)).strip()
    cleaned = _clean_fragment(cleaned)
    if len(cleaned) >= 2:
        return cleaned[:120]
    fb = _BOILERPLATE_PREFIX_RE.sub("", _clean_fragment(fallback)).strip()
    return (_clean_fragment(fb) or fallback.strip())[:120]


def _make_intent_id(
    domain: str,
    pin_kind: str,
    target: str,
    title: str,
    now_iso: str,
) -> str:
    raw = f"{domain}|{pin_kind}|{target}|{title}|{now_iso}".encode("utf-8")
    return f"int_{hashlib.sha256(raw).hexdigest()[:12]}"


def _normalize_str_tuple(items: Sequence[str] | None) -> tuple[str, ...]:
    if not items:
        return ()
    result: list[str] = []
    for item in items:
        if isinstance(item, str) and item.strip() and item.strip() not in result:
            result.append(item.strip())
    return tuple(result)


def _optional_clean_str(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Expected string or None, got {type(value).__name__}")
    stripped = value.strip()
    return stripped or None


def _clamp_unit(value: float) -> float:
    return min(1.0, max(0.0, float(value)))


__all__ = [
    "CompileReport",
    "PICKER_L0_SHA256",
    "PICKER_L0_SYSTEM_PROMPT",
    "TorchPicker",
    "derive_cancel_cues",
]
