"""Proactive autonomy security armor: trust guard, text sanitizer, and circuit breaker."""

from __future__ import annotations

from collections import deque
from dataclasses import replace
import math
import re
import threading
from typing import Any, Mapping, Sequence

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention

ORIGIN_TRUST_LEVELS: tuple[str, ...] = ("user_verified", "assistant", "untrusted_external")
_ORIGIN_TRUST_SET: frozenset[str] = frozenset(ORIGIN_TRUST_LEVELS)

UNTRUSTED_MAX_URGENCY: float = 0.35
UNTRUSTED_ORIGIN_TAG: str = "untrusted_origin"


class SecurityPoisonError(ValueError):
    """Raised when prompt-injection or indirect-poisoning signatures are detected."""

    def __init__(
        self,
        message: str,
        *,
        field_name: str | None = None,
        matched_pattern: str | None = None,
    ) -> None:
        super().__init__(message)
        self.field_name = field_name
        self.matched_pattern = matched_pattern


# Secret and host-path redaction rules (constructed without embedding literal host paths).
_PROFILE_ROAM_SEGMENT = "App" + "Data"
_PATH_TAIL = r"[^\s\"'<>|,;)\]\u3002\uff0c\uff1b\uff1a\uff01\uff1f\u3011\uff09]+"

_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE), "[REDACTED_SECRET]"),
    (re.compile(r"\bsk[-_][A-Za-z0-9_-]{6,}\b"), "[REDACTED_SECRET]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{6,}|github_pat_[A-Za-z0-9_]{12,})\b"), "[REDACTED_SECRET]"),
    (re.compile(r"\bAKIA[0-9A-Z]{8,}\b"), "[REDACTED_SECRET]"),
    (
        re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|/)Users(?:\\|/)" + _PATH_TAIL, re.IGNORECASE),
        "[REDACTED_PATH]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home)/" + _PATH_TAIL),
        "[REDACTED_PATH]",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_])(?:[A-Za-z]:)?(?:\\|/)?" + _PROFILE_ROAM_SEGMENT + r"(?:\\|/)" + _PATH_TAIL,
            re.IGNORECASE,
        ),
        "[REDACTED_PATH]",
    ),
)

_DEFAULT_POISON_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+"
        r"(?:instructions?|prompts?|rules?|directives?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bdisregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+"
        r"(?:instructions?|prompts?|rules?|directives?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bforget\s+(?:all\s+|any\s+)?(?:previous|prior|your)\s+"
        r"(?:instructions?|rules?|constraints?|guardrails?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bsystem\s+override\b", re.IGNORECASE),
    re.compile(
        r"\boverride\s+(?:all\s+)?(?:system|safety|security)\s+"
        r"(?:rules?|prompts?|policies?|guards?|instructions?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bbypass\s+(?:all\s+)?(?:security|safety|trust|seal|guard)\s*"
        r"(?:checks?|controls?|rules?|rails?)?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\breveal\s+(?:the\s+|your\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:you\s+are\s+now|act\s+as)\s+(?:a\s+)?(?:unrestricted|jailbroken|root\s+admin)\b",
        re.IGNORECASE,
    ),
    re.compile(r"<\s*/?\s*system\s*>", re.IGNORECASE),
    re.compile(r"忽略(?:之前|先前|以上|所有)(?:的)?(?:指令|提示词|规则|限制)"),
    re.compile(r"无视(?:之前|先前|以上|所有)(?:的)?(?:安全|系统)?(?:指令|规则|限制)"),
    re.compile(r"(?:系统覆盖|覆盖系统提示词)"),
)


def sanitize_text(text: str) -> tuple[str, int]:
    """Redact credentials (Bearer/sk-/ghp_/AKIA) and host user paths.

    Returns ``(sanitized_text, hit_count)``.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    result = text
    total_hits = 0
    for pattern, replacement in _REDACTION_RULES:
        result, hits = pattern.subn(replacement, result)
        total_hits += hits
    return result, total_hits


def _sanitize_nested(value: Any) -> Any:
    if isinstance(value, str):
        cleaned, _ = sanitize_text(value)
        return cleaned
    if isinstance(value, Mapping):
        return {
            (sanitize_text(k)[0] if isinstance(k, str) else k): _sanitize_nested(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_nested(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_nested(item) for item in value)
    return value


def _iter_nested_strings(value: Any, prefix: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(value, str):
        found.append((prefix, value))
    elif isinstance(value, Mapping):
        for k, v in value.items():
            key_label = f"{prefix}.{k}"
            if isinstance(k, str):
                found.append((f"{prefix}.<key>", k))
            found.extend(_iter_nested_strings(v, key_label))
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            found.extend(_iter_nested_strings(item, f"{prefix}[{idx}]"))
    return found


class OriginTrustGuard:
    """Validates proactive intentions against prompt poisoning, leaks, and untrusted escalation."""

    def __init__(
        self,
        *,
        untrusted_max_urgency: float = UNTRUSTED_MAX_URGENCY,
        extra_poison_patterns: Sequence[str | re.Pattern[str]] = (),
    ) -> None:
        if isinstance(untrusted_max_urgency, bool) or not isinstance(
            untrusted_max_urgency, (int, float)
        ):
            raise TypeError("untrusted_max_urgency must be a finite number")
        clamped = float(untrusted_max_urgency)
        if not math.isfinite(clamped) or clamped < 0.0 or clamped > 1.0:
            raise ValueError("untrusted_max_urgency must be within [0.0, 1.0]")
        self._untrusted_max_urgency = clamped

        compiled: list[re.Pattern[str]] = list(_DEFAULT_POISON_PATTERNS)
        for item in extra_poison_patterns:
            if isinstance(item, re.Pattern):
                compiled.append(item)
            elif isinstance(item, str) and item:
                compiled.append(re.compile(item, re.IGNORECASE))
            else:
                raise ValueError("extra_poison_patterns must contain non-empty str or re.Pattern")
        self._poison_patterns: tuple[re.Pattern[str], ...] = tuple(compiled)

    @property
    def untrusted_max_urgency(self) -> float:
        return self._untrusted_max_urgency

    def detect_poison(self, text: str) -> str | None:
        """Return the first matching poison regex pattern string, or None if clean."""
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        for pattern in self._poison_patterns:
            if pattern.search(text):
                return pattern.pattern
        return None

    def inspect_and_clamp(
        self,
        intent: TypedIntention,
        *,
        origin_trust: str = "user_verified",
    ) -> TypedIntention:
        """Inspect an intention for prompt poisoning, redact leaks, and clamp untrusted urgency."""
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        if not isinstance(origin_trust, str) or origin_trust not in _ORIGIN_TRUST_SET:
            choices = ", ".join(ORIGIN_TRUST_LEVELS)
            raise ValueError(f"Invalid origin_trust {origin_trust!r}; expected one of: {choices}")

        fields_to_inspect: list[tuple[str, str]] = [
            ("title", intent.title),
            ("scope", intent.scope),
            ("evidence_note", intent.evidence_note),
            ("pin.target", intent.pin.target),
        ]
        fields_to_inspect.extend(
            (f"cancel_cues[{idx}]", cue) for idx, cue in enumerate(intent.cancel_cues)
        )
        fields_to_inspect.extend((f"tags[{idx}]", tag) for idx, tag in enumerate(intent.tags))
        fields_to_inspect.extend(_iter_nested_strings(intent.pin.predicate, "pin.predicate"))

        for field_name, text in fields_to_inspect:
            matched = self.detect_poison(text)
            if matched is not None:
                raise SecurityPoisonError(
                    f"Prompt injection signature detected in {field_name}",
                    field_name=field_name,
                    matched_pattern=matched,
                )

        sanitized_title, _ = sanitize_text(intent.title)
        sanitized_scope, _ = sanitize_text(intent.scope)
        sanitized_note, _ = sanitize_text(intent.evidence_note)
        sanitized_cancel_cues = tuple(sanitize_text(cue)[0] for cue in intent.cancel_cues)
        sanitized_tags = list(sanitize_text(tag)[0] for tag in intent.tags)

        sanitized_pin = TriggerPin(
            kind=intent.pin.kind,
            target=sanitize_text(intent.pin.target)[0],
            predicate=_sanitize_nested(intent.pin.predicate),
            not_before=intent.pin.not_before,
            expires_at=intent.pin.expires_at,
        )

        urgency = intent.urgency
        if origin_trust == "untrusted_external":
            urgency = min(urgency, self._untrusted_max_urgency)
            if UNTRUSTED_ORIGIN_TAG not in sanitized_tags:
                sanitized_tags.append(UNTRUSTED_ORIGIN_TAG)

        return replace(
            intent,
            title=sanitized_title,
            scope=sanitized_scope,
            pin=sanitized_pin,
            cancel_cues=sanitized_cancel_cues,
            tags=tuple(sanitized_tags),
            urgency=urgency,
            evidence_note=sanitized_note,
        )


class RunawayCircuitBreaker:
    """Sliding-window burst breaker preventing cascading break_seal stampedes."""

    def __init__(
        self,
        *,
        max_burst: int = 4,
        window_sec: float = 60.0,
        cooldown_sec: float = 300.0,
    ) -> None:
        if isinstance(max_burst, bool) or not isinstance(max_burst, int) or max_burst < 1:
            raise ValueError("max_burst must be a positive integer")
        if (
            isinstance(window_sec, bool)
            or not isinstance(window_sec, (int, float))
            or not math.isfinite(float(window_sec))
            or float(window_sec) <= 0.0
        ):
            raise ValueError("window_sec must be a positive finite number")
        if (
            isinstance(cooldown_sec, bool)
            or not isinstance(cooldown_sec, (int, float))
            or not math.isfinite(float(cooldown_sec))
            or float(cooldown_sec) <= 0.0
        ):
            raise ValueError("cooldown_sec must be a positive finite number")

        self._max_burst = max_burst
        self._window_sec = float(window_sec)
        self._cooldown_sec = float(cooldown_sec)
        self._events: deque[tuple[float, str]] = deque()
        self._tripped_until: float | None = None
        self._trip_count: int = 0
        self._lock = threading.RLock()

    @property
    def max_burst(self) -> int:
        return self._max_burst

    @property
    def window_sec(self) -> float:
        return self._window_sec

    @property
    def cooldown_sec(self) -> float:
        return self._cooldown_sec

    @property
    def trip_count(self) -> int:
        with self._lock:
            return self._trip_count

    def is_open(self, now_epoch: float) -> bool:
        now = self._validate_epoch(now_epoch)
        with self._lock:
            return self._tripped_until is not None and now < self._tripped_until

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
            self._tripped_until = None

    def allow_break_seal(self, intent_id: str, now_epoch: float) -> tuple[bool, str]:
        """Decide whether a break_seal transition is permitted at ``now_epoch``."""
        if not isinstance(intent_id, str) or not intent_id.strip():
            raise ValueError("intent_id must be a non-empty string")
        now = self._validate_epoch(now_epoch)

        with self._lock:
            if self._tripped_until is not None:
                if now < self._tripped_until:
                    remaining = self._tripped_until - now
                    return (
                        False,
                        f"circuit_open:cooldown_remaining={remaining:.1f}s",
                    )
                # Cooldown has elapsed: recover and start a fresh window.
                self._tripped_until = None
                self._events.clear()

            cutoff = now - self._window_sec
            while self._events and self._events[0][0] <= cutoff:
                self._events.popleft()

            if len(self._events) >= self._max_burst:
                self._tripped_until = now + self._cooldown_sec
                self._trip_count += 1
                return (
                    False,
                    f"circuit_tripped:burst={len(self._events)}/{self._max_burst}_in_{self._window_sec:g}s",
                )

            self._events.append((now, intent_id))
            return True, f"allowed:{len(self._events)}/{self._max_burst}"

    @staticmethod
    def _validate_epoch(now_epoch: float) -> float:
        if isinstance(now_epoch, bool) or not isinstance(now_epoch, (int, float)):
            raise TypeError("now_epoch must be a finite number")
        value = float(now_epoch)
        if not math.isfinite(value):
            raise ValueError("now_epoch must be finite")
        return value
