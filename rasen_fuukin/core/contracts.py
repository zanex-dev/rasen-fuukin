"""Immutable prospective-intention contracts for rasen-fuukin."""

from __future__ import annotations

import copy
from dataclasses import dataclass
import math
from typing import Any, Iterable, Mapping

LOCKED_DOMAINS: tuple[str, ...] = ("proj", "infra", "research", "companion", "life")
PIN_KINDS: tuple[str, ...] = ("time_window", "state_delta", "event_cue")
INTENTION_STATUSES: tuple[str, ...] = (
    "formed",
    "watching",
    "staged",
    "enacted",
    "self_cancelled",
    "expired",
)
GATE_OUTCOMES: tuple[str, ...] = (
    "break_seal",
    "whisper_pool",
    "hold_silent",
    "self_cancel",
)
PROVIDER_KINDS: tuple[str, ...] = ("matcher", "card_bridge", "stager", "compiler_runner")

_DOMAIN_SET: frozenset[str] = frozenset(LOCKED_DOMAINS)
_PIN_KIND_SET: frozenset[str] = frozenset(PIN_KINDS)
_INTENTION_STATUS_SET: frozenset[str] = frozenset(INTENTION_STATUSES)
_GATE_OUTCOME_SET: frozenset[str] = frozenset(GATE_OUTCOMES)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _require_optional_non_empty_str(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be None or a non-empty string")
    return value


def _require_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string")
    return value


def _require_enum(value: Any, allowed: frozenset[str], ordered: tuple[str, ...], field_name: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        choices = ", ".join(ordered)
        raise ValueError(f"Invalid {field_name} {value!r}; expected one of: {choices}")
    return value


def _require_mapping_copy(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field_name} must be a mapping")
    return copy.deepcopy(dict(value))


def _require_str_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise TypeError(f"{field_name} must be an iterable of strings")
    items = tuple(value)
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"All items in {field_name} must be non-empty strings")
    return items


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{field_name} must be a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{field_name} must be finite")
    if min_value is not None and result < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}")
    if max_value is not None and result > max_value:
        raise ValueError(f"{field_name} must be <= {max_value}")
    return result


def _require_mapping_input(data: Any, type_name: str) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise TypeError(f"{type_name}.from_dict expects a mapping")
    return data


@dataclass(frozen=True, slots=True)
class TriggerPin:
    """Declarative trigger anchor attached to a prospective intention."""

    kind: str
    target: str
    predicate: dict[str, Any]
    not_before: str | None = None
    expires_at: str | None = None

    def __post_init__(self) -> None:
        _require_enum(self.kind, _PIN_KIND_SET, PIN_KINDS, "kind")
        _require_non_empty_str(self.target, "target")
        object.__setattr__(self, "predicate", _require_mapping_copy(self.predicate, "predicate"))
        _require_optional_non_empty_str(self.not_before, "not_before")
        _require_optional_non_empty_str(self.expires_at, "expires_at")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "target": self.target,
            "predicate": copy.deepcopy(self.predicate),
            "not_before": self.not_before,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TriggerPin:
        raw = _require_mapping_input(data, cls.__name__)
        return cls(
            kind=raw["kind"],
            target=raw["target"],
            predicate=raw.get("predicate", {}),
            not_before=raw.get("not_before"),
            expires_at=raw.get("expires_at"),
        )


@dataclass(frozen=True, slots=True)
class TypedIntention:
    """Typed prospective intention watched by rasen-fuukin."""

    intent_id: str
    domain: str
    title: str
    scope: str
    pin: TriggerPin
    cancel_cues: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    salience: float = 0.5
    urgency: float = 0.5
    status: str = "watching"
    source_card_id: str | None = None
    evidence_note: str = ""
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str(self.intent_id, "intent_id")
        _require_enum(self.domain, _DOMAIN_SET, LOCKED_DOMAINS, "domain")
        _require_non_empty_str(self.title, "title")
        _require_non_empty_str(self.scope, "scope")
        if not isinstance(self.pin, TriggerPin):
            raise TypeError("pin must be a TriggerPin instance")
        object.__setattr__(self, "cancel_cues", _require_str_tuple(self.cancel_cues, "cancel_cues"))
        object.__setattr__(self, "tags", _require_str_tuple(self.tags, "tags"))
        object.__setattr__(
            self,
            "salience",
            _require_finite_float(self.salience, "salience", min_value=0.0, max_value=1.0),
        )
        object.__setattr__(
            self,
            "urgency",
            _require_finite_float(self.urgency, "urgency", min_value=0.0, max_value=1.0),
        )
        _require_enum(self.status, _INTENTION_STATUS_SET, INTENTION_STATUSES, "status")
        _require_optional_non_empty_str(self.source_card_id, "source_card_id")
        _require_str(self.evidence_note, "evidence_note")
        _require_str(self.created_at, "created_at")
        _require_str(self.updated_at, "updated_at")

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "domain": self.domain,
            "title": self.title,
            "scope": self.scope,
            "pin": self.pin.to_dict(),
            "cancel_cues": list(self.cancel_cues),
            "tags": list(self.tags),
            "salience": self.salience,
            "urgency": self.urgency,
            "status": self.status,
            "source_card_id": self.source_card_id,
            "evidence_note": self.evidence_note,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TypedIntention:
        raw = _require_mapping_input(data, cls.__name__)
        pin_raw = raw["pin"]
        pin = pin_raw if isinstance(pin_raw, TriggerPin) else TriggerPin.from_dict(pin_raw)
        return cls(
            intent_id=raw["intent_id"],
            domain=raw["domain"],
            title=raw["title"],
            scope=raw["scope"],
            pin=pin,
            cancel_cues=raw.get("cancel_cues", ()),
            tags=raw.get("tags", ()),
            salience=raw.get("salience", 0.5),
            urgency=raw.get("urgency", 0.5),
            status=raw.get("status", "watching"),
            source_card_id=raw.get("source_card_id"),
            evidence_note=raw.get("evidence_note", ""),
            created_at=raw.get("created_at", ""),
            updated_at=raw.get("updated_at", ""),
        )


@dataclass(frozen=True, slots=True)
class StagedBriefing:
    """Pre-staged delta briefing produced when a trigger pin fires."""

    intent_id: str
    has_delta: bool
    delta_summary: str
    raw_facts: dict[str, Any]
    estimated_voi: float
    staged_at: str

    def __post_init__(self) -> None:
        _require_non_empty_str(self.intent_id, "intent_id")
        if not isinstance(self.has_delta, bool):
            raise TypeError("has_delta must be a bool")
        _require_str(self.delta_summary, "delta_summary")
        object.__setattr__(self, "raw_facts", _require_mapping_copy(self.raw_facts, "raw_facts"))
        object.__setattr__(
            self,
            "estimated_voi",
            _require_finite_float(self.estimated_voi, "estimated_voi"),
        )
        _require_str(self.staged_at, "staged_at")

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "has_delta": self.has_delta,
            "delta_summary": self.delta_summary,
            "raw_facts": copy.deepcopy(self.raw_facts),
            "estimated_voi": self.estimated_voi,
            "staged_at": self.staged_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StagedBriefing:
        raw = _require_mapping_input(data, cls.__name__)
        return cls(
            intent_id=raw["intent_id"],
            has_delta=raw["has_delta"],
            delta_summary=raw["delta_summary"],
            raw_facts=raw.get("raw_facts", {}),
            estimated_voi=raw["estimated_voi"],
            staged_at=raw.get("staged_at", ""),
        )


@dataclass(frozen=True, slots=True)
class WhisperThought:
    """Deferred non-intrusive thought queued in the whisper pool."""

    thought_id: str
    intent_id: str
    domain: str
    summary: str
    staged_payload: dict[str, Any]
    tags: tuple[str, ...]
    salience: float
    status: str = "pending"
    created_at: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str(self.thought_id, "thought_id")
        _require_non_empty_str(self.intent_id, "intent_id")
        _require_enum(self.domain, _DOMAIN_SET, LOCKED_DOMAINS, "domain")
        _require_non_empty_str(self.summary, "summary")
        object.__setattr__(
            self,
            "staged_payload",
            _require_mapping_copy(self.staged_payload, "staged_payload"),
        )
        object.__setattr__(self, "tags", _require_str_tuple(self.tags, "tags"))
        object.__setattr__(
            self,
            "salience",
            _require_finite_float(self.salience, "salience", min_value=0.0, max_value=1.0),
        )
        _require_non_empty_str(self.status, "status")
        _require_str(self.created_at, "created_at")

    def to_dict(self) -> dict[str, Any]:
        return {
            "thought_id": self.thought_id,
            "intent_id": self.intent_id,
            "domain": self.domain,
            "summary": self.summary,
            "staged_payload": copy.deepcopy(self.staged_payload),
            "tags": list(self.tags),
            "salience": self.salience,
            "status": self.status,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WhisperThought:
        raw = _require_mapping_input(data, cls.__name__)
        return cls(
            thought_id=raw["thought_id"],
            intent_id=raw["intent_id"],
            domain=raw["domain"],
            summary=raw["summary"],
            staged_payload=raw.get("staged_payload", {}),
            tags=raw.get("tags", ()),
            salience=raw["salience"],
            status=raw.get("status", "pending"),
            created_at=raw.get("created_at", ""),
        )


@dataclass(frozen=True, slots=True)
class GateDecision:
    """Output of the interruption/whisper gate evaluation."""

    outcome: str
    net_voi: float
    interruption_cost: float
    threshold: float
    reason: str

    def __post_init__(self) -> None:
        _require_enum(self.outcome, _GATE_OUTCOME_SET, GATE_OUTCOMES, "outcome")
        object.__setattr__(self, "net_voi", _require_finite_float(self.net_voi, "net_voi"))
        object.__setattr__(
            self,
            "interruption_cost",
            _require_finite_float(self.interruption_cost, "interruption_cost", min_value=0.0),
        )
        object.__setattr__(self, "threshold", _require_finite_float(self.threshold, "threshold"))
        _require_str(self.reason, "reason")

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "net_voi": self.net_voi,
            "interruption_cost": self.interruption_cost,
            "threshold": self.threshold,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GateDecision:
        raw = _require_mapping_input(data, cls.__name__)
        return cls(
            outcome=raw["outcome"],
            net_voi=raw["net_voi"],
            interruption_cost=raw["interruption_cost"],
            threshold=raw["threshold"],
            reason=raw.get("reason", ""),
        )


__all__ = [
    "GATE_OUTCOMES",
    "INTENTION_STATUSES",
    "LOCKED_DOMAINS",
    "PIN_KINDS",
    "PROVIDER_KINDS",
    "GateDecision",
    "StagedBriefing",
    "TriggerPin",
    "TypedIntention",
    "WhisperThought",
]
