"""Isolated read-only idle-time pre-staging sandbox (Fuzetsu)."""

from __future__ import annotations

import copy
import math
import threading
from typing import Any, Callable, Mapping

from rasen_fuukin.core.contracts import StagedBriefing, TypedIntention

ProbeFn = Callable[[TypedIntention], Mapping[str, Any]]


def _validate_positive_timeout(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{field_name} must be a positive finite number")
    result = float(value)
    if not math.isfinite(result) or result <= 0.0:
        raise ValueError(f"{field_name} must be > 0 and finite")
    return result


class FuzetsuSandbox:
    """Read-only probe runner with timeout, exception isolation, and delta suppression."""

    def __init__(
        self, default_timeout_sec: float = 3.0, *,
        max_inflight: int = 16, max_inflight_per_target: int = 2,
    ) -> None:
        self._default_timeout_sec: float = _validate_positive_timeout(
            default_timeout_sec, "default_timeout_sec"
        )
        for name, value in (("max_inflight", max_inflight), ("max_inflight_per_target", max_inflight_per_target)):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be a positive integer")
            if value <= 0:
                raise ValueError(f"{name} must be > 0")
        if max_inflight_per_target > max_inflight:
            raise ValueError("max_inflight_per_target must be <= max_inflight")
        self._max_inflight = max_inflight
        self._max_inflight_per_target = max_inflight_per_target
        self._lock = threading.Lock()
        self._inflight_total: int = 0
        self._inflight_by_target: dict[str, int] = {}
        self._probes: dict[str, tuple[ProbeFn, float | None]] = {}

    @property
    def default_timeout_sec(self) -> float:
        return self._default_timeout_sec

    def register_probe(
        self,
        target: str,
        fn: ProbeFn,
        *,
        read_only: bool = True,
        timeout_sec: float | None = None,
    ) -> None:
        """Register a read-only probe bound to a TriggerPin target."""
        if read_only is not True:
            raise ValueError("FuzetsuSandbox only permits read_only=True probes")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("target must be a non-empty string")
        if not callable(fn):
            raise TypeError("fn must be callable")
        validated_timeout = (
            None
            if timeout_sec is None
            else _validate_positive_timeout(timeout_sec, "timeout_sec")
        )
        with self._lock:
            self._probes[target] = (fn, validated_timeout)

    def unregister_probe(self, target: str) -> bool:
        """Remove a previously registered probe by target."""
        with self._lock:
            return self._probes.pop(target, None) is not None

    def has_probe(self, target: str) -> bool:
        """Return whether a probe is registered for the given target."""
        with self._lock:
            return target in self._probes

    def registered_targets(self) -> tuple[str, ...]:
        """Return all registered probe target names."""
        with self._lock:
            return tuple(self._probes.keys())

    def inflight_counts(self) -> dict[str, Any]:
        """Return an independent snapshot of the active probe budget."""
        with self._lock:
            return {
                "total": self._inflight_total,
                "by_target": dict(self._inflight_by_target),
                "max_inflight": self._max_inflight,
                "max_inflight_per_target": self._max_inflight_per_target,
            }

    def stage(self, intent: TypedIntention, now_iso: str) -> StagedBriefing:
        """Run the target probe inside an isolated timeout boundary and stage a briefing."""
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        if not isinstance(now_iso, str):
            raise TypeError("now_iso must be a string")

        target = intent.pin.target
        with self._lock:
            entry = self._probes.get(target)
        if entry is None:
            default_voi = round(0.5 * (intent.salience + intent.urgency), 6)
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=True,
                delta_summary=intent.title,
                raw_facts={
                    "probe_status": "default_ready",
                    "target": target,
                    "pin_kind": intent.pin.kind,
                    "scope": intent.scope,
                },
                estimated_voi=default_voi,
                staged_at=now_iso,
            )

        probe_fn, custom_timeout = entry
        effective_timeout = (
            self._default_timeout_sec if custom_timeout is None else custom_timeout
        )
        isolated_intent = TypedIntention.from_dict(intent.to_dict())

        status, payload = self._invoke_isolated(
            probe_fn, isolated_intent, effective_timeout
        )
        if status in ("busy", "timeout"):
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=False,
                delta_summary="",
                raw_facts=payload if status == "busy" else {
                    "probe_status": "timeout",
                    "target": target,
                    "timeout_sec": effective_timeout,
                },
                estimated_voi=0.0,
                staged_at=now_iso,
            )
        if status == "error":
            exc = payload
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=False,
                delta_summary="",
                raw_facts={
                    "probe_status": "error",
                    "target": target,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
                estimated_voi=0.0,
                staged_at=now_iso,
            )

        return self._normalize_probe_result(intent, payload, target, now_iso)

    def _release_inflight(self, target: str) -> None:
        with self._lock:
            self._inflight_total -= 1
            self._inflight_by_target[target] -= 1
            if self._inflight_by_target[target] == 0:
                del self._inflight_by_target[target]

    def _invoke_isolated(
        self,
        probe_fn: ProbeFn,
        intent: TypedIntention,
        timeout_sec: float,
    ) -> tuple[str, Any]:
        done = threading.Event()
        outcome: dict[str, Any] = {}
        target = intent.pin.target

        def _worker() -> None:
            try:
                outcome["value"] = probe_fn(intent)
                outcome["status"] = "ok"
            except Exception as exc:  # noqa: BLE001 - intentional fault isolation
                outcome["value"] = exc
                outcome["status"] = "error"
            finally:
                self._release_inflight(target)
                done.set()

        thread = threading.Thread(target=_worker, name="fuzetsu-probe", daemon=True)
        with self._lock:
            inflight_target = self._inflight_by_target.get(target, 0)
            if self._inflight_total >= self._max_inflight or inflight_target >= self._max_inflight_per_target:
                return ("busy", {
                    "probe_status": "busy", "target": target,
                    "inflight_total": self._inflight_total, "inflight_target": inflight_target,
                    "max_inflight": self._max_inflight,
                    "max_inflight_per_target": self._max_inflight_per_target,
                })
            self._inflight_total += 1
            self._inflight_by_target[target] = inflight_target + 1
        try:
            thread.start()
        except BaseException:
            self._release_inflight(target)
            raise
        if not done.wait(timeout=timeout_sec):
            return ("timeout", None)
        return (outcome.get("status", "error"), outcome.get("value"))

    @staticmethod
    def _normalize_probe_result(
        intent: TypedIntention,
        raw_result: Any,
        target: str,
        now_iso: str,
    ) -> StagedBriefing:
        if not isinstance(raw_result, Mapping):
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=False,
                delta_summary="",
                raw_facts={
                    "probe_status": "invalid_result",
                    "target": target,
                    "error": "probe result must be a mapping",
                },
                estimated_voi=0.0,
                staged_at=now_iso,
            )

        raw_has_delta = raw_result.get("has_delta", False)
        if not isinstance(raw_has_delta, bool):
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=False,
                delta_summary="",
                raw_facts={
                    "probe_status": "invalid_result",
                    "target": target,
                    "error": "has_delta must be a bool",
                },
                estimated_voi=0.0,
                staged_at=now_iso,
            )

        raw_summary = raw_result.get("summary", "")
        if not isinstance(raw_summary, str):
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=False,
                delta_summary="",
                raw_facts={
                    "probe_status": "invalid_result",
                    "target": target,
                    "error": "summary must be a string",
                },
                estimated_voi=0.0,
                staged_at=now_iso,
            )

        raw_facts = raw_result.get("facts", {})
        if not isinstance(raw_facts, Mapping):
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=False,
                delta_summary="",
                raw_facts={
                    "probe_status": "invalid_result",
                    "target": target,
                    "error": "facts must be a mapping",
                },
                estimated_voi=0.0,
                staged_at=now_iso,
            )
        facts_copy = copy.deepcopy(dict(raw_facts))

        if not raw_has_delta:
            # Delta suppression: zero out estimated_voi when there is no actionable delta.
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=False,
                delta_summary=raw_summary,
                raw_facts=facts_copy,
                estimated_voi=0.0,
                staged_at=now_iso,
            )

        default_voi = round(0.5 * (intent.salience + intent.urgency), 6)
        raw_voi = raw_result.get("voi", default_voi)
        if isinstance(raw_voi, bool) or not isinstance(raw_voi, (int, float)):
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=False,
                delta_summary="",
                raw_facts={
                    "probe_status": "invalid_result",
                    "target": target,
                    "error": "voi must be a finite number",
                },
                estimated_voi=0.0,
                staged_at=now_iso,
            )
        estimated_voi = float(raw_voi)
        if not math.isfinite(estimated_voi):
            return StagedBriefing(
                intent_id=intent.intent_id,
                has_delta=False,
                delta_summary="",
                raw_facts={
                    "probe_status": "invalid_result",
                    "target": target,
                    "error": "voi must be finite",
                },
                estimated_voi=0.0,
                staged_at=now_iso,
            )

        return StagedBriefing(
            intent_id=intent.intent_id,
            has_delta=True,
            delta_summary=raw_summary,
            raw_facts=facts_copy,
            estimated_voi=estimated_voi,
            staged_at=now_iso,
        )


__all__ = ["FuzetsuSandbox", "ProbeFn"]
