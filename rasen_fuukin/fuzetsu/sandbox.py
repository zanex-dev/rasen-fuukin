"""Isolated read-only idle-time pre-staging sandbox (Fuzetsu)."""

from __future__ import annotations

import json
import math
import threading
import time
from typing import Any, Callable, Mapping

from rasen_fuukin.core.contracts import StagedBriefing, TypedIntention

ProbeFn = Callable[..., Mapping[str, Any]]
_RESULT_STATES = ("ok", "timeout", "error", "busy", "circuit_open", "invalid_result",
                  "default_ready", "cancelled", "closed")


def _native_str(value: str) -> str:
    return value if type(value) is str else str.__str__(value)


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
        max_fact_depth: int = 6, max_fact_items: int = 1024, max_fact_bytes: int = 65536,
        timeout_circuit_threshold: int = 3, timeout_circuit_cooldown_sec: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._default_timeout_sec: float = _validate_positive_timeout(
            default_timeout_sec, "default_timeout_sec"
        )
        for name, value, minimum in (("max_inflight", max_inflight, 1),
                                    ("max_inflight_per_target", max_inflight_per_target, 1),
                                    ("max_fact_depth", max_fact_depth, 1),
                                    ("max_fact_items", max_fact_items, 8),
                                    ("max_fact_bytes", max_fact_bytes, 1024),
                                    ("timeout_circuit_threshold", timeout_circuit_threshold, 1)):
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be an integer")
            if value < minimum:
                raise ValueError(f"{name} must be >= {minimum}")
        if max_inflight_per_target > max_inflight:
            raise ValueError("max_inflight_per_target must be <= max_inflight")
        self._cooldown = _validate_positive_timeout(timeout_circuit_cooldown_sec, "timeout_circuit_cooldown_sec")
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._clock = clock
        self._max_fact_depth, self._max_fact_items, self._max_fact_bytes = max_fact_depth, max_fact_items, max_fact_bytes
        self._threshold = timeout_circuit_threshold
        self._max_inflight = max_inflight
        self._max_inflight_per_target = max_inflight_per_target
        self._lock = threading.RLock()
        self._probes: dict[str, tuple[ProbeFn, float | None, bool, int]] = {}
        self._closed = False
        self._targets: dict[str, dict[str, Any]] = {}
        self._calls: dict[threading.Event, dict[str, Any]] = {}
        self._totals = dict.fromkeys(_RESULT_STATES, 0)

    @property
    def default_timeout_sec(self) -> float:
        return self._default_timeout_sec

    def _target(self, target: str) -> dict[str, Any]:
        if target not in self._targets:
            self._targets[target] = dict(generation=0, circuit_state="closed", consecutive_timeouts=0,
                                         cooldown_until=0.0, half_open_inflight=False, stats=dict.fromkeys(_RESULT_STATES, 0))
        return self._targets[target]

    def register_probe(
        self,
        target: str,
        fn: ProbeFn,
        *,
        read_only: bool = True,
        timeout_sec: float | None = None,
        cooperative: bool = False,
    ) -> None:
        """Register a read-only probe bound to a TriggerPin target."""
        with self._lock:
            if self._closed:
                raise RuntimeError("FuzetsuSandbox is closed")
            if read_only is not True:
                raise ValueError("FuzetsuSandbox only permits read_only=True probes")
            if not isinstance(target, str) or not _native_str(target).strip():
                raise ValueError("target must be a non-empty string")
            target = _native_str(target)
            if not callable(fn) or not isinstance(cooperative, bool):
                raise TypeError("fn must be callable and cooperative must be a bool")
            validated_timeout = None if timeout_sec is None else _validate_positive_timeout(timeout_sec, "timeout_sec")
            state = self._target(target)
            state.update(generation=state["generation"] + 1, circuit_state="closed", consecutive_timeouts=0,
                         cooldown_until=0.0, half_open_inflight=False)
            self._probes[target] = (fn, validated_timeout, cooperative, state["generation"])

    def unregister_probe(self, target: str) -> bool:
        """Remove registration and cancel undecided calls without reclaiming live threads."""
        target = _native_str(target) if isinstance(target, str) else target
        with self._lock:
            removed = self._probes.pop(target, None) is not None
            state = self._targets.get(target)
            if state is not None:
                state.update(generation=state["generation"] + 1, circuit_state="closed", consecutive_timeouts=0,
                             cooldown_until=0.0, half_open_inflight=False)
            for call in self._calls.values():
                if call["target"] == target:
                    self._finish(call, "cancelled")
            return removed

    def close(self) -> None:
        """Cancel waiting calls; daemon workers may still be blocked on external I/O."""
        with self._lock:
            self._closed = True
            for call in self._calls.values():
                self._finish(call, "cancelled")

    def has_probe(self, target: str) -> bool:
        """Return whether a probe is registered for the given target."""
        key = _native_str(target) if isinstance(target, str) else target
        with self._lock:
            return key in self._probes

    def registered_targets(self) -> tuple[str, ...]:
        """Return all registered probe target names."""
        with self._lock:
            return tuple(self._probes.keys())

    def inflight_counts(self) -> dict[str, Any]:
        """Return an independent snapshot of the active probe budget."""
        with self._lock:
            by_target: dict[str, int] = {}
            for call in self._calls.values():
                by_target[call["target"]] = by_target.get(call["target"], 0) + 1
            return {
                "total": len(self._calls),
                "by_target": by_target,
                "max_inflight": self._max_inflight,
                "max_inflight_per_target": self._max_inflight_per_target,
            }

    def status(self) -> dict[str, Any]:
        now = self._clock()
        with self._lock:
            inflight = self.inflight_counts()
            targets = {target: dict(registered=target in self._probes,
                       inflight=inflight["by_target"].get(target, 0), stats=dict(state["stats"]),
                       circuit_state=state["circuit_state"], consecutive_timeouts=state["consecutive_timeouts"],
                       remaining_sec=max(0.0, state["cooldown_until"] - now),
                       half_open_inflight=state["half_open_inflight"]) for target, state in self._targets.items()}
            return dict(closed=self._closed, inflight=inflight, totals=dict(self._totals), targets=targets,
                        circuits={t: {"state": s["circuit_state"], "remaining_sec": s["remaining_sec"]}
                                  for t, s in targets.items() if s["circuit_state"] != "closed"})

    def _record(self, target: str, status: str) -> None:
        self._totals[status] += 1
        self._target(target)["stats"][status] += 1

    @staticmethod
    def _failure(intent_id: str, target: str, now_iso: str, status: str, **facts: Any) -> StagedBriefing:
        return StagedBriefing(intent_id=intent_id, has_delta=False, delta_summary="", estimated_voi=0.0,
                              raw_facts={"probe_status": status, "target": target, **facts}, staged_at=now_iso)

    def _finish(self, call: dict[str, Any], status: str, result: StagedBriefing | None = None, *, now: float = 0.0) -> None:
        # Every call has exactly one verdict, even when worker completion races cancellation.
        if call["status"] is not None:
            return
        call.update(status=status, result=result)
        target = call["target"]
        self._record(target, status)
        state = self._target(target)
        if state["generation"] == call["generation"] and call["half_open"]:
            state["half_open_inflight"] = False
        if state["generation"] == call["generation"] and status in ("ok", "timeout", "error", "invalid_result"):
            state["consecutive_timeouts"] = state["consecutive_timeouts"] + 1 if status == "timeout" else 0
            if status != "ok" and (call["half_open"] or state["consecutive_timeouts"] >= self._threshold):
                state.update(circuit_state="open", cooldown_until=now + self._cooldown)
            elif state["circuit_state"] == "closed" or call["half_open"]:
                state.update(circuit_state="closed", cooldown_until=0.0)
        if status in ("timeout", "cancelled"):
            call["cancel"].set()
        call["wake"].set()

    def stage(self, intent: TypedIntention, now_iso: str) -> StagedBriefing:
        """Run snapshot, probe, validation and briefing construction within one worker budget."""
        if not isinstance(intent, TypedIntention):
            raise TypeError("intent must be a TypedIntention instance")
        if not isinstance(now_iso, str):
            raise TypeError("now_iso must be a string")
        target = _native_str(intent.pin.target)
        intent_id = _native_str(intent.intent_id)
        staged_at = _native_str(now_iso)
        early_failure: tuple[str, dict[str, Any]] | None = None
        default_ready = False
        now = self._clock()
        with self._lock:
            state = self._target(target)
            if self._closed:
                self._record(target, "closed")
                early_failure = ("closed", {})
            else:
                entry = self._probes.get(target)
                if entry is None:
                    self._record(target, "default_ready")
                    default_ready = True
                else:
                    remaining = (
                        max(0.0, state["cooldown_until"] - now)
                        if state["circuit_state"] == "open"
                        else 0.0
                    )
                    if state["circuit_state"] == "open" and not remaining:
                        state["circuit_state"] = "half_open"
                    if remaining or state["half_open_inflight"]:
                        self._record(target, "circuit_open")
                        early_failure = ("circuit_open", {"remaining_sec": remaining})
                    else:
                        inflight = self.inflight_counts()
                        inflight_target = inflight["by_target"].get(target, 0)
                        if inflight["total"] >= self._max_inflight or inflight_target >= self._max_inflight_per_target:
                            self._record(target, "busy")
                            early_failure = ("busy", {
                                "inflight_total": inflight["total"],
                                "inflight_target": inflight_target,
                                "max_inflight": self._max_inflight,
                                "max_inflight_per_target": self._max_inflight_per_target,
                            })
                        else:
                            probe_fn, custom_timeout, cooperative, generation = entry
                            timeout_sec = self._default_timeout_sec if custom_timeout is None else custom_timeout
                            cancel = threading.Event()
                            call = dict(target=target, generation=generation, cancel=cancel, wake=threading.Event(),
                                        status=None, result=None, half_open=state["circuit_state"] == "half_open")
                            state["half_open_inflight"] = call["half_open"]
                            self._calls[cancel] = call
        if early_failure is not None:
            return self._failure(intent_id, target, staged_at, early_failure[0], **early_failure[1])
        if default_ready:
            return StagedBriefing(
                intent_id=intent_id, has_delta=True, delta_summary=_native_str(intent.title),
                raw_facts={"probe_status": "default_ready", "target": target,
                           "pin_kind": _native_str(intent.pin.kind), "scope": _native_str(intent.scope)},
                estimated_voi=round(0.5 * (float(intent.salience) + float(intent.urgency)), 6), staged_at=staged_at)
        deadline = time.monotonic() + timeout_sec

        def _worker() -> None:
            phase = "snapshot"
            status, result, finished_at = "error", None, now
            try:
                isolated_intent = TypedIntention.from_dict(intent.to_dict())
                with self._lock:
                    if cancel.is_set() or self._closed:
                        status = "cancelled"
                        return
                phase = "probe"
                raw = probe_fn(isolated_intent, cancel) if cooperative else probe_fn(isolated_intent)
                phase = "result"
                result = self._normalize_probe_result(intent_id, float(intent.salience), float(intent.urgency), raw, staged_at)
                status = "ok"
            except BaseException as exc:  # Probe code and error formatting are untrusted.
                status = "invalid_result" if phase == "result" else "error"
                try:
                    error = str.encode(str(exc), "utf-8", errors="replace")[:256].decode("utf-8", errors="ignore")
                except BaseException:
                    error = "probe error"
                result = self._failure(intent_id, target, staged_at, status, phase=phase, reason=error,
                                       error=error, error_type=type(exc).__name__)
            finally:
                try:
                    finished_at = self._clock()
                except BaseException as exc:
                    status = "error"
                    result = self._failure(intent_id, target, staged_at, status,
                                           phase="clock", error_type=type(exc).__name__)
                finally:
                    with self._lock:
                        del self._calls[cancel]
                        self._finish(call, "timeout" if time.monotonic() >= deadline else status, result, now=finished_at)

        try:
            threading.Thread(target=_worker, name="fuzetsu-probe", daemon=True).start()
        except BaseException:
            with self._lock:
                del self._calls[cancel]
                if state["generation"] == generation:
                    state["half_open_inflight"] = False
            raise
        timed_out = not call["wake"].wait(max(0.0, deadline - time.monotonic()))
        timeout_now = now
        if timed_out:
            try:
                timeout_now = self._clock()
            except BaseException:
                timeout_now = now
        with self._lock:
            if timed_out:
                self._finish(call, "timeout", now=timeout_now)
            final_status = call["status"]
            final_result = call["result"]
        if final_status in ("ok", "error", "invalid_result") and final_result is not None:
            return final_result
        return self._failure(
            intent_id, target, staged_at, final_status,
            **({"timeout_sec": timeout_sec} if final_status == "timeout" else {}),
        )

    def _normalize_probe_result(
        self, intent_id: str, salience: float, urgency: float, raw_result: Any, now_iso: str
    ) -> StagedBriefing:
        if not isinstance(raw_result, Mapping):
            raise ValueError("probe result must be a mapping")
        has_delta, summary = raw_result.get("has_delta", False), raw_result.get("summary", "")
        if not isinstance(has_delta, bool):
            raise ValueError("has_delta must be a bool")
        if type(summary) is not str or len(summary) > self._max_fact_bytes or len(summary.encode("utf-8")) > self._max_fact_bytes:
            raise ValueError("summary must be a UTF-8 string within max_fact_bytes")
        facts = raw_result.get("facts", {})
        if not isinstance(facts, Mapping):
            raise ValueError("facts must be a mapping")
        active, items, byte_budget = set(), 0, 0
        max_bytes = self._max_fact_bytes

        def charge_bytes(n: int) -> None:
            nonlocal byte_budget
            byte_budget += n
            if byte_budget > max_bytes:
                raise ValueError("facts exceed max_fact_bytes")

        def charge_str(text: str) -> None:
            if len(text) > max_bytes:
                raise ValueError("facts exceed max_fact_bytes")
            charge_bytes(len(text.encode("utf-8")) + 2)

        def sanitize(value: Any, depth: int) -> Any:
            nonlocal items
            if depth > self._max_fact_depth:
                raise ValueError("facts exceed max_fact_depth")
            t = type(value)
            if t is str:
                charge_str(value)
                return value
            if t in (type(None), bool, int, float):
                if t is float and not math.isfinite(value):
                    raise ValueError("facts floats must be finite")
                charge_bytes(4 if value is None or value is True else (5 if value is False else len(repr(value))))
                return value
            if not isinstance(value, Mapping) and t is not list:
                raise ValueError("facts contain an unsupported type")
            if id(value) in active:
                raise ValueError("facts contain a cycle")
            active.add(id(value))
            charge_bytes(2)
            result = {} if isinstance(value, Mapping) else []
            for idx, (key, child) in enumerate(value.items() if isinstance(value, Mapping) else enumerate(value)):
                items += 1
                if items > self._max_fact_items:
                    raise ValueError("facts exceed max_fact_items")
                if idx > 0:
                    charge_bytes(1)
                if isinstance(result, dict):
                    if type(key) is not str:
                        raise ValueError("facts keys must be strings")
                    charge_str(key)
                    charge_bytes(1)
                    result[key] = sanitize(child, depth + 1)
                else:
                    result.append(sanitize(child, depth + 1))
            active.remove(id(value))
            return result

        facts = sanitize(facts, 0)
        if len(json.dumps(facts, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")) > self._max_fact_bytes:
            raise ValueError("facts exceed max_fact_bytes")
        voi = raw_result.get("voi", round(0.5 * (salience + urgency), 6)) if has_delta else 0.0
        if isinstance(voi, bool) or not isinstance(voi, (int, float)) or not math.isfinite(voi):
            raise ValueError("voi must be a finite number")
        return StagedBriefing(intent_id=intent_id, has_delta=has_delta, delta_summary=summary,
                              raw_facts=facts, estimated_voi=float(voi), staged_at=now_iso)


__all__ = ["FuzetsuSandbox", "ProbeFn"]
