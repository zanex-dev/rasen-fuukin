"""Round-4 T07 tests: pin pre-validation, per-intent isolation, terminal upsert guard, and repeatable cooldown floor."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.cylinder.store import validate_pin
from rasen_fuukin.engine import DEFAULT_REPEATABLE_COOLDOWN_SEC, RasenEngine


def _mk_intent(
    iid: str,
    pred: dict,
    *,
    kind: str = "time_window",
    target: str = "clock",
    not_before: str | None = None,
    expires_at: str | None = None,
    urgency: float = 0.9,
    salience: float = 0.9,
    status: str = "watching",
) -> TypedIntention:
    return TypedIntention(
        intent_id=iid,
        domain="proj",
        title=f"title {iid}",
        scope=f"scope {iid}",
        pin=TriggerPin(
            kind=kind,
            target=target,
            predicate=pred,
            not_before=not_before,
            expires_at=expires_at,
        ),
        urgency=urgency,
        salience=salience,
        status=status,
    )


class Round4PinsTerminalTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_disable = os.environ.get("RASEN_FUUKIN_DISABLE_PLUGINS")
        os.environ["RASEN_FUUKIN_DISABLE_PLUGINS"] = "1"
        self._tmp = tempfile.TemporaryDirectory()
        self.engine = RasenEngine(home=Path(self._tmp.name) / "rasen", load_plugins=False)

    def tearDown(self) -> None:
        self.engine.close()
        self._tmp.cleanup()
        if self._old_disable is None:
            os.environ.pop("RASEN_FUUKIN_DISABLE_PLUGINS", None)
        else:
            os.environ["RASEN_FUUKIN_DISABLE_PLUGINS"] = self._old_disable

    def test_validate_pin_rejects_bad_timestamps_and_modes_and_ops(self) -> None:
        for key in ("at", "start", "after", "due_at", "end", "before"):
            bad = TriggerPin(kind="time_window", target="clock", predicate={key: "tomorrow 9am"})
            with self.assertRaises(ValueError):
                validate_pin(bad)

        with self.assertRaises(ValueError):
            validate_pin(
                TriggerPin(
                    kind="time_window",
                    target="clock",
                    predicate={},
                    not_before="not-a-timestamp",
                )
            )
        with self.assertRaises(ValueError):
            validate_pin(
                TriggerPin(
                    kind="event_cue",
                    target="deploy",
                    predicate={},
                    expires_at="next friday",
                )
            )
        with self.assertRaises(ValueError):
            validate_pin(TriggerPin(kind="event_cue", target="deploy", predicate={"match": "regex"}))
        with self.assertRaises(ValueError):
            validate_pin(TriggerPin(kind="event_cue", target="deploy", predicate={"mode": "glob"}))
        with self.assertRaises(ValueError):
            validate_pin(TriggerPin(kind="event_cue", target="deploy", predicate={"all_of": "single"}))
        with self.assertRaises(ValueError):
            validate_pin(TriggerPin(kind="state_delta", target="cpu", predicate={"op": "bogus", "value": 90}))

        # Valid whitelisted pins pass.
        validate_pin(
            TriggerPin(
                kind="time_window",
                target="clock",
                predicate={"start": "2026-01-01T00:00:00Z", "end": "2026-12-31T23:59:59Z"},
                not_before="2025-12-01T00:00:00Z",
                expires_at="2027-01-01T00:00:00Z",
            )
        )
        for mode in ("exact", "prefix", "contains", "substring", "EXACT"):
            validate_pin(TriggerPin(kind="event_cue", target="deploy", predicate={"match": mode}))
        for op in ("equals", "eq", "not_equals", "ne", "gt", "gte", "lt", "lte", "contains", "changed"):
            validate_pin(TriggerPin(kind="state_delta", target="metric", predicate={"op": op, "value": 1}))

    def test_commit_intention_rejects_invalid_pin_without_persisting(self) -> None:
        with self.assertRaises(ValueError):
            self.engine.commit_intention(_mk_intent("bad_time", {"at": "tomorrow 9am"}))
        self.assertIsNone(self.engine.cylinder.get("bad_time"))

        with self.assertRaises(ValueError):
            self.engine.commit_intention(
                _mk_intent("bad_mode", {"match": "regex"}, kind="event_cue", target="deploy")
            )
        self.assertIsNone(self.engine.cylinder.get("bad_mode"))

        with self.assertRaises(ValueError):
            self.engine.commit_intention(
                _mk_intent("bad_op", {"op": "regex_match", "value": "x"}, kind="state_delta", target="k")
            )
        self.assertIsNone(self.engine.cylinder.get("bad_op"))

    def test_evaluate_due_pins_isolates_existing_poison_rows_and_audits(self) -> None:
        self.engine.commit_intention(_mk_intent("good_1", {"at": "2026-01-01T00:00:00Z"}))
        # Simulate pre-existing legacy bad rows directly in storage.
        bad_time = _mk_intent("bad_legacy_time", {"at": "tomorrow 9am"})
        bad_mode = _mk_intent("bad_legacy_mode", {"match": "regex"}, kind="event_cue", target="deploy")
        bad_exp = _mk_intent(
            "bad_legacy_exp",
            {"at": "2026-01-01T00:00:00Z"},
            expires_at="never-ever",
        )
        for item in (bad_time, bad_mode, bad_exp):
            stored = self.engine.cylinder.upsert(item)
            self.engine.seals.seal(stored, now_iso="2026-01-01T00:00:00Z")

        rep = self.engine.idle_tick(now_iso="2026-06-01T00:00:00Z", events=("deploy",))
        surfaced_ids = [
            x["intent"]["intent_id"] for x in rep["break_seal"] + rep["whisper_pool"]
        ]
        self.assertIn("good_1", surfaced_ids)

        for bad_id in ("bad_legacy_time", "bad_legacy_mode", "bad_legacy_exp"):
            row = self.engine.cylinder.get(bad_id)
            self.assertIsNotNone(row)
            assert row is not None
            self.assertEqual(row.status, "self_cancelled")
            transitions = self.engine.cylinder.get_transitions(bad_id)
            self.assertEqual(transitions[-1]["reason"], "invalid_pin")
            self.assertTrue(self.engine.seals.verify(row))

        audit = self.engine.verify_audit()
        self.assertTrue(audit["ok"])

        with self.engine.db_hub.transaction() as conn:
            isolated_rows = conn.execute(
                "SELECT subject_id FROM security_audit_chain WHERE action = 'pin_invalid_isolated'"
            ).fetchall()
        isolated_ids = {r["subject_id"] for r in isolated_rows}
        self.assertEqual(isolated_ids, {"bad_legacy_time", "bad_legacy_mode", "bad_legacy_exp"})

    def test_terminal_upsert_and_commit_guard_without_resealing(self) -> None:
        self.engine.commit_intention(_mk_intent("z1", {"at": "2026-01-01T00:00:00Z"}))
        self.engine.resolve_intention("z1", status="enacted", evidence_note="done it")

        with self.engine.db_hub.transaction() as conn:
            seal_before = conn.execute(
                "SELECT * FROM intention_seals WHERE intent_id = ?",
                ("z1",),
            ).fetchone()
        transitions_before = self.engine.cylinder.get_transitions("z1")

        # Direct store upsert must not resurrect terminal intention.
        direct_res = self.engine.cylinder.upsert(
            _mk_intent("z1", {"at": "2026-01-02T00:00:00Z"}, status="watching")
        )
        self.assertEqual(direct_res.status, "enacted")

        # Engine commit_intention must return existing terminal record, not reseal, and audit.
        res = self.engine.commit_intention(
            _mk_intent("z1", {"at": "2026-01-02T00:00:00Z"}, status="watching")
        )
        self.assertEqual(res.status, "enacted")
        self.assertEqual(self.engine.cylinder.get("z1").status, "enacted")
        self.assertEqual(len(self.engine.cylinder.get_transitions("z1")), len(transitions_before))

        with self.engine.db_hub.transaction() as conn:
            seal_after = conn.execute(
                "SELECT * FROM intention_seals WHERE intent_id = ?",
                ("z1",),
            ).fetchone()
            audit_row = conn.execute(
                "SELECT detail_json FROM security_audit_chain "
                "WHERE action = 'commit_intention_skipped_terminal' AND subject_id = ? "
                "ORDER BY seq DESC LIMIT 1",
                ("z1",),
            ).fetchone()
        self.assertEqual(dict(seal_before), dict(seal_after))
        self.assertIsNotNone(audit_row)
        self.assertIn('"committed":false', audit_row["detail_json"].replace(" ", ""))
        self.assertIn('"reason":"terminal"', audit_row["detail_json"].replace(" ", ""))

        # Explicit allow_reopen=True reopens cleanly.
        reopened = self.engine.commit_intention(
            _mk_intent("z1", {"at": "2026-01-02T00:00:00Z"}, status="watching"),
            allow_reopen=True,
        )
        self.assertEqual(reopened.status, "watching")

    def test_reingest_same_turn_does_not_resurrect_enacted_intention(self) -> None:
        text = "Remind me to rotate the staging API token tomorrow at 9am"
        now = "2026-12-01T08:00:00Z"
        r1 = self.engine.ingest_turn(text, now_iso=now, origin_trust="user_verified")
        ids = r1["compiled_ids"]
        self.assertTrue(ids)
        for iid in ids:
            self.engine.resolve_intention(
                iid,
                status="enacted",
                evidence_note="rotated",
                now_iso="2026-12-02T10:00:00Z",
            )
            self.assertEqual(self.engine.cylinder.get(iid).status, "enacted")

        self.engine.ingest_turn(text, now_iso=now, origin_trust="user_verified")
        for iid in ids:
            self.assertEqual(self.engine.cylinder.get(iid).status, "enacted")

    def test_repeatable_cooldown_floor_prevents_per_tick_refire(self) -> None:
        self.assertEqual(DEFAULT_REPEATABLE_COOLDOWN_SEC, 3600)
        self.engine.commit_intention(
            _mk_intent("rep1", {"at": "2026-01-01T00:00:00Z", "repeatable": True})
        )
        self.engine.commit_intention(
            _mk_intent(
                "rep_zero",
                {"at": "2026-01-01T00:00:00Z", "repeatable": True, "cooldown_sec": 0},
            )
        )
        for minute in range(6):
            self.engine.idle_tick(now_iso=f"2026-06-01T00:{minute:02d}:00Z")

        self.assertEqual(self.engine.cylinder.get_fire_stats("rep1")["fire_count"], 1)
        self.assertEqual(self.engine.cylinder.get_fire_stats("rep_zero")["fire_count"], 1)
        self.assertLessEqual(self.engine.gate.used_budget("2026-06-01T00:06:00Z"), 2)

        # After 3600s, repeatable intention re-arms and fires again.
        self.engine.idle_tick(now_iso="2026-06-01T01:00:00Z")
        self.assertEqual(self.engine.cylinder.get_fire_stats("rep1")["fire_count"], 2)
        reasons = [tr["reason"] for tr in self.engine.cylinder.get_transitions("rep1")]
        self.assertIn("repeatable_staged_rearmed", reasons)

    def test_repeatable_explicit_positive_cooldown_is_respected(self) -> None:
        self.engine.commit_intention(
            _mk_intent(
                "rep_120",
                {"at": "2026-01-01T00:00:00Z", "repeatable": True, "cooldown_sec": 120},
            )
        )
        self.engine.idle_tick(now_iso="2026-06-01T00:00:00Z")
        self.assertEqual(self.engine.cylinder.get_fire_stats("rep_120")["fire_count"], 1)

        # 60s < 120s -> must not rearm.
        self.engine.idle_tick(now_iso="2026-06-01T00:01:00Z")
        self.assertEqual(self.engine.cylinder.get_fire_stats("rep_120")["fire_count"], 1)

        # 120s >= 120s -> rearms and fires.
        self.engine.idle_tick(now_iso="2026-06-01T00:02:00Z")
        self.assertEqual(self.engine.cylinder.get_fire_stats("rep_120")["fire_count"], 2)


if __name__ == "__main__":
    unittest.main()
