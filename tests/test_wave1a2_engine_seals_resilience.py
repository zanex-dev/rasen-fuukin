"""State changes preserve tamper evidence; bad rows and failed starts stay isolated."""

from contextlib import ExitStack
import gc
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import warnings

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention, WhisperThought
from rasen_fuukin.engine import RasenEngine


TS = "2026-12-01T10:00:00Z"
LATER = "2026-12-01T12:00:00Z"


class EngineSealsResilienceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.engine = RasenEngine(home=self.home, load_plugins=False)
        self.addCleanup(self.engine.close)

    def commit(self, iid, *, staged=False, repeatable=False, cancel_cues=("release done",)):
        return self.engine.commit_intention(TypedIntention(
            intent_id=iid, domain="proj", title="release checklist", scope="release",
            pin=TriggerPin(kind="event_cue", target="release", predicate={
                "event": "ready", "repeatable": repeatable, "cooldown_sec": 1,
            }),
            cancel_cues=cancel_cues, status="staged" if staged else "watching",
            created_at=TS, updated_at=TS,
        ))

    def tamper(self, iid):
        self.engine.db_hub.execute("UPDATE intentions SET title = 'tampered' WHERE intent_id = ?", (iid,))
        self.assertFalse(self.engine.verify_seals()["ok"])
        return tuple(self.engine.db_hub.fetchone("SELECT * FROM intention_seals WHERE intent_id = ?", (iid,)))

    def assert_invalid_seal_preserved(self, iid, seal):
        self.assertFalse(self.engine.verify_seals()["ok"])
        self.assertEqual(tuple(self.engine.db_hub.fetchone("SELECT * FROM intention_seals WHERE intent_id = ?", (iid,))), seal)

    def test_automatic_paths_block_tampered_staged_parents(self):
        self.commit("healthy", staged=True, repeatable=True)
        self.commit("missing", staged=True, repeatable=True)
        self.engine.db_hub.execute("DELETE FROM intention_seals WHERE intent_id = 'missing'")
        for method in ("rearm", "accepted", "context"):
            with self.subTest(method=method):
                self.commit(method, staged=True, repeatable=method != "accepted")
                seal = self.tamper(method)
                if method == "rearm":
                    self.assertEqual([i.intent_id for i in self.engine.rearm_repeatable_staged(LATER)], ["healthy"])
                else:
                    self.engine.reservoir.deposit(WhisperThought(
                        thought_id=method, intent_id=method, domain="proj", summary="release checklist",
                        staged_payload={}, tags=(), salience=0.5, created_at=TS,
                    ))
                    if method == "accepted":
                        self.assertIsNotNone(self.engine.act_on_whisper(method, "accepted"))
                    else:
                        self.assertEqual(len(self.engine.whisper_for_context("release checklist", consume=True)), 1)
                self.assertEqual(self.engine.cylinder.get(method).status, "staged")
                self.assert_invalid_seal_preserved(method, seal)
                entry = next(e for e in self.engine.audit_ledger.list_entries() if
                             e["action"] == "tampered_intention_blocked" and e["subject_id"] == method)
                action = "repeatable_rearm" if method == "rearm" else "finish_surfaced_intention"
                self.assertEqual(entry["detail"], {"domain": "proj", "status": "staged", "action": action})
        self.assertEqual(self.engine.cylinder.get("missing").status, "staged")
        self.assertIsNone(self.engine.db_hub.fetchone("SELECT * FROM intention_seals WHERE intent_id = 'missing'"))
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_manual_and_both_ingest_cancellations_preserve_invalid_seals(self):
        for method in ("resolve", "cue", "semantic"):
            with self.subTest(method=method):
                self.commit(method)
                seal = self.tamper(method)
                if method == "resolve":
                    self.engine.resolve_intention(method, evidence_note="done", now_iso=LATER)
                    self.assertTrue(self.engine.audit_ledger.list_entries()[-1]["detail"]["seal_preserved_invalid"])
                elif method == "cue":
                    self.commit("healthy")
                    report = self.engine.ingest_turn("RELEASE DONE", auto_compile=False, now_iso=LATER)
                    self.assertEqual(set(report["cancelled_ids"]), {method, "healthy"})
                    self.assertTrue(self.engine.seals.verify(self.engine.cylinder.get("healthy")))
                else:
                    with mock.patch.object(self.engine.picker, "compile_turn", return_value=mock.Mock(
                        mode="runner", skipped_banter=False, resolved_ids=(method,), extracted=(),
                    )):
                        self.assertEqual(self.engine.ingest_turn("finished", now_iso=LATER)["cancelled_ids"], [method])
                self.assertEqual(self.engine.cylinder.get(method).status, "enacted" if method == "resolve" else "self_cancelled")
                self.assert_invalid_seal_preserved(method, seal)

    def test_failed_construction_closes_owned_connections_only(self):
        external = {name: getattr(self.engine, name) for name in ("audit_ledger", "seals", "action_gate", "roi")}
        bridge = mock.Mock()
        (self.home / "broken.json").write_text("{bad", encoding="utf-8")
        with ExitStack() as stack:
            closes = [stack.enter_context(mock.patch.object(obj, "close")) for obj in external.values()]
            for params in ({"max_daily_budget": -1}, {"max_daily_budget": True},
                           {"default_threshold": float("nan")}, {"default_threshold": "bad"},
                           {"vault_path": self.home / "broken.json"}, {"error": KeyboardInterrupt("warmup")},
                           {"error": RuntimeError("warmup"), "owned": True}):
                with self.subTest(params=params), warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always", ResourceWarning)
                    error = params.pop("error", None)
                    components = {} if params.pop("owned", False) else external
                    with mock.patch.object(RasenEngine, "_warmup_matcher_graph", side_effect=error), self.assertRaises(
                        type(error) if error is not None else (ValueError, TypeError),
                    ) as raised:
                        RasenEngine(home=self.home / "failed", db_path=":memory:", load_plugins=False,
                                    card_bridge=bridge, **components, **params)
                    if error is not None:
                        self.assertIs(raised.exception, error)
                    gc.collect()
                    self.assertEqual([str(w.message) for w in caught if issubclass(w.category, ResourceWarning)], [])
            for close in closes:
                close.assert_not_called()
            bridge.close.assert_not_called()
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_invalid_json_types_and_enum_case_are_skipped_with_warnings(self):
        bad_fields = (("pin_predicate_json", "null"), ("pin_kind", "EVENT_CUE"),
                      ("cancel_cues_json", "null"), ("tags_json", "[42]"))
        self.commit("healthy")
        for field, value in bad_fields:
            self.commit(field)
            self.engine.db_hub.execute(f"UPDATE intentions SET {field} = ? WHERE intent_id = ?", (value, field))
        with self.assertRaises((ValueError, TypeError)):
            self.engine.cylinder.list_intentions()
        with self.assertLogs("rasen_fuukin.cylinder.store", level="WARNING") as logs:
            self.assertEqual([i.intent_id for i in self.engine.cylinder.list_intentions(
                status="watching", domain="proj", skip_corrupted=True,
            )], ["healthy"])
            self.assertEqual(self.engine.ingest_turn("release done", auto_compile=False)["cancelled_ids"], ["healthy"])
            self.assertEqual(self.engine.idle_tick(now_iso=LATER)["due_count"], 0)
        for field, _ in bad_fields:
            self.assertTrue(any(field in line for line in logs.output))
        self.assertEqual(len([e for e in self.engine.audit_ledger.list_entries() if e["action"] == "pin_invalid_isolated"]), 4)

    def test_corrupted_rows_survive_reopen_ingest_and_tick_with_one_isolation_audit(self):
        for iid in ("broken", "cancel"):
            self.commit(iid)
        self.commit("healthy", cancel_cues=())
        self.engine.db_hub.execute("UPDATE intentions SET pin_predicate_json = '{bad' WHERE intent_id = 'broken'")
        original_seal = tuple(self.engine.db_hub.fetchone("SELECT * FROM intention_seals WHERE intent_id = 'broken'"))
        self.engine.close()
        self.engine = RasenEngine(home=self.home, load_plugins=False)
        self.addCleanup(self.engine.close)
        with self.assertRaises(ValueError):
            self.engine.cylinder.list_intentions()
        self.assertEqual({i.intent_id for i in self.engine.cylinder.list_intentions(skip_corrupted=True)}, {"healthy", "cancel"})
        self.assertEqual(self.engine.ingest_turn("hello", now_iso=TS)["cancelled_count"], 0)
        self.assertEqual(self.engine.ingest_turn("release done", auto_compile=False, now_iso=TS)["cancelled_ids"], ["cancel"])
        self.assertEqual(self.engine.idle_tick(now_iso=LATER, events=("ready",))["due_count"], 1)
        self.engine.idle_tick(now_iso=LATER)
        row = self.engine.db_hub.fetchone("SELECT status, pin_predicate_json FROM intentions WHERE intent_id = 'broken'")
        self.assertEqual(tuple(row), ("self_cancelled", "{bad"))
        self.assertEqual(tuple(self.engine.db_hub.fetchone("SELECT * FROM intention_seals WHERE intent_id = 'broken'")), original_seal)
        self.assertEqual(self.engine.cylinder.get_transitions("broken")[-1]["reason"], "invalid_pin")
        entries = [e for e in self.engine.audit_ledger.list_entries() if e["action"] == "pin_invalid_isolated"]
        self.assertEqual([e["subject_id"] for e in entries], ["broken"])
        self.assertEqual(entries[0]["detail"]["detail"]["error_type"], "JSONDecodeError")
        with self.assertRaises(ValueError):
            self.engine.verify_seals()
        self.assertTrue(self.engine.verify_audit()["ok"])
