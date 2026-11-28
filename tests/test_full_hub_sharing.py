"""Tests verifying all 7 SQLite table modules share a single RasenSQLiteHub."""

from __future__ import annotations

import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from rasen_fuukin import (
    IntentionCylinder,
    RasenSQLiteHub,
    StagedBriefing,
    TriggerPin,
    TypedIntention,
    WhisperThought,
)
from rasen_fuukin.fuzetsu.reservoir import ThoughtReservoir
from rasen_fuukin.gate.policy import VoICalibrationGate
from rasen_fuukin.plugins.roi_ledger import RoiLedger
from rasen_fuukin.security.action_gate import ActionProposalGate
from rasen_fuukin.security.audit_chain import AuditChainLedger
from rasen_fuukin.security.vault import IntentionSealStore


def _make_intent(intent_id: str, *, title: str = "Check release notes") -> TypedIntention:
    return TypedIntention(
        intent_id=intent_id,
        domain="proj",
        title=title,
        scope="workspace",
        pin=TriggerPin(
            kind="time_window",
            target="clock",
            predicate={"after": "2026-11-28T00:00:00Z"},
        ),
        tags=("release", "sqlite"),
        salience=0.85,
        urgency=0.85,
        status="watching",
        created_at="2026-11-28T10:00:00Z",
        updated_at="2026-11-28T10:00:00Z",
    )


def _make_thought(thought_id: str, intent_id: str) -> WhisperThought:
    return WhisperThought(
        thought_id=thought_id,
        intent_id=intent_id,
        domain="proj",
        summary="sqlite hub unification release checklist ready",
        staged_payload={"step": thought_id},
        tags=("sqlite", "release"),
        salience=0.9,
        status="pending",
        created_at="2026-11-28T10:01:00Z",
    )


def _make_briefing(intent_id: str) -> StagedBriefing:
    return StagedBriefing(
        intent_id=intent_id,
        has_delta=True,
        delta_summary="New upstream tag published",
        raw_facts={"tag": "v0.5.1"},
        estimated_voi=0.95,
        staged_at="2026-11-28T10:02:00Z",
    )


class TestFullHubSharing(unittest.TestCase):
    def setUp(self) -> None:
        self._master_key = b"k" * 32

    def _bind_all_seven(self, db_target: Path | str, hub: RasenSQLiteHub) -> dict[str, object]:
        return {
            "cylinder": IntentionCylinder(db_target, hub=hub),
            "reservoir": ThoughtReservoir(db_target, hub=hub),
            "voi_gate": VoICalibrationGate(db_target, max_daily_budget=100, hub=hub),
            "audit": AuditChainLedger(db_target, hub=hub),
            "seal_store": IntentionSealStore(db_target, self._master_key, hub=hub),
            "action_gate": ActionProposalGate(db_target, hub=hub),
            "roi": RoiLedger(db_target, hub=hub),
        }

    def test_all_seven_modules_share_single_connection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "shared_hub.db"
            with mock.patch("sqlite3.connect", wraps=sqlite3.connect) as connect_spy:
                hub = RasenSQLiteHub(db_path)
                self.assertEqual(connect_spy.call_count, 1)
                try:
                    mods = self._bind_all_seven(db_path, hub)
                    self.assertEqual(connect_spy.call_count, 1)

                    cylinder: IntentionCylinder = mods["cylinder"]  # type: ignore[assignment]
                    reservoir: ThoughtReservoir = mods["reservoir"]  # type: ignore[assignment]
                    voi_gate: VoICalibrationGate = mods["voi_gate"]  # type: ignore[assignment]
                    audit: AuditChainLedger = mods["audit"]  # type: ignore[assignment]
                    seal_store: IntentionSealStore = mods["seal_store"]  # type: ignore[assignment]
                    action_gate: ActionProposalGate = mods["action_gate"]  # type: ignore[assignment]
                    roi: RoiLedger = mods["roi"]  # type: ignore[assignment]

                    intent = _make_intent("intent-hub-1")
                    cylinder.upsert(intent)
                    self.assertIsNotNone(cylinder.get("intent-hub-1"))

                    thought = _make_thought("th-hub-1", intent.intent_id)
                    reservoir.deposit(thought)
                    peek = reservoir.surface_for_context(
                        "sqlite hub release checklist", consume=False
                    )
                    self.assertEqual(len(peek), 1)
                    surfaced = reservoir.surface_for_context(
                        "sqlite hub release checklist", consume=True
                    )
                    self.assertEqual(len(surfaced), 1)
                    self.assertEqual(reservoir.get("th-hub-1").status, "surfaced")  # type: ignore[union-attr]
                    self.assertEqual(len(reservoir.list_thoughts(status="surfaced")), 1)

                    new_th = voi_gate.record_feedback(
                        "proj", "accepted", now_iso="2026-11-28T10:05:00Z"
                    )
                    self.assertGreater(new_th, 0.0)
                    decision = voi_gate.evaluate(
                        intent,
                        _make_briefing(intent.intent_id),
                        now_iso="2026-11-28T10:06:00Z",
                    )
                    self.assertEqual(decision.outcome, "break_seal")
                    self.assertEqual(len(voi_gate.list_interruptions()), 1)
                    self.assertIn("proj", voi_gate.get_all_thresholds())

                    entry = audit.append(
                        "intent.commit",
                        intent.intent_id,
                        {"source": "hub_test"},
                        now_iso="2026-11-28T10:07:00Z",
                    )
                    self.assertEqual(entry["seq"], 1)
                    self.assertTrue(audit.verify_chain()["ok"])
                    self.assertEqual(len(audit.list_entries()), 1)

                    seal_store.seal(intent, now_iso="2026-11-28T10:08:00Z")
                    self.assertTrue(seal_store.verify(intent))
                    self.assertTrue(seal_store.verify_all([intent])["ok"])

                    prop = action_gate.propose(
                        intent.intent_id,
                        "pytest tests/",
                        summary="Run test suite",
                        now_epoch=1700000000.0,
                    )
                    self.assertEqual(prop["status"], "pending")
                    decided = action_gate.decide(
                        prop["proposal_id"],
                        approve=True,
                        actor="reviewer",
                        now_epoch=1700000010.0,
                    )
                    self.assertEqual(decided["status"], "approved")
                    self.assertIsNotNone(action_gate.get_proposal(prop["proposal_id"]))
                    self.assertEqual(len(action_gate.list_proposals(status=None)), 1)

                    roi.set_pricing(flash_input="0.15")
                    roi.record_event(
                        "picker",
                        prompt_tokens=1000,
                        saved_flagship_tokens=4000,
                        intent_id=intent.intent_id,
                        now_iso="2026-11-28T10:09:00Z",
                    )
                    self.assertEqual(roi.summary()["entries"], 1)
                    self.assertEqual(len(roi.list_entries()), 1)

                    # Still strictly ONE underlying sqlite3.Connection created across all 7 modules!
                    self.assertEqual(connect_spy.call_count, 1)

                    with hub.locked() as conn:
                        tables = {
                            str(row["name"])
                            for row in conn.execute(
                                "SELECT name FROM sqlite_master WHERE type = 'table'"
                            ).fetchall()
                        }
                    expected_tables = {
                        "intentions",
                        "whisper_thoughts",
                        "interruption_log",
                        "domain_thresholds",
                        "security_audit_chain",
                        "intention_seals",
                        "action_approvals",
                        "rasen_roi_entries",
                        "rasen_roi_pricing",
                    }
                    self.assertTrue(expected_tables.issubset(tables))
                finally:
                    hub.checkpoint_and_close()

    def test_module_close_is_noop_for_shared_hub(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "close_noop.db"
            hub = RasenSQLiteHub(db_path)
            try:
                mods = self._bind_all_seven(db_path, hub)
                for module in mods.values():
                    module.close()  # type: ignore[attr-defined]

                self.assertFalse(hub.is_closed)

                # All modules remain fully operational after close() no-op
                mods["audit"].append(  # type: ignore[attr-defined]
                    "post.close.check",
                    "subj-1",
                    {"ok": True},
                    now_iso="2026-11-28T11:00:00Z",
                )
                self.assertTrue(mods["audit"].verify_chain()["ok"])  # type: ignore[attr-defined]

                mods["roi"].record_event(  # type: ignore[attr-defined]
                    "worker",
                    prompt_tokens=100,
                    saved_flagship_tokens=500,
                    now_iso="2026-11-28T11:00:00Z",
                )
                self.assertEqual(mods["roi"].summary()["entries"], 1)  # type: ignore[attr-defined]
            finally:
                hub.checkpoint_and_close()

    def test_in_memory_shared_hub_across_all_seven_modules(self) -> None:
        with mock.patch("sqlite3.connect", wraps=sqlite3.connect) as connect_spy:
            hub = RasenSQLiteHub(":memory:")
            self.assertEqual(connect_spy.call_count, 1)
            try:
                mods = self._bind_all_seven(":memory:", hub)
                self.assertEqual(connect_spy.call_count, 1)

                intent = _make_intent("mem-intent-1")
                mods["cylinder"].upsert(intent)  # type: ignore[attr-defined]
                mods["reservoir"].deposit(_make_thought("mem-th-1", intent.intent_id))  # type: ignore[attr-defined]
                mods["voi_gate"].record_feedback("proj", "accepted")  # type: ignore[attr-defined]
                mods["audit"].append("mem.op", intent.intent_id, {}, now_iso="2026-11-28T12:00:00Z")  # type: ignore[attr-defined]
                mods["seal_store"].seal(intent, now_iso="2026-11-28T12:00:00Z")  # type: ignore[attr-defined]
                mods["action_gate"].propose(intent.intent_id, "git status", now_epoch=1700000100.0)  # type: ignore[attr-defined]
                mods["roi"].record_event("mem", prompt_tokens=10, saved_flagship_tokens=100)  # type: ignore[attr-defined]

                self.assertEqual(connect_spy.call_count, 1)
                self.assertTrue(mods["seal_store"].verify(intent))  # type: ignore[attr-defined]
                self.assertTrue(mods["audit"].verify_chain()["ok"])  # type: ignore[attr-defined]
                self.assertEqual(mods["roi"].summary()["entries"], 1)  # type: ignore[attr-defined]
            finally:
                hub.checkpoint_and_close()

    def test_hub_transaction_atomicity_and_nested_savepoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "atomic.db"
            hub = RasenSQLiteHub(db_path)
            try:
                mods = self._bind_all_seven(db_path, hub)
                intent = _make_intent("atomic-intent-1")

                with self.assertRaises(RuntimeError):
                    with hub.transaction():
                        mods["reservoir"].deposit(_make_thought("atomic-th", intent.intent_id))  # type: ignore[attr-defined]
                        mods["audit"].append("atomic.op", intent.intent_id, {}, now_iso="2026-11-28T12:10:00Z")  # type: ignore[attr-defined]
                        mods["seal_store"].seal(intent, now_iso="2026-11-28T12:10:00Z")  # type: ignore[attr-defined]
                        mods["action_gate"].propose(intent.intent_id, "npm run build", now_epoch=1700000200.0)  # type: ignore[attr-defined]
                        mods["roi"].record_event("atomic", prompt_tokens=50, saved_flagship_tokens=200)  # type: ignore[attr-defined]
                        raise RuntimeError("force rollback")

                self.assertIsNone(mods["reservoir"].get("atomic-th"))  # type: ignore[attr-defined]
                self.assertEqual(len(mods["audit"].list_entries()), 0)  # type: ignore[attr-defined]
                self.assertFalse(mods["seal_store"].verify(intent))  # type: ignore[attr-defined]
                self.assertEqual(len(mods["action_gate"].list_proposals(status=None)), 0)  # type: ignore[attr-defined]
                self.assertEqual(mods["roi"].summary()["entries"], 0)  # type: ignore[attr-defined]
            finally:
                hub.checkpoint_and_close()

    def test_multithreaded_mixed_writes_zero_sqlite_busy(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "concurrent_7mods.db"
            with mock.patch("sqlite3.connect", wraps=sqlite3.connect) as connect_spy:
                hub = RasenSQLiteHub(db_path)
                try:
                    mods = self._bind_all_seven(db_path, hub)
                    cylinder: IntentionCylinder = mods["cylinder"]  # type: ignore[assignment]
                    reservoir: ThoughtReservoir = mods["reservoir"]  # type: ignore[assignment]
                    voi_gate: VoICalibrationGate = mods["voi_gate"]  # type: ignore[assignment]
                    audit: AuditChainLedger = mods["audit"]  # type: ignore[assignment]
                    seal_store: IntentionSealStore = mods["seal_store"]  # type: ignore[assignment]
                    action_gate: ActionProposalGate = mods["action_gate"]  # type: ignore[assignment]
                    roi: RoiLedger = mods["roi"]  # type: ignore[assignment]

                    iterations = 25
                    barrier = threading.Barrier(7)
                    errors: list[tuple[str, BaseException]] = []
                    errors_lock = threading.Lock()
                    sealed_intents: list[TypedIntention] = []

                    def _run_worker(name: str, fn) -> None:
                        try:
                            barrier.wait(timeout=10.0)
                            fn()
                        except BaseException as exc:  # pragma: no cover - asserted empty
                            with errors_lock:
                                errors.append((name, exc))

                    def w_cylinder() -> None:
                        for i in range(iterations):
                            it = _make_intent(f"mt-cyl-{i}", title=f"Cylinder item {i}")
                            cylinder.upsert(it)
                            self.assertIsNotNone(cylinder.get(it.intent_id))

                    def w_reservoir() -> None:
                        for i in range(iterations):
                            th = _make_thought(f"mt-th-{i}", f"mt-cyl-{i}")
                            reservoir.deposit(th)
                            reservoir.list_thoughts(status="pending")

                    def w_voi_gate() -> None:
                        for i in range(iterations):
                            it = _make_intent(f"mt-voi-{i}")
                            br = _make_briefing(it.intent_id)
                            voi_gate.evaluate(
                                it,
                                br,
                                now_iso=f"2026-11-28T13:{i:02d}:00Z",
                            )
                            if i % 5 == 0:
                                voi_gate.record_feedback(
                                    "proj",
                                    "accepted",
                                    now_iso=f"2026-11-28T13:{i:02d}:30Z",
                                )

                    def w_audit() -> None:
                        for i in range(iterations):
                            audit.append(
                                "mt.write",
                                f"subj-{i}",
                                {"idx": i},
                                now_iso=f"2026-11-28T14:{i:02d}:00Z",
                            )
                            if i % 5 == 0:
                                audit.list_entries(limit=10)

                    def w_seal_store() -> None:
                        for i in range(iterations):
                            it = _make_intent(f"mt-seal-{i}")
                            seal_store.seal(it, now_iso=f"2026-11-28T15:{i:02d}:00Z")
                            self.assertTrue(seal_store.verify(it))
                            sealed_intents.append(it)

                    def w_action_gate() -> None:
                        for i in range(iterations):
                            prop = action_gate.propose(
                                f"mt-act-{i}",
                                "pytest tests/test_unit.py",
                                now_epoch=1700001000.0 + i,
                            )
                            action_gate.decide(
                                prop["proposal_id"],
                                approve=(i % 2 == 0),
                                actor="tester",
                                now_epoch=1700001001.0 + i,
                            )
                            action_gate.get_proposal(prop["proposal_id"])

                    def w_roi() -> None:
                        for i in range(iterations):
                            roi.record_event(
                                "mt_worker",
                                prompt_tokens=200 + i,
                                saved_flagship_tokens=1000,
                                intent_id=f"mt-roi-{i}",
                                now_iso=f"2026-11-28T16:{i:02d}:00Z",
                            )
                            if i % 5 == 0:
                                roi.summary()

                    threads = [
                        threading.Thread(target=_run_worker, args=("cylinder", w_cylinder)),
                        threading.Thread(target=_run_worker, args=("reservoir", w_reservoir)),
                        threading.Thread(target=_run_worker, args=("voi_gate", w_voi_gate)),
                        threading.Thread(target=_run_worker, args=("audit", w_audit)),
                        threading.Thread(target=_run_worker, args=("seal_store", w_seal_store)),
                        threading.Thread(target=_run_worker, args=("action_gate", w_action_gate)),
                        threading.Thread(target=_run_worker, args=("roi", w_roi)),
                    ]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join(timeout=30.0)
                        self.assertFalse(t.is_alive(), "worker thread timed out")

                    self.assertEqual(errors, [], f"Concurrent errors encountered: {errors}")
                    self.assertEqual(connect_spy.call_count, 1)

                    # Verify final durable state across all 7 modules
                    self.assertEqual(len(cylinder.list_intentions()), iterations)
                    self.assertEqual(len(reservoir.list_thoughts()), iterations)
                    self.assertEqual(len(voi_gate.list_interruptions(limit=100)), iterations)

                    chain_status = audit.verify_chain()
                    self.assertTrue(chain_status["ok"])
                    self.assertEqual(chain_status["checked"], iterations)

                    seal_report = seal_store.verify_all(sealed_intents)
                    self.assertTrue(seal_report["ok"])
                    self.assertEqual(seal_report["checked"], iterations)

                    self.assertEqual(len(action_gate.list_proposals(status=None)), iterations)
                    self.assertEqual(roi.summary()["entries"], iterations)
                finally:
                    hub.checkpoint_and_close()

    def test_standalone_mode_without_hub_backward_compatible(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            reservoir = ThoughtReservoir(root / "res.db")
            voi_gate = VoICalibrationGate(root / "voi.db")
            audit = AuditChainLedger(root / "audit.db")
            seal_store = IntentionSealStore(root / "seal.db", self._master_key)
            action_gate = ActionProposalGate(root / "act.db")
            roi = RoiLedger(root / "roi.db")

            intent = _make_intent("standalone-1")
            reservoir.deposit(_make_thought("st-th-1", intent.intent_id))
            self.assertIsNotNone(reservoir.get("st-th-1"))

            voi_gate.record_feedback("proj", "dismissed")
            self.assertGreater(voi_gate.get_threshold("proj"), 0.0)

            audit.append("st.op", intent.intent_id, {"k": 1}, now_iso="2026-11-28T17:00:00Z")
            self.assertTrue(audit.verify_chain()["ok"])

            seal_store.seal(intent, now_iso="2026-11-28T17:00:00Z")
            self.assertTrue(seal_store.verify(intent))

            prop = action_gate.propose(intent.intent_id, "git status", now_epoch=1700002000.0)
            self.assertEqual(prop["status"], "auto_approved")

            roi.record_event("standalone", prompt_tokens=100, saved_flagship_tokens=500)
            self.assertEqual(roi.summary()["entries"], 1)

            for mod in (reservoir, voi_gate, audit, seal_store, action_gate, roi):
                mod.close()


if __name__ == "__main__":
    unittest.main()
