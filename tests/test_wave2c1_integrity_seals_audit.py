"""Tampered rows and audit heads must never be authenticated by later writes."""

from contextlib import ExitStack, closing, redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from rasen_fuukin.cli import main
from rasen_fuukin.core.contracts import GateDecision, StagedBriefing, TriggerPin, TypedIntention, WhisperThought
from rasen_fuukin.engine import RasenEngine
from rasen_fuukin.plugins.epoch_vault import _build_jsonl_bytes, create_plugin
from rasen_fuukin.security.audit_chain import AuditChainLedger, compute_anchor_mac
from rasen_fuukin.storage.sqlite_pool import RasenSQLiteHub

TS = "2026-10-01T10:00:00Z"
NOW = "2026-12-01T10:00:00Z"


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.engine = RasenEngine(home=self.root / "engine", load_plugins=False)
        self.addCleanup(self.engine.close)

    def commit(self, iid, status="watching", urgency=1):
        return self.engine.commit_intention(TypedIntention(
            intent_id=iid, domain="proj", title="release checklist", scope="release",
            pin=TriggerPin(kind="event_cue", target="release", predicate={"event": "ready"}),
            status=status, urgency=urgency, created_at=TS, updated_at=TS,
        ))

    def tamper(self, iid):
        self.engine.db_hub.execute("UPDATE intentions SET title = 'tampered' WHERE intent_id = ?", (iid,))

    def test_tick_rechecks_seals_after_staging_for_each_write_outcome(self):
        for mode in ("break", "breaker", "whisper", "cancel"):
            with self.subTest(mode=mode):
                self.commit(mode, urgency=0 if mode == "whisper" else 1)
                def stage(intent, ts):
                    self.tamper(intent.intent_id)
                    return StagedBriefing(intent_id=intent.intent_id, has_delta=True,
                                          delta_summary="release ready", raw_facts={}, estimated_voi=1, staged_at=ts)
                stager = SimpleNamespace(stage=stage)
                self.engine.kernel.register_providers(stager=stager, name="race", default=True, replace=True)
                with patch.object(self.engine.circuit_breaker, "allow_break_seal", return_value=(mode != "breaker", "test")):
                    with ExitStack() as stack:
                        if mode == "cancel":
                            stack.enter_context(patch.object(self.engine.gate, "evaluate", return_value=
                                GateDecision(outcome="self_cancel", net_voi=1, interruption_cost=0,
                                             threshold=0, reason="done")))
                        report = self.engine.idle_tick(now_iso=NOW, events=("ready",))
                self.assertIn(mode, [item["intent_id"] for item in report["tamper_blocked"]])
                self.assertEqual(self.engine.cylinder.get(mode).status, "watching")
                self.assertFalse(self.engine.verify_seals()["ok"])
                self.assertTrue(any(e["action"] == "tampered_intention_blocked" and e["subject_id"] == mode
                                    for e in self.engine.audit_ledger.list_entries()))

    def test_card_sync_preserves_tampered_row_and_seal(self):
        self.engine.card_bridge = SimpleNamespace(list_foresight_cards=lambda **kw: [
            {"card_id": "c", "title": "clean", "foresight_until": "2027-01-01T00:00:00Z"}])
        self.engine.sync_foresight_cards(now_iso=TS)
        self.tamper("foresight:c")
        self.assertEqual(self.engine.sync_foresight_cards(now_iso=NOW), [])
        self.assertEqual(self.engine.cylinder.get("foresight:c").title, "tampered")
        self.assertFalse(self.engine.verify_seals()["ok"])
        self.assertEqual(self.engine.audit_ledger.list_entries()[-1]["detail"]["action"], "sync_foresight_cards")
        self.engine.db_hub.execute("UPDATE intentions SET status = 'enacted' WHERE intent_id = 'foresight:c'")
        self.assertEqual(self.engine.sync_foresight_cards(now_iso=NOW), [])
        self.assertEqual(len(self.engine.audit_ledger.list_entries()), 2)

    def test_epoch_restore_preserves_bad_seals_and_reseals_healthy_rows(self):
        for iid in ("bad", "good"):
            self.commit(iid, status="enacted")
        self.tamper("bad")
        vault = self.engine.epoch_vault
        sealed = vault.seal_epoch(now_iso=NOW)
        self.assertEqual(sealed["unverified_seal_ids"], ["bad"])
        records = [json.loads(line) for line in (Path(sealed["epoch_dir"]) / "intentions.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual([r["seal_verified"] for r in records], [False, True])
        restored = vault.restore_epoch(sealed["epoch_id"])
        self.assertEqual(restored["skipped_reseal_ids"], ["bad"])
        self.assertTrue(self.engine.seals.verify(self.engine.cylinder.get("good")))
        self.assertFalse(self.engine.verify_seals()["ok"])
        self.engine.db_hub.execute("DELETE FROM intentions WHERE intent_id = 'bad'")
        self.assertTrue(self.engine.verify_seals()["ok"])
        resolved = create_plugin()._resolve_vault(db_path=None, vault_dir=str(vault.vault_dir), engine=self.engine)
        self.assertEqual(resolved._verify_seal_fn, self.engine.seals.verify)

    def test_cli_custom_vault_preserves_bad_seals_and_reseals_healthy_rows(self):
        for iid in ("bad", "good"):
            self.commit(iid, status="enacted")
        self.tamper("bad")
        self.engine.close()
        common = ["--home", str(self.engine.home), "--disable-plugins", "--json", "epoch"]
        vault = str(self.root / "custom_vault")
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main([*common, "seal", "--vault-dir", vault, "--now", NOW]), 0)
        sealed = json.loads(output.getvalue())
        self.assertEqual(sealed["unverified_seal_ids"], ["bad"])
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main([*common, "restore", sealed["epoch_id"], "--vault-dir", vault]), 0)
        restored = json.loads(output.getvalue())
        self.assertEqual(restored["skipped_reseal_ids"], ["bad"])
        self.assertEqual(restored["resealed_count"], 1)
        with RasenEngine(home=self.engine.home, load_plugins=False) as engine:
            self.assertEqual(engine.cylinder.get("bad").title, "tampered")
            self.assertFalse(engine.seals.verify(engine.cylinder.get("bad")))
            self.assertTrue(engine.seals.verify(engine.cylinder.get("good")))
            self.assertFalse(engine.verify_seals()["ok"])

    def test_restore_requires_literal_true_and_rejects_missing_or_forged_flags(self):
        for flag in (None, 1, "true"):
            with self.subTest(flag=flag):
                self.commit("legacy", status="enacted")
                def write_records(records):
                    copies = [dict(r) for r in records]
                    for rec in copies:
                        if "intention" in rec:
                            rec.pop("seal_verified")
                            if flag is not None:
                                rec["seal_verified"] = flag
                    return _build_jsonl_bytes(copies)
                with patch("rasen_fuukin.plugins.epoch_vault._build_jsonl_bytes", side_effect=write_records):
                    sealed = self.engine.epoch_vault.seal_epoch(now_iso=NOW)
                restored = self.engine.epoch_vault.restore_epoch(sealed["epoch_id"])
                self.assertEqual(restored["skipped_reseal_ids"], ["legacy"])
                self.assertEqual(restored["resealed_count"], 0)
                self.assertFalse(self.engine.verify_seals()["ok"])

    def test_whisper_scores_outside_transaction_and_consumption_rolls_back(self):
        seen = []
        def matcher(*args):
            seen.append(self.engine.db_hub.connection.in_transaction)
            return 1
        self.engine.close()
        self.engine.kernel.register_providers(matcher=matcher, name="observe", default=True, replace=True)
        self.engine = RasenEngine(home=self.root / "engine", kernel=self.engine.kernel, load_plugins=False)
        self.addCleanup(self.engine.close)
        self.commit("parent", status="staged")
        for iid in ("a", "b"):
            self.engine.reservoir.deposit(WhisperThought(thought_id=iid, intent_id="parent", domain="proj",
                summary="release", staged_payload={}, tags=(), salience=1, created_at=TS))
        with patch.object(self.engine.audit_ledger, "append", side_effect=RuntimeError("rollback")):
            with self.assertRaisesRegex(RuntimeError, "rollback"):
                self.engine.whisper_for_context("release", top_k=2)
        self.assertEqual(len(self.engine.reservoir.list_thoughts(status="pending")), 2)
        self.assertEqual(self.engine.cylinder.get("parent").status, "staged")
        self.assertTrue(self.engine.verify_seals()["ok"])
        self.assertEqual(len(self.engine.whisper_for_context("release", top_k=2)), 2)
        self.assertEqual(self.engine.cylinder.get("parent").status, "enacted")
        self.assertEqual(seen, [False] * 4)
        self.assertTrue(self.engine.verify_audit()["ok"])

    def test_whisper_uses_ranked_alternate_after_concurrent_consumption(self):
        self.commit("parent", status="staged")
        for iid in ("a", "b"):
            self.engine.reservoir.deposit(WhisperThought(thought_id=iid, intent_id="parent", domain="proj",
                summary="release", staged_payload={}, tags=(), salience=1, created_at=TS))
        surface = self.engine.reservoir.surface_for_context
        def race(*args, **kwargs):
            candidates = surface(*args, **kwargs)
            self.engine.reservoir.resolve_thought("a")
            return candidates
        with patch.object(self.engine.reservoir, "surface_for_context", side_effect=race):
            self.assertEqual(self.engine.whisper_for_context("release", top_k=1)[0]["thought_id"], "b")
        self.assertEqual(self.engine.cylinder.get("parent").status, "enacted")
        for invalid in (True, "1", None):
            with self.assertRaises(TypeError):
                self.engine.whisper_for_context("release", top_k=invalid)


class AuditAppendTests(unittest.TestCase):
    def test_invalid_anchor_or_sidecar_is_not_replaced_by_append(self):
        for target in ("db_mac", "db_missing", "sidecar_mac", "sidecar_type"):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "audit.db"
                ledger = AuditChainLedger(db, anchor_key=b"key")
                self.addCleanup(ledger.close)
                ledger.append("one", "id", {}, now_iso=TS)
                sidecar = Path(f"{db}.audit_anchor")
                if target.startswith("db"):
                    with closing(sqlite3.connect(db)) as conn:
                        conn.execute("DELETE FROM security_audit_anchor" if target == "db_missing" else
                                     "UPDATE security_audit_anchor SET mac = 'bad'")
                        conn.commit()
                else:
                    data = json.loads(sidecar.read_text(encoding="utf-8"))
                    data["mac" if target == "sidecar_mac" else "head_seq"] = "bad" if target == "sidecar_mac" else True
                    sidecar.write_text(json.dumps(data), encoding="utf-8")
                before = sidecar.read_bytes()
                with self.assertRaisesRegex(ValueError, "refusing append"):
                    ledger.append("two", "id", {}, now_iso=NOW)
                self.assertEqual(sidecar.read_bytes(), before)
                self.assertEqual(len(ledger.list_entries()), 1)

    def test_deleted_tail_refuses_append_even_if_db_anchor_is_rewound(self):
        for use_hub in (False, True):
            with self.subTest(hub=use_hub), tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                db = Path(tmp) / "audit.db"
                hub = stack.enter_context(RasenSQLiteHub(db)) if use_hub else None
                ledger = AuditChainLedger(db, hub=hub, anchor_key=b"key")
                stack.callback(ledger.close)
                first = ledger.append("first", "id", {}, now_iso=TS)
                ledger.append("second", "id", {}, now_iso=TS)
                sidecar = Path(f"{db}.audit_anchor")
                before = sidecar.read_bytes()
                for rewind in (False, True):
                    with closing(sqlite3.connect(db)) as conn:
                        conn.execute("DELETE FROM security_audit_chain WHERE seq = 2")
                        if rewind:
                            conn.execute("UPDATE security_audit_anchor SET head_seq=1, head_hash=?, mac=?",
                                (first["entry_hash"], compute_anchor_mac(b"key", 1, first["entry_hash"])))
                        conn.commit()
                    with self.assertRaisesRegex(ValueError, "refusing append"):
                        ledger.append("third", "id", {}, now_iso=NOW)
                    self.assertEqual(len(ledger.list_entries()), 1)
                    self.assertEqual(sidecar.read_bytes(), before)
                    self.assertFalse(ledger.verify_chain()["ok"])
                # Even if sidecar is removed after rewinding DB anchor, non-empty chain refuses rebuild.
                sidecar.unlink()
                with self.assertRaisesRegex(ValueError, "refusing append"):
                    ledger.append("fourth", "id", {}, now_iso=NOW)
                self.assertFalse(sidecar.exists())
                self.assertFalse(ledger.verify_chain()["ok"])

    def test_outer_transaction_multiple_appends_and_monotonic_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            db = Path(tmp) / "audit.db"
            hubs = [stack.enter_context(RasenSQLiteHub(db)) for _ in range(2)]
            ledgers = [AuditChainLedger(db, hub=h, anchor_key=b"key") for h in hubs]
            for ledger in ledgers:
                stack.callback(ledger.close)
            with hubs[0].transaction():
                ledgers[0].append("one", "id", {}, now_iso=TS)
                ledgers[0].append("two", "id", {}, now_iso=TS)
            self.assertTrue(ledgers[0].verify_chain()["ok"])
            for seq, ledger in ((5, ledgers[1]), (4, ledgers[0])):
                ledger._write_sidecar_anchor(seq, "hash", compute_anchor_mac(b"key", seq, "hash"))
            self.assertEqual(json.loads(Path(f"{db}.audit_anchor").read_text(encoding="utf-8"))["head_seq"], 5)

    def test_sidecar_transient_lag_recovers_while_tamper_stays_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "audit.db"
            ledger = AuditChainLedger(db, anchor_key=b"key")
            self.addCleanup(ledger.close)
            first = ledger.append("first", "id", {}, now_iso=TS)
            second = ledger.append("second", "id", {}, now_iso=TS)
            stale_anchor = (1, first["entry_hash"], compute_anchor_mac(b"key", 1, first["entry_hash"]))
            current_anchor = (2, second["entry_hash"], compute_anchor_mac(b"key", 2, second["entry_hash"]))

            # Transient PermissionError/lag behind an authenticated DB anchor recovers within retry window.
            orig_read = ledger._read_sidecar_anchor
            sequence = iter([("corrupt", None), ("ok", stale_anchor), ("ok", current_anchor)])

            def _lag_then_real():
                nxt = next(sequence, None)
                return orig_read() if nxt is None else nxt

            with patch("rasen_fuukin.security.audit_chain.time.sleep", return_value=None):
                with patch.object(ledger, "_read_sidecar_anchor", side_effect=_lag_then_real):
                    third = ledger.append("third", "id", {}, now_iso=NOW)
            self.assertEqual(third["seq"], 3)
            self.assertTrue(ledger.verify_chain()["ok"])

            # Persistent stale sidecar (rollback attack) still fails closed after retry budget.
            with patch("rasen_fuukin.security.audit_chain.time.sleep", return_value=None):
                with patch.object(ledger, "_read_sidecar_anchor", return_value=("ok", stale_anchor)) as mocked_read:
                    with self.assertRaisesRegex(ValueError, "refusing append"):
                        ledger.append("fourth", "id", {}, now_iso=NOW)
            self.assertEqual(mocked_read.call_count, 10)
            self.assertEqual(len(ledger.list_entries()), 3)

            # Tampered MAC at current or higher seq breaks immediately without waiting.
            forged = (3, third["entry_hash"], "bad-mac")
            with patch("rasen_fuukin.security.audit_chain.time.sleep", return_value=None) as mocked_sleep:
                with patch.object(ledger, "_read_sidecar_anchor", return_value=("ok", forged)) as mocked_read:
                    with self.assertRaisesRegex(ValueError, "refusing append"):
                        ledger.append("fourth", "id", {}, now_iso=NOW)
            self.assertEqual(mocked_read.call_count, 1)
            mocked_sleep.assert_not_called()
            self.assertEqual(len(ledger.list_entries()), 3)

    def test_epoch_vault_without_explicit_verify_callback_refuses_tamper_laundering(self):
        from rasen_fuukin.plugins.epoch_vault import EpochColdVault

        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=Path(tmp) / "home", load_plugins=False) as engine:
                for iid in ("old_ok", "old_bad"):
                    engine.commit_intention(TypedIntention(
                        intent_id=iid, domain="proj", title="release checklist", scope="release",
                        pin=TriggerPin(kind="event_cue", target="release", predicate={"event": "ready"}),
                        status="enacted", created_at=TS, updated_at=TS,
                    ))
                with engine.db_hub.transaction() as conn:
                    conn.execute("UPDATE intentions SET title = 'forged' WHERE intent_id = 'old_bad'")
                self.assertFalse(engine.verify_seals()["ok"])

                # Anonymous lambda without verify_seal_fn fails closed before evicting hot rows.
                lambda_vault = EpochColdVault(
                    engine.db_path, Path(tmp) / "vault_lambda",
                    seal_fn=lambda item: engine.seals.seal(item),
                )
                with self.assertRaisesRegex(ValueError, "verify_seal_fn is required"):
                    lambda_vault.seal_epoch(older_than_days=1, now_iso=NOW)
                self.assertEqual(len(engine.cylinder.list_intentions()), 2)

                # Bound IntentionSealStore.seal auto-derives verify: healthy reseals, tampered does not.
                bound_vault = EpochColdVault(
                    engine.db_path, Path(tmp) / "vault_bound",
                    seal_fn=engine.seals.seal,
                )
                sealed = bound_vault.seal_epoch(older_than_days=1, now_iso=NOW)
                self.assertEqual(sealed["unverified_seal_ids"], ["old_bad"])
                restored = bound_vault.restore_epoch(sealed["epoch_id"])
                self.assertEqual(restored["resealed_count"], 1)
                self.assertEqual(restored["skipped_reseal_ids"], ["old_bad"])
                self.assertTrue(engine.seals.verify(engine.cylinder.get("old_ok")))
                self.assertFalse(engine.seals.verify(engine.cylinder.get("old_bad")))
                self.assertFalse(engine.verify_seals()["ok"])
