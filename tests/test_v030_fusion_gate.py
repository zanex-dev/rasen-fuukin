"""End-to-end v0.3.0 fusion gate tests for rasen-fuukin."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]
import unittest
from urllib import error as urllib_error
from urllib import request as urllib_request

import rasen_fuukin
from rasen_fuukin import (
    ADMIN_TOKEN_HEADER,
    ENGINE_VERSION,
    REQUEST_ID_HEADER,
    ActionProposalGate,
    FlowPresenceTracker,
    HeadlessTraySink,
    IntentionSealStore,
    RasenEngine,
    RasenLoopbackServer,
    RasenTrayController,
    SecretVault,
    TriggerPin,
    TypedIntention,
    classify_action_command,
    export_safe_bundle,
    import_safe_bundle,
)
from rasen_fuukin.cli import build_parser, main as cli_main


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        rc = cli_main(argv)
    return rc, stdout_buf.getvalue(), stderr_buf.getvalue()


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict | None = None,
) -> tuple[int, dict]:
    raw_bytes = None
    req_headers = dict(headers or {})
    if body is not None:
        raw_bytes = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib_request.Request(url, data=raw_bytes, headers=req_headers, method=method)
    try:
        with urllib_request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib_error.HTTPError as exc:
        payload = json.loads(exc.read().decode("utf-8"))
        return exc.code, payload


class TestV030FusionGate(unittest.TestCase):
    def test_v030_version_and_unified_exports(self) -> None:
        self.assertEqual(rasen_fuukin.__version__, "0.6.0")
        self.assertEqual(ENGINE_VERSION, "0.6.0")
        root = Path(__file__).resolve().parent.parent
        pyproject_raw = (root / "pyproject.toml").read_text(encoding="utf-8")
        if tomllib is not None:
            pyproject = tomllib.loads(pyproject_raw)
            self.assertEqual(pyproject["project"]["version"], "0.6.0")
            self.assertEqual(pyproject["project"]["dependencies"], [])
        else:
            self.assertIn('version = "0.6.0"', pyproject_raw)
            self.assertIn("dependencies = []", pyproject_raw)

        for sym in (
            FlowPresenceTracker,
            SecretVault,
            IntentionSealStore,
            ActionProposalGate,
            RasenLoopbackServer,
            RasenTrayController,
            HeadlessTraySink,
            classify_action_command,
            export_safe_bundle,
            import_safe_bundle,
        ):
            self.assertIsNotNone(sym)

    def test_presence_auto_user_state_and_explicit_compat(self) -> None:
        # 2026-11-28T06:00:00Z -> local_hour 14 at UTC+8 (outside quiet_hours 1..6)
        now_box = [1795845600.0]
        idle_box = [2.0]
        tracker = FlowPresenceTracker(
            idle_window_sec=180.0,
            away_dnd_sec=3600.0,
            deep_flow_streak_sec=120.0,
            flow_max_idle_sec=10.0,
            quiet_hours=(1, 6),
            idle_fn=lambda: idle_box[0],
            clock=lambda: now_box[0],
            tz_offset_hours=8.0,
        )
        # Prime active streak so tracker enters deep_flow after 150s of low idle
        tracker.sample()
        now_box[0] += 150.0

        with tempfile.TemporaryDirectory() as tmp:
            engine = RasenEngine(
                home=Path(tmp),
                presence=tracker,
                disable_plugins=True,
                default_threshold=0.2,
            )
            try:
                engine.register_probe(
                    "ci:main",
                    lambda _intent: {"has_delta": True, "summary": "CI red on main", "estimated_voi": 0.72},
                )
                engine.commit_intention(
                    TypedIntention(
                        intent_id="flow_guard_1",
                        domain="proj",
                        title="Check CI build",
                        scope="ci:main",
                        pin=TriggerPin(kind="time_window", target="ci:main", predicate={"start": "2026-11-28T00:00:00Z"}),
                        salience=0.8,
                        urgency=0.65,
                        status="watching",
                    )
                )

                # In deep_flow, user_state="auto" resolves to deep_flow -> does not break seal
                rep_flow = engine.idle_tick(now_iso="2026-11-28T06:05:00Z", user_state="auto")
                self.assertEqual(rep_flow["user_state"], "deep_flow")
                self.assertEqual(rep_flow["break_seal"], [])

                # Switch physical sensor to idle (240s idle) -> user_state="auto" resolves to idle -> break_seal
                now_box[0] += 300.0
                idle_box[0] = 240.0
                engine.commit_intention(
                    TypedIntention(
                        intent_id="flow_guard_2",
                        domain="proj",
                        title="Check CI build after idle",
                        scope="ci:main",
                        pin=TriggerPin(kind="time_window", target="ci:main", predicate={"start": "2026-11-28T00:00:00Z"}),
                        salience=0.85,
                        urgency=0.75,
                        status="watching",
                    )
                )
                rep_idle = engine.idle_tick(now_iso="2026-11-28T06:10:00Z", user_state="auto")
                self.assertEqual(rep_idle["user_state"], "idle")
                self.assertEqual(len(rep_idle["break_seal"]), 1)
                self.assertEqual(rep_idle["break_seal"][0]["intent"]["intent_id"], "flow_guard_2")

                # Explicit user_state="normal" stays respected (backward compatibility)
                rep_explicit = engine.idle_tick(now_iso="2026-11-28T06:11:00Z", user_state="normal")
                self.assertEqual(rep_explicit["user_state"], "normal")
            finally:
                engine.close()

    def test_hmac_seal_and_sqlite_tamper_blocks_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            engine = RasenEngine(home=home, disable_plugins=True, default_threshold=0.2)
            try:
                engine.register_probe(
                    "probe:tamper",
                    lambda _intent: {"has_delta": True, "summary": "Changed", "estimated_voi": 0.95},
                )
                engine.commit_intention(
                    TypedIntention(
                        intent_id="tamper_target",
                        domain="proj",
                        title="Original benign title",
                        scope="probe:tamper",
                        pin=TriggerPin(kind="time_window", target="probe:tamper", predicate={"start": "2026-11-28T00:00:00Z"}),
                        salience=0.9,
                        urgency=0.9,
                        status="watching",
                    )
                )
                engine.commit_intention(
                    TypedIntention(
                        intent_id="clean_target",
                        domain="proj",
                        title="Untouched intention",
                        scope="probe:tamper",
                        pin=TriggerPin(kind="time_window", target="probe:tamper", predicate={"start": "2026-11-28T00:00:00Z"}),
                        salience=0.9,
                        urgency=0.9,
                        status="watching",
                    )
                )
                ingest_rep = engine.ingest_turn(
                    "明天下午3点提醒我看部署日志",
                    now_iso="2026-11-28T06:00:00Z",
                )
                self.assertGreaterEqual(ingest_rep["compiled_count"], 1)
                self.assertTrue(engine.verify_seals()["ok"])

                # Directly tamper with SQLite row outside engine API
                conn = sqlite3.connect(str(engine.db_path))
                try:
                    conn.execute(
                        "UPDATE intentions SET title = ? WHERE intent_id = ?",
                        ("HIJACKED TITLE", "tamper_target"),
                    )
                    conn.commit()
                finally:
                    conn.close()

                seal_check = engine.verify_seals()
                self.assertFalse(seal_check["ok"])
                self.assertIn("tamper_target", seal_check["tampered_ids"])
                self.assertNotIn("clean_target", seal_check["tampered_ids"])

                tick_rep = engine.idle_tick(now_iso="2026-11-28T06:05:00Z", user_state="idle")
                blocked_ids = [item["intent_id"] for item in tick_rep["tamper_blocked"]]
                self.assertEqual(blocked_ids, ["tamper_target"])

                broken_ids = [item["intent"]["intent_id"] for item in tick_rep["break_seal"]]
                self.assertIn("clean_target", broken_ids)
                self.assertNotIn("tamper_target", broken_ids)

                # Audit ledger recorded tamper_blocked and chain stays valid
                audit_check = engine.verify_audit()
                self.assertTrue(audit_check["ok"])
                conn = sqlite3.connect(str(engine.db_path))
                try:
                    rows = conn.execute(
                        "SELECT action, subject_id FROM security_audit_chain WHERE action = 'tamper_blocked'"
                    ).fetchall()
                finally:
                    conn.close()
                self.assertEqual(rows, [("tamper_blocked", "tamper_target")])
            finally:
                engine.close()

    def test_vault_bundle_approvals_tray_and_loopback_fusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            bundle_path = Path(tmp) / "snapshot.zip"
            restored_db = Path(tmp) / "restored.db"

            feedback_events: list[tuple[str, str]] = []
            engine = RasenEngine(home=home, disable_plugins=True, default_threshold=0.2)
            fb_map = {"accept": "accepted", "dismiss": "dismissed", "ignore": "ignored"}
            tray = RasenTrayController(
                headless=True,
                on_feedback=lambda dom, kind: (
                    feedback_events.append((dom, kind)),
                    engine.record_feedback(dom, fb_map.get(kind, kind)),
                )[1],
            )
            tray.start()
            engine.tray_controller = tray
            try:
                engine.register_probe(
                    "tray:probe",
                    lambda _intent: {"has_delta": True, "summary": "Release ready", "estimated_voi": 0.95},
                )
                engine.commit_intention(
                    TypedIntention(
                        intent_id="tray_break_1",
                        domain="proj",
                        title="Ship v0.3.0",
                        scope="tray:probe",
                        pin=TriggerPin(kind="time_window", target="tray:probe", predicate={"start": "2026-11-28T00:00:00Z"}),
                        salience=0.95,
                        urgency=0.95,
                        status="watching",
                    )
                )

                # Break seal automatically notifies attached tray silently
                tick_rep = engine.idle_tick(now_iso="2026-11-28T06:05:00Z", user_state="idle")
                self.assertEqual(len(tick_rep["break_seal"]), 1)
                self.assertEqual(len(tray.notifications), 1)
                self.assertEqual(tray.notifications[0].intent_id, "tray_break_1")
                self.assertTrue(tray.notifications[0].silent)

                # Tray dismiss menu routes back to engine.record_feedback and raises threshold
                before_thr = engine.gate.get_all_thresholds()["proj"]
                menu_res = tray.trigger_menu_action("dismiss_last")
                self.assertTrue(menu_res["ok"])
                self.assertEqual(feedback_events, [("proj", "dismiss")])
                after_thr = engine.gate.get_all_thresholds()["proj"]
                self.assertGreater(after_thr, before_thr)

                # Action proposal L0 / L1 / L2 via engine
                p0 = engine.propose_action("tray_break_1", "git status", summary="check repo")
                self.assertEqual(p0["tier"], "L0")
                self.assertEqual(p0["status"], "auto_approved")

                p1 = engine.propose_action("tray_break_1", "git push origin main", summary="push release")
                self.assertEqual(p1["tier"], "L1")
                self.assertEqual(p1["status"], "pending")

                p2 = engine.propose_action("tray_break_1", "sudo rm -rf /", summary="forbidden")
                self.assertEqual(p2["tier"], "L2")
                self.assertEqual(p2["status"], "rejected_l2")

                decided = engine.decide_action(p1["proposal_id"], approve=True, actor="tester")
                self.assertEqual(decided["status"], "approved")
                self.assertTrue(decided["changed"])

                # Vault secret + safe bundle export & idempotent import
                engine.vault.set_secret("demo_api_key", "secret_val_123")
                self.assertEqual(engine.vault.get_secret("demo_api_key"), "secret_val_123")
                self.assertIn("demo_api_key", engine.vault.list_keys())

                exp = engine.export_bundle(bundle_path)
                self.assertTrue(bundle_path.is_file())
                self.assertEqual(exp["db_member"], "intentions.sqlite3")

                imp1 = engine.import_bundle(bundle_path, dest_db_path=restored_db)
                self.assertEqual(imp1["status"], "imported")
                imp2 = engine.import_bundle(bundle_path, dest_db_path=restored_db)
                self.assertEqual(imp2["status"], "idempotent_reused")

                # Re-open restored DB with same vault -> seals & audit chain intact
                restored_engine = RasenEngine(
                    home=home,
                    db_path=restored_db,
                    disable_plugins=True,
                )
                try:
                    self.assertTrue(restored_engine.verify_seals()["ok"])
                    self.assertTrue(restored_engine.verify_audit()["ok"])
                finally:
                    restored_engine.close()

                # Loopback server wired to engine
                token = "v030-test-admin-token"
                with engine.create_loopback_server(port=0, admin_token=token) as srv:
                    base = srv.base_url
                    auth = {ADMIN_TOKEN_HEADER: token}

                    code, health = _http_json(f"{base}/v1/health", headers=auth)
                    self.assertEqual(code, 200)
                    self.assertTrue(health["ok"])

                    code, cue_res = _http_json(
                        f"{base}/v1/cue",
                        method="POST",
                        headers={**auth, REQUEST_ID_HEADER: "req-cue-0001"},
                        body={"content": "明天上午10点提醒我检查发布流水线", "origin_trust": "user_verified"},
                    )
                    self.assertEqual(code, 200)
                    self.assertTrue(cue_res["ok"])
                    self.assertGreaterEqual(cue_res["compiled_count"], 1)

                    # Replay with same Request-Id blocked with 409
                    code_replay, _ = _http_json(
                        f"{base}/v1/cue",
                        method="POST",
                        headers={**auth, REQUEST_ID_HEADER: "req-cue-0001"},
                        body={"content": "replay"},
                    )
                    self.assertEqual(code_replay, 409)

                    # Tick endpoint works
                    code_tick, tick_http = _http_json(
                        f"{base}/v1/tick",
                        method="POST",
                        headers={**auth, REQUEST_ID_HEADER: "req-tick-0002"},
                        body={"user_state": "auto", "now_iso": "2026-11-28T06:20:00Z"},
                    )
                    self.assertEqual(code_tick, 200)
                    self.assertTrue(tick_http["ok"])
                    self.assertIn("tamper_blocked", tick_http)

                    # Approvals propose + list + decide over HTTP
                    code_prop, prop_http = _http_json(
                        f"{base}/v1/approvals",
                        method="POST",
                        headers={**auth, REQUEST_ID_HEADER: "req-app-0003"},
                        body={"intent_id": "tray_break_1", "command": "pytest tests/"},
                    )
                    self.assertEqual(code_prop, 201)
                    pid = prop_http["proposal"]["proposal_id"]

                    code_list, list_http = _http_json(f"{base}/v1/approvals?status=pending", headers=auth)
                    self.assertEqual(code_list, 200)
                    self.assertTrue(any(item["proposal_id"] == pid for item in list_http["proposals"]))

                    code_dec, dec_http = _http_json(
                        f"{base}/v1/approvals",
                        method="POST",
                        headers={**auth, REQUEST_ID_HEADER: "req-app-0004"},
                        body={"proposal_id": pid, "approve": False, "actor": "http_reviewer"},
                    )
                    self.assertEqual(code_dec, 200)
                    self.assertEqual(dec_http["proposal"]["status"], "rejected")

                self.assertTrue(engine.verify_audit()["ok"])
                self.assertTrue(engine.verify_seals()["ok"])
            finally:
                tray.stop()
                engine.close()

    def test_v030_cli_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = str(Path(tmp) / "cli_home")
            bundle = str(Path(tmp) / "cli_bundle.zip")
            dest_db = str(Path(tmp) / "cli_restored.db")
            base_flags = ["--home", home, "--disable-plugins", "--json"]

            # 1. presence
            rc, out, err = _run_cli([*base_flags, "presence"])
            self.assertEqual(rc, 0, err)
            pres = json.loads(out)
            self.assertIn(pres["user_state"], ("idle", "normal", "deep_flow", "dnd"))

            # 2. pin + tick --user-state auto + status
            rc, out, err = _run_cli(
                [
                    *base_flags,
                    "pin",
                    "--id",
                    "cli_seal_1",
                    "--domain",
                    "proj",
                    "--title",
                    "CLI sealed intention",
                    "--scope",
                    "clock",
                ]
            )
            self.assertEqual(rc, 0, err)

            rc, out, err = _run_cli([*base_flags, "tick", "--user-state", "auto"])
            self.assertEqual(rc, 0, err)
            tick_data = json.loads(out)
            self.assertIn("tamper_blocked", tick_data)

            rc, out, err = _run_cli([*base_flags, "status"])
            self.assertEqual(rc, 0, err)
            st = json.loads(out)
            self.assertEqual(st["version"], "0.6.0")
            self.assertTrue(st["seals"]["ok"])

            # 3. vault set-secret / get-secret / list-keys / verify-seals / export / import
            rc, out, err = _run_cli([*base_flags, "vault", "set-secret", "token_a", "val_a"])
            self.assertEqual(rc, 0, err)
            rc, out, err = _run_cli([*base_flags, "vault", "get-secret", "token_a"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["value"], "val_a")

            rc, out, err = _run_cli([*base_flags, "vault", "list-keys"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["keys"], ["token_a"])

            rc, out, err = _run_cli([*base_flags, "vault", "verify-seals"])
            self.assertEqual(rc, 0, err)
            self.assertTrue(json.loads(out)["ok"])

            rc, out, err = _run_cli([*base_flags, "vault", "export", bundle])
            self.assertEqual(rc, 0, err)
            self.assertTrue(Path(bundle).is_file())

            rc, out, err = _run_cli([*base_flags, "vault", "import", bundle, "--dest", dest_db])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["status"], "imported")

            # 4. approvals propose / list / approve / reject
            rc, out, err = _run_cli(
                [*base_flags, "approvals", "propose", "--intent-id", "cli_seal_1", "--command", "npm run build"]
            )
            self.assertEqual(rc, 0, err)
            prop1_id = json.loads(out)["proposal"]["proposal_id"]

            rc, out, err = _run_cli([*base_flags, "approvals", "list", "--status", "pending"])
            self.assertEqual(rc, 0, err)
            self.assertTrue(any(p["proposal_id"] == prop1_id for p in json.loads(out)["proposals"]))

            rc, out, err = _run_cli([*base_flags, "approvals", "approve", prop1_id, "--actor", "cli_user"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["proposal"]["status"], "approved")

            rc, out, err = _run_cli(
                [*base_flags, "approvals", "propose", "--intent-id", "cli_seal_1", "--command", "rm temp.txt"]
            )
            self.assertEqual(rc, 0, err)
            prop2_id = json.loads(out)["proposal"]["proposal_id"]

            rc, out, err = _run_cli([*base_flags, "approvals", "reject", prop2_id, "--actor", "cli_user"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["proposal"]["status"], "rejected")

            # 5. serve parser flags and non-loopback rejection
            parser = build_parser()
            parsed = parser.parse_args(["serve", "--port", "0", "--token", "abc", "--tray", "--headless-tray"])
            self.assertEqual(parsed.command, "serve")
            self.assertEqual(parsed.port, 0)
            self.assertEqual(parsed.token, "abc")
            self.assertTrue(parsed.tray)
            self.assertTrue(parsed.headless_tray)

            rc, _out, err = _run_cli([*base_flags, "serve", "--host", "0.0.0.0", "--port", "0"])
            self.assertEqual(rc, 2)
            self.assertIn("127.0.0.1", err)


if __name__ == "__main__":
    unittest.main()
