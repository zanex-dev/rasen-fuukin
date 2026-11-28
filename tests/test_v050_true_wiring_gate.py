"""v0.5.0 True Wiring & Hardening Gate: Vault->Picker, Auto ROI, Staged Lifecycle, Shared SQLite Hub, 8 Plugins & CLI."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]
import unittest

import rasen_fuukin
from rasen_fuukin import (
    BUILTIN_PLUGIN_FACTORIES,
    CURRENT_SCHEMA_VERSION,
    ENGINE_VERSION,
    CallableCompilerRunner,
    HttpOpenAICompatRunner,
    RasenEngine,
    RasenKernel,
    RasenSQLiteHub,
    TriggerPin,
    TypedIntention,
    WhisperThought,
    get_schema_version,
    register_builtin_plugins,
)
from rasen_fuukin.bridges.mcp_stdio import SERVER_VERSION
from rasen_fuukin.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_8_PLUGINS = {
    "builtin_probes",
    "pm_bench",
    "companion",
    "roi_ledger",
    "epoch_vault",
    "thermal_radar",
    "hybrid_matcher",
    "bootstrap_importer",
}


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        code = cli_main(argv)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class _RecordingCardBridge:
    def __init__(self, recall_results: list[dict] | None = None) -> None:
        self.resolved_events: list[tuple[dict, str | None]] = []
        self._recall_results = list(recall_results or [])

    def list_foresight_cards(self, *, now_iso: str | None = None):
        return []

    def recall_cards(self, query: str, *, domain: str | None = None, top_k: int = 5):
        return list(self._recall_results)

    def record_intention_resolved(self, intent, *, now_iso: str | None = None) -> bool:
        self.resolved_events.append((dict(intent), now_iso))
        return True


class TestV050TrueWiringGate(unittest.TestCase):
    def test_v050_version_8_plugins_dual_mode_and_banner_assets(self) -> None:
        self.assertEqual(rasen_fuukin.__version__, "0.6.0")
        self.assertEqual(ENGINE_VERSION, "0.6.0")
        self.assertEqual(SERVER_VERSION, "0.6.0")

        pyproject_raw = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        if tomllib is not None:
            pyproject = tomllib.loads(pyproject_raw)
            project = pyproject["project"]
            self.assertEqual(project["version"], "0.6.0")
            self.assertEqual(project["dependencies"], [])
            self.assertEqual(
                set(project["entry-points"]["rasen_fuukin.plugins"].keys()),
                EXPECTED_8_PLUGINS,
            )
        else:
            self.assertIn('version = "0.6.0"', pyproject_raw)
            self.assertIn("dependencies = []", pyproject_raw)
        self.assertEqual(set(BUILTIN_PLUGIN_FACTORIES.keys()), EXPECTED_8_PLUGINS)

        # Clean-room public launch check: no embedded bitmap data URIs outside _versions and no broken banner.svg link
        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("banner.svg", readme_text)
        self.assertFalse((REPO_ROOT / "assets" / "banner.svg").exists())
        data_uri_marker = "data:" + "image/"
        scan_exts = {".py", ".md", ".toml", ".yml", ".yaml", ".svg", ".json"}
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in scan_exts:
                continue
            rel_parts = path.relative_to(REPO_ROOT).parts
            if any(p in {"_versions", ".git", "__pycache__"} or p.endswith(".egg-info") for p in rel_parts):
                continue
            self.assertNotIn(data_uri_marker, path.read_text(encoding="utf-8", errors="ignore"), str(path))

        with tempfile.TemporaryDirectory() as tmp:
            bare_kernel = RasenKernel(home=tmp, disable_plugins=True)
            self.assertEqual(register_builtin_plugins(bare_kernel), [])
            self.assertEqual(bare_kernel.status()["loaded_plugins"], [])

            full_kernel = RasenKernel(home=tmp, disable_plugins=False)
            records = register_builtin_plugins(full_kernel)
            self.assertEqual(len(records), 8)
            self.assertEqual({r.name for r in records}, EXPECTED_8_PLUGINS)
            self.assertTrue(all(r.status == "loaded" for r in records))

    def test_vault_to_picker_auto_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home_dir = Path(tmp) / "home"
            with RasenEngine(home=home_dir) as setup_eng:
                setup_eng.vault.set_secret(
                    "flash_endpoint",
                    "http://127.0.0.1:8123/v1/chat/completions",
                )
                setup_eng.vault.set_secret("flash_api_key", "sk-test-vault-wired")
                setup_eng.vault.set_secret("flash_model", "gemini-flash-local")

            with RasenEngine(home=home_dir) as wired_eng:
                self.assertTrue(wired_eng._picker_auto_wired)
                self.assertIsInstance(wired_eng.picker.runner, HttpOpenAICompatRunner)
                runner = wired_eng.picker.runner
                assert isinstance(runner, HttpOpenAICompatRunner)
                self.assertEqual(
                    runner.endpoint_url,
                    "http://127.0.0.1:8123/v1/chat/completions",
                )
                self.assertEqual(runner._api_key, "sk-test-vault-wired")
                self.assertEqual(runner.model, "gemini-flash-local")
                self.assertTrue(wired_eng.status()["picker_auto_wired"])

    def test_vault_config_overrides_external_compiler_runner_plugin(self) -> None:
        plugin_runner = CallableCompilerRunner(lambda _sys, _user: '{"extracted": []}')

        with tempfile.TemporaryDirectory() as tmp:
            home_with_vault = Path(tmp) / "home_vault"
            with RasenEngine(home=home_with_vault) as setup_eng:
                setup_eng.vault.set_secret(
                    "flash_endpoint",
                    "http://127.0.0.1:8124/v1/chat/completions",
                )
                setup_eng.vault.set_secret("flash_api_key", "sk-vault-priority")
                setup_eng.vault.set_secret("flash_model", "vault-flash-model")

            kernel_with_vault = RasenKernel(home=home_with_vault)
            kernel_with_vault.register_providers(
                compiler_runner=plugin_runner,
                plugin_name="external_compiler_plugin",
                default=True,
            )
            with RasenEngine(
                home=home_with_vault,
                kernel=kernel_with_vault,
                load_plugins=False,
            ) as wired_eng:
                self.assertTrue(wired_eng._picker_auto_wired)
                self.assertIsInstance(wired_eng.picker.runner, HttpOpenAICompatRunner)
                self.assertIsNot(wired_eng.picker.runner, plugin_runner)
                runner = wired_eng.picker.runner
                assert isinstance(runner, HttpOpenAICompatRunner)
                self.assertEqual(
                    runner.endpoint_url,
                    "http://127.0.0.1:8124/v1/chat/completions",
                )
                self.assertEqual(runner._api_key, "sk-vault-priority")
                self.assertEqual(runner.model, "vault-flash-model")

            home_no_vault = Path(tmp) / "home_no_vault"
            kernel_fallback = RasenKernel(home=home_no_vault)
            kernel_fallback.register_providers(
                compiler_runner=plugin_runner,
                plugin_name="external_compiler_plugin",
                default=True,
            )
            with RasenEngine(
                home=home_no_vault,
                kernel=kernel_fallback,
                load_plugins=False,
            ) as fallback_eng:
                self.assertTrue(fallback_eng._picker_auto_wired)
                self.assertIs(fallback_eng.picker.runner, plugin_runner)

    def test_roi_auto_accounting_ingest_runner_and_idle_tick(self) -> None:
        def _fake_llm(_sys: str, _user: str) -> str:
            return json.dumps(
                {
                    "extracted": [
                        {
                            "domain": "proj",
                            "title": "Verify deployment manifest",
                            "scope": "repo:deploy",
                            "pin": {
                                "kind": "time_window",
                                "target": "clock",
                                "predicate": {"start": "2026-11-29T10:00:00Z"},
                                "not_before": "2026-11-29T10:00:00Z",
                                "expires_at": None,
                            },
                            "cancel_cues": [],
                            "salience": 0.9,
                            "urgency": 0.9,
                            "tags": ["deploy", "release"],
                        }
                    ],
                    "resolved_ids": [],
                }
            )

        with tempfile.TemporaryDirectory() as tmp:
            mgr_bridge = _RecordingCardBridge(
                recall_results=[
                    {
                        "card_id": "card_done_1",
                        "summary": "already_done on main",
                        "status": "active",
                    }
                ]
            )
            with RasenEngine(
                home=tmp,
                card_bridge=mgr_bridge,
                compiler_runner=CallableCompilerRunner(_fake_llm),
                max_daily_budget=1,
            ) as engine:
                ingest_res = engine.ingest_turn(
                    "明天记得核对一下部署清单并在上线前跑一次检查",
                    now_iso="2026-11-28T09:00:00Z",
                )
                self.assertEqual(ingest_res["compiler_mode"], "runner")
                self.assertEqual(ingest_res["compiled_count"], 1)

                roi_after_ingest = engine.roi.summary()
                self.assertEqual(roi_after_ingest["entries"], 1)
                self.assertGreater(roi_after_ingest["flash_cost_nano"], 0)

                # Add 3 intentions that produce break_seal, whisper_pool, and self_cancel
                engine.register_probe(
                    "probe:break",
                    lambda _intent: {"has_delta": True, "summary": "CI passed", "estimated_voi": 0.98},
                )
                engine.register_probe(
                    "probe:whisper",
                    lambda _intent: {"has_delta": True, "summary": "Docs updated", "estimated_voi": 0.42},
                )
                engine.register_probe(
                    "probe:cancel",
                    lambda _intent: {"has_delta": True, "summary": "already_done on main", "estimated_voi": 0.5},
                )

                engine.commit_intention(
                    TypedIntention(
                        intent_id="roi_break",
                        domain="infra",
                        title="High priority break seal",
                        scope="ci:main",
                        pin=TriggerPin(kind="event_cue", target="probe:break", predicate={"event": "go"}),
                        salience=0.95,
                        urgency=0.95,
                        status="watching",
                    )
                )
                engine.commit_intention(
                    TypedIntention(
                        intent_id="roi_whisper",
                        domain="research",
                        title="Medium priority whisper",
                        scope="docs:notes",
                        pin=TriggerPin(kind="event_cue", target="probe:whisper", predicate={"event": "go"}),
                        salience=0.40,
                        urgency=0.25,
                        status="watching",
                    )
                )
                engine.commit_intention(
                    TypedIntention(
                        intent_id="roi_cancel",
                        domain="proj",
                        title="Self cancelling intent",
                        scope="repo:demo",
                        pin=TriggerPin(kind="event_cue", target="probe:cancel", predicate={"event": "go"}),
                        cancel_cues=("already_done",),
                        salience=0.7,
                        urgency=0.6,
                        status="watching",
                    )
                )

                tick = engine.idle_tick(
                    now_iso="2026-11-28T11:00:00Z",
                    user_state="normal",
                    events=("go",),
                )
                self.assertEqual(len(tick["break_seal"]), 1)
                self.assertEqual(len(tick["whisper_pool"]), 1)
                self.assertEqual(len(tick["self_cancel"]), 1)

                roi_after_tick = engine.roi.summary()
                self.assertEqual(roi_after_tick["entries"], 4)
                self.assertGreater(roi_after_tick["gross_saved_nano"], 0)
                self.assertGreater(roi_after_tick["net_roi_nano"], 0)

    def test_concurrent_commit_tick_and_whisper_consume_zero_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=Path(tmp) / "home", disable_plugins=True) as engine:
                engine.register_probe(
                    "probe:concurrent",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "Concurrent deploy checklist ready for review",
                        "estimated_voi": 0.65,
                    },
                )
                for idx in range(4):
                    repeatable = idx % 2 == 1
                    engine.commit_intention(
                        TypedIntention(
                            intent_id=f"seed_concurrent_{idx}",
                            domain="proj",
                            title=f"Concurrent deploy checklist {idx}",
                            scope=f"deploy:seed:{idx}",
                            pin=TriggerPin(
                                kind="event_cue",
                                target="probe:concurrent",
                                predicate={
                                    "event": "deploy_ready",
                                    "repeatable": repeatable,
                                },
                            ),
                            tags=("concurrent", "deploy", "checklist"),
                            salience=0.55,
                            urgency=0.45,
                            status="watching",
                        )
                    )
                engine.idle_tick(
                    now_iso="2026-11-28T12:00:00Z",
                    user_state="normal",
                    events=("deploy_ready",),
                )

                worker_count = 8
                barrier = threading.Barrier(worker_count)
                errors: list[BaseException] = []
                errors_lock = threading.Lock()

                def _worker(tid: int) -> None:
                    try:
                        barrier.wait(timeout=10.0)
                        for step in range(5):
                            ts = f"2026-11-28T12:{tid:02d}:{step:02d}Z"
                            engine.commit_intention(
                                TypedIntention(
                                    intent_id=f"mt_shared_{step % 2}",
                                    domain="proj",
                                    title=f"Shared concurrent deploy checklist worker {tid} step {step}",
                                    scope=f"deploy:mt:shared:{step % 2}",
                                    pin=TriggerPin(
                                        kind="event_cue",
                                        target="probe:concurrent",
                                        predicate={
                                            "event": "deploy_ready",
                                            "repeatable": True,
                                        },
                                    ),
                                    tags=("concurrent", "deploy", "checklist", "shared"),
                                    salience=0.55,
                                    urgency=0.45,
                                    status="watching",
                                )
                            )
                            engine.commit_intention(
                                TypedIntention(
                                    intent_id=f"mt_t{tid}_s{step}",
                                    domain="proj",
                                    title=f"Concurrent deploy checklist worker {tid} step {step}",
                                    scope=f"deploy:mt:{tid}:{step}",
                                    pin=TriggerPin(
                                        kind="event_cue",
                                        target="probe:concurrent",
                                        predicate={
                                            "event": "deploy_ready",
                                            "repeatable": (step % 2 == 0),
                                        },
                                    ),
                                    tags=("concurrent", "deploy", "checklist"),
                                    salience=0.5,
                                    urgency=0.4,
                                    status="watching",
                                )
                            )
                            engine.idle_tick(
                                now_iso=ts,
                                user_state="normal",
                                events=("deploy_ready",),
                            )
                            engine.whisper_for_context(
                                "concurrent deploy checklist ready review",
                                top_k=5,
                                min_score=0.05,
                                consume=True,
                                now_iso=ts,
                            )
                    except BaseException as exc:  # pragma: no cover - captured for assertion
                        with errors_lock:
                            errors.append(exc)

                threads = [
                    threading.Thread(target=_worker, args=(tid,), name=f"rasen-mt-{tid}")
                    for tid in range(worker_count)
                ]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=30.0)
                    self.assertFalse(th.is_alive(), f"worker thread {th.name} hung")

                self.assertEqual(errors, [], f"unexpected concurrency errors: {errors!r}")
                audit_report = engine.verify_audit()
                seal_report = engine.verify_seals()
                self.assertTrue(audit_report.get("ok"), f"audit failed: {audit_report}")
                self.assertGreater(audit_report.get("checked", 0), 0)
                self.assertTrue(seal_report.get("ok"), f"seals failed: {seal_report}")
                self.assertGreater(seal_report.get("checked", 0), 0)

    def test_staged_whisper_consumption_enacts_reseals_and_notifies_bridge(self) -> None:
        bridge = _RecordingCardBridge()
        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=tmp, card_bridge=bridge) as engine:
                engine.register_probe(
                    "probe:docs",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "Migration guide draft ready for review",
                        "estimated_voi": 0.52,
                    },
                )
                engine.commit_intention(
                    TypedIntention(
                        intent_id="oneshot_whisper",
                        domain="proj",
                        title="Review migration guide draft",
                        scope="docs:migration",
                        pin=TriggerPin(kind="event_cue", target="probe:docs", predicate={"event": "draft_ready"}),
                        tags=("migration", "guide"),
                        salience=0.45,
                        urgency=0.35,
                        status="watching",
                    )
                )
                tick = engine.idle_tick(
                    now_iso="2026-11-28T12:00:00Z",
                    user_state="normal",
                    events=("draft_ready",),
                )
                self.assertEqual(len(tick["whisper_pool"]), 1)
                staged_item = engine.cylinder.get("oneshot_whisper")
                assert staged_item is not None
                self.assertEqual(staged_item.status, "staged")

                # Deposit a second pending thought for the same parent to verify partial consume keeps staged
                engine.reservoir.deposit(
                    WhisperThought(
                        thought_id="wt_second_extra",
                        intent_id="oneshot_whisper",
                        domain="proj",
                        summary="Extra checklist note for alpha",
                        staged_payload={},
                        tags=("alpha",),
                        salience=0.4,
                        status="pending",
                        created_at="2026-11-28T12:01:00Z",
                    )
                )

                # Consume only 1 of 2 pending thoughts
                first_hits = engine.whisper_for_context(
                    "migration guide draft",
                    top_k=1,
                    consume=True,
                    now_iso="2026-11-28T12:05:00Z",
                )
                self.assertEqual(len(first_hits), 1)
                still_staged = engine.cylinder.get("oneshot_whisper")
                assert still_staged is not None
                self.assertEqual(still_staged.status, "staged")
                self.assertEqual(len(bridge.resolved_events), 0)

                # Consume the last pending thought -> auto enacted + resealed + bridge notified
                second_hits = engine.whisper_for_context(
                    "extra checklist alpha",
                    top_k=1,
                    consume=True,
                    now_iso="2026-11-28T12:06:00Z",
                )
                self.assertEqual(len(second_hits), 1)
                enacted = engine.cylinder.get("oneshot_whisper")
                assert enacted is not None
                self.assertEqual(enacted.status, "enacted")
                self.assertEqual(enacted.evidence_note, "whisper_surfaced")
                self.assertTrue(engine.verify_seals()["ok"])
                self.assertEqual(len(bridge.resolved_events), 1)
                self.assertEqual(bridge.resolved_events[0][0]["intent_id"], "oneshot_whisper")

    def test_repeatable_whisper_and_break_seal_rearm_and_resolve_callback(self) -> None:
        bridge = _RecordingCardBridge()
        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=tmp, card_bridge=bridge) as engine:
                # 1. Repeatable whisper pin transitions back to watching upon consumption
                engine.register_probe(
                    "probe:rep_whisper",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "Weekly telemetry digest ready",
                        "estimated_voi": 0.52,
                    },
                )
                engine.commit_intention(
                    TypedIntention(
                        intent_id="rep_whisper",
                        domain="research",
                        title="Weekly telemetry digest",
                        scope="ops:telemetry",
                        pin=TriggerPin(
                            kind="event_cue",
                            target="probe:rep_whisper",
                            predicate={"event": "digest", "repeatable": True},
                        ),
                        tags=("telemetry", "digest"),
                        salience=0.45,
                        urgency=0.35,
                        status="watching",
                    )
                )
                tick = engine.idle_tick(
                    now_iso="2026-11-28T13:00:00Z",
                    user_state="normal",
                    events=("digest",),
                )
                self.assertEqual(len(tick["whisper_pool"]), 1)
                self.assertEqual(engine.cylinder.get("rep_whisper").status, "staged")  # type: ignore[union-attr]

                hits = engine.whisper_for_context(
                    "telemetry digest",
                    consume=True,
                    now_iso="2026-11-28T13:05:00Z",
                )
                self.assertEqual(len(hits), 1)
                rearmed_w = engine.cylinder.get("rep_whisper")
                assert rearmed_w is not None
                self.assertEqual(rearmed_w.status, "watching")
                self.assertTrue(engine.verify_seals()["ok"])

                # 2. Repeatable break_seal pin re-arms via rearm_repeatable_staged after cooldown
                engine.register_probe(
                    "probe:rep_break",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "Health check alert",
                        "estimated_voi": 0.98,
                    },
                )
                engine.commit_intention(
                    TypedIntention(
                        intent_id="rep_break",
                        domain="infra",
                        title="Periodic health check",
                        scope="infra:health",
                        pin=TriggerPin(
                            kind="event_cue",
                            target="probe:rep_break",
                            predicate={"event": "ping", "repeatable": True, "cooldown_sec": 3600},
                        ),
                        salience=0.95,
                        urgency=0.95,
                        status="watching",
                    )
                )
                tick2 = engine.idle_tick(
                    now_iso="2026-11-28T14:00:00Z",
                    user_state="normal",
                    events=("ping",),
                )
                self.assertEqual(len(tick2["break_seal"]), 1)
                self.assertEqual(engine.cylinder.get("rep_break").status, "staged")  # type: ignore[union-attr]
                self.assertEqual(engine.cylinder.get_fire_stats("rep_break")["fire_count"], 1)

                # Before cooldown expires -> not re-armed
                self.assertEqual(
                    engine.rearm_repeatable_staged("2026-11-28T14:30:00Z"),
                    [],
                )
                # After cooldown expires -> re-armed back to watching with valid HMAC seal
                rearmed_list = engine.rearm_repeatable_staged("2026-11-28T15:05:00Z")
                self.assertEqual([i.intent_id for i in rearmed_list], ["rep_break"])
                self.assertEqual(engine.cylinder.get("rep_break").status, "watching")  # type: ignore[union-attr]
                self.assertTrue(engine.verify_seals()["ok"])

                # 3. Direct resolve_intention(status="enacted") notifies CardBridge
                engine.resolve_intention(
                    "rep_break",
                    status="enacted",
                    evidence_note="manual verification complete",
                    now_iso="2026-11-28T15:10:00Z",
                )
                self.assertEqual(len(bridge.resolved_events), 1)
                self.assertEqual(bridge.resolved_events[0][0]["intent_id"], "rep_break")

    def test_legacy_v0_db_migration_and_cli_migrate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "legacy.db"
            # Seed a legacy v0.4.0 database (user_version=0, no fire_count/last_fired_at)
            raw_conn = sqlite3.connect(str(db_file))
            raw_conn.executescript(
                """
                CREATE TABLE intentions (
                    intent_id TEXT PRIMARY KEY,
                    domain TEXT NOT NULL,
                    title TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    pin_kind TEXT NOT NULL,
                    pin_target TEXT NOT NULL,
                    pin_predicate_json TEXT NOT NULL,
                    pin_not_before TEXT,
                    pin_expires_at TEXT,
                    cancel_cues_json TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    salience REAL NOT NULL,
                    urgency REAL NOT NULL,
                    status TEXT NOT NULL,
                    source_card_id TEXT,
                    evidence_note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL DEFAULT '',
                    embedding_blob BLOB,
                    embedding_dim INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO intentions (
                    intent_id, domain, title, scope,
                    pin_kind, pin_target, pin_predicate_json,
                    cancel_cues_json, tags_json, salience, urgency, status,
                    created_at, updated_at
                ) VALUES (
                    'legacy_1', 'proj', 'Legacy intent', 'repo:old',
                    'time_window', 'clock', '{}',
                    '[]', '["legacy"]', 0.7, 0.5, 'watching',
                    '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z'
                );
                """
            )
            raw_conn.commit()
            raw_conn.close()

            with RasenEngine(home=tmp, db_path=db_file) as engine:
                self.assertIsInstance(engine.db_hub, RasenSQLiteHub)
                self.assertEqual(get_schema_version(engine.db_hub.connection), CURRENT_SCHEMA_VERSION)
                self.assertEqual(engine.status()["schema_version"], CURRENT_SCHEMA_VERSION)
                self.assertIsNotNone(engine.cylinder.get("legacy_1"))
                self.assertEqual(engine.cylinder.get_fire_stats("legacy_1")["fire_count"], 0)
                # Verify .pre_mig.bak was created for the non-empty legacy DB
                self.assertTrue(Path(f"{db_file}.pre_mig.bak").exists())

            code, out, err = _run_cli(["--home", tmp, "--db", str(db_file), "--json", "migrate", "--status"])
            self.assertEqual(code, 0, err)
            st = json.loads(out)
            self.assertEqual(st["current_version"], CURRENT_SCHEMA_VERSION)
            self.assertTrue(st["up_to_date"])

            code, out, err = _run_cli(["--home", tmp, "--db", str(db_file), "--json", "migrate"])
            self.assertEqual(code, 0, err)
            mig = json.loads(out)
            self.assertEqual(mig["current_version"], CURRENT_SCHEMA_VERSION)
            self.assertEqual(mig["applied"], [])

    def test_hybrid_matcher_end_to_end_and_cli_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home_dir = root / "home"

            # 1. HybridRasenMatcher end-to-end zero-lexical-overlap whisper recall when plugins enabled
            with RasenEngine(home=home_dir, disable_plugins=False) as engine:
                engine.reservoir.deposit(
                    WhisperThought(
                        thought_id="wt_tts_1",
                        intent_id="int_tts",
                        domain="proj",
                        summary="indextts inference latency dropped 30%",
                        staged_payload={},
                        tags=("tts", "indextts"),
                        salience=0.85,
                        status="pending",
                        created_at="2026-11-28T16:00:00Z",
                    )
                )
                hits = engine.whisper_for_context("帮我看看声音克隆部署进展", consume=False)
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["thought_id"], "wt_tts_1")
                self.assertGreater(hits[0]["score"], 0.12)

            # 2. CLI `rasen import` idempotent tasks import
            tasks_dir = root / "tasks"
            pack_dir = tasks_dir / "20261128_demo"
            pack_dir.mkdir(parents=True)
            (pack_dir / "PLAN.md").write_text(
                "\n".join(
                    [
                        "# 任务包：演示",
                        "",
                        "| 状态 | 编号 | 任务卡 | 依赖 | 并行组 | 建议模型 | 一句话目标 |",
                        "|---|---|---|---|---|---|---|",
                        "| [x] | T01 | `T01.md` | - | P1 | high | 已完成卡片应跳过 |",
                        "| [ ] | T02 | `T02.md` | T01 | P2 | high | 待执行回归检查 |",
                    ]
                ),
                encoding="utf-8",
            )

            code, out, err = _run_cli(
                ["--home", str(home_dir), "--json", "import", "tasks", str(tasks_dir)]
            )
            self.assertEqual(code, 0, err)
            rep1 = json.loads(out)
            self.assertEqual(rep1["imported"], 1)
            self.assertEqual(rep1["skipped_completed"], 1)

            # Second import is idempotent (zero duplicates)
            code, out, err = _run_cli(
                ["--home", str(home_dir), "--json", "import", "tasks", str(tasks_dir)]
            )
            self.assertEqual(code, 0, err)
            rep2 = json.loads(out)
            self.assertEqual(rep2["imported"], 0)
            self.assertEqual(rep2["skipped_duplicates"], 1)


if __name__ == "__main__":
    unittest.main()
