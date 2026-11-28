"""Unit tests for rasen_fuukin.plugins (probes, pm_bench, companion, and registration)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest import mock

from rasen_fuukin.core.contracts import TriggerPin, TypedIntention
from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.fuzetsu.sandbox import FuzetsuSandbox
from rasen_fuukin.plugins import (
    BENCHMARK_DIMENSIONS,
    BUILTIN_PLUGIN_FACTORIES,
    BUILTIN_PROBE_TARGETS,
    CompanionInstaller,
    RasenBenchHarness,
    attach_builtin_probes,
    register_builtin_plugins,
    render_markdown_report,
    render_mcp_server_config,
    validate_loopback_url,
)
from rasen_fuukin.plugins.probes import (
    make_loopback_json_probe,
    make_sqlite_ro_probe,
)


def _make_probe_intent(intent_id: str, target: str, predicate: dict) -> TypedIntention:
    return TypedIntention(
        intent_id=intent_id,
        domain="infra",
        title=f"Watch {target}",
        scope=f"Read-only probe for {target}",
        pin=TriggerPin(kind="state_delta", target=target, predicate=predicate),
        salience=0.8,
        urgency=0.7,
        created_at="2026-11-02T09:00:00Z",
        updated_at="2026-11-02T09:00:00Z",
    )


class TestBuiltinPluginRegistry(unittest.TestCase):
    def test_builtin_factories_and_register_all(self) -> None:
        self.assertEqual(
            set(BUILTIN_PLUGIN_FACTORIES.keys()),
            {
                "builtin_probes",
                "pm_bench",
                "companion",
                "roi_ledger",
                "epoch_vault",
                "thermal_radar",
                "hybrid_matcher",
                "bootstrap_importer",
            },
        )
        with tempfile.TemporaryDirectory() as tmp:
            kernel = RasenKernel(home=tmp, disable_plugins=False)
            records = register_builtin_plugins(kernel)
            self.assertEqual(len(records), 8)
            self.assertTrue(all(rec.status == "loaded" for rec in records))
            self.assertTrue(all(rec.source == "builtin" for rec in records))

            status = kernel.status()
            self.assertEqual(
                status["loaded_plugins"],
                [
                    "bootstrap_importer",
                    "builtin_probes",
                    "companion",
                    "epoch_vault",
                    "hybrid_matcher",
                    "pm_bench",
                    "roi_ledger",
                    "thermal_radar",
                ],
            )
            self.assertIn("probes", status["cli_commands"])
            self.assertIn("bench", status["cli_commands"])
            self.assertIn("companion", status["cli_commands"])
            self.assertIn("roi", status["cli_commands"])
            self.assertIn("epoch", status["cli_commands"])
            self.assertIn("matcher", status["cli_commands"])
            self.assertIn("import", status["cli_commands"])

            # Verify hook-driven sandbox attachment works cleanly.
            sandbox = FuzetsuSandbox()
            kernel.hooks.emit("rasen.sandbox.attach", sandbox)
            for target in BUILTIN_PROBE_TARGETS:
                self.assertTrue(sandbox.has_probe(target))

    def test_register_respects_global_plugins_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kernel = RasenKernel(home=tmp, disable_plugins=True)
            records = register_builtin_plugins(kernel)
            self.assertEqual(records, [])
            self.assertEqual(kernel.status()["loaded_plugins"], [])
            self.assertEqual(kernel.status()["cli_commands"], [])

    def test_register_respects_per_plugin_disabled_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kernel = RasenKernel(
                home=tmp,
                disable_plugins=False,
                disabled_plugins=["pm_bench", "COMPANION"],
            )
            records = register_builtin_plugins(kernel)
            by_name = {rec.name: rec.status for rec in records}
            self.assertEqual(
                by_name,
                {
                    "builtin_probes": "loaded",
                    "pm_bench": "skipped",
                    "companion": "skipped",
                    "roi_ledger": "loaded",
                    "epoch_vault": "loaded",
                    "thermal_radar": "loaded",
                    "hybrid_matcher": "loaded",
                    "bootstrap_importer": "loaded",
                },
            )
            self.assertEqual(
                kernel.status()["loaded_plugins"],
                [
                    "bootstrap_importer",
                    "builtin_probes",
                    "epoch_vault",
                    "hybrid_matcher",
                    "roi_ledger",
                    "thermal_radar",
                ],
            )
            self.assertEqual(kernel.status()["skipped_plugins"], ["companion", "pm_bench"])
            self.assertIn("probes", kernel.cli_commands)
            self.assertNotIn("bench", kernel.cli_commands)
            self.assertNotIn("companion", kernel.cli_commands)


class TestBuiltinReadOnlyProbes(unittest.TestCase):
    @mock.patch.dict(os.environ, {"RASEN_FUUKIN_DISABLE_PLUGINS": "0"})
    def test_engine_idle_tick_auto_runs_state_delta_probes_and_persists_snapshots(self) -> None:
        from rasen_fuukin.engine import RasenEngine

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "rasen_home"
            watched_file = root / "PLAN.md"
            watched_file.write_text(
                "| [x] | T01 | done |\n| [ ] | T02 | todo |\n",
                encoding="utf-8",
            )
            metrics_db = root / "metrics.db"
            mconn = sqlite3.connect(metrics_db)
            try:
                with mconn:
                    mconn.execute("CREATE TABLE jobs (id INTEGER PRIMARY KEY, status TEXT)")
                    mconn.execute("INSERT INTO jobs (status) VALUES ('pending')")
            finally:
                mconn.close()

            fs_intent = _make_probe_intent(
                "engine_probe_fs",
                "fs_snapshot",
                {"path": str(watched_file), "mode": "task_checklist"},
            )
            sql_intent = _make_probe_intent(
                "engine_probe_sql",
                "sqlite_ro",
                {
                    "db_path": str(metrics_db),
                    "query": "SELECT COUNT(*) FROM jobs WHERE status = ?",
                    "params": ["done"],
                },
            )

            engine1 = RasenEngine(home=home, load_plugins=True)
            try:
                self.assertTrue(engine1.builtin_probes_attached)
                engine1.commit_intention(fs_intent)
                engine1.commit_intention(sql_intent)

                # First tick without state_map: state_delta probe targets must pass through
                # to sandbox, record baseline snapshots into SQLite, and report no delta yet.
                tick1 = engine1.idle_tick(now_iso="2026-11-28T10:00:00Z")
                self.assertEqual(tick1["due_count"], 2)
                self.assertEqual(len(tick1["whisper_pool"]) + len(tick1["break_seal"]), 0)
                self.assertEqual(len(tick1["hold_silent"]), 2)
                rows = engine1.db_hub.connection.execute(
                    "SELECT intent_id, target, value_json, value_digest FROM probe_snapshots ORDER BY intent_id"
                ).fetchall()
                self.assertEqual(len(rows), 2)
                self.assertEqual(
                    {(r["intent_id"], r["target"]) for r in rows},
                    {("engine_probe_fs", "fs_snapshot"), ("engine_probe_sql", "sqlite_ro")},
                )
            finally:
                engine1.close()

            # Simulate process restart with a fresh engine and empty in-memory ProbeStateCache.
            engine2 = RasenEngine(home=home, load_plugins=True)
            try:
                # Unchanged state after restart must stay quiet using persisted SQLite baselines.
                tick2 = engine2.idle_tick(now_iso="2026-11-28T10:05:00Z")
                self.assertEqual(tick2["due_count"], 2)
                self.assertEqual(len(tick2["whisper_pool"]) + len(tick2["break_seal"]), 0)
                self.assertEqual(len(tick2["hold_silent"]), 2)

                # Mutate both targets and verify cross-restart delta detection without state_map.
                watched_file.write_text(
                    "| [x] | T01 | done |\n| [x] | T02 | done |\n",
                    encoding="utf-8",
                )
                mconn = sqlite3.connect(metrics_db)
                try:
                    with mconn:
                        mconn.execute("INSERT INTO jobs (status) VALUES ('done')")
                finally:
                    mconn.close()

                tick3 = engine2.idle_tick(now_iso="2026-11-28T10:10:00Z")
                self.assertEqual(tick3["due_count"], 2)
                surfaced = [*tick3["whisper_pool"], *tick3["break_seal"]]
                self.assertEqual(
                    {item["intent"]["intent_id"] for item in surfaced},
                    {"engine_probe_fs", "engine_probe_sql"},
                )
                self.assertTrue(all(item["briefing"]["has_delta"] for item in surfaced))
            finally:
                engine2.close()

    def test_probe_state_cache_sqlite_fallback_and_memory_compat(self) -> None:
        from rasen_fuukin.plugins.probes import BuiltinProbesPlugin, ProbeStateCache
        from rasen_fuukin.storage import RasenSQLiteHub

        # Pure in-memory mode (hub=None) remains backward-compatible.
        mem_cache = ProbeStateCache()
        self.assertIsNone(mem_cache.get("k1"))
        mem_cache.set("k1", {"value": 1, "digest": "d1"})
        self.assertEqual(mem_cache.get("k1"), {"value": 1, "digest": "d1"})

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "rasen.db"
            hub = RasenSQLiteHub(db_path)
            try:
                with hub.transaction():
                    hub.connection.execute(
                        """
                        CREATE TABLE IF NOT EXISTS probe_snapshots (
                            probe_key TEXT PRIMARY KEY,
                            intent_id TEXT NOT NULL,
                            target TEXT NOT NULL,
                            value_json TEXT NOT NULL,
                            value_digest TEXT NOT NULL,
                            observed_at TEXT NOT NULL
                        )
                        """
                    )
                cache1 = ProbeStateCache(hub=hub)
                cache1.set(
                    "loopback_json::i1::http://127.0.0.1:9999/s::",
                    {"value": {"ok": True}, "digest": "abc123"},
                    intent_id="i1",
                    target="loopback_json",
                )
                # Fresh cache instance with cleared memory should load from SQLite.
                cache2 = ProbeStateCache(hub=hub)
                self.assertEqual(
                    cache2.get("loopback_json::i1::http://127.0.0.1:9999/s::"),
                    {"value": {"ok": True}, "digest": "abc123"},
                )
                # BuiltinProbesPlugin accepts hub and attaches probes cleanly.
                plugin = BuiltinProbesPlugin(hub=hub)
                sandbox = FuzetsuSandbox()
                self.assertEqual(plugin.attach(sandbox), BUILTIN_PROBE_TARGETS)
            finally:
                hub.close()

    def test_fs_snapshot_file_dir_and_checklist_deltas(self) -> None:
        sandbox = FuzetsuSandbox()
        targets = attach_builtin_probes(sandbox)
        self.assertEqual(targets, BUILTIN_PROBE_TARGETS)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan_file = root / "PLAN.md"
            plan_file.write_text(
                "| [x] | T01 | done |\n| [ ] | T02 | todo |\n| [ ] | T03 | todo |\n",
                encoding="utf-8",
            )
            intent_md = _make_probe_intent(
                "probe_plan_md",
                "fs_snapshot",
                {"path": str(plan_file), "mode": "task_checklist"},
            )
            b1 = sandbox.stage(intent_md, "2026-11-02T10:00:00Z")
            self.assertFalse(b1.has_delta)
            self.assertEqual(b1.raw_facts["checklist"]["checked_count"], 1)

            b2 = sandbox.stage(intent_md, "2026-11-02T10:05:00Z")
            self.assertFalse(b2.has_delta)

            plan_file.write_text(
                "| [x] | T01 | done |\n| [x] | T02 | done |\n| [ ] | T03 | todo |\n",
                encoding="utf-8",
            )
            b3 = sandbox.stage(intent_md, "2026-11-02T10:10:00Z")
            self.assertTrue(b3.has_delta)
            self.assertEqual(b3.raw_facts["checklist"]["checked_count"], 2)
            self.assertIn("1 -> 2", b3.delta_summary)

            # Directory fingerprint delta
            watch_dir = root / "artifacts"
            watch_dir.mkdir()
            (watch_dir / "a.txt").write_text("v1", encoding="utf-8")
            intent_dir = _make_probe_intent(
                "probe_dir",
                "fs_snapshot",
                {"path": str(watch_dir), "mode": "fingerprint"},
            )
            d1 = sandbox.stage(intent_dir, "2026-11-02T10:00:00Z")
            self.assertFalse(d1.has_delta)
            self.assertEqual(d1.raw_facts["file_count"], 1)

            (watch_dir / "b.txt").write_text("v2", encoding="utf-8")
            d2 = sandbox.stage(intent_dir, "2026-11-02T10:15:00Z")
            self.assertTrue(d2.has_delta)
            self.assertEqual(d2.raw_facts["file_count"], 2)

    def test_sqlite_ro_scalar_delta_and_write_guard(self) -> None:
        sandbox = FuzetsuSandbox()
        attach_builtin_probes(sandbox)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "metrics.db"
            conn = sqlite3.connect(db_path)
            try:
                with conn:
                    conn.execute("CREATE TABLE jobs (id INTEGER PRIMARY KEY, status TEXT)")
                    conn.execute("INSERT INTO jobs (status) VALUES ('pending')")
            finally:
                conn.close()

            intent = _make_probe_intent(
                "probe_sql_jobs",
                "sqlite_ro",
                {
                    "db_path": str(db_path),
                    "query": "SELECT COUNT(*) FROM jobs WHERE status = ?",
                    "params": ["done"],
                },
            )
            s1 = sandbox.stage(intent, "2026-11-02T10:00:00Z")
            self.assertFalse(s1.has_delta)
            self.assertEqual(s1.raw_facts["value"], 0)
            self.assertIn("?mode=ro", s1.raw_facts["uri"])

            conn = sqlite3.connect(db_path)
            try:
                with conn:
                    conn.execute("INSERT INTO jobs (status) VALUES ('done')")
            finally:
                conn.close()

            s2 = sandbox.stage(intent, "2026-11-02T10:05:00Z")
            self.assertTrue(s2.has_delta)
            self.assertEqual(s2.raw_facts["value"], 1)
            self.assertEqual(s2.raw_facts["previous_value"], 0)

            # Mutating SQL must be rejected with ValueError directly and isolated in sandbox.
            direct_probe = make_sqlite_ro_probe()
            for bad_sql in (
                "DELETE FROM jobs",
                "DROP TABLE jobs",
                "SELECT 1; DELETE FROM jobs",
                "PRAGMA user_version = 9",
            ):
                bad_intent = _make_probe_intent(
                    "probe_sql_bad",
                    "sqlite_ro",
                    {"db_path": str(db_path), "query": bad_sql},
                )
                with self.assertRaises(ValueError):
                    direct_probe(bad_intent)
                bad_briefing = sandbox.stage(bad_intent, "2026-11-02T10:06:00Z")
                self.assertFalse(bad_briefing.has_delta)
                self.assertEqual(bad_briefing.raw_facts["probe_status"], "error")

    def test_loopback_json_delta_and_ssrf_blocking(self) -> None:
        state = {"build": {"status": "running", "passed": 10}}

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/redirect-evil":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.end_headers()
                    return
                body = json.dumps(state).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            sandbox = FuzetsuSandbox()
            attach_builtin_probes(sandbox)

            # Valid loopback addresses pass validation
            for ok_url in (
                f"http://127.0.0.1:{port}/status",
                f"http://localhost:{port}/status",
                f"http://[::1]:{port}/status",
            ):
                parsed = validate_loopback_url(ok_url)
                self.assertIn(parsed.hostname, {"127.0.0.1", "localhost", "::1"})

            intent = _make_probe_intent(
                "probe_loopback_ci",
                "loopback_json",
                {
                    "url": f"http://127.0.0.1:{port}/status",
                    "json_path": "build.status",
                },
            )
            b1 = sandbox.stage(intent, "2026-11-02T10:00:00Z")
            self.assertFalse(b1.has_delta)
            self.assertEqual(b1.raw_facts["value"], "running")

            state["build"]["status"] = "green"
            b2 = sandbox.stage(intent, "2026-11-02T10:05:00Z")
            self.assertTrue(b2.has_delta)
            self.assertEqual(b2.raw_facts["value"], "green")
            self.assertEqual(b2.raw_facts["previous_value"], "running")

            # Strict SSRF rejection for non-loopback hosts, schemes, userinfo, and redirects
            direct_probe = make_loopback_json_probe()
            ssrf_urls = [
                "http://example.com/status",
                "http://169.254.169.254/latest/meta-data/",
                "http://10.0.0.1:8080/health",
                "http://0.0.0.0:8080/health",
                "http://localhost.evil.com/health",
                "http://127.0.0.1@evil.com/health",
                "file:///etc/passwd",
                f"http://127.0.0.1:{port}/redirect-evil",
            ]
            for bad_url in ssrf_urls:
                bad_intent = _make_probe_intent(
                    "probe_ssrf",
                    "loopback_json",
                    {"url": bad_url},
                )
                with self.assertRaises(ValueError, msg=f"Expected SSRF block for {bad_url}"):
                    direct_probe(bad_intent)
        finally:
            server.shutdown()
            server.server_close()


class TestPMBenchHarness(unittest.TestCase):
    def test_six_dimension_virtual_week_perfect_score_and_markdown(self) -> None:
        harness = RasenBenchHarness()
        result = harness.run_all()

        self.assertEqual(result["suite"], "PM-Bench")
        self.assertEqual(result["total_dimensions"], 6)
        self.assertEqual(result["passed_dimensions"], 6)
        self.assertEqual(result["score"], 100.0)
        self.assertTrue(result["all_passed"])

        dims = result["dimensions"]
        self.assertEqual(tuple(dims.keys()), BENCHMARK_DIMENSIONS)
        for dim_name in BENCHMARK_DIMENSIONS:
            self.assertTrue(dims[dim_name]["passed"], msg=f"Dimension failed: {dim_name} -> {dims[dim_name]}")
            self.assertEqual(dims[dim_name]["score"], 100.0)

        report = render_markdown_report(result)
        self.assertIn("# PM-Bench", report)
        self.assertIn("100.0 / 100.0", report)
        self.assertIn("6/6 dimensions passed", report)
        for dim_name in BENCHMARK_DIMENSIONS:
            self.assertIn(f"`{dim_name}`", report)


class TestCompanionInstaller(unittest.TestCase):
    def test_render_mcp_server_config_default_and_custom_python(self) -> None:
        default_cfg = render_mcp_server_config()
        entry = default_cfg["mcpServers"]["rasen-fuukin"]
        self.assertEqual(entry["command"], sys.executable)
        self.assertEqual(entry["args"], ["-m", "rasen_fuukin.cli", "mcp", "--framing", "auto"])

        custom_cfg = render_mcp_server_config(
            python_executable="/opt/venv/bin/python",
            framing="ndjson",
            extra_env={"RASEN_HOME": "/tmp/rasen"},
        )
        custom_entry = custom_cfg["mcpServers"]["rasen-fuukin"]
        self.assertEqual(custom_entry["command"], "/opt/venv/bin/python")
        self.assertEqual(
            custom_entry["args"],
            ["-m", "rasen_fuukin.cli", "mcp", "--framing", "ndjson"],
        )
        self.assertEqual(custom_entry["env"], {"RASEN_HOME": "/tmp/rasen"})

    def test_non_destructive_install_status_uninstall_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "nested" / "mcp_config.json"
            installer = CompanionInstaller(cfg_path)

            # Initial status when file does not exist
            st0 = installer.status()
            self.assertFalse(st0["exists"])
            self.assertFalse(st0["installed"])

            # Seed existing unrelated config to verify non-destructive merge
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "theme": "crimson",
                        "mcpServers": {
                            "other-tool": {"command": "node", "args": ["server.js"]},
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            res_install = installer.install(python_executable="python3")
            self.assertEqual(res_install["status"], "installed")
            self.assertFalse(res_install["corrupt_recovered"])
            self.assertIsNone(res_install["backup_path"])
            self.assertEqual(res_install["other_servers"], ["other-tool"])

            st1 = installer.status()
            self.assertTrue(st1["exists"])
            self.assertTrue(st1["valid_json"])
            self.assertTrue(st1["installed"])
            self.assertEqual(st1["other_servers"], ["other-tool"])

            disk_after_install = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(disk_after_install["theme"], "crimson")
            self.assertIn("other-tool", disk_after_install["mcpServers"])
            self.assertIn("rasen-fuukin", disk_after_install["mcpServers"])

            # Uninstall removes only rasen-fuukin and preserves sibling servers/keys
            res_uninstall = installer.uninstall()
            self.assertEqual(res_uninstall["status"], "uninstalled")
            self.assertTrue(res_uninstall["removed"])
            self.assertEqual(res_uninstall["other_servers"], ["other-tool"])

            disk_after_uninstall = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(disk_after_uninstall["theme"], "crimson")
            self.assertIn("other-tool", disk_after_uninstall["mcpServers"])
            self.assertNotIn("rasen-fuukin", disk_after_uninstall["mcpServers"])

            # Idempotent second uninstall
            res_again = installer.uninstall()
            self.assertEqual(res_again["status"], "not_installed")
            self.assertFalse(res_again["removed"])

    def test_corrupt_json_auto_backup_without_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "mcp_config.json"
            bad_payload_1 = "{corrupt json first"
            cfg_path.write_text(bad_payload_1, encoding="utf-8")

            installer = CompanionInstaller(cfg_path)
            st_bad = installer.status()
            self.assertTrue(st_bad["exists"])
            self.assertFalse(st_bad["valid_json"])
            self.assertFalse(st_bad["installed"])
            self.assertIsNotNone(st_bad["error"])

            res1 = installer.install(python_executable="python3")
            self.assertTrue(res1["corrupt_recovered"])
            self.assertIsNotNone(res1["backup_path"])
            backup_1 = Path(res1["backup_path"])
            self.assertTrue(backup_1.exists())
            self.assertEqual(backup_1.read_text(encoding="utf-8"), bad_payload_1)
            self.assertIn("_v1", backup_1.name)

            # Corrupt a second time: backup must increment to _v2 without clobbering _v1
            bad_payload_2 = '["not-an-object"]'
            cfg_path.write_text(bad_payload_2, encoding="utf-8")
            res2 = installer.install(python_executable="python3")
            self.assertTrue(res2["corrupt_recovered"])
            backup_2 = Path(res2["backup_path"])
            self.assertTrue(backup_2.exists())
            self.assertIn("_v2", backup_2.name)
            self.assertEqual(backup_2.read_text(encoding="utf-8"), bad_payload_2)
            self.assertEqual(backup_1.read_text(encoding="utf-8"), bad_payload_1)


class TestProbeStateCacheConcurrency(unittest.TestCase):
    def test_probe_state_cache_multithreaded_sqlite_hub_locking(self) -> None:
        from rasen_fuukin.plugins.probes import ProbeStateCache
        from rasen_fuukin.storage import RasenSQLiteHub

        with tempfile.TemporaryDirectory() as tmp:
            hub = RasenSQLiteHub(Path(tmp) / "probe_lock.sqlite3")
            try:
                with hub.transaction() as conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS probe_snapshots (
                            probe_key TEXT PRIMARY KEY,
                            intent_id TEXT NOT NULL,
                            target TEXT NOT NULL,
                            value_json TEXT NOT NULL,
                            value_digest TEXT NOT NULL,
                            observed_at TEXT NOT NULL
                        )
                        """
                    )
                cache = ProbeStateCache(hub=hub)
                errors: list[BaseException] = []
                barrier = threading.Barrier(6)

                def _cache_worker(worker_id: int) -> None:
                    try:
                        barrier.wait(timeout=5.0)
                        for idx in range(40):
                            key = f"probe:w{worker_id}:k{idx % 5}"
                            payload = {"worker": worker_id, "seq": idx, "digest": f"d-{worker_id}-{idx}"}
                            cache.set(key, payload, intent_id=f"int-{worker_id}", target="sqlite://local")
                            cache.clear()
                            loaded = cache.get(key)
                            if loaded is None or loaded.get("worker") != worker_id:
                                raise AssertionError(f"Mismatched snapshot for {key}: {loaded!r}")
                    except BaseException as exc:  # noqa: BLE001
                        errors.append(exc)

                def _hub_contender(contender_id: int) -> None:
                    try:
                        barrier.wait(timeout=5.0)
                        for idx in range(40):
                            with hub.transaction() as conn:
                                conn.execute(
                                    """
                                    INSERT INTO probe_snapshots (
                                        probe_key, intent_id, target, value_json, value_digest, observed_at
                                    ) VALUES (?, ?, ?, ?, ?, ?)
                                    ON CONFLICT(probe_key) DO UPDATE SET
                                        value_json = excluded.value_json,
                                        value_digest = excluded.value_digest,
                                        observed_at = excluded.observed_at
                                    """,
                                    (
                                        f"other:c{contender_id}:{idx % 3}",
                                        f"ext-{contender_id}",
                                        "ext://target",
                                        json.dumps({"c": contender_id, "seq": idx}),
                                        f"cd-{contender_id}-{idx}",
                                        "2026-11-29T01:00:00Z",
                                    ),
                                )
                            hub.fetchone(
                                "SELECT value_json FROM probe_snapshots WHERE probe_key = ?",
                                (f"other:c{contender_id}:{idx % 3}",),
                            )
                    except BaseException as exc:  # noqa: BLE001
                        errors.append(exc)

                threads = [
                    threading.Thread(target=_cache_worker, args=(i,)) for i in range(4)
                ] + [
                    threading.Thread(target=_hub_contender, args=(i,)) for i in range(2)
                ]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=15.0)
                    self.assertFalse(t.is_alive(), "Worker thread timed out")

                self.assertEqual(errors, [])
            finally:
                hub.close()

    def test_probe_state_cache_uses_hub_lock_primitives_without_raw_connection_bypass(self) -> None:
        from contextlib import contextmanager
        from rasen_fuukin.plugins.probes import ProbeStateCache

        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute(
            """
            CREATE TABLE probe_snapshots (
                probe_key TEXT PRIMARY KEY,
                intent_id TEXT NOT NULL,
                target TEXT NOT NULL,
                value_json TEXT NOT NULL,
                value_digest TEXT NOT NULL,
                observed_at TEXT NOT NULL
            )
            """
        )

        class _StrictHub:
            def __init__(self, raw_conn: sqlite3.Connection) -> None:
                self._raw = raw_conn
                self.fetchone_calls = 0
                self.transaction_calls = 0

            @property
            def connection(self) -> sqlite3.Connection:
                raise AssertionError("ProbeStateCache must not bypass hub lock via hub.connection")

            def fetchone(self, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Row | None:
                self.fetchone_calls += 1
                return self._raw.execute(sql, params).fetchone()

            @contextmanager
            def transaction(self):
                self.transaction_calls += 1
                with self._raw:
                    yield self._raw

        class _LockedOnlyHub:
            def __init__(self, raw_conn: sqlite3.Connection) -> None:
                self._raw = raw_conn
                self.locked_calls = 0

            @property
            def connection(self) -> sqlite3.Connection:
                raise AssertionError("ProbeStateCache must use hub.locked() when available")

            @contextmanager
            def locked(self):
                self.locked_calls += 1
                yield self._raw

            @contextmanager
            def transaction(self):
                with self._raw:
                    yield self._raw

        try:
            strict_hub = _StrictHub(conn)
            cache = ProbeStateCache(hub=strict_hub)
            cache.set("probe:strict", {"v": 1}, intent_id="int-1", target="t1")
            cache.clear()
            self.assertEqual(cache.get("probe:strict"), {"v": 1})
            self.assertEqual(strict_hub.transaction_calls, 1)
            self.assertEqual(strict_hub.fetchone_calls, 1)

            locked_hub = _LockedOnlyHub(conn)
            cache2 = ProbeStateCache(hub=locked_hub)
            self.assertEqual(cache2.get("probe:strict"), {"v": 1})
            self.assertEqual(locked_hub.locked_calls, 1)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
