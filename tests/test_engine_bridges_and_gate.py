"""End-to-end tests for RasenEngine, CLI, Reiji/Shinobu/MCP bridges, and Clean-Room Gate."""

from __future__ import annotations

import argparse
import ast
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any
import unittest

from rasen_fuukin import (
    DEFAULT_DB_FILENAME,
    RasenEngine,
    RasenMCPServer,
    RasenShinobuPlugin,
    ReijiBridgePlugin,
    ReijiCardBridge,
    TriggerPin,
    TypedIntention,
    create_plugin,
    sparse_similarity,
)
from rasen_fuukin.cli import main as cli_main
from rasen_fuukin.core.kernel import HookBus

REPO_ROOT = Path(__file__).resolve().parent.parent
PKG_ROOT = REPO_ROOT / "rasen_fuukin"


class _StubCardBridge:
    """In-memory CardBridge for deterministic engine/MGR/foresight tests."""

    def __init__(
        self,
        *,
        recalled: list[dict[str, Any]] | None = None,
        foresight: list[dict[str, Any]] | None = None,
    ) -> None:
        self._recalled = list(recalled or [])
        self._foresight = list(foresight or [])

    def recall_cards(
        self,
        query: str,
        *,
        domain: str | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        items = [
            c
            for c in self._recalled
            if domain is None or c.get("domain") == domain
        ]
        return items[:top_k]

    def list_foresight_cards(
        self,
        *,
        now_iso: str | None = None,
    ) -> list[dict[str, Any]]:
        return list(self._foresight)


class _FakeReijiCardStore:
    def __init__(self, cards: list[dict[str, Any]]) -> None:
        self._cards = list(cards)

    def list_cards(self, domain: str | None = None) -> list[dict[str, Any]]:
        if domain is None:
            return list(self._cards)
        return [c for c in self._cards if c.get("domain") == domain]

    def recall_cards(
        self,
        *,
        query_tags: list[str] | None = None,
        domain: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        cards = self.list_cards(domain=domain)
        return cards[:limit]


class _FakeReijiEngine:
    def __init__(self, cards: list[dict[str, Any]]) -> None:
        self.cards = _FakeReijiCardStore(cards)
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _MockShinobuKernel:
    def __init__(self, home: Path) -> None:
        self.home = home
        self.tools: dict[str, Any] = {}

    def register_tools(self, tools: list[Any]) -> None:
        for tool in tools:
            self.tools[tool.name] = tool


def _encode_content_length(message: dict[str, Any]) -> bytes:
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _decode_content_length_stream(raw: bytes) -> list[dict[str, Any]]:
    buf = io.BytesIO(raw)
    messages: list[dict[str, Any]] = []
    while True:
        line = buf.readline()
        if not line:
            break
        if line in (b"\r\n", b"\n"):
            continue
        header = line.decode("ascii").strip()
        assert header.lower().startswith("content-length:"), f"Unexpected header: {header!r}"
        length = int(header.split(":", 1)[1].strip())
        sep = buf.readline()
        assert sep in (b"\r\n", b"\n")
        payload = buf.read(length)
        messages.append(json.loads(payload.decode("utf-8")))
    return messages


class TestRasenEngineEndToEnd(unittest.TestCase):
    """Verify RasenEngine wiring, shared DB, four-way tick, whisper pool, and foresight sync."""

    def test_shared_db_and_sparse_similarity_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "rasen_home"
            with RasenEngine(home=home) as engine:
                self.assertEqual(engine.db_path, (home / DEFAULT_DB_FILENAME).resolve())
                self.assertTrue((home / DEFAULT_DB_FILENAME).exists())
                matcher_provider = engine.kernel.get_provider("matcher")
                if matcher_provider is None:
                    self.assertIs(engine.reservoir._similarity_fn, sparse_similarity)
                else:
                    self.assertEqual(
                        engine.reservoir._similarity_fn,
                        matcher_provider.similarity,
                    )
                status = engine.status(now_iso="2026-11-28T10:00:00Z")
                self.assertEqual(status["intentions_total"], 0)
                self.assertEqual(status["remaining_budget"], 5)
                expected_bridge = engine.kernel.get_provider("card_bridge") is not None
                self.assertEqual(status["card_bridge_connected"], expected_bridge)
            with RasenEngine(home=home, disable_plugins=True) as bare_engine:
                self.assertIs(bare_engine.reservoir._similarity_fn, sparse_similarity)
                self.assertFalse(
                    bare_engine.status(now_iso="2026-11-28T10:00:00Z")["card_bridge_connected"]
                )

    def test_four_way_idle_tick_whisper_turn_cancel_and_feedback(self) -> None:
        bridge = _StubCardBridge(
            recalled=[
                {
                    "card_id": "card_done_1",
                    "domain": "proj",
                    "title": "CI release already merged",
                    "status": "resolved",
                    "summary": "Release pipeline merged and verified.",
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "rasen_home"
            with RasenEngine(home=home, card_bridge=bridge) as engine:
                # 1) High-VoI -> break_seal
                engine.commit_intention(
                    TypedIntention(
                        intent_id="i_break",
                        domain="infra",
                        title="GPU cluster alert check",
                        scope="Check cluster alert spike",
                        pin=TriggerPin(
                            kind="event_cue",
                            target="alert_spike",
                            predicate={"event": "alert_spike"},
                        ),
                        salience=0.9,
                        urgency=0.85,
                        tags=("gpu", "alert"),
                    )
                )
                engine.register_probe(
                    "alert_spike",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "GPU memory crossed 95% on node-2",
                        "facts": {"node": "node-2", "mem_pct": 95},
                        "voi": 0.85,
                    },
                )

                # 2) Low urgency / moderate VoI -> whisper_pool
                engine.commit_intention(
                    TypedIntention(
                        intent_id="i_whisper",
                        domain="research",
                        title="Arxiv quantization paper note",
                        scope="Surface quantization findings when discussing LLM inference",
                        pin=TriggerPin(
                            kind="time_window",
                            target="paper_digest",
                            predicate={"at": "2026-11-28T09:00:00Z"},
                        ),
                        salience=0.8,
                        urgency=0.3,
                        tags=("quantization", "llm", "inference"),
                    )
                )
                engine.register_probe(
                    "paper_digest",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "New FP4 quantization paper cuts inference latency by 32%",
                        "facts": {"speedup": "32%"},
                        "voi": 0.45,
                    },
                )

                # 3) Zero delta -> hold_silent
                engine.commit_intention(
                    TypedIntention(
                        intent_id="i_silent",
                        domain="life",
                        title="Weather drift probe",
                        scope="Check rain risk",
                        pin=TriggerPin(
                            kind="event_cue",
                            target="weather_check",
                            predicate={"event": "weather_check"},
                        ),
                        salience=0.5,
                        urgency=0.6,
                    )
                )
                engine.register_probe(
                    "weather_check",
                    lambda _intent: {
                        "has_delta": False,
                        "summary": "",
                        "facts": {},
                        "voi": 0.0,
                    },
                )

                # 4) MGR resolved card -> self_cancel
                engine.commit_intention(
                    TypedIntention(
                        intent_id="i_mgr_cancel",
                        domain="proj",
                        title="Follow up on CI release",
                        scope="Check if CI release merged",
                        pin=TriggerPin(
                            kind="time_window",
                            target="ci_probe",
                            predicate={"at": "2026-11-28T09:00:00Z"},
                        ),
                        cancel_cues=("already merged",),
                        salience=0.7,
                        urgency=0.8,
                    )
                )
                engine.register_probe(
                    "ci_probe",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "CI release pending check",
                        "facts": {},
                        "voi": 0.9,
                    },
                )

                # 5) Separate intention to test ingest_turn self-cancellation
                engine.commit_intention(
                    TypedIntention(
                        intent_id="i_turn_cancel",
                        domain="companion",
                        title="Remind about dentist appointment",
                        scope="Ask if dentist booked",
                        pin=TriggerPin(
                            kind="time_window",
                            target="dentist",
                            predicate={"at": "2026-11-29T09:00:00Z"},
                        ),
                        cancel_cues=("booked the dentist", "牙医约好了"),
                    )
                )

                report = engine.idle_tick(
                    now_iso="2026-11-28T10:00:00Z",
                    user_state="normal",
                    events=("alert_spike", "weather_check"),
                )
                self.assertEqual(report["due_count"], 4)
                self.assertEqual([x["intent"]["intent_id"] for x in report["break_seal"]], ["i_break"])
                self.assertEqual([x["intent"]["intent_id"] for x in report["whisper_pool"]], ["i_whisper"])
                self.assertEqual([x["intent"]["intent_id"] for x in report["hold_silent"]], ["i_silent"])
                self.assertEqual([x["intent"]["intent_id"] for x in report["self_cancel"]], ["i_mgr_cancel"])
                self.assertEqual(report["remaining_budget"], 4)

                # Surface deferred whisper in matching context & verify consumption
                surfaced = engine.whisper_for_context(
                    "We should optimize LLM inference latency with quantization",
                    domain="research",
                )
                self.assertEqual(len(surfaced), 1)
                self.assertEqual(surfaced[0]["intent_id"], "i_whisper")
                self.assertEqual(surfaced[0]["status"], "surfaced")
                self.assertEqual(
                    engine.whisper_for_context("LLM inference quantization", domain="research"),
                    [],
                )

                # ingest_turn cancels matching intention silently
                ingested = engine.ingest_turn(
                    "我刚刚把牙医约好了，下周二去。",
                    now_iso="2026-11-28T10:05:00Z",
                )
                self.assertEqual(ingested["cancelled_ids"], ["i_turn_cancel"])

                # resolve_intention enforces non-empty evidence_note for enacted
                with self.assertRaises(ValueError):
                    engine.resolve_intention("i_break", status="enacted", evidence_note="  ")
                resolved = engine.resolve_intention(
                    "i_break",
                    status="enacted",
                    evidence_note="User inspected node-2 and scaled memory.",
                    now_iso="2026-11-28T10:10:00Z",
                )
                self.assertEqual(resolved.status, "enacted")

                # Feedback self-calibrates threshold
                fb = engine.record_feedback("infra", "dismissed", now_iso="2026-11-28T10:11:00Z")
                self.assertAlmostEqual(fb["threshold"], 0.40, places=5)

    def test_sync_foresight_cards_and_terminal_idempotency(self) -> None:
        bridge = _StubCardBridge(
            foresight=[
                {
                    "card_id": "card_fs_01",
                    "domain": "proj",
                    "title": "v2.0 release freeze",
                    "foresight_note": "Verify changelog before freeze deadline",
                    "foresight_until": "2026-11-30T18:00:00Z",
                    "tags": ["release", "v2"],
                    "urgency": 0.75,
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=Path(tmp) / "h", card_bridge=bridge) as engine:
                synced = engine.sync_foresight_cards(now_iso="2026-11-28T10:00:00Z")
                self.assertEqual(len(synced), 1)
                self.assertEqual(synced[0].intent_id, "foresight:card_fs_01")
                self.assertEqual(synced[0].pin.kind, "time_window")
                self.assertEqual(synced[0].pin.expires_at, "2026-11-30T18:00:00Z")
                self.assertEqual(synced[0].source_card_id, "card_fs_01")

                # Enact it and ensure re-sync does not resurrect terminal intention
                engine.resolve_intention(
                    "foresight:card_fs_01",
                    status="enacted",
                    evidence_note="Changelog verified.",
                    now_iso="2026-11-28T11:00:00Z",
                )
                resynced = engine.sync_foresight_cards(now_iso="2026-11-28T12:00:00Z")
                self.assertEqual(resynced, [])
                self.assertEqual(engine.cylinder.get("foresight:card_fs_01").status, "enacted")  # type: ignore[union-attr]


class TestReijiBridge(unittest.TestCase):
    """Verify lazy Reiji-Maigo bridge integration, plugin wiring, and standalone fallback."""

    def test_reiji_bridge_projects_foresight_and_recalls_cards(self) -> None:
        fake_reiji = _FakeReijiEngine(
            cards=[
                {
                    "card_id": "c_active_fs",
                    "domain": "infra",
                    "title": "TLS cert renewal",
                    "summary": "Renew wildcard certificate before expiry",
                    "status": "active",
                    "tags": ["tls", "cert"],
                    "foresight_note": "Renew wildcard certificate",
                    "foresight_until": "2026-12-05T00:00:00Z",
                },
                {
                    "card_id": "c_revoked_fs",
                    "domain": "infra",
                    "title": "Old revoked cert",
                    "status": "revoked",
                    "foresight_until": "2026-12-05T00:00:00Z",
                },
            ]
        )
        bridge = ReijiCardBridge(engine=fake_reiji)
        plugin = ReijiBridgePlugin(bridge=bridge)

        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=Path(tmp) / "h") as engine:
                rec = engine.kernel.register_plugin(plugin)
                self.assertEqual(rec.status, "loaded")
                self.assertIs(engine.kernel.get_provider("card_bridge"), bridge)

                synced = engine.sync_foresight_cards(now_iso="2026-11-28T10:00:00Z")
                self.assertEqual([i.intent_id for i in synced], ["foresight:c_active_fs"])

                recalled = bridge.recall_cards("wildcard certificate TLS", domain="infra")
                self.assertEqual(len(recalled), 1)
                self.assertEqual(recalled[0]["card_id"], "c_active_fs")

    def test_reiji_bridge_degrades_cleanly_when_unavailable(self) -> None:
        bridge = ReijiCardBridge()
        bridge._import_failed = True
        self.assertFalse(bridge.is_available)
        self.assertEqual(bridge.recall_cards("anything"), [])
        self.assertEqual(bridge.list_foresight_cards(now_iso="2026-11-28T10:00:00Z"), [])

    def test_reiji_bridge_supports_real_reiji_memory_engine_contract(self) -> None:
        from contextlib import contextmanager
        import sqlite3

        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE TABLE memory_cards (card_id TEXT PRIMARY KEY, domain TEXT, lifecycle_status TEXT)"
        )
        conn.executemany(
            "INSERT INTO memory_cards VALUES (?, ?, ?)",
            [
                ("c_live_fs", "proj", "active"),
                ("c_revoked_fs", "proj", "revoked"),
                ("c_expired_fs", "proj", "active"),
            ],
        )
        cards_by_id: dict[str, dict[str, Any]] = {
            "c_live_fs": {
                "card_id": "c_live_fs",
                "domain": "proj",
                "title": "Rasen ecosystem launch",
                "lifecycle_status": "active",
                "valid_from": "2026-11-28T00:00:00Z",
                "valid_to": None,
                "tags": ["rasen", "launch"],
                "state": {"summary": "Verify quad-host integration before push"},
                "foresight_note": "Verify quad-host integration",
                "foresight_until": "2027-01-01T00:00:00Z",
            },
            "c_revoked_fs": {
                "card_id": "c_revoked_fs",
                "domain": "proj",
                "title": "Revoked launch reminder",
                "lifecycle_status": "revoked",
                "valid_from": "2026-11-01T00:00:00Z",
                "valid_to": "2026-11-20T00:00:00Z",
                "tags": ["rasen"],
                "state": {"status": "active", "summary": "Stale"},
                "foresight_note": "Should never surface",
                "foresight_until": "2027-01-01T00:00:00Z",
            },
            "c_expired_fs": {
                "card_id": "c_expired_fs",
                "domain": "proj",
                "title": "Expired foresight",
                "lifecycle_status": "active",
                "valid_from": "2026-10-01T00:00:00Z",
                "valid_to": None,
                "tags": ["rasen"],
                "state": {"summary": "Old horizon"},
                "foresight_note": "Expired",
                "foresight_until": "2026-11-01T00:00:00Z",
            },
        }

        class _DbAdapter:
            @contextmanager
            def read_connection(self) -> Any:
                yield conn

        class _CardObj:
            def __init__(self, payload: dict[str, Any]) -> None:
                self._payload = payload

            def to_dict(self) -> dict[str, Any]:
                return dict(self._payload)

        class _RealLikeCardStore:
            def get_card(self, card_id: str) -> Any:
                raw = cards_by_id.get(card_id)
                return _CardObj(raw) if raw is not None else None

            def recall_level1(
                self,
                domain: str | None,
                query_tags: Any,
                *,
                min_tag_hits: int = 1,
                top_k: int = 3,
            ) -> list[Any]:
                qset = {str(t).lower() for t in query_tags}
                hits: list[Any] = []
                for raw in cards_by_id.values():
                    if raw["lifecycle_status"] != "active":
                        continue
                    if domain is not None and raw["domain"] != domain:
                        continue
                    if len(qset & {t.lower() for t in raw["tags"]}) >= min_tag_hits:
                        hits.append(_CardObj(raw))
                return hits[:top_k]

        class _RealLikeReijiEngine:
            def __init__(self) -> None:
                self.db = _DbAdapter()
                self.cards = _RealLikeCardStore()

            def recall_cards(
                self,
                domain: str | None,
                query_tags: Any,
                *,
                min_tag_hits: int = 1,
                top_k: int = 3,
            ) -> list[Any]:
                return self.cards.recall_level1(
                    domain, query_tags, min_tag_hits=min_tag_hits, top_k=top_k
                )

        try:
            bridge = ReijiCardBridge(engine=_RealLikeReijiEngine())
            foresights = bridge.list_foresight_cards(now_iso="2026-11-28T10:00:00Z")
            self.assertEqual([c["card_id"] for c in foresights], ["c_live_fs"])
            self.assertEqual(foresights[0]["status"], "active")

            recalled_by_tag = bridge.recall_cards("rasen launch", domain="proj", top_k=5)
            self.assertEqual(recalled_by_tag[0]["card_id"], "c_live_fs")

            recalled_by_text = bridge.recall_cards("quad-host integration", domain="proj", top_k=5)
            self.assertEqual(recalled_by_text[0]["card_id"], "c_live_fs")
        finally:
            conn.close()

    def test_reiji_bridge_live_integration_when_reiji_installed(self) -> None:
        try:
            import reiji_maigo
        except ImportError:
            self.skipTest("reiji_maigo not installed in standalone environment")

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            bridge = ReijiCardBridge(home=root / "reiji_home", load_plugins=False)
            try:
                self.assertTrue(bridge.is_available)
                reiji_eng = bridge._get_engine()
                span = reiji_maigo.SourceSpan(episode_id="ep_live_bridge", turn_start=1, turn_end=1)
                active_card = reiji_eng.cards.create_card(
                    domain="proj",
                    card_type="Foresight",
                    title="Live Reiji Foresight",
                    state={"summary": "Sync foresight intention into RasenEngine"},
                    tags=("rasen", "foresight"),
                    spans=(span,),
                    foresight_note="Verify live bridge projection",
                    foresight_until="2027-01-01T00:00:00Z",
                )
                revoked_card = reiji_eng.cards.create_card(
                    domain="proj",
                    card_type="Foresight",
                    title="Revoked Reiji Foresight",
                    state={"summary": "Must be filtered"},
                    tags=("rasen", "revoked"),
                    spans=(span,),
                    foresight_note="Should stay hidden",
                    foresight_until="2027-01-01T00:00:00Z",
                )
                reiji_eng.cards.revoke_card(revoked_card.card_id, now_iso="2026-11-28T09:00:00Z")

                foresights = bridge.list_foresight_cards(now_iso="2026-11-28T10:00:00Z")
                self.assertEqual([c["card_id"] for c in foresights], [active_card.card_id])

                recalled = bridge.recall_cards("rasen foresight", domain="proj", top_k=5)
                self.assertEqual([c["card_id"] for c in recalled], [active_card.card_id])

                with RasenEngine(home=root / "rasen_home", card_bridge=bridge) as engine:
                    synced = engine.sync_foresight_cards(now_iso="2026-11-28T10:00:00Z")
                    self.assertEqual([i.intent_id for i in synced], [f"foresight:{active_card.card_id}"])
            finally:
                bridge.close()


class TestShinobuBridge(unittest.TestCase):
    """Verify duck-typed ShinobuPlugin tools, CLI registration, and hooks."""

    def test_shinobu_plugin_five_tools_hooks_and_cli(self) -> None:
        import os
        from unittest.mock import patch

        env_patcher = patch.dict(os.environ, {}, clear=False)
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        os.environ.pop("RASEN_FUUKIN_HOME", None)
        with tempfile.TemporaryDirectory() as tmp:
            kernel = _MockShinobuKernel(home=Path(tmp) / "shinobu_home")
            plugin = create_plugin(load_plugins=False, async_ingest=False)
            try:
                tools = plugin.register_tools(kernel)
                self.assertEqual(
                    {t.name for t in tools},
                    {
                        "rasen_commit_intent",
                        "rasen_whisper_surface",
                        "rasen_idle_tick",
                        "rasen_resolve_intent",
                        "rasen_pulse",
                    },
                )

                # 1. rasen_commit_intent
                commit_res = json.loads(
                    kernel.tools["rasen_commit_intent"].handler(
                        intent_id="sh_intent_1",
                        domain="research",
                        title="Check KV cache benchmark",
                        scope="Surface KV cache numbers when discussing throughput",
                        pin_kind="time_window",
                        pin_target="kv_bench",
                        pin_predicate={"at": "2026-11-28T09:00:00Z"},
                        cancel_cues=["benchmark finished"],
                        tags=["kv", "cache", "benchmark"],
                        salience=0.85,
                        urgency=0.35,
                    )
                )
                self.assertTrue(commit_res["ok"])
                self.assertEqual(commit_res["intention"]["intent_id"], "sh_intent_1")

                # 2. rasen_idle_tick (low urgency -> whisper_pool)
                tick_res = json.loads(
                    kernel.tools["rasen_idle_tick"].handler(
                        now_iso="2026-11-28T10:00:00Z",
                        user_state="normal",
                    )
                )
                self.assertTrue(tick_res["ok"])
                self.assertEqual(len(tick_res["report"]["whisper_pool"]), 1)

                # 3. rasen_whisper_surface
                whisper_res = json.loads(
                    kernel.tools["rasen_whisper_surface"].handler(
                        context_text="Let us review KV cache benchmark throughput",
                        domain="research",
                    )
                )
                self.assertTrue(whisper_res["ok"])
                self.assertEqual(whisper_res["count"], 1)

                # 4. rasen_resolve_intent
                resolve_res = json.loads(
                    kernel.tools["rasen_resolve_intent"].handler(
                        intent_id="sh_intent_1",
                        status="enacted",
                        evidence_note="Shared KV cache benchmark summary.",
                        now_iso="2026-11-28T10:05:00Z",
                    )
                )
                self.assertTrue(resolve_res["ok"])
                self.assertEqual(resolve_res["intention"]["status"], "enacted")

                # 5. rasen_pulse
                pulse_res = json.loads(
                    kernel.tools["rasen_pulse"].handler(now_iso="2026-11-28T10:06:00Z")
                )
                self.assertTrue(pulse_res["ok"])
                self.assertEqual(pulse_res["status"]["intentions_total"], 1)

                # Hooks: done event triggers silent self-cancellation
                kernel.tools["rasen_commit_intent"].handler(
                    intent_id="sh_intent_cancel",
                    domain="proj",
                    title="Remind PR review",
                    scope="Check PR review",
                    pin_kind="time_window",
                    pin_target="pr_watch",
                    pin_predicate={"at": "2026-11-29T09:00:00Z"},
                    cancel_cues=["pr merged"],
                )
                bus = HookBus()
                plugin.register_hooks(bus)
                emit_res = bus.emit("done", {"user_message": "Good news, the PR merged cleanly."})
                self.assertTrue(emit_res.ok)
                self.assertEqual(emit_res.results[0]["cancelled_ids"], ["sh_intent_cancel"])

                # CLI subcommand registration
                root_parser = argparse.ArgumentParser()
                subparsers = root_parser.add_subparsers(dest="cmd")
                plugin.register_cli(subparsers)
                parsed = root_parser.parse_args(["rasen", "status", "--json"])
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc = parsed.func(parsed)
                self.assertEqual(rc, 0)
                self.assertIn("intentions_total", json.loads(out_buf.getvalue()))
            finally:
                plugin.close()


class TestMCPStdioServer(unittest.TestCase):
    """Verify Stdio MCP server across both NDJSON and Content-Length framing."""

    def test_mcp_ndjson_framing_all_five_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=Path(tmp) / "mcp_ndjson") as engine:
                server = RasenMCPServer(engine, framing="auto")
                requests = [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "rasen_commit_intent",
                            "arguments": {
                                "intent_id": "mcp_i1",
                                "domain": "proj",
                                "title": "Deploy staging check",
                                "scope": "Verify staging deploy health",
                                "pin_kind": "time_window",
                                "pin_target": "staging",
                                "pin_predicate": {"at": "2026-11-28T08:00:00Z"},
                                "tags": ["staging", "deploy"],
                                "salience": 0.9,
                                "urgency": 0.3,
                            },
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "rasen_idle_tick",
                            "arguments": {"now_iso": "2026-11-28T09:00:00Z"},
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "rasen_whisper_surface",
                            "arguments": {"context_text": "Checking staging deploy status"},
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {
                            "name": "rasen_resolve_intent",
                            "arguments": {
                                "intent_id": "mcp_i1",
                                "status": "enacted",
                                "evidence_note": "Staging deploy verified green.",
                                "now_iso": "2026-11-28T09:10:00Z",
                            },
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {"name": "rasen_pulse", "arguments": {}},
                    },
                ]
                in_bytes = "\n".join(json.dumps(req) for req in requests).encode("utf-8") + b"\n"
                out_stream = io.BytesIO()
                rc = server.serve(io.BytesIO(in_bytes), out_stream)
                self.assertEqual(rc, 0)

                lines = [ln for ln in out_stream.getvalue().decode("utf-8").splitlines() if ln.strip()]
                self.assertEqual(len(lines), 7)  # notification yields no response
                responses = [json.loads(ln) for ln in lines]

                self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "rasen-fuukin")
                tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
                self.assertEqual(
                    tool_names,
                    {
                        "rasen_commit_intent",
                        "rasen_whisper_surface",
                        "rasen_idle_tick",
                        "rasen_resolve_intent",
                        "rasen_pulse",
                    },
                )
                for resp in responses[2:]:
                    self.assertFalse(resp["result"]["isError"])
                    body = json.loads(resp["result"]["content"][0]["text"])
                    self.assertTrue(body["ok"])

                whisper_body = json.loads(responses[4]["result"]["content"][0]["text"])
                self.assertEqual(whisper_body["count"], 1)

    def test_mcp_content_length_framing_and_error_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=Path(tmp) / "mcp_cl") as engine:
                server = RasenMCPServer(engine, framing="auto")
                in_bytes = b"".join(
                    [
                        _encode_content_length({"jsonrpc": "2.0", "id": 10, "method": "ping"}),
                        _encode_content_length(
                            {
                                "jsonrpc": "2.0",
                                "id": 11,
                                "method": "tools/call",
                                "params": {"name": "rasen_pulse", "arguments": {}},
                            }
                        ),
                        _encode_content_length(
                            {
                                "jsonrpc": "2.0",
                                "id": 12,
                                "method": "tools/call",
                                "params": {
                                    "name": "rasen_resolve_intent",
                                    "arguments": {"intent_id": "missing_id", "evidence_note": "x"},
                                },
                            }
                        ),
                        _encode_content_length({"jsonrpc": "2.0", "id": 13, "method": "unknown/method"}),
                    ]
                )
                out_stream = io.BytesIO()
                rc = server.serve(io.BytesIO(in_bytes), out_stream)
                self.assertEqual(rc, 0)

                decoded = _decode_content_length_stream(out_stream.getvalue())
                self.assertEqual([m["id"] for m in decoded], [10, 11, 12, 13])
                self.assertEqual(decoded[0]["result"], {})
                self.assertFalse(decoded[1]["result"]["isError"])
                self.assertTrue(decoded[2]["result"]["isError"])
                self.assertEqual(decoded[3]["error"]["code"], -32601)


class TestRasenCLI(unittest.TestCase):
    """Verify rasen CLI subcommands: status, pin, tick, whisper, feedback."""

    def _run_cli(self, argv: list[str]) -> tuple[int, dict[str, Any]]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(argv)
        return rc, json.loads(buf.getvalue())

    def test_cli_full_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = str(Path(tmp) / "cli_home")
            base = ["--home", home, "--json"]

            rc, status0 = self._run_cli([*base, "status", "--now", "2026-11-28T09:00:00Z"])
            self.assertEqual(rc, 0)
            self.assertEqual(status0["intentions_total"], 0)

            rc, pinned = self._run_cli(
                [
                    *base,
                    "pin",
                    "--id",
                    "cli_1",
                    "--domain",
                    "research",
                    "--title",
                    "Compiler fusion benchmark",
                    "--scope",
                    "Surface compiler fusion numbers",
                    "--kind",
                    "time_window",
                    "--target",
                    "fusion",
                    "--predicate",
                    '{"at": "2026-11-28T08:00:00Z"}',
                    "--tag",
                    "compiler",
                    "--tag",
                    "fusion",
                    "--salience",
                    "0.85",
                    "--urgency",
                    "0.35",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(pinned["intention"]["intent_id"], "cli_1")

            rc, tick = self._run_cli(
                [*base, "tick", "--now", "2026-11-28T09:00:00Z", "--user-state", "normal"]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(tick["whisper_pool"]), 1)

            rc, whisper = self._run_cli(
                [*base, "whisper", "Discussing compiler fusion performance", "--domain", "research"]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(whisper["count"], 1)
            self.assertEqual(whisper["whispers"][0]["intent_id"], "cli_1")

            rc, fb = self._run_cli(
                [
                    *base,
                    "feedback",
                    "--domain",
                    "research",
                    "--kind",
                    "accepted",
                    "--now",
                    "2026-11-28T09:05:00Z",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertAlmostEqual(fb["threshold"], 0.26, places=5)


class TestCleanRoomGate(unittest.TestCase):
    """Static clean-room scan and dual-mode plugin switch gate across rasen_fuukin."""

    def test_clean_room_zero_leaks_and_stdlib_only_top_level_imports(self) -> None:
        py_files = sorted(PKG_ROOT.rglob("*.py"))
        self.assertGreater(len(py_files), 0)

        # Build forbidden tokens dynamically so this test file stays clean too.
        forbidden_path_patterns = [
            re.compile(r"[A-Za-z]:\\\\Users\\\\", re.IGNORECASE),
            re.compile(r"[A-Za-z]:/Users/", re.IGNORECASE),
            re.compile(r"/Users/[A-Za-z0-9._-]+"),
            re.compile(r"/home/[A-Za-z0-9._-]+"),
            re.compile(r"AppData", re.IGNORECASE),
        ]
        forbidden_private_tokens = (
            "shinobu" + "_private",
            "orion" + "_private",
            "acerola" + "_orion",
        )
        allowed_top_modules = set(sys.stdlib_module_names) | {"__future__", "rasen_fuukin"}

        for py_file in py_files:
            source = py_file.read_text(encoding="utf-8")
            rel = py_file.relative_to(REPO_ROOT)

            for pattern in forbidden_path_patterns:
                self.assertIsNone(
                    pattern.search(source),
                    f"Host path leak detected in {rel}: pattern={pattern.pattern}",
                )

            lower_src = source.lower()
            for token in forbidden_private_tokens:
                self.assertNotIn(
                    token,
                    lower_src,
                    f"Private package token {token!r} leaked in {rel}",
                )

            tree = ast.parse(source, filename=str(py_file))
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertIn(
                            top,
                            allowed_top_modules,
                            f"Non-stdlib top-level import {alias.name!r} in {rel}",
                        )
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        continue
                    module_name = node.module or ""
                    top = module_name.split(".", 1)[0]
                    self.assertIn(
                        top,
                        allowed_top_modules,
                        f"Non-stdlib top-level from-import {module_name!r} in {rel}",
                    )

    def test_dual_mode_plugin_env_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_flag = os.environ.get("RASEN_FUUKIN_DISABLE_PLUGINS", "").strip().lower()
            expected_disabled = env_flag in {"1", "true", "yes", "on"}
            with RasenEngine(home=Path(tmp) / "env_gate") as engine:
                self.assertEqual(engine.kernel.plugins_disabled, expected_disabled)
            with RasenEngine(home=Path(tmp) / "bare", env={"RASEN_FUUKIN_DISABLE_PLUGINS": "1"}) as bare:
                self.assertTrue(bare.kernel.plugins_disabled)
            with RasenEngine(home=Path(tmp) / "enabled", env={"RASEN_FUUKIN_DISABLE_PLUGINS": "0"}) as enabled:
                self.assertFalse(enabled.kernel.plugins_disabled)


class TestReijiBridgeZeroOverlapMGRRegression(unittest.TestCase):
    def test_reiji_bridge_returns_empty_on_zero_lexical_overlap_and_preserves_empty_query(self) -> None:
        from rasen_fuukin.core import StagedBriefing, TriggerPin, TypedIntention
        from rasen_fuukin.gate import VoICalibrationGate

        class _StaticCardsEngine:
            def __init__(self, cards: list[dict[str, object]]) -> None:
                self._cards = cards

            def list_cards(self, *, domain: str | None = None) -> list[dict[str, object]]:
                if domain is None:
                    return list(self._cards)
                return [c for c in self._cards if c.get("domain") == domain]

        reiji_engine = _StaticCardsEngine(
            [
                {
                    "card_id": "c_unrelated_done",
                    "domain": "proj",
                    "status": "resolved",
                    "summary": "Quarterly tax filing completed and archived",
                    "tags": ["finance", "resolved"],
                },
                {
                    "card_id": "c_ci_done",
                    "domain": "proj",
                    "status": "resolved",
                    "summary": "CI pipeline build green on main branch",
                    "tags": ["ci", "resolved"],
                },
            ]
        )
        bridge = ReijiCardBridge(engine=reiji_engine)

        # Non-empty query with zero overlap must NOT fall back to unrelated domain cards.
        self.assertEqual(
            bridge.recall_cards("kubernetes ingress tls renewal", domain="proj", top_k=5),
            [],
        )
        # Empty / whitespace query still returns up to top_k domain candidates.
        self.assertEqual(len(bridge.recall_cards("   ", domain="proj", top_k=1)), 1)

        with tempfile.TemporaryDirectory() as tmp:
            gate = VoICalibrationGate(Path(tmp) / "gate.sqlite3", card_bridge=bridge)
            try:
                unrelated_intent = TypedIntention(
                    intent_id="int-k8s-new",
                    domain="proj",
                    title="Renew kubernetes ingress TLS",
                    scope="cluster:prod-eu",
                    pin=TriggerPin(kind="state_delta", target="k8s/tls", predicate={"days_left": 5}),
                    tags=("kubernetes", "tls"),
                    salience=0.8,
                    urgency=0.85,
                )
                unrelated_briefing = StagedBriefing(
                    intent_id="int-k8s-new",
                    has_delta=True,
                    delta_summary="Ingress certificate expires in 5 days",
                    raw_facts={"days_left": 5},
                    estimated_voi=0.85,
                    staged_at="2026-11-29T01:00:00Z",
                )
                decision_unrelated = gate.evaluate(
                    unrelated_intent,
                    unrelated_briefing,
                    now_iso="2026-11-29T01:00:00Z",
                    user_state="normal",
                )
                self.assertNotEqual(decision_unrelated.outcome, "self_cancel")
                self.assertEqual(decision_unrelated.outcome, "break_seal")

                related_intent = TypedIntention(
                    intent_id="int-ci-old",
                    domain="proj",
                    title="Watch CI pipeline build",
                    scope="repo:rasen-fuukin",
                    pin=TriggerPin(kind="state_delta", target="ci/main", predicate={"status": "failed"}),
                    tags=("ci",),
                    salience=0.8,
                    urgency=0.85,
                )
                related_briefing = StagedBriefing(
                    intent_id="int-ci-old",
                    has_delta=True,
                    delta_summary="CI build failed on main",
                    raw_facts={"status": "failed"},
                    estimated_voi=0.85,
                    staged_at="2026-11-29T01:05:00Z",
                )
                decision_related = gate.evaluate(
                    related_intent,
                    related_briefing,
                    now_iso="2026-11-29T01:05:00Z",
                    user_state="normal",
                )
                self.assertEqual(decision_related.outcome, "self_cancel")
                self.assertIn("c_ci_done", decision_related.reason)
            finally:
                gate.close()


class TestRound3EngineHardening(unittest.TestCase):
    """Regression tests for T06: budget non-leakage, hot import rewire, and locked status."""

    def test_circuit_breaker_degradation_and_state_race_do_not_leak_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(
                home=Path(tmp) / "budget_home",
                max_daily_budget=2,
                load_plugins=False,
            ) as engine:
                ts = "2026-11-29T02:00:00Z"

                # 1) Circuit breaker trips -> degrades to whisper_pool with zero budget spend
                engine.commit_intention(
                    TypedIntention(
                        intent_id="i_cb_trip",
                        domain="infra",
                        title="Cluster alert tripped",
                        scope="Verify no budget leak on circuit breaker trip",
                        pin=TriggerPin(
                            kind="event_cue",
                            target="cb_probe",
                            predicate={"event": "cb_probe"},
                        ),
                        salience=0.9,
                        urgency=0.9,
                    )
                )
                engine.register_probe(
                    "cb_probe",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "Critical node alert",
                        "facts": {"node": "n1"},
                        "voi": 0.9,
                    },
                )
                orig_allow = engine.circuit_breaker.allow_break_seal
                engine.circuit_breaker.allow_break_seal = (  # type: ignore[method-assign]
                    lambda _iid, _epoch: (False, "simulated_trip")
                )
                try:
                    rep1 = engine.idle_tick(now_iso=ts, user_state="normal", events=("cb_probe",))
                finally:
                    engine.circuit_breaker.allow_break_seal = orig_allow  # type: ignore[method-assign]

                self.assertEqual(rep1["break_seal"], [])
                self.assertEqual(rep1["circuit_breaker_tripped"], ["i_cb_trip"])
                self.assertEqual(len(rep1["whisper_pool"]), 1)
                self.assertEqual(rep1["remaining_budget"], 2)

                # 2) Concurrent state transition between evaluate and transaction -> no budget leak
                engine.commit_intention(
                    TypedIntention(
                        intent_id="i_raced",
                        domain="infra",
                        title="Raced intention",
                        scope="Resolved before transaction acquires lock",
                        pin=TriggerPin(
                            kind="event_cue",
                            target="race_probe",
                            predicate={"event": "race_probe"},
                        ),
                        salience=0.9,
                        urgency=0.9,
                    )
                )
                engine.register_probe(
                    "race_probe",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "Alert before race resolution",
                        "facts": {},
                        "voi": 0.9,
                    },
                )
                orig_eval = engine.gate.evaluate

                def _eval_with_race(*args: Any, **kwargs: Any) -> Any:
                    dec = orig_eval(*args, **kwargs)
                    engine.resolve_intention(
                        "i_raced",
                        status="enacted",
                        evidence_note="Resolved concurrently before tx.",
                        now_iso=ts,
                    )
                    return dec

                engine.gate.evaluate = _eval_with_race  # type: ignore[method-assign]
                try:
                    rep2 = engine.idle_tick(now_iso=ts, user_state="normal", events=("race_probe",))
                finally:
                    engine.gate.evaluate = orig_eval  # type: ignore[method-assign]

                self.assertEqual(rep2["break_seal"], [])
                self.assertEqual(rep2["remaining_budget"], 2)

                # 3) Concurrent budget exhaustion between evaluate and tx -> smooth whisper_pool fallback
                engine.commit_intention(
                    TypedIntention(
                        intent_id="i_budget_race",
                        domain="infra",
                        title="Budget race intention",
                        scope="Budget consumed concurrently before tx",
                        pin=TriggerPin(
                            kind="event_cue",
                            target="budget_race_probe",
                            predicate={"event": "budget_race_probe"},
                        ),
                        salience=0.9,
                        urgency=0.9,
                    )
                )
                engine.register_probe(
                    "budget_race_probe",
                    lambda _intent: {
                        "has_delta": True,
                        "summary": "Alert encountering exhausted budget in tx",
                        "facts": {},
                        "voi": 0.9,
                    },
                )

                def _eval_and_drain_budget(intent: TypedIntention, briefing: Any, **kwargs: Any) -> Any:
                    dec = orig_eval(intent, briefing, **kwargs)
                    # Simulate other workers draining the remaining 2 units before tx runs
                    engine.gate.commit_interruption(intent, dec, now_iso=ts, user_state="normal")
                    engine.gate.commit_interruption(intent, dec, now_iso=ts, user_state="normal")
                    return dec

                engine.gate.evaluate = _eval_and_drain_budget  # type: ignore[method-assign]
                try:
                    rep3 = engine.idle_tick(
                        now_iso=ts,
                        user_state="normal",
                        events=("budget_race_probe",),
                    )
                finally:
                    engine.gate.evaluate = orig_eval  # type: ignore[method-assign]

                self.assertEqual(rep3["break_seal"], [])
                self.assertEqual(len(rep3["whisper_pool"]), 1)
                self.assertEqual(
                    rep3["whisper_pool"][0]["decision"]["reason"],
                    "budget_exhausted_whisper_pool",
                )
                self.assertEqual(rep3["remaining_budget"], 0)

    def test_import_bundle_overwrite_reattaches_builtin_probes_and_reconnects_auto_bridge(self) -> None:
        from unittest import mock
        from rasen_fuukin.plugins import probes as builtin_probes_mod

        class _FakeAutoReijiBridge:
            instances: list["_FakeAutoReijiBridge"] = []

            def __init__(self, *, home: Path | None = None) -> None:
                self._home = home
                self.closed = False
                self.is_available = True
                self.instances.append(self)

            def recall_cards(
                self,
                query: str,
                *,
                domain: str | None = None,
                top_k: int = 5,
            ) -> list[dict[str, Any]]:
                if self.closed:
                    raise RuntimeError("closed auto bridge")
                return []

            def list_foresight_cards(self, *, now_iso: str | None = None) -> list[dict[str, Any]]:
                if self.closed:
                    raise RuntimeError("closed auto bridge")
                return []

            def close(self) -> None:
                self.closed = True

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "rasen_import_home"
            bundle_path = root / "backup.zip"

            with mock.patch(
                "rasen_fuukin.bridges.reiji.ReijiCardBridge",
                _FakeAutoReijiBridge,
            ), mock.patch.object(
                builtin_probes_mod,
                "attach_builtin_probes",
                wraps=builtin_probes_mod.attach_builtin_probes,
            ) as spy_attach:
                with RasenEngine(home=home, env={"RASEN_FUUKIN_DISABLE_PLUGINS": "0"}) as engine:
                    self.assertTrue(engine.builtin_probes_attached)
                    self.assertEqual(len(_FakeAutoReijiBridge.instances), 1)
                    old_bridge = engine._auto_card_bridge
                    self.assertIsNotNone(old_bridge)
                    old_hub = engine.db_hub

                    engine.commit_intention(
                        TypedIntention(
                            intent_id="i_imported",
                            domain="proj",
                            title="Imported check",
                            scope="Check after hot overwrite import",
                            pin=TriggerPin(
                                kind="time_window",
                                target="stale_audit_probe",
                                predicate={"at": "2026-11-28T08:00:00Z"},
                            ),
                            salience=0.7,
                            urgency=0.3,
                        )
                    )
                    engine.export_bundle(bundle_path)
                    attach_calls_before = spy_attach.call_count

                    engine.import_bundle(bundle_path, overwrite=True)

                    self.assertIsNot(engine.db_hub, old_hub)
                    self.assertEqual(spy_attach.call_count, attach_calls_before + 1)
                    self.assertIs(spy_attach.call_args.kwargs.get("hub"), engine.db_hub)

                    # Auto bridge was closed during overwrite and cleanly reconnected + wired into gate
                    self.assertTrue(old_bridge.closed)  # type: ignore[union-attr]
                    self.assertEqual(len(_FakeAutoReijiBridge.instances), 2)
                    new_bridge = engine._auto_card_bridge
                    self.assertIsNotNone(new_bridge)
                    self.assertIsNot(new_bridge, old_bridge)
                    self.assertFalse(new_bridge.closed)  # type: ignore[union-attr]
                    self.assertIs(engine.kernel.get_provider("card_bridge"), new_bridge)
                    self.assertIs(engine.gate._reviewer._card_bridge, new_bridge)

                    # Builtin probes & reconnected bridge work without closed-DB errors
                    status = engine.status(now_iso="2026-11-29T02:10:00Z")
                    self.assertEqual(status["intentions_total"], 1)
                    self.assertTrue(status["card_bridge_connected"])
                    tick = engine.idle_tick(now_iso="2026-11-29T02:10:00Z", user_state="normal")
                    self.assertEqual(tick["due_count"], 1)
                    self.assertEqual(engine.sync_foresight_cards(now_iso="2026-11-29T02:10:00Z"), [])

    def test_status_reads_schema_version_under_db_hub_lock(self) -> None:
        from contextlib import contextmanager
        from unittest import mock
        from rasen_fuukin import engine as engine_mod

        with tempfile.TemporaryDirectory() as tmp:
            with RasenEngine(home=Path(tmp) / "status_lock_home", load_plugins=False) as engine:
                lock_depth = 0
                observed_depths: list[int] = []
                orig_locked = engine.db_hub.locked

                @contextmanager
                def _tracked_locked() -> Any:
                    nonlocal lock_depth
                    with orig_locked() as conn:
                        lock_depth += 1
                        try:
                            yield conn
                        finally:
                            lock_depth -= 1

                orig_get_schema_version = engine_mod.get_schema_version

                def _spy_get_schema_version(conn: Any) -> int:
                    observed_depths.append(lock_depth)
                    return orig_get_schema_version(conn)

                engine.db_hub.locked = _tracked_locked  # type: ignore[method-assign]
                try:
                    with mock.patch.object(
                        engine_mod,
                        "get_schema_version",
                        side_effect=_spy_get_schema_version,
                    ):
                        snapshot = engine.status(now_iso="2026-11-29T02:15:00Z")
                finally:
                    engine.db_hub.locked = orig_locked  # type: ignore[method-assign]

                self.assertGreaterEqual(snapshot["schema_version"], 1)
                self.assertEqual(observed_depths, [1])


if __name__ == "__main__":
    unittest.main()
