"""Round 5 regression tests for bootstrap_importer, mcp_stdio, and reiji bridge."""

from __future__ import annotations

from contextlib import contextmanager
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from typing import Any

from rasen_fuukin.bridges.mcp_stdio import (
    MAX_MESSAGE_BYTES,
    RasenMCPServer,
    _read_framed_message,
)
from rasen_fuukin.bridges.reiji import ReijiCardBridge
from rasen_fuukin.engine import RasenEngine
from rasen_fuukin.plugins.bootstrap_importer import RasenBootstrapImporter


class _GuardedConnProxy:
    """SQLite connection proxy that forbids executescript() and raw commit()."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def execute(self, sql: str, parameters: Any = ()) -> sqlite3.Cursor:
        return self._conn.execute(sql, parameters)

    def executescript(self, sql_script: str) -> sqlite3.Cursor:
        raise AssertionError("executescript() must not be called on db_hub connection")

    def commit(self) -> None:
        raise AssertionError("raw conn.commit() must not be called inside db_hub.transaction()")


class _RecordingDbHub:
    """Fake RasenSQLiteHub verifying all importer DB ops route through transaction()."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self.tx_count = 0
        self.depth = 0

    @contextmanager
    def transaction(self):
        with self.lock:
            self.tx_count += 1
            self.depth += 1
            sp_name = f"sp_{self.tx_count}"
            if self.depth == 1:
                self._conn.execute("BEGIN")
            else:
                self._conn.execute(f"SAVEPOINT {sp_name}")
            try:
                yield _GuardedConnProxy(self._conn)
            except BaseException:
                if self.depth == 1:
                    self._conn.execute("ROLLBACK")
                else:
                    self._conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                    self._conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                raise
            else:
                if self.depth == 1:
                    self._conn.execute("COMMIT")
                else:
                    self._conn.execute(f"RELEASE SAVEPOINT {sp_name}")
            finally:
                self.depth -= 1


class _FakeImporterEngine:
    """Minimal engine stub exposing db_hub and recording ingest_turn calls."""

    def __init__(self) -> None:
        self.db_hub = _RecordingDbHub()
        self.ingested: list[tuple[str, str]] = []

    def ingest_turn(
        self,
        text: str,
        *,
        now_iso: str,
        origin_trust: str = "user_explicit",
        auto_compile: bool = True,
        domain: str = "engineering",
    ) -> dict[str, Any]:
        # Validate ISO-8601 strictly just like real RasenEngine does.
        from datetime import datetime

        candidate = now_iso[:-1] + "+00:00" if now_iso.endswith(("Z", "z")) else now_iso
        datetime.fromisoformat(candidate)
        self.ingested.append((text, now_iso))
        return {"compiled_ids": [], "cancelled_ids": [], "blocked_count": 0}


class TestBootstrapImporterRound5(unittest.TestCase):
    def test_importer_uses_db_hub_transaction_without_executescript_or_raw_commit(self) -> None:
        engine = _FakeImporterEngine()
        self.addCleanup(engine.db_hub._conn.close)
        # Verify nested outer transaction is preserved when importer initializes & records fingerprints.
        with engine.db_hub.transaction() as outer_conn:
            outer_conn.execute("CREATE TABLE outer_probe (k TEXT)")
            outer_conn.execute("INSERT INTO outer_probe (k) VALUES ('before')")
            importer = RasenBootstrapImporter(engine)
            self.assertFalse(importer._has_fingerprint("fp-1"))
            importer._record_fingerprint(
                "fp-1", "transcript_jsonl", "demo.jsonl", "2026-04-01T00:00:00Z"
            )
            self.assertTrue(importer._has_fingerprint("fp-1"))
            outer_conn.execute("INSERT INTO outer_probe (k) VALUES ('after')")

        self.assertGreaterEqual(engine.db_hub.tx_count, 4)
        rows = engine.db_hub._conn.execute("SELECT k FROM outer_probe").fetchall()
        self.assertEqual([r[0] for r in rows], ["before", "after"])

    def test_real_engine_outer_transaction_survives_bootstrap_importer(self) -> None:
        engine = RasenEngine(db_path=":memory:")
        self.addCleanup(engine.close)
        hub = getattr(engine, "db_hub", None) or getattr(
            getattr(engine, "cylinder", None), "db_hub", None
        )
        if hub is not None and callable(getattr(hub, "transaction", None)):
            with hub.transaction() as conn:
                conn.execute("CREATE TABLE outer_real_probe (k TEXT)")
                conn.execute("INSERT INTO outer_real_probe (k) VALUES ('a')")
                importer = RasenBootstrapImporter(engine)
                importer._record_fingerprint(
                    "fp-real-1", "tasks", "T01", "2026-04-01T00:00:00Z"
                )
                self.assertTrue(importer._has_fingerprint("fp-real-1"))
                conn.execute("INSERT INTO outer_real_probe (k) VALUES ('b')")
            with hub.transaction() as conn:
                rows = conn.execute("SELECT k FROM outer_real_probe").fetchall()
            self.assertEqual([r[0] for r in rows], ["a", "b"])
        else:
            importer = RasenBootstrapImporter(engine)
            importer._record_fingerprint(
                "fp-real-1", "tasks", "T01", "2026-04-01T00:00:00Z"
            )
            self.assertTrue(importer._has_fingerprint("fp-real-1"))

    def test_jsonl_bad_turn_ts_falls_back_to_now_iso_without_aborting(self) -> None:
        engine = _FakeImporterEngine()
        self.addCleanup(engine.db_hub._conn.close)
        importer = RasenBootstrapImporter(engine)
        fallback_iso = "2026-04-10T08:00:00Z"

        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path = Path(tmpdir) / "transcript.jsonl"
            lines = [
                json.dumps(
                    {
                        "role": "user",
                        "content": "remember to check release notes tomorrow",
                        "timestamp": "not-a-valid-timestamp",
                    }
                ),
                json.dumps(
                    {
                        "role": "user",
                        "content": "also verify backup schedule on Friday",
                        "timestamp": "2026-99-99T25:99:99Z",
                    }
                ),
                json.dumps(
                    {
                        "role": "user",
                        "content": "valid timestamp turn after malformed ones",
                        "timestamp": "2026-04-09T12:30:00Z",
                    }
                ),
                json.dumps(
                    {
                        "role": "user",
                        "content": "naive iso timestamp turn",
                        "timestamp": "2026-04-09T14:00:00",
                    }
                ),
            ]
            jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            summary = importer.import_transcript_jsonl(
                jsonl_path, now_iso=fallback_iso
            )

        self.assertEqual(summary["imported"], 4)
        self.assertEqual(len(engine.ingested), 4)
        self.assertEqual(engine.ingested[0][1], fallback_iso)
        self.assertEqual(engine.ingested[1][1], fallback_iso)
        self.assertEqual(engine.ingested[2][1], "2026-04-09T12:30:00Z")
        self.assertEqual(engine.ingested[3][1], "2026-04-09T14:00:00Z")


class TestMcpStdioRound5(unittest.TestCase):
    def test_max_message_bytes_constant_and_oversized_rejection(self) -> None:
        self.assertEqual(MAX_MESSAGE_BYTES, 16 * 1024 * 1024)
        oversized_header = f"Content-Length: {MAX_MESSAGE_BYTES + 1}\r\n\r\n".encode("ascii")
        with self.assertRaises(ValueError) as ctx:
            _read_framed_message(io.BytesIO(oversized_header))
        self.assertEqual(getattr(ctx.exception, "detected_framing", None), "content-length")

    def test_auto_framing_preserves_content_length_on_parse_error_and_recovers(self) -> None:
        engine = RasenEngine(db_path=":memory:")
        self.addCleanup(engine.close)
        server = RasenMCPServer(engine, framing="auto")

        bad_body = b"{malformed-json"
        good_req = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}).encode("utf-8")
        wire_in = (
            f"Content-Length: {len(bad_body)}\r\n\r\n".encode("ascii")
            + bad_body
            + f"Content-Length: {len(good_req)}\r\n\r\n".encode("ascii")
            + good_req
        )
        out_buf = io.BytesIO()
        rc = server.serve(io.BytesIO(wire_in), out_buf)
        self.assertEqual(rc, 0)

        out_stream = io.BytesIO(out_buf.getvalue())
        first_msg, first_framing = _read_framed_message(out_stream)
        second_msg, second_framing = _read_framed_message(out_stream)

        self.assertEqual(first_framing, "content-length")
        assert first_msg is not None
        self.assertEqual(first_msg["error"]["code"], -32700)

        self.assertEqual(second_framing, "content-length")
        assert second_msg is not None
        self.assertEqual(second_msg["id"], 7)
        self.assertIn("result", second_msg)

    def test_auto_framing_oversized_content_length_replies_with_content_length_error(self) -> None:
        engine = RasenEngine(db_path=":memory:")
        self.addCleanup(engine.close)
        server = RasenMCPServer(engine, framing="auto")

        wire_in = f"Content-Length: {MAX_MESSAGE_BYTES + 100}\r\n\r\n".encode("ascii")
        out_buf = io.BytesIO()
        rc = server.serve(io.BytesIO(wire_in), out_buf)
        self.assertEqual(rc, 0)

        out_stream = io.BytesIO(out_buf.getvalue())
        err_msg, err_framing = _read_framed_message(out_stream)
        self.assertEqual(err_framing, "content-length")
        assert err_msg is not None
        self.assertEqual(err_msg["error"]["code"], -32700)

    def test_auto_framing_ndjson_parse_error_remains_ndjson(self) -> None:
        engine = RasenEngine(db_path=":memory:")
        self.addCleanup(engine.close)
        server = RasenMCPServer(engine, framing="auto")

        out_buf = io.BytesIO()
        rc = server.serve(io.BytesIO(b"{bad-ndjson\n"), out_buf)
        self.assertEqual(rc, 0)

        raw = out_buf.getvalue().decode("utf-8")
        self.assertFalse(raw.lower().startswith("content-length:"))
        parsed = json.loads(raw.strip())
        self.assertEqual(parsed["error"]["code"], -32700)


class TestReijiBridgeRound5(unittest.TestCase):
    def test_fetch_all_cards_gracefully_handles_typeerror_fallback_crash(self) -> None:
        class _BrokenListCardsEngine:
            def list_cards(self) -> list[Any]:
                raise RuntimeError("database unavailable")

        bridge = ReijiCardBridge(engine=_BrokenListCardsEngine())
        self.assertEqual(bridge._fetch_all_cards(_BrokenListCardsEngine()), [])
        self.assertEqual(bridge.list_foresight_cards(now_iso="2026-04-10T00:00:00Z"), [])

    def test_list_foresight_cards_direct_branch_handles_typeerror_fallback_crash(self) -> None:
        class _BrokenDirectForesightEngine:
            def list_foresight_cards(self) -> list[Any]:
                raise RuntimeError("direct call exploded")

            def list_cards(self) -> list[Any]:
                return [
                    {
                        "card_id": "fallback-ok",
                        "status": "active",
                        "foresight_until": "2026-04-20T00:00:00Z",
                    }
                ]

        bridge = ReijiCardBridge(engine=_BrokenDirectForesightEngine())
        cards = bridge.list_foresight_cards(now_iso="2026-04-10T00:00:00Z")
        self.assertEqual([c["card_id"] for c in cards], ["fallback-ok"])

    def test_list_foresight_cards_direct_branch_filters_inactive_and_expired_cards(self) -> None:
        class _LeakyDirectEngine:
            def list_foresight_cards(self, *, now_iso: str | None = None) -> list[dict[str, Any]]:
                return [
                    {
                        "card_id": "card-active-valid",
                        "status": "active",
                        "foresight_until": "2026-04-15T00:00:00Z",
                    },
                    {
                        "card_id": "card-revoked",
                        "status": "revoked",
                        "foresight_until": "2026-04-15T00:00:00Z",
                    },
                    {
                        "card_id": "card-superseded",
                        "status": "superseded",
                        "foresight_until": "2026-04-15T00:00:00Z",
                    },
                    {
                        "card_id": "card-expired",
                        "status": "active",
                        "foresight_until": "2026-04-01T00:00:00Z",
                    },
                    {
                        "card_id": "card-no-horizon",
                        "status": "active",
                        "foresight_until": "",
                    },
                ]

        bridge = ReijiCardBridge(engine=_LeakyDirectEngine())
        cards = bridge.list_foresight_cards(now_iso="2026-04-10T00:00:00Z")
        self.assertEqual([c["card_id"] for c in cards], ["card-active-valid"])


if __name__ == "__main__":
    unittest.main()
