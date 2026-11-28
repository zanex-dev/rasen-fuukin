"""Unit tests for the 7-decimal Anti-ProactivityTax ROI ledger plugin."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path
import sqlite3
import tempfile
import unittest

from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.plugins.roi_ledger import (
    DEFAULT_PRICING,
    NANO_PER_USD,
    PLUGIN_NAME,
    RoiLedger,
    RoiLedgerPlugin,
    USD_QUANT,
    create_plugin,
)


class TestRoiLedger(unittest.TestCase):
    """Verify nano-USD persistence, 7-decimal precision, pricing updates, and tax alerts."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "roi_ledger.db"
        self.ledger = RoiLedger(self.db_path)

    def tearDown(self) -> None:
        self.ledger.close()
        self._tmpdir.cleanup()

    def test_schema_creates_only_roi_tables(self) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        finally:
            conn.close()
        table_names = {row[0] for row in rows}
        self.assertEqual(table_names, {"rasen_roi_entries", "rasen_roi_pricing"})

    def test_constants_and_empty_summary(self) -> None:
        self.assertEqual(PLUGIN_NAME, "roi_ledger")
        self.assertEqual(USD_QUANT, Decimal("0.0000001"))
        self.assertEqual(NANO_PER_USD, Decimal("1000000000"))

        snap = self.ledger.summary()
        self.assertEqual(snap["entries"], 0)
        self.assertEqual(snap["flash_cost_nano"], 0)
        self.assertEqual(snap["gross_saved_nano"], 0)
        self.assertEqual(snap["net_roi_nano"], 0)
        self.assertEqual(snap["flash_cost_usd"], "0.0000000")
        self.assertEqual(snap["gross_saved_usd"], "0.0000000")
        self.assertEqual(snap["net_roi_usd"], "0.0000000")
        self.assertEqual(snap["roi_multiple"], "0.00")
        self.assertFalse(snap["tax_alert"])
        self.assertEqual(snap["tax_alert_reason"], "")
        self.assertEqual(snap["by_role"], {})

    def test_record_event_l0_cache_and_7_decimal_precision(self) -> None:
        # 10,000 prompt tokens (6,000 L0-cached + 4,000 uncached) + 1,000 completion tokens
        # flash_cost = (4000*0.15 + 6000*0.0375 + 1000*0.60) / 1e6
        #            = (600 + 225 + 600) / 1e6 = 0.001425 USD -> 1,425,000 nano-USD
        # saved_flagship = 2,000 tokens * 2.50 / 1e6 = 0.005000 USD -> 5,000,000 nano-USD
        # net_roi = 3,575,000 nano-USD -> 0.0035750 USD
        entry = self.ledger.record_event(
            "torchbearer",
            prompt_tokens=10_000,
            cached_l0_tokens=6_000,
            completion_tokens=1_000,
            saved_flagship_tokens=2_000,
            cliff_200k_avoided=False,
            intent_id="intent-001",
            now_iso="2026-11-28T10:00:00Z",
        )
        self.assertEqual(entry["flash_cost_nano"], 1_425_000)
        self.assertEqual(entry["gross_saved_nano"], 5_000_000)
        self.assertEqual(entry["net_roi_nano"], 3_575_000)
        self.assertEqual(entry["flash_cost_usd"], "0.0014250")
        self.assertEqual(entry["gross_saved_usd"], "0.0050000")
        self.assertEqual(entry["net_roi_usd"], "0.0035750")

        # Micro-scale 1-token precision check (no floating-point drift):
        # 1 prompt token uncached = 0.15 / 1e6 = 0.00000015 USD -> 150 nano-USD -> "0.0000002"
        micro = self.ledger.record_event("torchbearer", prompt_tokens=1)
        self.assertEqual(micro["flash_cost_nano"], 150)
        self.assertEqual(micro["flash_cost_usd"], "0.0000002")

        # cached_l0_tokens exceeding prompt_tokens is clamped to prompt_tokens
        clamped = self.ledger.record_event(
            "torchbearer",
            prompt_tokens=1_000,
            cached_l0_tokens=5_000,
        )
        self.assertEqual(clamped["cached_l0_tokens"], 1_000)
        # 1000 * 0.0375 / 1e6 = 0.0000375 USD -> 37,500 nano-USD
        self.assertEqual(clamped["flash_cost_nano"], 37_500)
        self.assertEqual(clamped["flash_cost_usd"], "0.0000375")

    def test_cliff_200k_avoided_multiplier(self) -> None:
        base = self.ledger.record_event(
            "fuzetsu",
            saved_flagship_tokens=10_000,
            cliff_200k_avoided=False,
        )
        cliff = self.ledger.record_event(
            "fuzetsu",
            saved_flagship_tokens=10_000,
            cliff_200k_avoided=True,
        )
        self.assertEqual(base["gross_saved_nano"], 25_000_000)
        self.assertEqual(base["gross_saved_usd"], "0.0250000")
        self.assertEqual(cliff["gross_saved_nano"], 50_000_000)
        self.assertEqual(cliff["gross_saved_usd"], "0.0500000")

        snap = self.ledger.summary()
        self.assertEqual(snap["cliff_200k_avoided_count"], 1)
        self.assertEqual(snap["gross_saved_usd"], "0.0750000")
        self.assertEqual(snap["roi_multiple"], "inf")

    def test_pricing_hot_update_and_persistence(self) -> None:
        updated = self.ledger.set_pricing(
            flash_input="0.30",
            flagship_input=Decimal("4.00"),
            cliff_200k_multiplier=2.5,
        )
        self.assertEqual(updated["flash_input"], "0.30")
        self.assertEqual(updated["flagship_input"], "4.00")
        self.assertEqual(updated["cliff_200k_multiplier"], "2.5")
        self.assertEqual(updated["flash_cached_l0"], str(DEFAULT_PRICING["flash_cached_l0"]))

        # Re-open from same SQLite path to verify persistence
        reopened = RoiLedger(self.db_path)
        try:
            event = reopened.record_event(
                "torchbearer",
                prompt_tokens=10_000,
                saved_flagship_tokens=10_000,
                cliff_200k_avoided=True,
            )
            # flash: 10,000 * 0.30 / 1e6 = 0.0030000 -> 3,000,000 nano
            # saved: 10,000 * 4.00 * 2.5 / 1e6 = 0.1000000 -> 100,000,000 nano
            self.assertEqual(event["flash_cost_nano"], 3_000_000)
            self.assertEqual(event["gross_saved_nano"], 100_000_000)
            self.assertEqual(event["net_roi_usd"], "0.0970000")
        finally:
            reopened.close()

    def test_pricing_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            self.ledger.set_pricing()
        with self.assertRaises(ValueError):
            self.ledger.set_pricing(unknown_key="1.0")
        with self.assertRaises(ValueError):
            self.ledger.set_pricing(flash_input="-0.01")
        with self.assertRaises(ValueError):
            self.ledger.set_pricing(cliff_200k_multiplier="0.9")
        with self.assertRaises(ValueError):
            self.ledger.set_pricing(flash_input=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.ledger.set_pricing(flash_input="NaN")
        with self.assertRaises(ValueError):
            self.ledger.record_event("   ", prompt_tokens=10)

    def test_anti_proactivity_tax_alert_threshold_and_recovery(self) -> None:
        # 2 negative-ROI entries: entries < 3 -> no alert yet
        for idx in range(2):
            self.ledger.record_event(
                "torchbearer",
                prompt_tokens=100_000,
                completion_tokens=10_000,
                saved_flagship_tokens=0,
                intent_id=f"neg-{idx}",
            )
        snap2 = self.ledger.summary()
        self.assertEqual(snap2["entries"], 2)
        self.assertLess(snap2["net_roi_nano"], 0)
        self.assertFalse(snap2["tax_alert"])
        self.assertEqual(snap2["tax_alert_reason"], "")

        # 3rd negative-ROI entry triggers Anti-ProactivityTax alert
        self.ledger.record_event(
            "torchbearer",
            prompt_tokens=100_000,
            completion_tokens=10_000,
            saved_flagship_tokens=0,
            intent_id="neg-2",
        )
        snap3 = self.ledger.summary()
        self.assertEqual(snap3["entries"], 3)
        self.assertLess(snap3["net_roi_nano"], 0)
        self.assertTrue(snap3["tax_alert"])
        self.assertIn("Anti-ProactivityTax", snap3["tax_alert_reason"])
        self.assertIn("3 entries", snap3["tax_alert_reason"])

        # High-value Fuzetsu pre-staging brings net ROI back positive -> alert clears
        self.ledger.record_event(
            "fuzetsu",
            prompt_tokens=1_000,
            saved_flagship_tokens=50_000,
            cliff_200k_avoided=True,
            intent_id="pos-1",
        )
        snap4 = self.ledger.summary()
        self.assertEqual(snap4["entries"], 4)
        self.assertGreater(snap4["net_roi_nano"], 0)
        self.assertFalse(snap4["tax_alert"])
        self.assertEqual(snap4["tax_alert_reason"], "")
        self.assertIn("torchbearer", snap4["by_role"])
        self.assertIn("fuzetsu", snap4["by_role"])

    def test_in_memory_ledger_and_list_entries(self) -> None:
        mem = RoiLedger(":memory:")
        try:
            mem.record_event("torchbearer", prompt_tokens=2_000, intent_id="i-1")
            mem.record_event("fuzetsu", saved_flagship_tokens=3_000, intent_id="i-2")
            only_fuzetsu = mem.list_entries(role="fuzetsu")
            self.assertEqual(len(only_fuzetsu), 1)
            self.assertEqual(only_fuzetsu[0]["intent_id"], "i-2")
        finally:
            mem.close()


class TestRoiLedgerPlugin(unittest.TestCase):
    """Verify RasenKernel plugin registration, CLI command, and hook integration."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.home = Path(self._tmpdir.name) / "rasen_home"
        self.kernel = RasenKernel(home=self.home, disable_plugins=True)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_plugin_register_cli_and_hooks(self) -> None:
        plugin = create_plugin()
        self.assertIsInstance(plugin, RoiLedgerPlugin)
        rec = self.kernel.register_plugin(plugin)
        self.assertEqual(rec.status, "loaded")
        self.assertEqual(rec.name, PLUGIN_NAME)
        self.assertIn("register_cli", rec.slots)
        self.assertIn("register_hooks", rec.slots)

        cli_spec = self.kernel.get_cli_command("roi")
        self.assertIsNotNone(cli_spec)
        assert cli_spec is not None

        # Update pricing via CLI
        pricing_out = cli_spec.handler(["pricing", "--flash-input", "0.20"])
        self.assertEqual(pricing_out["flash_input"], "0.20")

        # Record via CLI
        rec_out = cli_spec.handler(
            [
                "record",
                "--role",
                "torchbearer",
                "--prompt-tokens",
                "10000",
                "--saved-flagship-tokens",
                "5000",
                "--cliff-200k-avoided",
                "--intent-id",
                "cli-1",
            ]
        )
        # flash: 10000 * 0.20 / 1e6 = 0.0020000
        # saved: 5000 * 2.50 * 2.0 / 1e6 = 0.0250000
        self.assertEqual(rec_out["flash_cost_usd"], "0.0020000")
        self.assertEqual(rec_out["gross_saved_usd"], "0.0250000")

        # Record via hook
        emit_res = self.kernel.hooks.emit(
            "roi.record",
            {
                "role": "fuzetsu",
                "prompt_tokens": 5_000,
                "cached_l0_tokens": 4_000,
                "saved_flagship_tokens": 2_000,
                "intent_id": "hook-1",
            },
        )
        self.assertTrue(emit_res.ok)
        self.assertEqual(len(emit_res.results), 1)

        # Summary via CLI (default empty args)
        summary_out = cli_spec.handler([])
        self.assertEqual(summary_out["entries"], 2)
        self.assertFalse(summary_out["tax_alert"])
        self.assertEqual(summary_out["saved_flagship_tokens"], 7_000)
        self.assertEqual(Path(plugin.get_ledger(self.kernel).db_path).name, "rasen_fuukin.db")
        self.assertTrue((self.home / "rasen_fuukin.db").is_file())
        self.assertFalse((self.home / "roi_ledger.db").exists())

    def test_engine_hook_roi_record_visible_in_engine_roi_summary(self) -> None:
        import os
        from unittest import mock

        from rasen_fuukin.engine import RasenEngine

        eng_home = self.home / "engine_home"
        with mock.patch.dict(
            os.environ,
            {
                "RASEN_FUUKIN_DISABLE_PLUGINS": "0",
                "RASEN_FUUKIN_NO_PLUGINS": "0",
                "RASEN_FUUKIN_LOAD_PLUGINS": "1",
            },
            clear=False,
        ):
            with RasenEngine(home=eng_home, load_plugins=True) as engine:
                emit_res = engine.kernel.hooks.emit(
                    "roi.record",
                    {
                        "role": "fuzetsu",
                        "prompt_tokens": 4_000,
                        "cached_l0_tokens": 3_000,
                        "saved_flagship_tokens": 1_500,
                        "intent_id": "eng-hook-1",
                    },
                )
                self.assertTrue(emit_res.ok)
                self.assertEqual(len(emit_res.results), 1)
                self.assertTrue((eng_home / "rasen_fuukin.db").is_file())
                self.assertFalse((eng_home / "roi_ledger.db").exists())

                summary = engine.roi.summary()
                self.assertEqual(summary["entries"], 1)
                self.assertEqual(summary["saved_flagship_tokens"], 1_500)


if __name__ == "__main__":
    unittest.main()
