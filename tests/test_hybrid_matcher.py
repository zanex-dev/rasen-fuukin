"""Unit tests for pure-stdlib PPR tag diffusion, HybridRasenMatcher, and HybridMatcherPlugin."""

from __future__ import annotations

import math
import tempfile
import unittest

from rasen_fuukin.core.kernel import RasenKernel
from rasen_fuukin.cylinder.matcher import sparse_similarity
from rasen_fuukin.engine import _resolve_similarity_fn
from rasen_fuukin.plugins.hybrid_matcher import (
    PLUGIN_NAME,
    HybridMatcherPlugin,
    HybridRasenMatcher,
    create_plugin,
)
from rasen_fuukin.plugins.ppr import personalized_pagerank


class TestPersonalizedPageRank(unittest.TestCase):
    def test_empty_or_zero_seeds_returns_empty(self) -> None:
        self.assertEqual(personalized_pagerank({"a": {"b": 1.0}}, {}), {})
        self.assertEqual(personalized_pagerank({"a": {"b": 1.0}}, {"a": 0.0}), {})

    def test_zero_iters_returns_normalized_seeds(self) -> None:
        scores = personalized_pagerank(
            {"a": {"b": 1.0}},
            {"a": 2.0, "c": 6.0},
            iters=0,
        )
        self.assertEqual(list(scores.keys()), ["c", "a"])
        self.assertAlmostEqual(scores["c"], 0.75, places=9)
        self.assertAlmostEqual(scores["a"], 0.25, places=9)

    def test_dangling_node_energy_conservation(self) -> None:
        # Graph with sink/dangling nodes 'b' and 'sink', plus isolated dangling seed 'solo'.
        adj = {
            "a": {"b": 2.0, "c": 1.0},
            "c": {"sink": 1.0},
            "b": {},
        }
        for damping in (0.0, 0.5, 0.85, 1.0):
            for iters in (1, 6, 12, 25):
                scores = personalized_pagerank(
                    adj,
                    {"a": 3.0, "solo": 1.0},
                    damping=damping,
                    iters=iters,
                )
                total_energy = math.fsum(scores.values())
                self.assertAlmostEqual(
                    total_energy,
                    1.0,
                    places=9,
                    msg=f"Energy not conserved for damping={damping}, iters={iters}",
                )
                for node, val in scores.items():
                    self.assertGreater(val, 0.0, msg=f"Non-positive score for {node}")

    def test_multihop_decay_and_disconnected_component_isolation(self) -> None:
        adj = {
            "a": {"b": 1.0},
            "b": {"a": 1.0, "c": 1.0},
            "c": {"b": 1.0, "d": 1.0},
            "d": {"c": 1.0},
            "island_1": {"island_2": 1.0},
            "island_2": {"island_1": 1.0},
        }
        scores = personalized_pagerank(adj, {"a": 1.0}, damping=0.85, iters=12)
        self.assertAlmostEqual(math.fsum(scores.values()), 1.0, places=9)
        self.assertGreater(scores["b"], scores["c"])
        self.assertGreater(scores["c"], scores["d"])
        self.assertGreater(scores["d"], 0.0)
        self.assertNotIn("island_1", scores)
        self.assertNotIn("island_2", scores)

    def test_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            personalized_pagerank({}, {"a": 1.0}, damping=-0.1)
        with self.assertRaises(ValueError):
            personalized_pagerank({}, {"a": 1.0}, damping=1.2)
        with self.assertRaises(ValueError):
            personalized_pagerank({}, {"a": 1.0}, damping=float("nan"))
        with self.assertRaises(TypeError):
            personalized_pagerank({}, {"a": 1.0}, damping=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            personalized_pagerank({}, {"a": 1.0}, iters=-1)
        with self.assertRaises(ValueError):
            personalized_pagerank({}, {"a": -1.0})
        with self.assertRaises(ValueError):
            personalized_pagerank({"a": {"b": -0.5}}, {"a": 1.0})
        with self.assertRaises(TypeError):
            personalized_pagerank({"a": {"b": True}}, {"a": 1.0})  # type: ignore[dict-item]


class TestHybridRasenMatcher(unittest.TestCase):
    def test_zero_lexical_overlap_cross_lingual_alias_recall(self) -> None:
        matcher = HybridRasenMatcher()
        pairs = [
            ("帮我做一下声音克隆", "tts"),
            ("声音克隆效果调优", "indextts"),
            ("检查这个合并请求的代码审查", "pull request"),
            ("持续集成流水线构建测试失败", "ci"),
            ("保持提示缓存余温", "cache"),
        ]
        for query, doc in pairs:
            self.assertEqual(
                sparse_similarity(query, doc),
                0.0,
                msg=f"Expected zero lexical overlap for ({query!r}, {doc!r})",
            )
            score = matcher.similarity(query, doc)
            self.assertGreater(
                score,
                0.5,
                msg=f"Expected strong alias recall for ({query!r}, {doc!r}), got {score}",
            )
            self.assertLessEqual(score, 1.0)

    def test_strict_zero_false_positive_sovereignty(self) -> None:
        matcher = HybridRasenMatcher()
        unrelated_pairs = [
            ("今天天气真好去吃拉面", "sqlite database migration"),
            ("hello world", "声音克隆"),
            # ASCII boundary guard: 'pr' inside 'print', 'ci' inside 'special/decision'
            ("print hello spring", "合并请求"),
            ("special decision science", "流水线"),
            ("feedback sandboxed", "database"),
            ("", "tts"),
            ("   ", "   "),
        ]
        for query, doc in unrelated_pairs:
            self.assertEqual(
                matcher.similarity(query, doc),
                0.0,
                msg=f"Expected strictly 0.0 for unrelated ({query!r}, {doc!r})",
            )

    def test_register_custom_alias(self) -> None:
        matcher = HybridRasenMatcher()
        self.assertEqual(matcher.similarity("星海熔炉", "quantum_forge"), 0.0)
        matcher.register_alias("quantum_forge", "星海熔炉", "stellar kiln")
        score = matcher.similarity("启动星海熔炉任务", "quantum_forge status")
        self.assertGreater(score, 0.5)
        self.assertLessEqual(score, 1.0)

    def test_cooccurrence_ppr_multihop_and_isolation(self) -> None:
        matcher = HybridRasenMatcher()
        matcher.observe_cooccurrence(["quartz", "obsidian"], weight=2.0)
        matcher.observe_cooccurrence(["obsidian", "basalt"], weight=1.0)
        matcher.observe_cooccurrence(["coral", "kelp"], weight=1.0)

        self.assertEqual(sparse_similarity("quartz", "obsidian"), 0.0)
        self.assertEqual(sparse_similarity("quartz", "basalt"), 0.0)
        sim_1hop = matcher.similarity("quartz", "obsidian")
        sim_2hop = matcher.similarity("quartz", "basalt")
        sim_disconnected = matcher.similarity("quartz", "coral")

        self.assertGreater(sim_1hop, 0.0)
        self.assertGreater(sim_2hop, 0.0)
        self.assertGreater(sim_1hop, sim_2hop)
        self.assertEqual(sim_disconnected, 0.0)

    def test_alias_and_ppr_joint_bridge(self) -> None:
        matcher = HybridRasenMatcher()
        matcher.observe_cooccurrence(["声音克隆", "gpu_worker"], weight=1.0)
        # 'indextts' maps to canonical 'tts', which bridges via PPR to 'gpu_worker'.
        self.assertEqual(sparse_similarity("indextts", "gpu_worker"), 0.0)
        score = matcher.similarity("indextts", "gpu_worker")
        self.assertGreater(score, 0.0)
        self.assertLessEqual(score, 1.0)
        self.assertEqual(matcher.similarity("indextts", "unrelated_token"), 0.0)

    def test_symmetry_clamping_and_exact_lexical_match(self) -> None:
        matcher = HybridRasenMatcher()
        matcher.observe_cooccurrence(["quartz", "obsidian"])
        self.assertAlmostEqual(
            matcher.similarity("quartz", "obsidian"),
            matcher.similarity("obsidian", "quartz"),
            places=12,
        )
        self.assertAlmostEqual(
            matcher.similarity("声音克隆", "indextts"),
            matcher.similarity("indextts", "声音克隆"),
            places=12,
        )
        self.assertAlmostEqual(
            matcher.similarity("exact match text", "exact match text"),
            1.0,
            places=12,
        )

    def test_input_validation(self) -> None:
        matcher = HybridRasenMatcher()
        with self.assertRaises(TypeError):
            matcher.similarity(123, "tts")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            matcher.observe_cooccurrence("not_a_tag_list")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            matcher.observe_cooccurrence(["a", "b"], weight=0.0)
        with self.assertRaises(ValueError):
            matcher.observe_cooccurrence(["a", "b"], weight=float("inf"))


class TestHybridMatcherPlugin(unittest.TestCase):
    def test_plugin_registration_provider_cli_and_engine_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            kernel = RasenKernel(home=tmpdir, disable_plugins=False)
            plugin = create_plugin()
            self.assertIsInstance(plugin, HybridMatcherPlugin)
            self.assertEqual(plugin.name, PLUGIN_NAME)

            record = kernel.register_plugin(plugin)
            self.assertEqual(record.status, "loaded")
            self.assertEqual(record.name, PLUGIN_NAME)
            self.assertIn("register_providers", record.slots)
            self.assertIn("register_cli", record.slots)

            provider = kernel.get_provider("matcher")
            self.assertIs(provider, plugin.matcher)
            self.assertIs(kernel.get_provider("matcher", PLUGIN_NAME), plugin.matcher)

            # Verify engine._resolve_similarity_fn binds to HybridRasenMatcher.similarity
            sim_fn = _resolve_similarity_fn(provider)
            self.assertGreater(sim_fn("声音克隆", "indextts"), 0.5)
            self.assertEqual(sim_fn("今天吃拉面", "database migration"), 0.0)

            # Verify CLI command registration & execution
            cli_spec = kernel.get_cli_command("matcher")
            self.assertIsNotNone(cli_spec)
            assert cli_spec is not None

            status_out = cli_spec.handler(["status"])
            self.assertEqual(status_out["plugin"], PLUGIN_NAME)
            self.assertGreater(status_out["alias_groups"], 0)

            score_out = cli_spec.handler(["score", "声音克隆", "indextts"])
            self.assertGreater(score_out["score"], 0.5)
            self.assertEqual(score_out["sparse_score"], 0.0)
            self.assertGreater(score_out["alias_score"], 0.9)

            aliases_out = cli_spec.handler(["aliases"])
            self.assertIn("tts", aliases_out["aliases"])

    def test_plugin_respects_disabled_plugins(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            kernel = RasenKernel(home=tmpdir, disabled_plugins=[PLUGIN_NAME])
            record = kernel.register_plugin(create_plugin())
            self.assertEqual(record.status, "skipped")
            self.assertIsNone(kernel.get_provider("matcher"))
            self.assertIsNone(kernel.get_cli_command("matcher"))


if __name__ == "__main__":
    unittest.main()
