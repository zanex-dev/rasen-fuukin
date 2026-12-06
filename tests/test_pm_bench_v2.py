"""Public PM-Bench suites, truthful scoring and CLI exit contracts."""

from contextlib import redirect_stdout
import io
import json
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

from rasen_fuukin.cli import main
from rasen_fuukin.plugins.pm_bench import (
    BENCHMARK_DIMENSIONS, V2_BENCHMARK_DIMENSIONS, PMBenchPlugin,
    RasenBenchHarness, render_markdown_report, run_pm_bench,
)


class PMBenchV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v1 = run_pm_bench(suite="v1")
        cls.v2 = run_pm_bench(suite="v2")
        cls.all = run_pm_bench(suite="all")

    def test_v1_compatibility_and_suite_validation(self):
        default = RasenBenchHarness().run_all()
        keys = {"suite", "version", "virtual_week", "total_dimensions", "passed_dimensions",
                "score", "all_passed", "elapsed_ms", "dimensions"}
        for result in (default, self.v1):
            self.assertEqual(set(result), keys)
            self.assertEqual((result["suite"], result["version"]), ("PM-Bench", "1.0"))
            self.assertEqual(tuple(result["dimensions"]), BENCHMARK_DIMENSIONS)
            self.assertEqual((result["passed_dimensions"], result["score"], result["all_passed"]), (6, 100.0, True))
        self.assertEqual(default["dimensions"], self.v1["dimensions"])
        alias = PMBenchPlugin()._handle_cli(suite="adversarial")
        self.assertEqual(alias["suite_id"], "v2")
        self.assertEqual(alias["score"], self.v2["score"])
        for value in (None, True, 2, [], {}):
            with self.subTest(value=value), self.assertRaises(TypeError):
                run_pm_bench(suite=value)
        for value in ("", "V2", "v3", " v2 "):
            with self.subTest(value=value), self.assertRaises(ValueError):
                RasenBenchHarness().run_all(suite=value)

    def test_real_suites_and_markdown(self):
        for result, names in ((self.v2, V2_BENCHMARK_DIMENSIONS),
                              (self.all, BENCHMARK_DIMENSIONS + V2_BENCHMARK_DIMENSIONS)):
            self.assertEqual(result["version"], "2.0")
            self.assertEqual(tuple(result["dimensions"]), names)
            self.assertEqual(result["total_dimensions"], len(names))
            self.assertTrue(result["all_passed"], result["dimensions"])
            self.assertEqual(result["score"], 100.0)
            for name, entry in result["dimensions"].items():
                self.assertEqual(entry["name"], name)
                self.assertTrue(entry["checks"])
                self.assertTrue(all(type(v) is bool for v in entry["checks"].values()))
                self.assertGreaterEqual(entry["elapsed_ms"], 0)
                self.assertNotIn("error", entry)
                score = round(100 * sum(entry["checks"].values()) / len(entry["checks"]), 1)
                self.assertEqual(entry["score"], score)
                self.assertEqual(entry["passed"], all(entry["checks"].values()))
                self.assertEqual(entry["verdict"], "PASS" if entry["passed"] else "FAIL")
            for name in V2_BENCHMARK_DIMENSIONS[2:]:
                self.assertEqual(result["dimensions"][name]["score"], 100.0, result["dimensions"][name])
            self.assertEqual(result["all_passed"], all(e["passed"] for e in result["dimensions"].values()))
            self.assertEqual(result["verdict"], "PASS" if result["all_passed"] else "FAIL")
            self.assertEqual(result["score"], round(sum(e["score"] for e in result["dimensions"].values()) / len(names), 2))
            original = json.dumps(result, sort_keys=True)
            report = render_markdown_report(result)
            self.assertEqual(json.dumps(result, sort_keys=True), original)
            title = "Adversarial" if result["suite_id"] == "v2" else "Combined"
            self.assertTrue(report.startswith(f"# PM-Bench v2.0 {title} Scorecard\n"))
            self.assertTrue(all(len(line) < 1800 for line in report.splitlines()))
            self.assertIn("| Dimension | Virtual Day | Status | Score | Key Observation |", report)
            rows = [line for line in report.splitlines() if line.startswith("| `")]
            self.assertEqual(len(rows), len(names))
            for name, row in zip(names, rows):
                self.assertIn(f"`{name}`", row)
        self.v2["dimensions"][V2_BENCHMARK_DIMENSIONS[0]]["details"]["escape"] = "a|b\r\nc\rd"
        report = render_markdown_report(self.v2)
        self.assertIn("a\\|b<br>c<br>d", report)
        self.assertTrue(all(len(re.findall(r"(?<!\\)\|", row)) == 6
                            for row in report.splitlines() if row.startswith("| `")))
        del self.v2["dimensions"][V2_BENCHMARK_DIMENSIONS[0]]["details"]["escape"]
        self.assertTrue(render_markdown_report(self.v1).startswith("# PM-Bench v1.0 Virtual-Week Scorecard\n"))

    def test_metrics_match_real_observations(self):
        noise = self.v2["dimensions"]["noise_false_positive"]
        samples = list(noise["details"]["samples"].values())
        tp = sum(s["expected"] and s["compiled_count"] > 0 for s in samples)
        fp = sum(not s["expected"] and s["compiled_count"] > 0 for s in samples)
        positives = sum(s["expected"] for s in samples)
        self.assertEqual(noise["details"]["fpr"], fp / (len(samples) - positives))
        self.assertEqual(noise["details"]["precision"], tp / (tp + fp) if tp + fp else 0.0)
        self.assertEqual(noise["details"]["recall"], tp / positives)
        for key, metric, expected in (("zero_fpr", "fpr", 0), ("perfect_precision", "precision", 1),
                                      ("perfect_recall", "recall", 1)):
            self.assertEqual(noise["checks"][key], noise["details"][metric] == expected)
        timing = self.v2["dimensions"]["zh_relative_time_accuracy"]
        for idx, text in enumerate(("-3小时后提醒我开会", "0小时后提醒我开会")):
            observed = timing["details"][text]
            self.assertEqual(timing["checks"][f"boundary_{idx}_rejected"],
                             not observed["compiled"] and observed["due_count"] == 0)

    def test_failed_empty_and_exception_checks_cannot_pass(self):
        for checks, expected in (({"good": True, "bad": False}, 50.0), ({}, 0.0)):
            with patch.object(RasenBenchHarness, "_bench_zh_relative_time_accuracy", return_value=(checks, {})):
                result = run_pm_bench(suite="v2")
            entry = result["dimensions"][V2_BENCHMARK_DIMENSIONS[0]]
            self.assertEqual(entry["score"], expected)
            self.assertFalse(entry["passed"])
            self.assertFalse(result["all_passed"])
            self.assertEqual(result["verdict"], "FAIL")
        with patch.object(RasenBenchHarness, "_bench_zh_relative_time_accuracy", side_effect=RuntimeError("broken|probe\nnext")):
            result = run_pm_bench(suite="v2")
        self.assertEqual(result["dimensions"][V2_BENCHMARK_DIMENSIONS[0]]["score"], 0.0)
        self.assertIn("broken|probe", result["dimensions"][V2_BENCHMARK_DIMENSIONS[0]]["error"])
        self.assertEqual(result["dimensions"][V2_BENCHMARK_DIMENSIONS[-1]]["verdict"], "PASS")
        with patch.object(RasenBenchHarness, "_bench_cue_wakeup", side_effect=ValueError("v1 scenario")):
            combined = run_pm_bench(suite="all")
        self.assertEqual(combined["dimensions"]["cue_wakeup"]["score"], 0.0)
        self.assertEqual(combined["total_dimensions"], 12)
        self.assertEqual(combined["dimensions"][V2_BENCHMARK_DIMENSIONS[-1]]["verdict"], "PASS")

    def test_cli_real_results_and_invalid_arguments(self):
        for args, code in ((["run", "--suite", "v1", "--json"], 0),
                           (["run", "--suite", "v2", "--markdown"], int(not self.v2["all_passed"])),
                           (["list-cases", "--suite", "all", "--json"], 0)):
            proc = subprocess.run([sys.executable, "-W", "error::ResourceWarning", "-m", "rasen_fuukin.cli", "bench", *args],
                                  capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(proc.returncode, code, proc.stderr)
            self.assertNotIn("ResourceWarning", proc.stderr)
            if args[0] == "list-cases":
                self.assertEqual(json.loads(proc.stdout)["dimensions"], list(BENCHMARK_DIMENSIONS + V2_BENCHMARK_DIMENSIONS))
            elif "--json" in args:
                self.assertEqual(json.loads(proc.stdout)["score"], 100.0)
            else:
                self.assertIn("`l0_identity_guard`", proc.stdout)
        for value in ("101", "-1", "nan", "inf", "-inf", "oops"):
            proc = subprocess.run([sys.executable, "-m", "rasen_fuukin.cli", "bench", "run", f"--fail-below={value}"],
                                  capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(proc.returncode, 2)
            self.assertIn("error", proc.stderr)

    def test_cli_threshold_never_masks_failed_dimensions(self):
        for passed, score, threshold, expected in ((True, 75, 80, 1), (True, 75, 75, 0),
                                                   (False, 100, 0, 1), (True, 100, 100, 0)):
            with patch.object(RasenBenchHarness, "run_all", return_value={"all_passed": passed, "score": score}), redirect_stdout(io.StringIO()):
                self.assertEqual(main(["bench", "run", "--json", "--fail-below", str(threshold)]), expected)


if __name__ == "__main__":
    unittest.main()
