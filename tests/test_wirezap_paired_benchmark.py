"""Compare order, denominators and exact identities independently of the live fixture."""

import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import benchmark_wirezap_spiders as benchmark
import live_wirezap_spider_discovery as discovery


class PairedBenchmarkTest(unittest.TestCase):
    def run_comparison(self, fault=None):
        output = io.StringIO()
        calls = []

        def fake_measure(engine, installation, firefox):
            arm = installation.name
            calls.append((engine, arm))
            reason = fault if len(calls) == 2 and fault else "finished"
            pages = ["/", "/second"] if arm == "baseline" else ["/", "/replacement"]
            return {
                "fixture_status": "passed" if reason == "finished" else "incomplete",
                "reached": pages, "requests": {"/": 4 if arm == "baseline" else 7},
                "runner_stop": reason, "process_exit_code": 0 if reason == "finished" else None,
                "exported_evidence": {"status": "matched" if reason == "finished" else "unavailable"},
                "missing_required": [],
            }

        arms = {name: Path(name) for name in ("baseline", "candidate")}
        with patch.object(benchmark, "measure", side_effect=fake_measure), patch("builtins.print"):
            code = benchmark.compare(arms, Path("firefox"), 2, output)
        records = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(records[-1]["record"], "summary")
        self.assertEqual(len(records) - 1, len(calls))
        return code, calls, records[-1]

    def test_two_pairs_balance_order_and_distinguish_equal_counts_from_equal_pages(self):
        code, calls, summary = self.run_comparison()
        block = [("spider", "baseline"), ("spider", "candidate"),
                 ("spiderClient", "baseline"), ("spiderClient", "candidate")]
        self.assertEqual(calls, block + block[::-1])
        self.assertEqual((code, summary["planned"], summary["passed"]), (0, 8, 8))
        for value in summary["paired_candidate_minus_baseline"].values():
            self.assertEqual(value, {"median_pages": 0, "median_get_requests": 3, "pairs_with_different_pages": 2})

    def test_failed_or_cancelled_run_never_drops_out_of_the_denominator(self):
        for fault, expected in [("wall_timeout", (1, 8, 7)),
                                ("cancelled", (130, 2, 1)), ("terminated", (143, 2, 1))]:
            with self.subTest(fault=fault):
                code, _, summary = self.run_comparison(fault)
                self.assertEqual((code, summary["attempted"], summary["passed"]), expected)
                self.assertEqual((summary["planned"], summary["status"]), (8, "incomplete"))
                self.assertNotIn("paired_candidate_minus_baseline", summary)

    def test_removed_link_control_requires_successful_export_and_the_exact_missing_page(self):
        def result(engine):
            pages = ["/", "/chapter"] if engine == "spider" else ["/", "/button-page", "/chapter", "/rendered-page"]
            return {"runner_stop": "finished", "process_exit_code": 0, "fixture_status": "incomplete",
                    "reached": pages, "missing_required": ["/appendix"], "requests": dict.fromkeys(pages, 1),
                    "exported_evidence": {"status": "matched", "http_pages": pages,
                                          "document_pages": pages if engine == "spiderClient" else []}}

        for mutation in ({}, {"fixture_status": "passed"}, {"runner_stop": "wall_timeout"},
                         {"missing_required": ["/chapter"]}, {"reached": ["/", "/appendix"]},
                         {"requests": {"/appendix": 1}}, {"exported_evidence": {"status": "missing"}}):
            with self.subTest(mutation=mutation), patch("builtins.print"), patch.object(
                discovery, "measure", side_effect=[{**result("spider"), **mutation}, result("spiderClient")]
            ):
                self.assertEqual(discovery.check_removed_link(Path("package"), Path("firefox")), int(bool(mutation)))
