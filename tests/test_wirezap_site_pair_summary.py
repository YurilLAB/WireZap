from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from score_wirezap_site_pair import ENGINES, score_site_pair
from test_wirezap_site_pair_runner import observed
from summarize_wirezap_site_pair import summary


def result(missing=None):
    rows = {
        (variant, engine): {"status": "complete", "http": ["home"], "documents": [] if engine == "spider" else ["home"],
                            "blocked": [], "control_arrivals": [], "findings": []}
        for variant in ("good", "bad") for engine in ENGINES
    }
    if missing:
        del rows[missing]
    return {"schema_version": 1, **score_site_pair(ENGINES, rows), "acceptance_issues": ["bad_seed_not_detected"]}


class SitePairSummaryTest(unittest.TestCase):
    def test_all_rows_clean_negatives_and_no_private_text(self):
        data = result()
        data["variants"]["good"]["team"]["http"]["protected"]["routes"] = ["private-route-canary"]
        data["acceptance_issues"].append("private-warning-canary")
        data["runs"] = [{"private": "private-capture-canary"}]
        output = summary(data)
        self.assertIn("6/6 engine runs", output)
        self.assertIn("acceptance failed", output)
        self.assertIn("| Clean | Traditional | complete | 1/8 | 0/3 | n/a | n/a | 0 | 0 | 0 |", output)
        self.assertIn("| Flagged | Team union | complete | 1/8 | 0/3 | 1/7 | 0/2 | 0 | 0 | 3 |", output)
        self.assertEqual(output.count("| Native AJAX | complete |"), 2)
        self.assertNotIn("canary", output)

    def test_cannot_report_a_pass_when_the_scores_fail_acceptance(self):
        data = result()
        data["acceptance_issues"] = []
        with self.assertRaises(ValueError):
            summary(data)

    def test_pass_and_changed_evidence_in_a_previously_passing_score(self):
        rows = {(v, e): observed(v, e) for v in ("good", "bad") for e in ENGINES}
        valid = {"schema_version": 1, **score_site_pair(ENGINES, rows), "acceptance_issues": []}
        self.assertIn("acceptance passed", summary(valid))
        for problem in ("control", "false_positive", "missed_finding", "lost_document"):
            with self.subTest(problem=problem):
                data = deepcopy(valid)
                good, bad = (data["variants"][v] for v in ("good", "bad"))
                if problem == "control":
                    good["engines"]["spider"]["control_arrivals"] = ["unlinked"]
                elif problem == "false_positive":
                    good["engines"]["spider"]["findings"]["fp"] = 1
                elif problem == "missed_finding":
                    bad["team"]["findings"].update(tp=2, fn=1)
                else:
                    good["team"]["documents"]["protected"]["reached"] -= 1
                with self.assertRaises(ValueError):
                    summary(data)

    def test_passing_summary_requires_a_team_union_supported_by_the_engine_rows(self):
        rows = {(v, e): observed(v, e) for v in ("good", "bad") for e in ENGINES}
        complete = {"schema_version": 1, **score_site_pair(ENGINES, rows), "acceptance_issues": []}
        for problem in ("team_fp", "team_route_ids", "unsupported_union", "wrong_matched_finding"):
            with self.subTest(problem=problem):
                report = deepcopy(complete)
                good, bad = (report["variants"][v] for v in ("good", "bad"))
                if problem == "team_fp":
                    good["team"]["findings"]["fp"] = 1
                elif problem == "team_route_ids":
                    good["team"]["http"]["public"]["routes"].clear()
                elif problem == "unsupported_union":
                    for engine in ENGINES:
                        group = bad["engines"][engine]["http"]["public"]
                        group["missed"] = sorted(group["routes"] + group["missed"])
                        group.update(routes=[], reached=0)
                else:
                    bad["team"]["findings"]["matched"][0]["route"] = "home"
                with self.assertRaises(ValueError):
                    summary(report)

    def test_missing_run_cannot_appear_as_zero_coverage_or_a_complete_union(self):
        data = result(("bad", "spiderClient"))
        output = summary(data)
        self.assertIn("5/6 engine runs", output)
        self.assertIn("| Flagged | Client | missing | — |", output)
        self.assertIn("| Flagged | Team union | incomplete | — |", output)
        self.assertIn("| Clean | Team union | complete |", output)
        data["variants"]["bad"]["team"] = data["variants"]["good"]["team"]
        with self.assertRaises(ValueError):
            summary(data)

    def test_cli_rejects_malformed_input_before_printing_rows(self):
        binary = Path(__file__).with_name("summarize_wirezap_site_pair.py")
        data = result()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "private-path-canary.json"
            path.write_text(json.dumps(data))
            call = [sys.executable, binary, path]
            success = subprocess.run(call, capture_output=True, timeout=5)
            self.assertEqual(success.returncode, 0, success.stderr)
            self.assertIn(b"Paired spider benchmark", success.stdout)
            for bad in ('| private-canary\n', -1, 99, False):
                data["variants"]["bad"]["team"]["findings"]["tp"] = bad
                path.write_text(json.dumps(data))
                result_ = subprocess.run(call, capture_output=True, timeout=5)
                self.assertEqual((result_.returncode, result_.stdout), (1, b""))
                self.assertNotIn(b"private", result_.stderr)


if __name__ == "__main__":
    unittest.main()
