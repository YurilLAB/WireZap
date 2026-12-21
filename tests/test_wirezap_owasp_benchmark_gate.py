"""The OWASP Benchmark gate: what regresses, what improves, and malformed or missing runs."""

import json
from pathlib import Path
import tempfile
import unittest

import check_wirezap_owasp_benchmark_gate as gate


def row(section="cmdi", found=("00001", "00002"), safe=(), status="measured", vulnerable=3, tests=5,
        seeding="requests"):
    found, safe = list(found), list(safe)
    return {"record": "owasp_benchmark", "section": section, "seeding": seeding, "status": status,
            "tests": tests, "true_positives": len(found), "false_negatives": vulnerable - len(found),
            "false_positives": len(safe), "true_negatives": tests - vulnerable - len(safe),
            "reported_vulnerable": found, "reported_safe": safe,
            "score": round(len(found) / vulnerable - len(safe) / (tests - vulnerable), 4), "scan_requests": 10}


class OwaspBenchmarkGateTest(unittest.TestCase):
    def test_the_baseline_keeps_what_every_run_found_and_any_run_s_false_positives(self):
        baseline = gate.build_baseline([row(found=("00001", "00002")), row(found=("00001", "00003"), safe=("00009",))])
        cmdi = baseline["sections"]["cmdi/requests"]
        self.assertEqual((cmdi["found"], cmdi["flaky"], cmdi["false_positives"], cmdi["runs"]),
                         (["00001"], ["00002", "00003"], ["00009"], 2))
        with self.assertRaises(ValueError):
            gate.build_baseline([row(status="incomplete")])

    def test_a_missed_test_or_a_new_false_positive_regresses(self):
        baseline = gate.build_baseline([row(found=("00001", "00002"), safe=("00009",))])
        self.assertTrue(gate.check([row(found=("00001", "00002"), safe=("00009",))], baseline)[0])
        passed, lines = gate.check([row(found=("00001",), safe=("00009",))], baseline)
        self.assertFalse(passed)
        self.assertIn("- cmdi/requests: missed 1: 00002", lines)
        passed, lines = gate.check([row(found=("00001", "00002"), safe=("00008", "00009"))], baseline)
        self.assertFalse(passed)
        self.assertIn("- cmdi/requests: new false positives 1: 00008", lines)

    def test_known_rounds_add_the_false_positives_a_run_may_report(self):
        earlier = [row(found=("00001",), safe=("00007", "00008")), row(found=("00001",), safe=("00009",)),
                   {"record": "detection_corpus"}, row(section="xss", safe=("00005",))]
        baseline = gate.build_baseline([row(found=("00001", "00002"))], known=earlier[:2] + earlier[3:])
        cmdi = baseline["sections"]["cmdi/requests"]
        # Found stays what this package's runs found; the false positives come from every round.
        self.assertEqual((cmdi["found"], cmdi["false_positives"], cmdi["most_false_positives"], cmdi["known_rounds"]),
                         (["00001", "00002"], ["00007", "00008", "00009"], 2, 2))
        self.assertNotIn("xss/requests", baseline["sections"])
        # Known ones, up to the most a round had, pass.
        self.assertTrue(gate.check([row(found=("00001", "00002"), safe=("00008", "00009"))], baseline)[0])
        # Any other regresses, and so do more than any round had.
        passed, lines = gate.check([row(found=("00001", "00002"), safe=("00006",))], baseline)
        self.assertFalse(passed)
        self.assertIn("- cmdi/requests: new false positives 1: 00006", lines)
        passed, lines = gate.check([row(found=("00001", "00002"), safe=("00007", "00008", "00009"), tests=9)],
                                   baseline)
        self.assertFalse(passed)
        self.assertIn("- cmdi/requests: 3 false positives, more than any recorded round (2)", lines)

    def test_summary_shows_the_per_run_limit_and_a_clean_rerun_cannot_hide_a_failure(self):
        # Nine distinct cases over three rounds, at most three in any single round.
        known = [f"{number:05}" for number in range(4, 13)]
        baseline = gate.build_baseline([row(tests=12, safe=known[i:i + 3]) for i in range(0, 9, 3)])
        noisy = dict(row(tests=12, safe=known[:4]), threads=4)
        clean = dict(row(tests=12), threads=1)
        self.assertTrue(gate.check([clean], baseline)[0])
        self.assertTrue(gate.check([row(tests=12, safe=known[:3])], baseline)[0])
        passed, lines = gate.check([noisy, clean], baseline)
        self.assertFalse(passed)
        self.assertIn("False positives (limit per run)", lines[2])
        self.assertIn("| 4 | 12 (12) | 2 (2) | 4 (3) |", lines[4])
        self.assertIn("| 1 | 12 (12) | 2 (2) | 0 (3) |", lines[5])
        self.assertIn("- cmdi/requests: 4 false positives, more than any recorded round (3)", lines)

    def test_changed_case_counts_and_inconsistent_totals_fail_even_with_the_expected_ids(self):
        baseline = gate.build_baseline([row()])
        for change in ({"tests": 4}, {"false_negatives": 0}, {"true_positives": 1},
                       {"false_positives": 1}, {"true_negatives": 1}):
            with self.subTest(change=change):
                self.assertFalse(gate.check([dict(row(), **change)], baseline)[0])

    def test_a_known_false_positive_of_another_seeding_is_accepted_but_not_its_count(self):
        # Which safe cases the boolean check reports depends on the tests, not on how the scan was seeded; how
        # many one run reports is compared with runs seeded the same way.
        known = [row(safe=("00007",)), row(safe=("00008", "00009", "00010"), seeding="spider")]
        baseline = gate.build_baseline([row()], known=known)
        cmdi = baseline["sections"]["cmdi/requests"]
        self.assertEqual((cmdi["false_positives"], cmdi["most_false_positives"], cmdi["known_rounds"]),
                         (["00007", "00008", "00009", "00010"], 1, 2))
        self.assertTrue(gate.check([row(safe=("00010",))], baseline)[0])
        passed, lines = gate.check([row(safe=("00008", "00010"))], baseline)
        self.assertFalse(passed)
        self.assertIn("- cmdi/requests: 2 false positives, more than any recorded round (1)", lines)

    def test_known_rounds_are_read_from_files_with_other_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            results, known, baseline = Path(tmp) / "rows.jsonl", Path(tmp) / "known.jsonl", Path(tmp) / "b.json"
            results.write_text(json.dumps(row()) + "\n", encoding="utf-8")
            known.write_text("\n".join(json.dumps(r) for r in (
                {"record": "dvwa_detection", "alerts": 3}, row(safe=("00009",)), {"record": "owasp_benchmark"})) + "\n",
                encoding="utf-8")
            self.assertEqual(gate.main(["--write", str(results), str(baseline), "--known-from", str(known)]), 0)
            self.assertEqual(json.loads(baseline.read_text())["sections"]["cmdi/requests"]["false_positives"],
                             ["00009"])
            self.assertNotIn(b"\r\n", baseline.read_bytes())

    def test_improvements_pass_and_are_listed(self):
        baseline = gate.build_baseline([row(found=("00001",), safe=("00009",))])
        passed, lines = gate.check([row(found=("00001", "00002"))], baseline)
        self.assertTrue(passed)
        self.assertIn("- cmdi/requests: found since the baseline: 00002", lines)
        self.assertIn("- cmdi/requests: false positives gone since the baseline: 00009", lines)

    def test_an_incomplete_run_or_a_missing_section_regresses(self):
        baseline = gate.build_baseline([row(), row(section="xss")])
        self.assertFalse(gate.check([row(), row(section="xss", status="incomplete")], baseline)[0])
        passed, lines = gate.check([row()], baseline)
        self.assertFalse(passed)
        self.assertIn("- xss/requests: the baseline has this section and no run measured it", lines)
        # A section the baseline does not have is shown and not gated.
        passed, lines = gate.check([row(), row(section="xss"), row(section="ldapi")], baseline)
        self.assertTrue(passed)
        self.assertIn("- ldapi/requests: not in the baseline (not gated)", lines)

    def test_rows_of_another_record_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.jsonl"
            path.write_text(json.dumps({"record": "detection_corpus"}) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                gate.read_rows(path)
            path.write_text(json.dumps(row()) + "\n\n", encoding="utf-8")
            self.assertEqual(len(gate.read_rows(path)), 1)

    def test_the_command_writes_a_baseline_and_exits_1_on_a_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            results, baseline = Path(tmp) / "rows.jsonl", Path(tmp) / "baseline.json"
            results.write_text(json.dumps(row()) + "\n", encoding="utf-8")
            self.assertEqual(gate.main(["--write", str(results), str(baseline), "--note", "lab"]), 0)
            self.assertEqual(json.loads(baseline.read_text())["note"], "lab")
            self.assertEqual(gate.main([str(results), str(baseline)]), 0)
            results.write_text(json.dumps(row(found=("00001",))) + "\n", encoding="utf-8")
            self.assertEqual(gate.main([str(results), str(baseline)]), 1)


if __name__ == "__main__":
    unittest.main()
