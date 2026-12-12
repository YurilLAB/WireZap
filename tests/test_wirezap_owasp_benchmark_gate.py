"""The OWASP Benchmark gate: what regresses, what improves, and malformed or missing runs."""

import json
from pathlib import Path
import tempfile
import unittest

import check_wirezap_owasp_benchmark_gate as gate


def row(section="cmdi", found=("00001", "00002"), safe=(), status="measured", vulnerable=3, tests=5):
    found, safe = list(found), list(safe)
    return {"record": "owasp_benchmark", "section": section, "seeding": "requests", "status": status,
            "tests": tests, "true_positives": len(found), "false_negatives": vulnerable - len(found),
            "false_positives": len(safe), "reported_vulnerable": found, "reported_safe": safe,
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

    def test_a_section_with_recorded_false_positives_allows_as_many_new_ones(self):
        baseline = gate.build_baseline([row(found=("00001", "00002"), safe=("00009",)),
                                        row(found=("00001", "00002"))])
        self.assertEqual(baseline["sections"]["cmdi/requests"]["most_false_positives"], 1)
        # Another safe case, alone: within the worst recorded run.
        passed, lines = gate.check([row(found=("00001", "00002"), safe=("00008",))], baseline)
        self.assertTrue(passed)
        self.assertIn("- cmdi/requests: a false positive the baseline does not list, within the most a recorded"
                      " run had (1): 00008", lines)
        # Two at once: more than any recorded run.
        self.assertFalse(gate.check([row(found=("00001", "00002"), safe=("00008", "00009"))], baseline)[0])
        # A section that never had one allows none.
        strict = gate.build_baseline([row(found=("00001", "00002"))])
        self.assertFalse(gate.check([row(found=("00001", "00002"), safe=("00008",))], strict)[0])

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
