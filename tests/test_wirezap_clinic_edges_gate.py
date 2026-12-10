"""Edge cases of the clinic gate: flaky detections, thin baselines, mixed browsers and malformed rows."""

import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import check_wirezap_clinic_gate as gate

DETECTED = ["40012 /search q", "6 /leaflets/download name", "ptk /waiting-room"]


def scan(**changes):
    base = {"record": "detection_clinic", "edition": "practice", "browser": "chrome", "status": "measured",
            "seeded": 19, "negatives": 16, "detected": list(DETECTED), "false_positives": [],
            "reclassified": [], "signed_in_requests": 40, "sign_out_requests": 0, "elapsed_seconds": 300,
            "origin_requests": 3000,
            "categories": {c: {"seeded": 1, "true_positives": 1, "false_positives": 0, "missed": 0,
                               "precision": 1.0, "recall": 1.0} for c in gate.CATEGORIES}}
    return {**base, **changes}


def run_main(rows, baseline=None, write=False):
    """Run the command line on rows (dicts or raw lines); return (exit code, stdout, stderr)."""
    with TemporaryDirectory() as tmp:
        results, stored = Path(tmp) / "rows.jsonl", Path(tmp) / "baseline.json"
        results.write_text("".join((row if isinstance(row, str) else json.dumps(row)) + "\n" for row in rows),
                           encoding="utf-8")
        if baseline is not None:
            stored.write_text(json.dumps(baseline), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gate.main((["--write"] if write else []) + [str(results), str(stored)])
        return code, out.getvalue(), err.getvalue()


class BaselineTest(unittest.TestCase):
    def test_flaky_detections_never_regress_and_never_count_as_improvements(self):
        runs = [scan(), scan(), scan(detected=DETECTED[:2])]
        recorded = gate.build_baseline(runs)["editions"]["practice"]
        self.assertEqual((recorded["detected"], recorded["flaky_detections"]), (DETECTED[:2], ["ptk /waiting-room"]))
        self.assertEqual(gate.compare(scan(detected=DETECTED[:2]), recorded), ([], []))
        self.assertEqual(gate.compare(scan(), recorded), ([], []))
        self.assertEqual(gate.compare(scan(detected=DETECTED[1:]), recorded)[0], ["missed 40012 /search q"])

    def test_a_baseline_from_one_scan_requires_every_detection(self):
        recorded = gate.build_baseline([scan()])["editions"]["practice"]
        self.assertEqual((recorded["runs"], recorded["flaky_detections"]), (1, []))
        for case in DETECTED:
            with self.subTest(case=case):
                self.assertEqual(gate.compare(scan(detected=[c for c in DETECTED if c != case]), recorded)[0],
                                 [f"missed {case}"])

    def test_false_positives_of_any_recorded_scan_are_tolerated(self):
        recorded = gate.build_baseline([scan(false_positives=["6 /go to"]), scan()])["editions"]["practice"]
        self.assertEqual(recorded["false_positives"], ["6 /go to"])
        self.assertEqual(gate.compare(scan(false_positives=["6 /go to"]), recorded), ([], []))
        self.assertEqual(gate.compare(scan(false_positives=["2 /about"]), recorded)[0], ["new false positive 2 /about"])

    def test_worst_rates_ignore_missing_values(self):
        runs = [scan(), scan()]
        runs[0]["categories"] = {c: dict(v, precision=None) for c, v in runs[0]["categories"].items()}
        runs[1]["categories"] = {c: dict(v, recall=0.5) for c, v in runs[1]["categories"].items()}
        categories = gate.build_baseline(runs)["editions"]["practice"]["categories"]
        self.assertEqual(categories["active"], {"seeded": 1, "precision": 1.0, "recall": 0.5})

    def test_editions_are_recorded_separately(self):
        baseline = gate.build_baseline([scan(), scan(edition="patched", detected=[], false_positives=["6 /go to"])])
        self.assertEqual(sorted(baseline["editions"]), ["patched", "practice"])
        self.assertEqual(baseline["editions"]["patched"]["false_positives"], ["6 /go to"])

    def test_only_complete_scans_are_recorded(self):
        with self.assertRaises(ValueError):
            gate.build_baseline([scan(), scan(status="incomplete")])
        code, _, err = run_main([scan(status="incomplete", reason="runner_incomplete")], write=True)
        self.assertEqual(code, 2)
        self.assertIn("did not complete", err)

    def test_lists_of_cases_must_be_lists(self):
        """A string where a list belongs is refused, not read character by character."""
        with self.assertRaises(ValueError):
            gate.build_baseline([scan(detected="40012 /search q")])


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.recorded = gate.build_baseline([scan(sign_out_requests=2), scan(sign_out_requests=1)])["editions"][
            "practice"]

    def test_sign_out_requests_at_the_boundary(self):
        # Up to twice the recorded maximum passes: PTK's browser follows the link a varying number of times.
        self.assertEqual(self.recorded["most_sign_out_requests"], 2)
        self.assertEqual(gate.compare(scan(sign_out_requests=4), self.recorded)[0], [])
        self.assertEqual(gate.compare(scan(sign_out_requests=5), self.recorded)[0],
                         ["requested the excluded sign-out link 5 times (at most 2 recorded)"])
        # When no recorded scan requested it, one request regresses.
        strict = gate.build_baseline([scan()])["editions"]["practice"]
        self.assertEqual(gate.compare(scan(sign_out_requests=0), strict)[0], [])
        self.assertEqual(gate.compare(scan(sign_out_requests=1), strict)[0],
                         ["requested the excluded sign-out link 1 times (at most 0 recorded)"])
        once = gate.build_baseline([scan(sign_out_requests=1)])["editions"]["practice"]
        self.assertEqual(len(gate.compare(scan(sign_out_requests=2), once)[0]), 0)
        self.assertEqual(len(gate.compare(scan(sign_out_requests=3), once)[0]), 1)
        # Fewer than the most recorded is listed as an improvement, never as a regression.
        self.assertEqual(gate.compare(scan(sign_out_requests=1), self.recorded),
                         ([], ["requested the excluded sign-out link 1 times (up to 2 recorded)"]))
        self.assertEqual(gate.compare(scan(sign_out_requests=0), strict), ([], []))

    def test_the_least_signed_in_count_is_recorded_and_one_is_enough(self):
        recorded = gate.build_baseline([scan(signed_in_requests=0), scan()])["editions"]["practice"]
        self.assertEqual(recorded["least_signed_in_requests"], 0)
        self.assertEqual(gate.compare(scan(signed_in_requests=0), recorded)[0], [])
        once = gate.build_baseline([scan(signed_in_requests=1)])["editions"]["practice"]
        self.assertEqual(gate.compare(scan(signed_in_requests=0), once)[0], ["never signed in to the portal"])

    def test_signed_in_requests_only_fail_at_zero(self):
        self.assertEqual(gate.compare(scan(signed_in_requests=1), self.recorded)[0], [])
        self.assertEqual(gate.compare(scan(signed_in_requests=0), self.recorded)[0], ["never signed in to the portal"])
        never = gate.build_baseline([scan(signed_in_requests=0)])["editions"]["practice"]
        self.assertEqual(gate.compare(scan(signed_in_requests=0), never)[0], [])

    def test_reclassified_browser_alerts_are_not_compared(self):
        self.assertEqual(gate.compare(scan(reclassified=["ptk /status", "ptk /go"], sign_out_requests=2),
                                      self.recorded), ([], []))

    def test_an_incomplete_scan_regresses_with_its_reason(self):
        self.assertEqual(gate.compare(scan(status="incomplete", runner_stop="timeout"), self.recorded)[0],
                         ["the scan did not complete (timeout)"])
        self.assertEqual(gate.compare({"status": "incomplete"}, self.recorded)[0], ["the scan did not complete (None)"])


class SummaryAndCommandLineTest(unittest.TestCase):
    def setUp(self):
        self.baseline = gate.build_baseline([scan(), scan(edition="patched", detected=[])])

    def test_baseline_from_another_browser(self):
        text, failed = gate.summary([scan(browser="firefox")], self.baseline, "rows")
        self.assertTrue(failed)
        self.assertIn("recorded with chrome, the scans with firefox", text)

    def test_rows_from_two_browsers(self):
        self.assertEqual(run_main([scan(), scan(browser="firefox")], self.baseline)[0], 2)
        self.assertEqual(run_main([scan(), scan(browser="firefox")], write=True)[0], 2)

    def test_missing_and_unknown_editions(self):
        text, failed = gate.summary([scan()], self.baseline, "rows")
        self.assertTrue(failed)
        self.assertIn("**patched**: no scan in the results", text)
        text, failed = gate.summary([scan(), scan(edition="patched", detected=[]), scan(edition="lookalikes")],
                                    self.baseline, "rows")
        self.assertTrue(failed)
        self.assertIn("No baseline for this edition.", text)

    def test_every_row_of_an_edition_is_compared(self):
        text, failed = gate.summary([scan(), scan(detected=[]), scan(edition="patched", detected=[])],
                                    self.baseline, "rows")
        self.assertTrue(failed)
        self.assertIn("Scan 1: practice edition, passed", text)
        self.assertIn("Scan 2: practice edition, regressed", text)

    def test_malformed_rows_exit_2_without_a_traceback(self):
        good = scan()
        cases = {
            "not json": "{not json",
            "a list": "[1, 2]",
            "another record": json.dumps({**good, "record": "detection"}),
            "no edition": json.dumps({k: v for k, v in good.items() if k != "edition"}),
            "browser not text": json.dumps({**good, "browser": 1}),
            "no detected": json.dumps({k: v for k, v in good.items() if k != "detected"}),
            "no categories": json.dumps({k: v for k, v in good.items() if k != "categories"}),
            "no sign-in count": json.dumps({k: v for k, v in good.items() if k != "signed_in_requests"}),
            "detected is null": json.dumps({**good, "detected": None}),
        }
        for name, line in cases.items():
            with self.subTest(name=name):
                code, out, err = run_main([json.dumps(scan(edition="patched", detected=[])), line], self.baseline)
                self.assertEqual(code, 2, out)
                self.assertTrue(err.startswith("Clinic gate: "), err)

    def test_blank_lines_empty_results_and_a_missing_baseline(self):
        self.assertEqual(run_main(["", json.dumps(scan()), "  "], write=True)[0], 0)
        self.assertEqual(run_main([""], write=True)[0], 2)
        self.assertEqual(run_main([scan()], None)[0], 2)
        self.assertEqual(run_main([scan(), scan(edition="patched", detected=[])], {"browser": "chrome"})[0], 2)

    def test_the_summary_shows_rates_headings_and_the_hint(self):
        baseline = gate.build_baseline([scan(), scan(edition="patched", detected=[], false_positives=["6 /go to"])])
        row = scan(detected=DETECTED + ["2 /contact"])
        row["categories"]["browser"] = dict(row["categories"]["browser"], precision=None, recall=0.5)
        text, failed = gate.summary([row, scan(edition="patched", detected=[])], baseline, "rows.jsonl")
        self.assertFalse(failed)
        self.assertIn("| browser | 1 | 1 | 0 | 0 | n/a (1.000) | 0.500 (1.000) |", text)
        self.assertIn("16 pages without a seeded issue, 300 seconds, 3000 requests at the site, 40 of them signed in.",
                      text)
        self.assertIn("**Improvements**\n\n- detected 2 /contact\n", text)
        self.assertIn("**Improvements**\n\n- no longer reported: 6 /go to\n", text)
        self.assertIn("--write rows.jsonl <baseline>` after repeated scans.", text)
        patched = scan(edition="patched", detected=[], false_positives=["6 /go to"])
        text = gate.summary([scan(detected=["2 /contact"]), patched], baseline, "r")[0]
        self.assertIn("**Regressions**\n\n- missed 40012 /search q\n", text)
        self.assertNotIn("Raise the baseline", text)
        code, out, _ = run_main([scan(), scan(edition="patched", detected=[], false_positives=["6 /go to"])], baseline)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("## Scans of the clinic editions\n"))

    def test_write_then_check_round_trip(self):
        rows = [scan(), scan(edition="patched", detected=[], false_positives=["6 /go to"])]
        with TemporaryDirectory() as tmp:
            results, stored = Path(tmp) / "rows.jsonl", Path(tmp) / "baseline.json"
            results.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(["--write", "--note", "n", str(results), str(stored)]), 0)
                self.assertEqual(gate.main([str(results), str(stored)]), 0)
            self.assertEqual(json.loads(stored.read_text(encoding="utf-8")), gate.build_baseline(rows, "n"))
            self.assertEqual(json.loads(stored.read_text(encoding="utf-8"))["note"], "n")
            self.assertTrue(stored.read_bytes().endswith(b"}\n"))


class RecordedBaselineTest(unittest.TestCase):
    BASELINE = Path(__file__).resolve().parent / "fixtures" / "clinic-baseline-chrome.json"

    @unittest.skipUnless(BASELINE.exists(), "no Chrome baseline")
    def test_the_rule_raises_check_5_on_the_redirect_page_and_the_precision_checks_drop_it(self):
        """The rule model raises check 5 on practice's /go: the page sends the value on to the home page, which
        answers 200. Every scan before the alert precision checks reported it (alertRef 6-5); since then WireZap
        drops a check-5 alert that came through a redirect to the value, so no edition's baseline lists it."""
        from fixture_wirezap_clinic_editions import clinic_site
        from test_wirezap_clinic_edges_seeds import check5
        with clinic_site("practice") as site:
            self.assertEqual(check5(site, "/go", "to"), "go")
        baseline = json.loads(self.BASELINE.read_text(encoding="utf-8"))
        for edition in ("practice", "patched", "lookalikes"):
            with self.subTest(edition=edition):
                self.assertNotIn("6 /go to", baseline["editions"][edition]["false_positives"])
                # A scan that reports it again regresses.
                regressions = gate.compare(
                    {**baseline_scan(baseline, edition), "false_positives":
                     baseline["editions"][edition]["false_positives"] + ["6 /go to"]},
                    baseline["editions"][edition])[0]
                self.assertEqual(regressions, ["new false positive 6 /go to"])


def baseline_scan(baseline, edition):
    """A scan row that matches an edition's baseline exactly."""
    recorded = baseline["editions"][edition]
    categories = {category: {"seeded": values["seeded"], "true_positives": values["seeded"], "false_positives": 0,
                             "missed": 0, "precision": values["precision"], "recall": values["recall"]}
                  for category, values in recorded["categories"].items()}
    return {"record": "detection_clinic", "edition": edition, "browser": baseline["browser"], "status": "measured",
            "seeded": recorded["seeded"], "negatives": recorded["negatives"], "detected": list(recorded["detected"]),
            "false_positives": list(recorded["false_positives"]), "reclassified": [],
            "signed_in_requests": recorded["least_signed_in_requests"],
            "sign_out_requests": recorded["most_sign_out_requests"], "elapsed_seconds": 240, "origin_requests": 1700,
            "categories": categories}

if __name__ == "__main__":
    unittest.main()
