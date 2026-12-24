import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_wirezap_cli import ROOT, assessment
from test_wirezap_har import archive, entry, record_for


def set_run(record, run_id):
    record["run_id"] = run_id
    record["coverage"]["run_id"] = run_id
    for finding in record["findings"]:
        finding["run_id"] = run_id
        finding["evidence_checks"]["context"]["run_id"] = run_id


class ComparisonCommandTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.before_path = self.root / "private-before-path.json"
        self.after_path = self.root / "private-after-path.json"
        self.before = assessment()
        self.after = copy.deepcopy(self.before)
        set_run(self.after, "private-follow-up-canary")

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "tools.wirezap.compare", *map(str, args)],
            cwd=ROOT, capture_output=True, check=False, timeout=10,
        )

    def write_records(self):
        self.before_path.write_text(json.dumps(self.before), encoding="utf-8")
        self.after_path.write_text(json.dumps(self.after), encoding="utf-8")

    def compare(self, *args):
        return self.cli(self.before_path, self.after_path, *args)

    def assert_invalid(self, result):
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, b"", b"Invalid WireZap comparison input." + os.linesep.encode()))

    def test_matching_finding_reports_its_two_distinct_verdicts(self):
        self.before["findings"][0]["evidence"] = "private-evidence-canary"
        self.after["findings"][0]["evidence_checks"]["evidence_observed"] = False
        self.write_records()
        output = self.compare()
        self.assertEqual(output.returncode, 0, output.stderr)
        self.assertNotIn(b"canary", output.stdout)
        parsed = json.loads(output.stdout)
        self.assertEqual(parsed["comparison_limits"], [])
        finding, = parsed["findings"]
        self.assertEqual(finding["before"]["verification"], "reproduced")
        self.assertEqual(finding["after"]["verification"], "did_not_reproduce")
        self.assertNotEqual(parsed["before"]["assessment_id"], parsed["after"]["assessment_id"])

    def test_missing_follow_up_is_not_a_verdict(self):
        self.after["findings"] = []
        self.after["coverage"]["browser_ready"] = False
        self.write_records()
        result = self.compare()
        self.assertEqual(result.returncode, 3, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["comparison_limits"], ["after_coverage_incomplete", "finding_set_changed"])
        self.assertIsNone(report["findings"][0]["after"])

    def test_partial_and_delta_findings_require_review(self):
        for status in (203, 206, 226):
            with self.subTest(status=status):
                self.after["findings"][0]["evidence_checks"].update(
                    response_status=status, evidence_observed=False,
                )
                self.write_records()
                result = self.compare()
                self.assertEqual(result.returncode, 3, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["comparison_limits"], ["after_findings_inconclusive"])
                self.assertEqual(report["findings"][0]["after"]["verification"], "inconclusive")

    def test_har_digests_are_checked_separately_and_reuse_is_visible(self):
        before_raw = archive(entry())
        after_raw = archive(entry(), entry())
        self.before = record_for(before_raw)
        self.after = record_for(after_raw)
        set_run(self.after, "private-follow-up-canary")
        self.write_records()
        first, second = self.root / "first.har", self.root / "second.har"
        first.write_bytes(before_raw)
        second.write_bytes(after_raw)
        self.assert_invalid(self.compare("--before-har", first))
        self.assert_invalid(self.compare("--before-har", second, "--after-har", first))
        result = self.compare("--before-har", first, "--after-har", second)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["comparison_limits"], [])
        self.assertNotIn(self.before["har"]["sha256"].encode(), result.stdout)

        self.after["har"]["sha256"] = self.before["har"]["sha256"].upper()
        self.write_records()
        result = self.compare("--before-har", first, "--after-har", first)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(json.loads(result.stdout)["comparison_limits"], ["har_capture_reused"])

    def test_invalid_and_unreadable_files_emit_fixed_errors(self):
        self.write_records()
        self.assert_invalid(self.cli(self.before_path, self.root / "private-missing.json"))
        self.after_path.write_bytes(b'{"schema_version": 1, "schema_version": 2, "private-field": null}')
        self.assert_invalid(self.compare())
        self.after_path.write_bytes(b" " * (4 * 1024 * 1024 + 1))
        self.assert_invalid(self.compare())

    def test_same_run_and_usage_are_distinct_errors(self):
        self.write_records()
        self.assert_invalid(self.cli(self.before_path, self.before_path))
        result = self.cli(self.before_path)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")

    def test_require_context_and_private_declarations(self):
        self.write_records()
        result = self.compare("--require-context")
        self.assertEqual(result.returncode, 3)
        self.assertEqual(json.loads(result.stdout)["comparison_limits"], ["comparison_context_missing"])
        context = {"environment_id": "qa", "role_id": "reader", "policy_id": "fixture-policy"}
        self.before["comparison_context"] = context
        self.after["comparison_context"] = {**context, "role_id": "canary-owner"}
        self.write_records()
        result = self.compare()
        self.assertEqual(result.returncode, 3)
        self.assertEqual(json.loads(result.stdout)["comparison_limits"], ["role_changed"])
        self.assertNotIn(b"canary-owner", result.stdout + result.stderr)
        self.after["comparison_context"] = context.copy()
        self.write_records()
        self.assertEqual(self.compare("--require-context").returncode, 0)
        self.after["comparison_context"]["role_id"] = "private@example.invalid"
        self.write_records()
        self.assert_invalid(self.compare("--require-context"))


if __name__ == "__main__":
    unittest.main()
