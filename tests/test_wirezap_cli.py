import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def assessment():
    identity = {
        "project_id": "private-project-canary",
        "run_id": "private-run-canary",
        "target_id": "private-target-canary",
        "rule_id": 1,
        "method": "GET",
        "route_id": "private-route-canary",
    }
    return {
        "schema_version": 1,
        "project_id": identity["project_id"],
        "run_id": identity["run_id"],
        "coverage": {
            "project_id": identity["project_id"],
            "run_id": identity["run_id"],
            "expected_routes": [identity["route_id"]],
            "browser_ready": True,
            "extension_ready": True,
            "authentication_required": True,
            "authenticated": True,
            "stop_reason": "exhausted",
            "observations": [
                {
                    "route_id": identity["route_id"],
                    "response_status": 200,
                    "in_scope": True,
                    "response_verified": True,
                }
            ],
        },
        "findings": [
            {
                **identity,
                "severity": "medium",
                "evidence_checks": {
                    "context": dict(identity),
                    "target_matched": True,
                    "scope_matched": True,
                    "identity_matched": True,
                    "rule_matched": True,
                    "rule_executed": True,
                    "processing_complete": True,
                    "response_verified": True,
                    "response_status": 200,
                    "evidence_observed": True,
                },
            }
        ],
    }


def cli(raw=b"", *args):
    return subprocess.run(
        [sys.executable, "-m", "tools.wirezap", *args],
        cwd=ROOT,
        input=raw,
        capture_output=True,
        timeout=10,
        check=False,
    )


class AssessmentCommandTest(unittest.TestCase):
    def run_record(self, record, expected_exit):
        result = cli(json.dumps(record).encode())
        self.assertEqual(result.returncode, expected_exit, result.stderr)
        self.assertEqual(result.stderr, b"")
        return json.loads(result.stdout)

    def test_shareable_output_omits_private_input(self):
        record = assessment()
        finding = record["findings"][0]
        finding["url"] = "https://fixture.invalid/item?token=private-url-canary"
        finding["headers"] = {"Cookie": "private-cookie-canary"}
        finding["evidence"] = "<script>private-evidence-canary</script>"
        record["notes"] = "private-notes-canary"
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "assessment.json"
            source.write_text(json.dumps(record), encoding="utf-8")
            result = cli(b"", str(source))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(b"canary", result.stdout)
        self.assertNotIn(b"fixture.invalid", result.stdout)
        output = json.loads(result.stdout)
        self.assertEqual(output["coverage"], {"status": "complete", "expected": 1, "reached": 1})
        self.assertEqual(output["findings"][0]["verification"], "reproduced")

    def test_valid_negative_and_outage_are_separate(self):
        record = assessment()
        checks = record["findings"][0]["evidence_checks"]
        checks["evidence_observed"] = False
        self.assertEqual(
            self.run_record(record, 0)["findings"][0]["verification"], "did_not_reproduce"
        )
        for response_status, response_verified in ((503, True), (200, False)):
            with self.subTest(status=response_status, verified=response_verified):
                checks["response_status"] = response_status
                checks["response_verified"] = response_verified
                self.assertEqual(
                    self.run_record(record, 3)["findings"][0]["verification"], "inconclusive"
                )

    def test_evidence_from_another_route_run_or_rule_is_inconclusive(self):
        for key, value in (("route_id", "other"), ("run_id", "other"), ("rule_id", True)):
            with self.subTest(key=key):
                record = assessment()
                record["findings"][0]["evidence_checks"]["context"][key] = value
                self.assertEqual(
                    self.run_record(record, 3)["findings"][0]["verification"], "inconclusive"
                )

    def test_unbound_evidence_and_supplied_verdict_cannot_bypass_checks(self):
        record = assessment()
        finding = record["findings"][0]
        finding["verification"] = {"result": "reproduced", "reasons": []}
        del finding["evidence_checks"]["context"]
        self.assertEqual(
            self.run_record(record, 3)["findings"][0]["verification"], "inconclusive"
        )

    def test_browser_false_green_is_incomplete_even_with_a_valid_finding(self):
        record = assessment()
        record["coverage"]["browser_ready"] = False
        output = self.run_record(record, 3)
        self.assertEqual(output["coverage"], {"status": "incomplete", "expected": 1, "reached": 1})
        self.assertEqual(output["findings"][0]["verification"], "reproduced")

    def test_stable_reference_does_not_include_run_id(self):
        record = assessment()
        first = self.run_record(record, 0)["findings"][0]["finding_id"]
        changed = copy.deepcopy(record)
        finding = changed["findings"][0]
        for part in (changed, changed["coverage"], finding, finding["evidence_checks"]["context"]):
            part["run_id"] = "next-run"
        second = self.run_record(changed, 0)["findings"][0]["finding_id"]
        self.assertEqual(first, second)

    def test_mixed_assessment_data_is_rejected(self):
        for section in ("coverage", "finding"):
            with self.subTest(section=section):
                record = assessment()
                part = record["coverage"] if section == "coverage" else record["findings"][0]
                part["project_id"] = "private-other-project"
                result = cli(json.dumps(record).encode())
                self.assertEqual(result.returncode, 1)
                self.assertNotIn(b"private", result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_duplicate_fields_and_nonfinite_values_are_rejected(self):
        canonical = json.dumps(assessment()).encode()
        conflicting = canonical.replace(b'"browser_ready": true', b'"browser_ready": false, "browser_ready": true')
        nonfinite = canonical.replace(b'"response_status": 200', b'"response_status": NaN', 1)
        overflowed_exponent = b'{"raw-temporary-field":1e999}'
        for value in (conflicting, nonfinite, overflowed_exponent):
            result = cli(value)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b"")

    def test_usage_error_is_distinct_from_incomplete_evidence(self):
        result = cli(b"", "--invalid-option")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")

    def test_malformed_input_has_a_redacted_error(self):
        for value in (b'{"private-header-canary":', b"[]", b"\xff", b"0" * (4 * 1024 * 1024 + 1)):
            result = cli(value)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, b"Invalid WireZap assessment record." + os.linesep.encode())


if __name__ == "__main__":
    unittest.main()
