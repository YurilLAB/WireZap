from copy import deepcopy
from itertools import product
import json
import unittest

from test_wirezap_cli import assessment
from test_wirezap_har import URL, archive, entry, record_for
from tools.wirezap.comparison import compare_assessments


def bind(record, **identity):
    """Keep the repeated project and run declarations tied to the record."""
    record.update(identity)
    record["coverage"].update(identity)
    for finding in record["findings"]:
        finding.update(identity)
        finding["evidence_checks"]["context"].update(identity)
    return record


def finding_for(record, input_id, **checks):
    finding = deepcopy(record["findings"][0])
    finding["input_id"] = input_id
    finding["evidence_checks"]["context"]["input_id"] = input_id
    finding["evidence_checks"].update(checks)
    return finding


class AssessmentComparisonTest(unittest.TestCase):
    def setUp(self):
        self.before = assessment()
        self.after = bind(assessment(), run_id="private-after-canary")

    def test_retains_paired_verdicts_and_severities(self):
        self.after["findings"][0]["evidence_checks"]["evidence_observed"] = False
        self.after["findings"][0]["severity"] = "low"
        comparison = compare_assessments(self.before, self.after)
        self.assertEqual(set(comparison), {"schema_version", "before", "after", "comparison_limits", "findings"})
        self.assertEqual(comparison["schema_version"], 1)
        self.assertEqual(comparison["comparison_limits"], [])
        self.assertNotEqual(comparison["before"]["assessment_id"], comparison["after"]["assessment_id"])
        for side in ("before", "after"):
            self.assertEqual(set(comparison[side]), {"assessment_id", "coverage"})
            self.assertEqual(
                comparison[side]["coverage"],
                {"status": "complete", "expected": 1, "reached": 1},
            )
        finding, = comparison["findings"]
        self.assertEqual(set(finding), {"finding_id", "rule_id", "before", "after"})
        self.assertRegex(finding["finding_id"], r"^wz1-[0-9a-f]{64}$")
        self.assertEqual(finding["rule_id"], 1)
        self.assertEqual(finding["before"], {"severity": "medium", "verification": "reproduced"})
        self.assertEqual(finding["after"], {"severity": "low", "verification": "did_not_reproduce"})

    def test_absence_is_null_even_with_complete_coverage(self):
        self.before["findings"].append(finding_for(self.before, "removed-canary"))
        self.after["findings"].append(finding_for(self.after, "added-canary"))
        comparison = compare_assessments(self.before, self.after)
        self.assertEqual(comparison["comparison_limits"], ["finding_set_changed"])
        rows = comparison["findings"]
        self.assertEqual(len(rows), 3)
        ids = [row["finding_id"] for row in rows]
        self.assertEqual(ids, sorted(set(ids)))
        self.assertEqual(sum(row["after"] is None for row in rows), 1)
        self.assertEqual(sum(row["before"] is None for row in rows), 1)
        self.assertNotIn("canary", json.dumps(comparison))

    def test_distinguishes_inconclusive_evidence_from_absence(self):
        self.after["findings"][0]["evidence_checks"]["rule_executed"] = False
        comparison = compare_assessments(self.before, self.after)
        self.assertEqual(comparison["findings"][0]["after"]["verification"], "inconclusive")
        self.assertEqual(comparison["comparison_limits"], ["after_findings_inconclusive"])

    def test_flags_incomplete_runs_scope_changes_and_auth_changes_in_order(self):
        self.before["coverage"]["stop_reason"] = "time_limit"
        self.before["findings"][0]["evidence_checks"]["response_verified"] = False
        self.after["coverage"].update(
            expected_routes=["another-private-route-canary"], authentication_required=False,
        )
        self.after["findings"][0]["evidence_checks"]["processing_complete"] = False
        comparison = compare_assessments(self.before, self.after)
        self.assertEqual(comparison["comparison_limits"], [
            "before_coverage_incomplete", "after_coverage_incomplete",
            "before_findings_inconclusive", "after_findings_inconclusive",
            "route_inventory_changed", "authentication_requirement_changed",
        ])
        self.assertEqual(comparison["before"]["coverage"]["reached"], 1)
        self.assertEqual(comparison["after"]["coverage"]["reached"], 0)

    def test_an_unknown_authentication_requirement_does_not_imply_a_change(self):
        del self.after["coverage"]["authentication_required"]
        comparison = compare_assessments(self.before, self.after)
        self.assertEqual(comparison["comparison_limits"], [
            "after_coverage_incomplete", "authentication_requirement_unknown",
        ])

    def test_retains_manual_inventory_set_semantics(self):
        self.before["coverage"]["expected_routes"] *= 2
        self.after["coverage"]["expected_routes"].append("second-private-route")
        self.before["coverage"]["expected_routes"].insert(0, "second-private-route")
        for record in (self.before, self.after):
            visit = record["coverage"]["observations"][0]
            record["coverage"]["observations"].append({**visit, "route_id": "second-private-route"})
        comparison = compare_assessments(self.before, self.after)
        self.assertEqual(comparison["comparison_limits"], [])
        self.assertEqual(comparison["after"]["coverage"]["expected"], 2)

    def test_declared_context_limits_preserve_verdicts_and_redact_all_values(self):
        fields = ("environment_id", "role_id", "policy_id")
        codes = ("environment_changed", "role_changed", "policy_changed")
        self.before["comparison_context"] = {key: "private-baseline-canary" for key in fields}
        baseline = compare_assessments(self.before, self.after)["findings"]
        for changed in product((False, True), repeat=len(fields)):
            with self.subTest(changed=changed):
                self.after["comparison_context"] = {
                    key: "private-followup-canary" if differs else "private-baseline-canary"
                    for key, differs in zip(fields, changed)
                }
                report = compare_assessments(self.before, self.after, require_context=True)
                self.assertEqual(report["comparison_limits"], [
                    code for code, differs in zip(codes, changed) if differs
                ])
                self.assertEqual(report["findings"], baseline)
                self.assertNotIn("canary", json.dumps(report))

    def test_context_absence_is_distinct_from_a_declared_change(self):
        self.assertEqual(compare_assessments(self.before, self.after)["comparison_limits"], [])
        self.assertEqual(
            compare_assessments(self.before, self.after, require_context=True)["comparison_limits"],
            ["comparison_context_missing"],
        )
        self.after["coverage"]["stop_reason"] = "time_limit"
        context = {"environment_id": "dev", "role_id": "visitor", "policy_id": "p1"}
        for record in (self.before, self.after):
            with self.subTest(record=record["run_id"]):
                record["comparison_context"] = context
                self.assertEqual(compare_assessments(self.before, self.after)["comparison_limits"],
                                 ["after_coverage_incomplete", "comparison_context_missing"])
                del record["comparison_context"]

    def test_rejects_ambiguous_or_malformed_declared_context(self):
        context = {"environment_id": "dev", "role_id": "role", "policy_id": "p1"}
        for value in (
            None, [], {}, {"environment_id": "dev"}, {**context, "build_id": "rev"},
            {**context, "role_id": "role\n"}, {**context, "environment_id": False},
            {**context, "role_id": "a" * 129}, {**context, "policy_id": ""},
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.before["comparison_context"] = value
                compare_assessments(self.before, self.after)

    def test_flags_a_change_between_recorded_capture_and_manual_evidence(self):
        raw = archive(entry())
        before = record_for(raw)
        comparison = compare_assessments(before, self.after, before_har=raw)
        self.assertEqual(comparison["comparison_limits"], ["evidence_source_changed"])

    def test_two_different_capture_files_can_have_identical_route_rules(self):
        earlier = archive(entry())
        later = archive(entry(), entry(status=200))
        before, after = record_for(earlier), bind(record_for(later), run_id="private-after-canary")
        rule = after["har"]["routes"][0]
        rule["body_sha256"] = rule["body_sha256"].upper()
        comparison = compare_assessments(before, after, before_har=earlier, after_har=later)
        self.assertEqual(comparison["comparison_limits"], [])
        for private_value in (URL, rule["body_sha256"], after["har"]["sha256"], "canary"):
            self.assertNotIn(private_value, json.dumps(comparison))

    def test_same_capture_bytes_are_reviewable_across_two_distinct_runs(self):
        raw = archive(entry())
        before = record_for(raw)
        after = bind(record_for(raw), run_id="private-after-canary")
        after["har"]["sha256"] = after["har"]["sha256"].upper()
        comparison = compare_assessments(before, after, before_har=raw, after_har=raw)
        self.assertEqual(comparison["comparison_limits"], ["har_capture_reused"])

    def test_flags_changed_request_method_exact_url_and_expected_body_digest(self):
        raw = archive(entry())
        before = record_for(raw)
        for field, replacement in (
            ("method", "HEAD"),
            ("url", URL + "&private=variant-canary"),
            ("body_sha256", "0" * 64),
        ):
            with self.subTest(field=field):
                after = bind(record_for(raw), run_id="private-after-canary")
                after["har"]["routes"][0][field] = replacement
                comparison = compare_assessments(before, after, before_har=raw, after_har=raw)
                self.assertEqual(comparison["comparison_limits"], [
                    "after_coverage_incomplete", "har_route_rules_changed", "har_capture_reused",
                ])

    def test_comparison_accounts_for_explicit_and_omitted_status_proofs(self):
        raw = archive(entry(status=202))
        for old, new, changed in ((None, 202, True), (202, None, True), (202, 202, False),
                                  (200, 202, True)):
            with self.subTest(old=old, new=new):
                before = record_for(raw)
                after = bind(record_for(raw), run_id="other")
                for record, status in ((before, old), (after, new)):
                    if status is not None:
                        record["schema_version"] = 2
                        record["har"]["routes"][0]["expected_status"] = status
                report = compare_assessments(before, after, before_har=raw, after_har=raw)
                self.assertEqual("har_route_rules_changed" in report["comparison_limits"], changed)
                self.assertEqual(report["before"]["coverage"]["reached"], int(old != 200))
                self.assertEqual(report["after"]["coverage"]["reached"], 1)
                self.assertNotIn("expected_status", json.dumps(report))

    def test_har_inventory_change_alone_does_not_imply_a_changed_shared_route_rule(self):
        raw = archive(entry())
        before = record_for(raw)
        after = bind(record_for(raw), run_id="private-after-canary")
        rule = after["har"]["routes"][0]
        after["coverage"]["expected_routes"] = ["new-private-route"]
        rule["route_id"] = "new-private-route"
        comparison = compare_assessments(before, after, before_har=raw, after_har=raw)
        self.assertEqual(
            comparison["comparison_limits"], ["route_inventory_changed", "har_capture_reused"]
        )

    def test_rejects_mix_of_different_projects_or_duplicate_run(self):
        for identity, message in (
            ({"project_id": "other-project"}, "different projects"),
            ({"run_id": self.before["run_id"]}, "same run"),
        ):
            with self.subTest(identity=identity), self.assertRaisesRegex(ValueError, message):
                compare_assessments(self.before, bind(deepcopy(self.after), **identity))

    def test_rejects_invalid_record_and_stale_capture(self):
        bad = deepcopy(self.after)
        bad["findings"][0]["run_id"] = "another-run"
        with self.assertRaisesRegex(ValueError, "another assessment"):
            compare_assessments(self.before, bad)
        raw = archive(entry())
        after = bind(record_for(raw), run_id="private-after-canary")
        with self.assertRaisesRegex(ValueError, "HAR digest differs"):
            compare_assessments(self.before, after, after_har=raw + b" ")

    def test_deterministic_for_findings_and_does_not_mutate_inputs(self):
        self.before["findings"].extend(finding_for(self.before, input_id) for input_id in ("a", "b"))
        self.after["findings"].extend(finding_for(self.after, input_id) for input_id in ("b", "c"))
        before, after = deepcopy(self.before), deepcopy(self.after)
        comparison = compare_assessments(self.before, self.after)
        self.assertEqual((self.before, self.after), (before, after))
        before["findings"].reverse()
        after["findings"].reverse()
        self.assertEqual(comparison, compare_assessments(before, after))

    def test_findings_are_sorted_by_stable_identifier(self):
        # The documented order must not depend on input order or on string hashing.
        inputs = [f"input-{index}" for index in range(24)]
        self.before["findings"].extend(finding_for(self.before, name) for name in inputs[:16])
        self.after["findings"].extend(finding_for(self.after, name) for name in reversed(inputs[8:]))
        identifiers = [row["finding_id"] for row in compare_assessments(self.before, self.after)["findings"]]
        self.assertEqual(len(identifiers), 25)
        self.assertEqual(identifiers, sorted(identifiers))


if __name__ == "__main__":
    unittest.main()
