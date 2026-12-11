import json
import unittest

from tools.wirezap.report import build_report


def finding(**changes):
    return {
        "project_id": "project-alpha",
        "run_id": "run-first",
        "target_id": "target-development",
        "rule_id": 10021,
        "variant": "variant-one",
        "method": "GET",
        "route_id": "route-invoices",
        "input_id": "input-page",
        "severity": "low",
        "verification": {"result": "reproduced", "reasons": []},
        **changes,
    }


def coverage(**changes):
    return {"status": "complete", "expected": 2, "reached": 2, "reasons": [], **changes}


def report(*findings, project_id="project-alpha", run_id="run-first", summary=None):
    return build_report(
        project_id, run_id, coverage() if summary is None else summary, list(findings)
    )


class ReportTest(unittest.TestCase):
    def test_allowlisted_shape_omits_raw_data_including_reasons_and_selectors(self):
        canary = "CANARY-PRIVATE-CREDENTIAL"
        item = finding(
            target_id=f"target-{canary}",
            route_id=f"route-{canary}",
            input_id=f"input-{canary}",
            variant=f"variant-{canary}",
            url=f"https://example.test/api?token={canary}",
            authorization=f"Bearer {canary}",
            request_body={"password": canary},
            response_body={"cookie": canary},
            evidence=canary,
            verification={"result": "inconclusive", "reasons": [canary], "detail": canary},
        )
        result = report(
            item,
            summary=coverage(
                status="incomplete", reached=1, reasons=[canary], observations=[canary]
            ),
        )
        self.assertEqual(
            set(result), {"schema_version", "assessment_id", "coverage", "findings"}
        )
        self.assertEqual(result["schema_version"], 1)
        self.assertRegex(result["assessment_id"], r"^wza1-[0-9a-f]{64}$")
        self.assertEqual(
            result["coverage"], {"status": "incomplete", "expected": 2, "reached": 1}
        )
        self.assertEqual(len(result["findings"]), 1)
        entry = result["findings"][0]
        self.assertEqual(
            set(entry), {"finding_id", "rule_id", "severity", "verification"}
        )
        self.assertRegex(entry["finding_id"], r"^wz1-[0-9a-f]{64}$")
        self.assertEqual(entry["rule_id"], 10021)
        self.assertEqual(entry["severity"], "low")
        self.assertEqual(entry["verification"], "inconclusive")
        rendered = json.dumps(result)
        for private in (canary, "example.test", "project-alpha", "run-first"):
            self.assertNotIn(private, rendered)

    def test_identity_remains_stable_across_runs_risk_and_verification(self):
        first = report(finding())["findings"][0]
        second = report(
            finding(
                run_id="run-second",
                severity="high",
                verification={"result": "did_not_reproduce", "reasons": []},
            ),
            run_id="run-second",
        )["findings"][0]
        self.assertEqual(first["finding_id"], second["finding_id"])
        self.assertEqual(second["severity"], "high")
        self.assertEqual(second["verification"], "did_not_reproduce")

    def test_identity_v1_matches_the_canonical_sha256_vector(self):
        self.assertEqual(
            report(finding())["findings"][0]["finding_id"],
            "wz1-3048c0ad182905b6da9ed4e0a7b5195804c4a079f09b98bad939d81510aececf",
        )

    def test_assessment_id_is_stable_within_one_project_and_run(self):
        first = report(finding())
        second = report(
            finding(rule_id=10022),
            summary=coverage(status="incomplete", reached=1, reasons=["timeout"]),
        )
        self.assertEqual(first["assessment_id"], second["assessment_id"])
        self.assertNotEqual(first["assessment_id"], first["findings"][0]["finding_id"])

    def test_assessment_id_distinguishes_project_and_run_without_exposing_them(self):
        project = "project-CANARY-FIRST"
        run = "run-CANARY-FIRST"
        first = report(project_id=project, run_id=run)
        for substitute in (
            {"project_id": "project-CANARY-SECOND", "run_id": run},
            {"project_id": project, "run_id": "run-CANARY-SECOND"},
        ):
            with self.subTest(changes=substitute):
                second = report(**substitute)
                self.assertNotEqual(first["assessment_id"], second["assessment_id"])
                self.assertNotIn("CANARY", json.dumps(second))
        self.assertNotIn("CANARY", json.dumps(first))

    def test_identity_tracks_project_target_rule_variant_method_route_and_input(self):
        reference = report(finding())["findings"][0]["finding_id"]
        scenarios = (
            {"project_id": "project-beta"},
            {"target_id": "target-staging"},
            {"rule_id": 10022},
            {"variant": "variant-two"},
            {"method": "PROPFIND"},
            {"route_id": "route-receipts"},
            {"input_id": "input-size"},
        )
        for changes in scenarios:
            with self.subTest(fields=tuple(changes)):
                alternative = report(
                    finding(**changes),
                    project_id=changes.get("project_id", "project-alpha"),
                )["findings"][0]["finding_id"]
                self.assertNotEqual(alternative, reference)

    def test_optional_selectors_use_one_identity_when_omitted_or_empty(self):
        omitted = finding()
        omitted.pop("variant")
        omitted.pop("input_id")
        self.assertEqual(report(omitted), report(finding(variant="", input_id="")))

    def test_serialized_report_is_deterministic_when_findings_are_reordered(self):
        first = finding()
        second = finding(rule_id=10022)
        self.assertEqual(json.dumps(report(first, second)), json.dumps(report(second, first)))

    def test_rule_zero_is_a_rule(self):
        # ZAP's Directory Browsing rule has ID 0.
        built = report(finding(rule_id=0), finding(rule_id=10021))
        self.assertEqual([0, 10021], sorted(row["rule_id"] for row in built["findings"]))

    def test_duplicate_identity_rejected_without_silently_merging_verdicts(self):
        conflicting = finding(
            verification={"result": "did_not_reproduce", "reasons": []}
        )
        with self.assertRaisesRegex(ValueError, "duplicate finding identity"):
            report(finding(), conflicting)

    def test_findings_from_other_projects_and_runs_cannot_be_exported(self):
        for field in ("project_id", "run_id"):
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "does not belong") as err:
                    report(finding(**{field: "another-CANARY-scope"}))
                self.assertNotIn("CANARY", str(err.exception))

    def test_malformed_selectors_and_enums_never_echo_private_input(self):
        cases = (
            {"target_id": "https://example.test/CANARY"},
            {"route_id": "route\nCANARY"},
            {"input_id": "route/CANARY"},
            {"variant": "x" * 129},
            {"method": "CANARY request"},
            {"rule_id": True},
            {"rule_id": -1},
            {"rule_id": 2**31},
            {"rule_id": 10021.0},
            {"severity": "CANARY"},
            {"severity": []},
            {"verification": {"result": "CANARY", "reasons": []}},
            {"verification": {"result": {}, "reasons": []}},
        )
        for changes in cases:
            with self.subTest(fields=tuple(changes)), self.assertRaises(ValueError) as err:
                report(finding(**changes))
            self.assertNotIn("CANARY", str(err.exception))

    def test_contradictory_coverage_is_rejected(self):
        cases = (
            {"reached": 1},
            {"reached": 3},
            {"expected": 0, "reached": 0},
            {"status": "incomplete", "reached": 3},
            {"expected": True, "reached": 1},
            {"expected": 2**31},
            {"reached": -1},
            {"status": {}},
            {"reasons": ["browser_not_ready"]},
            {"reasons": "browser_not_ready"},
        )
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                report(summary=coverage(**changes))

    def test_every_route_reached_can_still_be_incomplete(self):
        result = report(summary=coverage(status="incomplete", reasons=["run_cancelled"]))
        self.assertEqual(result["coverage"]["status"], "incomplete")

    def test_indeterminate_run_may_have_no_expected_routes_or_findings(self):
        result = report(
            summary=coverage(
                status="incomplete", reasons=["empty_scope"], expected=0, reached=0
            )
        )
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["coverage"]["expected"], 0)

    def test_confirmed_result_with_incomplete_prerequisites_is_rejected(self):
        for verdict in ("reproduced", "did_not_reproduce"):
            with self.subTest(verdict=verdict), self.assertRaisesRegex(ValueError, "reasons"):
                report(
                    finding(
                        verification={
                            "result": verdict,
                            "reasons": ["processing_not_confirmed"],
                        }
                    )
                )

    def test_malformed_container_shapes_and_excess_entries_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "coverage"):
            report(summary=[])
        with self.assertRaisesRegex(ValueError, "finding must be an object"):
            report(None)
        for wrong in ({}, (), [None] * 10_001):
            with self.subTest(kind=type(wrong).__name__):
                with self.assertRaisesRegex(ValueError, "list"):
                    build_report("project-alpha", "run-first", coverage(), wrong)


if __name__ == "__main__":
    unittest.main()
