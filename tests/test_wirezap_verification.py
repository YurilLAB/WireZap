import unittest

from tools.wirezap.verification import verify_finding


class FindingVerificationTest(unittest.TestCase):
    def setUp(self):
        self.valid = {
            "target_matched": True,
            "scope_matched": True,
            "identity_matched": True,
            "rule_matched": True,
            "rule_executed": True,
            "processing_complete": True,
            "response_verified": True,
            "response_status": 200,
            "evidence_observed": True,
        }

    def test_explicit_observations_with_confirmed_prerequisites(self):
        for observed, result in (
            (True, "reproduced"),
            (False, "did_not_reproduce"),
        ):
            for status in (200, 204, 299):
                with self.subTest(observed=observed, status=status):
                    data = dict(self.valid, evidence_observed=observed, response_status=status)
                    self.assertEqual(verify_finding(data), {"result": result, "reasons": []})

    def test_each_prerequisite_is_required_for_positive_and_negative_outcomes(self):
        checks = {
            "target_matched": "target_not_confirmed",
            "scope_matched": "scope_not_confirmed",
            "identity_matched": "identity_not_confirmed",
            "rule_matched": "rule_not_confirmed",
            "rule_executed": "rule_execution_not_confirmed",
            "processing_complete": "processing_not_confirmed",
            "response_verified": "response_not_confirmed",
        }
        for observed in (True, False):
            for key, reason in checks.items():
                for bad_value in (False, None, "true", 1, []):
                    with self.subTest(observed=observed, field=key, value=bad_value):
                        data = dict(self.valid, evidence_observed=observed)
                        data[key] = bad_value
                        self.assertEqual(
                            verify_finding(data), {"result": "inconclusive", "reasons": [reason]}
                        )
                with self.subTest(observed=observed, missing_field=key):
                    data = dict(self.valid, evidence_observed=observed)
                    del data[key]
                    self.assertEqual(
                        verify_finding(data), {"result": "inconclusive", "reasons": [reason]}
                    )

    def test_missing_or_nonboolean_observation_never_closes_a_finding(self):
        missing = dict(self.valid)
        del missing["evidence_observed"]
        invalid = (
            missing,
            *(dict(self.valid, evidence_observed=value) for value in (None, "", "false", 0, 1, {})),
        )
        for data in invalid:
            with self.subTest(data=data):
                self.assertEqual(
                    verify_finding(data),
                    {"result": "inconclusive", "reasons": ["evidence_observation_not_confirmed"]},
                )

    def test_outage_redirect_or_malformed_status_never_validates_evidence(self):
        invalid_statuses = (199, 300, 302, 401, 403, 404, 503, 600, "200", 200.0, True, None)
        for observed in (True, False):
            for status in invalid_statuses:
                with self.subTest(observed=observed, status=status):
                    data = dict(self.valid, evidence_observed=observed, response_status=status)
                    self.assertEqual(
                        verify_finding(data),
                        {"result": "inconclusive", "reasons": ["successful_response_not_confirmed"]},
                    )
            with self.subTest(observed=observed, missing_status=True):
                data = dict(self.valid, evidence_observed=observed)
                del data["response_status"]
                self.assertEqual(
                    verify_finding(data),
                    {"result": "inconclusive", "reasons": ["successful_response_not_confirmed"]},
                )

    def test_login_page_wrong_identity_and_pending_rules_report_all_blockers(self):
        data = dict(
            self.valid,
            identity_matched=False,
            rule_executed=False,
            processing_complete=False,
            response_verified=False,
            evidence_observed=False,
        )

        self.assertEqual(
            verify_finding(data),
            {
                "result": "inconclusive",
                "reasons": [
                    "identity_not_confirmed",
                    "rule_execution_not_confirmed",
                    "processing_not_confirmed",
                    "response_not_confirmed",
                ],
            },
        )

    def test_transformed_response_leaves_both_outcomes_inconclusive(self):
        # RFC 9110 section 15.3.4: a transforming proxy modified the origin server's 200 response.
        for observed in (True, False):
            with self.subTest(observed=observed):
                data = dict(self.valid, response_status=203, evidence_observed=observed)
                self.assertEqual(
                    verify_finding(data),
                    {"result": "inconclusive", "reasons": ["origin_response_not_confirmed"]},
                )

    def test_partial_or_delta_response_leaves_both_outcomes_inconclusive(self):
        for status in (206, 226):
            for observed in (True, False):
                with self.subTest(status=status, observed=observed):
                    data = dict(self.valid, response_status=status, evidence_observed=observed)
                    self.assertEqual(
                        verify_finding(data),
                        {"result": "inconclusive", "reasons": ["complete_response_not_confirmed"]},
                    )

    def test_unknown_metadata_and_invalid_values_stay_out_of_the_verdict(self):
        marker = "synthetic-private-finding-data"
        data = dict(self.valid, target_matched=marker, response_body=marker)
        self.assertEqual(
            verify_finding(data),
            {"result": "inconclusive", "reasons": ["target_not_confirmed"]},
        )
        self.assertEqual(data["response_body"], marker)

    def test_nonobject_evidence_is_rejected(self):
        for data in (None, [], ["synthetic-private-value"], "", True):
            with self.subTest(data=data):
                with self.assertRaisesRegex(
                    ValueError, "^Finding verification evidence must be an object$"
                ):
                    verify_finding(data)


if __name__ == "__main__":
    unittest.main()
