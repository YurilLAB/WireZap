import unittest

from tools.wirezap.coverage import evaluate_coverage


def observation(route_id="dashboard", **fields):
    return {
        "route_id": route_id,
        "response_status": 200,
        "in_scope": True,
        "response_verified": True,
        **fields,
    }


def evidence(**fields):
    return {
        "expected_routes": ["dashboard"],
        "observations": [observation()],
        "browser_ready": True,
        "extension_ready": True,
        "authentication_required": False,
        "stop_reason": "exhausted",
        **fields,
    }


class CoverageTest(unittest.TestCase):
    def test_verified_observations_complete_authenticated_crawl(self):
        result = evaluate_coverage(
            evidence(
                authentication_required=True,
                authenticated=True,
                expected_routes=["dashboard", "account"],
                observations=[observation(), observation("account", response_status=204)],
            )
        )
        self.assertEqual(
            result, {"status": "complete", "reasons": [], "expected": 2, "reached": 2}
        )

    def test_duplicate_and_unexpected_routes_do_not_raise_count(self):
        result = evaluate_coverage(
            evidence(
                expected_routes=["dashboard", "dashboard"],
                observations=[observation(), observation(), observation("unlisted")],
            )
        )
        self.assertEqual(
            result, {"status": "complete", "reasons": [], "expected": 1, "reached": 1}
        )

    def test_case_and_whitespace_do_not_merge_route_ids(self):
        result = evaluate_coverage(
            evidence(expected_routes=["Dashboard", "dashboard "], observations=[observation()])
        )
        self.assertEqual(
            result,
            {"status": "incomplete", "reasons": ["routes_not_reached"], "expected": 2, "reached": 0},
        )

    def test_failure_redirect_or_unverified_success_cannot_qualify(self):
        for item in (
            observation(response_status=503),
            observation(response_status=403),
            observation(response_status=302),
            observation(response_status=203),
            observation(response_status=206),
            observation(response_status=226),
            observation(response_verified=False),
            observation(in_scope=False),
            {"route_id": "dashboard", "response_status": 200, "in_scope": True},
            {"route_id": "dashboard", "in_scope": True, "response_verified": True},
        ):
            with self.subTest(item=item):
                result = evaluate_coverage(evidence(observations=[item]))
                self.assertEqual(result["status"], "incomplete")
                self.assertEqual(result["reached"], 0)
                self.assertEqual(result["reasons"], ["routes_not_reached"])

    def test_one_verified_response_is_enough_to_establish_a_visit(self):
        result = evaluate_coverage(
            evidence(observations=[observation(response_status=503), observation()])
        )
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["reached"], 1)

    def test_parts_of_different_observations_do_not_establish_a_visit(self):
        result = evaluate_coverage(
            evidence(
                observations=[
                    observation(in_scope=False),
                    observation(response_verified=False),
                    observation(response_status=503),
                ]
            )
        )
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["reached"], 0)

    def test_empty_declared_scope_remains_incomplete(self):
        result = evaluate_coverage(evidence(expected_routes=[]))
        self.assertEqual(
            result,
            {"status": "incomplete", "reasons": ["no_expected_routes"], "expected": 0, "reached": 0},
        )

    def test_zero_observations_remains_incomplete(self):
        missing = evidence()
        del missing["observations"]
        for data in (evidence(observations=[]), missing):
            with self.subTest(data=data):
                result = evaluate_coverage(data)
                self.assertEqual(result["reached"], 0)
                self.assertEqual(result["reasons"], ["routes_not_reached"])

    def test_readiness_authentication_and_stop_block_completion_even_with_a_visit(self):
        for changes, reason in (
            ({"browser_ready": False}, "browser_not_ready"),
            ({"extension_ready": False}, "extension_not_ready"),
            (
                {"authentication_required": True, "authenticated": False},
                "authentication_unverified",
            ),
            ({"authentication_required": True}, "authentication_unverified"),
            ({"stop_reason": "time_limit"}, "time_limit_reached"),
            ({"stop_reason": "depth_limit"}, "depth_limit_reached"),
            ({"stop_reason": "scope_limit"}, "scope_limit_reached"),
            ({"stop_reason": "error"}, "crawl_error"),
            ({"stop_reason": "cancelled"}, "crawl_cancelled"),
            ({"stop_reason": "unknown"}, "crawl_not_exhausted"),
        ):
            with self.subTest(changes=changes):
                result = evaluate_coverage(evidence(**changes))
                self.assertEqual(result["status"], "incomplete")
                self.assertEqual(result["reasons"], [reason])
                self.assertEqual(result["reached"], 1)

    def test_missing_completion_flags_do_not_assume_success(self):
        for field, reason in (
            ("browser_ready", "browser_not_ready"),
            ("extension_ready", "extension_not_ready"),
            ("authentication_required", "authentication_requirement_unknown"),
            ("stop_reason", "crawl_not_exhausted"),
        ):
            with self.subTest(field=field):
                data = evidence()
                del data[field]
                result = evaluate_coverage(data)
                self.assertEqual(result["status"], "incomplete")
                self.assertEqual(result["reasons"], [reason])

    def test_malformed_evidence_raises_value_error(self):
        for data in (
            [],
            evidence(expected_routes="dashboard"),
            evidence(expected_routes=[" "]),
            evidence(observations="dashboard"),
            evidence(observations=[None]),
            evidence(observations=[{"response_status": 200}]),
            evidence(observations=[observation(response_status="200")]),
            evidence(observations=[observation(response_status=True)]),
            evidence(observations=[observation(response_status=600)]),
            evidence(observations=[observation(response_verified="true")]),
            evidence(browser_ready=1),
            evidence(authentication_required=None),
            evidence(stop_reason=""),
        ):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    evaluate_coverage(data)

    def test_raw_route_ids_and_stop_reasons_are_excluded_from_summary(self):
        result = evaluate_coverage(
            evidence(expected_routes=["secret-route"], stop_reason="sensitive-text")
        )
        self.assertNotIn("secret-route", str(result))
        self.assertNotIn("sensitive-text", str(result))


if __name__ == "__main__":
    unittest.main()
