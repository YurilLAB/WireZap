"""Reused and cached copies stay apart from exchanges that reached the origin."""

from copy import deepcopy
import json
import unittest

from test_wirezap_cli import assessment
from test_wirezap_har import ROUTE, URL, archive, entry, record_for, specification
from tools.wirezap.assessment import assessment_reports
from tools.wirezap.comparison import compare_assessments
from tools.wirezap.coverage import evaluate_coverage
from tools.wirezap.draft import draft_from_record
from tools.wirezap.har import evaluate_har
from tools.wirezap.report import coverage_counts


def copy(*cache_status, note=None, **fields):
    """An exchange WireZap answered from its crawl response inventory."""
    row = entry()
    row["response"]["headers"] = [{"name": "Age", "value": "3"}] + [
        {"name": "Cache-Status", "value": value} for value in cache_status
    ]
    if note is not None:
        row["_zapMessageNote"] = note
    row.update(fields)
    return row


REUSED = copy("WireZap; hit; ttl=6")


def evaluate(*rows):
    raw = archive(*rows)
    return evaluate_har(raw, specification(raw), [ROUTE])


def source(*rows):
    observations, diagnostics = evaluate(*rows)
    if not observations:
        return None
    observed = observations[0].get("evidence_source", "origin")
    # The private diagnostics name the same source, and only for copies.
    assert diagnostics[0].get("evidence", "origin") == observed, diagnostics
    return observed


class EvidenceSourceTest(unittest.TestCase):
    def test_a_reused_copy_is_verified_but_named_as_a_copy(self):
        observations, diagnostics = evaluate(REUSED)
        self.assertEqual(observations, [{
            "route_id": ROUTE, "response_status": 200, "in_scope": True, "response_verified": True,
            "evidence_source": "reused_copy",
        }])
        self.assertEqual(diagnostics, [{
            "route_id": ROUTE, "status": "verified", "observations": 1, "reasons": [],
            "evidence": "reused_copy",
        }])

    def test_an_origin_exchange_replaces_an_earlier_copy_and_outlasts_a_later_one(self):
        for rows in ((REUSED, entry()), (entry(), REUSED), (REUSED, entry(), REUSED)):
            with self.subTest(order=[row is REUSED for row in rows]):
                observations, diagnostics = evaluate(*rows)
                self.assertNotIn("evidence_source", observations[0])
                self.assertNotIn("evidence", diagnostics[0])
                self.assertEqual(diagnostics[0]["observations"], len(rows))

    def test_a_failed_origin_exchange_leaves_the_copy_as_evidence(self):
        self.assertEqual(source(REUSED, entry(status=503)), "reused_copy")
        self.assertEqual(source(entry(content={"text": "other"}), REUSED), "reused_copy")

    def test_cache_status_members_name_wirezap_only_with_a_hit(self):
        cases = {
            ("WireZap; hit; ttl=6",): "reused_copy",
            ('"WireZap"; hit',): "reused_copy",
            ("WireZap;hit=?1",): "reused_copy",
            ("ExampleCDN; hit; ttl=30, WireZap; hit; ttl=39",): "reused_copy",
            ("ExampleCDN; hit; ttl=30", "WireZap; hit; ttl=39"): "reused_copy",
            # An origin can claim to be WireZap: the claim can only understate fresh evidence.
            ("WireZap; hit", "ExampleCDN; fwd=miss"): "reused_copy",
            ("WireZap; hit=?0",): "origin",
            ("WireZap; fwd=uri-miss; stored",): "origin",
            ("wirezap; hit",): "origin",
            ("ExampleCDN; hit",): "origin",
            ('"x, WireZap; hit"; fwd=miss',): "origin",
            ('"a\\"b, WireZap; hit"; fwd=miss',): "origin",
            ("",): "origin",
        }
        for values, expected in cases.items():
            with self.subTest(values=values):
                self.assertEqual(source(copy(*values)), expected)

    def test_unusual_header_shapes_do_not_mark_a_copy(self):
        for headers in (
            [{"name": "Cache-Status", "value": None}],
            [{"name": None, "value": "WireZap; hit"}],
            [{"name": "X-Cache-Status", "value": "WireZap; hit"}],
            [{"name": "Cache-Status"}],
        ):
            row = entry()
            row["response"]["headers"] = headers
            raw = archive(row)
            observations, _ = evaluate_har(raw, specification(raw), [ROUTE])
            with self.subTest(headers=headers):
                self.assertNotEqual(
                    observations and observations[0].get("evidence_source"), "reused_copy"
                )

    def test_earlier_preview_builds_are_recognized_by_their_note(self):
        note = "WireZap reused the response received at 2026-12-09T02:21:28Z for an identical crawl request (3 s old)."
        self.assertEqual(source(copy(note=note)), "reused_copy")
        self.assertEqual(source(copy(note="Reviewed by WireZap reused the response")), "origin")
        self.assertEqual(source(copy(note=None, _zapMessageNote=7)), "origin")

    def test_browser_cache_hits_are_named_apart_from_reused_copies(self):
        self.assertEqual(source(copy(_fromCache="memory")), "browser_cache")
        self.assertEqual(source(copy(_fromCache="disk")), "browser_cache")
        self.assertEqual(source(copy(_fromCache="")), "origin")
        cached = entry()
        cached["response"]["_transferSize"] = 0
        self.assertEqual(source(cached), "browser_cache")
        # WireZap's own marker wins when both appear.
        self.assertEqual(source(copy("WireZap; hit", _fromCache="disk")), "reused_copy")


class CopiedCoverageTest(unittest.TestCase):
    def coverage(self, *observations):
        data = deepcopy(assessment()["coverage"])
        data["observations"] = list(observations)
        return evaluate_coverage(data)

    def test_routes_verified_only_by_copies_are_counted_apart(self):
        observed = {"route_id": ROUTE, "response_status": 200, "in_scope": True, "response_verified": True}
        self.assertNotIn("reached_from_copies", self.coverage(observed))
        for kind in ("reused_copy", "browser_cache"):
            with self.subTest(kind=kind):
                result = self.coverage({**observed, "evidence_source": kind})
                self.assertEqual((result["status"], result["reached"], result["reached_from_copies"]),
                                 ("complete", 1, 1))
                fresh = self.coverage({**observed, "evidence_source": kind},
                                      {**observed, "evidence_source": "origin"})
                self.assertNotIn("reached_from_copies", fresh)

    def test_unknown_or_malformed_sources_are_refused(self):
        observed = {"route_id": ROUTE, "response_status": 200, "in_scope": True, "response_verified": True}
        for value in ("cache", "", None, 1, ["origin"]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.coverage({**observed, "evidence_source": value})

    def test_public_counts_validate_the_copied_route_count(self):
        base = {"status": "complete", "expected": 2, "reached": 2}
        self.assertEqual(coverage_counts(base), base)
        self.assertEqual(coverage_counts({**base, "reached_from_copies": 2, "reasons": []}),
                         {**base, "reached_from_copies": 2})
        for value in (0, 3, -1, True, 1.0, "1", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                coverage_counts({**base, "reached_from_copies": value})


class CopiedReportTest(unittest.TestCase):
    def test_reports_drafts_and_comparisons_name_copied_routes(self):
        copied, fresh = archive(REUSED), archive(entry())
        report, diagnostics = assessment_reports(record_for(copied), har=copied)
        self.assertEqual(report["coverage"],
                         {"status": "complete", "expected": 1, "reached": 1, "reached_from_copies": 1})
        self.assertEqual(diagnostics["routes"][0]["evidence"], "reused_copy")
        self.assertNotIn(URL, json.dumps(report))
        plain, _ = assessment_reports(record_for(fresh), har=fresh)
        self.assertEqual(plain["coverage"], {"status": "complete", "expected": 1, "reached": 1})

        finding_id = report["findings"][0]["finding_id"]
        text, limited = draft_from_record(record_for(copied), finding_id, har=copied)
        self.assertIn("(1/1 expected routes reached, 1 of them only from a reused or cached copy).", text)
        self.assertFalse(limited)
        text, _ = draft_from_record(record_for(fresh), finding_id, har=fresh)
        self.assertIn("(1/1 expected routes reached).", text)

        after = record_for(fresh)
        after["run_id"] = after["coverage"]["run_id"] = "private-after-canary"
        for finding in after["findings"]:
            finding["run_id"] = finding["evidence_checks"]["context"]["run_id"] = "private-after-canary"
        comparison = compare_assessments(record_for(copied), after, before_har=copied, after_har=fresh)
        self.assertEqual(comparison["comparison_limits"], ["before_coverage_from_copies"])
        self.assertEqual(comparison["before"]["coverage"]["reached_from_copies"], 1)


if __name__ == "__main__":
    unittest.main()
