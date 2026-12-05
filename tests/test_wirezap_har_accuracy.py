"""Run the offline HAR truth table with PYTHONPATH=. python3 tests/test_wirezap_har_accuracy.py."""

import hashlib
import itertools
import json
import unittest

from test_wirezap_har import BODY, URL, archive, entry, record_for
from tools.wirezap.assessment import assessment_reports
from tools.wirezap.sharing import assessment_document


OTHER_URL = "https://other.invalid/unlisted?marker=private-url-canary"


def header_profiles(status):
    """Each synthetic header inventory comes with its independently assigned label."""
    pseudo_status = {"name": ":status", "value": str(status)}
    ordinary = [
        {"name": "Content-Type", "value": "text/plain"},
        {"name": "Set-Cookie", "value": "a=private-cookie-canary"},
        {"name": "Set-Cookie", "value": "b=private-cookie-canary"},
    ]
    other_status = {"name": ":status", "value": "200" if status == 500 else "500"}
    return (
        ("omitted", None, True),
        ("empty", [], True),
        ("repeated ordinary header", ordinary, True),
        ("matching status", [pseudo_status], True),
        ("mismatched status", [other_status], False),
        ("repeated status", [pseudo_status, pseudo_status], False),
        ("invalid field name", [{"name": "Has spaces", "value": "private-header-canary"}], False),
        ("range", [{"name": "cOnTeNt-RaNgE", "value": "bytes 0-8/22"}], False),
    )


def captured(status, body, headers, url=URL):
    size = len(body.encode("utf-8"))
    row = entry(url=url, status=status, content={"text": body, "size": size})
    row["response"]["bodySize"] = size
    if headers is not None:
        row["response"]["headers"] = headers
    return row


def arrangements(row, qualifies, expected_body, expected_status):
    """Yield the capture, expected visit and count of matching requests for each arrangement."""
    yield "single", [row], qualifies, 1
    unrelated = {**row, "request": {**row["request"], "url": OTHER_URL}}
    yield "out of scope", [unrelated], False, 0
    yield "duplicate", [row, row], qualifies, 2

    retry_status = expected_status or (200 if expected_body else 204)
    # A correct 204 or 205 retry cannot supply a nonempty expected representation.
    retry_body = "" if retry_status in (204, 205) else expected_body
    retry = captured(retry_status, retry_body, [])
    yield "retry", [row, retry], qualifies or retry_body == expected_body, 2
    extra = captured(200, expected_body, [], OTHER_URL)
    yield "unrelated extra", [row, extra], qualifies, 1


def labeled_captures():
    # Exhaustive finite product. No random choices, network, Git history or private captures.
    statuses = (200, 201, 202, 203, 204, 205, 206, 226, 301, 304, 403, 500)
    rules = (None, 200, 201, 202, 204, 205)
    for status, rule in itertools.product(statuses, rules):
        expected_body = "" if status in (204, 205) else BODY
        for profile, headers, acceptable in header_profiles(status):
            for correct_body in (True, False):
                body = expected_body if correct_body else "different-body-canary"
                row = captured(status, body, headers)
                qualifies = (
                    status in (200, 201, 202, 203, 204, 205)
                    and rule in (None, status)
                    and acceptable
                    and correct_body
                )
                for mode, rows, verified, count in arrangements(row, qualifies, expected_body, rule):
                    label = (status, rule, profile, correct_body, mode)
                    yield label, rows, expected_body, rule, verified, count


class HarAccuracyMatrix(unittest.TestCase):
    def test_recorded_coverage_and_public_report_against_labeled_visits(self):
        cases = positives = 0
        for label, rows, expected_body, rule, verified, observations in labeled_captures():
            with self.subTest(case=label):
                raw = archive(*rows)
                record = record_for(raw)
                record["findings"] = []
                route = record["har"]["routes"][0]
                route["body_sha256"] = hashlib.sha256(expected_body.encode("utf-8")).hexdigest()
                if rule is not None:
                    record["schema_version"] = 2
                    route["expected_status"] = rule

                summary, diagnostics = assessment_reports(record, har=raw)
                detail = diagnostics["routes"][0]
                self.assertEqual(detail["observations"], observations)
                self.assertEqual(detail["status"] == "verified", verified)
                public = assessment_document(summary)
                self.assertEqual(public["coverage"], {
                    "expected": 1, "reached": int(verified),
                    "status": "complete" if verified else "incomplete",
                })
                self.assertEqual(public["findings"], [])
                document = json.dumps(public)
                self.assertNotIn("canary", document)
                self.assertNotIn("fixture.invalid", document)
            cases += 1
            positives += int(verified)
        self.assertEqual((cases, positives, cases - positives), (5760, 964, 4796))


if __name__ == "__main__":
    unittest.main()
