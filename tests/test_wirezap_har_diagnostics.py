import base64
import hashlib
import json
import random
import unittest

from test_wirezap_har import BODY, ROUTE, URL, archive, entry, specification
from tools.wirezap.har import evaluate_har, observations_from_har


def proof(raw, routes):
    spec = specification(raw)
    rule = spec["routes"][0]
    spec["routes"] = [
        {**rule, "route_id": route_id, "url": url} for route_id, url in routes
    ]
    return spec


def diagnostic(route_id, status, count, reasons=()):
    return {"route_id": route_id, "status": status, "observations": count, "reasons": list(reasons)}


def verified_observation(route_id, status):
    return {"route_id": route_id, "response_status": status, "in_scope": True, "response_verified": True}


def failed_responses():
    valid_body = {"text": BODY}
    examples = {
        "response_missing": (None, "private-nondictionary-response"),
        "status_invalid": ({}, {"status": True}, {"status": 200.0}, {"status": 600}),
        "status_unsuccessful": ({"status": 103}, {"status": 302}, {"status": 503}),
        "status_partial": ({"status": 206, "content": valid_body},),
        "status_delta": ({"status": 226, "content": valid_body},),
        "redirect_invalid": ({"status": 200, "redirectURL": None, "content": valid_body},),
        "redirect_present": ({"status": 200, "redirectURL": "/private-redirect", "content": valid_body},),
        "body_missing": ({"status": 200}, {"status": 200, "content": {"text": False}}),
        "body_encoding_invalid": (
            {"status": 200, "content": {"text": BODY, "encoding": "private-encoding"}},
            {"status": 200, "content": {"text": "!!!", "encoding": "base64"}},
            {"status": 200, "content": {"text": "\ud800"}},
        ),
        "body_inconsistent": (
            {"status": 204, "content": valid_body},
            {"status": 205, "content": valid_body},
        ),
        "body_digest_mismatch": ({"status": 200, "content": {"text": "private-interstitial"}},),
    }
    return [(reason, response) for reason, group in examples.items() for response in group]


class HarDiagnosticsTest(unittest.TestCase):
    def test_absent_request_and_unverified_exact_request_are_distinct(self):
        missing_url = "https://fixture.invalid/missing?private-selector=expected"
        raw = archive(
            entry(url=missing_url + "&changed=1"),
            entry(url=missing_url, method="POST"),
            entry(url=URL, status=503),
        )
        spec = proof(raw, [(ROUTE, URL), ("missing", missing_url)])
        self.assertEqual(
            evaluate_har(raw, spec, ["missing", ROUTE]),
            ([], [
                diagnostic("missing", "request_not_seen", 0),
                diagnostic(ROUTE, "response_not_verified", 1, ["status_unsuccessful"]),
            ]),
        )

    def test_per_entry_failure_categories_and_no_payload_fields(self):
        for reason, response in failed_responses():
            with self.subTest(reason=reason, response=response):
                raw = archive({**entry(), "response": response})
                spec = specification(raw)
                observations, diagnostics = evaluate_har(raw, spec, [ROUTE])
                self.assertEqual(observations, [])
                self.assertEqual(diagnostics, [diagnostic(ROUTE, "response_not_verified", 1, [reason])])
                serialized = json.dumps(diagnostics)
                for private in (
                    URL, "private-body-canary", "private-cookie-canary", "private-interstitial", "private-redirect",
                    "private-encoding", "private-nondictionary-response", spec["sha256"],
                    spec["routes"][0]["body_sha256"],
                ):
                    self.assertNotIn(private, serialized)

    def test_unverified_route_combines_unique_failures_in_stable_order(self):
        raw = archive(
            entry(status=503, redirect="/private-redirect", content={}),
            entry(content={"text": "private-interstitial"}),
            entry(content={}),
            entry(status=302),
        )
        self.assertEqual(
            evaluate_har(raw, specification(raw), [ROUTE]),
            ([], [diagnostic(ROUTE, "response_not_verified", 4, [
                "body_digest_mismatch", "body_missing", "status_unsuccessful",
            ])]),
        )

    def test_bodyless_responses_require_explicit_empty_body_evidence(self):
        cases = (
            ({"text": BODY}, BODY.encode(), "body_inconsistent"),
            (
                {"text": base64.b64encode(BODY.encode()).decode(), "encoding": "base64"},
                BODY.encode(),
                "body_inconsistent",
            ),
            ({"text": ""}, b"", None),
            ({"text": "", "encoding": "base64"}, b"", None),
            ({"size": 0}, b"", "body_missing"),
            ({"text": "!!!", "encoding": "base64"}, b"", "body_encoding_invalid"),
            ({"text": ""}, BODY.encode(), "body_digest_mismatch"),
        )
        for method, status in (("HEAD", 200), ("HEAD", 204), ("GET", 204), ("GET", 205)):
            for content, expected_body, reason in cases:
                with self.subTest(method=method, status=status, reason=reason, content=content):
                    raw = archive(entry(method=method, status=status, content=content))
                    spec = specification(raw)
                    spec["routes"][0].update(
                        method=method, body_sha256=hashlib.sha256(expected_body).hexdigest(),
                    )
                    observations, diagnostics = evaluate_har(raw, spec, [ROUTE])
                    if reason is None:
                        self.assertEqual(observations, [verified_observation(ROUTE, status)])
                        self.assertEqual(diagnostics, [diagnostic(ROUTE, "verified", 1)])
                    else:
                        self.assertEqual(observations, [])
                        self.assertEqual(diagnostics, [diagnostic(ROUTE, "response_not_verified", 1, [reason])])

    def test_first_verified_response_wins_and_diagnostics_keep_inventory_order(self):
        other_url = "https://fixture.invalid/body"
        binary = {"encoding": "base64", "text": base64.b64encode(BODY.encode()).decode()}
        raw = archive(
            entry(url=other_url, status=503),
            entry(url=other_url, status=201, content=binary),
            entry(status=202),
            entry(url=other_url, status=200),
            entry(url=other_url, status=503),
        )
        spec = proof(raw, [("other", other_url), (ROUTE, URL)])
        order = [ROUTE, "other"]
        observations, diagnostics = evaluate_har(raw, spec, order)
        self.assertEqual(observations, [verified_observation("other", 201), verified_observation(ROUTE, 202)])
        self.assertEqual(observations_from_har(raw, spec, order), observations)
        self.assertEqual(diagnostics, [diagnostic(ROUTE, "verified", 1), diagnostic("other", "verified", 4)])

    def test_diagnostics_require_valid_archive_and_inventory(self):
        raw = archive(entry(status=503))
        spec = specification(raw)
        for invalid_raw, invalid_spec, invalid_routes in (
            (raw + b" ", spec, [ROUTE]), (raw, spec, []), (raw, spec, [ROUTE, ROUTE]),
        ):
            with self.subTest(invalid_routes=invalid_routes), self.assertRaises(ValueError):
                evaluate_har(invalid_raw, invalid_spec, invalid_routes)

    def test_seeded_capture_sequences_match_labelled_observations(self):
        generator = random.Random(68071)
        failures = failed_responses()
        routes = [("one", URL), ("two", "https://fixture.invalid/two")]
        expected_routes = [route for route, _ in routes]
        variants = [*failures, (None, entry()["response"]), (None, entry(status=202)["response"])]
        for sequence in range(600):
            history = []
            first_verified = {}
            counts = {route: 0 for route, _ in routes}
            failure_labels = {route: set() for route, _ in routes}
            for _ in range(generator.randrange(16)):
                route, url = generator.choice(routes)
                reason, response = generator.choice(variants)
                exact = generator.randrange(3) != 0
                history.append({**entry(url=url, method="GET" if exact else "POST"), "response": response})
                if exact:
                    counts[route] += 1
                    if reason is None:
                        first_verified.setdefault(route, verified_observation(route, response["status"]))
                    else:
                        failure_labels[route].add(reason)
            want_diagnostics = []
            for route in expected_routes:
                if route in first_verified:
                    want_diagnostics.append(diagnostic(route, "verified", counts[route]))
                elif counts[route]:
                    want_diagnostics.append(diagnostic(
                        route, "response_not_verified", counts[route], sorted(failure_labels[route]),
                    ))
                else:
                    want_diagnostics.append(diagnostic(route, "request_not_seen", 0))
            raw = archive(*history)
            with self.subTest(sequence=sequence):
                self.assertEqual(
                    evaluate_har(raw, proof(raw, routes), expected_routes),
                    (list(first_verified.values()), want_diagnostics),
                )


if __name__ == "__main__":
    unittest.main()
