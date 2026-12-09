import base64
import hashlib
import json
from pathlib import Path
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
        "status_transformed": ({"status": 203, "content": valid_body},),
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
    def test_raw_fuzz_seeds_reach_the_intended_response_checks(self):
        folder = Path(__file__).parent / "fixtures" / "har-fuzz"
        for name, reasons in (("text", []), ("base64", []), ("short-transfer", ["body_inconsistent"])):
            with self.subTest(name=name):
                raw = (folder / (name + ".har")).read_bytes()
                rules = {"sha256": hashlib.sha256(raw).hexdigest(), "routes": [{
                    "route_id": "start", "method": "GET", "url": "https://fixture.invalid/start",
                    "body_sha256": hashlib.sha256(b"expected fixture").hexdigest(),
                }]}
                observations, rows = evaluate_har(raw, rules, ["start"])
                status = "response_not_verified" if reasons else "verified"
                self.assertEqual(rows, [diagnostic("start", status, 1, reasons)])
                self.assertEqual(observations, [] if reasons else [verified_observation("start", 200)])

    def assert_body_evidence(self, method, status, content, expected_body, reason=None, **response):
        item = entry(method=method, status=status, content=content)
        item["response"].update(response)
        raw = archive(item)
        spec = specification(raw)
        spec["routes"][0].update(method=method, body_sha256=hashlib.sha256(expected_body).hexdigest())
        if reason is None:
            expected = ([verified_observation(ROUTE, status)], [diagnostic(ROUTE, "verified", 1)])
            if response.get("_transferSize") == 0:
                # Chromium records a response its cache supplied with zero transfer bytes.
                expected[0][0]["evidence_source"] = expected[1][0]["evidence"] = "browser_cache"
        else:
            expected = ([], [diagnostic(ROUTE, "response_not_verified", 1, [reason])])
        self.assertEqual(evaluate_har(raw, spec, [ROUTE]), expected)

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
                    self.assert_body_evidence(method, status, content, expected_body, reason)

    def test_no_content_status_rejects_conflicting_declared_lengths(self):
        # Some exporters record zero even on 204. It agrees with the empty capture.
        for status in (204, 205):
            for lengths, reason in (([], None), (["0"], None), (["00, 0", "0"], None),
                                    (["7"], "body_inconsistent"), (["0", "7"], "headers_invalid"),
                                    (["empty"], "headers_invalid")):
                with self.subTest(status=status, lengths=lengths):
                    self.assert_body_evidence(
                        "GET", status, {"size": 0}, b"", reason, bodySize=0,
                        headers=[{"name": "Content-Length", "value": value} for value in lengths],
                    )

    def test_successful_connect_cannot_use_tunnel_data_as_response_content(self):
        self.assert_body_evidence("CONNECT", 200, {"text": BODY}, BODY.encode(), "body_inconsistent")
        self.assert_body_evidence("CONNECT", 200, {"size": 0}, b"", bodySize=0)

    def test_bodyless_with_omitted_text_requires_two_recorded_zero_sizes(self):
        for method, status in (("HEAD", 200), ("GET", 204), ("GET", 205)):
            for content, response, reason in (
                ({"size": 0}, {"bodySize": 0}, None),
                ({"size": 0, "compression": 0}, {"bodySize": 0}, None),
                ({}, {"bodySize": 0}, "body_missing"),
                ({"size": 0}, {}, "body_missing"),
                ({"size": 0}, {"bodySize": -1}, "body_missing"),
                ({"size": -1}, {"bodySize": 0}, "body_missing"),
                ({"size": 0, "text": None}, {"bodySize": 0}, "body_missing"),
                ({"size": 0, "encoding": "unknown"}, {"bodySize": 0}, "body_encoding_invalid"),
                ({"size": 0, "text": "", "compression": 1}, {"bodySize": 0}, "body_inconsistent"),
                ({"size": 0, "compression": False}, {"bodySize": 0}, "body_inconsistent"),
                ({"size": 0}, {"bodySize": 12}, "body_inconsistent"),
                ({"size": 12, "text": ""}, {"bodySize": 0}, "body_inconsistent"),
            ):
                with self.subTest(method=method, status=status, content=content, response=response):
                    self.assert_body_evidence(method, status, content, b"", reason, **response)
            with self.subTest(method=method, status=status, expected="nonempty"):
                self.assert_body_evidence(method, status, {"size": 0}, b"different", "body_digest_mismatch", bodySize=0)

        self.assert_body_evidence(
            "HEAD", 200, {"size": 0}, b"", bodySize=0,
            headers=[{"name": "Content-Length", "value": "184"}],
        )
        self.assert_body_evidence("GET", 200, {"size": 0}, b"", "body_missing", bodySize=0)
        self.assert_body_evidence("GET", 206, {"size": 0}, b"", "status_partial", bodySize=0)
        self.assert_body_evidence("HEAD", 304, {"size": 0}, b"", "status_unsuccessful", bodySize=0)

    def test_explicit_content_must_agree_with_known_size_evidence(self):
        for content, body, reason in (
            ({"text": "", "size": 12}, b"", "body_inconsistent"),
            ({"text": "x", "size": 0}, b"x", "body_inconsistent"),
            ({"text": "eA==", "encoding": "base64", "size": 2}, b"x", "body_inconsistent"),
            ({"text": "eA==", "encoding": "base64", "size": 1}, b"x", None),
            ({"text": "", "size": 0}, b"", None),
            ({"text": "x", "size": -1}, b"x", None),
            # ISO-8859-1 e acute becomes two bytes when re-encoded as UTF-8.
            ({"text": "é", "size": 1, "mimeType": "text/plain; charset=ISO-8859-1"}, "é".encode(), None),
        ):
            with self.subTest(content=content):
                self.assert_body_evidence("GET", 200, content, body, reason)
        # Transfer size may reflect compression or a cache hit.
        for transferred in (-1, 0, 19):
            with self.subTest(bodySize=transferred):
                self.assert_body_evidence("GET", 200, {"text": "x", "size": 1}, b"x", bodySize=transferred)

    def test_native_firefox_header_inclusive_sizes_require_matching_export_evidence(self):
        payload = b"\xfc\x00" * 80
        text = base64.b64encode(payload).decode()
        producer = {"name": "Firefox", "version": "153.0"}
        for count, compressed, advertised, headers_size, creator, protocol, correct in (
            (160, False, 160, 182, producer, "HTTP/1", True),
            (160, False, 197, 182, producer, "HTTP/1", False),
            (160, False, 197, 882, producer, "HTTP/1", False),
            (25, True, 25, 205, producer, "HTTP/1", True),
            (25, True, 62, 205, producer, "HTTP/1", False),
            (25, True, 25, 205, {"name": "Other"}, "HTTP/1", False),
            (25, True, 25, 0, producer, "HTTP/1", False),
            (25, True, 25, 205, producer, "HTTP/2", False),
            (25, True, 25, 205, {"name": "Firefox", "version": "other"}, "HTTP/1", False),
        ):
            header_fields = [{"name": "Content-Length", "value": str(advertised)}]
            if compressed:
                header_fields.append({"name": "Content-Encoding", "value": "gzip"})
            exchange = entry(content={"encoding": "base64", "size": count, "text": text})
            exchange["response"].update(httpVersion=protocol, headersSize=headers_size,
                                        bodySize=count + headers_size, headers=header_fields)
            raw = json.dumps({"log": {"version": "1.2", "creator": creator, "browser": producer,
                                      "entries": [exchange]}}).encode()
            spec = specification(raw)
            spec["routes"][0]["body_sha256"] = hashlib.sha256(payload).hexdigest()
            with self.subTest(count=count, headers=headers_size, protocol=protocol, creator=creator):
                visits, detail = evaluate_har(raw, spec, [ROUTE])
                self.assertEqual(bool(visits), correct)
                self.assertEqual(detail[0]["reasons"], [] if correct else ["body_inconsistent"])

    def test_native_firefox_zero_byte_and_encoded_empty_responses(self):
        producer = {"name": "Firefox", "version": "153.0"}
        for method, status, coding, payload_size, length, success in (
            ("GET", 200, None, 0, 0, True),
            ("GET", 200, None, 0, 37, False),
            ("GET", 200, "gzip", 20, 20, True),
            ("GET", 200, "gzip", 20, 57, False),
            ("GET", 200, "", 20, 20, False),
            ("GET", 200, "unknown", 20, 20, False),
            ("HEAD", 200, None, 0, 37, True),
            ("GET", 204, None, 0, 0, True),
            ("GET", 204, None, 1, 1, False),
        ):
            exchange = entry(method=method, status=status, content={"size": payload_size, "text": ""})
            fields = [{"name": "Content-Length", "value": str(length)}]
            if coding is not None:
                fields.append({"name": "Content-Encoding", "value": coding})
            exchange["response"].update(httpVersion="HTTP/1", headersSize=192,
                                        bodySize=192 + payload_size, headers=fields)
            raw = json.dumps({"log": {"version": "1.2", "creator": producer, "browser": producer,
                                      "entries": [exchange]}}).encode()
            spec = specification(raw)
            spec["routes"][0].update(method=method, body_sha256=hashlib.sha256(b"").hexdigest())
            with self.subTest(method=method, status=status, coding=coding, length=length):
                self.assertEqual(bool(evaluate_har(raw, spec, [ROUTE])[0]), success)

    def test_short_fixed_length_http1_response_requires_comparable_wire_sizes(self):
        content = {"text": "é", "size": 1}
        expected = "é".encode()
        for label, version, length, received, extra_headers, extra_fields, reason in (
            ("short identity", "http/1.0", "2", 1, [], {}, "body_inconsistent"),
            ("transcoded text", "HTTP/1.1", "1", 1, [], {}, None),
            ("short encoded", "HTTP/1.1", "37", 21, [("Content-Encoding", "gzip")], {}, "body_inconsistent"),
            ("complete encoded", "HTTP/1.1", "021", 21, [("Content-Encoding", "gzip")], {}, None),
            ("normalized compression", "HTTP/1.1", "21", 1, [("Content-Encoding", "gzip")], {}, None),
            ("chunked framing", "HTTP/1.1", "2", 1, [("Transfer-Encoding", "chunked")], {}, None),
            ("cached bytes", "HTTP/1.1", "2", 1, [], {"_transferSize": 0}, None),
            ("boolean cache size", "HTTP/1.1", "2", 1, [], {"_transferSize": False}, "body_inconsistent"),
            ("float cache size", "HTTP/1.1", "2", 1, [], {"_transferSize": 0.0}, "body_inconsistent"),
            ("no wire bytes", "HTTP/1.1", "2", 0, [], {}, None),
            ("unknown wire bytes", "HTTP/1.1", "2", -1, [], {}, None),
            ("unknown protocol", "", "2", 1, [], {}, None),
            ("large decimal", "HTTP/1.1", "9" * 5000, 1, [], {}, "body_inconsistent"),
        ):
            with self.subTest(case=label):
                self.assert_body_evidence(
                    "GET", 200, content, expected, reason, httpVersion=version, bodySize=received,
                    headers=[{"name": name, "value": value} for name, value in
                             [("Content-Length", length), *extra_headers]], **extra_fields,
                )
        # A later complete exchange may corroborate the route despite an earlier short one.
        full = entry()
        full["response"].update(httpVersion="HTTP/1.1", bodySize=len(BODY.encode()))
        short = {**full, "response": {**full["response"], "headers": [{"name": "Content-Length", "value": "99"}]}}
        for rows in ((short,), (short, full), (full, short)):
            raw = archive(*rows)
            visits, _ = evaluate_har(raw, specification(raw), [ROUTE])
            self.assertEqual(bool(visits), len(rows) == 2)

    def test_zero_byte_fixed_length_transfer_needs_positive_transfer_evidence(self):
        for length, transfer, reason in (("37", 196, "body_inconsistent"), ("37", 0, None), ("0", 196, None)):
            with self.subTest(length=length, transfer=transfer):
                self.assert_body_evidence(
                    "GET", 200, {"text": "", "size": 0}, b"", reason, httpVersion="http/1.0",
                    headers=[{"name": "Content-Length", "value": length}], bodySize=0, _transferSize=transfer,
                )

    def test_http1_length_fields_must_supply_one_consistent_decimal_value(self):
        for lengths, received, reason in (
            (["1", "01"], 1, None),
            (["1, 01"], 1, None),
            ([", 01,, ", "1"], 1, None),
            (["2", "02"], 1, "body_inconsistent"),
            (["2, 02"], 1, "body_inconsistent"),
            (["1", "2"], 1, "headers_invalid"),
            (["1, 2"], 1, "headers_invalid"),
            (["1, 2"], -1, "headers_invalid"),
            ([" +1 "], 1, "headers_invalid"),
            ([",,"], 1, "headers_invalid"),
        ):
            with self.subTest(lengths=lengths, received=received):
                self.assert_body_evidence(
                    "GET", 200, {"text": "x", "size": 1}, b"x", reason, httpVersion="HTTP/1.1",
                    headers=[{"name": "Content-Length", "value": value} for value in lengths],
                    bodySize=received,
                )

    def test_malformed_sizes_never_substitute_for_zero(self):
        for field in ("size", "bodySize"):
            for bad in (False, True, 0.0, "0", -2, None, [], {}):
                with self.subTest(field=field, value=bad):
                    self.assert_body_evidence(
                        "GET", 204, {"size": bad if field == "size" else 0}, b"", "body_inconsistent",
                        bodySize=bad if field == "bodySize" else 0,
                    )

    def test_201_created_can_identify_a_resource_in_one_location_header(self):
        for location in (
            "/items/1", "item/1", "../item?a=%2C#part", "//fixture.invalid/items/1",
            "https://fixture.invalid:8443/items/1", "http://[::1]:8000/items/1",
        ):
            headers = [
                {"name": ":status", "value": "201"},
                {"name": "Content-Type", "value": "text/plain"},
                {"name": "lOcAtIoN", "value": location},
            ]
            with self.subTest(location=location):
                self.assert_body_evidence(
                    "POST", 201, {"text": "created"}, b"created", redirectURL=location, headers=headers,
                )
        location = "/items/1"
        headers = [{"name": "Location", "value": location}]
        for status, body, reason in (
            (200, b"created", "redirect_present"), (202, b"created", None),
            (302, b"created", "status_unsuccessful"), (201, b"different", "body_digest_mismatch"),
        ):
            with self.subTest(status=status, body=body):
                self.assert_body_evidence(
                    "POST", status, {"text": "created"}, body, reason, redirectURL=location, headers=headers,
                )

    def test_accepted_response_with_status_monitor_verifies_only_the_original_exchange(self):
        target = "https://fixture.invalid/status/operation-1"
        location = {"name": "Location", "value": target}
        for headers, digest_matches, expected_status, reason in (
            ([location], True, 202, None),
            ([location], True, 201, "status_mismatch"),
            ([location], False, 202, "body_digest_mismatch"),
            ([], True, 202, "redirect_present"),
            ([location, location], True, 202, "redirect_present"),
            ([{"name": "Location", "value": "/other"}], True, 202, "redirect_present"),
            ([location, {"name": ":status", "value": "302"}], True, 202, "redirect_present"),
        ):
            with self.subTest(headers=headers, digest_matches=digest_matches, expected_status=expected_status):
                item = entry(status=202, redirect=target, content={"text": BODY if digest_matches else "other"})
                item["response"]["headers"] = headers
                raw = archive(item)
                spec = proof(raw, [(ROUTE, URL), ("monitor", target)])
                spec["routes"][0]["expected_status"] = expected_status
                visits, details = evaluate_har(raw, spec, [ROUTE, "monitor"])
                self.assertEqual(visits, [] if reason else [verified_observation(ROUTE, 202)])
                self.assertEqual(details, [
                    diagnostic(ROUTE, "response_not_verified", 1, [reason]) if reason
                    else diagnostic(ROUTE, "verified", 1),
                    diagnostic("monitor", "request_not_seen", 0),
                ])

    def test_ambiguous_or_malformed_created_location_remains_unverified(self):
        location = "/items/1"
        single = {"name": "Location", "value": location}
        pseudo = {"name": ":status", "value": "201"}
        for headers in (
            None, {}, [], [None], [single, single], [single, {"name": "location", "value": "/other"}],
            [{"name": "Location", "value": "/other"}], [single, {}], [single, {"name": "Location ", "value": "x"}],
            [single, {"name": "X-Note", "value": "example\r\nLocation: /other"}], [pseudo, single, pseudo],
            [single, {"name": ":status", "value": "302"}], [single, {"name": "X-Note", "value": 1}],
        ):
            with self.subTest(headers=headers):
                self.assert_body_evidence(
                    "POST", 201, {"text": "created"}, b"created", "redirect_present",
                    redirectURL=location, headers=headers,
                )
        for value in (
            "/items/other,a", "/a, /b", "/items/%0", "/items/%GG", "bad scheme", "  /items/1",
            "/items/\n", "/items/\\next", "/items/[1]", "#one#two", "data:text/plain,hello",
            "mailto:someone", "1bad:thing", "//", "https:///bad", "https://user@fixture.invalid/",
            "https://fixture.invalid:0", "https://fixture.invalid:65536", "https://[::1]extra/path",
        ):
            with self.subTest(location=value):
                self.assert_body_evidence(
                    "POST", 201, {"text": "created"}, b"created", "redirect_present",
                    redirectURL=value, headers=[{"name": "Location", "value": value}],
                )

    def test_status_proof_distinguishes_identical_bodies_and_preserves_retries(self):
        for expected, observed in ((200, 202), (202, 200), (201, 200), (200, 201)):
            for statuses in ((observed,), (observed, expected), (expected, observed)):
                raw = archive(*(entry(status=status) for status in statuses))
                spec = specification(raw)
                spec["routes"][0]["expected_status"] = expected
                with self.subTest(expected=expected, statuses=statuses):
                    visits, reasons = evaluate_har(raw, spec, [ROUTE])
                    if expected in statuses:
                        self.assertEqual(visits, [verified_observation(ROUTE, expected)])
                        self.assertEqual(reasons, [diagnostic(ROUTE, "verified", len(statuses))])
                    else:
                        self.assertEqual(visits, [])
                        self.assertEqual(reasons, [diagnostic(
                            ROUTE, "response_not_verified", 1, ["status_mismatch"]
                        )])
                    legacy, _ = evaluate_har(raw, specification(raw), [ROUTE])
                    self.assertEqual(legacy, [verified_observation(ROUTE, statuses[0])])

    def test_invalid_expected_status_is_rejected_without_echoing_its_value(self):
        raw = archive(entry())
        for status in (None, True, 199, 203, 206, 226, 300, 404, 200.0, "private-status", [], {}):
            spec = specification(raw)
            spec["routes"][0]["expected_status"] = status
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "^Expected HAR status"):
                evaluate_har(raw, spec, [ROUTE])

    def test_full_response_requires_consistent_captured_headers(self):
        good = {"name": ":status", "value": "200"}
        for headers, reason in (
            ([], None), ([good], None),
            ([good, {"name": "Content-Type", "value": "text/plain"}], None),
            ([{"name": ":status", "value": "302"}], "status_inconsistent"),
            ([good, good], "status_inconsistent"),
            ([{"name": ":STATUS", "value": "200"}], "status_inconsistent"),
            ([{"name": ":status", "value": "0200"}], "status_inconsistent"),
            ([{"name": "cOnTent-RaNge", "value": "bytes 0-3/42"}], "range_unexpected"),
            ([{"name": "Accept-Ranges", "value": "bytes"}], None),
            ([{"name": "X-Note", "value": "Content-Range: bytes 0-3/42"}], None),
            (None, "headers_invalid"), ({}, "headers_invalid"), ([None], "headers_invalid"),
            ([{"name": "invalid field", "value": ""}], "headers_invalid"),
            ([{"name": "X-Note", "value": "bad\n:status: 302"}], "headers_invalid"),
            ([{"name": "X-Note", "value": "a\tb"}], None),
            ([{"name": "X-Note", "value": "café"}], None),
            ([{"name": "X-Note", "value": "a\tb\x7f"}], "headers_invalid"),
        ):
            with self.subTest(headers=headers):
                self.assert_body_evidence("GET", 200, {"text": BODY}, BODY.encode(), reason,
                                          headers=headers)
        self.assert_body_evidence("GET", 206, {"text": BODY}, BODY.encode(), "status_partial",
                                  headers=[{"name": "Content-Range", "value": "bytes 0-3/42"}])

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
