import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from test_wirezap_cli import assessment, cli
from tools.wirezap.har import HAR_STRUCTURE_SCALE, MAX_HAR_BYTES, evaluate_har, observations_from_har
from tools.wirezap.json_input import MAX_JSON_CONTAINERS


URL = "https://fixture.invalid/a%2Fb?marker=private-url-canary"
BODY = "private-body-canary café"
ROUTE = "private-route-canary"


def entry(url=URL, method="GET", status=200, content=None, redirect=""):
    return {
        "request": {"method": method, "url": url, "cookies": [{"value": "private-cookie-canary"}]},
        "response": {
            "status": status,
            "redirectURL": redirect,
            "content": {"text": BODY} if content is None else content,
        },
    }


def archive(*entries):
    return json.dumps({"log": {"version": "1.2", "entries": entries}}).encode()


def specification(raw):
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "routes": [
            {
                "route_id": ROUTE,
                "method": "GET",
                "url": URL,
                "body_sha256": hashlib.sha256(BODY.encode()).hexdigest(),
            }
        ],
    }


def record_for(raw):
    record = assessment()
    del record["coverage"]["observations"]
    record["har"] = specification(raw)
    return record


class HarSizeTest(unittest.TestCase):
    def test_a_realistic_capture_close_to_the_size_limit_is_read(self):
        """A body-free Chrome export near 16 MiB used to exceed the JSON structure limits at 3,197 entries."""
        headers = [{"name": name, "value": "x" * 20} for name in (
            ":authority", ":method", ":path", ":scheme", "accept", "accept-encoding", "accept-language",
            "cache-control", "cookie", "pragma", "priority", "referer", "sec-ch-ua", "sec-ch-ua-mobile",
            "sec-ch-ua-platform", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "user-agent")]
        background = {
            "request": {"method": "GET", "url": "https://fixture.invalid/static/app.js", "httpVersion": "http/2.0",
                        "headers": headers, "queryString": [], "cookies": [{"name": "a", "value": "1"}],
                        "headersSize": -1, "bodySize": 0},
            "response": {"status": 200, "statusText": "", "httpVersion": "http/2.0", "headers": headers[:9],
                         "cookies": [], "content": {"size": 4321, "mimeType": "application/javascript"},
                         "redirectURL": "", "headersSize": -1, "bodySize": 1234},
            "cache": {}, "timings": {"blocked": 1.2, "dns": -1, "connect": -1, "send": 0.1, "wait": 10.0,
                                     "receive": 1.0},
            "startedDateTime": "2026-12-08T10:00:00.000Z", "time": 12.3,
        }
        size = len(json.dumps(background)) + 1
        raw = archive(*([background] * ((14 * 1024 * 1024) // size)), entry())
        self.assertLessEqual(len(raw), MAX_HAR_BYTES)
        observed, _ = evaluate_har(raw, specification(raw), [ROUTE])
        self.assertEqual([ROUTE], [row["route_id"] for row in observed])

    def test_structure_beyond_the_scaled_limits_is_still_refused(self):
        raw = b'{"log":{"version":"1.2","entries":[' + b",".join([b"{}"] * (HAR_STRUCTURE_SCALE * MAX_JSON_CONTAINERS)) + b"]}}"
        self.assertLessEqual(len(raw), MAX_HAR_BYTES)
        with self.assertRaisesRegex(ValueError, "structure limit"):
            evaluate_har(raw, specification(raw), [ROUTE])


class HarCoverageTest(unittest.TestCase):
    def observe(self, raw):
        return observations_from_har(raw, specification(raw), [ROUTE])

    def run_archive(self, raw, record):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "private.har"
            path.write_bytes(raw)
            return cli(json.dumps(record).encode(), "--har", str(path))

    def assert_redacted_error(self, result):
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"Invalid WireZap assessment record." + os.linesep.encode())

    def test_exact_utf8_and_binary_encoded_bodies_count_once(self):
        binary = {"encoding": "base64", "text": base64.b64encode(BODY.encode()).decode()}
        original = {"route_id": ROUTE, "response_status": 200, "in_scope": True, "response_verified": True}
        for raw in (archive(entry(), entry()), archive(entry(content=binary)), b"\xef\xbb\xbf" + archive(entry())):
            with self.subTest(raw=raw):
                self.assertEqual(self.observe(raw), [original])

    def test_negative_evidence_cannot_mark_route_reached(self):
        bad_entries = [
            entry(url=URL.replace("fixture.invalid", "other.invalid")),
            entry(url=URL.replace("%2F", "/")),
            entry(url=URL + "&extra=1"),
            entry(method="HEAD"),
            entry(status=302),
            entry(status=503),
            entry(status=206),
            entry(status=226),
            entry(status=True),
            entry(status=200.0),
            entry(redirect="https://fixture.invalid/login"),
            entry(content={"text": "login page"}),
            entry(content={}),
            entry(content={"text": BODY, "encoding": "unsupported"}),
            entry(content={"text": "!!", "encoding": "base64"}),
            entry(content={"text": "\ud800"}),
        ]
        for bad in bad_entries:
            with self.subTest(entry=bad):
                self.assertEqual(self.observe(archive(bad)), [])
        self.assertEqual(len(self.observe(archive(*bad_entries, entry()))), 1)

    def test_route_rules_match_the_captured_serialization_exactly(self):
        """A rule names the exact captured method and URL. Equivalent spellings never count.

        The WHATWG URL Standard serializes scheme and host in lowercase, omits a default
        port, writes "/" for an empty path, removes dot segments and keeps percent-encoding
        as written. Browsers record that serialization, so a rule must use it as well.
        """
        canonical = "https://fixture.invalid/start?b=2&a=1"
        spellings = (
            "HTTPS://fixture.invalid/start?b=2&a=1", "https://FIXTURE.invalid/start?b=2&a=1",
            "https://fixture.invalid:443/start?b=2&a=1", "https://fixture.invalid./start?b=2&a=1",
            "https://fixture.invalid/./start?b=2&a=1", "https://fixture.invalid/x/../start?b=2&a=1",
            "https://fixture.invalid/%73tart?b=2&a=1", "https://fixture.invalid/start?a=1&b=2",
            "https://fixture.invalid/start/?b=2&a=1", "https://fixture.invalid/start?b=2&a=1&",
            "https://fixture.invalid/start?b=2&a=1#top", "http://fixture.invalid/start?b=2&a=1",
            "https://fixture.invalid/start?b=2%26a=1", " https://fixture.invalid/start?b=2&a=1",
        )
        for spelling in spellings:
            with self.subTest(spelling=spelling):
                for rule_url, captured in ((canonical, spelling), (spelling, canonical)):
                    if any(char in rule_url for char in "# "):
                        continue  # A rule URL with a fragment or space is rejected separately.
                    raw = archive(entry(url=captured), entry(url=captured, method="get"))
                    spec = specification(raw)
                    spec["routes"][0]["url"] = rule_url
                    observed, diagnostics = evaluate_har(raw, spec, [ROUTE])
                    self.assertEqual(observed, [])
                    self.assertEqual(diagnostics[0]["status"], "request_not_seen")
        raw = archive(*(entry(url=spelling) for spelling in spellings), entry(url=canonical))
        spec = specification(raw)
        spec["routes"][0]["url"] = canonical
        observed, diagnostics = evaluate_har(raw, spec, [ROUTE])
        self.assertEqual(len(observed), 1)
        self.assertEqual(diagnostics[0]["observations"], 1)

    def test_exporter_extension_fields_and_other_schemes_do_not_change_evidence(self):
        # Fields from the Chrome DevTools, Firefox, Playwright and ZAP exporters that describe
        # timing, caching, priority or initiators. HAR 1.2 uses -1 for unavailable timings.
        chrome = {
            "startedDateTime": "2026-12-08T10:00:00.000Z", "time": -1, "pageref": "page_1",
            "cache": {}, "serverIPAddress": "[::1]", "connection": "443", "comment": "",
            "_initiator": {"type": "parser", "url": "https://fixture.invalid/"},
            "_priority": "VeryHigh", "_resourceType": "document",
            "timings": {"blocked": -1, "dns": -1, "ssl": -1, "connect": -1, "send": 0,
                        "wait": -1.5, "receive": -1, "_blocked_queueing": 0.4},
        }
        others = (
            {"request": {"method": "GET", "url": "data:text/plain,private-body-canary"},
             "response": {"status": 200, "content": {"text": BODY}}},
            {"request": {"method": "GET", "url": "blob:https://fixture.invalid/0f8b-private"},
             "response": {"status": 200, "content": {"text": BODY}}},
            {"request": {"method": "GET", "url": "wss://fixture.invalid/socket"},
             "response": {"status": 101, "_webSocketMessages": []}},
            {"request": {"method": "GET", "url": "chrome-extension://abc/private"},
             "response": {"status": 0, "_error": "net::ERR_BLOCKED_BY_CLIENT"}},
        )
        for rows in ([entry()], [entry(status=503)], [entry(content={"text": "other"})], []):
            plain = archive(*rows)
            expected = evaluate_har(plain, specification(plain), [ROUTE])
            decorated = []
            for row in rows:
                row = json.loads(json.dumps(row))
                row["request"].update(httpVersion="http/2.0", queryString=[], headersSize=-1, bodySize=0)
                row["response"].update(statusText="", _error=None, _fetchedViaServiceWorker=False,
                                       _serviceWorkerResponseSource="network", comment="")
                row["response"]["content"]["mimeType"] = "text/html; charset=utf-8"
                decorated.append({**chrome, **row})
            raw = json.dumps({"log": {
                "version": "1.2", "creator": {"name": "WebInspector", "version": "537.36"},
                "pages": [{"id": "page_1", "title": URL, "startedDateTime": "2026-12-08T10:00:00Z",
                           "pageTimings": {"onContentLoad": -1, "onLoad": -1}}],
                "entries": [others[0], *decorated, *others[1:]],
            }}).encode()
            with self.subTest(rows=rows):
                self.assertEqual(evaluate_har(raw, specification(raw), [ROUTE]), expected)
            # Chromium adds _fromCache only when its cache supplied the response.
            for row in decorated:
                row["_fromCache"] = "disk"
            raw = json.dumps({"log": {"version": "1.2", "entries": decorated}}).encode()
            observations, rows_out = evaluate_har(raw, specification(raw), [ROUTE])
            with self.subTest(rows=rows, cache="disk"):
                self.assertEqual([{k: v for k, v in o.items() if k != "evidence_source"}
                                  for o in observations], expected[0])
                self.assertEqual([o.get("evidence_source") for o in observations],
                                 ["browser_cache"] * len(observations))
                self.assertEqual([{k: v for k, v in r.items() if k != "evidence"} for r in rows_out],
                                 expected[1])

    def test_captured_lone_surrogates_do_not_reject_the_archive(self):
        """Browsers can record JavaScript strings with unpaired surrogates; JSON escapes them."""
        plain = archive(entry())
        expected = evaluate_har(plain, specification(plain), [ROUTE])
        page = {"id": "page_1", "title": "\ud800 private-title", "startedDateTime": "2026-12-08T10:00:00Z"}
        decorated = json.dumps({"log": {"version": "1.2", "pages": [page], "entries": [
            {**entry(), "comment": "\udc00"}, entry(url=URL + "\ud800")]}}).encode()
        self.assertIn(b"\\ud800", decorated)
        self.assertEqual(evaluate_har(decorated, specification(decorated), [ROUTE]), expected)
        # A body with one is still not digestible text, so that response does not verify.
        broken = archive(entry(content={"text": BODY + "\ud800"}))
        observed, diagnostics = evaluate_har(broken, specification(broken), [ROUTE])
        self.assertEqual((observed, [row["reasons"] for row in diagnostics]), ([], [["body_encoding_invalid"]]))

    def test_recorder_transfer_errors_override_matching_status_and_body(self):
        for field in ("_failureText", "_error"):
            for value, reason in (("private-error-canary", "transfer_failed"),
                                  (False, "transfer_status_invalid"), ([], "transfer_status_invalid"),
                                  ("", None), (None, None)):
                with self.subTest(field=field, value=value):
                    recorded = entry()
                    recorded["response"][field] = value
                    raw = archive(recorded)
                    observed, diagnostics = evaluate_har(raw, specification(raw), [ROUTE])
                    self.assertEqual(len(observed), int(reason is None))
                    self.assertEqual(diagnostics[0]["reasons"], [reason] if reason else [])
                    self.assertNotIn("private-error-canary", str(diagnostics))
                    for entries in ((recorded, entry()), (entry(), recorded)):
                        retry = archive(*entries)
                        observed, diagnostics = evaluate_har(retry, specification(retry), [ROUTE])
                        self.assertEqual(len(observed), 1)
                        self.assertEqual(diagnostics[0]["observations"], 2)
                        self.assertEqual(diagnostics[0]["reasons"], [])

    def test_inventory_and_route_keys_must_match(self):
        raw = archive(entry())
        for expected in ([], [ROUTE, ROUTE], ["unobserved-route"], [True]):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                observations_from_har(raw, specification(raw), expected)

        spec = specification(raw)
        original = spec["routes"][0]
        for extra in ({**original, "route_id": "second"}, {**original, "method": "POST"}):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "Duplicate HAR route rule"):
                observations_from_har(raw, {**spec, "routes": [original, extra]}, [ROUTE, "second"])

    def test_invalid_route_urls_are_rejected_without_echoing_data(self):
        raw = archive(entry())
        urls = (
            "file:///private", "https:///missing-host", "https://fixture.invalid:0",
            "https://fixture.invalid:private", "https://fixture.invalid:", "https://[::1",
            "https://user:private@fixture.invalid", URL + "#fragment", URL + "\n", URL + "\\",
        )
        for url in urls:
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "^Expected an absolute HTTP\\(S\\) route URL$"):
                spec = specification(raw)
                spec["routes"][0]["url"] = url
                observations_from_har(raw, spec, [ROUTE])

    def test_invalid_har_envelopes_are_rejected(self):
        examples = (
            b"\xff", b"[]", b'{"log":{"version":"1.1","entries":[]}}',
            b'{"log":{"version":"1.2","entries":{}}}',
            b'{"log":{"version":"1.2","entries":[{"request":null}]}}',
            archive(entry()).replace(b'"status": 200', b'"status": 503, "status": 200'),
            b'{"log":{"version":"1.2","entries":[]},"invalid":1e999}',
        )
        for raw in examples:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.observe(raw)

    def test_versioned_status_proof_fails_closed_and_stays_private_in_the_report(self):
        raw = archive(entry(status=202))
        record = record_for(raw)
        rule = record["har"]["routes"][0]
        rule["expected_status"] = 200
        self.assert_redacted_error(self.run_archive(raw, record))
        record["schema_version"] = 2
        for expected_status, reached in ((200, 0), (202, 1)):
            rule["expected_status"] = expected_status
            result = self.run_archive(raw, record)
            self.assertEqual(result.returncode, 0 if reached else 3, result.stderr)
            self.assertEqual(result.stderr, b"")
            report = json.loads(result.stdout)
            self.assertEqual(report["schema_version"], 1)
            self.assertEqual(report["coverage"]["reached"], reached)
            self.assertEqual(report["findings"][0]["verification"], "reproduced")
            self.assertNotIn(b"expected_status", result.stdout)
            self.assertNotIn(b"private", result.stdout)
        del rule["expected_status"]
        v2 = self.run_archive(raw, record)
        record["schema_version"] = 1
        v1 = self.run_archive(raw, record)
        self.assertEqual((v1.returncode, v2.returncode), (0, 0))
        self.assertEqual(v1.stdout, v2.stdout)

    def test_cli_checks_digest_and_size_before_using_route_observations(self):
        raw = archive(entry())
        record = record_for(raw)
        self.assert_redacted_error(self.run_archive(raw + b"\n", record))
        self.assert_redacted_error(self.run_archive(b" " * (MAX_HAR_BYTES + 1), record))
        self.assert_redacted_error(cli(json.dumps(record).encode()))
        del record["har"]
        self.assert_redacted_error(self.run_archive(raw, record))

    def test_cli_does_not_allow_manual_observations_to_override_har(self):
        raw = archive(entry(status=503))
        record = record_for(raw)
        record["coverage"]["observations"] = assessment()["coverage"]["observations"]
        self.assert_redacted_error(self.run_archive(raw, record))

    def test_cli_preserves_readiness_and_finding_checks_and_omits_har_data(self):
        raw = archive(entry())
        for missing in (None, "browser_ready", "extension_ready", "authenticated", "rule_executed"):
            with self.subTest(missing=missing):
                record = record_for(raw)
                if missing == "rule_executed":
                    record["findings"][0]["evidence_checks"][missing] = False
                elif missing:
                    record["coverage"][missing] = False
                result = self.run_archive(raw, record)
                self.assertEqual(result.returncode, 3 if missing else 0, result.stderr)
                self.assertEqual(result.stderr, b"")
                self.assertNotIn(b"private", result.stdout)
                self.assertNotIn(b"fixture.invalid", result.stdout)
                self.assertNotIn(record["har"]["sha256"].encode(), result.stdout)
                self.assertNotIn(record["har"]["routes"][0]["body_sha256"].encode(), result.stdout)
                report = json.loads(result.stdout)
                self.assertEqual(report["coverage"]["reached"], 1)
                self.assertEqual(
                    report["findings"][0]["verification"],
                    "inconclusive" if missing == "rule_executed" else "reproduced",
                )


if __name__ == "__main__":
    unittest.main()
