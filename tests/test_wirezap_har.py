import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from test_wirezap_cli import assessment, cli
from tools.wirezap.har import MAX_HAR_BYTES, evaluate_har, observations_from_har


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
        self.assertEqual(result.stderr, b"Invalid WireZap assessment record.\n")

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
