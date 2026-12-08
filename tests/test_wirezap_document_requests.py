"""A document rule needs request and response proof in the same HAR entry."""

from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import random
from tempfile import TemporaryDirectory
import unittest

from test_wirezap_cli import cli
from test_wirezap_comparison import bind
from test_wirezap_har import BODY, ROUTE, archive, entry, record_for, specification
from tools.wirezap.assessment import assessment_reports
from tools.wirezap.comparison import compare_assessments
from tools.wirezap.har import evaluate_har
from tools.wirezap.sharing import assessment_document


def header(name, value):
    return {"name": name, "value": value}


DEST = header("Sec-Fetch-Dest", "document")
MODE = header("Sec-Fetch-Mode", "navigate")
BACK = header("Sec-Fetch-Dest", "empty")
DOCUMENT = [DEST, MODE]


def exchange(headers, status=200, **kwargs):
    row = entry(status=status, **kwargs)
    if headers is not None:
        row["request"]["headers"] = headers
    return row


def evaluate(rows, *, version=3, rule=None):
    raw = archive(*rows)
    record = record_for(raw)
    record["schema_version"] = version
    record["har"]["routes"][0].update(rule or {})
    return assessment_reports(record, har=raw)


class DocumentRequestEvidenceTest(unittest.TestCase):
    profiles = (
        ("document only", [DEST], None),
        ("document navigation", DOCUMENT, None),
        ("HTTP/2 request", [header(":method", "GET"), header(":path", "/a%2Fb?marker=private-url-canary"), *DOCUMENT], None),
        ("equivalent authority", [header(":authority", "FIXTURE.INVALID:443"), *DOCUMENT], None),
        ("wrong method", [header(":method", "POST"), *DOCUMENT], "document_metadata_invalid"),
        ("wrong scheme", [header(":scheme", "http"), *DOCUMENT], "document_metadata_invalid"),
        ("wrong authority", [header(":authority", "other.invalid"), *DOCUMENT], "document_metadata_invalid"),
        ("wrong port", [header(":authority", "fixture.invalid:81"), *DOCUMENT], "document_metadata_invalid"),
        ("wrong path", [header(":path", "/private-query"), *DOCUMENT], "document_metadata_invalid"),
        ("missing query", [header(":path", "/a%2Fb"), *DOCUMENT], "document_metadata_invalid"),
        ("duplicate method", [header(":method", "GET")] * 2 + DOCUMENT, "document_metadata_invalid"),
        ("case insensitive name, outer OWS", [header("seC-fetch-DEST", "\tdocument "), MODE], None),
        ("missing headers", None, "document_metadata_missing"),
        ("empty headers", [], "document_metadata_missing"),
        ("missing destination", [MODE], "document_metadata_missing"),
        ("background fetch", [BACK, header("Sec-Fetch-Mode", "cors")], "request_not_document"),
        ("iframe navigation", [header("Sec-Fetch-Dest", "iframe"), MODE], "request_not_document"),
        ("case sensitive token", [header("Sec-Fetch-Dest", "Document")], "request_not_document"),
        ("contradictory mode", [DEST, header("Sec-Fetch-Mode", "cors")], "request_not_document"),
        ("empty mode", [DEST, header("Sec-Fetch-Mode", "")], "request_not_document"),
        ("coalesced destination", [header("Sec-Fetch-Dest", "document, empty")], "request_not_document"),
        ("duplicate destination", [DEST, DEST], "document_metadata_invalid"),
        ("conflicting destination", [DEST, BACK], "document_metadata_invalid"),
        ("duplicate mode", [MODE, DEST, MODE], "document_metadata_invalid"),
        ("malformed list", {}, "document_metadata_invalid"),
        ("malformed entry", [None, DEST], "document_metadata_invalid"),
        ("malformed name", [header("Sec-Fetch-Dest ", "empty"), DEST], "document_metadata_invalid"),
        ("malformed value", [DEST, header("Sec-Fetch-Mode", False)], "document_metadata_invalid"),
        ("invalid control", [header("Sec-Fetch-Dest", "document\r\n")], "document_metadata_invalid"),
        ("modern prefetch", [*DOCUMENT, header("Sec-Purpose", "prefetch")], "request_speculative"),
        ("prerender", [*DOCUMENT, header("Sec-Purpose", "prefetch;prerender")], "request_speculative"),
        ("legacy prefetch", [*DOCUMENT, header("Purpose", "prefetch")], "request_speculative"),
    )

    def test_document_credit_uses_the_recorded_request_and_keeps_metadata_private(self):
        for label, headers, reason in self.profiles:
            row = exchange(headers)
            # Neither exporter hints nor response headers establish the request's destination.
            row["_resourceType"] = "document"
            row["response"]["headers"] = DOCUMENT
            for required in (True, False):
                with self.subTest(label=label, required=required):
                    report, diagnostics = evaluate([row], rule={"require_document_request": required})
                    self.assertEqual(diagnostics["schema_version"], 2 if required else 1)
                    failed = bool(reason) and required
                    self.assertEqual(report["coverage"]["reached"], int(not failed))
                    self.assertEqual(diagnostics["routes"], [{
                        "route_id": ROUTE, "observations": 1,
                        "status": "document_request_not_verified" if failed else "verified",
                        "reasons": [reason] if failed else [],
                    }])
                    public = json.dumps(assessment_document(report))
                    self.assertNotIn("private", public)
                    self.assertNotIn("document", public)
                    self.assertNotIn(BODY, public)

    def test_document_target_preserves_query_escaping_and_normalizes_origin(self):
        for url, method, path, authority, matches in (
            ("https://museum.test", "GET", "/", "museum.test", True),
            ("https://museum.test?", "GET", "/?", "museum.test", True),
            ("https://museum.test?", "GET", "/", "museum.test", False),
            ("https://museum.test", "OPTIONS", "*", "museum.test", True),
            ("http://[::1]:8080/hall", "GET", "/hall", "[0:0:0:0:0:0:0:1]:8080", True),
            ("https://museum.test/a%2Fb", "GET", "/a/b", "museum.test", False),
            ("http://museum.test/hall", "GET", "/hall", "museum.test:80", True),
            ("http://museum.test/hall", "GET", "/hall", "museum.test:0", False),
            ("https://museum.test/hall", "GET", "/hall", "museum.test:65536", False),
            ("https://museum.test/hall", "GET", "/hall", "museum.test/", False),
        ):
            with self.subTest(url=url, path=path, authority=authority):
                row = exchange([header(":authority", authority), header(":path", path), DEST], url=url, method=method)
                raw = archive(row)
                rule = specification(raw)
                rule["routes"][0].update(url=url, method=method, require_document_request=True)
                self.assertEqual(bool(evaluate_har(raw, rule, [ROUTE])[0]), matches)

    def test_generated_request_targets_agree_with_an_independent_rfc_reference(self):
        """Compare generated HTTP/2 pseudo-headers with a reference built from their parts.

        RFC 9113 section 8.3.1: :path is the path and query of the target URI, "/" for an
        empty path and "*" for OPTIONS with neither. RFC 3986 sections 3.1, 6.2.2.1 and 6.2.3
        and RFC 9110 section 4.2.3: schemes and hosts are case-insensitive, an IP literal
        names an address, and an omitted port is the scheme default. The tool compares the
        path exactly and leaves an empty port unverified, which a browser does not send.
        """
        hosts = {
            "fixture.invalid": ("fixture.invalid", "FIXTURE.INVALID", "Fixture.invalid"),
            "127.0.0.1": ("127.0.0.1",),
            "::1": ("[::1]", "[0:0:0:0:0:0:0:1]", "[::0001]"),
            "2001:db8::1": ("[2001:db8::1]", "[2001:DB8:0:0::1]", "[2001:0db8::0001]"),
            "other.invalid": ("other.invalid",),
            "::2": ("[::2]",),
        }
        rng = random.Random(9113)
        checked = Counter()
        for _ in range(1500):
            scheme = rng.choice(("http", "https"))
            default = 443 if scheme == "https" else 80
            host = rng.choice(("fixture.invalid", "127.0.0.1", "::1", "2001:db8::1"))
            port = rng.choice((None, default, 8443))
            path = rng.choice(("", "/", "/a%2Fb", "/%7Euser/x", "/a;b", "//double", "/a/./b"))
            query = rng.choice((None, "", "x=1&y=2", "q=%20"))
            method = rng.choice(("GET", "HEAD", "OPTIONS"))
            authority = rng.choice(hosts[host]) + ("" if port is None else f":{port}")
            url = f"{scheme}://{authority}{path}" + ("" if query is None else "?" + query)

            pseudo, expected = [], True
            if rng.random() < 0.6:
                value = rng.choice((scheme, scheme.upper(), "ftp", "http" if scheme == "https" else "https"))
                pseudo.append(header(":scheme", value))
                expected &= value.lower() == scheme
            if rng.random() < 0.6:
                other = rng.choice(tuple(hosts))
                form = rng.choice((None, "default", "zero", 8443, 81, "empty"))
                suffix = {None: "", "default": f":{default}", "zero": f":0{default}",
                          "empty": ":"}.get(form, f":{form}")
                pseudo.append(header(":authority", rng.choice(hosts[other]) + suffix))
                effective = {None: default, "default": default, "zero": default}.get(form, form)
                expected &= other == host and form != "empty" and effective == (port or default)
            if rng.random() < 0.6:
                target = (path or "/") + ("" if query is None else "?" + query)
                if method == "OPTIONS" and not path and query is None:
                    target = "*"
                value = rng.choice((target, target, target.upper(), target + "x", "/", "*"))
                pseudo.append(header(":path", value))
                expected &= value == target
            if rng.random() < 0.3:
                value = rng.choice((method, method.lower(), "POST"))
                pseudo.append(header(":method", value))
                expected &= value == method
            rng.shuffle(pseudo)
            raw = archive(exchange([*pseudo, DEST], url=url, method=method,
                                   content={"text": "" if method == "HEAD" else BODY}))
            rule = specification(raw)
            body = "" if method == "HEAD" else BODY
            rule["routes"][0].update(url=url, method=method, require_document_request=True,
                                     body_sha256=hashlib.sha256(body.encode()).hexdigest())
            observations, (diagnostic,) = evaluate_har(raw, rule, [ROUTE])
            with self.subTest(url=url, method=method, pseudo=pseudo):
                self.assertEqual(bool(observations), expected)
                self.assertEqual(diagnostic["reasons"], [] if expected else ["document_metadata_invalid"])
            checked[expected] += 1
        # Both outcomes occur often enough for the comparison to mean something.
        self.assertGreater(min(checked.values()), 200)

    def test_later_consistent_request_can_supply_document_evidence(self):
        first = exchange([header(":path", "/other"), DEST])
        later = exchange([header(":method", "GET"), DEST])
        for rows in ([first, later], [later, first]):
            with self.subTest(first=rows[0]):
                report, diagnostics = evaluate(rows, rule={"require_document_request": True})
                self.assertEqual(report["coverage"]["reached"], 1)
                self.assertEqual(diagnostics["routes"][0]["observations"], 2)
                self.assertEqual(diagnostics["routes"][0]["reasons"], [])

    def test_separate_entries_never_supply_each_others_missing_evidence(self):
        for first_doc, first_ok, second_doc, second_ok in product((False, True), repeat=4):
            pairs = [(first_doc, first_ok), (second_doc, second_ok)]
            rows = [exchange(DOCUMENT if doc else [BACK], status=201 if ok else 200) for doc, ok in pairs]
            reached = any(doc and ok for doc, ok in pairs)
            expected_reasons = set()
            for doc, ok in pairs:
                if not doc:
                    expected_reasons.add("request_not_document")
                elif not ok:
                    expected_reasons.add("status_mismatch")
            with self.subTest(pairs=pairs):
                report, private = evaluate(rows, rule={"require_document_request": True, "expected_status": 201})
                self.assertEqual(report["coverage"]["reached"], int(reached))
                diagnostic, = private["routes"]
                self.assertEqual(diagnostic["observations"], 2)
                self.assertEqual(diagnostic["reasons"], [] if reached else sorted(expected_reasons))
                expected_status = "response_not_verified" if first_doc or second_doc else "document_request_not_verified"
                self.assertEqual(diagnostic["status"], "verified" if reached else expected_status)
        report, private = evaluate([], rule={"require_document_request": True})
        self.assertEqual(report["coverage"]["reached"], 0)
        self.assertEqual(private["routes"][0]["status"], "request_not_seen")

    def test_versioned_rule_does_not_silently_change_http_coverage(self):
        rows = [exchange([BACK])]
        baseline = evaluate(rows, version=1)
        for version in (2, 3):
            self.assertEqual(evaluate(rows, version=version), baseline)
        for version in (1, 2):
            for value in (False, True):
                with self.subTest(version=version, value=value), self.assertRaises(ValueError):
                    evaluate(rows, version=version, rule={"require_document_request": value})
        for value in (None, 0, 1, "true", {}, []):
            with self.subTest(value=value), self.assertRaises(ValueError):
                evaluate(rows, rule={"require_document_request": value})

    def test_cli_distinguishes_incomplete_document_from_verified_http_on_the_same_archive(self):
        raw = archive(exchange([BACK]))
        record = record_for(raw)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.har"
            path.write_bytes(raw)
            for required, expected_exit in ((False, 0), (True, 3)):
                record["schema_version"] = 3
                record["har"]["routes"][0]["require_document_request"] = required
                diagnostic = Path(tmp) / str(expected_exit)
                result = cli(json.dumps(record).encode(), "--har", str(path), "--route-diagnostics", str(diagnostic))
                self.assertEqual((result.returncode, result.stderr), (expected_exit, b""))
                self.assertNotIn(b"Sec-Fetch", result.stdout + diagnostic.read_bytes())
                self.assertNotIn(b"require_document_request", result.stdout)
                self.assertEqual(json.loads(result.stdout)["coverage"]["reached"], int(not required))
                self.assertEqual(json.loads(diagnostic.read_bytes())["schema_version"], 2 if required else 1)

    def test_comparison_flags_effective_document_proof_changes(self):
        raw = archive(exchange(DOCUMENT))
        for before, after in product((None, False, True), repeat=2):
            records = [record_for(raw), bind(record_for(raw), run_id="comparison")]
            for record, required in zip(records, (before, after)):
                if required is not None:
                    record["schema_version"] = 3
                    record["har"]["routes"][0]["require_document_request"] = required
            result = compare_assessments(*records, before_har=raw, after_har=raw)
            self.assertEqual("har_route_rules_changed" in result["comparison_limits"], bool(before) != bool(after))
            self.assertNotIn("require_document_request", json.dumps(result))
