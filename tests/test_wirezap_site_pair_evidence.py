import base64
from copy import deepcopy
import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import unittest

from evidence_wirezap_site_pair import EvidenceError, verified_observations
from fixture_wirezap_site_pair import MARKERS, RECEIPT_HEADER, site_pair


def exchange(site, target, *, method="GET", headers=None, data=None):
    """Record the HTTP client side of a real origin exchange in the pinned exporter's format."""
    headers = headers or {}
    conn = HTTPConnection("127.0.0.1", site.server_port, timeout=4)
    try:
        conn.request(method, target, headers=headers, body=data)
        response = conn.getresponse()
        body = response.read()
        mime = response.getheader("Content-Type")
        content = {"size": len(body), "compression": 0, "mimeType": mime}
        if mime.startswith("text/"):
            content["text"] = body.decode()
        else:
            content.update(encoding="base64", text=base64.b64encode(body).decode())
        return {
            "request": {"method": method, "url": site.base + target,
                        "headers": [{"name": k, "value": v} for k, v in headers.items()]},
            "response": {"status": response.status, "headers": [{"name": k, "value": v}
                         for k, v in response.getheaders()], "bodySize": len(body), "content": content,
                         "redirectURL": response.getheader("Location", "")},
        }
    finally:
        conn.close()


DOC = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}


def seed(base):
    return {"request": {"method": "GET", "url": base},
            "response": {"status": 0, "bodySize": 0, "headers": [], "content": {"size": 0}}}


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "capture.har"

    def grade(self, rows, site, arrivals=None):
        self.file.write_text(json.dumps({"log": {"version": "1.2", "entries": rows}}))
        return verified_observations(self.file, site.base, site.arrivals() if arrivals is None else arrivals)

    def test_live_origin_clean_and_flagged_with_blocked_and_authenticated_routes(self):
        for variant in ("good", "bad"):
            with self.subTest(variant=variant), site_pair(variant) as site:
                rows = [seed(site.base), exchange(site, "/", headers=DOC),
                        exchange(site, "/guide/topics/archive", headers={"Sec-Fetch-Dest": "empty"}),
                        exchange(site, "/api/catalog", headers=DOC),
                        exchange(site, "/dashboard", headers=DOC),
                        exchange(site, "/api/profile"), exchange(site, "/robots.txt"),
                        exchange(site, "/login", headers=DOC),
                        exchange(site, "/login", headers={"Content-Type": "application/x-www-form-urlencoded"},
                                 method="POST", data=b"intent=demo")]
                cookie, = [h["value"].split(";", 1)[0] for h in rows[-1]["response"]["headers"]
                           if h["name"] == "Set-Cookie"]
                rows += [exchange(site, "/dashboard", headers={**DOC, "Cookie": cookie}),
                         exchange(site, "/api/profile", headers={"Cookie": cookie}),
                         exchange(site, "/private/unlinked", headers=DOC),
                         exchange(site, "/extras", method="HEAD"),
                         exchange(site, "/guide?synthetic-private-value"),
                         exchange(site, "/extras", headers={**DOC, "Purpose": "prefetch"})]
                rows.reverse()
                result, missing = self.grade(rows, site)
                self.assertEqual(result["http"], {"home", "archive", "catalog", "dashboard", "profile",
                                                 "login", "unlinked", "extras"})
                self.assertEqual(result["documents"], {"home", "login", "dashboard"})
                self.assertEqual(result["blocked"], {"dashboard", "profile"})
                self.assertEqual(result["control_arrivals"], {"unlinked"})
                self.assertEqual(result["findings"], {("credential-canary", "archive"),
                                 ("policy-canary", "catalog")} if variant == "bad" else set())
                self.assertEqual(missing, {"catalog"} if variant == "bad" else set())
                self.assertNotIn(cookie, repr(result))

    def test_empty_missing_or_invalid_capture(self):
        with site_pair("good") as site:
            with self.assertRaisesRegex(EvidenceError, "^missing_capture$"):
                verified_observations(self.file, site.base, ())
            for rows in ([], [seed(site.base)], [seed(site.base), seed(site.base)]):
                evidence, missing = self.grade(rows, site)
                self.assertFalse(any(evidence.values()) or missing)
            for raw in (b"{}", b"[]", b'{"log":{},"log":{}}', b"\xff", b'{"log":{"entries":{}}}'):
                self.file.write_bytes(raw)
                with self.assertRaisesRegex(EvidenceError, "^invalid_har$"):
                    verified_observations(self.file, site.base, ())
            for field, value in (("bodySize", False), ("_error", "private-marker"), ("redirectURL", "/changed")):
                row = seed(site.base)
                row["response"][field] = value
                with self.assertRaises(EvidenceError):
                    self.grade([row], site)

    def test_site_tree_placeholders_never_substitute_for_origin_responses(self):
        with site_pair("good") as site:
            placeholders = [seed(site.base + path) for path in ("/guide", "/api", "/dashboard", "/private/unlinked")]
            real = exchange(site, "/guide")
            verified, missing = self.grade([*placeholders, real], site)
            self.assertEqual(verified["http"], {"guide"})
            self.assertFalse(verified["control_arrivals"] or verified["blocked"] or verified["documents"] or missing)
            with self.assertRaisesRegex(EvidenceError, "^missing_exchange$"):
                self.grade(placeholders, site)
            with self.assertRaisesRegex(EvidenceError, "^invalid_seed$"):
                self.grade([seed("http://elsewhere.invalid/guide"), real], site)

    def test_reject_partial_swapped_aliased_and_corrupted_exports(self):
        with site_pair("good") as site:
            rows = [exchange(site, "/guide", headers=DOC), exchange(site, "/api/catalog"),
                    exchange(site, "/guide?private-values")]
            for damaged in (rows[1:], rows + [rows[0]], [*rows, {}]):
                with self.assertRaises(EvidenceError):
                    self.grade(damaged, site)
            for section, key, value, index in (
                ("request", "url", site.base + "/guide?", 0),
                ("request", "url", site.base + "/guide?other-private-value", 2),
                ("request", "url", "http://foreign.invalid/guide", 0),
                ("request", "method", "HEAD", 0),
                ("request", "headers", [], 0),
                ("response", "status", 204, 0),
                ("response", "redirectURL", "/login", 0),
                ("response", "_failureText", "transport failed", 0),
                ("response", "bodySize", False, 1),
                ("response", "content", {"text": "", "size": 0}, 1),
            ):
                with self.subTest(key=key, value=value):
                    damaged = deepcopy(rows)
                    damaged[index][section][key] = value
                    with self.assertRaises(EvidenceError) as err:
                        self.grade(damaged, site)
                    self.assertNotIn("private", str(err.exception))
            for name in (RECEIPT_HEADER, "X-Content-Type-Options", "Content-Length"):
                damaged = deepcopy(rows)
                fields = damaged[0]["response"]["headers"]
                field, = [h for h in fields if h["name"] == name]
                fields.remove(field)
                with self.assertRaises(EvidenceError):
                    self.grade(damaged, site)
            damaged = deepcopy(rows)
            receipts = [next(h for h in row["response"]["headers"] if h["name"] == RECEIPT_HEADER)
                        for row in damaged]
            receipts[0]["value"], receipts[1]["value"] = receipts[1]["value"], receipts[0]["value"]
            with self.assertRaisesRegex(EvidenceError, "request_target_mismatch"):
                self.grade(damaged, site)
            damaged = deepcopy(rows)
            damaged[0]["response"]["content"]["compression"] = 9
            with self.assertRaisesRegex(EvidenceError, "body_mismatch"):
                self.grade(damaged, site)

    def test_marker_detection_uses_wire_bytes_and_actual_location(self):
        # A seeded body misplaced by the origin must be attributed at its observed location.
        with site_pair("good") as site:
            row = exchange(site, "/login")
            body = MARKERS["policy-canary"]
            origin, = site.arrivals()
            changed = origin._replace(body_sha256=hashlib.sha256(body).hexdigest(), content_length=len(body))
            response = row["response"]
            response["content"].update(text=body.decode(), size=len(body))
            response["bodySize"] = len(body)
            next(h for h in response["headers"] if h["name"] == "Content-Length")["value"] = str(len(body))
            with self.assertRaisesRegex(EvidenceError, "body_mismatch"):
                self.grade([row], site)
            evidence, _ = self.grade([row], site, [changed])
            self.assertEqual(evidence["findings"], {("policy-canary", "login")})

    def test_failure_diagnostics_use_only_bounded_fixture_labels(self):
        with site_pair("good") as site:
            row = exchange(site, "/login", headers=DOC)
            exchange(site, "/private/unlinked")
            exchange(site, "/robots.txt", method="HEAD")
            exchange(site, "/login?private-query", headers={"Cookie": "private-cookie"})
            origins = site.arrivals()
            unknown = [origins[-1]._replace(receipt=f"private-{n}") for n in range(150)]
            with self.assertRaisesRegex(EvidenceError, "^missing_exchange$") as err:
                self.grade([], site, [*origins, *unknown])
            self.assertEqual(err.exception.details, {
                "missing_count": 99, "missing_by_method": {"GET": 99, "HEAD": 1},
                "missing_by_route": {"login": 1, "unlinked": 1, "auxiliary": 1, "unknown": 99},
                "missing_by_status": {"200": 2, "404": 99},
            })

            row["response"]["status"] = 418
            with self.assertRaisesRegex(EvidenceError, "^status_mismatch$") as err:
                self.grade([row], site)
            self.assertEqual(err.exception.details, {"route": "login", "method": "GET", "status": 418,
                                                     "origin_status": 200})
            row["request"].update(url=site.base + "/login?private-query", method="private-method")
            next(h for h in row["response"]["headers"] if h["name"] == RECEIPT_HEADER)["value"] = "private-receipt"
            with self.assertRaisesRegex(EvidenceError, "^unknown_or_repeated_receipt$") as err:
                self.grade([row], site)
            self.assertEqual(err.exception.details, {"route": "unknown", "method": "other", "status": 418,
                                                     "receipt_state": "unrecognized"})
            self.assertEqual(EvidenceError("missing_capture").details, {})

    def test_reused_copies_repeat_an_exchange_and_add_no_evidence(self):
        with site_pair("bad") as site:
            home = exchange(site, "/guide/topics/archive", headers={"Sec-Fetch-Dest": "empty"})
            catalog = exchange(site, "/api/catalog", headers=DOC)
            missing = exchange(site, "/not-a-route")
            arrivals = site.arrivals()
            self.assertEqual(missing["response"]["status"], 404)

            def copy(row, age="0", headers=None):
                copied = deepcopy(row)
                copied["request"]["headers"] = [{"name": k, "value": v} for k, v in (headers or {}).items()]
                copied["response"]["headers"].append({"name": "Age", "value": age})
                return copied

            baseline = self.grade([home, catalog, missing], site, arrivals)
            # A navigation answered from a fetch's response is never a document request.
            copies = [copy(home, "4", DOC), copy(catalog, "0"), copy(catalog, "60", {"Sec-Fetch-Dest": "empty"})]
            for rows in ([home, catalog, missing, *copies], [*reversed(copies), missing, catalog, home]):
                with self.subTest(first=rows[0] is home):
                    self.assertEqual(self.grade(rows, site, arrivals), baseline)
            self.assertNotIn("archive", baseline[0]["documents"])
            unknown, moved, posted, changed, two_ages = (copy(catalog) for _ in range(5))
            next(h for h in unknown["response"]["headers"] if h["name"] == RECEIPT_HEADER)["value"] = "0" * 32
            moved["request"]["url"] = site.base + "/"
            posted["request"]["method"] = "POST"
            changed["response"]["content"]["text"] = changed["response"]["content"]["text"][::-1]
            two_ages["response"]["headers"].append({"name": "Age", "value": "1"})
            for extra, error, state in (
                (unknown, "unknown_or_repeated_receipt", "copy_without_exchange"),
                (moved, "request_target_mismatch", None), (posted, "request_metadata_mismatch", None),
                (copy(missing), "status_mismatch", None), (changed, "body_mismatch", None),
                (two_ages, "invalid_age", None), (copy(catalog, "1.5"), "invalid_age", None),
                (copy(catalog, "\u0663"), "invalid_age", None), (deepcopy(catalog), "unknown_or_repeated_receipt", "duplicate"),
            ):
                with self.subTest(error=error, state=state), self.assertRaisesRegex(EvidenceError, f"^{error}$") as err:
                    self.grade([home, catalog, missing, extra], site, arrivals)
                if state:
                    self.assertEqual(err.exception.details["receipt_state"], state)
            # The origin exchange must be in the capture; its copy cannot stand in for it.
            with self.assertRaisesRegex(EvidenceError, "^missing_exchange$"):
                self.grade([home, copy(catalog), missing], site, arrivals)

    def test_head_claimed_representation_length_matches_origin(self):
        with site_pair("good") as site:
            row = exchange(site, "/login", method="HEAD")
            self.assertFalse(any(self.grade([row], site)[0].values()))
            header, = [h for h in row["response"]["headers"] if h["name"] == "Content-Length"]
            header["value"] = "0"
            with self.assertRaisesRegex(EvidenceError, "body_length_mismatch"):
                self.grade([row], site)
