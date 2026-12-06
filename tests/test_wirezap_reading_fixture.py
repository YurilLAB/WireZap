"""Check the clean handoff corpus and the controls exposed after each possible handoff."""

import base64
from hashlib import sha256
from itertools import combinations
import unittest
from urllib.parse import urljoin

from fixture_wirezap_reading import LEAF_IDS, reading_body, reading_index, reading_site
from fixture_wirezap_site_pair import MARKERS, RECEIPT_HEADER
from test_wirezap_site_pair import Structure, request


PATHS = {"guide": "/guide", "archive": "/guide/topics/archive", "release-notes": "/extras/release-notes"}


class ReadingFixtureTest(unittest.TestCase):
    def test_all_eight_indexes_and_immutable_terminal_pages(self):
        self.assertEqual(LEAF_IDS, set(PATHS))
        receipt_ids = set()
        for size in range(len(PATHS) + 1):
            for ids in combinations(PATHS, size):
                completed = frozenset(ids)
                with self.subTest(completed=completed), reading_site(completed) as site:
                    self.assertEqual(site.server_address[0], "127.0.0.1")
                    status, headers, body = request(site, "/")
                    self.assertIsInstance(site.completed, frozenset)
                    self.assertEqual(site.completed, completed)
                    self.assertEqual(site.index, reading_index(completed))
                    self.assertEqual(body, reading_index(completed))
                    self.assertEqual((status, headers.get("Set-Cookie")), (200, None))
                    self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
                    self.assertIn(b"<title>Reading room</title>", body)
                    self.assertIn(b'<nav aria-label="Reading list">', body)
                    structure = Structure(body)
                    tags = [(tag, dict(attrs)) for tag, attrs in structure.elements]
                    anchors = [urljoin("/", attrs["href"]) for tag, attrs in tags if tag == "a"]
                    self.assertCountEqual(anchors, [PATHS[k] for k in ("archive", "guide") if k not in completed])

                    # Raw source must remove the disabled control, including its script and literal path hints.
                    for leaf, hints in (("guide", (b'"/guide"', b"Field guide")),
                                        ("archive", (b"topics/archive", b"Earlier editions")),
                                        ("release-notes", (b"release-notes", b"extras", b"Release notes"))):
                        for hint in hints:
                            self.assertEqual(hint in body, leaf not in completed)
                    self.assertEqual([attrs for tag, attrs in tags if tag == "details"],
                                     [] if "archive" in completed else [{}])
                    if "archive" not in completed:
                        self.assertRegex(body, b'<details><summary>[^<]+</summary><a href="guide/topics/archive">')
                    self.assertEqual(sum(tag == "button" for tag, _ in tags), int("release-notes" not in completed))
                    scripts = structure.inline_sources["script"]
                    if "release-notes" in completed:
                        self.assertEqual(scripts, [])
                        self.assertNotIn("script-src", headers["Content-Security-Policy"])
                    else:
                        script, = scripts
                        digest = base64.b64encode(sha256(script).digest()).decode()
                        self.assertIn(f"script-src 'sha256-{digest}'", headers["Content-Security-Policy"])
                        self.assertNotIn("unsafe-inline", headers["Content-Security-Policy"])
                    for leaf, path in PATHS.items():
                        status, leaf_headers, body = request(site, path)
                        self.assertEqual((status, body), (200, reading_body(leaf)))
                        self.assertTrue(all(marker not in body for marker in MARKERS.values()))
                        self.assertFalse({tag for tag, _ in Structure(body).elements} & {"a", "script", "form", "button"})
                        self.assertNotIn("script-src", leaf_headers["Content-Security-Policy"])
                        self.assertEqual(leaf_headers.get("Set-Cookie"), None)
                        event = site.arrivals()[-1]
                        self.assertEqual((event.authenticated, event.body_sha256, event.receipt),
                                         (False, sha256(body).hexdigest(), leaf_headers[RECEIPT_HEADER]))
                    receipts = [row.receipt for row in site.arrivals()]
                    self.assertEqual(len(set(receipts)), 4)
                    self.assertTrue(receipt_ids.isdisjoint(receipts))
                    receipt_ids.update(receipts)
                    self.assertEqual(receipts[0], headers[RECEIPT_HEADER])

    def test_fixed_inputs_and_closed_access_boundaries(self):
        for bad in ({"unknown"}, {"home"}, {"/guide"}, "guide", {"guide": True}, None):
            for api in (reading_site, reading_index):
                with self.subTest(bad=bad, api=api.__name__), self.assertRaises(ValueError):
                    api(bad)
        for bad in ("home", "/guide", None):
            with self.assertRaises(ValueError):
                reading_body(bad)
        completed = {"archive"}
        handle = reading_site(completed)
        completed.clear()
        with handle as site:
            self.assertEqual(site.completed, frozenset({"archive"}))
            self.assertNotIn(b"topics/archive", request(site, "/")[2])
            for method in ("GET", "HEAD", "POST"):
                for path in ("/login", "/dashboard", "/api/profile", "/api/catalog", "/private/unlinked",
                             "/guide/topics", "//guide", "/guide?private-example", "/unknown"):
                    status, headers, body = request(site, path, method=method, headers={"Cookie": "private-example"})
                    self.assertEqual((status, body), (404, b""))
                    self.assertNotIn("Set-Cookie", headers)
                    self.assertNotIn("Location", headers)
            self.assertTrue(all(not event.authenticated for event in site.arrivals()))
            self.assertNotIn("private-example", repr(site.arrivals()))
            self.assertEqual(request(site, "/", method="POST")[0], 405)
            self.assertEqual(request(site, "/guide", method="HEAD")[2], b"")
            self.assertEqual(request(site, "/guide", headers={"Host": "wrong.invalid"})[0], 404)
        self.assertEqual(site.socket.fileno(), -1)

    def test_empty_handoff_has_the_same_initial_representation(self):
        with reading_site() as baseline, reading_site(set()) as guided:
            first = request(baseline, "/")
            second = request(guided, "/")
            self.assertEqual(first[2], second[2])
            self.assertEqual(first[1]["Content-Security-Policy"], second[1]["Content-Security-Policy"])
            self.assertNotEqual(first[1][RECEIPT_HEADER], second[1][RECEIPT_HEADER])
