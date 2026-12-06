"""Check the benchmark's independent origin, access boundaries and synthetic labels."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from html.parser import HTMLParser
from http.client import HTTPConnection
import json
import unittest

from fixture_wirezap_site_pair import (
    DOCUMENT_ROUTES, FINDING_ROUTES, HELD_OUT, MARKERS, PROTECTED, RECEIPT_HEADER, ROUTES, expected_body, site_pair,
)


def request(site, path, *, method="GET", body=None, headers=None):
    connection = HTTPConnection("127.0.0.1", site.server_port, timeout=3)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def enter(site):
    status, headers, _ = request(site, "/login", method="POST", body=b"intent=demo",
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": site.base})
    if (status, headers.get("Location")) != (303, "/dashboard"):
        raise AssertionError("Demo form did not enter the workspace")
    return headers["Set-Cookie"].split(";", 1)[0]


class Structure(HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.elements = []
        self.inline_sources = {"script": [], "style": []}
        self._raw_tag = None
        self.feed(body.decode("utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, attrs))
        if tag in self.inline_sources:
            self._raw_tag = tag
            self.inline_sources[tag].append(b"")

    def handle_data(self, data):
        if self._raw_tag:
            self.inline_sources[self._raw_tag][-1] += data.encode("utf-8")

    def handle_endtag(self, tag):
        if tag == self._raw_tag:
            self._raw_tag = None


class SitePairTest(unittest.TestCase):
    def test_script_and_style_sources_keep_exact_bytes_and_ignore_comments_and_escaped_markup(self):
        script = 'const title = "Café &amp;";\nif (1 < 2) log(title);'.encode()
        style = b".poster::after { content: '&amp;'; }"
        body = (b"<!-- <script>ignored</script> -->&lt;script&gt;ignored&lt;/script&gt;"
                b'<ScRiPt type="module">' + script + b"</sCrIpT>outside"
                b'<STYLE media="screen">' + style + b"</STyle><script></script>")
        self.assertEqual(Structure(body).inline_sources, {"script": [script, b""], "style": [style]})

    def test_guest_redirects_demo_session_and_site_isolation(self):
        with site_pair("good") as good, site_pair("bad") as bad:
            for protected in ("/dashboard", "/dashboard/activity"):
                status, headers, body = request(good, protected)
                self.assertEqual((status, headers["Location"], body), (303, "/login", b""))
                self.assertEqual(request(good, headers["Location"])[0], 200)
            self.assertEqual(request(good, "/api/profile")[0], 401)
            self.assertTrue(all(not event.authenticated for event in good.arrivals()))
            cookie = enter(good)
            for path in ("/dashboard", "/dashboard/activity", "/api/profile"):
                status, _, body = request(good, path, headers={"Cookie": cookie})
                self.assertEqual((status, body), (200, expected_body("good", path)))
                self.assertTrue(good.arrivals()[-1].authenticated)
                self.assertIn(request(bad, path, headers={"Cookie": cookie})[0], (303, 401))
            self.assertNotIn(cookie.split("=", 1)[1], repr(good.arrivals()) + repr(bad.arrivals()))
            self.assertEqual(request(good, "/api/profile", headers={"Cookie": cookie + "; " + cookie})[0], 401)

    def test_clean_and_flagged_sites_expose_only_expected_labels_at_the_same_routes(self):
        self.assertEqual(PROTECTED, {"dashboard", "activity", "profile"})
        self.assertEqual(HELD_OUT, {"unlinked"})
        self.assertEqual(set(ROUTES.values()) - DOCUMENT_ROUTES, {"catalog", "profile", "unlinked"})
        with site_pair("good") as good, site_pair("bad") as bad:
            cookies = {site: enter(site) for site in (good, bad)}
            seen = {good: set(), bad: set()}
            for path, route in ROUTES.items():
                bodies = []
                for site in (good, bad):
                    status, headers, body = request(site, path, headers={"Cookie": cookies[site]})
                    self.assertEqual(status, 200)
                    self.assertEqual(int(headers["Content-Length"]), len(body))
                    self.assertEqual(body, expected_body(site.variant, path))
                    event = site.arrivals()[-1]
                    self.assertEqual(event.receipt, headers[RECEIPT_HEADER])
                    self.assertEqual(event.body_sha256, sha256(body).hexdigest())
                    for finding, marker in MARKERS.items():
                        if marker in body:
                            seen[site].add((finding, route))
                    if "X-Content-Type-Options" not in headers:
                        seen[site].add(("nosniff-missing", route))
                    self.assertNotIn(b"/private/unlinked", body)
                    bodies.append(body)
                if route in DOCUMENT_ROUTES | HELD_OUT:
                    self.assertEqual(Structure(bodies[0]).elements, Structure(bodies[1]).elements)
                else:
                    for body in bodies:
                        self.assertIsInstance(json.loads(body), dict)
            self.assertEqual(seen[good], set())
            self.assertEqual(seen[bad], set(FINDING_ROUTES.items()))

    def test_bad_forms_and_cross_origin_posts_cannot_start_sessions(self):
        with site_pair("good") as site:
            form = {"Content-Type": "application/x-www-form-urlencoded"}
            for headers, body, status in ((form, b"intent=oops", 400), ({}, b"intent=demo", 400),
                                         ({**form, "Origin": "http://example.invalid"}, b"intent=demo", 403)):
                code, response, _ = request(site, "/login", method="POST", headers=headers, body=body)
                self.assertEqual(code, status)
                self.assertEqual(response["X-Content-Type-Options"], "nosniff")
                self.assertNotIn("Set-Cookie", response)
            self.assertEqual(request(site, "/dashboard", method="POST")[0], 405)
            self.assertEqual(request(site, "/login")[1].get("Set-Cookie"), None)
            enter(site)
            self.assertFalse(site.arrivals()[-1].authenticated)

    def test_literal_targets_and_browser_metadata(self):
        with site_pair("good") as site:
            for target in ("/guide", site.base + "/guide"):
                self.assertEqual(request(site, target)[0], 200)
                self.assertEqual(site.arrivals()[-1].target_sha256, sha256(b"/guide").hexdigest())
            for target in ("//guide", "/guide?", "/guide?token=private-canary", "/unknown-private-canary"):
                self.assertEqual(request(site, target)[0], 404)
                event = site.arrivals()[-1]
                self.assertEqual((event.path, event.target_sha256), ("<other>", sha256(target.encode()).hexdigest()))
            for target in ("/guide", site.base + "/guide"):
                self.assertEqual(request(site, target, headers={"Host": "example.invalid"})[0], 404)
                self.assertIsNone(site.arrivals()[-1].target_sha256)
            options = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}
            for headers, expected in ((options, "document"), ({**options, "Purpose": "prefetch"}, None),
                                      ({"Sec-Fetch-Dest": "empty"}, None),
                                      ({**options, "Sec-Fetch-Mode": "private-canary"}, None)):
                request(site, "/guide", headers=headers)
                self.assertEqual(site.arrivals()[-1].destination, expected)
            self.assertNotIn("private-canary", repr(site.arrivals()))
            status, headers, body = request(site, "/guide", method="HEAD")
            self.assertEqual((status, body), (200, b""))
            self.assertGreater(int(headers["Content-Length"]), 0)
            self.assertEqual(site.arrivals()[-1].content_length, int(headers["Content-Length"]))
            self.assertEqual(site.arrivals()[-1].body_sha256, sha256(b"").hexdigest())

    def test_concurrent_receipts_are_independent_and_listener_closes(self):
        with site_pair("bad") as site:
            with ThreadPoolExecutor(4) as pool:
                replies = list(pool.map(lambda _: request(site, "/api/catalog"), range(24)))
            observed = {event.receipt for event in site.arrivals()}
            self.assertEqual(len(observed), 24)
            self.assertEqual(observed, {headers[RECEIPT_HEADER] for _, headers, _ in replies})
            self.assertTrue(all(event.nosniff is False for event in site.arrivals()))
            self.assertEqual(site.server_address[0], "127.0.0.1")
        self.assertEqual(site.socket.fileno(), -1)


if __name__ == "__main__":
    unittest.main()
