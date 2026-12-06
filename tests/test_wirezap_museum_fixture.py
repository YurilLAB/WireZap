"""Verify the museum inventory, its two origins, and actual links in the served HTML."""

import base64
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import re
import unittest
from urllib.parse import urljoin, urlsplit

from fixture_wirezap_museum import HELD_OUT, PUBLIC_ROUTES, ROUTES, museum_site
from fixture_wirezap_site_pair import RECEIPT_HEADER
from test_wirezap_site_pair import Structure


def request(site, origin, path, *, method="GET", headers=None):
    authority = urlsplit(site.origins[origin])
    # Even in named mode the socket only connects to the allocated loopback listener.
    with closing(HTTPConnection("127.0.0.1", authority.port, timeout=3)) as connection:
        connection.request(method, path, headers={"Host": authority.netloc, **(headers or {})})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()


def walk_anchors(site):
    pending, visited = [site.base + "/"], set()
    by_base = {base: origin for origin, base in site.origins.items()}
    while pending:
        url = pending.pop()
        if url in visited:
            continue
        visited.add(url)
        parsed = urlsplit(url)
        origin = by_base[f"{parsed.scheme}://{parsed.netloc}"]
        status, _, body = request(site, origin, parsed.path)
        if status != 200 or parsed.query or parsed.fragment:
            raise AssertionError(f"Unexpected link in public navigation: {origin} {parsed.path}")
        for tag, attrs in Structure(body).elements:
            if tag == "a":
                pending.append(urljoin(url, dict(attrs)["href"]))
    return {ROUTES[origin, event.path] for origin, event in site.arrivals()}


class MuseumFixtureTest(unittest.TestCase):
    def test_inventory_and_response_receipts_on_both_host_pairs(self):
        self.assertEqual((len(PUBLIC_ROUTES), HELD_OUT), (16, {"autumn-preview"}))
        self.assertEqual(len(set(ROUTES.values())), len(ROUTES))
        for named_hosts in (False, True):
            with self.subTest(named_hosts=named_hosts), museum_site(named_hosts=named_hosts) as site:
                hosts = tuple(urlsplit(base) for base in (site.base, site.collection_base))
                self.assertEqual(tuple(host.hostname for host in hosts),
                                 ("museum.localhost", "collections.museum.localhost") if named_hosts
                                 else ("127.0.0.1", "127.0.0.1"))
                self.assertNotEqual(hosts[0].port, hosts[1].port)
                receipts = {}
                for (origin, path), route in ROUTES.items():
                    status, headers, body = request(site, origin, path)
                    self.assertEqual((status, body), (200, site.expected_body(origin, path)))
                    self.assertEqual(len(body), int(headers["Content-Length"]))
                    self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
                    self.assertNotIn("Set-Cookie", headers)
                    self.assertIn(b'<html lang="en">', body)
                    self.assertEqual(len(re.findall(b"<h1>([^<]+)</h1>", body)), 1)
                    self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
                    scripts = re.findall(b'<script>(.*?)</script>', body, flags=re.S)
                    self.assertEqual(len(scripts), int(route in ("whats-on", "collection-stories")))
                    for script in scripts + re.findall(b'<style>(.*?)</style>', body, flags=re.S):
                        digest = base64.b64encode(sha256(script).digest()).decode()
                        self.assertIn(f"'sha256-{digest}'", headers["Content-Security-Policy"])
                    receipts[headers[RECEIPT_HEADER]] = (origin, path, sha256(body).hexdigest())
                self.assertEqual(len(receipts), len(ROUTES))
                self.assertEqual(receipts, {e.receipt: (origin, e.path, e.body_sha256)
                                            for origin, e in site.arrivals()})
                self.assertTrue(all(e.method == "GET" and e.status == 200 and e.destination is None
                                    for _, e in site.arrivals()))

    def test_removal_changes_which_documents_links_can_reach(self):
        for removed in (False, True):
            with self.subTest(removed=removed), museum_site(omit_object_link=removed) as site:
                # The trail inserts its first stop on activation. A plain anchor walk cannot see it.
                expected = PUBLIC_ROUTES - {"river-signals"}
                if removed:
                    expected -= {"tide-block"}
                self.assertEqual(walk_anchors(site), expected)
                # Confirm that both controls remain real pages after measuring the walk.
                for origin, path in (("museum", "/exhibitions/autumn-preview"), ("collection", "/objects/tide-block")):
                    self.assertEqual(request(site, origin, path)[::2], (200, site.expected_body(origin, path)))
                for origin, path in ROUTES:
                    body = site.expected_body(origin, path)
                    self.assertNotIn(b"exhibitions/autumn-preview", body)
                    if removed:
                        self.assertNotIn(b"objects/tide-block", body)

    def test_hosts_ports_methods_and_targets_are_exact(self):
        with museum_site(named_hosts=True) as site:
            main = urlsplit(site.base)
            other = urlsplit(site.collection_base)
            for host in (other.netloc, f"{other.hostname}:{main.port}", f"127.0.0.1:{main.port}",
                         f"{main.hostname}:{other.port}", f"{main.hostname}.invalid:{main.port}"):
                self.assertEqual(request(site, "museum", "/", headers={"Host": host})[0], 404)
            for path in ("/visit?edition=other", "//visit", "/objects/tide-block", "/unknown", site.collection_base + "/"):
                self.assertEqual(request(site, "museum", path)[0], 404)
            self.assertEqual(request(site, "collection", "/whats-on/")[0], 404)
            self.assertEqual(request(site, "museum", "/visit", method="POST")[0], 405)
            status, headers, body = request(site, "museum", "/visit", method="HEAD")
            self.assertEqual((status, body), (200, b""))
            self.assertEqual(int(headers["Content-Length"]), len(site.expected_body("museum", "/visit")))
            with self.assertRaises(ValueError):
                with museum_site(named_hosts="external.invalid"):
                    self.fail("The fixture accepted an arbitrary hostname")

    def test_fresh_site_starts_without_previous_arrivals(self):
        with museum_site() as first:
            self.assertEqual(request(first, "collection", "/")[0], 200)
        with museum_site() as next_site:
            self.assertEqual(next_site.arrivals(), ())


if __name__ == "__main__":
    unittest.main()
