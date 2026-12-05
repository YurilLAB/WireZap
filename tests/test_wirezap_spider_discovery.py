from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from live_wirezap_spider_discovery import PAGES, Site, compare_export, discovery_counts


class DiscoveryCountsTest(unittest.TestCase):
    def record(self, target, *, headers=(), host="127.0.0.1:8000"):
        # Feed an actual HTTP/1.1 request through the fixture's request parser.
        request = Mock()
        lines = [f"GET {target} HTTP/1.1", f"Host: {host}", *headers, "", ""]
        request.makefile.return_value = BytesIO("\r\n".join(lines).encode("ascii"))
        site = SimpleNamespace(visits=[], server_port=8000)
        Site(request, ("127.0.0.1", 12345), site)
        return site.visits

    def test_only_exact_fixture_urls_credit_the_declared_page(self):
        for target, host, expected in (
            ("/chapter", "127.0.0.1:8000", ["/chapter"]),
            ("/chapter", "127.0.0.1:8000 \t", ["/chapter"]),
            ("http://127.0.0.1:8000/chapter", "127.0.0.1:8000", ["/chapter"]),
            ("/chapter?draft=1", "127.0.0.1:8000", []),
            ("/chapter?", "127.0.0.1:8000", []),
            ("//chapter", "127.0.0.1:8000", []),
            ("/chapter", "localhost:8000", []),
            ("http://localhost:8000/chapter", "127.0.0.1:8000", []),
        ):
            with self.subTest(target=target, host=host):
                visits = self.record(target, host=host)
                self.assertEqual(discovery_counts("spider", visits)["reached"], expected)

    def test_server_grades_document_metadata_independently(self):
        destination = "Sec-Fetch-Dest: document"
        for headers, expected in (
            ([destination], ["/chapter"]),
            ([destination, "Sec-Fetch-Mode: navigate"], ["/chapter"]),
            ([destination, "Sec-Purpose: prefetch;prerender"], []),
            ([destination, "Purpose: prefetch"], []),
            ([destination, destination], []),
            ([destination, "sec-fetch-dest: iframe"], []),
            ([destination, "Sec-Fetch-Mode: cors"], []),
            ([destination, "Sec-Fetch-Mode: navigate", "Sec-Fetch-Mode: navigate"], []),
        ):
            with self.subTest(headers=headers):
                visits = self.record("/chapter", headers=headers)
                self.assertEqual(discovery_counts("spiderClient", visits)["reached"], expected)
                self.assertEqual(discovery_counts("spider", visits)["reached"], ["/chapter"])

    def test_background_only_and_auxiliary_requests_cannot_credit_a_browser_page(self):
        visits = [
            ("/", "document"), ("/", "empty"), ("/chapter", "empty"), ("/appendix", None),
            ("/rendered-page", "iframe"), ("/button-page", "document"), ("/button-page", "document"),
            ("/missing", "document"), ("/favicon.ico", "image"),
        ]
        browser = discovery_counts("spiderClient", visits)
        self.assertEqual(browser["reached"], ["/", "/button-page"])
        self.assertEqual(browser["document_requests"], {"/": 1, "/button-page": 2, "/missing": 1})
        self.assertEqual(sum(browser["requests"].values()), len(visits))

    def test_http_spider_counts_distinct_inventory_gets_without_browser_metadata(self):
        result = discovery_counts("spider", [("/", None), ("/", None), ("/appendix", None), ("/robots.txt", None)])
        self.assertEqual(result["reached"], ["/", "/appendix"])
        self.assertEqual(result["requests"], {"/": 2, "/appendix": 1, "/robots.txt": 1})
        self.assertNotIn("document_requests", result)

    def test_export_compares_exact_fixture_pages_with_independent_server_records(self):
        base = "http://fixture.invalid"
        visits = [("/chapter", "document"), ("/button-page", "empty")]
        entries = [
            {"request": {"method": "GET", "url": base + route,
                         "headers": [{"name": "Sec-Fetch-Dest", "value": destination}]},
             "response": {"status": 200, "content": {"text": PAGES[route]}}}
            for route, destination in visits
        ]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.har"
            self.assertEqual(compare_export(path, base, visits), {"status": "missing"})
            path.write_bytes(b'{"truncated"')
            self.assertEqual(compare_export(path, base, visits), {"status": "invalid"})
            path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
            self.assertEqual(compare_export(path, base, visits), {
                "status": "matched", "http_pages": ["/button-page", "/chapter"], "document_pages": ["/chapter"],
            })
            # Identical totals but a different document cannot satisfy the check.
            swapped = [("/chapter", "empty"), ("/button-page", "document")]
            self.assertEqual(compare_export(path, base, swapped)["status"], "mismatch")
            entries[0]["response"]["content"]["text"] = "Wrong page"
            path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
            self.assertEqual(compare_export(path, base, visits), {
                "status": "mismatch", "http_pages": ["/button-page"], "document_pages": [],
            })
