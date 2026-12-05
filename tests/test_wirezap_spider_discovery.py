import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from live_wirezap_spider_discovery import PAGES, compare_export, discovery_counts


class DiscoveryCountsTest(unittest.TestCase):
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
