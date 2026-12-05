import unittest

from live_wirezap_spider_discovery import discovery_counts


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
