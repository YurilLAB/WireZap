"""The Juice Shop detection benchmark's grading and its API endpoint count."""

import unittest

import benchmark_wirezap_juiceshop_detection as detection
import benchmark_wirezap_real_apps as real

BASE = "http://127.0.0.1:18093"


def alert(name, path, risk="High"):
    return {"alert": name, "risk": risk, "url": BASE + path}


class GradeTest(unittest.TestCase):
    def test_the_search_injection_counts_only_on_its_path(self):
        graded = detection.grade_alerts([
            alert("SQL Injection - SQLite", "/rest/products/search?q=%27"),
            alert("Cross-Domain Misconfiguration", "/api/Products/3", "Medium"),
            alert("Content Security Policy (CSP) Header Not Set", "/", "Medium"),
            # Off the site: counted, not graded.
            {"alert": "SQL Injection", "risk": "High", "url": "http://elsewhere.test/rest/products/search"},
        ], BASE)
        self.assertEqual(graded["detected"], ["sqli-product-search"])
        self.assertEqual(graded["missed"], [])
        self.assertEqual(graded["alerts"], 4)
        self.assertEqual(graded["api_paths_alerted"], ["/api/Products/{n}", "/rest/products/search"])

    def test_another_kind_of_alert_on_the_search_does_not_find_it(self):
        graded = detection.grade_alerts([alert("Information Disclosure", "/rest/products/search?q=a", "Low")],
                                        BASE)
        self.assertEqual(graded["detected"], [])
        self.assertEqual(graded["missed"], ["sqli-product-search"])
        self.assertEqual(graded["api_paths_alerted"], [])

    def test_api_endpoints_are_counted_once_with_numbers_generalised(self):
        rows = [("GET", "/rest/products/search", "q=", 200), ("GET", "/rest/products/search", "q=a", 200),
                ("GET", "/api/Products/1", "", 200), ("GET", "/api/Products/2", "", 200),
                ("GET", "/api/Users", "", 401), ("GET", "/ftp", "", 200), ("POST", "/api/Feedbacks", "", 201)]
        exchanges = [real.Exchange(i, 0.0, method, path, query, "", status)
                     for i, (method, path, query, status) in enumerate(rows)]
        self.assertEqual(detection.api_endpoints(exchanges),
                         ["GET /api/Products/{n}", "GET /rest/products/search", "POST /api/Feedbacks"])


if __name__ == "__main__":
    unittest.main()
