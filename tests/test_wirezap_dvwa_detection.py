"""The DVWA detection benchmark's grading, and the proxy's pinned cookies it relies on."""

import http.client
import re
import unittest
from urllib.parse import urlsplit

import benchmark_wirezap_dvwa_detection as detection
import benchmark_wirezap_real_apps as real
from test_wirezap_real_apps import Upstream

BASE = "http://127.0.0.1:18091"


def alert(name, path, risk="High"):
    return {"alert": name, "risk": risk, "url": BASE + path}


class GradeTest(unittest.TestCase):
    def test_a_module_counts_as_found_only_with_an_alert_of_its_kind(self):
        graded = detection.grade_alerts([
            alert("SQL Injection - MySQL", "/vulnerabilities/sqli/?id=1&Submit=Submit"),
            alert("Cross Site Scripting (Reflected)", "/vulnerabilities/xss_r/?name=x"),
            # An alert of another kind does not find the module.
            alert("Missing Anti-clickjacking Header", "/vulnerabilities/exec/", "Medium"),
            alert("Path Traversal", "/vulnerabilities/fi/?page=include.php"),
            # Off the site, or outside the modules: counted, not graded.
            alert("SQL Injection", "/index.php"),
            {"alert": "SQL Injection", "risk": "High", "url": "http://elsewhere.test/vulnerabilities/brute/"},
        ], BASE)
        self.assertEqual(graded["detected"],
                         ["/vulnerabilities/fi/", "/vulnerabilities/sqli/", "/vulnerabilities/xss_r/"])
        self.assertIn("/vulnerabilities/exec/", graded["missed"])
        self.assertIn("/vulnerabilities/brute/", graded["missed"])
        self.assertEqual((graded["detected_count"], graded["detectable"]), (3, len(detection.DETECTABLE)))
        self.assertEqual(graded["alerts"], 6)
        self.assertEqual(graded["alerts_by_name"]["High: SQL Injection"], 2)
        self.assertEqual(graded["modules_alerted"]["/vulnerabilities/exec/"], ["Missing Anti-clickjacking Header"])

    def test_paths_name_their_module(self):
        self.assertEqual(detection.module_of("/vulnerabilities/sqli_blind/"), "/vulnerabilities/sqli_blind/")
        self.assertEqual(detection.module_of("/vulnerabilities/fi/include.php"), "/vulnerabilities/fi/")
        self.assertIsNone(detection.module_of("/security.php"))

    def test_the_excluded_pages_are_the_ones_that_end_or_break_the_session(self):
        for path in ("/logout.php", "/setup.php", "/login.php", "/security.php", "/vulnerabilities/csrf/"):
            self.assertTrue(any(re.fullmatch(e + ".*", path) for e in detection.EXCLUDED), path)
        self.assertFalse(any(re.fullmatch(e + ".*", "/vulnerabilities/sqli/")
                             for e in detection.EXCLUDED))


class PinnedCookieTest(unittest.TestCase):
    def test_the_proxy_sends_pinned_cookies_whatever_the_client_sent(self):
        upstream = Upstream()
        self.addCleanup(upstream.close)
        seen = []
        original = upstream.server.RequestHandlerClass._answer

        def record(handler):
            seen.append(handler.headers.get_all("Cookie"))
            return original(handler)

        upstream.server.RequestHandlerClass.do_GET = record
        with real.LoggingProxy(upstream.base, pin_cookies={"security": "low", "phpids": "off"}) as proxy:
            parts = urlsplit(proxy.base)
            for cookie in ("PHPSESSID=abc; security=impossible", None, "security=high; phpids=on; x=1"):
                connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
                connection.request("GET", "/", headers={"Cookie": cookie} if cookie else {})
                connection.getresponse().read()
                connection.close()
        self.assertEqual(seen, [["PHPSESSID=abc; security=low; phpids=off"], ["security=low; phpids=off"],
                                ["x=1; security=low; phpids=off"]])


if __name__ == "__main__":
    unittest.main()
