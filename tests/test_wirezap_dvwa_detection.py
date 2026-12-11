"""The DVWA detection benchmark's grading, and the proxy's pinned cookies it relies on."""

import contextlib
import http.client
import io
import re
import unittest
from unittest import mock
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


class SignedOutTest(unittest.TestCase):
    def test_a_redirect_to_the_sign_in_page_is_a_signed_out_answer(self):
        from benchmark_wirezap_real_apps import Exchange
        def ex(path, status, location=""):
            return Exchange(1, 0.0, "GET", path, "", "", status, location)
        self.assertTrue(detection.signed_out(ex("/vulnerabilities/sqli_blind/", 302, "login.php")))
        self.assertTrue(detection.signed_out(ex("/vulnerabilities/brute/", 303, "http://h/login.php?x=1")))
        # A page, another redirect, or the sign-in and sign-out pages themselves are not.
        self.assertFalse(detection.signed_out(ex("/vulnerabilities/sqli_blind/", 200)))
        self.assertFalse(detection.signed_out(ex("/vulnerabilities/fi/", 302, "/vulnerabilities/fi/?page=x")))
        self.assertFalse(detection.signed_out(ex("/login.php", 302, "login.php")))
        self.assertFalse(detection.signed_out(ex("/logout.php", 302, "login.php")))


class ScanProgressTest(unittest.TestCase):
    PROGRESS = [BASE, {"HostProcess": [
        {"Plugin": ["Path Traversal", "6", "release", "Complete", "1203", "321", "1"]},
        {"Plugin": ["Remote OS Command Injection (Time Based)", "90037", "release", "57%", "800000", "90", "0"]},
        {"Plugin": ["User Agent Fuzzer", "10104", "beta", "Pending", "0", "0", "0"]},
        {"Plugin": ["Hidden File Finder", "40035", "beta", "Skipped, exceeded max scan time", "", "", ""]},
        {"Plugin": ["too short"]}, "not a rule"]}]

    def test_every_rule_is_recorded_with_its_status_time_requests_and_alerts(self):
        rules = detection.scan_rules(self.PROGRESS)
        self.assertEqual(rules[0], ["6", "Path Traversal", "Complete", 1203, 321, 1])
        self.assertEqual(rules[3], ["40035", "Hidden File Finder", "Skipped, exceeded max scan time", None, None,
                                    None])
        self.assertEqual(len(rules), 4)

    def test_a_rule_counts_as_unfinished_unless_complete(self):
        self.assertEqual(detection.unfinished(detection.scan_rules(self.PROGRESS)), ["90037", "10104", "40035"])

    def test_an_unexpected_answer_gives_no_rules(self):
        for answer in (None, "x", {"scanProgress": []}, [BASE, {"HostProcess": "x"}]):
            with self.subTest(answer=answer):
                self.assertEqual(detection.scan_rules(answer), [])


class ArgumentTest(unittest.TestCase):
    def test_authorising_observed_requests_is_for_the_adaptive_spider_only(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()) as err:
            detection.main(["/nonexistent", "--upstream", "http://127.0.0.1:1", "--engine", "spider",
                            "--authorise", "CHANGE"])
        self.assertIn("--authorise applies to the Adaptive Spider only", err.getvalue())


    def test_config_options_reach_the_measurement(self):
        seen = {}

        def fake_measure(*args, **kwargs):
            seen.update(kwargs)
            return {"status": "measured"}

        with mock.patch.object(detection, "measure", fake_measure), contextlib.redirect_stdout(io.StringIO()):
            code = detection.main(["/nonexistent", "--upstream", "http://127.0.0.1:1", "--engine", "spider",
                                   "--config", "wirezap.ascan.stateDestroyingLast=false",
                                   "--config", "scanner.pluginHeader=true"])
        self.assertEqual(code, 0)
        self.assertEqual(seen["extra_config"], ["wirezap.ascan.stateDestroyingLast=false",
                                                "scanner.pluginHeader=true"])

    def test_a_config_option_must_be_key_and_value(self):
        for bad in ("novalue", "=x", " =x", "a b=c"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                detection.main(["/nonexistent", "--upstream", "http://127.0.0.1:1", "--config", bad])
            self.assertIn("not KEY=VALUE", err.getvalue())
        self.assertEqual(detection.config_option("k=v=w"), "k=v=w")
        self.assertEqual(detection.config_option("k="), "k=")


class ScanIdTest(unittest.TestCase):
    def test_the_proxy_records_the_rule_that_sent_each_request(self):
        upstream = Upstream()
        self.addCleanup(upstream.close)
        with real.LoggingProxy(upstream.base) as proxy:
            parts = urlsplit(proxy.base)
            for headers in ({"X-ZAP-Scan-ID": "40018"}, {}):
                connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
                connection.request("GET", "/", headers=headers)
                connection.getresponse().read()
                connection.close()
            self.assertEqual([e.scan_id for e in proxy.log()], ["40018", ""])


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
