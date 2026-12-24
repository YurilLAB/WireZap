"""The detection fixture serves its seeded issues and safe twins, and the grader counts them."""

from concurrent.futures import ThreadPoolExecutor
import http.client
import unittest
from urllib.parse import quote, urlsplit

from benchmark_wirezap_detection import alert_instances, observed_issues, options, plan, reused_copies, score
from fixture_wirezap_detection import EXPECTED, PAGES, detection_site


def fetch(site, target, method="GET"):
    address = urlsplit(site.base)
    connection = http.client.HTTPConnection(address.hostname, address.port, timeout=5)
    try:
        connection.request(method, target)
        response = connection.getresponse()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read().decode()
    finally:
        connection.close()


class DetectionFixtureTest(unittest.TestCase):
    def test_only_seeded_pages_lack_security_headers_or_leak_versions(self):
        with detection_site() as site:
            for page in PAGES + ("/missing",):
                status, fields, _ = fetch(site, page)
                with self.subTest(page=page):
                    secured = page != "/legacy"
                    self.assertEqual("x-content-type-options" in fields, secured)
                    self.assertEqual("content-security-policy" in fields, secured)
                    self.assertEqual("x-frame-options" in fields, secured)
                    self.assertEqual(fields["server"], "Apache/2.4.29 (Ubuntu)" if page == "/server-info" else "clinic")
                    self.assertEqual("x-powered-by" in fields, page == "/server-info")
                    self.assertEqual(status, 404 if page == "/missing" else 200)

    def test_cookies_forms_and_disclosures(self):
        with detection_site() as site:
            _, login, body = fetch(site, "/login")
            self.assertEqual(login["set-cookie"], "patient=1; Path=/")
            self.assertNotIn("csrf", body)
            _, safe, body = fetch(site, "/login-safe")
            self.assertIn("HttpOnly", safe["set-cookie"])
            self.assertIn("SameSite=Lax", safe["set-cookie"])
            self.assertIn('name="csrf_token"', body)
            self.assertIn("10.0.0.5", fetch(site, "/contact")[2])
            self.assertNotRegex(fetch(site, "/press")[2], r"\b10\.\d+\.\d+\.\d+\b")

    def test_injections_work_only_on_the_vulnerable_endpoints(self):
        script = quote("<script>alert(1)</script>")
        with detection_site() as site:
            self.assertIn("<script>alert(1)</script>", fetch(site, "/search?q=" + script)[2])
            self.assertNotIn("<script>", fetch(site, "/search-safe?q=" + script)[2])
            self.assertIn("Hand washing", fetch(site, "/item?id=" + quote("3-1"))[2])
            self.assertNotIn("Hand washing", fetch(site, "/item-safe?id=" + quote("3-1"))[2])
            self.assertEqual(fetch(site, "/item?id=" + quote("1'"))[0], 500)
            self.assertEqual(fetch(site, "/item-safe?id=" + quote("1'"))[0], 200)
            for traversal in ("../../../../etc/passwd", "/etc/passwd", "..\\..\\..\\etc\\passwd"):
                with self.subTest(traversal=traversal):
                    self.assertIn("root:x:0:0", fetch(site, "/file?name=" + quote(traversal))[2])
                    self.assertNotIn("root:x:0:0", fetch(site, "/file-safe?name=" + quote(traversal))[2])
            # The file page joins a path; it runs no command, so injected commands find nothing.
            for payload in (";cat /etc/passwd", "leaflet.txt|cat /etc/passwd", "etc/passwd", "a/../etc/passwd"):
                with self.subTest(payload=payload):
                    self.assertNotIn("root:x:0:0", fetch(site, "/file?name=" + quote(payload))[2])
            self.assertIn("Wash your hands", fetch(site, "/file?name=" + quote("./leaflet.txt"))[2])
            for payload in (";cat /etc/passwd", "|cat /etc/passwd", "$(cat /etc/passwd)", "`cat /etc/passwd`"):
                with self.subTest(payload=payload):
                    self.assertIn("root:x:0:0", fetch(site, "/ping?host=" + quote("a" + payload))[2])
                    self.assertNotIn("root:x:0:0", fetch(site, "/ping-safe?host=" + quote("a" + payload))[2])
            self.assertIn(".innerHTML", fetch(site, "/app")[2])
            self.assertIn(".textContent", fetch(site, "/app-safe")[2])
            self.assertEqual(fetch(site, "/", "POST")[0], 303)
            self.assertEqual([a.method for a in site.arrivals()][-1], "POST")

    def test_answers_database_pages_from_many_threads_at_once(self):
        # A scanner sends requests in parallel; one shared sqlite3 connection must not run two at once.
        with detection_site() as site, ThreadPoolExecutor(8) as pool:
            targets = [f"/item?id={n % 4}" if n % 2 else f"/item-safe?id={n % 4}" for n in range(1000)]
            statuses = list(pool.map(lambda target: fetch(site, target)[0], targets))
        self.assertEqual(statuses, [200] * 1000)

    def test_every_seeded_page_is_linked_from_home(self):
        with detection_site() as site:
            home = fetch(site, "/")[2]
            for _, path, _ in EXPECTED:
                with self.subTest(path=path):
                    self.assertIn(f'href="{path}', home)


class DetectionGraderTest(unittest.TestCase):
    BASE = "http://127.0.0.1:8080"

    def report(self, *alerts):
        return {"site": [{"alerts": [{"pluginid": str(rule), "instances": [
            {"uri": uri, "param": param} for uri, param in instances]} for rule, instances in alerts]}]}

    def test_scores_hits_false_positives_and_misses_per_category(self):
        found, unscored = observed_issues(self.report(
            (10021, [(self.BASE + "/legacy", ""), (self.BASE + "/about", "")]),
            (40012, [(self.BASE + "/search?q=%3Cscript%3E", "q"), (self.BASE + "/search-safe?q=x", "q")]),
            (40018, [(self.BASE + "/item?id=1", "other")]),
            (220001, [(self.BASE + "/app", "")]),
            (10096, [(self.BASE + "/", "")]),
            (10021, [("http://elsewhere.example/legacy", "")]),
            ("not-a-number", [(self.BASE + "/", "")]),
        ), self.BASE)
        self.assertEqual(unscored, {10096, 10021})
        result = score(found)
        passive, active, ptk = result["passive"], result["active"], result["ptk"]
        self.assertEqual((passive["true_positives"], passive["false_positives"], passive["missed"]), (1, 1, 8))
        self.assertEqual(passive["false_positive_keys"], ["10021 /about"])
        self.assertEqual((active["true_positives"], active["false_positives"], active["missed"]), (1, 2, 3))
        self.assertEqual(active["false_positive_keys"], ["40012 /search-safe q", "40018 /item other"])
        self.assertEqual((active["precision"], active["recall"]), (0.333, 0.25))
        self.assertEqual((ptk["true_positives"], ptk["recall"], ptk["missed_keys"]), (1, 0.5, ["ptk /contact"]))

    def test_counts_every_rule_s_instances_and_the_reused_exchanges(self):
        report = self.report((10021, [(self.BASE + "/legacy", ""), (self.BASE + "/about", "")]),
                             (220000, [(self.BASE + "/app", "")]), (2, []), (10021, [(self.BASE + "/x", "")]))
        self.assertEqual(alert_instances(report), {"2": 0, "10021": 3, "220000": 1})
        self.assertEqual(alert_instances({}), {})

        def exchange(*fields):
            return {"response": {"status": 200, "headers": [{"name": n, "value": v} for n, v in fields]}}

        har = {"log": {"entries": [
            exchange(("Age", "3"), ("Cache-Status", "WireZap; hit; ttl=10")),
            exchange(("Cache-Status", "ExampleCDN; hit")),
            exchange(),
        ]}}
        self.assertEqual(reused_copies(har), 1)

    def test_gives_ptk_s_active_rule_the_browser_the_spiders_use(self):
        self.assertEqual(options("off", True), ("wirezap.crawl.reuse.maxAge=0", "ptk.activescan.browserId=chrome-headless"))
        self.assertEqual(options("default", False), ("ptk.activescan.browserId=firefox-headless",))
        moved = "ptk.engine.SAST.runLocation=ACTIVE_SCAN_RULE"
        self.assertEqual(options("uncacheable", True, [moved])[-1], moved)

    def test_an_empty_report_has_no_precision_and_misses_everything(self):
        result = score(set())
        self.assertIsNone(result["active"]["precision"])
        self.assertEqual(result["active"]["recall"], 0.0)
        self.assertEqual(result["passive"]["missed"], 9)

    def test_plan_scans_only_the_scored_active_rules_and_ptk(self):
        with detection_site() as site:
            from pathlib import Path
            jobs = plan(site, Path("/tmp/alerts.json"), chrome=True)["jobs"]
            self.assertEqual([job["type"] for job in jobs], ["spider", "spiderClient", "passiveScan-wait",
                                                             "activeScan", "passiveScan-wait", "export", "report"])
            self.assertEqual(jobs[5]["parameters"]["fileName"], str(Path("/tmp/session.har")))
            policy = jobs[3]["policyDefinition"]
            self.assertEqual(policy["defaultThreshold"], "off")
            # PTK's own rule runs its browser engines, as the packaged full scan does.
            self.assertEqual(sorted(rule["id"] for rule in policy["rules"]), [6, 40012, 40018, 90020, 230000])
            self.assertEqual(jobs[-1]["parameters"]["template"], "traditional-json")
            only = plan(site, Path("/tmp/alerts.json"), chrome=True, client=False)["jobs"]
            self.assertEqual(only[0]["type"], "spider")
            self.assertNotIn("spiderClient", [job["type"] for job in only])
            rules = next(job for job in only if job["type"] == "activeScan")["policyDefinition"]["rules"]
            self.assertEqual(sorted(rule["id"] for rule in rules), [6, 40012, 40018, 90020])


if __name__ == "__main__":
    unittest.main()
