"""Tests of the application benchmark: its cases, their labels, the site and the scoring."""

from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from urllib.parse import quote, urlencode

import benchmark_wirezap_appbench as bench
import check_wirezap_appbench_gate as gate
import fixture_wirezap_appbench as app
import summarize_wirezap_appbench as report
from fixture_wirezap_appbench_cases import CLASSES, VARIANTS, alert_class
from fixture_wirezap_appbench_kit import (
    Client, LdapError, XPathError, expand_xml, ldap_escape, ldap_match, mongo_match, where_matches, xpath_literal,
    xpath_select,
)
from fixture_wirezap_appbench import Arrival

ROOT = os.path.dirname(os.path.abspath(__file__))


class CatalogTest(unittest.TestCase):
    def setUp(self):
        self.catalog = app.catalog()

    def test_the_same_seed_makes_the_same_site_and_another_seed_another(self):
        again = app.catalog()
        self.assertEqual(self.catalog.cases, again.cases)
        other = app.catalog(7)
        self.assertEqual(len(other.cases), len(self.catalog.cases))
        self.assertNotEqual({c.path for c in other.cases}, {c.path for c in self.catalog.cases})

    def test_every_class_has_as_many_fixes_as_bugs(self):
        kinds = defaultdict(Counter)
        for case in self.catalog.cases:
            kinds[case.cls][case.kind] += 1
        self.assertEqual(set(kinds), set(CLASSES))
        for cls, counts in kinds.items():
            with self.subTest(cls=cls):
                self.assertGreater(counts["vulnerable"], 0)
                self.assertEqual(counts["vulnerable"], counts["twin"])

    def test_a_fix_is_found_the_way_its_bug_is(self):
        cases = self.catalog.cases
        for case, twin in zip(cases, cases[1:]):
            if case.kind == "vulnerable" and twin.kind == "twin" and case.variant == twin.variant:
                variant = self.catalog.variants[case.id]
                if not variant.twin_shape:
                    self.assertEqual((case.mechanism, case.shape, case.method), (twin.mechanism, twin.shape,
                                                                                  twin.method), case.id)

    def test_every_variant_is_in_the_site(self):
        self.assertEqual({(v.cls, v.name) for v in VARIANTS}, {(c.cls, c.variant) for c in self.catalog.cases})

    def test_the_site_is_large(self):
        counts = Counter(case.kind for case in self.catalog.cases)
        self.assertGreaterEqual(counts["vulnerable"], 250)
        self.assertGreaterEqual(counts["decoy"], 50)
        self.assertGreaterEqual(len(CLASSES), 40)
        bigger = app.catalog(copies=3)
        self.assertGreater(len(bigger.cases), len(self.catalog.cases) + 150)

    def test_nothing_in_a_request_says_what_a_case_is(self):
        # A parameter may name its feature (a redirect target, a file path), as real ones do; nothing names a label
        # or a class.
        words = {"vuln", "vulnerable", "safe", "unsafe", "fixed", "fix", "twin", "decoy", "bug", "exploit", "inject",
                 "injection", "attack", "payload", "xss", "sqli", "nosqli", "csrf", "ssrf", "xxe", "lfi", "rce",
                 "traversal", "oracle", "insecure", "weak", "poison", "pollution", "bypass", "leak"}
        for case in self.catalog.cases:
            text = " ".join([case.path] + [f"{name} {value}" for name, value in case.fields]).lower()
            tokens = set(re.split(r"[^a-z]+", text))
            with self.subTest(case=case.id):
                self.assertFalse(tokens & words, (case.path, case.fields))

    def test_paths_are_unique_and_every_mechanism_holds_bugs_and_fixes(self):
        paths = [case.path for case in self.catalog.cases if case.mechanism != "probe"]
        self.assertEqual(len(paths), len(set(paths)))
        by_mechanism = defaultdict(Counter)
        for case in self.catalog.cases:
            by_mechanism[case.mechanism][case.kind] += 1
        self.assertEqual(set(by_mechanism), set(app.MECHANISM_NOTES))
        for mechanism, counts in by_mechanism.items():
            with self.subTest(mechanism=mechanism):
                self.assertGreaterEqual(counts["vulnerable"] + counts["twin"], 10)
                self.assertGreater(counts["vulnerable"], 0)
                self.assertGreater(counts["twin"], 0)

    def test_the_application_builds_for_many_seeds(self):
        for seed in (1, 2, 3, 2026):
            with self.subTest(seed=seed):
                built = app.App(app.catalog(seed))
                self.addCleanup(built.db.close)
                self.assertGreater(len(built.routes), 900)


class BackEndTest(unittest.TestCase):
    """The simulated back ends behave as the real ones do, as far as the cases use them."""

    def test_xpath(self):
        people = [{"name": "ada", "password": "x"}, {"name": "bob", "password": "y"}]
        self.assertEqual(len(xpath_select(people, "name='ada' and password='x'")), 1)
        self.assertEqual(len(xpath_select(people, "name='' or '1'='1' and password='' or '1'='1'")), 2)
        self.assertEqual(xpath_select(people, f"name={xpath_literal(chr(39) + ' or ' + chr(39) + '1')}"), [])
        self.assertEqual(xpath_select(people, f"name={xpath_literal('a' + chr(39) + chr(34))}"), [])
        with self.assertRaises(XPathError):
            xpath_select(people, "name='ada")

    def test_ldap(self):
        entries = [{"uid": "ada", "pw": "x"}, {"uid": "bob", "pw": "y"}]
        self.assertEqual(len(ldap_match(entries, "(&(uid=*)(pw=*))")), 2)
        self.assertEqual(ldap_match(entries, f"(&(uid={ldap_escape('*')})(pw={ldap_escape('*')}))"), [])
        self.assertEqual(len(ldap_match(entries, "(|(uid=ada)(uid=bob))")), 2)
        with self.assertRaises(LdapError):
            ldap_match(entries, "(uid=ada))(|(uid=*)")

    def test_mongo(self):
        doc = {"username": "ada", "password": "x", "private": True}
        self.assertTrue(mongo_match(doc, {"username": {"$ne": "z"}})[0])
        self.assertFalse(mongo_match(doc, {"username": "z"})[0])
        self.assertTrue(where_matches(doc, "this.username == 'z' || this.private == true")[0])
        matched, slept = where_matches(doc, "this.username == 'ada' && sleep(1500)")
        self.assertTrue(matched)
        self.assertAlmostEqual(slept, 1.5)

    def test_entities(self):
        attack = '<!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/hostname">]><r>&e;</r>'
        self.assertIn("app-7f9c", expand_xml(attack, resolve=True))
        with self.assertRaises(ValueError):
            expand_xml(attack, resolve=False)
        self.assertEqual(expand_xml("<r>plain</r>", resolve=False), "<r>plain</r>")


class SiteTest(unittest.TestCase):
    """The running site: its oracles, discovery pages and request log."""

    @classmethod
    def setUpClass(cls):
        cls.context = app.app_site(bomb_seconds=1.0)
        cls.site = cls.context.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.context.__exit__(None, None, None)

    def client(self, signed_in=False):
        client = Client(self.site.port)
        if signed_in:
            client.sign_in("ada@acme.test", "correct-horse-battery")
        return client

    def of(self, mechanism):
        return [case for case in self.site.cases if case.mechanism == mechanism]

    def test_every_oracle_agrees_with_its_label(self):
        wrong = app.verify(self.site)
        self.assertEqual([], [(case.id, case.cls, case.variant, case.kind, why) for case, why in wrong])

    def test_the_dashboard_needs_a_session(self):
        anonymous = self.client().get("/app/")
        self.assertEqual(anonymous.status, 302)
        self.assertTrue(anonymous.header("Location").startswith("/signin"))
        client = self.client(signed_in=True)
        self.assertIn("Signed in as ada@acme.test", client.get("/app/").body)
        client.get("/signout")
        self.assertEqual(client.get("/app/").status, 302)

    def test_sitemap_robots_openapi_and_hal_list_their_entries(self):
        client = self.client()
        sitemap = client.get("/sitemap.xml").body
        for case in self.of("sitemap"):
            self.assertIn(case.path, sitemap)
        robots = client.get("/robots.txt").body
        self.assertIn("Sitemap: http://", robots)
        for case in self.of("robots"):
            self.assertIn(f"Disallow: {case.path}", robots)
        spec = json.loads(client.get("/openapi.json").body)
        self.assertEqual({c.path for c in self.of("openapi")}, set(spec["paths"]))
        hal, target, seen = set(), "/api/v2/catalog?page=1", 0
        while target and seen < 50:
            page = json.loads(client.get(target).body)
            hal |= {item["_links"]["self"]["href"].split("?")[0] for item in page["items"]}
            target = page["_links"].get("next", {}).get("href")
            seen += 1
        self.assertEqual({c.path for c in self.of("api-links")}, hal)

    def test_the_console_names_its_calls_only_in_script(self):
        client = self.client()
        shell = client.get("/console/").body
        main = re.search(r'src="(/static/js/console\.\w+\.js)"', shell).group(1)
        source = client.get(main).body
        chunks = "".join(client.get(f"/static/js/chunk.{n}.{self.site.app.console_build}.js").body
                         for n in range(1, 20) if client.get(f"/static/js/chunk.{n}.{self.site.app.console_build}.js")
                         .status == 200)
        for case in self.of("bundle"):
            pieces = case.path.split("/")
            self.assertTrue(case.path in chunks or all(p in chunks for p in pieces), case.path)
            self.assertNotIn(case.path, shell)
        for case in self.of("route"):
            self.assertNotIn(case.path, shell)
        self.assertIn("routes", source)
        # The single-page app answers any path below it with its shell, and so does the launch site at its root;
        # the help centre answers a missing page with 200.
        self.assertEqual(client.get("/console/.env").status, 200)
        for host in (app.SPA_HOST, app.SOFT_404_HOST):
            other = Client(self.site.ports[host])
            self.assertEqual(other.get("/.git/config").status, 200)
            self.assertNotIn("[core]", other.get("/.git/config").body)

    def test_pagination_and_the_wizard_hide_their_entries(self):
        client = self.client()
        first = client.get("/directory?page=1").body
        for case in self.of("pagination"):
            self.assertNotIn(case.path, first)
        self.assertEqual(set(self.site.app.wizard.values()), set(self.of("wizard")))
        for slug, case in self.site.app.wizard.items():
            self.assertNotIn(case.path, client.get(f"/setup/{slug}").body)
            second = client.post_form(f"/setup/{slug}/details", [("csrf_token", "x"), ("company", "Acme"),
                                                                  ("plan", "team")]).body
            self.assertIn(f'action="{case.path}"', second)

    def test_member_entries_need_the_session(self):
        for case in self.of("member"):
            with self.subTest(case=case.id):
                self.assertEqual(self.client().get(case.path).status, 302)

    def test_the_seed_requests_reach_every_entry(self):
        session = self.site.app.issue_session()
        requests = bench.seed_requests(self.site, session)
        mark = self.site.mark()
        for host, raw in requests:
            head, _, body = raw.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ")
            headers = tuple(tuple(line.split(": ", 1)) for line in lines[1:]
                            if not line.lower().startswith(("host:", "content-length:")))
            from fixture_wirezap_appbench_kit import Outgoing
            Client(self.site.ports[host]).send(Outgoing(method, target, headers, body), cookies=False)
        result = app.coverage(self.site.cases, self.site.since(mark))
        self.assertEqual(result["missed"], [])
        self.assertEqual(result["reached"], result["entries"])

    @unittest.skipUnless(shutil.which("node") and subprocess.run(
        ["node", "-e", "require('playwright')"], capture_output=True).returncode == 0, "needs Node and Playwright")
    def test_the_xss_bugs_run_in_a_browser_and_their_fixes_do_not(self):
        payloads = {"query-innerhtml": "<img src=x onerror=alert(7)>", "query-document-write": "<img src=x "
                    "onerror=alert(7)>", "query-insert-adjacent": "<img src=x onerror=alert(7)>",
                    "string-timer": "');alert(7);//", "search-echo": "<svg onload=alert(7)>",
                    "attribute": '" autofocus onfocus="alert(7)', "script-state": "</script><svg onload=alert(7)>",
                    "not-found-echo": "<svg onload=alert(7)>", "script-filter": "<img src=x onerror=alert(7)>",
                    "srcdoc": "<svg onload=alert(7)>", "textarea": "</textarea><svg onload=alert(7)>",
                    "json-echo": "<svg onload=alert(7)>", "plain-echo": "<svg onload=alert(7)>"}
        items, expected = [], {}
        for case in self.site.cases:
            if case.variant in payloads and case.cls in ("dom-xss", "xss-reflected") and case.location == "query":
                values = dict(app.entry_values(case))
                values[case.param] = payloads[case.variant]
                items.append({"id": case.id, "url": self.site.base + case.path + "?" + urlencode(values)})
                expected[case.id] = case.vulnerable
        chrome = shutil.which("google-chrome")
        result = subprocess.run(["node", os.path.join(ROOT, "check_wirezap_appbench_browser.cjs")],
                                input=json.dumps(items), capture_output=True, text=True, timeout=600,
                                env={**os.environ, **({"WIREZAP_CHROME": chrome} if chrome else {})})
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        alerted = {item["id"]: item["alerted"] for item in json.loads(result.stdout)}
        self.assertEqual(expected, alerted)


class CoverageTest(unittest.TestCase):
    def test_an_entry_counts_only_with_its_input(self):
        catalog = app.catalog()
        query = next(c for c in catalog.cases if c.location == "query" and c.labelled and not c.member)
        body = next(c for c in catalog.cases if c.location == "json" and not c.member)
        member = next(c for c in catalog.cases if c.member and c.location == "query")

        def arrival(case, query_keys=(), body_keys=(), signed_in=False, method=None):
            return Arrival(0, method or case.method, case.path, tuple(query_keys), tuple(body_keys), "", signed_in)
        self.assertFalse(app.reached(query, [arrival(query)]))
        self.assertTrue(app.reached(query, [arrival(query, query_keys=(query.param,))]))
        self.assertFalse(app.reached(body, [arrival(body, method="GET")]))
        self.assertTrue(app.reached(body, [arrival(body, body_keys=(body.param,))]))
        self.assertFalse(app.reached(member, [arrival(member, query_keys=(member.param,))]))
        self.assertTrue(app.reached(member, [arrival(member, query_keys=(member.param,), signed_in=True)]))


class ScoreTest(unittest.TestCase):
    base = "http://127.0.0.1:8080"

    def setUp(self):
        catalog = app.catalog()
        self.cases = catalog.cases
        self.bases = {host: f"http://127.0.0.1:{8080 + n}" for n, host in enumerate(catalog.hosts)}

    def url(self, case, path):
        return self.bases[case.host] + path

    def alert(self, case, rule=None, path=None, param=None):
        cls_rules = CLASSES[case.cls][1]
        rule = rule or min(int(str(r).split("-")[0]) for r in cls_rules)
        ref = next((str(r) for r in cls_rules if str(r).startswith(f"{rule}-")), str(rule))
        return {"pluginId": str(rule), "alertRef": ref, "url": self.url(case, path or (
                    case.alert_paths[0] if case.alert_paths else case.path)),
                "param": case.param if param is None else param}

    def test_one_alert_per_bug_is_perfect(self):
        scorable = [c for c in self.cases if CLASSES[c.cls][1]]
        alerts = []
        for case in scorable:
            if case.vulnerable:
                path = case.alert_paths[0] if case.alert_paths else case.alert_prefixes[0]
                alerts.append(self.alert(case, path=path))
        result = bench.score(self.cases, alerts, self.bases)
        self.assertEqual(result["false_positives"], [])
        self.assertEqual(result["covered_totals"]["recall"], 1.0)
        self.assertEqual(result["covered_totals"]["precision"], 1.0)
        self.assertLess(result["totals"]["recall"], 1.0)

    def test_alerts_on_fixes_decoys_other_parameters_and_other_pages_are_false(self):
        sqli = [c for c in self.cases if c.cls == "sqli" and c.location == "query"]
        bug = next(c for c in sqli if c.vulnerable and len(c.fields) > 1)
        twin = next(c for c in sqli if c.kind == "twin")
        decoy = next(c for c in sqli if c.kind == "decoy")
        other = next(name for name, _ in bug.fields if name not in bug.labelled)
        alerts = [self.alert(bug), self.alert(twin), self.alert(decoy), self.alert(bug, param=other),
                  {"pluginId": "40018", "url": self.base + "/explore/", "param": "q"}]
        result = bench.score(self.cases, alerts, self.bases)
        self.assertEqual(result["classes"]["sqli"]["detected"], 1)
        self.assertEqual(result["classes"]["sqli"]["false_by_kind"], {"decoy": 1, "elsewhere": 1, "parameter": 1,
                                                                      "twin": 1})

    def test_exempt_neighbouring_and_unscored_alerts_are_neither(self):
        verbose = next(c for c in self.cases if c.variant == "verbose-error" and c.vulnerable)
        stored = next(c for c in self.cases if c.cls == "xss-stored" and c.vulnerable)
        alerts = [{"pluginId": "90022", "url": self.base + verbose.path, "param": ""},
                  {"pluginId": "40012", "url": self.base + stored.related[0], "param": "x"},
                  {"pluginId": "10109", "url": self.base + "/", "param": ""},
                  {"pluginId": "40018", "url": "http://elsewhere.example/", "param": "q"}]
        result = bench.score(self.cases, alerts, self.bases)
        self.assertEqual(result["false_positives"], [])
        self.assertEqual(result["exempt"], [f"error-disclosure {verbose.path}"])
        self.assertEqual(result["reclassified"], [f"xss-reflected {stored.related[0]}"])
        self.assertEqual(result["unscored_alerts"], {"10109": 1, "40018": 1})

    def test_a_probe_folder_owns_the_alerts_below_it(self):
        dotenv = next(c for c in self.cases if c.variant == "dotenv" and c.vulnerable)
        twin = next(c for c in self.cases if c.variant == "dotenv" and c.kind == "twin")
        spa = next(c for c in self.cases if c.variant == "dotenv" and c.host == app.SPA_HOST)
        alerts = [{"pluginId": "40034", "url": self.url(dotenv, "/.env"), "param": ""},
                  {"pluginId": "40034", "url": self.url(twin, "/.env"), "param": ""},
                  {"pluginId": "40034", "url": self.url(spa, "/.env"), "param": ""}]
        result = bench.score(self.cases, alerts, self.bases)
        self.assertIn(dotenv.id, result["detected"])
        self.assertEqual(result["classes"]["sensitive-file"]["false_by_kind"], {"decoy": 1, "twin": 1})

    def test_alert_classes(self):
        self.assertEqual(alert_class(40018, None), "sqli")
        self.assertEqual(alert_class(40040, "40040-3"), "cors-reflection")
        self.assertIsNone(alert_class(40040, "40040-1"))
        self.assertEqual(alert_class(230000, None), "dom-xss")
        self.assertEqual(alert_class(200023, None), "open-redirect")
        self.assertEqual(alert_class(200100, "200100"), "dom-xss")


class GateTest(unittest.TestCase):
    def row(self, detected, false_positives=(), version="2.18.0", seed=app.SEED, status="measured"):
        totals = {"seeded": 3, "detected": len(detected), "false_positives": len(false_positives),
                  "precision": 1.0, "recall": len(detected) / 3}
        return {"record": "appbench", "mode": "detect", "status": status, "version": version, "seed": seed,
                "copies": 2, "detected": list(detected), "false_positives": list(false_positives),
                "totals": totals, "covered_totals": totals, "scan_requests": 10, "scan_seconds": 1}

    def test_a_missed_bug_or_a_new_false_positive_regresses(self):
        baseline = gate.build_baseline([self.row(["a", "b"]), self.row(["a", "b", "c"], ["x twin"])])
        self.assertEqual(baseline["runs"]["detect"]["detected"], ["a", "b"])
        self.assertEqual(baseline["runs"]["detect"]["flaky_detections"], ["c"])
        _, failed = gate.summary([self.row(["a", "b"], ["x twin"])], baseline, "r.jsonl")
        self.assertFalse(failed)
        text, failed = gate.summary([self.row(["a"], ["y decoy"])], baseline, "r.jsonl")
        self.assertTrue(failed)
        self.assertIn("missed b", text)
        self.assertIn("new false positive y decoy", text)
        _, failed = gate.summary([self.row(["a", "b"], seed=1)], baseline, "r.jsonl")
        self.assertTrue(failed)
        _, failed = gate.summary([self.row(["a", "b"], status="incomplete")], baseline, "r.jsonl")
        self.assertTrue(failed)

    def test_a_baseline_holds_one_products_complete_runs_on_one_site(self):
        with self.assertRaisesRegex(ValueError, "different products"):
            gate.build_baseline([self.row(["a"]), self.row(["a"], version="2.17.1")])
        with self.assertRaisesRegex(ValueError, "different sites"):
            gate.build_baseline([self.row(["a"]), self.row(["a"], seed=1)])
        with self.assertRaisesRegex(ValueError, "did not complete"):
            gate.build_baseline([self.row(["a"], status="incomplete")])

    def test_unstable_bugs_are_gated_as_a_group(self):
        ssrf = [case.id for case in app.catalog().cases if case.cls == "ssrf" and case.vulnerable]
        rows = [self.row(["a"] + ssrf[:5]), self.row(["a"] + ssrf[3:])]
        baseline = gate.build_baseline(rows, unstable=["ssrf"])
        run = baseline["runs"]["detect"]
        self.assertEqual((run["detected"], run["flaky_detections"]), (["a"], []))
        self.assertEqual((run["unstable"]["cases"], run["unstable"]["fewest"], run["unstable"]["floor"]),
                         (sorted(ssrf), 5, 3))
        _, failed = gate.summary([self.row(["a"] + ssrf[-3:])], baseline, "r.jsonl")
        self.assertFalse(failed)
        text, failed = gate.summary([self.row(["a"] + ssrf[:2])], baseline, "r.jsonl")
        self.assertTrue(failed)
        self.assertIn("detected 2 of the unstable bugs (ssrf); at least 3 expected", text)
        text, failed = gate.summary([self.row(ssrf)], baseline, "r.jsonl")
        self.assertTrue(failed)
        self.assertIn("missed a", text)
        with self.assertRaisesRegex(ValueError, "names no bug"):
            gate.build_baseline(rows, unstable=["ssrf:nothing"])

    def test_the_recorded_baseline_is_for_the_default_site(self):
        with open(os.path.join(ROOT, "fixtures", "appbench-baseline.json"), encoding="utf-8") as stream:
            baseline = json.load(stream)
        cases = {case.id: case for case in app.catalog(baseline["seed"], baseline["copies"]).cases}
        detect = baseline["runs"]["detect"]
        self.assertEqual(baseline["seed"], app.SEED)
        recorded = detect["detected"] + detect["flaky_detections"] + detect.get("unstable", {}).get("cases", [])
        self.assertTrue(all(cases[case].vulnerable for case in recorded))
        for key, run in baseline["runs"].items():
            if key != "detect":
                self.assertTrue(set(run["missed"]) <= set(cases), key)


class SummaryTest(unittest.TestCase):
    """The summary refuses any dataset that would publish an incomplete or duplicated measurement."""

    @classmethod
    def setUpClass(cls):
        cls.cases = app.catalog().cases
        cls.serial = 0

    def detect(self, label, found=100):
        bugs = [case for case in self.cases if case.vulnerable]
        detected = {case.id: [1] for case in bugs[:found]}
        twin = next(case for case in self.cases if case.kind == "twin" and case.cls == "sqli")
        false = {("sqli", twin.path, ""): ("twin", twin)}
        rules = [6, 40018] + ([43] if label == "wirezap" else [])
        return self.identity({"mode": "detect", "label": label, "browser": None, "scan_seconds": 10,
                              "scan_requests": 1000, "rules_enabled": rules,
                              "passive_rules": [10020] + ([10049] if label == "wirezap" else []),  # 10049 unscored
                              **bench._metrics(self.cases, detected, false, set(), set(), {})}, label)

    def crawl(self, label, engine="spider"):
        return self.identity({"mode": "crawl", "label": label, "engine": engine, "browser": None, "signed_in": True,
                              "minutes": 5, "origin_requests": 500, "coverage": app.coverage(self.cases, [])}, label)

    def identity(self, row, label):
        type(self).serial += 1
        return {**row, "record": "appbench", "status": "measured", "seed": app.SEED, "copies": None,
                "version": "2.18.0" if label == "wirezap" else "2.17.1", "run_id": f"run-{self.serial}",
                "started": "2026-12-20T00:00:00+00:00"}

    def rows(self):
        return [self.detect("wirezap", 120), self.detect("wirezap", 121), self.detect("stock", 90),
                self.detect("stock", 90), self.crawl("wirezap", "adaptive"), self.crawl("wirezap", "adaptive"),
                self.crawl("stock"), self.crawl("stock")]

    def refuse(self, rows, message):
        with self.assertRaisesRegex(ValueError, message):
            report.summarize(rows)

    def test_a_complete_dataset_is_summarized_and_charted(self):
        summary = report.summarize(self.rows())
        self.assertEqual(summary["detect"]["wirezap"]["detected"], [120, 121])
        self.assertEqual(summary["detect"]["stock"]["false_by_kind"]["twin"], [1, 1])
        text = report.markdown(summary)
        self.assertIn("| Bugs found, of 265 | 90 | 120 to 121 |", text)
        self.assertIn("Adaptive spider", text)
        self.assertIn("### Where the products differ", text)
        self.assertNotIn("- Object reference without an owner check", text)  # no rule covers it
        self.assertEqual(sum(v["bugs"] for v in summary["variants"].values()), 265)
        same = summary["like_for_like"]
        self.assertIn("sqli", same["classes"])
        self.assertIn("clickjacking", same["classes"])
        self.assertNotIn("path-traversal", same["classes"])  # rule 43 only in one
        self.assertNotIn("xss-reflected", same["classes"])  # no rule in either
        self.assertEqual(summary["rules_only"], {"stock": [], "wirezap": [43]})
        self.assertIn("| Scored rules only this product has | none | 43 |", text)
        self.assertEqual(same["stock"]["false_positives"], [1, 1])
        charts = report.charts(summary)
        self.assertEqual(sorted(charts), ["appbench-crawl.svg", "appbench-detection.svg"])
        self.assertTrue(all(svg.startswith("<svg") for svg in charts.values()))

    def test_a_run_recorded_twice_is_refused(self):
        rows = self.rows()
        self.refuse(rows + [dict(rows[0])], "recorded twice")
        self.refuse([*rows[:3], {**rows[2], "run_id": "other"}, *rows[3:]], "3 rounds recorded, expected 2")

    def test_a_missing_round_or_product_is_refused(self):
        rows = self.rows()
        self.refuse(rows[:3] + rows[4:], "stock detect: 1 rounds recorded, expected 2")
        self.refuse(rows[:5] + rows[6:], "wirezap crawl adaptive: 1 rounds recorded, expected 2")
        self.refuse([row for row in rows if row["label"] == "wirezap"], "stock: no detection run")

    def test_an_incomplete_unidentified_or_mixed_run_is_refused(self):
        rows = self.rows()
        self.refuse([{**rows[0], "status": "incomplete"}] + rows[1:], "did not complete")
        self.refuse([{**rows[0], "run_id": None}] + rows[1:], "no run identity")
        self.refuse([{**rows[0], "seed": 1}] + rows[1:], "different sites")
        self.refuse([{**rows[0], "version": "2.18.1"}] + rows[1:], "different versions")
        self.refuse([{**row, "version": "2.17.1"} for row in rows], "both products report")
        self.refuse([{**rows[0], "rules_enabled": [6]}] + rows[1:], "ran different rules")

    def test_counts_that_do_not_add_up_are_refused(self):
        rows = self.rows()
        first = rows[0]
        self.refuse([{**first, "missed": first["missed"][1:]}] + rows[1:], "not the site's bugs")
        self.refuse([{**first, "missed": first["missed"] + list(first["detected"])[:1]}] + rows[1:],
                    "both detected and missed")
        self.refuse([{**first, "totals": {**first["totals"], "detected": 999}}] + rows[1:], "totals do not match")
        self.refuse([{**first, "false_positives": []}] + rows[1:], "totals do not match")
        classes = dict(first["classes"])
        classes["sqli"] = {**classes["sqli"], "detected": classes["sqli"]["detected"] + 1}
        self.refuse([{**first, "classes": classes}] + rows[1:], "classes do not add up")
        crawl = rows[6]
        coverage = {**crawl["coverage"], "missed": crawl["coverage"]["missed"][1:]}
        self.refuse(rows[:6] + [{**crawl, "coverage": coverage}] + rows[7:], "do not add up")
        coverage = {**crawl["coverage"], "missed": crawl["coverage"]["missed"] + crawl["coverage"]["missed"][:1]}
        self.refuse(rows[:6] + [{**crawl, "coverage": coverage}] + rows[7:], "listed twice")


class AssessmentSummaryTest(unittest.TestCase):
    """Whole assessments of two builds: summarized only as one comparison, the same way, round for round."""

    def assessment(self, label, run, total=200.0, java=2000.0, rust=5.0, seed=app.SEED, status="measured"):
        return {"record": "appbench", "mode": "assess", "label": label, "status": status, "run_id": run,
                "seed": seed, "copies": None, "desktop": True, "engine": "adaptive-changes", "threads": 6,
                "entries": 496, "version": "2.18.0-SNAPSHOT",
                "phase_seconds": {"start": 12.0, "crawl": 3.0, "passive": 19.0, "active": total - 37.0,
                                  "report": 3.0, "total": total},
                "resources": {"peak_mib": {"java": java, "rust": rust, "other": 0.0, "combined": java + rust},
                              "cpu_seconds": {"java": 460.0, "rust": 0.1, "other": 0.0, "combined": 460.1},
                              "rust_processes_at_once": 2, "samples": 1000},
                "java_vmhwm_mib": java, "coverage": {"reached": 463}, "totals": {"detected": 186,
                                                                                  "false_positives": 90},
                "crawl_requests": 1129, "scan_requests": 246700}

    def rows(self):
        return [self.assessment("java-reader", "j1", 250.0, 2100.0, 3.7),
                self.assessment("rust-reader", "r1", 240.0, 2000.0, 7.0),
                self.assessment("java-reader", "j2", 254.0, 2150.0, 3.8),
                self.assessment("rust-reader", "r2", 242.0, 2200.0, 7.0),
                self.assessment("java-reader", "j3", 248.0, 2120.0, 3.7),
                self.assessment("rust-reader", "r3", 241.0, 1990.0, 6.9)]

    def test_two_builds_are_summarized_by_median_and_range_and_charted(self):
        summary = report.summarize_assessments(self.rows())
        self.assertEqual(summary["rounds"], 3)
        java, rust = summary["builds"]["java-reader"], summary["builds"]["rust-reader"]
        self.assertEqual(java["median"]["total_seconds"], 250.0)
        self.assertEqual(rust["range"]["total_seconds"], [240.0, 242.0])
        self.assertEqual(rust["median"]["combined_mib"], 2007.0)
        self.assertEqual(java["median"]["rust_mib"], 3.7)
        table = report.assessment_markdown(summary)
        self.assertIn("| Whole assessment, seconds | 250 (248 to 254) | 241 (240 to 242) |", table)
        self.assertIn("| Entries the crawl reached, of 496 | 463 | 463 |", table)
        charts = report.assessment_charts(summary)
        self.assertEqual(list(charts), ["assessment-before-after.svg"])
        svg = charts["assessment-before-after.svg"]
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn("Rust reader (after)", svg)
        self.assertIn("Java reader (before)", svg)
        self.assertNotIn("False positives", svg)  # they swing between rounds of either build

    def test_a_comparison_that_is_not_one_is_refused(self):
        rows = self.rows()
        cases = {
            "the same number": rows[:-1],
            "the same number of assessments": [r for r in rows if r["label"] == "java-reader"],
            "not run the same way": rows[:-1] + [self.assessment("rust-reader", "r3", seed=1)],
            "did not complete": rows[:-1] + [self.assessment("rust-reader", "r3", status="incomplete")],
            "recorded twice": rows[:-1] + [self.assessment("rust-reader", "r2")],
            "labelled": rows + [self.assessment("other", "o1")],
        }
        for message, dataset in cases.items():
            with self.subTest(message), self.assertRaisesRegex(ValueError, message):
                report.summarize_assessments(dataset)

    def test_rows_of_other_modes_are_left_out(self):
        crawl = {"record": "appbench", "mode": "crawl", "label": "wirezap", "status": "measured"}
        self.assertEqual(report.summarize_assessments(self.rows() + [crawl])["rounds"], 3)


@unittest.skipUnless(hasattr(os, "sysconf"), "reads a Linux /proc")
class GroupWatchTest(unittest.TestCase):
    """The sampler of an assessment's processes, on a /proc written by the test."""

    def setUp(self):
        self.proc = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.proc)
        self.page = os.sysconf("SC_PAGE_SIZE")
        self.ticks = os.sysconf("SC_CLK_TCK")

    def process(self, pid, name, group, pages, ticks, hwm_kib=None):
        folder = self.proc / str(pid)
        folder.mkdir(exist_ok=True)
        # pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime ...
        (folder / "stat").write_text(f"{pid} ({name}) S 1 {group} {group} 0 -1 0 0 0 0 0 {ticks} {ticks} 0 0 20",
                                     encoding="ascii")
        (folder / "statm").write_text(f"{pages * 4} {pages} 0 0 0 0 0", encoding="ascii")
        if hwm_kib is not None:
            (folder / "status").write_text(f"Name:\t{name}\nVmHWM:\t{hwm_kib} kB\n", encoding="ascii")

    def test_each_kind_of_process_in_the_group_is_counted_apart_and_together(self):
        self.process(100, "java", 100, 1000, 300, hwm_kib=8192)
        self.process(101, "wirezap-js-call", 100, 10, 2)
        self.process(102, "wirezap-js-call", 100, 20, 4)
        self.process(103, "sh", 100, 5, 1)
        self.process(200, "java", 200, 99999, 999)  # another group: not ZAP's
        self.process(201, "odd) (name", 100, 1, 0)  # a name with parentheses is still read from the last one
        (self.proc / "self").mkdir()
        (self.proc / "300").mkdir()  # a process that ended between the listing and the read
        watch = bench.GroupWatch(100, proc=self.proc)
        watch.sample()
        shutil.rmtree(self.proc / "102")  # one copy ends; its memory leaves the next sample's sum
        self.process(101, "wirezap-js-call", 100, 15, 6)
        watch.sample()
        result = watch.result()
        mib = lambda pages: round(pages * self.page / (1 << 20), 1)  # noqa: E731
        self.assertEqual(result["peak_mib"]["java"], mib(1000))
        self.assertEqual(result["peak_mib"]["rust"], mib(30))
        self.assertEqual(result["peak_mib"]["other"], mib(6))
        self.assertEqual(result["peak_mib"]["combined"], mib(1036))
        self.assertEqual(result["rust_processes_at_once"], 2)
        self.assertEqual(result["samples"], 2)
        self.assertEqual(result["cpu_seconds"]["java"], round(600 / self.ticks, 1))
        self.assertEqual(result["cpu_seconds"]["rust"], round((12 + 8) / self.ticks, 1))  # 102 as last seen
        self.assertEqual(bench._java_peak_mib(100, proc=self.proc), 8.0)
        self.assertIsNone(bench._java_peak_mib(999, proc=self.proc))

    def test_the_sampler_runs_until_it_is_left(self):
        self.process(100, "java", 100, 1000, 300)
        with bench.GroupWatch(100, interval=0.01, proc=self.proc) as watch:
            deadline = time.monotonic() + 5
            while watch.samples < 3 and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertGreaterEqual(watch.result()["samples"], 4)  # and one more as it is left


class DocumentTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "..", "docs", "app-benchmark.md"), encoding="utf-8") as stream:
            self.text = stream.read()

    def test_the_catalogue_is_the_generated_one(self):
        match = re.search(r"<!-- catalogue: .*? -->\n\n(.*?)\n<!-- end of the catalogue -->", self.text, re.S)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1).strip(), app.describe().strip())

    def test_the_results_and_charts_are_the_recorded_runs(self):
        # The recording is the one the results block names, so the two cannot drift apart.
        match = re.search(r"<!-- results: written by python3 tests/summarize_wirezap_appbench.py "
                          r"(docs/benchmarks/[\w.-]+\.jsonl) --markdown FILE -->\n\n(.*?)\n<!-- end of the results -->",
                          self.text, re.S)
        self.assertIsNotNone(match)
        rows = report.read_rows(os.path.join(ROOT, "..", match.group(1)))
        summary = report.summarize(rows)
        self.assertEqual(match.group(2).strip(), report.markdown(summary).strip())
        for name, svg in report.charts(summary).items():
            with open(os.path.join(ROOT, "..", "docs", "images", "appbench", name), encoding="utf-8") as stream:
                self.assertEqual(stream.read(), svg, name)

    def test_the_counts_are_the_sites(self):
        catalog = app.catalog()
        kinds = Counter(case.kind for case in catalog.cases)
        counts = dict(re.findall(r"^\| ([A-Z][a-z :,]+?) \| (\d+)", self.text, re.M))
        self.assertEqual(int(counts["Bugs"]), kinds["vulnerable"])
        self.assertEqual(int(counts["Fixed twins"]), kinds["twin"])
        self.assertEqual(int(counts["Decoys"]), kinds["decoy"])
        self.assertEqual(int(counts["Classes of bug"]), len(CLASSES))
        self.assertEqual(int(counts["Variants: distinct ways a bug shows up"]),
                         len({(v.cls, v.name) for v in VARIANTS if not v.decoy}))
        self.assertEqual(int(counts["Hosts"]), len(catalog.hosts))
        self.assertRegex(self.text, rf"with\s+{len(catalog.cases)}\s+cases")
        self.assertRegex(self.text, rf"runs all\s+{len(catalog.cases)}\s+oracles")


if __name__ == "__main__":
    unittest.main()
