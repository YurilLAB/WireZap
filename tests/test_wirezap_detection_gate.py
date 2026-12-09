"""The corpus benchmark scores alerts against the seeded cases, and the gate fails on regressions only."""

import io
import json
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmark_wirezap_detection_corpus import (TEMPLATE, TEMPLATE_BODY, active_rules, case_id, observed, options,
                                                plan, score, seed_template)
from check_wirezap_detection_gate import build_baseline, compare, main
from fixture_wirezap_detection_corpus import cases, corpus_site

BASE = "http://127.0.0.1:8080"


def report(*alerts):
    """A report in the benchmark template's form: one entry for every alert. A rule is an ID or "ID-n"."""
    return {"alerts": [{"pluginid": str(rule).split("-")[0], "alertRef": str(rule),
                        "uri": uri if uri.startswith("http") else BASE + uri, "param": param}
                       for rule, instances in alerts for uri, param in instances]}


def seeded(edition, cls, variant):
    return next(c for c in cases(edition) if c.cls == cls and c.variant == variant)


class CorpusScoringTest(unittest.TestCase):
    def test_alerts_on_seeded_cases_are_hits_and_elsewhere_false_positives(self):
        found, unscored = observed(report(
            (40012, [("/xss-reflected/body?q=x", "q"), ("/xss-reflected/body-fixed?q=x", "q")]),
            (40018, [("/sqli/numeric?id=1", "id"), ("/sqli/numeric?id=1", "other")]),
            (10036, [("/server-version/apache", "")]),
            (10020, [("/clickjacking/missing", "")]), (10055, [("/clickjacking/missing", "")]),
            (40028, [("/elmah.axd", "")]),
            (10096, [("/", "")]),
            (10021, [("http://elsewhere.example/x", "")]),
        ), BASE, "server")
        self.assertEqual(unscored, {"10021": 1, "10096": 1})
        result = score(found, "server")
        for case in ("xss-reflected/body", "sqli/numeric", "server-version/apache", "clickjacking/missing",
                     "csp-weak/missing", "exposed-file/elmah"):
            self.assertIn(case, result["detected"])
        self.assertIn("xss-reflected /xss-reflected/body-fixed q (twin body-fixed)", result["false_positives"])
        self.assertIn("sqli /sqli/numeric other", result["false_positives"])
        self.assertEqual(result["classes"]["xss-reflected"]["false_positives"], 1)
        self.assertEqual(result["classes"]["xss-reflected"]["true_positives"], 1)
        # Three active hits (XSS, SQL injection, ELMAH) and two false positives.
        self.assertEqual(result["categories"]["active"]["precision"], 0.6)
        self.assertIn("path-traversal/join", result["missed"])
        total = result["categories"]
        self.assertEqual(sum(c["seeded"] for c in total.values()),
                         sum(c.vulnerable for c in cases("server")))

    def test_classes_without_a_parameter_ignore_the_reported_one(self):
        found, _ = observed(report((10095, [("/backup-file/report.php.bak", "x")]),
                                   ("40040-3", [("/cors-reflection/reflect-any", "Origin")])), BASE, "server")
        result = score(found, "server")
        self.assertIn("backup-file/report", result["detected"])
        self.assertIn("cors-reflection/reflect-any", result["detected"])
        self.assertEqual(result["false_positives"], [])

    def test_alert_references_choose_the_class(self):
        # The CORS rule reports a wildcard, a reflected origin, and only the presence of CORS fields.
        found, unscored = observed(report(("40040-2", [("/cors-wildcard/api", "")]),
                                          ("40040-3", [("/cors-reflection/reflect-null", "")]),
                                          ("40040-1", [("/cors-wildcard/api-fixed", "")])), BASE, "server")
        self.assertEqual(unscored, {"40040": 1})
        result = score(found, "server")
        self.assertIn("cors-wildcard/api", result["detected"])
        self.assertIn("cors-reflection/reflect-null", result["detected"])
        self.assertEqual(result["false_positives"], [])

    def test_a_neighbouring_class_on_a_seeded_case_is_neither_hit_nor_false_positive(self):
        found, _ = observed(report((40012, [("/xss-persistent/guestbook", "message"),
                                            ("/xss-persistent/guestbook-fixed", "message")])), BASE, "server")
        result = score(found, "server")
        self.assertEqual(result["reclassified"], ["xss-reflected /xss-persistent/guestbook message"])
        self.assertEqual(result["false_positives"], ["xss-reflected /xss-persistent/guestbook-fixed message"])
        self.assertNotIn("xss-persistent/guestbook", result["detected"])
        # A header injection that splits the response also lets an attacker write the page.
        found, _ = observed(report((40012, [("/crlf-injection/cookie?lang=x", "lang"),
                                            ("/crlf-injection/cookie-fixed?lang=x", "lang")])), BASE, "server")
        result = score(found, "server")
        self.assertEqual(result["reclassified"], ["xss-reflected /crlf-injection/cookie lang"])
        self.assertEqual(result["false_positives"], ["xss-reflected /crlf-injection/cookie-fixed lang"])

    def test_ptk_findings_count_on_dom_pages_of_the_browser_edition(self):
        found, _ = observed(report((220005, [("/dom-xss/hash-innerhtml", "")]),
                                   (210000, [("/dom-xss/hash-innerhtml-fixed", "")])), BASE, "browser")
        result = score(found, "browser")
        self.assertEqual(result["detected"], ["dom-xss/hash-innerhtml"])
        self.assertEqual(result["categories"]["browser"]["false_positives"], 1)
        self.assertNotIn("passive", result["categories"])

    def test_ptk_checks_for_server_issues_count_under_those_issues(self):
        found, _ = observed(report((200023, [("/scripted/redirect?next=https://example.com", "next")]),
                                   (200002, [("/dom-xss/search-srcdoc?q=x", "q")]),
                                   (200000, [("/scripted/sqli-item-fixed?id=1", "id")])), BASE, "browser")
        result = score(found, "browser")
        self.assertIn("open-redirect/redirect", result["detected"])
        # PTK's XSS check on a DOM sink names that page's issue.
        self.assertEqual(result["reclassified"], ["xss-reflected /dom-xss/search-srcdoc q"])
        self.assertEqual(result["false_positives"], ["sqli /scripted/sqli-item-fixed id (twin sqli-item-fixed)"])

    def test_plan_runs_the_scored_active_rules_and_ptk_only_for_the_browser_edition(self):
        server = active_rules("server")
        self.assertIn(40012, server)
        self.assertIn(40016, server)  # The persistent XSS rule needs its prime and spider rules.
        self.assertNotIn(40019, server)  # Time-based rules for other databases only slow the scan.
        self.assertNotIn(10033, server)
        self.assertNotIn(230000, server)
        self.assertEqual(active_rules("browser"), [20019, 40012, 40018, 40026, 230000])
        self.assertIn(90037, server)  # The blind command page answers only in time.
        with corpus_site("browser") as site:
            jobs = plan(site, Path("/tmp/alerts.json"), browser_id="firefox-headless")["jobs"]
        self.assertEqual([job["type"] for job in jobs], ["spider", "spiderClient", "passiveScan-wait", "activeScan",
                                                         "passiveScan-wait", "report"])
        self.assertEqual(jobs[1]["parameters"]["browserId"], "firefox-headless")
        self.assertTrue(jobs[0]["parameters"]["url"].endswith("/"))
        self.assertEqual(jobs[3]["policyDefinition"]["defaultThreshold"], "off")

    def test_report_lists_each_alert_of_its_own_group_without_a_systemic_limit(self):
        # The traditional templates find an alert's instances by name and risk, which merges the groups of
        # one rule's references, so the run writes its report with a template that walks each group.
        with corpus_site("server") as site:
            report_job = plan(site, Path("/tmp/alerts.json"), browser_id="firefox-headless")["jobs"][-1]
        self.assertEqual(report_job["parameters"]["template"], TEMPLATE)
        self.assertNotIn("getAlertInstancesForSite", TEMPLATE_BODY)
        self.assertIn("helper.getChildren(group, true)", TEMPLATE_BODY)
        with TemporaryDirectory() as tmp:
            seed_template(Path(tmp))
            folder = Path(tmp) / "reports" / TEMPLATE
            self.assertIn("mode: TEXT", (folder / "template.yaml").read_text(encoding="utf-8"))
            self.assertEqual((folder / "report.json").read_text(encoding="utf-8"), TEMPLATE_BODY)
        self.assertIn("alert.systemicLimit=0", options("firefox-headless"))


def row(edition, detected, false_positives=(), status="measured"):
    precision = len(detected) / (len(detected) + len(false_positives)) if detected or false_positives else None
    return {"record": "detection_corpus", "edition": edition, "status": status, "detected": list(detected),
            "false_positives": list(false_positives), "negatives": 3, "elapsed_seconds": 9, "origin_requests": 99,
            "categories": {"active": {"seeded": 4, "true_positives": len(detected), "false_positives":
                                      len(false_positives), "missed": 4 - len(detected), "precision": precision,
                                      "recall": len(detected) / 4}}}


class GateTest(unittest.TestCase):
    def test_baseline_keeps_cases_every_run_found_and_false_positives_any_run_reported(self):
        baseline = build_baseline([row("server", ["a", "b", "c"], ["x"]), row("server", ["a", "b"], ["y"])])
        recorded = baseline["editions"]["server"]
        self.assertEqual(recorded["detected"], ["a", "b"])
        self.assertEqual(recorded["flaky_detections"], ["c"])
        self.assertEqual(recorded["false_positives"], ["x", "y"])
        self.assertEqual(recorded["categories"]["active"]["recall"], 0.5)
        with self.assertRaises(ValueError):
            build_baseline([row("server", [], status="incomplete")])

    def test_regressions_are_misses_and_new_false_positives_and_improvements_pass(self):
        recorded = build_baseline([row("server", ["a", "b", "c"], ["x"]), row("server", ["a", "b"], ["x"])])
        recorded = recorded["editions"]["server"]
        self.assertEqual(compare(row("server", ["a", "b"], ["x"]), recorded), ([], []))
        # A flaky detection is neither a regression when missed nor an improvement when found.
        self.assertEqual(compare(row("server", ["a", "b", "c"], ["x"]), recorded), ([], []))
        self.assertEqual(compare(row("server", ["a", "b", "d"], []), recorded),
                         ([], ["detected d", "no longer reported: x"]))
        self.assertEqual(compare(row("server", ["a"], ["x", "z"]), recorded),
                         (["missed b", "new false positive z"], []))
        self.assertEqual(compare(row("server", [], status="incomplete"), recorded)[0][0][:24], "the run did not complete")

    def test_the_command_writes_a_summary_and_fails_on_a_regression_or_missing_edition(self):
        with TemporaryDirectory() as tmp:
            results, baseline = Path(tmp) / "results.jsonl", Path(tmp) / "baseline.json"
            results.write_text("\n".join(json.dumps(r) for r in (row("server", ["a", "b"]),
                                                                  row("browser", ["d"]))) + "\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--write", "--note", "test", str(results), str(baseline)]), 0)
            self.assertEqual(json.loads(baseline.read_text())["note"], "test")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main([str(results), str(baseline)]), 0)
            self.assertIn("server edition, passed", output.getvalue())
            self.assertIn("| active | 4 | 2 | 0 | 2 |", output.getvalue())
            results.write_text(json.dumps(row("server", ["a"])) + "\n")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main([str(results), str(baseline)]), 1)
            self.assertIn("- missed b", output.getvalue())
            self.assertIn("**browser**: no run in the results", output.getvalue())
            results.write_text('{"record": "other"}\n')
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(results), str(baseline)]), 2)

    def test_case_ids_name_the_class_and_variant(self):
        self.assertEqual(case_id(seeded("server", "sqli", "numeric-post")), "sqli/numeric-post")


if __name__ == "__main__":
    unittest.main()
