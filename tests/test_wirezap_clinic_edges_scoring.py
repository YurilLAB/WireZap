"""Edge cases of the clinic benchmark's alert keys and edition scores."""

import unittest

import benchmark_wirezap_detection
from benchmark_wirezap_detection import (
    SESSION_HAR, _key, _label, alert_instances, edition_plan, edition_score, observed_issues,
)
import fixture_wirezap_clinic_editions as clinic

BASE = "http://127.0.0.1:5000"


def key(rule, uri, param=""):
    return _key(rule, uri, param, BASE, clinic.PASSIVE, clinic.ACTIVE)


def report(*alerts, sites=1):
    """A traditional JSON report holding the alerts, as (pluginid, alertRef, [(uri, param), ...])."""
    site = {"@name": BASE, "alerts": [
        {"pluginid": str(plugin), "alertRef": ref, "name": f"rule {plugin}", "riskcode": "3", "confidence": "2",
         "instances": [{"uri": uri, "method": "GET", "param": param, "attack": "", "evidence": ""}
                       for uri, param in instances]}
        for plugin, ref, instances in alerts]}
    return {"@version": "test", "site": [site] * sites}


def observed(*alerts, sites=1):
    return observed_issues(report(*alerts, sites=sites), BASE, clinic.PASSIVE, clinic.ACTIVE)


class AlertKeyTest(unittest.TestCase):
    def test_query_and_fragment_are_dropped_and_the_parameter_kept_for_active_rules(self):
        self.assertEqual(key(40012, BASE + "/search?q=%3Cx%3E#top", "q"), (40012, "/search", "q"))
        self.assertEqual(key(10020, BASE + "/legacy/leaflet?x=1#y", "x-frame-options"),
                         (10020, "/legacy/leaflet", None))
        self.assertEqual(key(220000, BASE + "/waiting-room#welcome"), ("ptk", "/waiting-room", None))

    def test_the_site_root_with_or_without_a_slash_is_one_page(self):
        self.assertEqual(key(10038, BASE), key(10038, BASE + "/"))
        self.assertEqual(key(10038, BASE)[1], "/")

    def test_trailing_slashes_and_encodings_are_compared_literally(self):
        # The clinic serves /services/ and 404s /services, so a slash is a different page.
        self.assertNotEqual(key(10020, BASE + "/services"), key(10020, BASE + "/services/"))
        # Percent-encoding is not normalised: an alert on an encoded spelling misses the seeded key.
        self.assertEqual(key(10020, BASE + "/legacy%2Fleaflet")[1], "/legacy%2Fleaflet")
        self.assertEqual(key(10020, BASE + "/legacy/%6Ceaflet")[1], "/legacy/%6Ceaflet")

    def test_other_origins_are_not_scored(self):
        for uri in ("http://127.0.0.1:5001/search", "https://127.0.0.1:5000/search", "http://localhost:5000/search",
                    "http://127.0.0.1/search", "//127.0.0.1:5000/search", "/search", ""):
            with self.subTest(uri=uri):
                self.assertIsNone(key(40012, uri, "q"))
        # The scheme is case-insensitive in urlsplit; the host is compared as written.
        self.assertEqual(key(40012, "HTTP://127.0.0.1:5000/search", "q"), (40012, "/search", "q"))

    def test_empty_or_missing_parameters(self):
        self.assertEqual(key(40012, BASE + "/search", ""), (40012, "/search", None))
        self.assertEqual(key(40012, BASE + "/search", None), (40012, "/search", None))
        self.assertEqual(key(10010, BASE + "/preferences", "theme"), (10010, "/preferences", None))

    def test_rule_ranges(self):
        self.assertEqual(key(200000, BASE + "/x")[0], "ptk")
        self.assertEqual(key(230000, BASE + "/x")[0], "ptk")
        self.assertIsNone(key(199999, BASE + "/x"))
        self.assertIsNone(key(230001, BASE + "/x"))
        self.assertIsNone(key(10055, BASE + "/x"))  # a rule that is not scored


class ObservedIssuesTest(unittest.TestCase):
    def test_plugin_ids_that_are_not_integers_are_dropped_without_a_trace(self):
        found, unscored = observed(("40012-1", "", [(BASE + "/search", "q")]), ("abc", "", [(BASE + "/x", "")]))
        self.assertEqual((found, unscored), (set(), set()))
        found, _ = observed(("00002", "2", [(BASE + "/contact", "")]), (" 6 ", "6-2", [(BASE + "/go", "to")]))
        self.assertEqual(found, {(2, "/contact", None), (6, "/go", "to")})

    def test_a_scored_rule_on_another_origin_or_without_a_uri_counts_as_unscored(self):
        found, unscored = observed((40012, "40012", [("http://127.0.0.1:9/search", "q"), ("", "q")]))
        self.assertEqual((found, unscored), (set(), {40012}))

    def test_missing_instance_fields(self):
        rep = {"site": [{"alerts": [{"pluginid": "40012", "instances": [{"uri": BASE + "/search"}]},
                                    {"pluginid": "40018"}]}]}
        self.assertEqual(observed_issues(rep, BASE, clinic.PASSIVE, clinic.ACTIVE), ({(40012, "/search", None)}, set()))
        self.assertEqual(observed_issues({}, BASE), (set(), set()))

    def test_alert_references_and_confidence_are_not_part_of_the_key(self):
        # Path traversal check 5 (alertRef 6-5, low confidence) and check 2 (6-2, medium) give one key.
        found, _ = observed((6, "6-2", [(BASE + "/leaflets/download", "name")]),
                            (6, "6-5", [(BASE + "/leaflets/download", "name")]))
        self.assertEqual(found, {(6, "/leaflets/download", "name")})

    def test_duplicate_site_entries_do_not_add_keys(self):
        # The practice report of 9 December lists its one site twice.
        found, _ = observed((10010, "10010", [(BASE + "/preferences", "theme")]), sites=2)
        self.assertEqual(found, {(10010, "/preferences", None)})

    def test_alert_instances_count_every_rule_in_numeric_order(self):
        rep = report((10010, "10010", [(BASE + "/preferences", "theme"), (BASE + "/portal/preferences", "x")]),
                     (2, "2", [(BASE + "/contact", "")]), (10055, "10055-5", []), (200019, "200019-2", [(BASE, "")]))
        rep["site"][0]["alerts"].append({"pluginid": "10010", "instances": [{"uri": BASE + "/x"}]})
        counts = alert_instances(rep)
        self.assertEqual(list(counts.items()), [("2", 1), ("10010", 3), ("10055", 0), ("200019", 1)])
        self.assertEqual(alert_instances({}), {})

    def test_duplicate_site_entries_are_counted_once(self):
        """A site a report lists twice is counted once."""
        rep = report((10010, "10010", [(BASE + "/preferences", "theme"), (BASE + "/portal/preferences", "x")]),
                     sites=2)
        self.assertEqual(alert_instances(rep), {"10010": 2})

    def test_a_browser_alert_of_another_class_does_not_detect_the_dom_sink(self):
        """Only PTK's DOM XSS modules detect the DOM XSS: its debug-path note on /waiting-room does not."""
        # The clinic's own browser rules, if the scorer has them; else every PTK alert counts.
        ptk = getattr(benchmark_wirezap_detection, "CLINIC_PTK", None)
        rep = report((200019, "200019-2", [(BASE + "/waiting-room", "")]))
        found, _ = observed_issues(rep, BASE, clinic.PASSIVE, clinic.ACTIVE, *([ptk] if ptk else []))
        self.assertEqual(edition_score(found, "practice")["detected"], [])


class EditionScoreTest(unittest.TestCase):
    def test_category_sizes(self):
        result = edition_score(set(), "practice")
        self.assertEqual({c: v["seeded"] for c, v in result["categories"].items()},
                         {"passive": 14, "active": 10, "browser": 1})
        self.assertEqual(len(result["missed"]), 25)
        for values in result["categories"].values():
            self.assertEqual((values["precision"], values["recall"]), (None, 0.0))

    def test_zero_denominators_give_none(self):
        for edition in ("patched", "lookalikes"):
            result = edition_score(set(), edition)
            self.assertEqual((result["detected"], result["false_positives"], result["missed"]), ([], [], []))
            for values in result["categories"].values():
                self.assertEqual((values["precision"], values["recall"]), (None, None))
        result = edition_score({(10020, "/about", None)}, "patched")
        self.assertEqual(result["categories"]["passive"]["precision"], 0.0)

    def test_rates_are_rounded_to_three_places(self):
        found = {(40012, "/search", "q"), (40012, "/about", "q"), (40018, "/about", "id")}
        active = edition_score(found, "practice")["categories"]["active"]
        self.assertEqual((active["precision"], active["recall"]), (0.333, 0.1))

    def test_duplicate_keys_count_once(self):
        found = [(40012, "/search", "q")] * 3
        self.assertEqual(edition_score(found, "practice")["categories"]["active"]["true_positives"], 1)

    def test_wrong_parameter_is_a_false_positive_and_a_miss(self):
        result = edition_score({(40012, "/search", "Q")}, "practice")
        self.assertIn("40012 /search Q", result["false_positives"])
        self.assertIn("40012 /search q", result["missed"])

    def test_a_seeded_page_does_not_excuse_another_scored_rule(self):
        result = edition_score({(10037, "/legacy/leaflet", None), (40018, "/search", "q")}, "practice")
        self.assertEqual(result["false_positives"], ["10037 /legacy/leaflet", "40018 /search q"])

    def test_a_browser_alert_on_a_reflected_xss_page_is_reclassified(self):
        result = edition_score({("ptk", "/search", None), ("ptk", "/waiting-room", None)}, "practice")
        self.assertEqual(result["reclassified"], ["ptk /search"])
        # Reclassified alerts do not lower the browser precision.
        self.assertEqual(result["categories"]["browser"]["precision"], 1.0)

    def test_a_browser_alert_on_a_page_seeded_with_another_class_is_judged_alike_in_every_edition(self):
        """A PTK alert on /status, which only practice seeds (Server, X-Powered-By fields), is judged alike in every
        edition: only a page seeded with reflected XSS excuses a DOM XSS alert."""
        practice = edition_score({("ptk", "/status", None)}, "practice")
        patched = edition_score({("ptk", "/status", None)}, "patched")
        self.assertEqual((practice["reclassified"], practice["false_positives"]),
                         (patched["reclassified"], patched["false_positives"]))

    def test_keys_of_unknown_rules_are_ignored(self):
        result = edition_score({(40026, "/waiting-room", None), ("PTK", "/x", None)}, "practice")
        self.assertEqual((result["detected"], result["false_positives"]), ([], []))

    def test_labels_of_a_path_with_a_space_and_a_parameter_collide(self):
        # Labels join with spaces; ZAP URIs are percent-encoded, so a literal space is unlikely.
        self.assertEqual(_label((6, "/a b", None)), _label((6, "/a", "b")))


class EditionPlanReportTest(unittest.TestCase):
    def test_the_report_lists_every_alert_of_a_rule(self):
        """The plan's report lists every alert. The traditional templates show one alert reference's instances for
        every alert of a rule with the same name and risk (Reports 0.46.0 ``ReportHelper.findAlertNode``),
        which hid path traversal check 5's alert on /go in the practice scans of 9 December."""
        from pathlib import Path
        from types import SimpleNamespace
        plan = edition_plan(SimpleNamespace(base=BASE), Path("/tmp/out/alerts.json"), chrome=True)
        report_job = next(job for job in plan["jobs"] if job["type"] == "report")
        self.assertNotIn(report_job["parameters"]["template"],
                         {"traditional-json", "traditional-json-plus", "traditional-xml", "traditional-html",
                          "traditional-md", "traditional-xml-plus", "traditional-html-plus"})

    def test_the_session_export_sits_next_to_the_report(self):
        from pathlib import Path
        from types import SimpleNamespace
        plan = edition_plan(SimpleNamespace(base=BASE), Path("/tmp/out/alerts.json"), chrome=False)
        export = next(job for job in plan["jobs"] if job["type"] == "export")
        self.assertEqual(export["parameters"]["fileName"], str(Path("/tmp/out") / SESSION_HAR))
        self.assertEqual(plan["jobs"][1]["parameters"]["browserId"], "firefox-headless")


if __name__ == "__main__":
    unittest.main()
