"""Edge cases of the crawl gate and of the site facts it compares: thresholds, flaky pages, time limits and keys."""

import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import benchmark_wirezap_crawl_editions as runner
import check_wirezap_crawl_gate as gate
from fixture_wirezap_museum_editions import edition_site, eligible
from test_wirezap_crawl_edges_routes import send

TRAPS = sorted(eligible("traps"))


def row(**changes):
    """A measured traps/spiderClient row that reached every eligible page."""
    base = {"record": "crawl_edition", "edition": "traps", "engine": "spiderClient", "signed_in": False,
            "browser": "chrome", "status": "measured", "minutes": 5, "config": [], "eligible": len(TRAPS),
            "http": TRAPS, "documents": TRAPS, "missing": [], "control_hits": [], "not_found": [],
            "not_found_count": 0, "out_of_scope_requests": 0, "excluded_requests": 0, "lockouts": 0,
            "origin_requests": 100, "elapsed_seconds": 200, "job_seconds": 150, "time_limited": False,
            "trap_requests": {"calendar": 8, "soft-404": 4, "tokens": 4}}
    out = {**base, **changes}
    if "http" in changes and "missing" not in changes:
        out["missing"] = sorted(set(TRAPS) - set(out["http"]))
    return out


def without(*pages):
    return [page for page in TRAPS if page not in pages]


def recorded(*rows):
    baseline = gate.build_baseline(list(rows))
    (only,) = baseline["runs"].values()
    return only


class ThresholdTest(unittest.TestCase):
    def test_counts_regress_one_past_their_limit_and_not_at_it(self):
        base = recorded(row(), row(origin_requests=80, trap_requests={"calendar": 3, "soft-404": 0, "tokens": 1}))
        for name, at, past in (("origin_requests", 200, 201),       # max(2 x 100, 100 + 50)
                               ("not_found_count", 10, 11)):         # max(2 x 0, 0 + 10)
            with self.subTest(name=name):
                self.assertEqual(gate.compare(row(**{name: at}), base)[0], [])
                self.assertEqual(len(gate.compare(row(**{name: past}), base)[0]), 1)
        for family, at in (("calendar", 18), ("soft-404", 14), ("tokens", 14)):  # max(2m, m + 10)
            with self.subTest(family=family):
                traps = {"calendar": 8, "soft-404": 4, "tokens": 4}
                self.assertEqual(gate.compare(row(trap_requests={**traps, family: at}), base)[0], [])
                self.assertEqual(gate.compare(row(trap_requests={**traps, family: at + 1}), base)[0],
                                 [f"{at + 1} requests in the {family} trap (at most {traps[family]} recorded)"])
        # Leaving the origins, requesting the excluded sign-out link and locking the form have no slack at all.
        for name in ("out_of_scope_requests", "excluded_requests", "lockouts"):
            with self.subTest(name=name):
                self.assertEqual(len(gate.compare(row(**{name: 1}), base)[0]), 1)

    def test_a_trap_family_the_baseline_lacks_may_grow_to_the_fixed_slack(self):
        base = recorded(row(trap_requests={"calendar": 8}))
        self.assertNotIn("trap:soft-404", base["most"])
        self.assertEqual(gate.compare(row(trap_requests={"soft-404": 10}), base)[0], [])
        self.assertEqual(len(gate.compare(row(trap_requests={"soft-404": 11}), base)[0]), 1)

    def test_a_trap_family_the_row_lacks_is_not_checked(self):
        # Fail-open, but only for a malformed row: site_facts always lists every family for the traps edition.
        base = recorded(row(trap_requests={"calendar": 8, "soft-404": 4, "tokens": 4}))
        self.assertEqual(gate.compare(row(trap_requests={}), base), ([], []))
        with edition_site("traps") as site:
            families = runner.site_facts(site, (), False)["trap_requests"]
            self.assertEqual(set(families), {"calendar", "soft-404", "tokens"})


class BaselineShapeTest(unittest.TestCase):
    def test_rows_with_missing_keys_or_mixed_browsers_stop_the_gate(self):
        with TemporaryDirectory() as tmp:
            results, baseline = Path(tmp) / "rows.jsonl", Path(tmp) / "baseline.json"
            for rows in ([{k: v for k, v in row().items() if k != "trap_requests"}],
                         [{k: v for k, v in row().items() if k != "time_limited"}],
                         [row(), row(browser="firefox")],
                         [row(status="incomplete", reason="unmatched_receipt")]):
                results.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
                with self.subTest(rows=len(rows)), patch("sys.stderr", io.StringIO()), \
                        patch("sys.stdout", io.StringIO()):
                    self.assertEqual(gate.main(["--write", str(results), str(baseline)]), 2)
            results.write_text(json.dumps(row()) + "\n", encoding="utf-8")
            with patch("sys.stdout", io.StringIO()):
                self.assertEqual(gate.main(["--write", str(results), str(baseline)]), 0)
            # A measured row missing a count stops the check, rather than passing it.
            results.write_text(json.dumps({k: v for k, v in row().items() if k != "lockouts"}) + "\n",
                               encoding="utf-8")
            with patch("sys.stderr", io.StringIO()), patch("sys.stdout", io.StringIO()):
                self.assertEqual(gate.main([str(results), str(baseline)]), 2)

    def test_read_rows_skips_blank_lines_and_names_the_line_of_a_foreign_row(self):
        with TemporaryDirectory() as tmp:
            results = Path(tmp) / "rows.jsonl"
            results.write_text("\n" + json.dumps(row()) + "\n  \n" + json.dumps(row(engine="spider")) + "\n",
                               encoding="utf-8")
            self.assertEqual([r["engine"] for r in gate.read_rows(results)], ["spiderClient", "spider"])
            for line in (json.dumps({**row(), "record": "museum"}), json.dumps([row()])):
                results.write_text(json.dumps(row()) + "\n" + line + "\n", encoding="utf-8")
                with self.subTest(line=line[:30]), self.assertRaisesRegex(ValueError,
                                                                          "^line 2 is not a crawl edition row$"):
                    gate.read_rows(results)

    def test_an_empty_baseline_fails_every_run(self):
        text, failed = gate.summary([row()], {"note": "", "browser": "chrome", "runs": {}}, "rows.jsonl")
        self.assertTrue(failed)
        self.assertIn("no baseline", text)

    def test_a_baseline_of_one_run_is_accepted_and_has_no_flaky_pages(self):
        base = recorded(row())
        self.assertEqual((base["runs"], base["flaky"], base["reached"]), (1, [], TRAPS))
        self.assertEqual(gate.compare(row(http=without("contact")), base)[0], ["missed contact"])

    def test_one_unlucky_baseline_run_stops_a_page_being_checked(self):
        # Nine of ten recorded runs reached the contact page: it is flaky, and a run may miss it from then on.
        base = recorded(*[row()] * 9, row(http=without("contact")))
        self.assertEqual(base["flaky"], ["contact"])
        self.assertEqual(gate.compare(row(http=without("contact")), base), ([], []))

    def test_runs_with_another_time_budget_or_settings_are_not_one_baseline(self):
        """Runs with another time budget or other --config settings are not pooled into one baseline, and a run
        whose settings differ from its baseline's regresses."""
        with self.assertRaises(ValueError):
            gate.build_baseline([row(), row(minutes=1, http=without("contact", "printable"))])
        base = recorded(row())
        regressions, _ = gate.compare(row(config=["wirezap.crawl.reuse.browserReads=false"]), base)
        self.assertNotEqual(regressions, [])

    def test_pages_every_recorded_run_loaded_as_documents_must_stay_documents(self):
        # A browser that now reads a page only with a script, never opening it, loses the evidence that it rendered.
        base = recorded(row(), row(documents=without("contact")))
        self.assertEqual(base["documents"], without("contact"))
        self.assertEqual(gate.compare(row(documents=without("contact")), base), ([], []))
        self.assertEqual(gate.compare(row(documents=without("contact", "visit")), base)[0],
                         ["reached visit but no longer loaded it as a document"])
        # A page missed altogether is one regression, not two.
        self.assertEqual(gate.compare(row(http=without("visit"), documents=without("visit")), base)[0],
                         ["missed visit"])
        # A run cut off by its time limit is judged by how many pages it loaded as documents.
        limited = recorded(row(time_limited=True), row(time_limited=True))
        floor = limited["least_documents"] - gate.TIME_LIMITED_PAGE_SLACK
        self.assertEqual(gate.compare(row(time_limited=True, documents=TRAPS[:floor]), limited)[0], [])
        self.assertEqual(gate.compare(row(time_limited=True, documents=TRAPS[:floor - 1]), limited)[0],
                         [f"reached {floor - 1} pages as documents before its time limit (at least "
                          f"{limited['least_documents']} recorded)"])


class SignInTest(unittest.TestCase):
    def members(self, **changes):
        return row(**{"edition": "members", "signed_in": True, "reauthentications": 0,
                      "sign_ins": {"succeeded": 1, "failed": 2, "refused": 0}, **changes})

    def test_a_signed_in_run_must_sign_in_and_not_fail_or_repeat_it_far_more_often(self):
        base = recorded(self.members(), self.members(sign_ins={"succeeded": 3, "failed": 1, "refused": 1},
                                                     reauthentications=2))
        self.assertEqual((base["least_sign_ins"], base["most"]["failed_sign_ins"], base["most"]["reauthentications"]),
                         (1, 2, 2))
        self.assertEqual(gate.compare(self.members(), base), ([], []))
        self.assertEqual(gate.compare(self.members(sign_ins={"succeeded": 0, "failed": 2, "refused": 0}), base)[0],
                         ["never signed in, which every recorded run did"])
        # max(2 x 2, 2 + 10) failed sign-ins and re-authentications pass; one more does not.
        self.assertEqual(gate.compare(self.members(sign_ins={"succeeded": 1, "failed": 12, "refused": 0},
                                                   reauthentications=12), base)[0], [])
        self.assertEqual(gate.compare(self.members(sign_ins={"succeeded": 1, "failed": 13, "refused": 0},
                                                   reauthentications=13), base)[0],
                         ["13 failed sign-ins (at most 2 recorded)",
                          "13 sign-ins again after being signed out (at most 2 recorded)"])

    def test_a_baseline_that_never_signed_in_does_not_ask_for_it(self):
        anonymous = row(edition="members", sign_ins={"succeeded": 0, "failed": 1, "refused": 0})
        base = recorded(anonymous, anonymous)
        self.assertEqual(base["least_sign_ins"], 0)
        self.assertNotIn("reauthentications", base["most"])
        self.assertEqual(gate.compare(anonymous, base), ([], []))


class NotFoundListTest(unittest.TestCase):
    def test_a_new_url_that_does_not_exist_is_flagged_even_past_the_fiftieth(self):
        """The row lists every missing URL, so a new one is flagged however many the baseline recorded."""
        with edition_site("traps", named_hosts=True) as site:
            for number in range(60):
                send(site, "museum", f"/missing/{number:03d}")
            before = runner.site_facts(site, site.arrivals(), False)
            send(site, "museum", "/zzz-new-missing-url")
            after = runner.site_facts(site, site.arrivals(), False)
        base = recorded(row(**{k: before[k] for k in ("not_found", "not_found_count")}))
        regressions, _ = gate.compare(row(**{k: after[k] for k in ("not_found", "not_found_count")}), base)
        self.assertIn("requested a URL that does not exist: museum /zzz-new-missing-url", regressions)


class TimeLimitTest(unittest.TestCase):
    """The lead's time-limit rule: when a recorded run stopped at its limit, coverage is checked by count."""

    def test_count_rule_boundary(self):
        base = recorded(row(time_limited=True, http=without("contact", "printable", "calendar", "archive")),
                        row(time_limited=True, http=without("printable", "calendar", "archive")))
        self.assertEqual((base["least_reached"], base["time_limited_runs"]), (len(TRAPS) - 4, 2))
        floor = base["least_reached"] - gate.TIME_LIMITED_PAGE_SLACK
        self.assertEqual(gate.compare(row(time_limited=True, http=TRAPS[:floor]), base)[0], [])
        self.assertEqual(gate.compare(row(time_limited=True, http=TRAPS[:floor - 1]), base)[0],
                         [f"reached {floor - 1} pages before its time limit (at least "
                          f"{base['least_reached']} recorded)"])
        # A run that finished in time is checked page by page, against the pages every recorded run reached.
        self.assertEqual(gate.compare(row(http=TRAPS[:floor]), base)[0],
                         [f"missed {page}" for page in sorted(set(base["reached"]) - set(TRAPS[:floor]))])

    def test_one_time_limited_run_does_not_excuse_a_run_that_finished(self):
        # Nine runs finished and reached every page; one ran out of time before the contact page.
        base = recorded(*[row()] * 9, row(time_limited=True, http=without("contact")))
        self.assertEqual((base["reached"], base["reached_in_time"]), (without("contact"), TRAPS))
        # A run that finishes must reach what every run that finished reached, the contact page included.
        self.assertEqual(gate.compare(row(http=without("contact", "collections")), base)[0],
                         ["missed collections", "missed contact"])
        # A run cut off by its time limit is judged by its count, as the recorded one was.
        self.assertEqual(gate.compare(row(time_limited=True, http=without("contact", "collections")), base)[0], [])

    def test_a_run_that_now_finishes_in_time_must_still_reach_every_page_the_cut_off_runs_reached(self):
        base = recorded(row(time_limited=True), row(time_limited=True))
        regressions, improvements = gate.compare(row(time_limited=False, http=without("contact", "printable")), base)
        self.assertEqual(regressions, ["missed contact", "missed printable"])
        self.assertIn("finished before its time limit, which no recorded run did", improvements)
        self.assertEqual(gate.compare(row(time_limited=False), base),
                         ([], ["finished before its time limit, which no recorded run did"]))

    def test_stopping_at_the_limit_when_no_recorded_run_did_is_a_regression_even_with_every_page(self):
        base = recorded(row(), row())
        self.assertEqual(gate.compare(row(time_limited=True), base)[0],
                         ["stopped at its time limit, which no recorded run did"])

    def test_the_count_rule_counts_only_eligible_pages(self):
        """The count rule counts eligible pages only; the grader credits a control page like any route."""
        base = recorded(row(time_limited=True, http=TRAPS + ["autumn-preview"], control_hits=["autumn-preview"]),
                        row(time_limited=True))
        self.assertEqual(base["least_reached"], len(TRAPS))
        lost = without("contact", "printable", "archive")
        regressions, _ = gate.compare(row(time_limited=True, http=lost + ["autumn-preview"], missing=sorted(
            set(TRAPS) - set(lost)), control_hits=["autumn-preview"]), base)
        self.assertNotEqual(regressions, [])

    def test_job_seconds_edges(self):
        line = "Job spiderClient finished, time taken: 00:05:00\n"
        self.assertEqual(runner.job_seconds(line), 300)
        self.assertEqual(runner.job_seconds("Job spiderAjax finished, time taken: 00:04:59\n"), 299)
        # Windows line ends defeat the pattern; measure() reads the log in text mode, which turns them into \n.
        self.assertIsNone(runner.job_seconds(line.replace("\n", "\r\n")))
        self.assertIsNone(runner.job_seconds("Job export finished, time taken: 00:05:00\n"))
        self.assertIsNone(runner.job_seconds(" " + line))


class SiteFactsTest(unittest.TestCase):
    def test_controls_count_for_any_method_and_a_wrong_host_is_a_missing_url(self):
        with edition_site("traps", named_hosts=True) as site:
            send(site, "museum", "/exhibitions/autumn-preview", method="HEAD")
            send(site, "museum", "/exhibitions/autumn-preview", method="POST", body=b"x")
            send(site, "museum", "/exhibitions/autumn-preview", host="127.0.0.1")
            send(site, "museum", "/favicon.ico")
            send(site, "collection", "/favicon.ico")
            send(site, "museum", "/favicon.ico?v=2")
            send(site, "ferry", "/missing")
            send(site, "ferry", "/missing", host="127.0.0.1")  # a 404 outside the scan is not the site's to count
            send(site, "museum", "/whats-on/calendar/2026-13")
            send(site, "museum", "/whats-on/calendar/2027-01")
            facts = runner.site_facts(site, site.arrivals(), False)
        self.assertEqual(facts["control_hits"], ["autumn-preview"])
        self.assertEqual(facts["not_found"], ["museum /favicon.ico?v=2", "museum /whats-on/calendar/2026-13",
                                              "museum <other>"])
        self.assertEqual(facts["out_of_scope_requests"], 2)
        self.assertEqual(facts["trap_requests"], {"calendar": 2, "soft-404": 0, "tokens": 0})
        self.assertNotIn("sign_ins", facts)

    def test_trap_counts_are_requests_not_distinct_urls(self):
        # A browser spider that replays its way back to a month, or reads it again with a script, adds to the count
        # as much as one that walks to a new month. The kept traps/spiderClient runs made 69-71 calendar requests
        # for 24 distinct months (about 46 navigations and 24 cors reads).
        with edition_site("traps", named_hosts=True) as site:
            for _ in range(3):
                send(site, "museum", "/whats-on/calendar/2027-01")
            send(site, "museum", "/whats-on/calendar/2027-01", headers=("Sec-Fetch-Mode: cors",))
            self.assertEqual(runner.site_facts(site, site.arrivals(), False)["trap_requests"]["calendar"], 4)

    def test_sign_out_requests_are_excluded_only_when_signed_in_and_only_on_the_museum(self):
        with edition_site("members", named_hosts=True) as site:
            for origin, target in (("museum", "/friends/sign-out"), ("museum", "/friends/sign-out?x=1"),
                                   ("museum", "/friends/sign-out/"), ("collection", "/friends/sign-out")):
                send(site, origin, target)
            self.assertEqual(runner.site_facts(site, site.arrivals(), True)["excluded_requests"], 2)
            self.assertEqual(runner.site_facts(site, site.arrivals(), False)["excluded_requests"], 0)


if __name__ == "__main__":
    unittest.main()
