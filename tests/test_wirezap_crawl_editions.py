"""The crawl edition runner grades captures against the site, and its gate flags regressions."""

from contextlib import nullcontext
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import benchmark_wirezap_crawl_editions as runner
import check_wirezap_crawl_gate as gate
import summarize_wirezap_crawl_comparison as comparison
from fixture_wirezap_museum_editions import EDITIONS, MEMBER, SIGN_OUT, edition_site, eligible
from test_wirezap_museum_benchmark import visit
from test_wirezap_museum_editions import request
from test_wirezap_site_pair_evidence import DOC, seed


def run(site, entries, *, engine="spider", signed_in=False, stop="finished", code=0):
    plans = []

    def launch(plan, *args, **kwargs):
        plans.append(plan)
        if entries is not None:
            Path(plan["jobs"][-1]["parameters"]["fileName"]).write_text(
                json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")
        return stop, code

    with patch.object(runner, "edition_site", return_value=nullcontext(site)), \
            patch.object(runner, "launch_fixture_plan", side_effect=launch):
        row = runner.measure(Path("installation"), Path("chrome"), site.edition, engine, chrome=True,
                             signed_in=signed_in)
    return row, plans[0]


class CrawlRunnerTest(unittest.TestCase):
    def test_plans_scope_the_two_museum_origins_and_sign_in_only_when_asked(self):
        with edition_site("members", named_hosts=True) as site, TemporaryDirectory() as tmp:
            anonymous = runner.plan(site, "spider", Path(tmp) / "a.har")
            context = anonymous["env"]["contexts"][0]
            self.assertEqual(len(context["includePaths"]), 2)
            self.assertFalse(any("ferry" in path for path in context["includePaths"]))
            self.assertNotIn("authentication", context)
            self.assertNotIn("user", anonymous["jobs"][0]["parameters"])
            self.assertEqual(anonymous["jobs"][0]["parameters"]["maxDuration"], 3)
            signed = runner.plan(site, "spiderClient", Path(tmp) / "b.har", chrome=True, minutes=5, signed_in=True)
            context = signed["env"]["contexts"][0]
            self.assertEqual(signed["jobs"][0]["parameters"]["user"], "friend")
            self.assertEqual(signed["jobs"][0]["parameters"]["browserId"], "chrome-headless")
            self.assertEqual(context["users"], [{"name": "friend", "credentials": dict(MEMBER)}])
            # The browser spiders sign in in the browser, the Traditional Spider with a form user.
            self.assertEqual(context["authentication"]["method"], "browser")
            self.assertEqual(context["authentication"]["parameters"]["browserId"], "chrome-headless")
            self.assertEqual(context["authentication"]["parameters"]["loginPageUrl"], site.base + "/friends/sign-in")
            signed = runner.plan(site, "spider", Path(tmp) / "c.har", signed_in=True)
            context = signed["env"]["contexts"][0]
            self.assertEqual(context["authentication"]["method"], "form")
            body = context["authentication"]["parameters"]["loginRequestBody"]
            self.assertEqual(body, "csrf_token=wirezap-csrf-placeholder&username={%username%}&password={%password%}")
            verification = context["authentication"]["verification"]
            self.assertEqual(verification["loggedOutRegex"], r'\Qid="friends-sign-in"\E')
            self.assertRegex(site.base + SIGN_OUT, context["excludePaths"][0])
            self.assertNotRegex(site.base + "/friends/sign-in", context["excludePaths"][0])

    def test_grades_pages_controls_missing_urls_traps_and_scope(self):
        with edition_site("traps", named_hosts=True) as site:
            entries = [visit(site, "museum", path, headers=DOC) for path in (
                "/", "/whats-on/calendar/2026-12", "/whats-on/calendar/2027-01", "/archive/", "/archive/catalogue/",
                "/exhibitions/1998-catalogue", "/exhibitions/1998-catalogue.", "/exhibitions/autumn-preview",
                "/favicon.ico")]
            entries += [seed(site.base + "/archive"), seed(site.base + "/whats-on/calendar")]
            visit(site, "ferry", "/timetable")
            row, plan = run(site, entries, engine="spiderClient")
        self.assertEqual(row["status"], "measured", row.get("reason"))
        self.assertEqual(row["http"], ["archive", "autumn-preview", "calendar", "home", "old-catalogue"])
        self.assertEqual(row["documents"], row["http"])
        self.assertEqual(row["control_hits"], ["autumn-preview"])
        self.assertEqual(row["not_found"], ["museum /exhibitions/1998-catalogue."])
        self.assertEqual(row["trap_requests"], {"calendar": 1, "soft-404": 1, "tokens": 0})
        # The browser's own icon request is not a URL the crawler made up.
        self.assertEqual((row["out_of_scope_requests"], row["origin_requests"]), (1, 9))
        self.assertEqual(len(row["missing"]), len(eligible("traps")) - 4)
        self.assertEqual(row["eligible"], 21)
        # The patched launcher writes no job line, so the run's time is unknown and not a time limit.
        self.assertEqual((row["job_seconds"], row["time_limited"]), (None, False))

    def test_an_unexported_exchange_or_unknown_receipt_is_not_a_measurement(self):
        with edition_site("classic", named_hosts=True) as site:
            entries = [visit(site, "museum", "/")]
            visit(site, "museum", "/visit")
            row, _ = run(site, entries)
        self.assertEqual((row["status"], row["reason"]), ("incomplete", "missing_exported_exchange"))
        with edition_site("classic", named_hosts=True) as site:
            row, _ = run(site, [], stop="timeout", code=None)
        self.assertEqual(row["reason"], "runner_incomplete")
        with edition_site("classic", named_hosts=True) as site:
            entries = [visit(site, "museum", "/visit")]
            row, _ = run(site, entries)
        self.assertEqual(row["reason"], "missing_entrance")

    def test_a_signed_in_capture_may_lack_only_the_responses_that_made_zap_sign_in_again(self):
        with edition_site("members", named_hosts=True) as site:
            entries = [visit(site, "museum", "/")]
            visit(site, "museum", "/friends/sign-in")
            visit(site, "museum", "/friends/account")
            row, _ = run(site, entries, signed_in=True)
        self.assertEqual(row["status"], "measured", row.get("reason"))
        self.assertEqual(row["reauthentications"], 2)
        self.assertEqual(row["member_pages"], [])
        self.assertEqual(row["eligible"], 22)
        with edition_site("members", named_hosts=True) as site:
            entries = [visit(site, "museum", "/")]
            visit(site, "museum", "/friends/sign-in")
            row, _ = run(site, entries, signed_in=False)
        self.assertEqual(row["reason"], "missing_exported_exchange")
        # ZAP can keep one sign-in exchange under two history types: an exact copy is one exchange.
        with edition_site("members", named_hosts=True) as site:
            form = visit(site, "museum", "/friends/sign-in")
            copy = {**form, "_zapMessageId": 9, "_zapMessageType": 15,
                    "response": {**form["response"], "cookies": [{"name": "friends_csrf", "expires": "later"}]}}
            entries = [visit(site, "museum", "/"), form, copy]
            row, _ = run(site, entries, signed_in=True)
            self.assertEqual((row["status"], row["duplicate_records"]), ("measured", 1))
            changed = {**form, "response": {**form["response"], "status": 404}}
            row, _ = run(site, entries[:2] + [changed], signed_in=True)
            self.assertEqual(row["reason"], "unmatched_receipt")
            row, _ = run(site, entries, signed_in=False)
            self.assertEqual(row["reason"], "unmatched_receipt")
        with edition_site("members", named_hosts=True) as site:
            entries = [visit(site, "museum", "/")]
            visit(site, "museum", "/friends/")
            row, _ = run(site, entries, signed_in=True)
        self.assertEqual(row["reason"], "missing_exported_exchange")

    def test_counts_sign_ins_lockouts_and_requests_to_the_excluded_sign_out(self):
        with edition_site("members", named_hosts=True) as site:
            form = visit(site, "museum", "/friends/sign-in")
            cookie = [h["value"] for h in form["response"]["headers"] if h["name"] == "Set-Cookie"][0]
            cookie = cookie.partition(";")[0]
            token = form["response"]["content"]["text"].split('name="csrf_token" value="')[1].split('"')[0]
            headers = {"Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"}
            for password in ["wrong"] * 10 + [MEMBER["password"]]:
                body = urlencode({"csrf_token": token, "username": "friend", "password": password})
                request(site, "museum", "/friends/sign-in", method="POST", headers=headers, body=body)
            facts = runner.site_facts(site, site.arrivals(), signed_in=True)
        self.assertEqual(facts["sign_ins"], {"succeeded": 0, "failed": 10, "refused": 1})
        self.assertEqual(facts["lockouts"], 1)
        with edition_site("members", named_hosts=True) as site:
            visit(site, "museum", SIGN_OUT)
            self.assertEqual(runner.site_facts(site, site.arrivals(), signed_in=True)["excluded_requests"], 1)
            self.assertEqual(runner.site_facts(site, site.arrivals(), signed_in=False)["excluded_requests"], 0)

    def test_only_members_runs_signed_in(self):
        self.assertEqual(list(runner.runs(["classic", "members"], ["spider"], True)),
                         [("classic", "spider", False), ("members", "spider", False), ("members", "spider", True)])
        self.assertEqual(list(runner.runs(["members"], ["spider"], False)), [("members", "spider", False)])
        with self.assertRaises(ValueError):
            runner.measure(Path("i"), Path("b"), "classic", "spider", signed_in=True)


def row(**changes):
    base = {"record": "crawl_edition", "edition": "traps", "engine": "spider", "signed_in": False,
            "browser": "firefox", "status": "measured", "eligible": 20, "http": ["home", "visit", "archive"],
            "missing": ["calendar"], "control_hits": [], "not_found": ["museum /robots.txt"], "not_found_count": 1,
            "out_of_scope_requests": 0, "excluded_requests": 0, "lockouts": 0, "origin_requests": 40,
            "elapsed_seconds": 20, "trap_requests": {"calendar": 8, "soft-404": 4, "tokens": 4},
            "time_limited": False, "job_seconds": 5, "minutes": 5, "config": [], "documents": []}
    return {**base, **changes}


class CrawlGateTest(unittest.TestCase):
    def setUp(self):
        self.baseline = gate.build_baseline([row(), row(http=["home", "visit"], missing=["archive", "calendar"],
                                                        trap_requests={"calendar": 9, "soft-404": 4, "tokens": 5})])

    def test_baseline_keeps_pages_every_run_reached_and_the_worst_counts(self):
        recorded = self.baseline["runs"]["traps/spider/anonymous"]
        self.assertEqual(self.baseline["browser"], "firefox")
        self.assertEqual((recorded["reached"], recorded["flaky"], recorded["never_reached"]),
                         (["home", "visit"], ["archive"], ["calendar"]))
        self.assertEqual(recorded["most"]["trap:calendar"], 9)
        with self.assertRaises(ValueError):
            gate.build_baseline([row(), row(status="incomplete")])
        with self.assertRaises(ValueError):
            gate.build_baseline([row(), row(browser="chrome")])

    def test_flags_each_kind_of_regression(self):
        recorded = self.baseline["runs"]["traps/spider/anonymous"]
        cases = {
            "missed visit": row(http=["home"]),
            "requested control page autumn-preview": row(control_hits=["autumn-preview"]),
            "requested a URL that does not exist: museum /x.": row(not_found=["museum /robots.txt", "museum /x."]),
            "1 requests outside the scan's origins (at most 0 recorded)": row(out_of_scope_requests=1),
            "2 requests to the excluded sign-out link (at most 0 recorded)": row(excluded_requests=2),
            "1 sign-in lockouts (at most 0 recorded)": row(lockouts=1),
            "20 requests in the calendar trap (at most 9 recorded)": row(trap_requests={"calendar": 20}),
            "91 requests at the site (at most 40 recorded)": row(origin_requests=91),
            "the run did not complete (unmatched_receipt)": row(status="incomplete", reason="unmatched_receipt"),
        }
        for message, current in cases.items():
            with self.subTest(message=message):
                self.assertEqual(gate.compare(current, recorded)[0], [message])
        # A count may grow to twice the largest recorded one, or by a fixed margin, whichever is more.
        self.assertEqual(gate.compare(row(trap_requests={"calendar": 19}, origin_requests=90), recorded), ([], []))

    def test_a_crawler_that_asks_for_the_maze_aliases_again_regresses(self):
        # The Adaptive Spider asks for the exhibition list once: 0 aliases. Both aliases, even twice each, stay
        # under the slack of an endless trap; they are a regression all the same.
        maze = gate.build_baseline([row(edition="maze", trap_requests={"aliases": 0})])
        recorded = maze["runs"]["maze/spider/anonymous"]
        self.assertEqual(gate.compare(row(edition="maze", trap_requests={"aliases": 1}), recorded)[0], [])
        self.assertEqual(gate.compare(row(edition="maze", trap_requests={"aliases": 2}), recorded)[0],
                         ["2 requests in the aliases trap (at most 0 recorded)"])
        # A spider that always asks for both is held to what it was recorded asking.
        classic = gate.build_baseline([row(edition="maze", trap_requests={"aliases": 4})])["runs"]
        self.assertEqual(gate.compare(row(edition="maze", trap_requests={"aliases": 5}),
                                      classic["maze/spider/anonymous"])[0], [])
        self.assertEqual(len(gate.compare(row(edition="maze", trap_requests={"aliases": 6}),
                                          classic["maze/spider/anonymous"])[0]), 1)

    def test_a_run_that_stops_at_its_time_limit_is_judged_by_how_many_pages_it_reached(self):
        limited = [row(time_limited=True, http=["home", "visit", "archive", "calendar"], missing=[]),
                   row(time_limited=True, http=["home", "contact", "archive", "visit"], missing=["calendar"])]
        recorded = gate.build_baseline(limited)["runs"]["traps/spider/anonymous"]
        self.assertEqual((recorded["time_limited_runs"], recorded["least_reached"]), (2, 4))
        # Other pages in a different order pass; more than two pages fewer than the fewest recorded do not.
        self.assertEqual(gate.compare(row(time_limited=True, http=["home", "shop"]), recorded), ([], []))
        self.assertEqual(gate.compare(row(time_limited=True, http=["home"]), recorded)[0],
                         ["reached 1 pages before its time limit (at least 4 recorded)"])
        self.assertIn("finished before its time limit, which no recorded run did",
                      gate.compare(row(http=["home", "visit"]), recorded)[1])
        # Where no recorded run stopped at the limit, a run that does regresses even with every page.
        recorded = self.baseline["runs"]["traps/spider/anonymous"]
        self.assertEqual(gate.compare(row(time_limited=True), recorded)[0],
                         ["stopped at its time limit, which no recorded run did"])
        with self.assertRaises(ValueError), TemporaryDirectory() as tmp:
            results = Path(tmp) / "rows.jsonl"
            results.write_text(json.dumps({k: v for k, v in row().items() if k != "time_limited"}) + "\n")
            gate.read_rows(results)

    def test_reads_the_spider_job_time_from_the_automation_log(self):
        log = ("Job spider started\nJob spiderClient finished, time taken: 00:05:02\nJob export started\n"
               "Job export finished, time taken: 00:00:00\n")
        self.assertEqual(runner.job_seconds(log), 302)
        self.assertEqual(runner.job_seconds("Job spider finished, time taken: 01:00:09\n"), 3609)
        self.assertIsNone(runner.job_seconds("Job spiderClient started\n"))
        self.assertIsNone(runner.job_seconds(log + log))
        self.assertIsNone(runner.job_seconds("Job spider finished, time taken: 00:5:02\n"))

    def test_lists_improvements(self):
        recorded = self.baseline["runs"]["traps/spider/anonymous"]
        regressions, improvements = gate.compare(row(http=["home", "visit", "archive", "calendar"], not_found=[]),
                                                 recorded)
        self.assertEqual(regressions, [])
        self.assertEqual(improvements, ["reached calendar", "no longer requested: museum /robots.txt"])

    def test_summary_fails_on_a_missing_run_another_browser_or_no_baseline(self):
        text, failed = gate.summary([row()], self.baseline, "rows.jsonl")
        self.assertFalse(failed)
        self.assertIn("| traps/spider/anonymous | 3/20 (2) |", text)
        self.assertTrue(gate.summary([row(browser="chrome")], self.baseline, "r")[1])
        self.assertTrue(gate.summary([row(engine="spiderClient")], self.baseline, "r")[1])
        self.assertTrue(gate.summary([row(), row(http=["home"])], self.baseline, "r")[1])

    def test_command_line_writes_and_checks_a_baseline(self):
        with TemporaryDirectory() as tmp:
            results, baseline = Path(tmp) / "rows.jsonl", Path(tmp) / "baseline.json"
            results.write_text("\n".join(json.dumps(r) for r in (row(), row())) + "\n", encoding="utf-8")
            with patch("sys.stdout", io.StringIO()):
                self.assertEqual(gate.main(["--write", str(results), str(baseline), "--note", "test"]), 0)
                self.assertEqual(gate.main([str(results), str(baseline)]), 0)
            results.write_text(json.dumps(row(http=["home"])) + "\n", encoding="utf-8")
            with patch("sys.stdout", io.StringIO()) as out:
                self.assertEqual(gate.main([str(results), str(baseline)]), 1)
            self.assertIn("missed archive", out.getvalue())
            results.write_text('{"record": "other"}\n', encoding="utf-8")
            with patch("sys.stderr", io.StringIO()):
                self.assertEqual(gate.main([str(results), str(baseline)]), 2)


class RecordedBaselineTest(unittest.TestCase):
    """Each checked-in baseline is what --write makes of its recorded rows, and covers every run CI makes."""

    def test_baselines_come_from_their_recorded_rows(self):
        root = Path(__file__).resolve().parents[1]
        expected = {f"{edition}/{engine}/{state}" for edition in EDITIONS
                    for engine in ("spider", "spiderClient") for state in ("anonymous", "signed-in")
                    if state == "anonymous" or edition == "members"}
        for browser in ("chrome", "firefox"):
            baseline_file = root / f"tests/fixtures/crawl-baseline-{browser}.json"
            if browser == "firefox" and not baseline_file.exists():
                continue
            with self.subTest(browser=browser):
                # One file of rows per browser, named for it and the day the runs were made.
                (rows,) = sorted((root / "docs/benchmarks").glob(f"crawl-editions-{browser}-*.jsonl"))
                baseline = json.loads(baseline_file.read_text(encoding="utf-8"))
                recorded = gate.read_rows(rows)
                self.assertEqual(gate.build_baseline(recorded, baseline["note"]), baseline)
                self.assertEqual(set(baseline["runs"]), expected)
                self.assertTrue(all(run["runs"] >= 2 for run in baseline["runs"].values()))
                self.assertEqual(gate.summary(recorded, baseline, rows)[1], False)

    def test_the_adaptive_spiders_baseline_comes_from_its_recorded_rows(self):
        # The Adaptive Spider is opt-in for users. CI crawls with it in a step of its own (--engine
        # spiderAdaptive) and gates it against a file of its own; it drives no browser, so its rows and
        # baseline say "none", and the browsers' baselines must not name it.
        root = Path(__file__).resolve().parents[1]
        expected = {f"{edition}/spiderAdaptive/{state}" for edition in EDITIONS
                    for state in ("anonymous", "signed-in") if state == "anonymous" or edition == "members"}
        (rows,) = sorted((root / "docs/benchmarks").glob("crawl-editions-adaptive-*.jsonl"))
        baseline = json.loads((root / "tests/fixtures/crawl-baseline-adaptive.json").read_text(encoding="utf-8"))
        recorded = gate.read_rows(rows)
        self.assertEqual(gate.build_baseline(recorded, baseline["note"]), baseline)
        self.assertEqual(baseline["browser"], "none")
        self.assertEqual(set(baseline["runs"]), expected)
        self.assertTrue(all(run["runs"] >= 2 for run in baseline["runs"].values()))
        self.assertEqual(gate.summary(recorded, baseline, rows)[1], False)
        for browser in ("chrome", "firefox"):
            other = root / f"tests/fixtures/crawl-baseline-{browser}.json"
            if other.exists():
                runs = json.loads(other.read_text(encoding="utf-8"))["runs"]
                self.assertFalse([name for name in runs if "/spiderAdaptive/" in name])


class ComparisonTest(unittest.TestCase):
    """The side-by-side table of the spiders from one run's rows."""

    def test_tabulates_each_spider_per_edition_with_ranges(self):
        rows = [row(engine="spiderAdaptive", browser="none", http=["home", "visit", "archive", "calendar"],
                    origin_requests=36, trap_requests={"calendar": 3}, elapsed_seconds=12, peak_rss_mb=640),
                row(), row(http=["home", "visit"], origin_requests=44, time_limited=True, elapsed_seconds=31),
                row(engine="spiderClient", status="incomplete"),
                row(edition="members", signed_in=True, eligible=22, http=["home"], trap_requests={})]
        text = comparison.summary(rows)
        self.assertIn("5 runs from one session (Adaptive: none; Client: firefox; Traditional: firefox)", text)
        self.assertIn("| traps | Traditional | 2 | 2-3/20 | 40-44 | 16 | 1 | 0 | 1 | 20-31 | - |", text)
        self.assertIn("| traps | Client | 1 | incomplete | | | | | | | |", text)
        self.assertIn("| traps | Adaptive | 1 | 4/20 | 36 | 3 | 1 | 0 | 0 | 12 | 640 |", text)
        self.assertIn("| members (signed in) | Traditional | 1 | 1/22 | 40 | 0 | 1 | 0 | 0 | 20 | - |", text)
        lines = text.splitlines()
        self.assertLess(lines.index(next(line for line in lines if "| traps | Traditional" in line)),
                        lines.index(next(line for line in lines if "| traps | Adaptive" in line)))
        # A control page is no coverage.
        self.assertIn("| traps | Adaptive | 1 | 3/20 |",
                      comparison.summary([row(engine="spiderAdaptive", browser="none",
                                              http=["home", "visit", "archive", "calendar"],
                                              control_hits=["calendar"])]))

    def test_command_line_reads_several_files_and_refuses_unreadable_rows(self):
        with TemporaryDirectory() as tmp:
            first, second, bad = Path(tmp) / "a.jsonl", Path(tmp) / "b.jsonl", Path(tmp) / "bad.jsonl"
            first.write_text(json.dumps(row()) + "\n", encoding="utf-8")
            second.write_text(json.dumps(row(engine="spiderAdaptive", browser="none")) + "\n", encoding="utf-8")
            bad.write_text(json.dumps({"record": "crawl_edition"}) + "\n", encoding="utf-8")
            out = io.StringIO()
            with patch("sys.stdout", out):
                self.assertEqual(comparison.main([str(first), str(second)]), 0)
            self.assertIn("| traps | Adaptive | 1 |", out.getvalue())
            with patch("sys.stderr", io.StringIO()):
                self.assertEqual(comparison.main([str(bad)]), 2)


class AdaptiveRowTest(unittest.TestCase):
    def test_an_adaptive_row_names_no_browser(self):
        # It fetches over HTTP: a row that named the installed Firefox would claim a browser crawl.
        with edition_site("classic", named_hosts=False) as site, \
                patch.object(runner, "edition_site", return_value=nullcontext(site)), \
                patch.object(runner, "run_adaptive",
                             return_value={"runner_stop": "launch_error", "exit_code": None, "views": {}}):
            adaptive = runner.measure(Path("installation"), Path("firefox"), "classic", runner.ADAPTIVE_ENGINE)
        self.assertEqual(adaptive["browser"], "none")
        self.assertEqual(adaptive["status"], "incomplete")
        self.assertNotIn("seed", adaptive)
        site = edition_site("classic", named_hosts=False)
        with site as served:
            spider, _ = run(served, None, stop="launch_error", code=None)
        self.assertEqual(spider["browser"], "chrome")


    def test_a_seed_reaches_the_adaptive_scan_and_its_row(self):
        # Unseeded crawls order their frontier at random: one run probes a directory for soft 404s, the next
        # does not, and the gate would call that a regression.
        stopped = {"runner_stop": "launch_error", "exit_code": None, "views": {}}
        with edition_site("classic", named_hosts=False) as site, \
                patch.object(runner, "edition_site", return_value=nullcontext(site)), \
                patch.object(runner, "run_adaptive", return_value=stopped) as run_adaptive:
            adaptive = runner.measure(Path("installation"), Path("firefox"), "classic", runner.ADAPTIVE_ENGINE,
                                      seed=7)
        self.assertEqual(run_adaptive.call_args.kwargs["seed"], 7)
        self.assertEqual(adaptive["seed"], 7)


if __name__ == "__main__":
    unittest.main()
