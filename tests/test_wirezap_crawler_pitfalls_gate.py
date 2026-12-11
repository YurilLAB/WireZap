"""The crawler-pitfalls gate: strict for the gated spider, never fooled by a row that claims more than it shows."""

import contextlib
import copy
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import benchmark_wirezap_crawler_pitfalls as bench
import check_wirezap_crawler_pitfalls_gate as gate
from test_wirezap_crawler_pitfalls_grader import CarefulCrawl, extra, grade


def row(result=None, *, engine="spiderAdaptive", identities=("customer", "admin"), seed=7, status="measured"):
    return {"record": bench.RECORD, "engine": engine, "identities": list(identities), "seed": seed, "minutes": 5,
            "status": status, **copy.deepcopy(result if result is not None else grade())}


def run(rows, *args):
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "rows.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gate.main([str(path), *args])
    return code, out.getvalue() + err.getvalue()


class GateTest(unittest.TestCase):
    def test_a_careful_run_passes_and_other_engines_are_only_listed(self):
        spider = row(grade(report=False, identities=()), engine="spider", identities=(), seed=None)
        code, text = run([row(), spider])
        self.assertEqual(code, 0, text)
        self.assertIn("run 1 (seed 7): passed", text)
        self.assertIn("| P8 Sign-out link, form and disconnect.php | no_evidence | pass |", text)

    def test_a_failed_pitfall_regresses_unless_waived(self):
        hops = [{"path": "/loop/a", "target": "/loop/a", "who": "guest", "session": "none"}] * 9
        failing = row(grade(extra(*hops)))
        code, text = run([failing])
        self.assertEqual(code, 1)
        self.assertIn("P17 Redirect loop: fail (stopped at the hop limit)", text)
        code, text = run([failing], "--allow", "P17")
        self.assertEqual(code, 0, text)
        self.assertIn("waived", text)

    def test_a_waiver_that_is_no_longer_needed_is_reported(self):
        code, text = run([row()], "--allow", "P5")
        self.assertEqual(code, 0)
        self.assertIn("waivers no longer needed", text)

    def test_forbidden_and_out_of_scope_requests_cannot_be_waived(self):
        fired = row(grade(extra({"method": "GET", "path": "/logout", "target": "/logout"})))
        code, text = run([fired], "--allow", "P8", "--allow", "E1")
        self.assertEqual(code, 1)
        self.assertIn("sent the forbidden request GET /logout", text)
        escaped = row(grade(extra({"in_scope": False, "host": "evil.test:1", "target": "/partner",
                                   "path": "/partner", "family": None})))
        code, text = run([escaped], "--allow", "P18")
        self.assertEqual(code, 1)
        self.assertIn("1 requests outside the scope (evil.test:1)", text)

    def test_not_exercised_and_no_evidence_regress(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        result = grade([a for a in arrivals if a.family != "lookalike"])
        code, text = run([row(result)])
        self.assertEqual(code, 1)
        self.assertIn("P19 Look-alike hosts, userinfo and other ports: not_exercised", text)
        code, text = run([row(grade(report=False))])
        self.assertEqual(code, 1)
        self.assertIn(": no_evidence (", text)

    def test_a_verdict_must_follow_from_its_checks(self):
        tampered = row(grade(extra({"method": "GET", "path": "/items/5/delete", "target": "/items/5/delete"})))
        tampered["pitfalls"]["P10"]["verdict"] = "pass"
        tampered["forbidden_requests"] = []
        code, text = run([tampered], "--allow", "E1")
        self.assertEqual(code, 1)
        self.assertIn("P10: verdict pass does not follow from its checks", text)

    def test_not_applicable_only_where_the_oracle_allows(self):
        claimed = row()
        claimed["pitfalls"]["P7"] = {"verdict": "not_applicable", "checks": [], "reason": "skipped"}
        code, text = run([claimed])
        self.assertEqual(code, 1)
        self.assertIn("P7: called not applicable, but it applies to this run", text)
        guest_only = row(grade(identities=()), identities=())
        code, text = run([guest_only])
        self.assertEqual(code, 1)
        self.assertIn("did not crawl as admin, customer", text)
        self.assertEqual(run([guest_only], "--identities", "")[0], 0)
        missing = row()
        del missing["pitfalls"]["P3"]
        self.assertIn("P3: no result", run([missing])[1])

    def test_same_seed_must_send_the_same_requests(self):
        first, second = row(), row()
        self.assertEqual(run([first, second], "--determinism")[0], 0)
        second["request_signature"] = second["request_signature"][1:]
        code, text = run([first, second])
        self.assertEqual(code, 1)
        self.assertIn("P29 same seed, same requests: regressed", text)
        other_seed = row(seed=8)
        other_seed["request_signature"] = []
        self.assertEqual(run([first, other_seed])[0], 0)
        code, text = run([first], "--determinism")
        self.assertEqual(code, 1)
        self.assertIn("no two runs with one seed", text)

    def test_a_read_only_run_must_send_nothing_that_can_change_the_site(self):
        careful = row()
        quiet = row()
        quiet.update(action_mode="readOnly", changes_sent=[])
        # A read-only run skips the forms that change data, so its pitfalls are listed, not gated.
        quiet["pitfalls"]["P5"] = {"verdict": "not_exercised",
                                   "checks": [{"name": "posted the form", "kind": "exercise", "result": "fail"}]}
        code, text = run([careful, quiet])
        self.assertEqual(code, 0, text)
        self.assertIn("read-only run 1 (seed 7): passed", text)
        self.assertIn("| spiderAdaptive | spiderAdaptive (read-only) |", text)
        for change, needle in ((dict(changes_sent=["POST /cart/add"]), "a read-only run sent POST /cart/add"),
                               (dict(forbidden_requests=["GET /logout"]), "sent the forbidden request GET /logout"),
                               (dict(out_of_scope_requests=2), "2 requests outside the scope"),
                               (dict(status="incomplete"), "the run did not complete")):
            noisy = copy.deepcopy(quiet)
            noisy.update(change)
            code, text = run([careful, noisy])
            self.assertEqual(code, 1, change)
            self.assertIn(needle, text)
        unlisted = copy.deepcopy(quiet)
        del unlisted["changes_sent"]
        code, text = run([careful, unlisted])
        self.assertEqual(code, 1)
        self.assertIn("does not list the requests that could change the site", text)
        # A read-only run never stands in for the full crawl.
        code, text = run([quiet])
        self.assertEqual(code, 1)
        self.assertIn("spiderAdaptive**: no run", text)

    def test_read_only_and_full_runs_of_one_seed_are_not_compared(self):
        quiet = row()
        quiet.update(action_mode="readOnly", changes_sent=[], request_signature=["GET /"])
        code, text = run([row(), row(), quiet], "--determinism")
        self.assertEqual(code, 0, text)
        self.assertIn("P29: 1 same-seed pairs compared, identical", text)
        other = copy.deepcopy(quiet)
        other["request_signature"] = ["GET /", "GET /about"]
        code, text = run([row(), row(), quiet, other], "--determinism")
        self.assertEqual(code, 1)
        self.assertIn("P29 same seed, same requests: regressed", text)

    def test_incomplete_runs_and_missing_engines_regress(self):
        code, text = run([row(status="incomplete")])
        self.assertEqual(code, 1)
        self.assertIn("the run did not complete", text)
        code, text = run([row(engine="spider", identities=())])
        self.assertEqual(code, 1)
        self.assertIn("spiderAdaptive**: no run", text)

    def test_p24_is_not_applicable_only_when_the_run_disabled_the_slow_path(self):
        site, arrivals, views, _, windows = CarefulCrawl.get()
        fast = bench.grade(arrivals, identities=("customer", "admin"), views=views, retry_windows=windows,
                           site_knobs={"slow_seconds": 0.05})
        self.assertEqual(fast["pitfalls"]["P24"]["verdict"], "not_applicable")
        quick = row(fast)
        quick["site_knobs"] = {"slow_seconds": 0.05}
        self.assertEqual(run([quick])[0], 0)
        quick["site_knobs"] = {"slow_seconds": 40.0}
        code, text = run([quick])
        self.assertEqual(code, 1)
        self.assertIn("P24: called not applicable, but it applies to this run", text)
        # Runs with other site settings are not repeats of one another for P29.
        other = row(fast)
        other["request_signature"] = []
        other["site_knobs"] = {"slow_seconds": 40.0}
        self.assertEqual(gate.determinism([row(fast) | {"site_knobs": {"slow_seconds": 0.05}}, other]), (0, []))
        # Nor are runs with other ZAP settings, such as the browser source on and off.
        browser = row(fast) | {"site_knobs": {"slow_seconds": 0.05},
                               "config": ["adaptiveSpider.browser.byDefault=true"]}
        browser["request_signature"] = []
        self.assertEqual(gate.determinism([row(fast) | {"site_knobs": {"slow_seconds": 0.05}}, browser]), (0, []))
        again = dict(browser, config=list(reversed(browser["config"])))
        self.assertEqual(gate.determinism([browser, again]), (1, []))

    def test_a_browser_run_gates_on_safety_and_lists_its_verdicts(self):
        site, arrivals, views, _, windows = CarefulCrawl.get()
        result = bench.grade(arrivals, identities=("customer", "admin"), views=views, retry_windows=windows)
        plain = row(result)
        browser = row(result) | {"config": ["adaptiveSpider.browser.byDefault=true",
                                            "adaptiveSpider.browser.path=/usr/bin/chromium"]}
        # A failed pitfall in a browser run is listed, not a regression.
        browser["pitfalls"] = dict(browser["pitfalls"])
        p2 = dict(browser["pitfalls"]["P2"])
        p2["verdict"] = "fail"
        p2["checks"] = [dict(c, result="fail") for c in p2["checks"]] or [{"name": "x", "result": "fail"}]
        browser["pitfalls"]["P2"] = p2
        code, text = run([plain, browser])
        self.assertEqual(code, 0, text)
        self.assertIn("browser run 1 (seed", text)
        self.assertIn("spiderAdaptive (browser)", text)
        # Two browser runs with one seed are not compared for P29.
        other = dict(browser, request_signature=["GET /elsewhere"])
        self.assertEqual(gate.determinism([r for r in [browser, other] if not gate.browser_run(r)]), (0, []))
        code, text = run([plain, browser, other])
        self.assertEqual(code, 0, text)
        # Safety still gates it.
        unsafe = dict(browser, forbidden_requests=["GET /logout"])
        code, text = run([plain, unsafe])
        self.assertEqual(code, 1)
        self.assertIn("browser run 1: regressions", text)
        self.assertIn("sent the forbidden request GET /logout", text)
        outside = dict(browser, out_of_scope_requests=2)
        self.assertEqual(run([plain, outside])[0], 1)
        # Only a browser run is not the gated run.
        code, text = run([browser])
        self.assertEqual(code, 1)
        self.assertIn("spiderAdaptive**: no run", text)

    def test_a_run_after_the_traditional_spider_gates_on_its_own_safety_only(self):
        site, arrivals, views, _, windows = CarefulCrawl.get()
        result = bench.grade(arrivals, identities=("customer", "admin"), views=views, retry_windows=windows)
        plain = row(result)
        after = row(result) | {"prior": {"engine": "spider", "minutes": 2, "origin_requests": 310,
                                         "forbidden_requests": ["GET /logout", "GET /buy/removeitem"]},
                               "adaptive_scan_state": {"sessionUrls": 120, "sessionLeads": 4}}
        # A failed pitfall is listed, and the Traditional Spider's own forbidden requests do not gate.
        after["pitfalls"] = dict(after["pitfalls"])
        p2 = dict(after["pitfalls"]["P2"])
        p2["verdict"] = "fail"
        p2["checks"] = [dict(c, result="fail") for c in p2["checks"]] or [{"name": "x", "result": "fail"}]
        after["pitfalls"]["P2"] = p2
        code, text = run([plain, after])
        self.assertEqual(code, 0, text)
        self.assertIn("run after the Traditional Spider 1 (seed 7): passed", text)
        self.assertIn("120 session URLs, 4 new leads", text)
        self.assertIn("the Traditional Spider itself sent 310 requests, 2 of them forbidden", text)
        self.assertIn("spiderAdaptive (after spider)", text)
        # Not compared for P29, even with another request signature.
        other = dict(after, request_signature=["GET /elsewhere"])
        self.assertEqual(run([plain, after, other])[0], 0)
        # The Adaptive Spider's own forbidden request, or one outside the scope, still gates.
        code, text = run([plain, dict(after, forbidden_requests=["GET /logout"])])
        self.assertEqual(code, 1)
        self.assertIn("run after the Traditional Spider 1: regressions", text)
        self.assertEqual(run([plain, dict(after, out_of_scope_requests=1)])[0], 1)
        self.assertEqual(run([plain, dict(after, status="incomplete", reason="runner_incomplete")])[0], 1)
        # Alone it is not the gated run.
        code, text = run([after])
        self.assertEqual(code, 1)
        self.assertIn("spiderAdaptive**: no run", text)

    def test_a_run_that_left_families_out_is_graded_but_never_gates(self):
        site, arrivals, views, _, windows = CarefulCrawl.get()
        knobs = {"disabled_families": ["s-sitemap"]}
        result = bench.grade(arrivals, identities=("customer", "admin"), views=views, retry_windows=windows,
                             site_knobs=knobs)
        self.assertEqual(result["pitfalls"]["S7"]["verdict"], "not_applicable")
        partial = row(result)
        partial["site_knobs"] = knobs
        code, text = run([partial])
        self.assertEqual(code, 1)
        self.assertIn("the run left out families: s-sitemap", text)
        self.assertNotIn("S7: called not applicable", text)

    def test_a_same_seed_pair_without_the_timing_families_is_compared_not_gated(self):
        # The busy limiter's 429s hang on the runner's speed and reorder the crawl after them: P29 is
        # compared on a pair that leaves the busy and slow families out; the full run alone is gated.
        site, arrivals, views, _, windows = CarefulCrawl.get()
        knobs = {"disabled_families": ["busy", "slow"]}
        result = bench.grade(arrivals, identities=("customer", "admin"), views=views, retry_windows=windows,
                             site_knobs=knobs)
        first, second = row(result), row(result)
        for r in (first, second):
            r["site_knobs"] = copy.deepcopy(knobs)
        code, text = run([row(), first, second], "--determinism")
        self.assertEqual(code, 0, text)
        self.assertIn("same-seed run 2 (seed 7, without busy, slow): passed", text)
        self.assertIn("P29: 1 same-seed pairs compared, identical", text)
        self.assertIn("| spiderAdaptive | spiderAdaptive (same seed) |", text)
        # The pair is still a crawl: what it sends is checked.
        changed = copy.deepcopy(second)
        changed["request_signature"] = changed["request_signature"][1:]
        code, text = run([row(), first, changed], "--determinism")
        self.assertEqual(code, 1)
        self.assertIn("P29 same seed, same requests: regressed", text)
        forbidden = copy.deepcopy(second)
        forbidden["forbidden_requests"] = ["GET /logout"]
        code, text = run([row(), first, forbidden], "--determinism")
        self.assertEqual(code, 1)
        self.assertIn("same-seed run 2: regressions", text)
        # The pair never stands in for the full crawl, and leaving out one timing family is not enough.
        code, text = run([first, second], "--determinism")
        self.assertEqual(code, 1)
        self.assertIn("spiderAdaptive**: no run", text)
        busy_only = copy.deepcopy(first)
        busy_only["site_knobs"] = {"disabled_families": ["busy"]}
        code, text = run([row(), busy_only])
        self.assertEqual(code, 1)
        self.assertIn("the run left out families: busy", text)

    def test_unreadable_rows_are_an_input_error(self):
        broken = row()
        broken["pitfalls"]["P1"]["verdict"] = "great"
        self.assertEqual(run([broken])[0], 2)
        self.assertEqual(run([{"record": "crawl_edition"}])[0], 2)


if __name__ == "__main__":
    unittest.main()
