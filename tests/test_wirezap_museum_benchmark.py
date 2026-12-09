"""Check the museum benchmark against independent exchanges with the fixed loopback origins."""

from contextlib import contextmanager, nullcontext, redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
import json
from pathlib import Path
import re
import runpy
import signal
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import benchmark_wirezap_museum as benchmark
from evidence_wirezap_site_pair import EvidenceError
from fixture_wirezap_museum import museum_site
from test_wirezap_site_pair_evidence import DOC, exchange, seed


def visit(site, origin, path, *, method="GET", headers=None):
    base = site.origins[origin]
    address = urlsplit(base)
    # Connect to the fixture's numeric listener while sending its named authority.
    endpoint = SimpleNamespace(base=base, server_port=address.port)
    return exchange(endpoint, path, method=method, headers={"Host": address.netloc, **(headers or {})})


def measure(site, entries, *, engine="spider", scope="both", omitted=False, stop="finished", code=0, chrome=False,
            cache_control="no-store", config=()):
    def launch(plan, *args, **kwargs):
        assert kwargs["chrome"] is chrome
        assert kwargs["config"] == config
        job = plan["jobs"][0]["parameters"]
        assert job.get("browserId", "chrome-headless" if chrome else "firefox-headless") == (
            "chrome-headless" if chrome else "firefox-headless")
        if entries is not None:
            path = Path(plan["jobs"][-1]["parameters"]["fileName"])
            path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")
        return stop, code

    with patch.object(benchmark, "museum_site", return_value=nullcontext(site)) as factory, \
            patch.object(benchmark, "launch_fixture_plan", side_effect=launch):
        result = benchmark.measure(Path("installation"), Path("firefox"), engine, scope, omitted, chrome,
                                   cache_control, config)
    factory.assert_called_once_with(named_hosts=True, omit_object_link=omitted, cache_control=cache_control)
    return result


def _field_value(entry, name):
    return [h["value"] for h in entry["response"]["headers"] if h["name"] == name]


class MuseumBenchmarkTest(unittest.TestCase):
    def test_serves_pages_with_or_without_no_store_and_passes_options_to_the_run(self):
        for cache_control in ("no-store", None):
            with self.subTest(cache_control=cache_control), museum_site(cache_control=cache_control) as site:
                response = visit(site, "museum", "/")
                fields = [h["value"] for h in response["response"]["headers"] if h["name"].lower() == "cache-control"]
                self.assertEqual(fields, [cache_control] if cache_control else [])
                row = measure(site, [response], cache_control=cache_control,
                              config=("wirezap.crawl.reuse.uncacheable=true",))
                self.assertEqual(row["cache_control"], cache_control)
                self.assertEqual(row["config"], ["wirezap.crawl.reuse.uncacheable=true"])
        with self.assertRaises(ValueError), museum_site(cache_control="no-cache"):
            pass

    def test_counts_page_gets_by_fetch_mode(self):
        with museum_site() as site:
            visit(site, "museum", "/", headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
            visit(site, "museum", "/visit", headers={"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"})
            visit(site, "museum", "/", headers={"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"})
            visit(site, "museum", "/visit", headers={"Sec-Fetch-Mode": "no-cors"})
            visit(site, "museum", "/")
            visit(site, "museum", "/", method="HEAD", headers={"Sec-Fetch-Mode": "cors"})
            visit(site, "museum", "/favicon.ico", headers={"Sec-Fetch-Mode": "no-cors"})
            self.assertEqual(benchmark.request_kinds(site.arrivals()),
                             {"navigate": 2, "cors": 1, "none": 1, "other": 1})

    def test_gives_each_provider_the_chosen_number_of_minutes(self):
        with museum_site(named_hosts=True) as site:
            for engine in ("spider", "spiderClient", "spiderAjax"):
                for minutes in (1, 3):
                    with self.subTest(engine=engine, minutes=minutes):
                        plan = benchmark._plan(site, engine, "both", Path("museum.har"), minutes=minutes)
                        self.assertEqual(plan["jobs"][0]["parameters"]["maxDuration"], minutes)
                        self.assertEqual(plan["jobs"][-1]["type"], "export")
            self.assertEqual(benchmark._plan(site, "spiderClient", "both", Path("museum.har"))["jobs"][0]
                             ["parameters"]["maxDuration"], 1)

    def test_keeps_each_runs_capture_logs_and_arrivals_when_asked(self):
        with museum_site(named_hosts=True) as site, TemporaryDirectory() as tmp:
            visit(site, "museum", "/")
            entries = [visit(site, "museum", "/visit")]
            timeouts = []

            def launch(plan, installation, browser, work, timeout, **kwargs):
                timeouts.append(timeout)
                Path(plan["jobs"][-1]["parameters"]["fileName"]).write_text(
                    json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")
                (work / "profile").mkdir()
                (work / "profile" / "zap.log").write_text("zap log\n", encoding="utf-8")
                kwargs["stdout"].write(b"plan log\n")
                return "finished", 0

            keep = Path(tmp) / "kept"
            with patch.object(benchmark, "museum_site", return_value=nullcontext(site)), \
                    patch.object(benchmark, "launch_fixture_plan", side_effect=launch):
                row = benchmark.measure(Path("installation"), Path("chrome"), "spiderClient", "both", False, True,
                                        None, (), 1, keep, 3)
                plain = benchmark.measure(Path("installation"), Path("chrome"), "spiderClient", "both", False,
                                          True, None, ())
            self.assertEqual(timeouts, [280, 160])
            self.assertEqual((row["provider_budget_seconds"], plain["provider_budget_seconds"]), (180, 60))
            self.assertNotIn("kept_as", plain)
            stem = row["kept_as"]
            self.assertRegex(stem, r"^spiderClient-[0-9]{8}T[0-9]{6}-[0-9]+$")
            self.assertEqual(sorted(p.name for p in keep.iterdir()),
                             sorted(stem + s for s in (".har", ".automation.log", ".zap.log", ".arrivals.json")))
            self.assertEqual(json.loads((keep / (stem + ".har")).read_text())["log"]["entries"], entries)
            self.assertEqual((keep / (stem + ".zap.log")).read_text(), "zap log\n")
            self.assertEqual((keep / (stem + ".automation.log")).read_text(), "plan log\n")
            kept = json.loads((keep / (stem + ".arrivals.json")).read_text())
            self.assertEqual([(a["origin"], a["path"]) for a in kept], [("museum", "/"), ("museum", "/visit")])
            self.assertEqual({a["receipt"] for a in kept}, {a.receipt for _, a in site.arrivals()})

    def test_records_browsers_time_and_request_kinds_for_each_run(self):
        with museum_site() as site:
            for engine in ("spider", "spiderClient"):
                for browsers in (1, 3):
                    with self.subTest(engine=engine, browsers=browsers):
                        plan = benchmark._plan(site, engine, "both", Path("museum.har"), browsers=browsers)
                        self.assertEqual(plan["jobs"][0]["parameters"].get("numberOfBrowsers"),
                                         None if engine == "spider" else browsers)
            row = measure(site, [visit(site, "museum", "/")], engine="spiderClient")
            self.assertEqual(row["client_browsers"], 1)
            self.assertIs(type(row["elapsed_seconds"]), int)
            self.assertEqual(row["request_kinds"], {"navigate": 0, "cors": 0, "none": 1, "other": 0})
            self.assertNotIn("client_browsers", measure(site, [visit(site, "museum", "/")]))

    def test_allowing_the_second_origin_does_not_seed_it(self):
        with museum_site(named_hosts=True) as site:
            for engine in ("spider", "spiderClient", "spiderAjax"):
                for scope in ("both", "museum-only"):
                    with self.subTest(engine=engine, scope=scope):
                        plan = benchmark._plan(site, engine, scope, Path("museum.har"))
                        context, = plan["env"]["contexts"]
                        job, export = plan["jobs"]
                        self.assertEqual(context["urls"], [site.base])
                        self.assertEqual((job["type"], job["parameters"]["url"]), (engine, site.base + "/"))
                        self.assertEqual(export["parameters"]["context"], context["name"])
                        for url, allowed in (
                            (site.base + "/visit", True),
                            (site.collection_base + "/objects/pilot-log", scope == "both"),
                            (site.base.replace("museum.localhost", "museum-localhost") + "/visit", False),
                            (site.base.replace("museum.localhost", "collections.museum.localhost") + "/", False),
                        ):
                            matches = any(re.fullmatch(pattern, url) for pattern in context["includePaths"])
                            self.assertEqual(matches, allowed)

    def test_count_distinct_routes_repeats_and_confirmed_document_navigations(self):
        with museum_site(named_hosts=True) as site:
            rows = [
                visit(site, "museum", "/", headers=DOC), visit(site, "museum", "/"),
                visit(site, "collection", "/"),
                visit(site, "collection", "/objects/pilot-log", headers={**DOC, "Purpose": "prefetch"}),
                visit(site, "museum", "/visit/quiet-hours", method="HEAD", headers=DOC),
                visit(site, "museum", "/visit?edition=other", headers=DOC),
                seed(site.collection_base + "/objects"), seed(site.base),
            ]
            result = measure(site, list(reversed(rows)))
            self.assertEqual((result["status"], result["browser"]), ("measured", "firefox"))
            self.assertEqual(result["http"], ["collections", "home", "pilot-log"])
            self.assertEqual(result["documents"], ["home"])
            self.assertEqual((result["successful_page_gets"], result["repeat_page_gets"]), (4, 1))
            self.assertEqual(result["origin_requests"], 6)
            self.assertIn("quiet-hours", result["missing"])

    def test_unlisted_fetch_values_match_only_their_original_exchange(self):
        with museum_site() as site:
            home = visit(site, "museum", "/", headers=DOC)
            track = visit(site, "museum", "/visit", headers={"Sec-Fetch-Dest": "track", "Purpose": "private-purpose"})
            arrivals = site.arrivals()
            self.assertNotIn("private-purpose", repr(arrivals))
            evidence = benchmark.measure_capture([home, track], site, arrivals, ("museum",))
            self.assertEqual((evidence["http"], evidence["documents"]), (["home", "visit"], ["home"]))
            for name, replacement in (("Sec-Fetch-Dest", "<other>"), ("Sec-Fetch-Dest", "object"),
                                      ("Purpose", "different-private-purpose")):
                with self.subTest(name=name, replacement=replacement):
                    changed = deepcopy(track)
                    next(h for h in changed["request"]["headers"] if h["name"] == name)["value"] = replacement
                    with self.assertRaisesRegex(EvidenceError, "request_or_status_mismatch"):
                        benchmark.measure_capture([home, changed], site, arrivals, ("museum",))

    def test_reused_copies_count_apart_from_origin_gets_and_need_their_exchange(self):
        with museum_site(named_hosts=True) as site:
            home = visit(site, "museum", "/", headers=DOC)
            page = visit(site, "museum", "/visit")
            missing = visit(site, "museum", "/no-such-page")
            arrivals = site.arrivals()
            self.assertEqual(missing["response"]["status"], 404)

            def copy(entry, age="0", headers=None):
                row = deepcopy(entry)
                row["request"]["headers"] = [*({"name": k, "value": v} for k, v in (headers or {}).items())]
                row["response"]["headers"].append({"name": "Age", "value": age})
                return row

            # A browser extension's fetch and a reset navigation repeat earlier requests.
            fetch = copy(home, headers={"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors"})
            navigation = copy(page, "12", DOC)
            reset = copy(home, "3", DOC)
            for entries in ([home, page, missing, fetch, navigation, reset],
                            [reset, navigation, fetch, missing, page, home]):
                with self.subTest(order=entries[0] is home):
                    evidence = benchmark.measure_capture(entries, site, arrivals, ("museum",))
                    self.assertEqual((evidence["http"], evidence["documents"]), (["home", "visit"], ["home"]))
                    self.assertEqual(
                        (evidence["successful_page_gets"], evidence["repeat_page_gets"], evidence["reused_page_gets"]),
                        (2, 0, 3))
            unknown = deepcopy(fetch)
            next(h for h in unknown["response"]["headers"] if h["name"] == benchmark.RECEIPT_HEADER)["value"] = "0" * 32
            moved, posted, changed = deepcopy(fetch), deepcopy(fetch), deepcopy(fetch)
            moved["request"]["url"] = site.base + "/visit"
            posted["request"]["method"] = "POST"
            changed["response"]["content"]["text"] = changed["response"]["content"]["text"].replace("Harbour", "Harbor!", 1)
            two_ages = deepcopy(fetch)
            two_ages["response"]["headers"].append({"name": "Age", "value": "1"})
            for extra, reason in (
                ([unknown], "reused_without_origin_exchange"), ([moved], "origin_or_target_mismatch"),
                ([posted], "request_or_status_mismatch"), ([changed], "body_mismatch"),
                ([copy(missing)], "request_or_status_mismatch"), ([two_ages], "invalid_age"),
                *(([copy(home, age)], "invalid_age") for age in ("", "-1", "1.5", "\u0663", " ")),
                # Without Age, a second entry for one receipt is a replay.
                ([deepcopy(home)], "unmatched_receipt"),
            ):
                with self.subTest(reason=reason, age=_field_value(extra[0], "Age")):
                    with self.assertRaisesRegex(EvidenceError, f"^{reason}$"):
                        benchmark.measure_capture([home, page, missing, *extra], site, arrivals, ("museum",))
            # A copy never stands in for the exchange it repeats, nor for a document request.
            with self.assertRaisesRegex(EvidenceError, "^missing_exported_exchange$"):
                benchmark.measure_capture([fetch, page, missing], site, arrivals, ("museum",))
            documents = benchmark.measure_capture([home, page, missing, navigation], site, arrivals, ("museum",))
            self.assertEqual(documents["documents"], ["home"])

    def test_exact_origin_target_and_receipt_required_even_for_two_root_pages(self):
        with museum_site(named_hosts=True) as site:
            rows = [visit(site, "museum", "/"), visit(site, "collection", "/")]
            for url in (site.base + "/", site.collection_base + "/?edition=other",
                        site.collection_base.replace("collections.museum.localhost", "museum.localhost") + "/"):
                with self.subTest(url=url):
                    changed = deepcopy(rows)
                    changed[1]["request"]["url"] = url
                    with self.assertRaises(EvidenceError):
                        benchmark.measure_capture(changed, site, site.arrivals(), ("museum", "collection"))
            for entries in (rows[:1], rows + [rows[0]], [seed(site.base), rows[1]]):
                with self.assertRaises(EvidenceError):
                    benchmark.measure_capture(entries, site, site.arrivals(), ("museum", "collection"))

    def test_empty_references_cannot_stand_in_for_unvisited_pages_or_origins(self):
        with museum_site(named_hosts=True) as site:
            real = visit(site, "museum", "/visit/step-free-arrival")
            good = [seed(site.base), seed(site.base + "/visit"), real]
            origins = ("museum", "collection")
            result = benchmark.measure_capture(good, site, site.arrivals(), origins)
            self.assertEqual(result["http"], ["arrival-guide"])
            for placeholder in (site.collection_base, site.base + "/visit/quiet-hours",
                                site.base + "/exhibitions/autumn-preview"):
                with self.subTest(placeholder=placeholder), self.assertRaises(EvidenceError):
                    benchmark.measure_capture([*good, seed(placeholder)], site, site.arrivals(), origins)
            nonempty = seed(site.base)
            nonempty["response"]["content"]["text"] = "not a site-tree reference"
            with self.assertRaises(EvidenceError):
                benchmark.measure_capture([real, nonempty], site, site.arrivals(), origins)

    def test_matching_capture_and_receipt_still_require_the_fixture_edition(self):
        with museum_site() as site:
            row = visit(site, "museum", "/visit")
            content = row["response"]["content"]
            content["text"] = content["text"].replace("Harbour Street Museum", "Harbor Square Museum!", 1)
            wrong_body = content["text"].encode()
            self.assertNotEqual(wrong_body, site.expected_body("museum", "/visit"))
            self.assertEqual(len(wrong_body), content["size"])
            ((origin, event),) = site.arrivals()
            wrong_receipt = event._replace(body_sha256=hashlib.sha256(wrong_body).hexdigest())
            with self.assertRaisesRegex(EvidenceError, "^edition_mismatch$"):
                benchmark.measure_capture([row], site, [(origin, wrong_receipt)], ("museum",))

    def test_disconnected_pages_are_controls_for_any_method(self):
        for omitted, origin, path, label in (
            (False, "museum", "/exhibitions/autumn-preview", "autumn-preview"),
            (True, "collection", "/objects/tide-block", "tide-block"),
        ):
            with self.subTest(label=label), museum_site(omit_object_link=omitted) as site:
                rows = [visit(site, "museum", "/"), visit(site, origin, path, method="HEAD")]
                result = measure(site, rows, omitted=omitted)
                self.assertEqual((result["status"], result["control_hits"]), ("incomplete", [label]))
                self.assertNotIn(label, result["http"])
                self.assertNotIn(label, result["missing"])
        with museum_site() as site:
            result = measure(site, [visit(site, "museum", "/"), visit(site, "collection", "/objects/tide-block")])
            self.assertEqual((result["status"], result["control_hits"], result["http"]),
                             ("measured", [], ["home", "tide-block"]))

    def test_browser_jobs_need_a_document_even_after_a_successful_process_exit(self):
        with museum_site() as site:
            rows = [visit(site, "museum", "/")]
            for engine in ("spiderClient", "spiderAjax"):
                for chrome in (False, True):
                    result = measure(site, rows, engine=engine, chrome=chrome)
                    self.assertEqual((result["status"], result["reason"], result["http"], result["documents"]),
                                     ("incomplete", "missing_browser_document", ["home"], []))
                    self.assertEqual(result["browser"], "chrome" if chrome else "firefox")

    def test_missing_routes_follow_the_planned_scope_and_link_edition(self):
        with museum_site(omit_object_link=True) as site:
            rows = [visit(site, "museum", "/")]
            narrow = measure(site, rows, scope="museum-only", omitted=True)
            both = measure(site, rows, scope="both", omitted=True)
            self.assertEqual((narrow["status"], both["status"]), ("measured", "measured"))
            missing_catalogue = {"collections", "pilot-log", "collection-stories", "river-signals"}
            self.assertFalse(set(narrow["missing"]) & missing_catalogue)
            self.assertEqual(set(both["missing"]), set(narrow["missing"]) | missing_catalogue)
            self.assertIn("teachers-pack", narrow["missing"])
            self.assertTrue({"home", "autumn-preview", "tide-block"}.isdisjoint(both["missing"]))

    def test_scope_escape_and_controls_survive_export_filtering_failure_and_timeout(self):
        with museum_site(omit_object_link=True) as site:
            entrance = visit(site, "museum", "/")
            escaped = visit(site, "collection", "/objects/tide-block", method="HEAD")
            for entries, stop, code in (
                ([entrance, escaped], "finished", 0), ([entrance], "finished", 0),
                (None, "finished", 0), ([entrance], "process_error", 2), ([entrance], "wall_timeout", None),
            ):
                with self.subTest(stop=stop, exported=len(entries) if entries is not None else None):
                    result = measure(site, entries, scope="museum-only", omitted=True, stop=stop, code=code)
                    self.assertEqual((result["status"], result["out_of_scope_requests"], result["control_hits"]),
                                     ("incomplete", 1, ["tide-block"]))
                    self.assertNotIn("tide-block", result.get("http", []))

    def test_malformed_or_failed_measurements_and_missing_entrance_are_incomplete(self):
        with museum_site() as site:
            visit_only = visit(site, "museum", "/visit")
            self.assertEqual(measure(site, [visit_only])["status"], "incomplete")
            home = visit(site, "museum", "/")
            rows = [home, visit_only]
            malformed = deepcopy(rows)
            malformed[0]["request"]["url"] = None
            for capture, stop, code in (
                (rows, "process_error", 2), (rows, "finished", 1), ([home], "finished", 0),
                (None, "finished", 0), (malformed, "finished", 0),
            ):
                with self.subTest(stop=stop, code=code, malformed=capture is malformed):
                    result = measure(site, capture, stop=stop, code=code)
                    self.assertEqual(result["status"], "incomplete")
                    self.assertNotIn("http", result)

    def test_cli_stops_scheduling_on_keyboard_interrupt_or_sigterm_and_preserves_observations(self):
        for stopping_engine, reason, code in (("spider", "cancelled", 130), ("spiderClient", "terminated", 143)):
            with self.subTest(reason=reason):
                started = []
                current_site = None

                @contextmanager
                def local_site(*, named_hosts, omit_object_link=False, cache_control="no-store"):
                    nonlocal current_site
                    with museum_site(omit_object_link=omit_object_link, cache_control=cache_control) as current_site:
                        yield current_site

                chrome = reason == "terminated"

                def launch(plan, *args, **kwargs):
                    engine = plan["jobs"][0]["type"]
                    started.append(engine)
                    self.assertIs(kwargs["chrome"], chrome)
                    entrance = visit(current_site, "museum", "/")
                    if engine == stopping_engine:
                        visit(current_site, "collection", "/objects/tide-block", method="HEAD")
                        if reason == "cancelled":
                            raise KeyboardInterrupt
                        signal.raise_signal(signal.SIGTERM)
                        self.fail("SIGTERM did not interrupt the active provider")
                    path = Path(plan["jobs"][-1]["parameters"]["fileName"])
                    path.write_text(json.dumps({"log": {"version": "1.2", "entries": [entrance]}}), encoding="utf-8")
                    return "finished", 0

                argv = ["museum", "stock", "native", "firefox", "--scope", "museum-only", "--omit-object-link",
                        *(["--chrome"] if chrome else [])]
                output = StringIO()
                # A missing CLI handler should fail this test without terminating unittest.
                previous = signal.signal(signal.SIGTERM, lambda *_: self.fail("CLI did not install its handler"))
                try:
                    with patch("fixture_wirezap_museum.museum_site", local_site), \
                            patch("live_wirezap_spider_discovery.launch_fixture_plan", launch), \
                            patch.dict(benchmark.os.environ, {"WIREZAP_LOOPBACK_NETNS": "test-network"}), \
                            patch.object(benchmark.os, "readlink", return_value="test-network"), \
                            patch.object(sys, "argv", argv), redirect_stdout(output), self.assertRaises(SystemExit) as end:
                        runpy.run_path(benchmark.__file__, run_name="__main__")
                finally:
                    signal.signal(signal.SIGTERM, previous)
                self.assertEqual(end.exception.code, code)
                self.assertEqual(started, ["spider"] if stopping_engine == "spider" else ["spider", "spiderClient"])
                *rows, summary = map(json.loads, output.getvalue().splitlines())
                self.assertEqual([row["engine"] for row in rows], started)
                self.assertEqual({row["browser"] for row in rows}, {"chrome" if chrome else "firefox"})
                stopped = rows[-1]
                self.assertEqual((stopped["status"], stopped["runner_stop"], stopped["exit_code"]),
                                 ("incomplete", reason, code))
                self.assertEqual((stopped["origin_requests"], stopped["out_of_scope_requests"], stopped["control_hits"]),
                                 (2, 1, ["tide-block"]))
                self.assertEqual(summary, {"team": {"status": "incomplete"},
                                           "scope": "museum-only", "removed_object_link": True})

    def test_team_withholds_contradictory_observations_and_accepts_historical_trials(self):
        records = sorted((Path(__file__).resolve().parents[1] / "docs/benchmarks").glob("museum-independent-*.jsonl"))
        self.assertGreaterEqual(len(records), 2)
        for line in (row for record in records for row in record.read_text(encoding="utf-8").splitlines()):
            trial = json.loads(line)
            rows = trial["engines"]
            with self.subTest(trial=trial["trial"]):
                self.assertEqual(benchmark.summarize_team(rows), trial["team"])
            client = rows[1]
            unexpected = "autumn-preview"
            for changes in (
                {"http": client["http"] + [unexpected]}, {"http": []},
                {"http": client["http"] * 2}, {"documents": [unexpected]}, {"documents": []},
                {"documents": ["home", {"route": "home"}]}, {"missing": ["home"]},
                {"repeat_page_gets": client["repeat_page_gets"] + 1},
                {"successful_page_gets": True}, {"origin_requests": 0}, {"runner_stop": "wall_timeout"},
                {"exit_code": False}, {"exit_code": 3}, {"scope": []},
            ):
                with self.subTest(trial=trial["trial"], change=changes):
                    changed = [rows[0], {**client, **changes}, rows[2]]
                    self.assertEqual(benchmark.summarize_team(changed), {"status": "incomplete"})
            for reused, accepted in ((0, True), (37, True), (-1, False), (True, False), ("3", False), (None, False)):
                with self.subTest(trial=trial["trial"], reused=reused):
                    changed = [rows[0], {**client, "reused_page_gets": reused}, rows[2]]
                    self.assertEqual(benchmark.summarize_team(changed),
                                     trial["team"] if accepted else {"status": "incomplete"})
        for malformed in (None, [], [None] * 3):
            self.assertEqual(benchmark.summarize_team(malformed), {"status": "incomplete"})

    def test_browser_read_trial_records_are_consistent_pairs(self):
        record = Path(__file__).resolve().parents[1] / "docs/benchmarks/browser-reads-trial-2026-12-09.jsonl"
        rows = [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines()]
        eligible = benchmark._eligible_pages("both", False)
        pairs = {}
        for row in rows:
            with self.subTest(pair=row["pair"], arm=row["arm"]):
                self.assertTrue(benchmark._consistent_measurement(row, eligible))
                self.assertEqual(row["config"], ["wirezap.crawl.reuse.browserReads=true"] if row["arm"] == "on" else [])
                self.assertEqual(row["provider_budget_seconds"], 60 * row["minutes"])
                self.assertEqual(row["request_kinds"]["cors"] == 0, row["arm"] == "on")
                pairs.setdefault(row["pair"], []).append(row)
        self.assertEqual(len(pairs), 46)
        for pair, runs in pairs.items():
            with self.subTest(pair=pair):
                self.assertEqual(sorted(r["arm"] for r in runs), ["off", "on"])
                self.assertEqual(sorted(r["position"] for r in runs), [0, 1])
                self.assertEqual(runs[0]["minutes"], runs[1]["minutes"])
        # The means the browser evidence plan reports.
        for minutes, off, on in ((1, 15.7, 15.625), (3, 16, 16)):
            arms = {arm: [len(r["http"]) for r in rows if r["minutes"] == minutes and r["arm"] == arm]
                    for arm in ("off", "on")}
            self.assertEqual((sum(arms["off"]) / len(arms["off"]), sum(arms["on"]) / len(arms["on"])), (off, on))

    def test_team_overlap_requires_all_three_engines_in_order_with_the_same_scope_and_edition(self):
        rows = []
        for engine, destination in (("spider", "/visit"), ("spiderClient", "/visit"),
                                    ("spiderAjax", "/learning/teachers-pack")):
            with museum_site() as site:
                entries = [visit(site, "museum", "/"), visit(site, "museum", destination,
                           headers=DOC if engine != "spider" else None)]
                rows.append(measure(site, entries, engine=engine))
        team = benchmark.summarize_team(rows)
        self.assertEqual((team["status"], team["http"], team["documents"]),
                         ("measured", ["home", "teachers-pack", "visit"], ["teachers-pack", "visit"]))
        self.assertEqual(team["contributions_in_listed_order"], {
            "spider": {"new": ["home", "visit"], "overlap": []},
            "spiderClient": {"new": [], "overlap": ["home", "visit"]},
            "spiderAjax": {"new": ["teachers-pack"], "overlap": ["home"]},
        })
        invalid = [rows[:2], list(reversed(rows)), [rows[0], rows[1], rows[1]]]
        for changes in ({"status": "incomplete"}, {"scope": "museum-only"}, {"removed_object_link": True},
                        {"control_hits": ["autumn-preview"]}, {"out_of_scope_requests": 1},
                        {"out_of_scope_requests": False}):
            invalid.append([rows[0], {**rows[1], **changes}, rows[2]])
        for variant in invalid:
            with self.subTest(engines=[row["engine"] for row in variant]):
                self.assertEqual(benchmark.summarize_team(variant), {"status": "incomplete"})


if __name__ == "__main__":
    unittest.main()
