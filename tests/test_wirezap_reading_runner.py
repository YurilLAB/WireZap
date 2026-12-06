from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import benchmark_wirezap_reading as benchmark
from evidence_wirezap_site_pair import EvidenceError
from fixture_wirezap_reading import reading_site
from test_wirezap_reading_score import example
from test_wirezap_site_pair_evidence import exchange, seed


def capture(path, rows):
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": rows}}), encoding="utf-8")


class ReadingQualificationTest(unittest.TestCase):
    def test_only_actual_successful_leaf_gets_supply_shared_readings(self):
        with TemporaryDirectory() as tmp, reading_site() as site:
            path = Path(tmp) / "capture.har"
            rows = [exchange(site, "/"), seed(site.base + "/extras/release-notes"),
                    exchange(site, "/guide"), exchange(site, "/guide"),
                    exchange(site, "/guide/topics/archive", method="HEAD"),
                    exchange(site, "/extras/release-notes", method="POST"),
                    exchange(site, "/guide?edition=draft"), exchange(site, "/robots.txt")]
            capture(path, list(reversed(rows)))
            self.assertEqual(benchmark.qualify_readings(path, site, site.arrivals()),
                             ({"guide"}, {"guide": 2}))

    def test_self_consistent_capture_and_origin_must_still_match_the_known_edition(self):
        with TemporaryDirectory() as tmp, reading_site() as site:
            path = Path(tmp) / "capture.har"
            rows = [exchange(site, "/"), exchange(site, "/guide")]
            # Capture genuine bytes and a real receipt for a different edition.
            # Both observations agree, so only the independent fixture digest can reject it.
            with patch("fixture_wirezap_reading.reading_body", return_value=b"Different edition"):
                rows.append(exchange(site, "/guide/topics/archive"))
            self.assertEqual(rows[-1]["response"]["content"]["text"], "Different edition")
            capture(path, rows)
            with self.assertRaisesRegex(EvidenceError, "^reading_edition_mismatch$"):
                benchmark.qualify_readings(path, site, site.arrivals())

    def test_successful_index_response_must_offer_the_expected_reading_list(self):
        with TemporaryDirectory() as tmp, reading_site({"guide"}) as site:
            path = Path(tmp) / "capture.har"
            with patch.object(site, "index", b"<!doctype html><title>Empty desk</title>"):
                wrong_index = exchange(site, "/")
                capture(path, [wrong_index])
                with self.assertRaisesRegex(EvidenceError, "^reading_index_mismatch$"):
                    benchmark.qualify_readings(path, site, site.arrivals())


class ReadingRoundTest(unittest.TestCase):
    def test_summary_rejects_contradictions_before_printing_either_round(self):
        round_score = benchmark.score_reading(example())
        changes = [
            (("completed_runs",), 5),
            (("lanes", "baseline", "successful_leaf_gets"), 10),
            (("lanes", "handoff", "engines", "spiderAjax", "successful_leaf_gets"), 0),
            (("lanes", "handoff", "engines", "spiderAjax", "inherited"), []),
            (("lanes", "handoff", "engines", "spiderAjax", "completed"), 1),
            (("comparison", "equal_verified_routes"), False),
            (("comparison", "successful_leaf_gets_saved"), 7),
            (("comparison", "cross_engine_revisits_saved"), 7),
        ]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "score.json"
            for fields, value in changes:
                with self.subTest(fields=fields):
                    second = deepcopy(round_score)
                    target = second
                    for field in fields[:-1]:
                        target = target[field]
                    target[fields[-1]] = value
                    path.write_text(json.dumps({"schema_version": 1, "rounds": [round_score, second], "passed": True}))
                    output = StringIO()
                    with redirect_stdout(output), self.assertRaises(ValueError):
                        benchmark.summarize(path)
                    self.assertEqual(output.getvalue(), "")

    def test_summary_requires_both_rounds_and_agreement_with_the_pass_flag(self):
        complete = benchmark.score_reading(example())
        incomplete = benchmark.score_reading({})
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "score.json"
            for rounds, passed in (
                ([], True), ([complete], True), ([complete] * 3, True), ([complete] * 2, False),
                ([complete] * 2, 1), ([complete, incomplete], True),
            ):
                with self.subTest(count=len(rounds), passed=repr(passed)):
                    path.write_text(json.dumps({"schema_version": 1, "rounds": rounds, "passed": passed}))
                    output = StringIO()
                    with redirect_stdout(output), self.assertRaises(ValueError):
                        benchmark.summarize(path)
                    self.assertEqual(output.getvalue(), "")

    def test_summary_preserves_coverage_shortfall_and_negative_savings(self):
        records = example()
        records["handoff", "spiderClient"]["successful_gets"]["release-notes"] = 9
        negative = benchmark.score_reading(records)
        records["handoff", "spiderClient"].update(verified=set(), successful_gets={})
        shortfall = benchmark.score_reading(records)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "score.json"
            path.write_text(json.dumps({"schema_version": 1, "rounds": [negative, shortfall], "passed": False}))
            output = StringIO()
            with redirect_stdout(output):
                benchmark.summarize(path)
            self.assertIn("| 1 | 9 | 11 | -2 | 6 |", output.getvalue())
            self.assertIn("| 2 | — | — | Incomplete | — |", output.getvalue())

    def test_complete_and_interrupted_rounds_persist_distinct_summary_results(self):
        def normal(number, installation, native_installation, firefox, runs):
            runs.update(example())
            if number == 2:
                runs["baseline", "spider"]["successful_gets"]["guide"] += 1

        def interrupted(number, installation, native_installation, firefox, runs):
            records = example()
            if number == 2:
                runs["baseline", "spider"] = records["baseline", "spider"]
                raise KeyboardInterrupt
            for engine in ("spider", "spiderAjax", "spiderClient"):
                leaf = records["handoff", engine]["verified"]
                records["baseline", engine].update(verified=set(leaf), successful_gets=dict.fromkeys(leaf, 1))
            runs.update(records)

        def summary(path):
            output = StringIO()
            with redirect_stdout(output):
                benchmark.summarize(path)
            return output.getvalue().splitlines()

        with TemporaryDirectory() as tmp, patch.dict(benchmark.os.environ, {"WIREZAP_LOOPBACK_NETNS": "isolated"}), \
                patch.object(benchmark.os, "readlink", return_value="isolated"), redirect_stdout(StringIO()), \
                patch.object(benchmark, "run_round", side_effect=normal) as rounds:
            args = SimpleNamespace(installation=Path("default"), native_installation=Path("native"),
                                   firefox=Path("firefox"), output=Path(tmp) / "normal.json")
            self.assertEqual(benchmark.measure(args), 0)
            saved = args.output.read_bytes()
            complete = json.loads(saved)
            self.assertTrue(complete["passed"])
            self.assertEqual([(r["planned_runs"], r["completed_runs"]) for r in complete["rounds"]], [(6, 6), (6, 6)])
            self.assertIn("| 1 | 9 | 3 | 6 | 6 |", summary(args.output))
            self.assertIn("| 2 | 10 | 3 | 7 | 6 |", summary(args.output))
            with self.assertRaises(FileExistsError):
                benchmark.measure(args)
            self.assertEqual(args.output.read_bytes(), saved)
            self.assertEqual(rounds.call_count, 2)

            rounds.side_effect = interrupted
            args.output = Path(tmp) / "interrupted.json"
            self.assertEqual(benchmark.measure(args), 130)
            partial = json.loads(args.output.read_bytes())
            self.assertFalse(partial["passed"])
            self.assertEqual([(r["planned_runs"], r["completed_runs"]) for r in partial["rounds"]], [(6, 6), (6, 1)])
            self.assertEqual(partial["rounds"][1]["comparison"], {"status": "incomplete", "reason": "missing_run_evidence"})
            self.assertIn("| 1 | 3 | 3 | 0 | 0 |", summary(args.output))
            self.assertIn("| 2 | — | — | Incomplete | — |", summary(args.output))

    def test_each_lane_inherits_only_its_own_completed_evidence(self):
        default, native, firefox = map(Path, ("ordinary-package", "native-package", "firefox"))
        # The two run orders are intentionally spelled out independently of the scheduler.
        for round_number, lanes, failed_engine in (
            (1, ("baseline", "handoff", "handoff", "baseline", "baseline", "handoff"), "spiderAjax"),
            (2, ("handoff", "baseline", "baseline", "handoff", "handoff", "baseline"), "spider"),
        ):
            with self.subTest(round_number=round_number):
                engines = ("spider", "spider", "spiderAjax", "spiderAjax", "spiderClient", "spiderClient")
                attempts, active, runs = [], [], {}

                @contextmanager
                def tracked_site(completed):
                    with reading_site(completed) as site:
                        active.append((site, frozenset(completed)))
                        try:
                            yield site
                        finally:
                            active.pop()

                def launch(plan, installation, browser, work, timeout, **kwargs):
                    index = len(attempts)
                    site, inherited = active[-1]
                    engine, lane = engines[index], lanes[index]
                    self.assertEqual(plan["jobs"][0]["type"], engine)
                    self.assertEqual(installation, native if engine == "spiderAjax" else default)
                    self.assertEqual(browser, firefox)
                    attempts.append((lane, engine, inherited))
                    leaf = "/extras/release-notes" if lane == "baseline" else {
                        "spider": "/guide", "spiderAjax": "/guide/topics/archive",
                        "spiderClient": "/extras/release-notes",
                    }[engine]
                    rows = [exchange(site, "/"), exchange(site, leaf)]
                    path = Path(plan["jobs"][-1]["parameters"]["fileName"])
                    if lane == "handoff" and engine == failed_engine:
                        if round_number == 1:
                            # A real response reached the origin. The capture for that
                            # stage contains different bytes and cannot certify any leaf.
                            rows[1]["response"]["content"]["text"] = "private-corrupt-body"
                            capture(path, rows)
                        # Round two deliberately omits the entire capture.
                    else:
                        capture(path, rows)
                    return "finished", 0

                output = StringIO()
                with patch.object(benchmark, "reading_site", side_effect=tracked_site), \
                        patch.object(benchmark, "launch_fixture_plan", side_effect=launch), redirect_stdout(output):
                    benchmark.run_round(round_number, default, native, firefox, runs)
                self.assertEqual({(lane, engine) for lane, engine, _ in attempts}, set(runs))
                expected_after_first = {"guide"} if round_number == 1 else set()
                expected_after_second = {"guide"} if round_number == 1 else {"archive"}
                for lane, engine, inherited in attempts:
                    expected = {"spider": set(), "spiderAjax": expected_after_first,
                                "spiderClient": expected_after_second}[engine] if lane == "handoff" else set()
                    self.assertEqual(inherited, expected)
                    self.assertEqual(runs[lane, engine]["inherited"], expected)
                self.assertEqual(runs["handoff", failed_engine]["status"], "incomplete")
                self.assertNotIn("verified", runs["handoff", failed_engine])
                self.assertTrue(all(row["status"] == "complete" for key, row in runs.items()
                                    if key != ("handoff", failed_engine)))
                traces = [json.loads(line) for line in output.getvalue().splitlines()]
                self.assertEqual([(r["lane"], r["engine"]) for r in traces], list(zip(lanes, engines)))
                failed, = [r for r in traces if r["status"] == "incomplete"]
                self.assertEqual(failed["verified"], [])
                self.assertEqual(failed["evidence_error"], "body_mismatch" if round_number == 1 else "missing_capture")
                self.assertNotIn("private-corrupt-body", output.getvalue())
