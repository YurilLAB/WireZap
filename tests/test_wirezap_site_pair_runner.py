from contextlib import nullcontext, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import signal
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import benchmark_wirezap_site_pair as benchmark
from fixture_wirezap_site_pair import DOCUMENT_ROUTES, FINDING_ROUTES, PROTECTED
from score_wirezap_site_pair import ENGINES, HTTP_INVENTORY, score_site_pair


BASE = "http://127.0.0.1:49123"


def observed(variant, engine="spider"):
    browser = engine != "spider"
    return {"status": "complete", "http": set(HTTP_INVENTORY) if browser else {"home", "archive", "catalog"},
            "documents": set(DOCUMENT_ROUTES) if browser else set(),
            "blocked": {"dashboard"}, "control_arrivals": set(),
            "findings": set(FINDING_ROUTES.items()) if variant == "bad" else set()}


def report():
    return {"@version": "fixture", "@programName": "WireZap",
            "site": [{"@name": BASE, "alerts": [{"pluginid": "10021", "count": "1", "instances": [
                {"uri": BASE + "/", "method": "GET", "evidence": "private-reporter-canary"},
            ]}]}]}


class PairedSiteRunnerTest(unittest.TestCase):
    def test_gate_checks_both_clean_failures_and_bad_misses(self):
        runs = {(v, e): observed(v, e) for v in ("good", "bad") for e in ENGINES}
        self.assertEqual(benchmark.acceptance_issues(score_site_pair(ENGINES, runs)), [])
        runs["good", "spider"]["findings"].add(("nosniff-missing", "home"))
        runs["good", "spider"]["control_arrivals"].add("unlinked")
        for engine in ENGINES:
            runs["bad", engine]["findings"].discard(("policy-canary", "catalog"))
        runs["bad", "spiderAjax"]["findings"].add(("policy-canary", "home"))
        issues = benchmark.acceptance_issues(score_site_pair(ENGINES, runs))
        self.assertCountEqual(issues, ["good_unlinked_control_reached", "good_unexpected_finding",
                                       "bad_seed_not_detected", "bad_unexpected_finding"])
        runs["bad", "spiderClient"] = {"status": "incomplete"}
        self.assertCountEqual(benchmark.acceptance_issues(score_site_pair(ENGINES, runs)),
                              ["missing_run_evidence", "good_unlinked_control_reached", "good_unexpected_finding",
                               "bad_unexpected_finding"])

    def test_gate_rejects_lost_coverage_even_if_every_finding_was_found(self):
        runs = {(v, e): observed(v, e) for v in ("good", "bad") for e in ENGINES}
        for engine in ENGINES:
            runs["good", engine]["documents"].discard("guide")
            runs["bad", engine]["http"] -= PROTECTED
            runs["bad", engine]["documents"] -= PROTECTED
        issues = benchmark.acceptance_issues(score_site_pair(ENGINES, runs))
        self.assertCountEqual(issues, ["good_public_documents_incomplete", "bad_protected_http_incomplete",
                                       "bad_protected_documents_incomplete"])

    def test_parser_validates_report_instead_of_converting_malformed_instances_to_no_findings(self):
        valid = report()
        cases = [None, {}, [], {**valid, "@programName": ["WireZap"]}, {**valid, "@version": True},
                 {**valid, "site": {}}, {**valid, "site": [{"@name": "unexpected", "alerts": []}]}]
        for mutation in ({"count": 2}, {"pluginid": 10021}, {"instances": []},
                         {"instances": [{"uri": BASE, "method": ["GET"]}]},
                         {"instances": [{"uri": BASE}]}, {"instances": [{"method": "GET", "uri": None}]}):
            candidate = deepcopy(valid)
            candidate["site"][0]["alerts"][0].update(mutation)
            cases.append(candidate)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "report"
            for data in cases:
                with self.subTest(data=data):
                    path.write_text(json.dumps(data))
                    with self.assertRaises(ValueError):
                        benchmark.reported_header_alerts(path, BASE)
            for raw in (b'{"site":[],"site":[]}', b"\xff", b" " * (4 * 1024 * 1024 + 1)):
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    benchmark.reported_header_alerts(path, BASE)
            path.write_text(json.dumps(valid))
            self.assertEqual(benchmark.reported_header_alerts(path, BASE), {"home"})

    def test_failure_trace_does_not_suppress_or_invent_a_passive_finding(self):
        site = SimpleNamespace(base=BASE, arrivals=lambda: ())
        verified = observed("good")
        del verified["status"]
        # The scanner can fire on a header the origin recorded as present. This must remain a measured FP.
        with patch.object(benchmark, "site_pair", side_effect=lambda _: nullcontext(site)), \
                patch.object(benchmark, "launch_fixture_plan", return_value=("finished", 0)) as launch, \
                patch.object(benchmark, "verified_observations", return_value=(verified, set())) as capture, \
                patch.object(benchmark, "reported_header_alerts", return_value={"home"}) as passive:
            def measure():
                return benchmark.measure_site("spider", "good", Path("."), Path("/bin/false"))

            row, trace = measure()
            self.assertEqual(row["findings"], {("nosniff-missing", "home")})
            self.assertEqual(trace["observed_header_omissions"], [])
            self.assertEqual(trace["passive_alert_routes"], ["home"])
            self.assertEqual(score_site_pair(["spider"], {("good", "spider"): row})
                             ["variants"]["good"]["team"]["findings"]["fp"], 1)

            passive.return_value = set()
            fresh = observed("good")
            del fresh["status"]
            capture.return_value = fresh, {"catalog"}
            row, trace = measure()
            self.assertEqual(row["findings"], set())
            self.assertEqual(trace["observed_header_omissions"], ["catalog"])

            passive.return_value = {"profile"}
            row, trace = measure()
            self.assertEqual((row["status"], trace["evidence_error"]), ("incomplete", "missing_corroborated_route"))
            passive.side_effect = ValueError("private-reporter-canary")
            row, trace = measure()
            self.assertEqual((row["status"], trace["evidence_error"]), ("incomplete", "invalid_passive_report"))
            self.assertNotIn("canary", json.dumps(trace))
            capture.side_effect = benchmark.EvidenceError("missing_capture")
            passive.reset_mock()
            row, trace = measure()
            self.assertEqual((row["status"], trace["evidence_error"]), ("incomplete", "missing_capture"))
            passive.assert_not_called()

            capture.reset_mock()
            launch.return_value = "wall_timeout", None
            row, trace = measure()
            self.assertEqual(row, {"status": "incomplete"})
            self.assertEqual((trace["runner_stop"], trace["process_exit_code"]), ("wall_timeout", None))
            capture.assert_not_called()
            passive.assert_not_called()

    def test_cli_writes_stable_results_and_preserves_interrupted_denominator(self):
        calls = []
        def completed(engine, variant, installation, firefox):
            calls.append((engine, variant, installation.name))
            return observed(variant, engine), {"engine": engine, "variant": variant, "runner_stop": "finished"}

        def interrupted_after_one(engine, variant, installation, firefox):
            if calls:
                raise KeyboardInterrupt(signal.SIGTERM)
            return completed(engine, variant, installation, firefox)

        with TemporaryDirectory() as tmp, patch.dict(benchmark.os.environ, {"WIREZAP_LOOPBACK_NETNS": "isolated"}), \
                patch.object(benchmark.os, "readlink", return_value="isolated"), \
                patch.object(benchmark, "measure_site", side_effect=completed) as measure:
            def run(path):
                with patch.object(benchmark.sys, "argv", ["benchmark", "default", "native", "firefox", str(path)]), \
                        redirect_stdout(StringIO()):
                    return benchmark.main()

            first, repeat, partial = [Path(tmp) / name for name in ("a", "b", "c")]
            self.assertEqual(run(first), 0)
            self.assertEqual(calls, [("spider", "good", "default"), ("spider", "bad", "default"),
                                     ("spiderClient", "bad", "default"), ("spiderClient", "good", "default"),
                                     ("spiderAjax", "good", "native"), ("spiderAjax", "bad", "native")])
            self.assertEqual(run(repeat), 0)
            self.assertEqual(first.read_bytes(), repeat.read_bytes())
            calls.clear()
            with self.assertRaises(FileExistsError):
                run(first)
            self.assertFalse(calls)
            measure.side_effect = interrupted_after_one
            self.assertEqual(run(partial), 143)
            score = json.loads(partial.read_bytes())
            self.assertEqual((score["planned_runs"], score["completed_runs"], score["status"]), (6, 1, "incomplete"))
            self.assertIn("missing_run_evidence", score["acceptance_issues"])
            self.assertNotIn("findings", score["variants"]["bad"]["team"])
