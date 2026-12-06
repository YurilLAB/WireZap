from copy import deepcopy
import itertools
import json
import unittest

from test_wirezap_cli import assessment, cli
from test_wirezap_comparison import bind
from test_wirezap_har import archive, entry, record_for
from tools.wirezap.assessment import assessment_reports, report_from_record
from tools.wirezap.comparison import compare_assessments
from tools.wirezap.sharing import comparison_document


def record(job, provider):
    data = assessment()
    data["schema_version"] = 4
    data["coverage"]["spider_run"] = {k: v for k, v in (("job", job), ("started_by", provider))
                                      if v is not None}
    return data


class SpiderReadinessTest(unittest.TestCase):
    def test_independently_labelled_readiness_matrix(self):
        for job, provider, browser, extension, login, ended, visited in itertools.product(
            (None, "spider", "spiderAjax", "spiderClient"), (None, "spider", "spiderAjax", "client"),
            (None, False, True), (None, False, True), (False, True), (False, True), (False, True),
        ):
            case = job, provider, browser, extension, login, ended, visited
            data = record(job, provider)
            coverage = data["coverage"]
            for key, value in (("browser_ready", browser), ("extension_ready", extension)):
                if value is None:
                    del coverage[key]
                else:
                    coverage[key] = value
            coverage["authenticated"] = login
            coverage["stop_reason"] = "exhausted" if ended else "time_limit"
            if not visited:
                coverage["observations"].clear()
            ready = ((job == provider == "spider")
                     or (job == provider == "spiderAjax" and browser)
                     or (job in ("spiderAjax", "spiderClient") and provider == "client" and browser and extension))
            result = report_from_record(data)
            self.assertEqual(result["coverage"]["status"] == "complete", bool(ready and login and ended and visited), case)
            self.assertEqual(result["coverage"]["reached"], int(visited), case)
            self.assertEqual(result["findings"][0]["verification"], "reproduced", case)

    def test_legacy_and_invalid_records_do_not_bypass_readiness(self):
        data = record("spider", "spider")
        coverage = data["coverage"]
        del coverage["browser_ready"], coverage["extension_ready"]
        self.assertEqual(cli(json.dumps(data).encode()).returncode, 0)
        for version in (1, 2, 3):
            data["schema_version"] = version
            self.assertEqual(cli(json.dumps(data).encode()).returncode, 3)
        data["schema_version"] = 4
        for value in (None, [], {"job": []}, {"started_by": {}}, {"started_by": None},
                      {"job": "private-canary"}, {"planned_by": "spider"}):
            coverage["spider_run"] = value
            result = cli(json.dumps(data).encode())
            self.assertEqual((result.returncode, result.stdout), (1, b""))
            self.assertNotIn(b"private", result.stderr)
        coverage["spider_run"] = {"job": "spider", "started_by": "spider"}
        coverage["browser_ready"] = "false"
        self.assertEqual(cli(json.dumps(data).encode()).returncode, 1)

    def test_private_har_diagnostics_and_browser_document_attribution(self):
        har = archive(entry())
        data = record_for(har)
        data["schema_version"] = 4
        coverage = data["coverage"]
        for run in ({}, {"job": "spiderAjax"}, {"job": "spiderClient", "started_by": "spider"}):
            coverage["spider_run"] = run
            report, diagnostics = assessment_reports(data, har=har)
            self.assertEqual(report["coverage"], {"expected": 1, "reached": 1, "status": "incomplete"})
            self.assertEqual(diagnostics["coverage"]["reasons"], ["spider_start_unverified"])
            self.assertNotIn("spider_run", json.dumps(report))
        coverage["spider_run"] = {"job": "spider", "started_by": "spider"}
        self.assertEqual(report_from_record(data, har=har)["coverage"]["status"], "complete")
        data["har"]["routes"][0]["require_document_request"] = True
        with self.assertRaisesRegex(ValueError, "Traditional Spider"):
            assessment_reports(data, har=har)

    def test_comparison_and_recipient_use_actual_provider(self):
        before = record("spiderClient", "client")
        for job, provider, version, expected in (
            ("spiderAjax", "client", 4, []),
            ("spiderAjax", "spiderAjax", 4, ["spider_provider_changed"]),
            ("spider", "spider", 4, ["spider_provider_changed"]),
            ("spiderAjax", None, 4, ["after_coverage_incomplete", "spider_provider_unknown"]),
            ("spiderClient", "client", 3, ["spider_provider_unknown"]),
        ):
            after = bind(record(job, provider), run_id="next")
            after["schema_version"] = version
            result = compare_assessments(before, after)
            self.assertEqual(result["comparison_limits"], expected)
            public = comparison_document(result)
            self.assertEqual(public["comparison_limits"], sorted(expected))
            self.assertNotIn("started_by", json.dumps(public))
        earlier = deepcopy(before)
        earlier["schema_version"] = 3
        self.assertEqual(compare_assessments(earlier, after)["comparison_limits"], [])
