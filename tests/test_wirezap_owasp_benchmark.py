import tempfile
import unittest
from pathlib import Path

import benchmark_wirezap_owasp_benchmark as bm

TARGET = "https://localhost:8443/benchmark"

EXPECTED = """# test name, category, real vulnerability, cwe, Benchmark version: 1.2, 2016-06-1
BenchmarkTest00001,pathtraver,true,22
BenchmarkTest00002,pathtraver,false,22
BenchmarkTest00003,sqli,true,89
BenchmarkTest00004,sqli,false,89
BenchmarkTest00005,sqli,true,89
"""

CRAWLER = """<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<benchmarkSuite testsuite="benchmark" version="1.2">
    <benchmarkTest URL="https://localhost:8443/benchmark/pathtraver-00/BenchmarkTest00001" tcName="BenchmarkTest00001" tcType="SERVLET">
        <cookie name="BenchmarkTest00001" value="File Name;x" />
    </benchmarkTest>
    <benchmarkTest URL="https://localhost:8443/benchmark/sqli-00/BenchmarkTest00003" tcName="BenchmarkTest00003" tcType="SERVLET">
        <getparam name="q" value="a b" />
        <formparam name="BenchmarkTest00003" value="bar&amp;" />
        <header name="X-Extra" value="1" />
    </benchmarkTest>
</benchmarkSuite>
"""


class Files(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    def write(self, name, text):
        (self.path / name).write_text(text, encoding="utf-8")
        return self.path / name

    def test_expected_results_are_read_by_number(self):
        expected = bm.read_expected(self.write("e.csv", EXPECTED))
        self.assertEqual(expected["00001"], ("pathtraver", True, 22))
        self.assertEqual(expected["00004"], ("sqli", False, 89))
        self.assertEqual(len(expected), 5)

    def test_expected_results_refuse_a_row_they_cannot_read(self):
        for bad in ("BenchmarkTest00001,sqli,maybe,89\n", "Test1,sqli,true,89\n", "BenchmarkTest00001,sqli\n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bm.read_expected(self.write("bad.csv", bad))

    def test_crawler_requests_keep_every_input(self):
        requests = bm.read_requests(self.write("c.xml", CRAWLER))
        self.assertEqual(requests["00001"]["cookies"], [("BenchmarkTest00001", "File Name;x")])
        self.assertEqual(requests["00003"]["query"], [("q", "a b")])
        self.assertEqual(requests["00003"]["form"], [("BenchmarkTest00003", "bar&")])
        self.assertEqual(requests["00003"]["headers"], [("X-Extra", "1")])

    def test_crawler_file_with_entities_is_refused(self):
        text = CRAWLER.replace("<benchmarkSuite", '<!DOCTYPE x [<!ENTITY a "b">]>\n<benchmarkSuite', 1)
        with self.assertRaises(ValueError):
            bm.read_requests(self.write("e.xml", text))


class Requests(unittest.TestCase):
    def test_raw_request_is_a_post_with_its_inputs_encoded(self):
        request = {"url": TARGET + "/sqli-00/BenchmarkTest00003", "query": [("q", "a b")],
                   "form": [("BenchmarkTest00003", "bar&")], "headers": [("X-Extra", "1")],
                   "cookies": [("c", "File Name;x")]}
        head, body = bm.raw_request(request).split("\r\n\r\n")
        lines = head.split("\r\n")
        self.assertEqual(lines[0], f"POST {TARGET}/sqli-00/BenchmarkTest00003?q=a+b HTTP/1.1")
        self.assertIn("Host: localhost:8443", lines)
        self.assertIn("X-Extra: 1", lines)
        self.assertIn("Cookie: c=File%20Name%3Bx", lines)
        self.assertEqual(body, "BenchmarkTest00003=bar%26")
        self.assertIn(f"Content-Length: {len(body)}", lines)


class Policy(unittest.TestCase):
    class Api:
        def __init__(self, scanners):
            self.scanners = scanners
            self.calls = []

        def call(self, component, kind, name, **params):
            self.calls.append((name, params))
            if name == "scanners":
                return {"scanners": [{"id": str(rule), "enabled": "false"} for rule in self.scanners]}
            return {"Result": "OK"}

    def test_enables_only_the_rules_the_installation_has_and_returns_the_others(self):
        api = self.Api([6, 40012])
        missing = bm._policy(api, "benchmark", (6, 300001))
        self.assertEqual(missing, [300001])
        enabled = [params["ids"] for name, params in api.calls if name == "enableScanners"]
        self.assertEqual(enabled, ["6"])
        strengths = [params["id"] for name, params in api.calls if name == "setScannerAttackStrength"]
        self.assertEqual(strengths, ["6"])

    def test_misses_nothing_when_the_installation_has_every_rule(self):
        api = self.Api([6, 300001])
        self.assertEqual(bm._policy(api, "benchmark", (6, 300001)), [])
        enabled = [params["ids"] for name, params in api.calls if name == "enableScanners"]
        self.assertEqual(enabled, ["6,300001"])

    def test_refuses_a_section_none_of_whose_rules_the_installation_has(self):
        with self.assertRaisesRegex(ValueError, "none of the section's rules"):
            bm._policy(self.Api([40012]), "benchmark", (6, 300001))


class Scoring(unittest.TestCase):
    def alerts(self):
        return [
            {"pluginId": "6", "url": TARGET + "/pathtraver-00/BenchmarkTest00001"},
            # Another rule, a test page and another host never count.
            {"pluginId": "10020", "url": TARGET + "/pathtraver-00/BenchmarkTest00002"},
            {"pluginId": "6", "url": TARGET + "/pathtraver-00/BenchmarkTest00002.html"},
            {"pluginId": "6", "url": "https://other:8443/benchmark/pathtraver-00/BenchmarkTest00002"},
            {"pluginId": "40018", "url": TARGET + "/sqli-00/BenchmarkTest00004?x=1"},
            {"pluginId": "40019", "url": TARGET + "/sqli-00/BenchmarkTest00004"},
            {"pluginId": "40018", "url": TARGET + "/sqli-00/BenchmarkTest00003"},
        ]

    def test_only_the_sections_rules_on_a_servlet_report_a_test(self):
        self.assertEqual(bm.reported_tests(self.alerts(), (6,), TARGET), {"00001": {"6"}})
        self.assertEqual(bm.reported_tests(self.alerts(), bm.SECTIONS["sqli"], TARGET),
                         {"00003": {"40018"}, "00004": {"40018", "40019"}})

    def test_score_counts_each_test_once(self):
        expected = {"00003": ("sqli", True, 89), "00004": ("sqli", False, 89), "00005": ("sqli", True, 89),
                    "00001": ("pathtraver", True, 22)}
        reported = bm.reported_tests(self.alerts(), bm.SECTIONS["sqli"], TARGET)
        result = bm.score(expected, "sqli", reported)
        self.assertEqual((result["true_positives"], result["false_negatives"], result["false_positives"],
                          result["true_negatives"]), (1, 1, 1, 0))
        self.assertEqual((result["tpr"], result["fpr"], result["score"]), (0.5, 1.0, -0.5))
        self.assertEqual(result["reported_vulnerable"], ["00003"])
        self.assertEqual(result["reported_safe"], ["00004"])

    def test_alerts_on_false_positives_keep_what_raised_them(self):
        alerts = [{"pluginId": "40018", "alertRef": "40018", "url": TARGET + "/sqli-00/BenchmarkTest00004",
                   "param": "x", "attack": "a' AND '1'='1", "evidence": "", "other": "The page results were"},
                  {"pluginId": "40018", "url": TARGET + "/sqli-00/BenchmarkTest00003"},
                  {"pluginId": "10020", "url": TARGET + "/sqli-00/BenchmarkTest00004"}]
        found = bm.alerts_on(alerts, bm.SECTIONS["sqli"], {"00004"})
        self.assertEqual(found, [{"test": "00004", "pluginId": "40018", "alertRef": "40018", "param": "x",
                                  "attack": "a' AND '1'='1", "evidence": "", "otherinfo": "The page results were"}])

    def test_tests_of_another_section_are_listed_apart(self):
        expected = {"00003": ("sqli", True, 89), "00001": ("pathtraver", True, 22)}
        result = bm.score(expected, "sqli", {"00001": {"40018"}})
        self.assertEqual(result["outside_section"], ["00001"])
        self.assertEqual(result["false_positives"], 0)


if __name__ == "__main__":
    unittest.main()
