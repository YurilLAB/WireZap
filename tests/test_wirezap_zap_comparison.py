"""Check the stock ZAP and WireZap comparison summary and its charts."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
import xml.etree.ElementTree as ET

import benchmark_wirezap_zap_comparison as comparison

SVG = "{http://www.w3.org/2000/svg}"
SECTIONS = {"cmdi": (126, 125), "sqli": (272, 232), "xss": (246, 209), "pathtraver": (133, 135)}


def owasp_row(product, round_, section, found, false_positives, *, status="measured", reported=None):
    vulnerable, safe = SECTIONS[section]
    return {"record": "owasp_benchmark", "product": product, "round": round_, "section": section,
            "status": status, "true_positives": found, "false_negatives": vulnerable - found,
            "false_positives": false_positives, "true_negatives": safe - false_positives,
            "score": found / vulnerable - false_positives / safe, "scan_seconds": 10.0 * round_,
            "scan_requests": 1000 * round_,
            "reported_vulnerable": reported if reported is not None else [f"v{i}" for i in range(found)],
            "reported_safe": [f"s{i}" for i in range(false_positives)]}


def corpus_row(product, round_, *, detected=("a", "b"), false_positives=("x",)):
    return {"record": "detection_corpus", "product": product, "round": round_, "edition": "server",
            "status": "measured", "elapsed_seconds": 60 + round_, "origin_requests": 30000,
            "detected": list(detected), "false_positives": list(false_positives),
            "categories": {"active": {"seeded": 71, "true_positives": 60, "false_positives": 1, "precision": 0.98,
                                      "recall": 0.85},
                           "passive": {"seeded": 90, "true_positives": 80, "false_positives": 4,
                                       "precision": 0.95, "recall": 0.89}}}


def resources(benchmark, product, round_, section, rss, cpu):
    return {"record": "resources", "benchmark": benchmark, "product": product, "round": round_,
            "section": section, "peak_rss_mib": rss, "cpu_seconds": cpu}


def rows(dvwa=False):
    result = []
    for product, share, fps in (("wirezap", 0.9, 0), ("stock", 0.6, 2)):
        for round_ in (1, 2):
            for section, (vulnerable, _) in SECTIONS.items():
                result.append(owasp_row(product, round_, section, int(vulnerable * share), fps))
                result.append(resources("owasp", product, round_, section, 800 + round_, 50.0))
            result.append(corpus_row(product, round_))
            result.append(resources("corpus", product, round_, "server", 1200.0, 150.0))
            if dvwa:
                result.append({"record": "dvwa_detection", "product": product, "round": round_,
                               "status": "measured", "detected": ["brute", "exec", "sqli"][: 3 - (product == "stock")],
                               "missed": [] if product == "wirezap" else ["sqli"], "alerts": 500,
                               "elapsed_seconds": 400, "scan_requests": 9000,
                               "scan_signed_out": {"40018": 78, "40012": 1} if product == "stock" else {}})
                result.append(resources("dvwa", product, round_, None, 1500.0, 900.0))
    return result


class SummarizeTest(unittest.TestCase):

    def test_reduces_each_benchmark_by_product(self):
        summary = comparison.summarize(rows())
        cmdi = summary["owasp"]["cmdi"]
        self.assertEqual(cmdi["wirezap"]["vulnerable"], 126)
        self.assertEqual(cmdi["wirezap"]["safe"], 125)
        self.assertEqual(cmdi["wirezap"]["found"], [113, 113])
        self.assertEqual(cmdi["stock"]["false_positives"], [2, 2])
        self.assertEqual(cmdi["wirezap"]["peak_rss_mib"], [801, 802])
        self.assertEqual(cmdi["wirezap"]["requests"], [1000, 2000])
        self.assertEqual(summary["corpus"]["stock"]["categories"]["passive"]["seeded"], 90)
        self.assertEqual(summary["corpus"]["wirezap"]["seconds"], [61, 62])
        self.assertEqual(summary["runs"], {"wirezap": {"scans": 10, "completed": 10},
                                           "stock": {"scans": 10, "completed": 10}})
        self.assertNotIn("dvwa", summary)
        self.assertNotIn("failed", summary)

    def test_measures_how_far_the_rounds_agree(self):
        data = rows()
        data[0]["reported_vulnerable"] = ["v1", "v2", "v3"]
        data[10]["reported_vulnerable"] = ["v2", "v3", "v4"]
        data[0]["reported_safe"] = data[10]["reported_safe"] = []
        summary = comparison.summarize(data)
        # v2 and v3 in both rounds, of v1 to v4 in either.
        self.assertEqual(summary["owasp"]["cmdi"]["wirezap"]["agreement"], 0.5)
        self.assertEqual(summary["owasp"]["sqli"]["wirezap"]["agreement"], 1.0)

    def test_counts_dvwa_answers_that_were_the_sign_in_page(self):
        summary = comparison.summarize(rows(dvwa=True))
        self.assertEqual(summary["dvwa"]["stock"]["signed_out"], [79, 79])
        self.assertEqual(summary["dvwa"]["wirezap"]["signed_out"], [0, 0])
        self.assertEqual(summary["dvwa"]["wirezap"]["modules"], 3)
        self.assertEqual(summary["dvwa"]["stock"]["found"], [2, 2])

    def test_names_a_scan_that_did_not_complete(self):
        data = rows()
        data[2]["status"] = "failed"
        summary = comparison.summarize(data)
        self.assertEqual(summary["failed"], ["wirezap sqli round 1"])
        self.assertEqual(summary["runs"]["wirezap"], {"scans": 10, "completed": 9})

    def test_refuses_rows_without_a_product_or_a_missing_run(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "rows.jsonl"
            path.write_text(json.dumps({"record": "owasp_benchmark", "round": 1}) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "line 1 has no product or round"):
                comparison.read_rows(path)
        with self.assertRaisesRegex(ValueError, "no stock run of the Benchmark's cmdi section"):
            comparison.summarize([row for row in rows()
                                  if not (row["product"] == "stock" and row.get("section") == "cmdi")])


class TablesTest(unittest.TestCase):

    def test_gives_the_results_at_a_glance_and_by_section(self):
        text = comparison.tables(comparison.summarize(rows(dvwa=True)))
        self.assertIn("| Measure | ZAP 2.17.1 | WireZap |", text)
        # 0.9 and 0.6 of 777 vulnerable cases, the same in both rounds.
        self.assertIn("| Benchmark vulnerable cases found, of 777 | 464 | 697 |", text)
        self.assertIn("| Benchmark scan time, four sections, seconds | 40 to 80 | 40 to 80 |", text)
        self.assertIn("| DVWA requests answered with the sign-in page | 79 | 0 |", text)
        self.assertIn("| Command injection | 126, 125 | 75, 2 | 113, 0 | 0.579 | 0.897 |", text)
        self.assertIn("| Scans that completed | 12 of 12 | 12 of 12 |", text)

    def test_writes_the_tables_from_a_summary_file(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "summary.json").write_text(json.dumps(comparison.summarize(rows())), encoding="utf-8")
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(comparison.main(["tables", str(folder / "summary.json")]), 0)
            self.assertIn("| Corpus issues found, of 161 | 140 | 140 |", out.getvalue())


class TicksTest(unittest.TestCase):

    def test_ticks_end_just_past_the_largest_value(self):
        self.assertEqual(comparison._ticks(202_346), [0, 50_000, 100_000, 150_000, 200_000, 250_000])
        self.assertEqual(comparison._ticks(1_736.9), [0, 500, 1_000, 1_500, 2_000])
        self.assertEqual(comparison._ticks(22), [0, 5, 10, 15, 20, 25])
        self.assertEqual(comparison._ticks(4), [0, 1, 2, 3, 4])
        self.assertEqual(comparison._ticks(0), [0, 1])

    def test_counts_are_whole_numbers_with_separators(self):
        self.assertEqual(comparison._count(1_227.7), "1,228")
        self.assertEqual(comparison._count(3), "3")
        self.assertEqual(comparison._count(2.5), "2.5")


class ChartsTest(unittest.TestCase):

    def setUp(self):
        self.charts = comparison.charts(comparison.summarize(rows(dvwa=True)), None)

    def test_draws_four_charts_that_parse_as_svg(self):
        self.assertEqual(sorted(self.charts), ["comparison-accuracy.svg", "comparison-detection.svg",
                                               "comparison-performance.svg", "comparison-reliability.svg"])
        for name, svg in self.charts.items():
            root = ET.fromstring(svg)
            self.assertEqual(root.tag, SVG + "svg", name)
            self.assertTrue(root.find(SVG + "title").text, name)
            self.assertTrue(root.find(SVG + "desc").text, name)

    def test_labels_each_bar_with_its_value_and_draws_its_length_to_scale(self):
        root = ET.fromstring(self.charts["comparison-detection.svg"])
        bars = {path.find(SVG + "title").text: path.get("d") for path in root.iter(SVG + "path")}
        wirezap = bars["WireZap, Command injection (126): 90%"]
        stock = bars["ZAP 2.17.1, Command injection (126): 60%"]

        def length(d):
            return float(re.match(r"M[\d.]+,[\d.]+h([\d.]+)a4", d).group(1)) + 4

        # 113 and 75 of 126: the bars keep the ratio of the values.
        self.assertAlmostEqual(length(wirezap) / length(stock), 113 / 75, places=2)
        texts = [text.text for text in root.iter(SVG + "text")]
        self.assertIn("90%", texts)
        self.assertIn("60%", texts)
        self.assertIn("DVWA modules (3)", texts)

    def test_describes_every_value_for_a_reader_who_cannot_see_the_chart(self):
        root = ET.fromstring(self.charts["comparison-reliability.svg"])
        description = root.find(SVG + "desc").text
        self.assertIn("ZAP 2.17.1 79.0", description)
        self.assertIn("WireZap 0.0", description)
        self.assertIn("WireZap 100.0%", description)

    def test_draws_no_bar_for_a_zero(self):
        root = ET.fromstring(self.charts["comparison-accuracy.svg"])
        titles = [path.find(SVG + "title").text for path in root.iter(SVG + "path")]
        self.assertNotIn("WireZap, Command injection: 0", titles)
        self.assertIn("ZAP 2.17.1, Command injection: 2", titles)

    def test_writes_the_charts_from_a_summary_file(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            data = folder / "rows.jsonl"
            data.write_text("".join(json.dumps(row) + "\n" for row in rows()), encoding="utf-8")
            self.assertEqual(comparison.main(["summarize", str(data), str(folder / "summary.json")]), 0)
            self.assertEqual(comparison.main(["charts", str(folder / "summary.json"), str(folder / "out")]), 0)
            self.assertEqual(len(list((folder / "out").glob("*.svg"))), 4)


if __name__ == "__main__":
    unittest.main()
