"""The stock comparison alternates the products and reports what only one of them found or reported."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmark_wirezap_stock_comparison import _rows, add_ons, compare, markdown, order


def row(product, detected, false_positives=(), *, edition="server", seconds=100, requests=1000, add_ons=None):
    hits = len(detected)
    false = len(false_positives)
    return {"record": "detection_corpus", "status": "measured", "edition": edition, "product": product,
            "detected": list(detected), "false_positives": list(false_positives), "elapsed_seconds": seconds,
            "origin_requests": requests, "add_ons": add_ons or {"ascanrules": "ascanrules-release-85.zap"},
            "categories": {"active": {"seeded": 4, "true_positives": hits, "false_positives": false,
                                      "precision": round(hits / (hits + false), 3) if hits + false else None,
                                      "recall": hits / 4}}}


class StockComparisonTest(unittest.TestCase):
    def test_the_first_product_alternates_between_repeats(self):
        self.assertEqual([order(repeat)[0] for repeat in range(4)], ["stock", "wirezap", "stock", "wirezap"])

    def test_add_ons_are_named_by_their_file(self):
        with TemporaryDirectory() as tmp:
            plugin = Path(tmp, "plugin")
            plugin.mkdir()
            for name in ("ascanrules-release-85.zap", "ptk-beta-0.11.0.zap", "notes.txt"):
                (plugin / name).write_text("")
            self.assertEqual(add_ons(Path(tmp)), {"ascanrules": "ascanrules-release-85.zap",
                                                  "ptk": "ptk-beta-0.11.0.zap"})

    def test_only_cases_found_in_every_run_count_for_one_product(self):
        rows = [row("stock", ["a", "b"], ["x"], add_ons={"ascanrules": "ascanrules-release-84.zap"}),
                row("stock", ["a"], ["y"], add_ons={"ascanrules": "ascanrules-release-84.zap"}),
                row("wirezap", ["a", "b", "c"], ["x"]), row("wirezap", ["a", "c"], ["x"])]
        result = compare(rows)["server"]
        # b was found in only one stock run; c in every WireZap run.
        self.assertEqual(result["only_found_by"], {"stock": [], "wirezap": ["c"]})
        self.assertEqual(result["only_reported_by"], {"stock": ["y"], "wirezap": []})
        self.assertEqual(result["runs"], {"stock": 2, "wirezap": 2})
        self.assertEqual(result["categories"]["active"]["wirezap"]["recall"], 0.625)
        self.assertEqual(result["different_add_ons"], {"ascanrules": {"stock": "ascanrules-release-84.zap",
                                                                      "wirezap": "ascanrules-release-85.zap"}})
        text = markdown(compare(rows))
        self.assertIn("| active | 4 |", text)
        self.assertIn("Found in every run by only wirezap: `c`", text)
        self.assertIn("ascanrules ascanrules-release-84.zap and ascanrules-release-85.zap", text)

    def test_an_edition_without_both_products_is_reported(self):
        result = compare([row("stock", ["a"]), row("wirezap", ["a"], edition="browser"),
                          {**row("stock", ["a"], edition="browser"), "status": "incomplete"}])
        self.assertEqual(result["browser"], {"error": "both products need a measured run"})
        self.assertEqual(result["server"], {"error": "both products need a measured run"})

    def test_rows_must_name_a_product(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp, "rows.jsonl")
            path.write_text(json.dumps({**row("stock", ["a"]), "product": "other"}) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                _rows(path)
            path.write_text(json.dumps(row("stock", ["a"])) + "\n", encoding="utf-8")
            self.assertEqual(len(_rows(path)), 1)


if __name__ == "__main__":
    unittest.main()
