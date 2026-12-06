from copy import deepcopy
from itertools import product
import json
import unittest

from score_wirezap_reading import LANES, LEAVES, ORDER, score_reading


def example():
    result = {}
    for lane in LANES:
        inherited = set()
        for engine, local in zip(ORDER, ({"guide"}, {"archive"}, {"release-notes"})):
            verified = set(LEAVES) if lane == "baseline" else local
            result[lane, engine] = {"status": "complete", "inherited": set(inherited),
                                    "verified": verified, "successful_gets": dict.fromkeys(verified, 1)}
            if lane == "handoff":
                inherited.update(verified)
    return result


class ReadingScoreTest(unittest.TestCase):
    def test_origin_work_and_received_handoff_are_counted_separately(self):
        records = example()
        records["baseline", "spider"]["successful_gets"]["archive"] += 2
        records["handoff", "spiderAjax"]["successful_gets"]["archive"] += 1
        result = score_reading(records)
        self.assertEqual(result["comparison"], {"status": "complete", "equal_verified_routes": True,
                                                "successful_leaf_gets_saved": 7, "cross_engine_revisits_saved": 6})
        baseline, handoff = (result["lanes"][key] for key in LANES)
        self.assertEqual((baseline["successful_leaf_gets"], baseline["duplicate_leaf_gets"],
                          baseline["within_engine_duplicate_leaf_gets"]), (11, 8, 2))
        self.assertEqual((handoff["successful_leaf_gets"], handoff["duplicate_leaf_gets"],
                          handoff["within_engine_duplicate_leaf_gets"]), (4, 1, 1))
        self.assertEqual((baseline["cross_engine_revisits"], handoff["cross_engine_revisits"]), (6, 0))
        baseline_second = baseline["engines"]["spiderAjax"]
        self.assertEqual((baseline_second["inherited"], baseline_second["newly_contributed"]), ([], []))
        self.assertEqual((baseline_second["duplicate_leaf_gets"],
                          baseline_second["within_engine_duplicate_leaf_gets"]), (3, 0))
        ajax = handoff["engines"]["spiderAjax"]
        self.assertEqual((ajax["inherited"], ajax["verified"], ajax["newly_contributed"]),
                         (["guide"], ["archive"], ["archive"]))
        self.assertEqual(handoff["engines"]["spiderClient"]["inherited"], ["archive", "guide"])
        self.assertEqual(handoff["verified"], sorted(LEAVES))

    def test_uncorroborated_positive_counts_cannot_inflate_baseline_cost(self):
        records = example()
        records["baseline", "spider"]["verified"].remove("archive")
        records["baseline", "spider"]["successful_gets"]["archive"] = 900
        with self.assertRaises(ValueError):
            score_reading(records)
        records["baseline", "spider"]["successful_gets"]["archive"] = 0
        self.assertEqual(score_reading(records)["comparison"]["successful_leaf_gets_saved"], 5)

    def test_change_only_within_engine_does_not_change_cross_engine_revisits(self):
        records = example()
        for engine in ORDER:
            records["baseline", engine].update(verified=records["handoff", engine]["verified"].copy(),
                                               successful_gets=records["handoff", engine]["successful_gets"].copy())
        records["baseline", "spider"]["successful_gets"]["guide"] += 10
        comparison = score_reading(records)["comparison"]
        self.assertEqual(comparison["successful_leaf_gets_saved"], 10)
        self.assertEqual(comparison["cross_engine_revisits_saved"], 0)

    def test_equal_short_or_different_sets_do_not_establish_a_saving(self):
        records = example()
        records["handoff", "spiderClient"]["verified"].clear()
        records["handoff", "spiderClient"]["successful_gets"].clear()
        for remove_baseline_too in (False, True):
            with self.subTest(equal_short=remove_baseline_too):
                if remove_baseline_too:
                    for engine in ORDER:
                        records["baseline", engine]["verified"].discard("release-notes")
                        records["baseline", engine]["successful_gets"].pop("release-notes")
                result = score_reading(records)
                self.assertEqual((result["status"], result["completed_runs"]), ("complete", 6))
                self.assertEqual(result["comparison"], {"status": "incomplete", "reason": "coverage_shortfall"})

    def test_missing_and_incomplete_runs_suppress_totals_but_keep_known_local_counts(self):
        for failure in ("incomplete", "missing"):
            records = example()
            if failure == "missing":
                del records["baseline", "spiderAjax"]
            else:
                records["baseline", "spiderAjax"] = {"status": "incomplete", "inherited": set()}
            result = score_reading(records)
            baseline = result["lanes"]["baseline"]
            self.assertEqual((result["planned_runs"], result["completed_runs"], baseline["completed"]), (6, 5, False))
            self.assertEqual(baseline["engines"]["spiderAjax"]["status"], failure)
            self.assertNotIn("successful_leaf_gets", baseline)
            last = baseline["engines"]["spiderClient"]
            self.assertEqual(last["successful_leaf_gets"], 3)
            self.assertIsNone(last["duplicate_leaf_gets"])
            self.assertIsNone(last["newly_contributed"])
            self.assertEqual(result["comparison"], {"status": "incomplete", "reason": "missing_run_evidence"})

    def test_bad_counts_unbacked_local_evidence_and_wrong_inheritance_rejected(self):
        for lane, engine, bad in [
            ("baseline", "spiderClient", {"inherited": {"guide"}}),
            ("handoff", "spiderAjax", {"inherited": None}),
            ("handoff", "spiderAjax", {"inherited": set()}),
            ("handoff", "spiderAjax", {"inherited": {"archive"}}),
            ("handoff", "spiderClient", {"verified": {"guide"}}),
            ("handoff", "spiderAjax", {"verified": {"private-token"}, "successful_gets": {"private-token": 1}}),
            ("baseline", "spider", {"successful_gets": {"guide": True}}),
            ("baseline", "spider", {"successful_gets": {"guide": -5}}),
            ("baseline", "spider", {"successful_gets": {"guide": 2.2}}),
            ("baseline", "spider", {"successful_gets": []}),
        ]:
            records = example()
            records[lane, engine].update(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError) as error:
                score_reading(records)
            self.assertNotIn("private-token", str(error.exception))
        records = example()
        del records["baseline", "spider"]["inherited"]
        with self.assertRaises(ValueError):
            score_reading(records)
        with self.assertRaises(ValueError):
            score_reading({("handoff", "invalid"): {}})

    def test_zero_negative_and_positive_deltas_and_order_stability(self):
        for b, h in product(range(4), range(9)):
            records = example()
            records["baseline", "spiderClient"]["successful_gets"]["guide"] += b
            records["handoff", "spiderClient"]["successful_gets"]["release-notes"] += h
            records["handoff", "spiderClient"]["successful_gets"]["guide"] = 0
            original = deepcopy(records)
            result = score_reading(records)
            self.assertEqual(result["comparison"]["successful_leaf_gets_saved"], 6 + b - h)
            self.assertEqual(records, original)
            reverse = score_reading(dict(reversed(records.items())))
            self.assertEqual(json.dumps(result), json.dumps(reverse))
