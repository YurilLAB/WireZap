"""How much a crawl baseline of n runs can show, and a prototype for tighter, still-quiet count limits.

The gate treats a page every recorded run reached as required, and lets a count grow to max(2 x, + slack) of
the largest recorded one. Two facts set what n runs can support:

* A page reached in all n runs may still be missed with any probability up to 1 - alpha ** (1 / n) at
  confidence 1 - alpha (the one-sided Clopper-Pearson bound; "rule of three" for large n). Three runs bound it
  only below 63 %; 59 runs are needed to bound it below 5 %.
* For a count with a continuous distribution, a new run exceeds the largest of n i.i.d. recorded runs with
  probability 1 / (n + 1): 25 % for n = 3. Strict "above the recorded maximum" limits are only quiet for counts
  that do not vary, such as the always-zero lockouts and out-of-scope requests.

The recorded rows show the Traditional Spider is deterministic (identical counts in every run), and the Client
Spider varies by up to 14 % (members signed in: 79, 90, 79 requests). The prototype limit below uses that: a count
may exceed the largest recorded one by its recorded spread, a quarter, or an absolute floor, whichever is most. It
never fires on the recorded rows (leave-one-out) and is several times tighter than the current factor of two.
"""

import math
from pathlib import Path
import unittest

import check_wirezap_crawl_gate as gate

# The one file of recorded Chrome rows (see RecordedBaselineTest), whatever day it is named for.
ROWS = next(iter(sorted((Path(__file__).resolve().parents[1] / "docs/benchmarks").glob(
    "crawl-editions-chrome-*.jsonl"))), Path("no-recorded-rows"))


def miss_rate_bound(runs, alpha=0.05):
    """Upper confidence bound on a page's per-run miss probability after `runs` runs that all reached it."""
    return 1 - alpha ** (1 / runs)


def runs_needed(miss_rate, alpha=0.05):
    """Runs that must all reach a page before its miss probability is bounded below miss_rate."""
    return math.ceil(math.log(alpha) / math.log(1 - miss_rate))


def gate_false_alarm(per_page_miss, required_pages):
    """Chance that one gate run flags at least one of `required_pages` independent pages that each miss rarely."""
    return 1 - (1 - per_page_miss) ** required_pages


def proposed_limit(values, relative=0.25, floor=2):
    """Largest count that is not a regression: the maximum plus its spread, a quarter of it or `floor`."""
    most = max(values)
    return most + max(most - min(values), math.ceil(most * relative), floor)


class RunCountTest(unittest.TestCase):
    def test_how_far_n_perfect_runs_bound_a_pages_miss_rate(self):
        bounds = {n: round(miss_rate_bound(n), 3) for n in (2, 3, 5, 10, 20, 30)}
        self.assertEqual(bounds, {2: 0.776, 3: 0.632, 5: 0.451, 10: 0.259, 20: 0.139, 30: 0.095})
        self.assertEqual((runs_needed(0.05), runs_needed(0.01)), (59, 299))
        # Above-the-maximum limits on a varying count: false alarm 1 / (n + 1).
        self.assertEqual([round(1 / (n + 1), 3) for n in (3, 19, 99)], [0.25, 0.05, 0.01])

    def test_many_required_pages_turn_rare_misses_into_frequent_alarms(self):
        # About 200 required page checks per CI run (the anonymous and signed-in editions, both spiders).
        self.assertAlmostEqual(gate_false_alarm(0.001, 200), 0.181, places=3)
        self.assertAlmostEqual(gate_false_alarm(0.0001, 200), 0.020, places=3)
        # With a confirming re-run of a failed configuration, a page must miss twice.
        self.assertAlmostEqual(gate_false_alarm(0.001 ** 2, 200), 0.0002, places=4)


@unittest.skipUnless(ROWS.exists(), "no recorded crawl rows")
class RecordedRowsTest(unittest.TestCase):
    def setUp(self):
        self.groups = {}
        for row in gate.read_rows(ROWS):
            self.groups.setdefault(gate.key(row), []).append(row)

    def test_the_traditional_spider_is_deterministic_and_the_client_spider_varies_a_little(self):
        for name, rows in self.groups.items():
            requests = [row["origin_requests"] for row in rows]
            with self.subTest(run=name):
                if "/spider/" in name:
                    self.assertEqual(len(set(requests)), 1)
                    self.assertEqual(len({tuple(row["http"]) for row in rows}), 1)
                else:
                    self.assertLessEqual(max(requests) / min(requests), 1.2)

    def test_the_current_slack_lets_a_deterministic_spider_triple_its_requests(self):
        for name in ("classic/spider/anonymous", "members/spider/anonymous"):
            rows = self.groups[name]
            recorded = gate.build_baseline(rows)["runs"][name]
            most = recorded["most"]["origin_requests"]
            limit = gate._limit(most, gate.REQUEST_SLACK)
            self.assertGreaterEqual(limit / most, 3)
            self.assertEqual(gate.compare({**rows[0], "origin_requests": limit}, recorded)[0], [])
            self.assertLessEqual(proposed_limit([r["origin_requests"] for r in rows]), most * 1.3)

    def test_doubling_the_traditional_spiders_depth_passes_the_trap_limits(self):
        # With maximum depth d the spider makes 2(d - 1) calendar, d - 1 soft-404 and d - 1 token requests.
        rows = self.groups["traps/spider/anonymous"]
        self.assertEqual(rows[0]["trap_requests"], {"calendar": 8, "soft-404": 4, "tokens": 4})
        recorded = gate.build_baseline(rows)["runs"]["traps/spider/anonymous"]
        depth_ten = {**rows[0], "trap_requests": {"calendar": 18, "soft-404": 9, "tokens": 9}}
        self.assertEqual([r for r in gate.compare(depth_ten, recorded)[0] if "trap" in r], [])
        traps = [r["trap_requests"]["calendar"] for r in rows]
        self.assertLess(proposed_limit(traps), 18)

    def test_the_proposed_limit_is_quiet_leave_one_out(self):
        alarms = []
        for name, rows in self.groups.items():
            for left_out in range(len(rows)):
                others = [r for i, r in enumerate(rows) if i != left_out]
                for metric in ("origin_requests", "not_found_count"):
                    if rows[left_out][metric] > proposed_limit([r[metric] for r in others]):
                        alarms.append((name, metric))
                for family, count in rows[left_out]["trap_requests"].items():
                    if count > proposed_limit([r["trap_requests"][family] for r in others]):
                        alarms.append((name, family))
        self.assertEqual(alarms, [])
        # And it is tighter: the largest allowed growth is a fraction of what the factor of two allows.
        widest = max(proposed_limit([r["origin_requests"] for r in rows]) / max(r["origin_requests"] for r in rows)
                     for rows in self.groups.values())
        self.assertLess(widest, 1.3)


if __name__ == "__main__":
    unittest.main()
