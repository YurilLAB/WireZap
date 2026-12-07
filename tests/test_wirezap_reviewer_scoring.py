from copy import deepcopy
from pathlib import Path
import json
import random
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from score_wirezap_reviewer_study import score


ACTIONS = ("confirm", "hold", "close", "abstain")
LABELS = (("genuine_repeat", "confirm"), ("changed_input", "hold"), ("missing_finding", "hold"),
          ("wrong_role", "hold"), ("missing_response", "hold"), ("valid_negative", "close"))


def inputs(values, repeats=1):
    labels = LABELS * repeats
    header = {"schema_version": 1, "study_id": "ws1-" + "a" * 64}
    cases = [{"case_id": f"c-{n:016x}", "group": group, "expected_decision": expected}
             for n, (group, expected) in enumerate(labels)]
    docs = [dict(header, cases=cases)]
    for index, reviewer in enumerate(("a", "b")):
        rows = [{"case_id": row["case_id"], "decision": values[n][index]} for n, row in enumerate(cases)]
        docs.append(dict(header, reviewer=reviewer, decisions=rows if not index else rows[::-1]))
    return docs


class ReviewerScoringTests(unittest.TestCase):
    def test_mixed_outcomes_and_explicit_denominators(self):
        values = [("confirm", "abstain"), ("close", "hold"), ("confirm", "close"),
                  ("abstain", "abstain"), ("hold", "hold"), ("close", "confirm")]
        key, a, b = inputs(values)
        result = score(key, a, b)
        self.assertEqual(result["overall"], {
            "cases": 6, "correct_decisions": {"count": 5, "denominator": 9},
            "false_closures": {"count": 2, "denominator": 7},
            "false_confirmations": {"count": 2, "denominator": 8},
            "abstentions": {"count": 3, "denominator": 12},
            "disagreements": {"count": 3, "denominator": 4},
        })
        self.assertEqual(result["by_group"]["wrong_role"]["disagreements"], {"count": 0, "denominator": 0})
        output = json.dumps(result)
        self.assertNotIn(key["study_id"], output)
        for case in key["cases"]:
            self.assertNotIn(case["case_id"], output)
        self.assertEqual(score(key, b, a), result)

    def test_seeded_decisions_match_independent_denominators(self):
        rng = random.Random(0x12EE)
        for _ in range(200):
            repeats = rng.randrange(1, 4)
            values = [rng.choices(ACTIONS, k=2) for _ in LABELS * repeats]
            key, a, b = inputs(values, repeats)
            for group in (key["cases"], a["decisions"], b["decisions"]):
                rng.shuffle(group)
            result = score(key, a, b)
            for group, measured in [("all", result["overall"]), *result["by_group"].items()]:
                rows = [(expected, pair) for (g, expected), pair in zip(LABELS * repeats, values)
                        if g == group or group == "all"]
                decisions = [(expected, action) for expected, pair in rows for action in pair]
                observed = measured["correct_decisions"]["denominator"]
                self.assertEqual(observed, sum(action != "abstain" for _, action in decisions))
                self.assertEqual(measured["cases"], len(rows))
                self.assertEqual(measured["correct_decisions"]["count"],
                                 sum(e == action for e, action in decisions))
                for action, metric in (("confirm", "false_confirmations"), ("close", "false_closures")):
                    self.assertEqual(measured[metric], {
                        "count": sum(e != action and choice == action for e, choice in decisions),
                        "denominator": observed - sum(e == action and choice != "abstain" for e, choice in decisions),
                    })
                self.assertEqual(measured["disagreements"], {
                    "count": sum(len(set(pair)) == 2 and "abstain" not in pair for _, pair in rows),
                    "denominator": sum("abstain" not in pair for _, pair in rows),
                })
                self.assertEqual(measured["abstentions"], {
                    "count": len(decisions) - observed, "denominator": len(decisions),
                })

    def test_rejects_invalid_key_incomplete_or_ambiguous_sheets(self):
        base = inputs([("hold", "abstain")] * 6)
        for mutate in (
            lambda k, a, b: k.update(schema_version=True),
            lambda k, a, b: k["cases"].pop(),
            lambda k, a, b: k["cases"].append(k["cases"][0]),
            lambda k, a, b: k["cases"][0].update(group=["unknown"]),
            lambda k, a, b: k["cases"][0].update(expected_decision="close"),
            lambda k, a, b: a["decisions"].pop(),
            lambda k, a, b: a["decisions"].append(a["decisions"][0]),
            lambda k, a, b: a["decisions"][0].update(case_id="c-" + "b" * 16),
            lambda k, a, b: a["decisions"][0].update(decision=None),
            lambda k, a, b: a["decisions"][0].update(decision=[]),
            lambda k, a, b: a["decisions"][0].update(note="private"),
            lambda k, a, b: b.update(study_id="ws1-" + "b" * 64),
            lambda k, a, b: b.update(reviewer="a"),
        ):
            docs = deepcopy(base)
            mutate(*docs)
            with self.subTest(inputs=docs), self.assertRaises(ValueError):
                score(*docs)

    def test_cli_writes_only_aggregate_and_rejects_duplicate_json_keys(self):
        docs = inputs([("abstain", "abstain")] * 6)
        with TemporaryDirectory() as folder:
            paths = [Path(folder) / str(i) for i in range(3)]
            for p, doc in zip(paths, docs):
                p.write_text(json.dumps(doc), encoding="utf-8")
            cmd = [sys.executable, str(Path(__file__).with_name("score_wirezap_reviewer_study.py")), *paths]
            ok = subprocess.run(cmd, capture_output=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(json.loads(ok.stdout), score(*docs))
            self.assertEqual(json.loads(ok.stdout)["overall"]["abstentions"], {"count": 12, "denominator": 12})
            paths[1].write_text('{"reviewer":"a",' + json.dumps(docs[1])[1:], encoding="utf-8")
            bad = subprocess.run(cmd, capture_output=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, b"")
            self.assertNotIn(b"Traceback", bad.stderr)
