import itertools
import json
import unittest

from score_wirezap_site_pair import ENGINES, score_site_pair


CREDENTIAL = ("credential-canary", "archive")
POLICY = ("policy-canary", "catalog")
HEADER = ("nosniff-missing", "catalog")


def run(http=(), *, documents=(), blocked=(), control=(), findings=()):
    return {"status": "complete", "http": http, "documents": documents, "blocked": blocked,
            "control_arrivals": control, "findings": findings}


class SitePairScoreTest(unittest.TestCase):
    def test_union_preserves_identity_and_deduplicates_provider_overlap(self):
        runs = {(v, engine): run() for v in ("good", "bad") for engine in ENGINES}
        runs["good", "spider"] = run(["home", "guide"])
        runs["bad", "spider"] = run(["home", "archive"], findings=[CREDENTIAL, CREDENTIAL])
        runs["bad", "spiderClient"] = run(["home", "catalog", "dashboard"], documents=["home", "dashboard"],
                                          blocked=["dashboard"], findings=[POLICY])
        runs["bad", "spiderAjax"] = run(["catalog", "archive"], documents=["archive"], findings=[CREDENTIAL, HEADER])
        result = score_site_pair(ENGINES, runs)
        self.assertEqual((result["status"], result["planned_runs"], result["completed_runs"]), ("complete", 6, 6))
        bad = result["variants"]["bad"]
        team = bad["team"]
        self.assertEqual(team["http"]["public"]["routes"], ["archive", "catalog", "home"])
        self.assertEqual(team["http"]["protected"]["routes"], ["dashboard"])
        self.assertEqual(team["documents"]["public"]["routes"], ["archive", "home"])
        self.assertEqual(team["documents"]["protected"]["routes"], ["dashboard"])
        self.assertEqual(team["blocked"], ["dashboard"])
        self.assertIsNone(bad["engines"]["spider"]["documents"])
        self.assertEqual((team["findings"]["tp"], team["findings"]["fp"], team["findings"]["fn"]), (3, 0, 0))
        self.assertEqual(team["exclusive"]["spider"]["findings"], [])
        self.assertEqual(team["exclusive"]["spiderClient"]["http"], ["dashboard"])
        self.assertEqual(team["exclusive"]["spiderAjax"]["findings"], [{"rule": "nosniff-missing", "route": "catalog"}])
        self.assertEqual(result["paired"]["spider"]["http"], {"good_only": ["guide"], "bad_only": ["archive"]})

    def test_clean_false_positive_wrong_route_findings_and_zero_denominators(self):
        wrong = ("credential-canary", "home")
        runs = {("good", "spider"): run(["archive"], findings=[CREDENTIAL]),
                ("bad", "spider"): run(["home", "catalog"], findings=[wrong, POLICY])}
        result = score_site_pair(["spider"], runs)
        clean = result["variants"]["good"]["team"]["findings"]
        self.assertEqual((clean["tp"], clean["fp"], clean["fn"], clean["precision"], clean["recall"]),
                         (0, 1, 0, 0, None))
        bad = result["variants"]["bad"]["team"]["findings"]
        self.assertEqual((bad["tp"], bad["fp"], bad["fn"], bad["precision"], bad["recall"]), (1, 1, 2, 1/2, 1/3))
        self.assertEqual(bad["unexpected"], [{"rule": wrong[0], "route": "home"}])
        runs["good", "spider"] = run()
        result = score_site_pair(["spider"], runs)
        self.assertIsNone(result["variants"]["good"]["team"]["findings"]["precision"])
        self.assertIsNone(result["variants"]["good"]["team"]["findings"]["recall"])
        self.assertIsNone(result["variants"]["good"]["team"]["documents"])

    def test_held_out_arrivals_and_login_challenges_never_improve_recall(self):
        runs = {("good", "spiderClient"): run(),
                ("bad", "spiderClient"): run(["unlinked", "login"], documents=["unlinked", "login"],
                                             blocked=["dashboard", "profile"], control=["unlinked"],
                                             findings=[("credential-canary", "unlinked")])}
        team = score_site_pair(["spiderClient"], runs)["variants"]["bad"]["team"]
        self.assertEqual((team["control_arrivals"], team["blocked"]), (["unlinked"], ["dashboard", "profile"]))
        self.assertEqual(team["http"]["protected"]["reached"], 0)
        self.assertEqual(team["documents"]["protected"]["reached"], 0)
        self.assertEqual(team["http"]["public"]["routes"], ["login"])
        self.assertEqual(team["documents"]["public"]["routes"], ["login"])
        self.assertEqual((team["findings"]["tp"], team["findings"]["fp"], team["findings"]["fn"]), (0, 0, 3))
        self.assertEqual(team["exclusive"]["spiderClient"]["http"], ["login"])

    def test_no_summary_borrows_evidence_from_failed_missing_or_other_variant_runs(self):
        runs = {("good", "spider"): run(["archive"], findings=[CREDENTIAL]),
                ("bad", "spider"): run(["home"]),
                ("bad", "spiderAjax"): {"status": "incomplete", "findings": [CREDENTIAL], "http": ["archive"]}}
        result = score_site_pair(["spider", "spiderAjax"], runs)
        self.assertEqual((result["status"], result["planned_runs"], result["completed_runs"]), ("incomplete", 4, 2))
        for variant, expected in (("good", "missing"), ("bad", "incomplete")):
            self.assertEqual(result["variants"][variant]["engines"]["spiderAjax"], {"status": expected})
            self.assertEqual(result["variants"][variant]["team"],
                             {"status": "incomplete", "unavailable_engines": ["spiderAjax"]})
        self.assertEqual(result["variants"]["bad"]["engines"]["spider"]["findings"]["fn"], 3)
        self.assertEqual(result["paired"]["spiderAjax"], {"status": "incomplete"})

    def test_wrong_evidence_or_duplicate_plan_rejected_without_leaking_input(self):
        key = ("good", "spider")
        for engines, rows in [
            (["spider", "spider"], {}), ([], {}), (["canary:secret"], {}),
            (["spider"], {("bad", "spiderClient"): run()}),
            (["spider"], {key: {"status": "surprise"}}),
            (["spider"], {key: {"status": "complete"}}),
            (["spider"], {key: run(http="")}),
            (["spider"], {key: run(http=[{}])}),
            (["spider"], {key: run(["canary:secret"])}),
            (["spider"], {key: run(["home"], findings=[("canary:secret", "home")])}),
            (["spider"], {key: run(["home"], findings=[CREDENTIAL])}),
            (["spider"], {key: run(["home"], documents=["home"])}),
            (["spider"], {key: run(["unlinked"])}),
            (["spider"], {key: run(control=["home"])}),
            (["spider"], {key: run(blocked=["home"])}),
            (["spiderClient"], {("good", "spiderClient"): run([], documents=["home"])}),
        ]:
            with self.subTest(engines=engines, rows=rows), self.assertRaises(ValueError) as context:
                score_site_pair(engines, rows)
            self.assertNotIn("canary:secret", str(context.exception))

    def test_all_subsets_check_missing_positive_denominator_and_exact_pairing(self):
        candidates = (CREDENTIAL, POLICY, HEADER, ("credential-canary", "catalog"))
        for n in range(5):
            for selected in itertools.combinations(candidates, n):
                expected_tp = sum(item in (CREDENTIAL, POLICY, HEADER) for item in selected)
                row = run(["archive", "catalog"], findings=selected)
                result = score_site_pair(["spider"], {("good", "spider"): row, ("bad", "spider"): row})
                good, bad = [result["variants"][v]["team"]["findings"] for v in ("good", "bad")]
                self.assertEqual((good["tp"], good["fp"], good["fn"]), (0, n, 0))
                self.assertEqual((bad["tp"], bad["fp"], bad["fn"]), (expected_tp, n - expected_tp, 3 - expected_tp))
                self.assertNotIn("NaN", json.dumps(result, allow_nan=False))
