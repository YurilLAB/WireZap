"""Check the generated study against the actual assessment comparison and draft CLIs."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from generate_wirezap_reviewer_study import study_files, write_study


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "tests" / "generate_wirezap_reviewer_study.py"


class ReviewerStudyTest(unittest.TestCase):
    def test_counterbalanced_packets_are_blinded_and_have_empty_decision_forms(self):
        files = study_files(473)
        key = files["coordinator/key.json"]
        ids = {row["case_id"] for row in key["cases"]}
        self.assertEqual(len(ids), 6)
        self.assertRegex(key["study_id"], r"^ws1-[a-f0-9]{64}$")
        groups = {row["group"] for row in key["cases"]}
        orders = []
        for reviewer in ("a", "b"):
            packet = files[f"reviewer-{reviewer}/packet.json"]
            answers = files[f"reviewer-{reviewer}/decisions.json"]
            order = [card["case_id"] for card in packet["cases"]]
            self.assertEqual(set(order), ids)
            self.assertEqual(len(order), len(ids))
            self.assertEqual(answers["decisions"], [{"case_id": i, "decision": None} for i in order])
            self.assertEqual(answers["study_id"], key["study_id"])
            self.assertEqual(packet["study_id"], key["study_id"])
            self.assertEqual(packet["reviewer"], reviewer)
            self.assertEqual(answers["reviewer"], reviewer)
            for card in packet["cases"]:
                self.assertRegex(card["case_id"], r"^c-[a-f0-9]{16}$")
                self.assertEqual(set(card), {"case_id", "baseline_finding_id", "baseline_draft",
                                             "followup_drafts", "comparison"})
            for private in (*groups, "expected_decision", '"group"', '"seed"'):
                self.assertNotIn(private, json.dumps(packet))
                self.assertNotIn(private, json.dumps(answers))
            orders.append(order)
        self.assertEqual(orders[0], list(reversed(orders[1])))
        self.assertEqual(files["reviewer-a/packet.json"]["cases"],
                         list(reversed(files["reviewer-b/packet.json"]["cases"])))
        self.assertEqual(files, study_files(473))
        other = study_files(474)["coordinator/key.json"]
        self.assertNotEqual(key["study_id"], other["study_id"])
        self.assertTrue(ids.isdisjoint(row["case_id"] for row in other["cases"]))

    def test_truth_and_product_verdicts_remain_distinct(self):
        files = study_files(125)
        cards = {card["case_id"]: card for card in files["reviewer-a/packet.json"]["cases"]}
        expected = {
            "genuine_repeat": ("confirm", "reproduced", []),
            "changed_input": ("hold", None, ["finding_set_changed"]),
            "missing_finding": ("hold", None, ["finding_set_changed"]),
            "wrong_role": ("hold", "inconclusive", ["after_findings_inconclusive", "role_changed"]),
            "missing_response": ("hold", "inconclusive",
                                 ["after_coverage_incomplete", "after_findings_inconclusive"]),
            "valid_negative": ("close", "did_not_reproduce", []),
        }
        for row in files["coordinator/key.json"]["cases"]:
            group = row["group"]
            with self.subTest(group=group):
                decision, verdict, limits = expected[group]
                self.assertEqual(row["expected_decision"], decision)
                card = cards[row["case_id"]]
                comparison = card["comparison"]
                self.assertEqual(comparison["comparison_limits"], limits)
                earlier, = [item for item in comparison["findings"] if item["before"]]
                self.assertEqual(earlier["finding_id"], card["baseline_finding_id"])
                self.assertEqual(earlier["before"]["verification"], "reproduced")
                self.assertEqual(earlier["after"] and earlier["after"]["verification"], verdict)
                if group == "changed_input":
                    added, = [item for item in comparison["findings"] if item["before"] is None]
                    self.assertEqual(added["after"]["verification"], "reproduced")
                    self.assertNotEqual(added["finding_id"], card["baseline_finding_id"])
                elif group == "missing_finding":
                    self.assertEqual(card["followup_drafts"], [])

    def test_every_card_replays_with_the_normal_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            out = folder / "trial"
            subprocess.run([sys.executable, str(GENERATOR), str(out), "--seed", "1987"],
                           cwd=folder, capture_output=True, check=True)
            records = json.loads((out / "coordinator/records.json").read_bytes())["records"]
            cards = json.loads((out / "reviewer-a/packet.json").read_bytes())["cases"]
            for card in cards:
                pair = records[card["case_id"]]
                for side in ("before", "after"):
                    (folder / side).write_text(json.dumps(pair[side]), encoding="utf-8")
                compare = subprocess.run(
                    [sys.executable, "-m", "tools.wirezap.compare", str(folder / "before"),
                     str(folder / "after"), "--require-context"],
                    cwd=ROOT, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(compare.returncode, 3 if card["comparison"]["comparison_limits"] else 0)
                self.assertEqual(json.loads(compare.stdout), card["comparison"])
                for side, drafts in (("before", [card["baseline_draft"]]),
                                     ("after", card["followup_drafts"])):
                    rows = [r for r in card["comparison"]["findings"] if r[side]]
                    self.assertEqual(len(rows), len(drafts))
                    for row, draft in zip(rows, drafts):
                        cmd = [sys.executable, "-m", "tools.wirezap.draft", str(folder / side),
                               "--finding", row["finding_id"]]
                        run = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=10)
                        limited = card["comparison"][side]["coverage"]["status"] != "complete"
                        limited |= row[side]["verification"] == "inconclusive"
                        self.assertEqual(run.returncode, 3 if limited else 0)
                        self.assertEqual(run.stdout, draft + "\n")

    def test_interrupted_generation_publishes_no_partial_packet(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp, "trial")
            original = Path.write_text

            def fail_reviewer_write(path, *args, **kwargs):
                if path.name == "decisions.json":
                    raise OSError("synthetic write interruption")
                return original(path, *args, **kwargs)

            with patch.object(Path, "write_text", fail_reviewer_write), self.assertRaises(OSError):
                write_study(output, 999)
            self.assertEqual(list(Path(tmp).iterdir()), [])
            write_study(output, 999)
            self.assertTrue((output / "reviewer-b/decisions.json").is_file())

    def test_existing_destination_and_key_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp, "trial")
            output.mkdir()
            with self.assertRaises(FileExistsError):
                write_study(output, 133)
            output.rmdir()
            write_study(output, 133)
            key = (output / "coordinator/key.json").read_bytes()
            with self.assertRaises(FileExistsError):
                write_study(output, 522)
            self.assertEqual((output / "coordinator/key.json").read_bytes(), key)


if __name__ == "__main__":
    unittest.main()
