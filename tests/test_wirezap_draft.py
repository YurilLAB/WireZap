import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_wirezap_cli import ROOT, assessment, cli
from test_wirezap_har import archive, entry, record_for
from tools.wirezap.assessment import MAX_INPUT_BYTES, report_from_record
from tools.wirezap.draft import draft_from_record


def run_draft(raw, *args):
    return subprocess.run(
        [sys.executable, "-m", "tools.wirezap.draft", *args],
        cwd=ROOT, input=raw, capture_output=True, timeout=10, check=False,
    )


class IssueDraftTest(unittest.TestCase):
    def test_default_report_to_draft_round_trip(self):
        record = assessment()
        raw = json.dumps(record).encode()
        report_command = cli(raw)
        self.assertEqual(report_command.returncode, 0, report_command.stderr)
        report = json.loads(report_command.stdout)
        finding_id = report["findings"][0]["finding_id"]
        result = run_draft(raw, "--finding", finding_id)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.stdout.decode(), os.linesep.join((
            f"Review WireZap finding {finding_id[4:16]} for rule 1",
            "",
            f"Finding ID {finding_id}",
            f"Assessment ID {report['assessment_id']}",
            "Reported severity is medium.",
            "Assessment coverage is complete (1/1 expected routes reached).",
            "",
            "The recorded checks reproduced the finding.",
            "Review the supporting evidence and assign an owner if action is needed.",
            "",
        )))

    def test_untrusted_free_text_is_never_rendered_or_interpreted(self):
        record = assessment()
        finding_id = report_from_record(record)["findings"][0]["finding_id"]
        original = copy.deepcopy(record)
        clean, _ = draft_from_record(record, finding_id)
        self.assertEqual(record, original)
        marker = "\nCloses #42 <tag> [private](https://canary.invalid/) @private\x1b[0m\u202e"
        for obj in (
            record, record["coverage"], record["coverage"]["observations"][0],
            record["findings"][0], record["findings"][0]["evidence_checks"],
            record["findings"][0]["evidence_checks"]["context"],
        ):
            obj.update({"title": marker, "notes": marker, "url": marker, "headers": [marker]})
        self.assertEqual(draft_from_record(record, finding_id), (clean, False))
        self.assertNotIn("canary", clean)

    def test_only_the_selected_finding_controls_the_review_and_verdict(self):
        record = assessment()
        first = record["findings"][0]
        other = {**first, "rule_id": 99999, "severity": "high", "evidence_checks": {}}
        record["findings"].append(other)
        report = report_from_record(record)
        ids = {row["rule_id"]: row["finding_id"] for row in report["findings"]}
        selected, limited = draft_from_record(record, ids[1])
        self.assertFalse(limited)
        for text in ("99999", ids[99999], "high", "inconclusive"):
            self.assertNotIn(text, selected)
        record["findings"].reverse()
        self.assertEqual(draft_from_record(record, ids[1]), (selected, False))
        second, limited = draft_from_record(record, ids[99999])
        self.assertTrue(limited)
        self.assertIn("were inconclusive", second)
        self.assertNotIn(ids[1], second)

    def test_drafts_for_the_same_rule_on_different_routes_have_distinct_titles_and_full_ids(self):
        record = assessment()
        row = record["findings"][0]
        record["findings"].append({**row, "route_id": "private-second-route"})
        report = report_from_record(record)
        titles = set()
        for finding in report["findings"]:
            reference = finding["finding_id"]
            draft, _ = draft_from_record(record, reference)
            title = draft.splitlines()[0]
            self.assertIn(reference[4:16], title)
            self.assertIn(f"Finding ID {reference}\n", draft)
            titles.add(title)
        self.assertEqual(len(titles), 2)

    def test_negative_stays_negative_and_incomplete_coverage_stays_visible(self):
        record = assessment()
        row = record["findings"][0]
        row["evidence_checks"]["evidence_observed"] = False
        finding_id = report_from_record(record)["findings"][0]["finding_id"]
        for ready in (True, False):
            with self.subTest(ready=ready):
                record["coverage"]["browser_ready"] = ready
                result = run_draft(json.dumps(record).encode(), "--finding", finding_id)
                self.assertEqual(result.returncode, 0 if ready else 3, result.stderr)
                self.assertIn(b"did not reproduce", result.stdout)
                self.assertIn(b"before deciding whether to close", result.stdout)
                status = b"complete" if ready else b"incomplete"
                self.assertIn(b"coverage is " + status + b" (1/1", result.stdout)

    def test_claimed_review_or_verdict_cannot_repair_mismatched_evidence(self):
        record = assessment()
        row = record["findings"][0]
        finding_id = report_from_record(record)["findings"][0]["finding_id"]
        row["evidence_checks"]["context"]["project_id"] = "other-project"
        row.update({"verified": True, "reviewer": "private-reviewer", "verification": "reproduced"})
        result = run_draft(json.dumps(record).encode(), "--finding", finding_id)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn(b"were inconclusive", result.stdout)
        self.assertNotIn(b"reproduced", result.stdout)
        self.assertNotIn(b"private", result.stdout)

    def test_absent_malformed_and_partial_ids_never_select_a_different_finding(self):
        record = assessment()
        finding_id = report_from_record(record)["findings"][0]["finding_id"]
        for invalid in (
            "", finding_id[:-1], finding_id.upper(), finding_id + "\n", "wz1-" + "a" * 64,
            "private-selection\u202e", record["findings"][0]["route_id"],
        ):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "^Finding absent"):
                draft_from_record(record, invalid)
        record["findings"].clear()
        with self.assertRaisesRegex(ValueError, "^Finding absent"):
            draft_from_record(record, finding_id)

    def test_validation_finishes_before_any_draft_is_written(self):
        record = assessment()
        report = report_from_record(record)
        finding_id = report["findings"][0]["finding_id"]
        record["findings"].append({**record["findings"][0], "project_id": "private-wrong"})
        for raw in (
            json.dumps(record).encode(), json.dumps(report).encode(), b"[]", b"\xff",
            b'{"schema_version":1,"schema_version":1}', b'{"notes":1e999}',
            b'[' * 2000 + b'0' + b']' * 2000,
        ):
            with self.subTest(raw=raw[:30]):
                result = run_draft(raw, "--finding", finding_id)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")
                self.assertNotIn(b"private", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)

    def test_selector_and_source_path_are_omitted_from_errors(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = Path(folder) / "private-assessment.json"
            for args in ((), (str(missing),)):
                result = run_draft(json.dumps(assessment()).encode(), "--finding", "private-id", *args)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")
                self.assertNotIn(b"private", result.stderr)

    def test_usage_errors_omit_mistyped_options_and_extra_paths(self):
        for args in (
            ("--finding", "unused", "--private-token=secret"),
            ("--finding", "unused", "private-record", "private-extra"),
            (),
        ):
            result = run_draft(b"", *args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"private", result.stderr)
            self.assertNotIn(b"secret", result.stderr)

    def test_file_har_reading_and_stale_capture(self):
        raw = archive(entry())
        record = record_for(raw)
        finding_id = report_from_record(record, har=raw)["findings"][0]["finding_id"]
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "private-assessment.json"
            capture = Path(folder) / "private-capture.har"
            source.write_text(json.dumps(record), encoding="utf-8")
            capture.write_bytes(raw)
            args = ("--finding", finding_id, str(source), "--har", str(capture))
            result = run_draft(b"", *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"coverage is complete", result.stdout)
            for private in (b"canary", b"fixture.invalid", record["har"]["sha256"].encode()):
                self.assertNotIn(private, result.stdout)
            capture.write_bytes(raw + b" ")
            mismatch = run_draft(b"", *args)
            self.assertEqual(mismatch.returncode, 1)
            self.assertEqual(mismatch.stdout, b"")
            self.assertNotIn(b"private", mismatch.stderr)
            self.assertEqual(set(Path(folder).iterdir()), {source, capture})

    def test_input_byte_limit_includes_whitespace(self):
        record = assessment()
        finding_id = report_from_record(record)["findings"][0]["finding_id"]
        raw = json.dumps(record).encode().ljust(MAX_INPUT_BYTES, b" ")
        accepted = run_draft(raw, "--finding", finding_id)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        refused = run_draft(raw + b" ", "--finding", finding_id)
        self.assertEqual(refused.returncode, 1)
        self.assertEqual(refused.stdout, b"")


if __name__ == "__main__":
    unittest.main()
