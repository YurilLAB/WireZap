from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from test_wirezap_cli import ROOT, assessment
from tools.wirezap.assessment import report_from_record


class ReviewHistoryTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.record = self.folder / "assessment.json"
        data = assessment()
        self.raw = json.dumps(data).encode()
        self.record.write_bytes(self.raw)
        self.finding = report_from_record(data)["findings"][0]["finding_id"]
        self.args = [sys.executable, "-m", "tools.wirezap.review", str(self.record),
                     "--directory", str(self.folder), "--finding", self.finding]
        self.edit = {"author": "alice", "reason": "Reviewed local evidence",
                     "decision": "confirmed", "expected_revision": 0}

    def run_edit(self, edit):
        return subprocess.run(self.args, cwd=ROOT, input=json.dumps(edit).encode(),
                              capture_output=True, timeout=10)

    def test_competing_reviewers_restart_retry_and_reopen(self):
        edits = [self.edit, {**self.edit, "author": "bob", "decision": "dismissed"}]
        with ThreadPoolExecutor(2) as pool:
            codes = [r.returncode for r in pool.map(self.run_edit, edits)]
        self.assertEqual(sorted(codes), [0, 2])
        first = self.folder / f"{self.finding}.1.json"
        original = first.read_bytes()
        winner = edits[codes.index(0)]
        self.assertEqual(json.loads(original)["author"], winner["author"])
        self.assertEqual(self.run_edit(winner).returncode, 0)
        self.assertEqual(self.run_edit({**winner, "expected_revision": 1, "decision": "needs_review"}).returncode, 0)
        self.assertEqual(self.run_edit(winner).returncode, 0)
        self.assertEqual(first.read_bytes(), original)
        self.assertEqual(len(list(self.folder.glob(f"{self.finding}.*.json"))), 2)
        self.assertEqual(self.record.read_bytes(), self.raw)

    def test_process_exit_before_publication_and_retry(self):
        code = ("import os,runpy; os.link=lambda *a,**kw: os._exit(77); "
                "runpy.run_module('tools.wirezap.review',run_name='__main__')")
        result = subprocess.run([sys.executable, "-c", code, *self.args[3:]], cwd=ROOT,
                                input=json.dumps(self.edit).encode(), timeout=10)
        self.assertEqual(result.returncode, 77)
        self.assertFalse(list(self.folder.glob(f"{self.finding}.*.json")))
        self.assertEqual(self.run_edit(self.edit).returncode, 0)

    def test_bad_inputs_and_evidence_changes(self):
        for changes in ({"expected_revision": True}, {"decision": "bogus"}, {"reason": " "}):
            self.assertEqual(self.run_edit({**self.edit, **changes}).returncode, 1)
        self.assertEqual(self.run_edit({**self.edit, "expected_revision": 3}).returncode, 2)
        self.assertEqual(self.run_edit(self.edit).returncode, 0)
        self.record.write_bytes(self.raw + b"\n")
        self.assertEqual(self.run_edit(self.edit).returncode, 2)
