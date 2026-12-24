import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_wirezap_cli import cli
from test_wirezap_har import URL, archive, entry, record_for
from tools.wirezap.output import write_private_diagnostics


class DiagnosticsCommandTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.capture = self.root / "private-capture.har"
        self.destination = self.root / "private-diagnostics.json"

    def write_fixture(self, *entries):
        raw = archive(*entries)
        self.capture.write_bytes(raw)
        return record_for(raw)

    def run_cli(self, record, destination=None):
        options = ["--har", str(self.capture)]
        if destination is not None:
            options += ["--route-diagnostics", str(destination)]
        return cli(json.dumps(record).encode(), *options)

    def test_diagnostics_distinguish_gates_from_matched_routes(self):
        record = self.write_fixture(entry(), entry(status=503))
        record["coverage"]["browser_ready"] = False
        plain = self.run_cli(record)
        diagnosed = self.run_cli(record, self.destination)
        self.assertEqual((diagnosed.returncode, diagnosed.stdout, diagnosed.stderr),
                         (3, plain.stdout, b""))
        shared = json.loads(plain.stdout)
        private = json.loads(self.destination.read_bytes())
        self.assertEqual(private["schema_version"], 1)
        self.assertEqual(private["assessment_id"], shared["assessment_id"])
        self.assertEqual(private["coverage"], {
            "expected": 1, "reached": 1, "status": "incomplete", "reasons": ["browser_not_ready"]
        })
        self.assertEqual(private["routes"], [{
            "route_id": "private-route-canary", "status": "verified", "observations": 2, "reasons": []
        }])
        for canary in (URL.encode(), b"private-body-canary", b"private-cookie-canary", b"private-project-canary"):
            self.assertNotIn(canary, self.destination.read_bytes())
            self.assertNotIn(canary, plain.stdout)
        self.assertNotIn(b"private-route-canary", plain.stdout)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.destination.stat().st_mode), 0o600)

    def test_complete_report_still_exits_successfully(self):
        record = self.write_fixture(entry())
        diagnosed = self.run_cli(record, self.destination)
        self.assertEqual(diagnosed.returncode, 0, diagnosed.stderr)
        self.assertEqual(diagnosed.stdout, self.run_cli(record).stdout)
        self.assertEqual(json.loads(self.destination.read_bytes())["coverage"]["status"], "complete")

    def test_missing_har_is_a_usage_error(self):
        result = cli(b"", "--route-diagnostics", str(self.destination))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"private-diagnostics.json", result.stderr)
        self.assertFalse(self.destination.exists())

    def test_invalid_evidence_refuses_to_publish(self):
        record = self.write_fixture(entry())
        record["findings"] = None
        result = self.run_cli(record, self.destination)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"Invalid WireZap assessment record." + os.linesep.encode())
        self.assertFalse(self.destination.exists())

    def test_existing_file_cannot_be_replaced_or_truncated(self):
        record = self.write_fixture(entry())
        self.destination.write_bytes(b"existing-private-file")
        result = self.run_cli(record, self.destination)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"Could not write private route diagnostics." + os.linesep.encode())
        self.assertEqual(self.destination.read_bytes(), b"existing-private-file")
        self.assertEqual(set(self.root.iterdir()), {self.capture, self.destination})

    @unittest.skipUnless(os.name == "posix", "Windows may require permission to create symlinks")
    def test_existing_symlink_remains_unmodified(self):
        record = self.write_fixture(entry(status=503))
        target = self.root / "missing-target"
        self.destination.symlink_to(target)
        result = self.run_cli(record, self.destination)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"Could not write private route diagnostics." + os.linesep.encode())
        self.assertEqual(self.destination.readlink(), target)
        self.assertFalse(target.exists())
        self.assertEqual(set(self.root.iterdir()), {self.capture, self.destination})

    def test_failed_publish_cleans_up_temporary_file(self):
        with patch("tools.wirezap.output.os.link", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                write_private_diagnostics(self.destination, {"schema_version": 1})
        self.assertEqual(list(self.root.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "This check verifies POSIX file permissions")
    def test_permissive_filesystem_refuses_private_data_before_it_is_written(self):
        with (
            patch("tools.wirezap.output.os.fstat", return_value=SimpleNamespace(st_mode=0o644)),
            patch("tools.wirezap.output.json_text") as serialize,
            self.assertRaises(PermissionError),
        ):
            write_private_diagnostics(self.destination, {"schema_version": 1})
        serialize.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
