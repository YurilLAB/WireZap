from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_wirezap_cli import ROOT, assessment
from test_wirezap_comparison import bind, finding_for
from tools.wirezap.assessment import report_from_record


@contextmanager
def closed_pipe():
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as output:
        yield output


class ReportOutputFailureTest(unittest.TestCase):
    def check_sink(self, open_sink):
        with tempfile.TemporaryDirectory() as directory:
            before = Path(directory) / "private-baseline"
            after = Path(directory) / "private-followup"
            # Exercise reports that fit in stdout's buffer as well as direct large writes.
            for count in (1, 128):
                record = assessment()
                record["coverage"]["browser_ready"] = False
                record["findings"] = [finding_for(record, str(i)) for i in range(count)]
                finding_id = report_from_record(record)["findings"][0]["finding_id"]
                before.write_text(json.dumps(record), encoding="utf-8")
                after.write_text(json.dumps(bind(record, run_id="other-run")), encoding="utf-8")
                commands = [
                    ["tools.wirezap", before],
                    ["tools.wirezap.compare", before, after],
                ]
                if count == 1:
                    commands.append(["tools.wirezap.draft", before, "--finding", finding_id])
                for module, *args in commands:
                    with self.subTest(module=module, count=count):
                        command = [sys.executable, "-m", module, *args]
                        success = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=10)
                        self.assertEqual((success.returncode, success.stderr), (3, b""))
                        self.assertEqual(len(success.stdout) > 8192, count > 1)
                        with open_sink() as sink:
                            failed = subprocess.run(
                                command, cwd=ROOT, stdout=sink,
                                stderr=subprocess.PIPE, timeout=10,
                            )
                        self.assertEqual(failed.returncode, 1)
                        self.assertEqual(failed.stderr, b"Could not write the report to standard output." + os.linesep.encode())

    def test_pipe_with_no_reader(self):
        self.check_sink(closed_pipe)

    @unittest.skipUnless(Path("/dev/full").is_char_device(), "/dev/full is unavailable")
    def test_full_output_device(self):
        self.check_sink(lambda: open("/dev/full", "wb"))


if __name__ == "__main__":
    unittest.main()
