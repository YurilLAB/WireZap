"""Offline checks for the lifecycle of packaged spider fixture jobs."""

import contextlib
import errno
import io
import itertools
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import live_wirezap_spider_discovery as fixture
import with_loopback_only


# The launcher and its worker share a file lock, just as a browser or driver
# can retain resources after its launcher times out or exits.
LOCKED_WORKER = """
import fcntl
from pathlib import Path
import subprocess
import sys
import time

folder, outcome = Path(sys.argv[1]), sys.argv[2]
with (folder / "lock").open("w") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"],
                     pass_fds=(lock.fileno(),))
    (folder / "ready").touch()
    if outcome == "stall":
        time.sleep(10)
    sys.exit(17 if outcome == "error" else 0)
"""


@unittest.skipUnless(sys.platform == "linux", "the packaged spider fixture runs on Linux")
class FixtureLifecycleTests(unittest.TestCase):
    def test_loopback_wrapper_preserves_exit_and_signal_status(self):
        for code, expected in ((0, 0), (17, 17), (143, 143), (-signal.SIGTERM, 143), (-signal.SIGINT, 130)):
            child = subprocess.CompletedProcess([], code)
            with self.subTest(code=code), patch.object(with_loopback_only.subprocess, "run", return_value=child):
                self.assertEqual(with_loopback_only.main(["fixture"]), expected)

    def test_optimized_python_cannot_report_success_without_measuring(self):
        root = Path(fixture.__file__).parent
        for entry in ("fuzz_wirezap_browser_map.py", "fuzz_wirezap_har.py", "live_wirezap_browser_states.py"):
            for flags, setting in ((["-O"], ""), (["-OO"], ""), ([], "1")):
                with self.subTest(entry=entry, flags=flags, setting=setting):
                    result = subprocess.run(
                        [sys.executable, *flags, str(root / entry)], capture_output=True, text=True,
                        env={**os.environ, "PYTHONOPTIMIZE": setting}, timeout=5,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("requires Python assertions", result.stderr)

    def test_exit_must_be_observed_before_the_wall_deadline(self):
        # The OS retains the exit status while the supervisor is descheduled.
        # A later readable exit status does not establish when the work finished.
        for restricted in (False, True):
            for observed, expected in ((10.19, ("finished", 0)), (10.21, ("wall_timeout", None))):
                with self.subTest(restricted=restricted, observed=observed):
                    with subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True) as process:
                        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
                        unavailable = patch.object(
                            os, "pidfd_open", side_effect=PermissionError(errno.EPERM, "unavailable"), create=True,
                        ) if restricted else contextlib.nullcontext()
                        clock = itertools.chain([10.0], itertools.repeat(observed))
                        with unavailable, patch.object(fixture.subprocess, "Popen", return_value=process), \
                                patch.object(fixture.time, "monotonic", side_effect=clock):
                            result = fixture.run_fixture_job([], cwd=".", env=os.environ, timeout=0.2)
                        self.assertEqual(result, expected)

    def test_worker_releases_resource_after_success_error_and_timeout(self):
        import fcntl

        for outcome, expected in (("ok", ("finished", 0)), ("error", ("process_error", 17)),
                                  ("stall", ("wall_timeout", None))):
            with self.subTest(outcome=outcome), TemporaryDirectory() as directory:
                folder = Path(directory)
                result = fixture.run_fixture_job(
                    [sys.executable, "-c", LOCKED_WORKER, directory, outcome],
                    cwd=folder, env=os.environ, timeout=1.5 if outcome == "stall" else 5,
                )
                self.assertTrue((folder / "ready").exists())
                self.assertEqual(result, expected)
                # The kernel may schedule the signaled worker after its leader.
                deadline = time.monotonic() + 2
                with (folder / "lock").open("r+") as lock:
                    while True:
                        try:
                            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except BlockingIOError:
                            self.assertLess(time.monotonic(), deadline, "a leftover worker still owns the fixture lock")
                            time.sleep(0.01)

    def test_launch_failure_has_its_own_reason(self):
        with TemporaryDirectory() as directory:
            result = fixture.run_fixture_job([Path(directory) / "missing"], cwd=directory, env=os.environ, timeout=1)
        self.assertEqual(result, ("launch_error", None))

    def test_cancellation_during_server_shutdown_or_evidence_review_keeps_the_engine_row(self):
        for phase in ("shutdown", "review"):
            for signum, expected_reason, expected_code in (
                (None, "cancelled", 130), (signal.SIGTERM, "terminated", 143),
            ):
                with self.subTest(phase=phase, signal=signum), TemporaryDirectory() as directory, \
                        patch.object(fixture, "ThreadingHTTPServer") as server:
                    site = server.return_value.__enter__.return_value
                    site.server_port = 12345
                    interrupted = KeyboardInterrupt() if signum is None else KeyboardInterrupt(signum)
                    if phase == "shutdown":
                        site.shutdown.side_effect = (interrupted, None)

                    def completed(*args, **kwargs):
                        site.visits.append(("/chapter", None))
                        return "finished", 0

                    output = io.StringIO()
                    with patch.object(fixture, "run_fixture_job", side_effect=completed) as launch, \
                            patch.object(fixture, "compare_export", side_effect=interrupted) as review, \
                            contextlib.redirect_stdout(output):
                        code = fixture.compare_spiders(Path(directory), Path(sys.executable))
                    row = json.loads(output.getvalue())
                    self.assertEqual(code, expected_code)
                    self.assertEqual(row["runner_stop"], expected_reason)
                    self.assertEqual(row["process_exit_code"], 0)
                    self.assertEqual(row["fixture_status"], "incomplete")
                    self.assertEqual(row["reached"], ["/chapter"])
                    self.assertEqual(row["exported_evidence"]["status"], "unavailable")
                    self.assertEqual(site.shutdown.call_count, 2 if phase == "shutdown" else 1)
                    self.assertEqual(review.call_count, 0 if phase == "shutdown" else 1)
                    self.assertEqual(launch.call_count, 1)

    def test_timed_out_run_preserves_observed_arrivals(self):
        # A stalled fixture can already have seen every required page.
        # Populate the server's capture directly to keep this test offline.
        with TemporaryDirectory() as directory, patch.object(fixture, "ThreadingHTTPServer") as server:
            site = server.return_value.__enter__.return_value
            site.server_port = 12345

            def stall(command, **kwargs):
                # Let ZAP bind its own ephemeral socket without a check-then-bind race.
                self.assertIn("network.localServers.mainProxy.port=0", command)
                site.visits.extend([("/", None), ("/chapter", None), ("/appendix", None)])
                return "wall_timeout", None

            output = io.StringIO()
            with patch.object(fixture, "run_fixture_job", side_effect=stall), contextlib.redirect_stdout(output):
                result = fixture.measure("spider", Path(directory), Path(sys.executable))
            self.assertEqual(result, json.loads(output.getvalue()))
            self.assertEqual(result["reached"], ["/", "/appendix", "/chapter"])
            self.assertEqual(result["missing_required"], [])
            self.assertEqual(result["fixture_status"], "incomplete")
            self.assertEqual(result["runner_stop"], "wall_timeout")
            self.assertIsNone(result["process_exit_code"])
            site.shutdown.assert_called_once()

    def test_independent_engine_after_failure_and_stop_after_operator_cancellation(self):
        valid = {"runner_stop": "finished", "fixture_status": "passed"}
        for reason, exit_code, calls in (("wall_timeout", 1, 2), ("process_error", 1, 2),
                                         ("cancelled", 130, 1), ("terminated", 143, 1)):
            failed = {"runner_stop": reason, "fixture_status": "incomplete"}
            with self.subTest(reason=reason), patch.object(fixture, "measure", side_effect=(failed, valid)) as measure:
                self.assertEqual(fixture.compare_spiders(Path("package"), Path("firefox")), exit_code)
                engines = [call.args[0] for call in measure.call_args_list]
                self.assertEqual(engines, ["spider", "spiderClient"][:calls])
