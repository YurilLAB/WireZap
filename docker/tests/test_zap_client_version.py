from contextlib import nullcontext
from http.client import IncompleteRead
from io import BytesIO
import json
import signal
import sys
import threading
import unittest
from unittest.mock import patch

import zap_common


class TestZapClientVersion(unittest.TestCase):
    def setUp(self):
        self.docker = self.enterContext(patch.object(zap_common, "running_in_docker", return_value=False))
        self.urlopen = self.enterContext(patch.object(zap_common, "urlopen"))

    def check(self, current):
        with patch.object(zap_common.zapv2, "__version__", current):
            zap_common.check_zap_client_version()

    def remote_version(self, version):
        self.urlopen.return_value = BytesIO(json.dumps({"info": {"version": version}}).encode())

    def test_docker_does_not_fetch_or_need_the_version_parser(self):
        self.docker.return_value = True
        with patch.dict(sys.modules, {"packaging.version": None}), self.assertNoLogs(level="WARNING"):
            self.check("0.0.1")
        self.urlopen.assert_not_called()

    def test_older_client_without_version_warns_without_fetching(self):
        with self.assertLogs(level="WARNING") as logs:
            self.check(None)
        self.assertEqual([zap_common.OLD_ZAP_CLIENT_WARNING], [entry.getMessage() for entry in logs.records])
        self.urlopen.assert_not_called()

    def test_version_order_uses_pep440(self):
        pairs = [
            ("0.9", "0.10", True),
            ("1.0rc1", "1.0", True),
            ("1.0", "1.0.post1", True),
            ("1.0", "1.0.0", False),
            ("1!0.1", "9.0", False),
            ("1.0+local", "1.0", False),
        ]
        for current, remote, warn in pairs:
            with self.subTest(current=current, remote=remote):
                self.remote_version(remote)
                if warn:
                    with self.assertLogs(level="WARNING") as logs:
                        self.check(current)
                    self.assertEqual(zap_common.OLD_ZAP_CLIENT_WARNING, logs.records[0].getMessage())
                else:
                    with self.assertNoLogs(level="WARNING"):
                        self.check(current)
                self.assertTrue(self.urlopen.return_value.closed)

    def test_unparseable_versions_produce_an_advisory(self):
        for current, remote in [("custom", "1.0"), ("1.0", "bad version"), ([], "1.0")]:
            with self.subTest(current=current, remote=remote):
                self.remote_version(remote)
                with self.assertLogs(level="WARNING") as logs:
                    self.check(current)
                self.assertIn("Could not compare", logs.records[0].getMessage())

    def test_missing_parser_is_nonfatal_for_standalone_clients(self):
        with patch.dict(sys.modules, {"packaging.version": None}), self.assertLogs(level="WARNING") as logs:
            self.check("1.0")
        self.assertIn("Install packaging", logs.records[0].getMessage())
        self.urlopen.assert_not_called()

    def test_invalid_index_data_is_nonfatal_and_response_is_closed(self):
        for payload in (b"{", b"\xff", b"[]", b'{"info":null}', b'{"info":{"version":{}}}',
                        b"[" * 10_000, b" " * (4 * 1024 * 1024 + 1)):
            with self.subTest(length=len(payload)):
                self.urlopen.return_value = BytesIO(payload)
                with self.assertLogs(level="WARNING") as logs:
                    self.check("1.0")
                self.assertNotIn(zap_common.OLD_ZAP_CLIENT_WARNING, logs.records[0].getMessage())
                self.assertTrue(self.urlopen.return_value.closed)

    def test_connection_and_partial_read_failures_are_nonfatal(self):
        self.urlopen.side_effect = TimeoutError()
        with self.assertLogs(level="WARNING"):
            self.check("1.0")
        self.urlopen.side_effect = None
        self.urlopen.return_value.__enter__.return_value.read1.side_effect = IncompleteRead(b"")
        with self.assertLogs(level="WARNING"):
            self.check("1.0")
        self.urlopen.return_value.__exit__.assert_called_once()

    def test_slow_body_respects_one_deadline_on_signal_free_platforms(self):
        clock = [0]

        class SlowBody(BytesIO):
            def read1(self, size):
                clock[0] += 4
                return b" "

        self.urlopen.return_value = SlowBody()
        with patch.object(zap_common, "_spider_control_timeout", return_value=nullcontext()), \
                patch.object(zap_common.time, "monotonic", side_effect=lambda: clock[0]), \
                self.assertLogs(level="WARNING"):
            self.check("1.0")
        self.assertEqual(clock[0], 12)
        self.assertTrue(self.urlopen.return_value.closed)

    @unittest.skipUnless(hasattr(signal, "setitimer"), "requires POSIX timers")
    def test_blocked_read_is_interrupted_and_releases_timer_and_response(self):
        class BlockedBody(BytesIO):
            def read1(self, size):
                threading.Event().wait(1)
                raise AssertionError("version lookup blocked the caller")

        self.urlopen.return_value = BlockedBody()
        with patch.object(zap_common, "_CLIENT_VERSION_SECONDS", .05), self.assertLogs(level="WARNING"):
            self.check("1.0")
        self.assertTrue(self.urlopen.return_value.closed)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))
