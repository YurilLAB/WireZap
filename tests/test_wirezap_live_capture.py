"""Regression tests for the packaged-daemon fixture's session checks."""

from copy import deepcopy
import json
import unittest
from unittest.mock import patch

import live_wirezap_har as live
import with_loopback_only as isolation


class LiveCaptureTest(unittest.TestCase):
    base = "http://127.0.0.1:12345"
    marker = "private-current-run"

    def entry(self, path):
        return {
            "request": {
                "method": "GET", "url": self.base + path,
                "headers": [{"name": "x-wirezap-fixture-run", "value": self.marker}],
            },
            "response": {"status": 200},
        }

    def capture(self, requests, entries):
        har = json.dumps({"log": {"version": "1.2", "entries": entries}}).encode()
        replies = [(status, b"") for _, _, status in requests] + [(200, har)]
        with patch.object(live, "request", side_effect=replies):
            return live.capture_session(12345, self.base, "test-key", requests, self.marker)

    def test_export_matches_method_url_status_and_duplicate_counts(self):
        requests = [("GET", "/start", 200), ("GET", "/start", 200), ("GET", "/binary", 200)]
        run = [self.entry("/binary"), self.entry("/start"), self.entry("/start")]
        self.assertTrue(self.capture(requests, run))
        for field, key, value in (
            ("request", "url", self.base + "/binary"), ("request", "method", "HEAD"),
            ("response", "status", 206),
        ):
            with self.subTest(key=key):
                changed = deepcopy(run)
                changed[-1][field][key] = value
                with self.assertRaises(AssertionError):
                    self.capture(requests, changed)

    def test_session_marker_must_appear_exactly_once_and_match(self):
        for markers in ([], ["prior-run"], [self.marker, self.marker], [self.marker, "prior-run"]):
            with self.subTest(markers=markers):
                entry = self.entry("/start")
                entry["request"]["headers"] = [
                    {"name": "X-WireZap-Fixture-Run", "value": value} for value in markers
                ]
                with self.assertRaisesRegex(AssertionError, "different fixture session"):
                    self.capture([("GET", "/start", 200)], [entry])

    def test_invalid_or_unchanged_namespace_stops_before_configuring_the_network(self):
        with patch.object(isolation.os, "readlink", return_value="net:[123]"):
            for outer in ("", "not-a-namespace", "net:[123]"):
                with self.subTest(outer=outer), self.assertRaises(SystemExit):
                    isolation.run_inside_namespace(outer, [])
