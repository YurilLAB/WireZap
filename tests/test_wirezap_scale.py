"""The scale benchmark's plan, log parsing, memory sampling and summary."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time

from benchmark_wirezap_scale import job_seconds, percentile, plan, resident_kib, sampling, summarize
from fixture_wirezap_detection_corpus import corpus_site


class ScaleBenchmarkTest(unittest.TestCase):
    def test_the_plan_crawls_every_copy_and_scans_them_in_one_context(self):
        with corpus_site("server") as first, corpus_site("server") as second:
            built = plan([first, second], Path("/tmp/alerts.json"))
        context = built["env"]["contexts"][0]
        self.assertEqual(context["urls"], [first.base + "/", second.base + "/"])
        self.assertEqual(len(context["includePaths"]), 2)
        kinds = [job["type"] for job in built["jobs"]]
        self.assertEqual(kinds, ["spider", "spider", "passiveScan-wait", "activeScan", "passiveScan-wait", "report"])
        self.assertEqual({job["parameters"]["url"] for job in built["jobs"][:2]}, {first.base + "/", second.base + "/"})

    def test_job_times_are_summed_by_kind(self):
        log = ("Job spider finished, time taken: 00:00:12\nJob spider finished, time taken: 00:01:03\n"
               "Job activeScan finished, time taken: 01:02:03\nJob report started\n")
        self.assertEqual(job_seconds(log), {"spider": 75, "activeScan": 3723})

    def test_percentiles_pick_a_measured_value(self):
        self.assertIsNone(percentile([], 0.5))
        self.assertEqual(percentile([5, 1, 3], 0.5), 3)
        self.assertEqual(percentile(list(range(1, 101)), 0.95), 95)

    def test_memory_counts_only_java_processes_of_the_run(self):
        with TemporaryDirectory() as tmp:
            proc = Path(tmp)
            for pid, command, rss in (("10", b"/usr/bin/java\0-dir\0/run/profile\0", 2048),
                                      ("11", b"/usr/bin/java\0-dir\0/other/profile\0", 4096),
                                      ("12", b"/bin/sh\0zap.sh\0-dir\0/run/profile\0", 512),
                                      ("self", b"", 0)):
                (proc / pid).mkdir()
                (proc / pid / "cmdline").write_bytes(command)
                (proc / pid / "status").write_text(f"Name:\tx\nVmRSS:\t{rss} kB\n")
            self.assertEqual(resident_kib("/run/profile", proc), 2048)

    def test_only_probe_failures_followed_by_an_answer_are_errors(self):
        class Answer(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def start(port=0):
            proxy = ThreadingHTTPServer(("127.0.0.1", port), Answer)
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            return proxy

        def stop(proxy):
            proxy.shutdown()
            proxy.server_close()

        def wait_for(condition):
            deadline = time.monotonic() + 10
            while not condition() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(condition())

        proxy = start()
        port = proxy.server_address[1]
        with sampling("no-such-run", port, interval=0.05) as samples:
            wait_for(lambda: len(samples["latency_ms"]) >= 2)
            stop(proxy)  # Down during the run: these failures are errors once a probe is answered again.
            time.sleep(0.3)
            proxy = start(port)
            answered = len(samples["latency_ms"])
            wait_for(lambda: len(samples["latency_ms"]) > answered)
            stop(proxy)  # Down at the end, as when ZAP shuts down.
            time.sleep(0.3)
        self.assertGreaterEqual(samples["probe_errors"], 1)
        self.assertGreaterEqual(samples["failures_at_end"], 1)
        self.assertEqual(samples["memory_kib"], [])

    def test_every_probe_goes_through_the_proxy_whatever_the_environment_says(self):
        # Containers often list 127.0.0.1 in NO_PROXY, and a probe that went around ZAP would time the
        # probe server instead of ZAP's proxy. Proxies from the environment must not be used either.
        seen = []

        class Proxy(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                seen.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        environment = {"NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
                       "http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9"}
        try:
            with patch.dict(os.environ, environment), \
                    sampling("no-such-run", proxy.server_address[1], interval=0.05) as samples:
                deadline = time.monotonic() + 10
                while len(samples["latency_ms"]) < 3 and time.monotonic() < deadline:
                    time.sleep(0.02)
        finally:
            proxy.shutdown()
            proxy.server_close()
        self.assertGreaterEqual(len(samples["latency_ms"]), 3)
        self.assertGreaterEqual(len(seen), 3)
        # The proxy received the request in proxy form: the absolute URL of the probe target.
        self.assertTrue(all(path.startswith("http://127.0.0.1:") and path.endswith("/probe") for path in seen))

    def test_the_summary_shows_each_workload(self):
        measured = {"record": "scale", "status": "measured", "copies": 2, "cases_per_copy": 319,
                    "elapsed_seconds": 250, "job_seconds": {"spider": 4, "activeScan": 200},
                    "memory_mib": {"peak": 900, "mean": 700, "samples": 240},
                    "proxy_latency_ms": {"p50": 4.0, "p95": 30.0, "max": 80.0, "probes": 240, "errors": 0},
                    "requests_per_second": 280.5, "same_findings_in_every_copy": True,
                    "per_copy": [{"coverage": 1.0, "categories": {"active": {"recall": 0.941}}},
                                 {"coverage": 1.0, "categories": {"active": {"recall": 0.941}}}]}
        text = summarize([measured, {"record": "scale", "status": "incomplete", "copies": 4,
                                     "elapsed_seconds": 9, "reason": "runner_incomplete"}])
        self.assertIn("| 2 | 638 | 250 | 4, 200 | 900, 700 | 4.0, 30.0, 80.0 | 280.5 | 1.0 | 0.941 | yes |", text)
        self.assertIn("| 4 | | 9 | runner_incomplete |", text)


if __name__ == "__main__":
    unittest.main()
