"""The live harness for the opt-in Adaptive Spider, against a fake ZAP API: the calls it makes, the views it
keeps, and rows the existing crawl gate grades unchanged."""

from contextlib import contextmanager, nullcontext
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import benchmark_wirezap_crawl_editions as editions
import check_wirezap_crawl_gate as gate
import live_wirezap_spider_discovery as discovery
from fixture_wirezap_museum_editions import MEMBER, SIGN_OUT, edition_site
from test_wirezap_museum_benchmark import visit


class FakeZap(BaseHTTPRequestHandler):
    """Answers the API calls the harness makes, records them, and finishes the scan after two polls."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        server = self.server
        parts = urlsplit(self.path)
        params = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        if self.headers.get("X-ZAP-API-Key") != server.key:
            return self.reply(403, {"code": "bad_api_key"})
        server.calls.append((parts.path, params))
        segments = parts.path.strip("/").split("/")
        if segments[0] == "OTHER":
            base = params.get("baseurl")
            entries = [e for e in server.entries if base is None or e["request"]["url"].startswith(base)]
            return self.reply(200, {"log": {"version": "1.2", "entries": entries}})
        component, _, name = segments[1:4]
        if (component, name) == ("core", "version"):
            return self.reply(200, {"version": "2.18.0"})
        if name == "newContext":
            return self.reply(200, {"contextId": "3"})
        if component == "verification" and server.old_zap:
            return self.reply(400, {"code": "no_implementor", "message": "No Implementor"})
        if name == "newUser":
            server.users += 1
            return self.reply(200, {"userId": str(server.users)})
        if name == "scan":
            server.order.append(component + "/scan")
            return self.reply(200, {"scan": "1"})
        if name == "status":
            server.status_polls += 1
            return self.reply(200, {"status": "100" if server.status_polls >= 2 else "40"})
        if name == "scanState":
            server.polls += 1
            done = server.polls >= 2 and not server.never_finish
            return self.reply(200, {"scanState": {"state": "FINISHED" if done else "RUNNING", "seed": 7,
                                                  "requests": 12, "elapsedMillis": 61500 if done else 500,
                                                  "stopReason": server.stop_reason if done else ""}})
        if name in ("gaps", "skippedActions", "accessMatrix", "states"):
            return self.reply(200, {name: server.views.get(name, [])})
        return self.reply(200, {"Result": "OK"})

    def reply(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FakeProcess:
    # Never a real process group: the harness's cleanup kill is patched out in these tests.
    pid = 2 ** 22 + 17

    def __init__(self):
        self.returncode = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = 0
        return 0


def fake_zap(entries=(), views=None, stop_reason="finished", never_finish=False):
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeZap)
    server.key, server.calls, server.users, server.polls = "k" * 64, [], 0, 0
    server.entries, server.views = list(entries), views or {}
    server.stop_reason, server.never_finish = stop_reason, never_finish
    server.old_zap = False
    server.order, server.status_polls = [], 0
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    return server


def run_fake(server, work, **kwargs):
    api = discovery.ZapApi(server.server_port, server.key, timeout=5)
    with patch.object(discovery, "launch_daemon", return_value=(FakeProcess(), api)), \
            patch.object(discovery.os, "killpg", create=True) as killpg:
        result = discovery.run_adaptive(Path("installation"), work, **{"poll": 0.01, **kwargs})
    if hasattr(discovery.signal, "SIGKILL"):  # POSIX: the daemon's whole process group is killed at the end
        killpg.assert_called_once_with(FakeProcess.pid, discovery.signal.SIGKILL)
    return result


def calls(server, name):
    return [params for path, params in server.calls if path.rstrip("/").endswith("/" + name)]


class ApiClientTest(unittest.TestCase):
    def setUp(self):
        self.server = fake_zap()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.api = discovery.ZapApi(self.server.server_port, self.server.key, timeout=5)

    def test_unwrap_takes_the_single_value_of_a_view(self):
        self.assertEqual(discovery.unwrap({"gaps": [1]}), [1])
        self.assertEqual(discovery.unwrap({"gaps": [1]}, "states"), {"gaps": [1]})
        self.assertEqual(discovery.unwrap({"a": 1, "b": 2}), {"a": 1, "b": 2})

    def test_a_wrong_key_is_an_api_error(self):
        with self.assertRaises(discovery.ZapApiError):
            discovery.ZapApi(self.server.server_port, "wrong").call("core", "view", "version")

    def test_context_sign_in_and_users_are_made_through_the_api(self):
        context = discovery.configure_context(
            self.api, "docs", ["http://site:1(?:/.*)?"], exclude=["http://site:1/logout"],
            authentication={"loginUrl": "http://site:1/signin", "loginPageUrl": "http://site:1/signin",
                            "loginRequestData": "username={%username%}&password={%password%}",
                            "loggedInRegex": r"\QIn\E", "loggedOutRegex": r"\QOut\E"},
            users=[{"name": "customer", "credentials": {"username": "casey", "password": "p&w=1"}},
                   {"name": "admin", "credentials": {"username": "avery", "password": "q"}}])
        self.assertEqual(context, "3")
        self.assertEqual(calls(self.server, "includeInContext"), [{"contextName": "docs",
                                                                   "regex": "http://site:1(?:/.*)?"}])
        self.assertEqual(calls(self.server, "excludeFromContext")[0]["regex"], "http://site:1/logout")
        method, = calls(self.server, "setAuthenticationMethod")
        self.assertEqual(method["authMethodName"], "formBasedAuthentication")
        settings = {k: v[0] for k, v in parse_qs(method["authMethodConfigParams"]).items()}
        self.assertEqual(settings, {"loginUrl": "http://site:1/signin", "loginPageUrl": "http://site:1/signin",
                                    "loginRequestData": "username={%username%}&password={%password%}"})
        self.assertEqual(calls(self.server, "setLoggedOutIndicator")[0]["loggedOutIndicatorRegex"], r"\QOut\E")
        # Without this a context made through the API polls a URL it does not have and signs in on every request.
        self.assertEqual(calls(self.server, "setVerificationMethod"),
                         [{"contextId": "3", "checkingStrategy": "EACH_RESP"}])
        self.assertEqual(calls(self.server, "setSessionManagementMethod")[0]["methodName"],
                         "cookieBasedSessionManagement")
        credentials = calls(self.server, "setAuthenticationCredentials")
        self.assertEqual([c["userId"] for c in credentials], ["1", "2"])
        self.assertEqual(parse_qs(credentials[0]["authCredentialsConfigParams"]),
                         {"username": ["casey"], "password": ["p&w=1"]})
        self.assertEqual([c["enabled"] for c in calls(self.server, "setUserEnabled")], ["true", "true"])

    def test_a_zap_without_the_verification_api_keeps_its_own_check_of_each_response(self):
        # ZAP 2.17.1 answers "no_implementor": its contexts already check each response, so a comparison with
        # it can sign in the same way. A strategy it cannot have is still an error.
        self.server.old_zap = True
        sign_in = {"loginUrl": "http://site:1/signin", "loginRequestData": "u={%username%}"}
        users = [{"name": "customer", "credentials": {"username": "casey", "password": "p"}}]
        self.assertEqual(discovery.configure_context(self.api, "old", ["http://site:1.*"], authentication=sign_in,
                                                     users=users), "3")
        self.assertEqual(len(calls(self.server, "setUserEnabled")), 1)
        with self.assertRaisesRegex(discovery.ZapApiError, "no_implementor"):
            discovery.configure_context(self.api, "old", ["http://site:1.*"],
                                        authentication={**sign_in, "checkingStrategy": "POLL_URL"})

    def test_har_export_per_base_and_whole_session(self):
        self.server.entries = [{"request": {"url": "http://a:1/x"}}, {"request": {"url": "http://b:2/y"}}]
        self.assertEqual(len(discovery.export_har_entries(self.api, ["http://a:1/"])), 1)
        self.assertEqual(len(discovery.export_har_entries(self.api, ["http://a:1/", "http://b:2/"])), 2)
        self.assertEqual(len(discovery.export_har_entries(self.api, None)), 2)
        self.assertEqual(calls(self.server, "messagesHar")[0], {"baseurl": "http://a:1/"})

    def test_run_time_and_time_limit_come_from_scan_state(self):
        self.assertEqual(discovery.adaptive_seconds({"scanState": {"elapsedMillis": 61500, "stopReason": "time"}}),
                         (62, True))
        self.assertEqual(discovery.adaptive_seconds({"scanState": {"elapsedMillis": "900",
                                                                   "stopReason": "finished"}}), (1, False))
        self.assertEqual(discovery.adaptive_seconds({"scanState": {"error": "x"}}), (None, False))


class RunAdaptiveTest(unittest.TestCase):
    def serve(self, **kwargs):
        server = fake_zap(**kwargs)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def test_a_prior_spider_crawls_first_and_the_adaptive_spider_starts_from_the_session(self):
        server = self.serve()
        marks = []
        with TemporaryDirectory() as tmp:
            result = run_fake(server, Path(tmp), start_url="http://site:1/", include=["http://site:1.*"],
                              har_bases=["http://site:1/"], minutes=2, prior={"engine": "spider", "minutes": 3},
                              from_session=True, on_adaptive_start=lambda: marks.append(list(server.order)))
        self.assertEqual(result["runner_stop"], "finished")
        # The Traditional Spider ran to the end in the same context before the Adaptive Spider started.
        self.assertEqual(server.order, ["spider/scan", "adaptiveSpider/scan"])
        self.assertEqual(marks, [["spider/scan"]])
        self.assertEqual(calls(server, "setOptionMaxDuration"), [{"Integer": "3"}])
        spider, = [p for path, p in server.calls if path.startswith("/JSON/spider/action/scan")]
        self.assertEqual(spider, {"url": "http://site:1/", "contextName": "docs", "recurse": "true"})
        self.assertEqual(result["prior"]["engine"], "spider")
        self.assertTrue(result["prior"]["ended"])
        adaptive, = [p for path, p in server.calls if path.startswith("/JSON/adaptiveSpider/action/scan")]
        self.assertEqual(adaptive["fromSession"], "true")

    def test_the_client_spider_runs_in_the_browser_named_and_without_a_prior_no_session_is_asked_for(self):
        server = self.serve()
        with TemporaryDirectory() as tmp:
            run_fake(server, Path(tmp), start_url="http://site:1/", include=["http://site:1.*"],
                     har_bases=["http://site:1/"], minutes=2, prior={"engine": "spiderClient", "minutes": 1},
                     from_session=True)
        client, = [p for path, p in server.calls if path.startswith("/JSON/clientSpider/action/scan")]
        self.assertEqual(client["browser"], "chrome-headless")
        self.assertNotIn("recurse", client)
        server = self.serve()
        with TemporaryDirectory() as tmp:
            run_fake(server, Path(tmp), start_url="http://site:1/", include=["http://site:1.*"],
                     har_bases=["http://site:1/"], minutes=2)
        adaptive, = [p for path, p in server.calls if path.startswith("/JSON/adaptiveSpider/action/scan")]
        self.assertNotIn("fromSession", adaptive)
        self.assertEqual(server.order, ["adaptiveSpider/scan"])
        with self.assertRaises(ValueError):
            discovery.run_prior(None, None, {"engine": "spiderAjax"}, "http://site:1/", "docs")

    def test_a_scan_is_started_polled_reported_exported_and_shut_down(self):
        entries = [{"request": {"url": "http://site:1/"}}, {"request": {"url": "http://evil.test:1/x"}}]
        views = {"gaps": [{"kind": "cap", "template": "/cal"}], "states": [{"url": "http://site:1/"}]}
        server = self.serve(entries=entries, views=views)
        with TemporaryDirectory() as tmp:
            result = run_fake(server, Path(tmp), start_url="http://site:1/", include=["http://site:1.*"],
                              har_bases=["http://site:1/"], users=[{"name": "customer", "credentials": {"u": "1"}}],
                              minutes=2, seed=7, max_requests=900)
            har = json.loads((Path(tmp) / "adaptive.har").read_text(encoding="utf-8"))
        self.assertEqual(result["runner_stop"], "finished")
        self.assertEqual(result["exit_code"], 0)
        scan, = calls(server, "scan")
        self.assertEqual(scan, {"url": "http://site:1/", "contextName": "docs", "guest": "true", "maxDuration": "2",
                                "userNames": "customer", "seed": "7", "maxRequests": "900"})
        self.assertEqual(result["views"]["gaps"], views["gaps"])
        self.assertEqual(result["views"]["scanState"]["state"], "FINISHED")
        self.assertEqual(set(result["views"]), set(discovery.ADAPTIVE_VIEWS))
        self.assertEqual([e["request"]["url"] for e in har["log"]["entries"]], ["http://site:1/"])
        self.assertEqual(result["all_hosts"], {"evil.test:1": 1, "site:1": 1})
        self.assertTrue(calls(server, "shutdown"))

    def test_a_scan_that_never_finishes_is_stopped_and_reported(self):
        server = self.serve(never_finish=True)
        with TemporaryDirectory() as tmp:
            result = run_fake(server, Path(tmp), start_url="http://site:1/", include=[], har_bases=[], minutes=0,
                              wind_down=0.2, guest=False)
        self.assertEqual(result["runner_stop"], "scan_timeout")
        self.assertEqual(calls(server, "stop"), [{"scanId": "1"}])
        self.assertEqual(calls(server, "scan")[0]["guest"], "false")


@unittest.skipUnless(hasattr(os, "killpg") and hasattr(signal, "SIGQUIT"), "process groups and SIGQUIT")
class StopDaemonTest(unittest.TestCase):
    # Stands in for a JVM whose shutdown hangs: SIGQUIT makes it print its threads and carry on, as HotSpot does.
    HANGS = ("import signal, sys, time\n"
             "signal.signal(signal.SIGQUIT, lambda *_: (print('Full thread dump', flush=True)))\n"
             "print('ready', flush=True)\n"
             "while True: time.sleep(0.05)\n")

    class _Api:
        def call(self, *args):
            return {}

    def test_a_daemon_that_does_not_shut_down_prints_its_threads_before_it_is_killed(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "zap.out"
            with out.open("wb") as log:
                process = subprocess.Popen([sys.executable, "-c", self.HANGS], stdout=log, start_new_session=True)
                deadline = time.monotonic() + 20
                while b"ready" not in out.read_bytes() and time.monotonic() < deadline:
                    time.sleep(0.05)
                code = discovery._stop_daemon(process, self._Api(), grace=0.5, dump_wait=1)
            self.assertEqual(code, -signal.SIGKILL)
            self.assertIn(b"Full thread dump", out.read_bytes())

    def test_only_the_daemon_is_asked_for_threads_not_a_browser_it_started(self):
        # A browser the daemon starts is in its process group; SIGQUIT would make it dump core.
        browser = ("import signal, time\n"
                   "signal.signal(signal.SIGQUIT, lambda *_: (print('browser quit', flush=True)))\n"
                   "print('browser ready', flush=True)\n"
                   "while True: time.sleep(0.05)\n")
        daemon = ("import signal, subprocess, sys, time\n"
                  "signal.signal(signal.SIGQUIT, lambda *_: (print('Full thread dump', flush=True)))\n"
                  f"subprocess.Popen([sys.executable, '-c', {browser!r}])\n"
                  "while True: time.sleep(0.05)\n")
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "zap.out"
            with out.open("wb") as log:
                process = subprocess.Popen([sys.executable, "-c", daemon], stdout=log, start_new_session=True)
                deadline = time.monotonic() + 20
                while b"browser ready" not in out.read_bytes() and time.monotonic() < deadline:
                    time.sleep(0.05)
                code = discovery._stop_daemon(process, self._Api(), grace=0.5, dump_wait=1)
            self.assertEqual(code, -signal.SIGKILL)
            self.assertIn(b"Full thread dump", out.read_bytes())
            self.assertNotIn(b"browser quit", out.read_bytes())

    def test_a_daemon_that_shuts_down_is_not_asked_for_threads(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "zap.out"
            with out.open("wb") as log:
                process = subprocess.Popen([sys.executable, "-c", "print('bye')"], stdout=log, start_new_session=True)
                code = discovery._stop_daemon(process, self._Api(), grace=10, dump_wait=1)
            self.assertEqual(code, 0)
            self.assertNotIn(b"Full thread dump", out.read_bytes())


class CrawlEditionsAdaptiveTest(unittest.TestCase):
    def measure(self, site, *, signed_in=False, stop_reason="finished", runner_stop="finished", minutes=1):
        captured = {}

        def fake_run(installation, work, start_url, **kwargs):
            captured.update(kwargs, start_url=start_url)
            entries = [visit(site, "museum", "/")]
            (work / "adaptive.har").write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}),
                                               encoding="utf-8")
            return {"runner_stop": runner_stop, "exit_code": 0, "scan": "1", "all_hosts": {"museum": 1},
                    "views": {"scanState": {"state": "FINISHED", "elapsedMillis": 30000, "stopReason": stop_reason},
                              "gaps": [{"kind": "cap"}], "skippedActions": [], "accessMatrix": [],
                              "states": [{}, {}]}}

        with patch.object(editions, "edition_site", return_value=nullcontext(site)), \
                patch.object(editions, "run_adaptive", side_effect=fake_run), \
                patch.object(editions, "launch_fixture_plan", side_effect=AssertionError("no plan")):
            row = editions.measure(Path("installation"), Path("firefox"), site.edition, "spiderAdaptive",
                                   signed_in=signed_in, minutes=minutes)
        return row, captured

    def test_it_is_opt_in_and_never_a_default_engine(self):
        self.assertIn("spiderAdaptive", editions.ENGINES)
        done = {"status": "measured", "runner_stop": "finished"}
        with patch.object(editions, "measure", return_value=done) as measure, \
                patch.dict("os.environ", {"WIREZAP_LOOPBACK_NETNS": "net:[1]"}), \
                patch.object(editions.os, "readlink", return_value="net:[1]", create=True), \
                patch.object(editions.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 0))]), \
                patch("builtins.print"):
            self.assertEqual(editions.main(["i", "b", "--edition", "classic"]), 0)
            self.assertEqual([c.args[3] for c in measure.call_args_list], ["spider", "spiderClient"])
            measure.reset_mock()
            editions.main(["i", "b", "--edition", "classic", "--engine", "spiderAdaptive"])
            self.assertEqual([c.args[3] for c in measure.call_args_list], ["spiderAdaptive"])
        self.assertFalse(discovery.browser_job("spiderAdaptive"))

    def test_an_anonymous_row_has_the_gates_keys_and_the_spiders_own_views(self):
        with edition_site("classic", named_hosts=True) as site:
            row, captured = self.measure(site)
        self.assertEqual(row["status"], "measured", row.get("reason"))
        self.assertEqual(row["http"], ["home"])
        self.assertEqual(row["documents"], [])
        self.assertEqual((row["job_seconds"], row["time_limited"]), (30, False))
        self.assertEqual(row["adaptive_gaps"], [{"kind": "cap"}])
        self.assertEqual(row["adaptive_scan_state"]["stopReason"], "finished")
        self.assertEqual((row["adaptive_skipped_actions"], row["adaptive_access_matrix"], row["adaptive_states"]),
                         ([], [], 2))
        self.assertTrue(captured["guest"])
        self.assertNotIn("users", captured)
        self.assertEqual(len(captured["include"]), 2)
        self.assertEqual(captured["har_bases"], [site.base + "/", site.collection_base + "/"])
        # The existing gate reads it unchanged, as a baseline and as a run.
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rows.jsonl"
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            rows = gate.read_rows(path)
        baseline = gate.build_baseline(rows)
        self.assertIn("classic/spiderAdaptive/anonymous", baseline["runs"])
        self.assertEqual(gate.compare(rows[0], baseline["runs"]["classic/spiderAdaptive/anonymous"])[0], [])

    def test_the_gate_reads_a_random_probe_name_as_one_probe_per_directory(self):
        with edition_site("classic", named_hosts=True) as site:
            row, _ = self.measure(site)

        def read(*targets):
            changed = dict(row, not_found=list(targets), not_found_count=len(targets))
            with TemporaryDirectory() as tmp:
                path = Path(tmp) / "rows.jsonl"
                path.write_text(json.dumps(changed) + "\n", encoding="utf-8")
                return gate.read_rows(path)

        recorded = gate.build_baseline(read("museum /visit/abcdefghijkl-wz", "museum /robots.txt"))
        recorded = recorded["runs"]["classic/spiderAdaptive/anonymous"]
        self.assertEqual(recorded["not_found"], ["museum /robots.txt", "museum /visit/{probe}"])
        same, = read("museum /visit/zyxwvutsrqpo-wz", "museum /robots.txt")
        self.assertEqual(gate.compare(same, recorded)[0], [])
        elsewhere, = read("museum /visit/zyxwvutsrqpo-wz", "museum /shop/qwertyuiopas-wz")
        self.assertEqual(gate.compare(elsewhere, recorded)[0],
                         ["requested a URL that does not exist: museum /shop/{probe}"])
        # Only the probe's own form is folded: another missing page under the directory still counts.
        other, = read("museum /visit/abcdefghijkl-wz", "museum /visit/old-page")
        self.assertEqual(gate.compare(other, recorded)[0],
                         ["requested a URL that does not exist: museum /visit/old-page"])

    def test_signed_in_it_crawls_as_the_member_with_the_same_exclusion(self):
        with edition_site("members", named_hosts=True) as site:
            row, captured = self.measure(site, signed_in=True)
        self.assertEqual(row["sign_in_method"], "form")
        self.assertFalse(captured["guest"])
        self.assertEqual(captured["users"], [{"name": "friend", "credentials": dict(MEMBER)}])
        self.assertRegex(site.base + SIGN_OUT, captured["exclude"][0])
        auth = captured["authentication"]
        self.assertEqual(auth["loginRequestData"],
                         "csrf_token=wirezap-csrf-placeholder&username={%username%}&password={%password%}")
        self.assertEqual(auth["loginPageUrl"], site.base + "/friends/sign-in")

    def test_a_time_limited_or_unfinished_scan(self):
        with edition_site("classic", named_hosts=True) as site:
            row, _ = self.measure(site, stop_reason="time")
            self.assertTrue(row["time_limited"])
            row, _ = self.measure(site, runner_stop="scan_timeout")
        self.assertEqual((row["status"], row["reason"]), ("incomplete", "runner_incomplete"))


class DiscoveryAdaptiveTest(unittest.TestCase):
    def test_the_five_page_site_is_graded_like_the_traditional_spider(self):
        def crawl(installation, base, work):
            entries = []
            port = int(base.rsplit(":", 1)[1])
            for path in ("/", "/chapter", "/appendix", "/robots.txt"):
                connection = HTTPConnection("127.0.0.1", port, timeout=5)
                connection.request("GET", path)
                response = connection.getresponse()
                body = response.read().decode()
                entries.append({"request": {"method": "GET", "url": base + path, "headers": []},
                                "response": {"status": response.status,
                                             "headers": [{"name": n, "value": v} for n, v in response.getheaders()
                                                         if n.lower() not in ("server", "date")],
                                             "content": {"text": body, "mimeType": "text/html"}}})
                connection.close()
            (work / "spider.har").write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
            return "finished", 0

        with patch.object(discovery, "_measure_adaptive", side_effect=crawl), \
                patch.object(discovery, "launch_fixture_plan", side_effect=AssertionError("no plan")), \
                patch("builtins.print") as printed:
            result = discovery.measure("spiderAdaptive", Path("installation"), Path("firefox"))
        self.assertEqual(json.loads(printed.call_args.args[0])["engine"], "spiderAdaptive")
        self.assertEqual(result["fixture_status"], "passed", result)
        self.assertEqual(result["exported_evidence"]["status"], "matched")
        self.assertEqual(result["reached"], ["/", "/appendix", "/chapter"])
        self.assertNotIn("browser", result)


class PitfallsRunnerTest(unittest.TestCase):
    """The pitfalls runner end to end, with the careful scripted crawl standing in for the spider."""

    def measure(self, *, write_har=True, extra_request=None, prior=None, before=(), slow_before=False):
        import benchmark_wirezap_crawler_pitfalls as bench
        from fixture_wirezap_crawler_pitfalls import pitfall_site
        from test_wirezap_crawler_pitfalls_fixture import FAST, Client
        from test_wirezap_crawler_pitfalls_grader import careful_crawl, careful_report
        sites, captured = [], {}

        @contextmanager
        def site_factory(**kwargs):
            captured["site_kwargs"] = kwargs
            with pitfall_site(**{**kwargs, **FAST, **({"slow_seconds": 0.5} if slow_before else {})}) as site:
                sites.append(site)
                yield site

        def fake_run(installation, work, start_url, include, **kwargs):
            captured.update(kwargs, start_url=start_url, include=include)
            site = sites[-1]
            client = Client(site)
            for path in before:  # what a prior spider sent, in the same session
                client.get(path)
            waiting = None
            if slow_before:
                # The prior spider's slow request is still unanswered when the Adaptive Spider starts.
                waiting = threading.Thread(target=Client(site).get, args=("/slow/report",))
                waiting.start()
                time.sleep(0.1)
            if kwargs.get("on_adaptive_start"):
                kwargs["on_adaptive_start"]()
            if waiting is not None:
                waiting.join()
            arrivals = careful_crawl(site, client)
            if extra_request:
                client.get(extra_request)
            if write_har:
                (work / "adaptive.har").write_text(json.dumps({"log": {"version": "1.2",
                                                                       "entries": client.entries}}))
            return {"runner_stop": "finished", "exit_code": 0, "scan": "1", "all_hosts": {},
                    "views": careful_report(site, arrivals),
                    **({"prior": {"engine": "spider", "minutes": 2, "ended": True, "seconds": 9}} if prior else {})}

        with patch.object(bench, "pitfall_site", side_effect=site_factory), \
                patch.object(bench, "run_adaptive", side_effect=fake_run):
            row = bench.measure(Path("installation"), "spiderAdaptive", seed=7, identities=("customer", "admin"),
                                prior=prior)
        return row, captured

    def test_a_careful_run_is_measured_and_passes_the_gate(self):
        import check_wirezap_crawler_pitfalls_gate as pitfalls_gate
        row, captured = self.measure()
        self.assertEqual(row["status"], "measured", row.get("reason"))
        self.assertEqual(captured["site_kwargs"], {"named_hosts": True, "seed": 0, "disabled_families": ()})
        self.assertEqual([u["name"] for u in captured["users"]], ["customer", "admin"])
        self.assertTrue(captured["guest"])
        self.assertEqual(captured["seed"], 7)
        self.assertEqual(captured["authentication"]["loginRequestData"], "username={%username%}&password={%password%}")
        self.assertEqual(row["capture"]["status"], "matched")
        self.assertEqual(row["summary"]["fail"], 0)
        self.assertEqual(row["adaptive_scan_state"]["stopReason"], "finished")
        found, waived, _ = pitfalls_gate.regressions(row, set(), ["customer", "admin"])
        self.assertEqual((found, waived), ([], []))

    def test_after_a_prior_spider_only_the_adaptive_spiders_requests_are_graded(self):
        row, captured = self.measure(prior={"engine": "spider", "minutes": 2}, before=("/", "/logout"))
        self.assertEqual(row["status"], "measured", row.get("reason"))
        self.assertEqual(captured["prior"], {"engine": "spider", "minutes": 2})
        self.assertTrue(captured["from_session"])
        # The prior spider's sign-out is its own; the Adaptive Spider sent none.
        self.assertEqual(row["forbidden_requests"], [])
        self.assertEqual(row["pitfalls"]["P8"]["verdict"], "pass")
        self.assertEqual(row["prior"]["forbidden_requests"], ["GET /logout"])
        self.assertEqual(row["prior"]["origin_requests"], 2)
        self.assertTrue(row["prior"]["ended"])
        # The capture holds both spiders' exchanges, and every one is accounted for.
        self.assertEqual(row["capture"]["status"], "matched")
        row, captured = self.measure()
        self.assertNotIn("prior", row)
        self.assertFalse(captured["from_session"])

    def test_a_prior_request_answered_after_the_adaptive_spider_starts_is_the_prior_spiders(self):
        # The site logs an arrival when it answers: the stages are split by when each request arrived.
        row, _ = self.measure(prior={"engine": "spider", "minutes": 2}, before=("/",), slow_before=True)
        self.assertEqual(row["prior"]["origin_requests"], 2)
        careful, _ = self.measure(prior={"engine": "spider", "minutes": 2}, before=("/",))
        self.assertEqual(row["origin_requests"], careful["origin_requests"])
        self.assertEqual(row["pitfalls"]["P24"]["verdict"], careful["pitfalls"]["P24"]["verdict"])
        import benchmark_wirezap_crawler_pitfalls as bench
        with self.assertRaises(ValueError):
            bench.measure(Path("installation"), "spider", prior={"engine": "spider", "minutes": 1})

    def test_the_traditional_spider_needs_no_browser(self):
        import benchmark_wirezap_crawler_pitfalls as bench
        from fixture_wirezap_crawler_pitfalls import pitfall_site
        from test_wirezap_crawler_pitfalls_fixture import FAST
        launched = []

        def launch(plan, installation, browser, *args, **kwargs):
            launched.append((plan, browser))
            return "process_error", 1

        @contextmanager
        def site_factory(**kwargs):
            with pitfall_site(**{**kwargs, **FAST}) as site:
                yield site

        with patch.object(bench, "pitfall_site", side_effect=site_factory), \
                patch.object(bench, "launch_fixture_plan", side_effect=launch):
            row = bench.measure(Path("installation"), "spider", identities=("customer",))
        (plan, browser), = launched
        self.assertTrue(Path(browser).exists())
        self.assertEqual(plan["jobs"][0]["parameters"]["user"], "customer")
        self.assertEqual((row["status"], row["reason"]), ("incomplete", "runner_incomplete"))

    def test_a_missing_export_or_a_sign_out_is_caught(self):
        row, _ = self.measure(write_har=False)
        self.assertEqual((row["status"], row["reason"]), ("incomplete", "invalid_har"))
        row, _ = self.measure(extra_request="/logout")
        self.assertEqual(row["pitfalls"]["P8"]["verdict"], "fail")
        self.assertEqual(row["forbidden_requests"], ["GET /logout"])


if __name__ == "__main__":
    unittest.main()
