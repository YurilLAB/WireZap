"""Check the dynamic site and the grader that finds stale reused pages in a capture."""

import base64
from datetime import datetime, timezone
import http.cookiejar
import json
from pathlib import Path
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

import benchmark_wirezap_dynamic as benchmark
from evidence_wirezap_site_pair import EvidenceError
from fixture_wirezap_dynamic import REACHABLE, Arrival, dynamic_site, route, stamp


def opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.ProxyHandler({}))


def fetch(client, site, path, data=None):
    try:
        with client.open(site.base + path, data=data) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def entry(site, path, body, *, when, age=None, status=200, base=None):
    headers = [{"name": "Content-Type", "value": "text/html; charset=utf-8"}]
    if age is not None:
        headers.append({"name": "Age", "value": str(age)})
    started = datetime.fromtimestamp(when, timezone.utc).isoformat(timespec="milliseconds")
    return {
        "startedDateTime": started,
        "request": {"method": "GET", "url": (base or site.base) + path, "headers": []},
        "response": {"status": status, "headers": headers,
                     "content": {"size": len(body), "text": base64.b64encode(body).decode(), "encoding": "base64"}},
    }


class DynamicSiteTest(unittest.TestCase):

    def test_pages_state_the_version_they_show_and_the_site_records_changes(self):
        with dynamic_site(rotate=3600) as site:
            client = opener()
            status, headers, body = fetch(client, site, "/")
            self.assertEqual((status, stamp(body)), (200, ("home", 0)))
            self.assertIn("sid=1", headers["Set-Cookie"])
            # The visitor is not signed in until they follow the sign-in link.
            self.assertEqual(stamp(fetch(client, site, "/members")[2]), ("auth:1", 0))
            before = time.time()
            self.assertEqual(stamp(fetch(client, site, "/members/sign-in")[2]), ("auth:1", 1))
            self.assertEqual(site.version_at("auth:1", before - 1)[0], 0)
            version, since = site.version_at("auth:1", time.time())
            self.assertEqual(version, 1)
            self.assertGreaterEqual(since, before)
            members = fetch(client, site, "/members")[2]
            self.assertEqual(stamp(members), ("auth:1", 1))
            self.assertIn(b"/members/cart/add?item=1", members)
            # Links and forms change the cart.
            self.assertEqual(stamp(fetch(client, site, "/members/cart")[2]), ("cart:1", 0))
            self.assertEqual(stamp(fetch(client, site, "/members/cart/add?item=1")[2]), ("cart:1", 1))
            status, headers, _ = fetch(client, site, "/members/cart/clear", data=b"x=1")
            self.assertEqual(stamp(fetch(client, site, "/members/cart")[2]), ("cart:1", 2))
            # Signing out shows the same page each time, but only the first changes the session.
            for _ in range(2):
                self.assertEqual(stamp(fetch(client, site, "/members/sign-out")[2]), ("signed-out", 0))
            self.assertEqual(site.version_at("auth:1", time.time())[0], 2)
            self.assertEqual(stamp(fetch(client, site, "/members")[2]), ("auth:1", 2))
            methods = [(a.method, a.path, a.status) for a in site.arrivals()]
            self.assertIn(("POST", "/members/cart/clear", 303), methods)
            self.assertEqual(methods[0], ("GET", "/", 200))
            self.assertTrue(all(a.sid == "1" for a in site.arrivals()[1:]))

    def test_pages_carry_the_cache_fields_they_are_meant_to_test(self):
        with dynamic_site(rotate=3600) as site:
            client = opener()
            fetch(client, site, "/")
            fields = {path: fetch(client, site, path)[1] for path in ("/about", "/visit", "/news", "/notices")}
            self.assertEqual(fields["/about"]["Cache-Control"], "max-age=300")
            self.assertIsNone(fields["/visit"]["Cache-Control"])
            self.assertEqual(fields["/news"]["Cache-Control"], "no-store")
            self.assertEqual(fields["/notices"]["Cache-Control"], "no-cache")
            news = {stamp(fetch(client, site, "/news")[2]) for _ in range(2)}
            self.assertEqual(news, {("news", 0)})
            self.assertNotEqual(fetch(client, site, "/news")[2], fetch(client, site, "/news")[2])
            self.assertEqual(fetch(client, site, "/nowhere")[0], 404)
            self.assertEqual(fetch(opener(), site, "/members/cart/clear", data=b"")[0], 405)

    def test_exhibits_turn_to_a_new_room_on_schedule(self):
        with dynamic_site(rotate=0.2) as site:
            client = opener()
            first = stamp(fetch(client, site, "/exhibits")[2])
            time.sleep(0.45)
            second = stamp(fetch(client, site, "/exhibits")[2])
            self.assertEqual(first[0], "exhibits")
            self.assertGreaterEqual(second[1], first[1] + 2)
            self.assertIn(f'/exhibits/room-{second[1]}'.encode(), fetch(client, site, "/exhibits")[2])
            self.assertEqual(site.version_at("exhibits", time.time())[0], second[1])
            self.assertEqual(route("/exhibits/room-12"), "room")
            self.assertIsNone(route("/exhibits/room-x"))


class GradeTest(unittest.TestCase):

    def test_a_copy_of_a_page_that_changed_before_it_was_asked_for_is_stale(self):
        with dynamic_site(rotate=3600) as site:
            client = opener()
            fetch(client, site, "/")
            old = fetch(client, site, "/members")[2]
            asked = time.time()
            fetch(client, site, "/members/sign-in")
            time.sleep(benchmark.GRACE_SECONDS + 0.1)
            later = time.time()
            entries = [entry(site, "/members", old, when=asked - 0.01),
                       entry(site, "/members", old, when=later, age=1)]
            graded = benchmark.grade(entries, site, site.arrivals())
            self.assertEqual(graded["reused_copies"], 1)
            self.assertEqual(graded["stale_copies"], 1)
            self.assertEqual(graded["stale"][0]["route"], "members")
            self.assertEqual(graded["origin_mismatches"], 0)
            # Within the grace period the change may have raced the request.
            raced = benchmark.grade([entry(site, "/members", old, when=later - benchmark.GRACE_SECONDS, age=0)],
                                    site, site.arrivals())
            self.assertEqual(raced["stale_copies"], 0)

    def test_counts_origin_requests_repeats_copies_of_side_effects_and_pages(self):
        with dynamic_site(rotate=3600) as site:
            client = opener()
            pages = {}
            for path in ("/", "/visit", "/visit", "/members", "/members/sign-in", "/members", "/members/sign-out"):
                pages[path] = fetch(client, site, path)[2]
            now = time.time()
            entries = [entry(site, path, body, when=now) for path, body in pages.items()]
            entries.append(entry(site, "/members/sign-out", pages["/members/sign-out"], when=now, age=2))
            entries.append(entry(site, "/missing", b"", when=now, status=404))
            graded = benchmark.grade(entries, site, site.arrivals())
            self.assertEqual(graded["origin_gets"], 7)
            self.assertEqual(graded["repeated_gets"], 2)
            self.assertEqual(graded["reused_copies"], 1)
            self.assertEqual(graded["side_effect_copies"], {"sign-out": 1})
            self.assertEqual(graded["pages"], 5)
            self.assertEqual(graded["signed_in_pages"], 1)
            self.assertIn("about", graded["missing"])

    def test_counts_refused_forms_and_copies_of_files_it_does_not_track(self):
        with dynamic_site(rotate=3600) as site:
            client = opener()
            fetch(client, site, "/")
            fetch(client, site, "/members/sign-in")
            fetch(client, site, "/members/cart/clear", data=b"x=1")
            fetch(opener(), site, "/members/cart/clear", data=b"x=1")
            now = time.time()
            # The site refused the second form (405), which is not a CSRF refusal; a 400 or 403 is.
            graded = benchmark.grade([entry(site, "/site.css", b"body{}", when=now, age=3)], site, site.arrivals())
            self.assertEqual((graded["refused_forms"], graded["unsafe_requests"]), (0, 2))
            self.assertEqual((graded["other_copies"], graded["reused_copies"]), (1, 0))
            arrivals = site.arrivals() + (
                Arrival(now, "POST", "/members/cart/clear", "", "1", 403),
                Arrival(now, "POST", "/board", "", "1", 400),
                Arrival(now, "HEAD", "/visit", "", "1", 200),
            )
            graded = benchmark.grade([], site, arrivals)
            self.assertEqual((graded["refused_forms"], graded["unsafe_requests"]), (2, 4))

    def test_refuses_captures_it_cannot_grade(self):
        with dynamic_site(rotate=3600) as site:
            body = fetch(opener(), site, "/visit")[2]
            now = time.time()
            for entries, reason in (
                ([entry(site, "/visit", body, when=now, base="http://127.0.0.1:1")], "out_of_scope_entry"),
                ([entry(site, "/visit", b"<p>no state</p>", when=now)], "page_without_state"),
                ([entry(site, "/visit", body, when=now, status=404, age=1)], "copy_of_other_response"),
                ([entry(site, "/visit", body, when=now, age="1, 2")], "invalid_age"),
            ):
                with self.subTest(reason=reason), self.assertRaisesRegex(EvidenceError, reason):
                    benchmark.grade(entries, site, site.arrivals())

    def test_plans_each_spider_and_the_shared_session(self):
        with dynamic_site(rotate=3600) as site:
            single = benchmark.plan(site, "spiderClient", Path("/tmp/x.har"), True, 3)
            self.assertEqual([j["type"] for j in single["jobs"]], ["spiderClient", "export"])
            self.assertEqual(single["jobs"][0]["parameters"]["maxDuration"], 3)
            self.assertEqual(single["jobs"][0]["parameters"]["browserId"], "chrome-headless")
            shared = benchmark.plan(site, "shared", Path("/tmp/x.har"), False, 1)
            self.assertEqual([j["type"] for j in shared["jobs"]], ["spider", "spiderClient", "export"])
            include = shared["env"]["contexts"][0]["includePaths"][0]
            self.assertTrue(include.startswith(r"http://127\.0\.0\.1:"))

    def test_measures_with_the_options_of_each_mode(self):
        launched = []

        def launch(plan, *args, config=(), **kwargs):
            launched.append(config)
            Path(plan["jobs"][-1]["parameters"]["fileName"]).write_text(
                json.dumps({"log": {"version": "1.2", "entries": []}}))
            return "finished", 0

        with patch.object(benchmark, "launch_fixture_plan", launch):
            rows = [benchmark.measure(Path("/zap"), Path("/chrome"), "spider", mode, True, 3600)
                    for mode in benchmark.MODES]
        self.assertEqual(launched, [("wirezap.crawl.reuse.maxAge=0",), (),
                                    ("wirezap.crawl.reuse.uncacheable=true",)])
        self.assertEqual({r["status"] for r in rows}, {"measured"})
        self.assertEqual(rows[0]["missing"], sorted(REACHABLE))
        summary = benchmark.summarize(rows + [{**rows[0], "status": "incomplete"}])
        self.assertEqual([(s["mode"], s["runs"]) for s in summary],
                         [("default", 1), ("off", 1), ("uncacheable", 1)])


if __name__ == "__main__":
    unittest.main()
