"""Check the Flask and Django sites, their ledger and the framework benchmark's plans.

The ledger tests need only the standard library. The site tests need Flask and Django from
``tests/framework-requirements.txt``; CI installs them in a job of their own.
"""

from importlib.util import find_spec
import http.cookiejar
import json
import os
from pathlib import Path
import re
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer

from fixture_wirezap_ledger import VISITOR, Ledger, Recording, serving, stamp
from test_wirezap_dynamic_fixture import entry


HAS_FLASK = find_spec("flask") is not None
HAS_DJANGO = find_spec("django") is not None
# The CI job that installs the frameworks sets this, so that its tests cannot skip.
REQUIRED = os.environ.get("WIREZAP_REQUIRE_FRAMEWORKS") == "1"


def opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.ProxyHandler({}))


def fetch(client, site, path, data=None, headers=None):
    request = urllib.request.Request(site.base + path, data=data, headers=headers or {})
    try:
        with client.open(request) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def value(body, name):
    return re.search(rf'name="{name}" value="([^"]+)"'.encode(), body).group(1).decode()


class LedgerTest(unittest.TestCase):

    def test_has_the_frameworks_where_they_are_required(self):
        if REQUIRED:
            self.assertTrue(HAS_FLASK and HAS_DJANGO, "install tests/framework-requirements.txt")

    def test_records_versions_and_when_each_began(self):
        ledger = Ledger(rotate=3600)
        self.assertEqual(ledger.version("cart:1"), 0)
        before = time.time()
        self.assertEqual(ledger.change("cart:1"), 1)
        self.assertEqual(ledger.change("cart:1"), 2)
        self.assertEqual(ledger.version_at("cart:1", before - 1), (0, ledger.start))
        version, since = ledger.version_at("cart:1", time.time())
        self.assertEqual(version, 2)
        self.assertGreaterEqual(since, before)
        self.assertEqual(ledger.version("rotating"), 0)
        self.assertEqual(ledger.version_at("rotating", ledger.start + 7300), (2, ledger.start + 7200))

    def test_reads_the_state_of_a_page_or_a_json_document(self):
        self.assertEqual(stamp(b'<meta name="wz-state" content="auth:3=2">'), ("auth:3", 2))
        self.assertEqual(stamp(b'{"items":[],"wz-state":"api:1=4"}'), ("api:1", 4))
        self.assertEqual(stamp(b'{"wz-state": "status=0"}'), ("status", 0))
        self.assertIsNone(stamp(b"<p>none</p>"))

    def test_records_each_request_before_the_client_has_its_response(self):
        ledger = Ledger()

        def app(environ, start_response):
            environ[VISITOR] = "7"
            start_response("201 Created", [("Content-Type", "text/plain")])
            return [b"made"]

        class Quiet(WSGIRequestHandler):
            def log_message(self, *args):
                pass

        server = WSGIServer(("127.0.0.1", 0), Quiet)
        server.set_app(Recording(app, ledger))
        with serving(server) as base:
            site = type("S", (), {"base": base})
            status, _, body = fetch(opener(), site, "/things?x=1", data=b"a=1")
            # The arrival is in the log as soon as the response is.
            arrivals = ledger.arrivals()
        self.assertEqual((status, body), (201, b"made"))
        self.assertEqual([(a.method, a.path, a.query, a.sid, a.status) for a in arrivals],
                         [("POST", "/things", "x=1", "7", 201)])


@unittest.skipUnless(HAS_FLASK, "needs Flask from tests/framework-requirements.txt")
class FlaskSiteTest(unittest.TestCase):

    def site(self):
        from fixture_wirezap_flask import flask_site
        return flask_site(rotate=3600)

    def test_signs_in_through_its_form_and_refuses_a_form_without_the_token(self):
        with self.site() as site:
            client = opener()
            status, headers, body = fetch(client, site, "/")
            self.assertEqual((status, stamp(body)), (200, ("home", 0)))
            self.assertIn("session=", headers["Set-Cookie"])
            self.assertEqual(headers["Vary"], "Cookie")
            # The account page sends a visitor who is not signed in to the sign-in form.
            login = fetch(client, site, "/account")[2]
            self.assertEqual(stamp(login), ("login", 0))
            token = value(login, "csrf_token")
            self.assertEqual(fetch(client, site, "/login", data=b"username=a&password=b")[0], 400)
            self.assertEqual(fetch(client, site, "/login", data=b"csrf_token=x&username=a&password=b")[0], 400)
            signed_in = fetch(client, site, "/login?next=/account",
                              data=f"csrf_token={token}&username=ZAP&password=ZAP".encode())
            self.assertEqual(stamp(signed_in[2]), ("auth:1", 1))
            self.assertIn(b"Signed in as ZAP", signed_in[2])
            self.assertEqual(stamp(fetch(client, site, "/login", data=f"csrf_token={token}&logout".encode())[2]),
                             ("login", 0))
            status, _, body = fetch(client, site, "/logout", data=f"csrf_token={token}".encode())
            self.assertEqual(stamp(body), ("signed-out", 0))
            self.assertEqual(site.version_at("auth:1", time.time())[0], 2)
            refused = [(a.path, a.status) for a in site.arrivals() if a.method == "POST" and a.status == 400]
            self.assertEqual(refused, [("/login", 400), ("/login", 400)])

    def test_changes_the_cart_through_a_form_and_a_link(self):
        with self.site() as site:
            client = opener()
            token = value(fetch(client, site, "/catalog/4")[2], "csrf_token")
            self.assertEqual(stamp(fetch(client, site, "/cart")[2]), ("cart:1", 0))
            status, headers, body = fetch(client, site, "/cart/add", data=f"csrf_token={token}&item=4".encode())
            self.assertEqual((status, stamp(body)), (200, ("cart:1", 1)))
            self.assertEqual(headers["Cache-Control"], "private")
            self.assertIn(b'href="/cart/remove?item=4"', body)
            self.assertEqual(stamp(fetch(client, site, "/cart/remove?item=4")[2]), ("cart:1", 2))
            # Removing what is not there changes nothing.
            self.assertEqual(stamp(fetch(client, site, "/cart/remove?item=4")[2]), ("cart:1", 2))
            self.assertEqual(fetch(client, site, "/cart/add", data=f"csrf_token={token}&item=99".encode())[0], 400)

    def test_signs_in_with_a_bearer_token_until_it_is_revoked(self):
        with self.site() as site:
            client = opener()
            token = value(fetch(client, site, "/login")[2], "csrf_token")
            fetch(client, site, "/login", data=f"csrf_token={token}&username=a&password=b".encode())
            issued = json.loads(fetch(client, site, "/api/token", data=b"", headers={"X-CSRF-Token": token})[2])
            bearer = {"Authorization": "Bearer " + issued["token"]}
            self.assertEqual(json.loads(fetch(opener(), site, "/api/orders", headers=bearer)[2]),
                             {"items": [], "wz-state": "api:1=0"})
            self.assertEqual(stamp(fetch(opener(), site, "/account", headers=bearer)[2]), ("auth:1", 1))
            fetch(client, site, "/account/tokens/revoke", data=f"csrf_token={token}".encode())
            status, headers, _ = fetch(opener(), site, "/api/orders", headers=bearer)
            self.assertEqual((status, headers["WWW-Authenticate"]), (401, 'Bearer realm="shop"'))
            self.assertEqual(site.version_at("api:1", time.time())[0], 1)
            self.assertEqual(stamp(fetch(opener(), site, "/account", headers=bearer)[2]), ("login", 0))
            # A test can give itself a token as well.
            own = {"Authorization": "Bearer " + site.extra["issue_token"]("api")}
            self.assertEqual(stamp(fetch(opener(), site, "/account", headers=own)[2]), ("auth:api", 0))
            self.assertEqual(fetch(opener(), site, "/api/token", data=b"", headers={"X-CSRF-Token": "x"})[0], 400)

    def test_takes_each_one_time_form_value_once(self):
        with self.site() as site:
            client = opener()
            board = fetch(client, site, "/board")[2]
            form = f"csrf_token={value(board, 'csrf_token')}&nonce={value(board, 'nonce')}&message=hi".encode()
            self.assertEqual(stamp(fetch(client, site, "/board", data=form)[2]), ("board", 1))
            self.assertEqual(fetch(client, site, "/board", data=form)[0], 400)
            self.assertNotEqual(value(fetch(client, site, "/board")[2], "nonce"), value(board, "nonce"))

    def test_keeps_the_cache_fields_of_flask_and_werkzeug(self):
        with self.site() as site:
            client = opener()
            fetch(client, site, "/")
            status, headers, _ = fetch(client, site, "/catalog?page=2")
            self.assertEqual(fetch(client, site, "/catalog?page=2", headers={"If-None-Match": headers["ETag"]})[0],
                             304)
            self.assertEqual(fetch(client, site, "/about")[1]["Cache-Control"], "public, max-age=300")
            status, headers, body = fetch(client, site, "/api/status")
            self.assertEqual((headers["Cache-Control"], stamp(body)), ("no-cache", ("status", 0)))
            self.assertEqual(fetch(client, site, "/catalog/9")[0], 404)
            self.assertEqual(stamp(fetch(client, site, "/deals")[2]), ("rotating", 0))


@unittest.skipUnless(HAS_DJANGO, "needs Django from tests/framework-requirements.txt")
class DjangoSiteTest(unittest.TestCase):

    def site(self):
        from fixture_wirezap_django import django_site
        return django_site(rotate=3600)

    def test_signs_in_and_out_with_django_auth(self):
        with self.site() as site:
            client = opener()
            status, headers, body = fetch(client, site, "/")
            self.assertEqual((status, stamp(body)), (200, ("auth:1", 0)))
            self.assertIn("sessionid=", headers["Set-Cookie"])
            # A signed-in page sends the visitor to the login view, which no one may cache.
            status, headers, login = fetch(client, site, "/shelf/")
            self.assertEqual(stamp(login), ("login", 0))
            self.assertIn("no-store", headers["Cache-Control"])
            token = value(login, "csrfmiddlewaretoken")
            self.assertEqual(fetch(client, site, "/accounts/login/", data=b"username=reader&password=x")[0], 403)
            username, password = site.extra["reader"]
            shelf = fetch(client, site, "/accounts/login/?next=/shelf/",
                          data=f"csrfmiddlewaretoken={token}&username={username}&password={password}".encode())[2]
            self.assertEqual(stamp(shelf), ("shelf:1", 1))
            self.assertIn(b"Signed in as reader", shelf)
            book = fetch(client, site, "/books/2/")[2]
            borrowed = fetch(client, site, "/books/2/borrow/",
                             data=f"csrfmiddlewaretoken={value(book, 'csrfmiddlewaretoken')}".encode())[2]
            self.assertEqual(stamp(borrowed), ("shelf:1", 2))
            self.assertIn(b"You borrowed book 2.", borrowed)
            self.assertEqual(stamp(fetch(client, site, "/shelf/renew/")[2]), ("shelf:1", 3))
            fetch(client, site, "/accounts/logout/",
                  data=f"csrfmiddlewaretoken={value(borrowed, 'csrfmiddlewaretoken')}".encode())
            # Signing out empties the session; the next visit is a new visitor.
            self.assertEqual(site.version_at("auth:1", time.time())[0], 2)
            self.assertEqual(site.version_at("shelf:1", time.time())[0], 4)
            self.assertEqual(stamp(fetch(client, site, "/")[2]), ("auth:2", 0))

    def test_signs_up_a_reader_and_starts_each_site_empty(self):
        for _ in range(2):
            with self.site() as site:
                client = opener()
                form = fetch(client, site, "/accounts/register/")[2]
                body = (f"csrfmiddlewaretoken={value(form, 'csrfmiddlewaretoken')}"
                        "&username=ZAP&password1=ZAP&password2=ZAP").encode()
                self.assertEqual(stamp(fetch(client, site, "/accounts/register/", data=body)[2]), ("shelf:1", 1))
                self.assertEqual(site.version_at("auth:1", time.time())[0], 1)

    def test_keeps_the_cache_fields_of_django_middleware(self):
        with self.site() as site:
            client = opener()
            fetch(client, site, "/")
            # CommonMiddleware adds the slash.
            self.assertEqual(stamp(fetch(client, site, "/books")[2]), ("catalogue", 0))
            status, headers, _ = fetch(client, site, "/books/?page=2")
            self.assertEqual(headers["Vary"], "Cookie")
            self.assertEqual(fetch(client, site, "/books/?page=2", headers={"If-None-Match": headers["ETag"]})[0],
                             304)
            self.assertEqual(fetch(client, site, "/about/")[1]["Cache-Control"], "public, max-age=300")
            self.assertEqual(fetch(client, site, "/books/9/")[0], 404)
            self.assertEqual(stamp(fetch(client, site, "/news/")[2]), ("rotating", 0))
            arrivals = [(a.path, a.status) for a in site.arrivals()]
            self.assertIn(("/books", 301), arrivals)

    def test_masks_its_csrf_token_so_a_signed_in_page_differs_each_time(self):
        with self.site() as site:
            client = opener()
            login = fetch(client, site, "/accounts/login/")[2]
            username, password = site.extra["reader"]
            fetch(client, site, "/accounts/login/", data=(
                f"csrfmiddlewaretoken={value(login, 'csrfmiddlewaretoken')}"
                f"&username={username}&password={password}").encode())
            first, second = (fetch(client, site, "/books/1/")[2] for _ in range(2))
            self.assertNotEqual(first, second)
            self.assertEqual(stamp(first), stamp(second))


@unittest.skipUnless(HAS_FLASK and HAS_DJANGO, "needs Flask and Django from tests/framework-requirements.txt")
class FrameworkBenchmarkTest(unittest.TestCase):

    def test_plans_a_zap_user_who_signs_in_through_django_and_skips_sign_out(self):
        import benchmark_wirezap_frameworks as benchmark
        with benchmark.open_site("django", 3600) as site:
            plan = benchmark.plan(site, "shared", "user", Path("/tmp/x.har"), True)
            context = plan["env"]["contexts"][0]
            self.assertEqual(context["authentication"]["method"], "form")
            body = context["authentication"]["parameters"]["loginRequestBody"]
            self.assertEqual(body, "csrfmiddlewaretoken=wirezap-csrf-placeholder&username={%username%}"
                                   "&password={%password%}")
            # ZAP replaces the placeholder wherever it appears, so it must appear only as the token's value.
            fields = dict(pair.split("=", 1) for pair in body.split("&"))
            self.assertEqual(body.count(fields["csrfmiddlewaretoken"]), 1)
            self.assertEqual(context["users"][0]["credentials"]["username"], "reader")
            self.assertTrue(re.fullmatch(context["excludePaths"][0], site.base + "/accounts/logout/"))
            self.assertFalse(re.fullmatch(context["excludePaths"][0], site.base + "/accounts/login/"))
            self.assertEqual([j["parameters"].get("user") for j in plan["jobs"][:-1]], ["reader", "reader"])
            self.assertEqual(benchmark.environment(site, "user"), {})
            forms = benchmark.plan(site, "spider", "forms", Path("/tmp/x.har"), True)
            self.assertNotIn("users", forms["env"]["contexts"][0])
            self.assertNotIn("user", forms["jobs"][0]["parameters"])

    def test_gives_zap_a_bearer_token_the_flask_site_accepts(self):
        import benchmark_wirezap_frameworks as benchmark
        with benchmark.open_site("flask", 3600) as site:
            env = benchmark.environment(site, "bearer")
            self.assertEqual(env["ZAP_AUTH_HEADER_SITE"], "127.0.0.1")
            account = fetch(opener(), site, "/account", headers={"Authorization": env["ZAP_AUTH_HEADER_VALUE"]})[2]
            self.assertEqual(stamp(account), ("auth:api", 0))

    def test_grades_a_stale_copy_of_a_signed_in_page_after_sign_out(self):
        import benchmark_wirezap_frameworks as benchmark
        with benchmark.open_site("flask", 3600) as site:
            client = opener()
            token = value(fetch(client, site, "/login")[2], "csrf_token")
            account = fetch(client, site, "/login", data=f"csrf_token={token}&username=a&password=b".encode())[2]
            asked = time.time()
            fetch(client, site, "/logout", data=f"csrf_token={token}".encode())
            time.sleep(0.4)
            entries = [entry(site, "/account", account, when=asked - 0.01),
                       entry(site, "/account", account, when=time.time(), age=1),
                       entry(site, "/static/site.css", b"body{}", when=time.time(), age=1)]
            graded = benchmark.grade(entries, site, site.arrivals(), site.routes)
            self.assertEqual((graded["reused_copies"], graded["stale_copies"], graded["other_copies"]), (1, 1, 1))
            self.assertEqual(graded["signed_in_pages"], 2)
            self.assertIn("deals", graded["missing"])

    def test_measures_each_sign_in_system_with_its_environment(self):
        import benchmark_wirezap_frameworks as benchmark
        launched = []

        def launch(plan, *args, config=(), env=None, **kwargs):
            launched.append((sorted(env), "users" in plan["env"]["contexts"][0]))
            Path(plan["jobs"][-1]["parameters"]["fileName"]).write_text(
                json.dumps({"log": {"version": "1.2", "entries": []}}))
            return "finished", 0

        with patch.object(benchmark, "launch_fixture_plan", launch):
            rows = [benchmark.measure(Path("/zap"), Path("/chrome"), framework, "spider", auth, "default", True, 3600)
                    for framework, auth in (("flask", "bearer"), ("django", "user"), ("flask", "forms"))]
        self.assertEqual(launched, [(["ZAP_AUTH_HEADER_SITE", "ZAP_AUTH_HEADER_VALUE"], False), ([], True),
                                    ([], False)])
        self.assertEqual({r["status"] for r in rows}, {"measured"})
        summary = benchmark.summarize(rows)
        self.assertEqual([(s["framework"], s["auth"]) for s in summary],
                         [("django", "user"), ("flask", "bearer"), ("flask", "forms")])


if __name__ == "__main__":
    unittest.main()
