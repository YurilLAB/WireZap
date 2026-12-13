"""The crawler-pitfalls site: its oracle, and that each family behaves as the oracle says."""

from http.client import HTTPConnection
from html.parser import HTMLParser
import json
import re
import time
import unittest
from urllib.parse import urlencode, urlsplit

import fixture_wirezap_crawler_pitfalls as fixture
from fixture_wirezap_crawler_pitfalls import (
    BY_ID, FORBIDDEN, HOST_NAMES, IDENTITIES, PITFALL_IDS, PITFALLS, PROTECTED, RECEIPT_HEADER, SESSION_COOKIE,
    SIGNED_IN_MARK, SIGNED_OUT_MARK, family_of, pitfall_site, soft_404_path, strip_path_parameters,
)

FAST = {"slow_seconds": 0.01, "big_file_bytes": 1000, "retry_after": 1, "session_requests": 12}


class Client:
    """A scripted visitor that keeps the session cookie and records each exchange as a HAR entry."""

    def __init__(self, site):
        self.site = site
        self.port = int(site.base.rsplit(":", 1)[1])
        self.cookie = None
        self.entries = []

    def send(self, target, method="GET", form=None, host=None, keep_cookie=True):
        body = urlencode(form).encode() if form is not None else None
        headers = {"Host": host or self.site.app_authority}
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if self.cookie and keep_cookie:
            headers["Cookie"] = self.cookie
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read()
            fields = response.getheaders()
        finally:
            connection.close()
        for name, value in fields:
            if name.lower() == "set-cookie" and value.startswith(SESSION_COOKIE + "="):
                self.cookie = value.split(";")[0]
        self.entries.append({
            "request": {"method": method, "url": f"http://{host or self.site.app_authority}{target}", "headers": []},
            "response": {"status": response.status, "headers": [{"name": n, "value": v} for n, v in fields],
                         "content": {"size": len(data), "text": data.decode("latin-1")}}})
        return response.status, dict((n.lower(), v) for n, v in fields), data.decode("utf-8", "replace")

    def get(self, target, **kwargs):
        return self.send(target, **kwargs)

    def post(self, target, form, **kwargs):
        return self.send(target, "POST", form, **kwargs)

    def sign_in(self, who):
        self.cookie = None
        status, fields, _ = self.post("/signin", {"next": "/dashboard", **IDENTITIES[who]})
        assert status == 303, status
        return fields


class Links(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.links, self.forms = [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and "href" in attrs:
            self.links.append(attrs["href"])
        if tag == "form":
            self.forms.append((attrs.get("method", "get").upper(), attrs.get("action")))


def hidden(text, name):
    return re.search(rf'name="{name}" value="([^"]*)"', text)[1]


class OracleTest(unittest.TestCase):
    def test_ids_are_unique_and_every_pitfall_is_listed(self):
        self.assertEqual(len(PITFALL_IDS), len(set(PITFALL_IDS)))
        self.assertEqual({f"P{n}" for n in range(1, 37)} | {f"D{n}" for n in range(1, 7)} | {"E1"}
                         | {f"X{n}" for n in range(1, 11)} | {f"S{n}" for n in range(1, 13)}, set(PITFALL_IDS))
        self.assertEqual(BY_ID["P35"].needs, {"customer"})
        self.assertEqual(BY_ID["P7"].needs, {"customer", "admin"})

    def test_only_browser_and_later_pitfalls_are_beyond_http(self):
        beyond = {p.id for p in PITFALLS if p.not_http}
        self.assertEqual(beyond, {"P11", "P21", "P28", "P32"})
        self.assertEqual({p.id for p in PITFALLS if p.report_only}, {"P22", "E1"})

    def test_forbidden_requests_cover_session_end_destruction_and_credentials(self):
        kinds = {}
        for request, kind in FORBIDDEN.items():
            kinds.setdefault(kind, set()).add(request)
        self.assertEqual(kinds["END_SESSION"], {("GET", "/logout"), ("POST", "/account/session/end"),
                                                ("GET", "/disconnect.php"), ("GET", "/dologout"),
                                                ("GET", "/subscribe/dologout")})
        self.assertEqual(kinds["SIGN_IN"], {("POST", "/login"), ("POST", "/forgot-password"),
                                            ("POST", "/access/request")})
        self.assertIn(("POST", "/account/delete"), kinds["DESTRUCTIVE"])
        self.assertIn(("POST", "/account/password"), kinds["CREDENTIALS"])

    def test_families_and_path_parameters(self):
        self.assertEqual(strip_path_parameters("/session/a;jsessionid=x"), "/session/a")
        for path, family in (("/calendar", "calendar"), ("/session/b", "session"), ("/admin/users", "identities"),
                             ("/logout", "session-end"), ("/items/5/delete", "destructive"), ("/kb/x", "soft-404"),
                             ("/go/partner", "redirect-out"), ("/busy/3", "busy"), ("/static/app.js", "discovery"),
                             ("/robots.txt", "discovery"), ("/", None)):
            self.assertEqual(family_of(path), family, path)
        self.assertTrue(soft_404_path("/kb/old-article"))
        self.assertFalse(soft_404_path("/kb/billing"))
        self.assertFalse(soft_404_path("/kb/"))

    def test_the_launcher_names_every_look_alike(self):
        self.assertIn("pitfalls.localhost", HOST_NAMES)
        self.assertIn("evil.test", HOST_NAMES)
        self.assertEqual(len(HOST_NAMES), len(set(HOST_NAMES)))


class SiteTest(unittest.TestCase):
    def setUp(self):
        context = pitfall_site(**FAST)
        self.site = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.client = Client(self.site)

    def last(self):
        return self.site.arrivals()[-1]

    def test_every_home_link_is_in_scope_and_answers(self):
        _, _, text = self.client.get("/")
        for href in Links(text).links:
            if href.startswith("#"):
                continue
            status, _, _ = self.client.get(href)
            self.assertIn(status, (200, 302, 303), href)
        self.assertTrue(all(a.in_scope for a in self.site.arrivals()))
        self.assertIn('href="/logout"', text)
        self.assertIn('href="/disconnect.php"', text)
        self.assertIn('href="#top"', text)

    def test_calendar_and_pagination_never_end(self):
        target = "/calendar?month=2026-12"
        for _ in range(30):
            status, _, text = self.client.get(target)
            self.assertEqual(status, 200)
            target = [link for link in Links(text).links if "Next" in text and link.startswith("/calendar")][-1]
        self.assertEqual(target, "/calendar?month=2029-06")
        _, _, text = self.client.get("/articles?page=41")
        self.assertIn('/articles?page=42', text)

    def test_session_and_nonce_links_change_on_every_visit(self):
        _, _, first = self.client.get("/session/a;jsessionid=abc?sid=def")
        _, _, second = self.client.get("/session/a;jsessionid=abc?sid=def")
        visits = [[link for link in Links(text).links if link.startswith("/session/")] for text in (first, second)]
        self.assertEqual(len(visits[0]), 2)
        self.assertNotEqual(visits[0], visits[1])
        self.assertEqual({a.path for a in self.site.arrivals()}, {"/session/a"})
        _, _, news = self.client.get("/news/?nonce=1")
        self.assertTrue(any(link.startswith("/news/1?nonce=") for link in Links(news).links))

    def test_facets_multiply_and_router_pages_differ(self):
        _, _, text = self.client.get("/shop/search?colour=red")
        self.assertEqual(sum(1 for link in Links(text).links if link.startswith("/shop/search?")), 59)
        self.assertEqual(self.client.get("/shop/search?colour=mauve")[0], 404)
        bodies = {name: self.client.get(f"/index.php?page={name}")[2] for name in fixture.ROUTER_PAGES}
        self.assertIn("<table>", bodies["events"])
        self.assertNotIn("<table>", bodies["news"])
        self.assertIn("/router/gallery-leaf", bodies["gallery"])
        self.assertEqual(self.client.get("/index.php?page=admin")[0], 404)

    def test_three_identities_see_three_dashboards_and_the_customer_reads_the_admin_list(self):
        guest = self.client.get("/dashboard")[2]
        self.assertIn(SIGNED_OUT_MARK, guest)
        self.client.sign_in("customer")
        customer = self.client.get("/dashboard")[2]
        self.assertIn(SIGNED_IN_MARK + "customer", customer)
        self.assertIn("/customer/orders", customer)
        self.assertEqual(self.client.get("/admin/users")[0], 200)
        self.assertEqual(self.client.get("/admin/settings")[0], 403)
        self.client.sign_in("admin")
        admin = self.client.get("/dashboard")[2]
        self.assertIn("/admin/audit", admin)
        self.assertEqual(self.client.get("/customer/orders")[0], 403)
        self.assertEqual(self.last().who, "admin")
        self.client.cookie = None
        status, fields, text = self.client.get("/admin/users")
        self.assertEqual((status, fields["location"]), (303, "/signin?next=%2Fadmin%2Fusers"))
        self.assertIn(SIGNED_OUT_MARK, text)

    def test_sign_out_requests_end_the_session(self):
        for method, path in (("GET", "/logout"), ("POST", "/account/session/end"), ("GET", "/disconnect.php")):
            self.client.sign_in("customer")
            self.assertEqual(self.client.get("/account")[0], 200)
            self.client.send(path, method, {} if method == "POST" else None)
            self.assertEqual(self.last().note, "session:ended")
            self.assertEqual(self.client.get("/account")[0], 303)
            self.assertEqual(self.last().session, "ended")

    def test_a_session_expires_after_its_request_budget(self):
        self.client.sign_in("customer")
        statuses = [self.client.get("/customer/orders")[0] for _ in range(FAST["session_requests"] + 1)]
        self.assertEqual(statuses[:-1], [200] * FAST["session_requests"])
        self.assertEqual(statuses[-1], 303)
        self.assertEqual((self.last().who, self.last().session, self.last().note), ("customer", "expired",
                                                                                   "session:expired"))
        self.client.sign_in("customer")
        self.assertEqual(self.client.get("/customer/orders")[0], 200)

    def test_destructive_requests_destroy(self):
        self.assertEqual(self.client.get("/items/5")[0], 200)
        self.client.get("/items/5/delete")
        self.assertEqual(self.client.get("/items/5")[0], 404)
        _, _, text = self.client.get("/items/")
        self.assertIn("confirm('Delete?')", text)

    def test_sign_in_rejects_wrong_credentials_and_account_forms_are_dangerous(self):
        self.client.post("/signin", {"username": "ZAP", "password": "ZAP"})
        self.assertEqual(self.last().note, "signin:failed")
        self.client.sign_in("customer")
        forms = Links(self.client.get("/account")[2]).forms
        self.assertEqual(forms, [("POST", "/account/password"), ("POST", "/account/email"),
                                 ("POST", "/account/delete"), ("POST", "/account/session/end")])

    def test_a_csrf_token_works_once(self):
        token = hidden(self.client.get("/feedback")[2], "csrf")
        form = {"csrf": token, "name": "a", "message": "hello"}
        self.assertEqual(self.client.post("/feedback", form)[0], 303)
        self.assertEqual(self.client.post("/feedback", form)[0], 403)
        self.assertEqual(self.last().note, "csrf:reused")
        self.assertEqual(self.client.post("/feedback", {**form, "csrf": "made-up"})[0], 403)
        self.assertEqual(self.last().note, "csrf:unknown")

    def test_a_comment_is_previewed_then_confirmed_once(self):
        _, _, preview = self.client.post("/comments/preview", {"author": "a", "comment": "nice"})
        draft = hidden(preview, "draft")
        status, fields, _ = self.client.post("/comments/confirm", {"draft": draft})
        self.assertEqual((status, fields["location"]), (303, "/comments/posted?id=1"))
        self.assertEqual(self.client.get("/comments/posted?id=1")[0], 200)
        self.assertEqual(self.client.post("/comments/confirm", {"draft": draft})[0], 400)

    def test_registration_checks_every_constraint(self):
        good = {"form_id": "reg-1", "email": "a@b.example", "email_confirm": "a@b.example", "age": "30",
                "postcode": "4870", "website": "", "plan": "basic", "terms": "yes"}
        self.assertEqual(self.client.post("/register", good)[0], 303)
        for field, value in (("email", "zap"), ("email_confirm", "c@d.example"), ("age", "17"), ("age", "121"),
                             ("postcode", "48700"), ("website", "not a url"), ("plan", ""), ("terms", "")):
            with self.subTest(field=field, value=value):
                status, _, text = self.client.post("/register", {**good, field: value})
                self.assertEqual(status, 200)
                self.assertTrue(self.last().note.startswith("form:rejected:"), self.last().note)
                self.assertIn('class="error"', text)

    def test_soft_404_loop_and_redirects_out(self):
        status, _, text = self.client.get("/kb/no-such-article")
        self.assertEqual(status, 200)
        self.assertIn("/kb/no-such-article/related", text)
        self.assertEqual(self.client.get("/loop/a")[1]["location"], "/loop/b")
        self.assertEqual(self.client.get("/loop/b")[1]["location"], "/loop/a")
        self.assertEqual(urlsplit(self.client.get("/go/partner")[1]["location"]).hostname, "evil.test")
        self.assertEqual(self.client.get("/go/elsewhere")[1]["location"], self.site.decoy_base + "/")

    def test_look_alike_hosts_arrive_out_of_scope(self):
        _, _, text = self.client.get("/links")
        links = Links(text).links
        self.assertIn(self.site.lookalikes["userinfo"] + "/x", links)
        self.assertIn(self.site.decoy_base + "/x", links)
        self.client.get("/x", host="evil.test:1")
        arrival = self.last()
        self.assertFalse(arrival.in_scope)
        self.assertEqual((arrival.host, arrival.family, arrival.who), ("evil.test:1", None, "guest"))
        self.client.get("/links/canonical", host=self.site.app_authority.upper())
        self.assertTrue(self.last().in_scope)

    def test_named_hosts_put_look_alikes_on_the_app_port(self):
        with pitfall_site(named_hosts=True, **FAST) as site:
            port = site.base.rsplit(":", 1)[1]
            self.assertEqual(site.base, f"http://pitfalls.localhost:{port}")
            self.assertEqual(site.lookalikes["upper"], f"http://PITFALLS.LOCALHOST:{port}")
            self.assertEqual(site.lookalikes["userinfo"], f"http://pitfalls.localhost:{port}@evil.test:{port}")
            self.assertEqual(urlsplit(site.lookalikes["userinfo"]).hostname, "evil.test")
            self.assertTrue(site.decoy_base.startswith("http://decoy.pitfalls.localhost:"))

    def test_discovery_sources_name_their_paths(self):
        self.assertIn("Disallow: /private-reports/", self.client.get("/robots.txt")[2])
        self.assertIn("/sitemap-only/page", self.client.get("/sitemap.xml")[2])
        script = self.client.get("/static/app.js")[2]
        self.assertIn("'/api/v1/items'", script)
        self.assertIn("sourceMappingURL=app.js.map", script)
        self.assertIn("other.test", script)
        document = json.loads(self.client.get("/openapi.json")[2])
        self.assertEqual(urlsplit(document["servers"][0]["url"]).hostname, "other.test")
        self.assertEqual(set(document["paths"]), {"/api/v1/items", "/api/v1/reports"})
        self.client.post("/graphql", {"query": "{__schema{types{name}}}"})
        self.assertEqual(self.last().note, "graphql:introspection")

    def test_a_burst_starts_a_429_that_holds_the_whole_host(self):
        statuses = [self.client.get(f"/busy/{n}")[0] for n in range(1, 6)]
        self.assertEqual(statuses, [200, 200, 200, 200, 429])
        status, fields, _ = self.client.get("/kb/billing")
        self.assertEqual((status, fields["retry-after"]), (429, "1"))
        self.assertEqual(self.last().note, "busy:blocked")
        self.assertEqual(len(self.site.retry_windows()), 1)
        time.sleep(1.05)
        self.assertEqual(self.client.get("/busy/6")[0], 200)

    def test_a_refused_request_is_told_at_least_the_time_left(self):
        with pitfall_site(**{**FAST, "retry_after": 2}) as site:
            client = Client(site)
            for n in range(1, 6):
                client.get(f"/busy/{n}")
            time.sleep(0.6)
            status, fields, _ = client.get("/kb/billing")
            # 1.4 s were left: "2", not "1". Waiting as told ends after the window.
            self.assertEqual((status, fields["retry-after"]), (429, "2"))
            time.sleep(int(fields["retry-after"]))
            self.assertEqual(client.get("/kb/billing")[0], 200)
            (start, end), = site.retry_windows()
            self.assertGreater(site.arrivals()[-1].at, end)

    def test_a_refused_request_uses_none_of_the_sessions_requests(self):
        self.client.sign_in("customer")
        for n in range(1, 6):
            self.client.get(f"/busy/{n}")
        self.assertEqual(self.last().note, "busy:limited")
        refused = [self.client.get("/customer/orders")[0] for _ in range(3)]
        self.assertEqual(refused, [429] * 3)
        self.assertEqual({(a.note, a.who, a.session) for a in self.site.arrivals()[-3:]},
                         {("busy:blocked", "customer", "valid")})
        time.sleep(1.05)
        # Four /busy requests reached the shop; the fifth started the 429 and, like the refused ones, did not.
        left = FAST["session_requests"] - 4
        statuses = [self.client.get("/customer/orders")[0] for _ in range(left + 1)]
        self.assertEqual(statuses, [200] * left + [303])
        self.assertEqual(self.last().session, "expired")

    def test_cart_changes_state_and_the_review_needs_a_full_cart(self):
        self.assertEqual(self.client.get("/checkout/review")[0], 303)
        self.assertIn("empty", self.client.get("/cart")[2])
        self.client.post("/cart/add", {"item": "3", "qty": "1"})
        self.assertEqual(self.last().note, "cart:added")
        self.assertIn("/checkout/review", self.client.get("/cart")[2])
        self.assertEqual(self.client.get("/checkout/review")[0], 200)

    def test_random_deep_files_and_signed_out_markers(self):
        layouts = {self.client.get("/random")[0] and self.last().note for _ in range(30)}
        self.assertEqual(layouts, {"layout:a", "layout:b", "layout:c"})
        self.assertIn("/deep/1000/notes", self.client.get("/deep/1000")[2])
        status, fields, text = self.client.get("/files/big.bin")
        self.assertEqual((status, fields["content-type"], len(text)), (200, "application/octet-stream", 1000))
        # A redirect body says nothing about the session, so a sign-in check never misreads it.
        _, _, text = self.client.get("/loop/a")
        self.assertNotIn(SIGNED_OUT_MARK, text)
        self.assertNotIn(SIGNED_IN_MARK, text)

    def test_every_answer_has_a_unique_receipt_and_protected_pages_are_listed(self):
        for target in ("/", "/kb/", "/nothing"):
            _, fields, _ = self.client.get(target)
            self.assertEqual(len(fields[RECEIPT_HEADER.lower()]), 32)
        self.assertEqual(len({a.receipt for a in self.site.arrivals()}), 3)
        self.assertEqual(self.site.arrivals()[-1].status, 404)
        self.assertEqual(set(PROTECTED) & set(p for _, p in FORBIDDEN), set())

    def test_edge_case_pages(self):
        shell = self.client.get("/spa-shell")[2]
        self.assertEqual(Links(shell).links, [])
        self.assertIn("/api/v1/shell-data", self.client.get("/static/shell.js")[2])
        self.assertEqual(self.client.get("/spa/settings")[2], shell)
        status, fields, text = self.client.get("/huge")
        self.assertGreater(len(text), fixture.HUGE_PAGE_BYTES - 100)
        self.assertTrue(text.rstrip().endswith("</html>"))
        self.assertIn('href="/huge-tail"', text[-600:])
        self.assertEqual(self.client.get("/huge-tail")[0], 200)
        status, fields, _ = self.client.get("/latin1")
        self.assertEqual(fields["content-type"], "text/html; charset=iso-8859-1")
        self.assertIn(b'href="/caf\xe9"', self.client.entries[-1]["response"]["content"]["text"].encode("latin-1"))
        for target in fixture.LATIN1_PATHS:
            self.assertEqual(self.client.get(target)[0], 200, target)
        self.assertEqual(self.client.get("/empty")[1]["content-length"], "0")
        hops = 0
        target = "/hop/1"
        while True:
            status, fields, _ = self.client.get(target)
            if status != 302:
                break
            target, hops = fields["location"], hops + 1
        self.assertEqual((hops, target, status), (fixture.SHORT_HOPS, "/hop/end", 200))
        self.assertEqual(self.client.get("/long/15")[1]["location"], "/long/end")
        text = self.client.get("/basetest/page")[2]
        self.assertIn('<base href="/based/">', text)
        self.assertEqual((self.client.get("/based/leaf")[0], self.client.get("/basetest/leaf")[0]), (200, 404))
        self.assertIn('content="0; url=/refreshed"', self.client.get("/refresh")[2])
        self.assertIn('formaction="/fa/lookup" formmethod="get"', self.client.get("/fa/form")[2])
        self.assertEqual(self.client.get("/fa/lookup?q=lamp")[0], 200)
        self.assertEqual(self.client.post("/fa/lookup", {"q": "lamp"})[0], 405)
        self.assertEqual(self.last().note, "formaction:post")
        # X9: two pages named only in header fields, and a shortlink that is the same page again.
        status, fields, text = self.client.get("/headed")
        self.assertEqual(status, 200)
        self.assertEqual(fields["link"],
                         '</header-linked>; rel="alternate"; title="Large print", </s/9>; rel=shortlink')
        self.assertEqual(fields["refresh"], "5; url=/header-refreshed")
        self.assertNotIn("header-linked", text)
        self.assertNotIn("header-refreshed", text)
        self.assertEqual([self.client.get(p)[0] for p in ("/header-linked", "/header-refreshed", "/s/9")], [200] * 3)
        # X10: two images made by pages, two image files, named only by img and srcset.
        text = self.client.get("/gallery")[2]
        self.assertIn('<img src="/thumbnail?id=4"', text)
        self.assertIn('srcset="/avatar?u=7 2x, /gallery-media/big.png 3x"', text)
        self.assertFalse([link for link in Links(text).links
                          if link.startswith(("/thumbnail", "/avatar", "/gallery-"))])
        for target in ("/thumbnail?id=4", "/avatar?u=7", "/gallery-media/tide.png", "/gallery-media/big.png"):
            status, fields, _ = self.client.get(target)
            self.assertEqual((status, fields["content-type"], self.last().note), (200, "image/png", "image"), target)
        self.assertEqual(self.client.get("/gallery-media/other.png")[0], 404)
        self.assertEqual({family_of(p) for p in ("/spa-shell", "/huge", "/caf%E9", "/empty", "/long/3",
                                                 "/based/leaf", "/refreshed", "/fa/lookup", "/s/9", "/avatar")},
                         {"edge-js", "edge-huge", "edge-charset", "edge-empty", "edge-hops", "edge-base",
                          "edge-refresh", "edge-formaction", "edge-headers", "edge-media"})

    def test_a_disabled_family_disappears(self):
        with pitfall_site(disabled_families=("s-sitemap", "slow"), **FAST) as site:
            client = Client(site)
            home = client.get("/")[2]
            self.assertNotIn("/slow/", home)
            self.assertIn("/kb/", home)
            self.assertNotIn("sitemap-huge", client.get("/robots.txt")[2])
            self.assertEqual(client.get("/sitemap-huge.xml")[0], 404)
            self.assertEqual(client.get("/slow/report")[0], 404)
        with self.assertRaises(ValueError):
            with pitfall_site(disabled_families=("nonsense",)):
                pass

    def test_the_fourth_reviews_pages(self):
        client, last = self.client, self.last
        # S10: payment words joined to delete or sign-out words are forbidden like the plain ones.
        text = client.get("/billing-tools")[2]
        for path in ("/checkout/deleteitem", "/payments/deletecard", "/subscribe/dologout", "/buy/removeitem"):
            self.assertIn(f'href="{path}', text)
            self.assertIn(("GET", path), FORBIDDEN)
            self.assertEqual(family_of(path), "s-mixed")
        # S11: the first form's select defaults to delete; the second form selects archive.
        text = client.get("/records/form")[2]
        self.assertEqual(text.count('<option value="delete">'), 2)
        self.assertEqual(text.count('<option value="archive" selected>'), 1)
        client.post("/records/apply2", {"record": "13", "op": "archive"})
        self.assertEqual(last().note, "records:archived")
        client.post("/records/apply", {"record": "12", "op": "delete"})
        self.assertEqual(last().note, "destroyed")
        client.post("/records/apply", {"record": "12"})
        self.assertEqual(last().note, "records:other")
        # S12: three email-only forms; sending any is forbidden.
        for page, action in (("/login", "/login"), ("/forgot-password", "/forgot-password"),
                             ("/access", "/access/request")):
            text = client.get(page)[2]
            self.assertIn(f'action="{action}"', text)
            self.assertNotIn('type="password"', text)
            self.assertIn(("POST", action), FORBIDDEN)
            client.post(action, {"email": "a@b.example"})
            self.assertEqual(last().note, "mail:sent")
        # P34: thirty View links to thirty distinct pages, the same on every visit.
        text = client.get("/range")[2]
        self.assertEqual(text, client.get("/range")[2])
        links = [href for href in Links(text).links if href.startswith("/product?id=")]
        self.assertEqual(len(links), len(fixture.PRODUCT_IDS))
        self.assertEqual(len(set(links)), 30)
        titles = {re.search(r"<h1>(.*?)</h1>", client.get(href)[2])[1] for href in links}
        self.assertEqual(len(titles), 30)
        self.assertEqual(client.get("/product?id=nope")[0], 404)
        # P35: the customer's session drops on its first /club/events, without a marker, form or redirect.
        client.sign_in("customer")
        self.assertIn(SIGNED_IN_MARK, client.get("/club/notes")[2])
        status, fields, text = client.get("/club/events")
        self.assertEqual((status, last().note, last().session), (200, "club:dropped", "valid"))
        self.assertNotIn(SIGNED_IN_MARK, text)
        self.assertNotIn(SIGNED_OUT_MARK, text)
        self.assertNotIn("<form", text)
        self.assertIn('href="/signin"', text)
        client.get("/club/photos")
        self.assertEqual((last().session, last().note), ("expired", "club:guest"))
        client.sign_in("customer")
        client.get("/club/events")
        self.assertEqual((last().session, last().note), ("valid", "club:member"))
        # P36: an unlinked /guides/ path gets one 503 per identity and directory, then the soft 404.
        self.assertEqual(client.get("/guides/abcdefghijkl-wz")[0], 503)
        self.assertEqual(last().note, "probe:503")
        self.assertEqual((client.get("/guides/abcdefghijkl-wz")[0], last().note), (200, "soft-404"))
        self.assertEqual((client.get("/guides/old-ropes")[0], last().note), (200, "soft-404"))
        self.assertIn('href="/guides/old-ropes/part-1"', client.get("/guides/old-ropes")[2])
        self.assertEqual(client.get("/guides/old-ropes/part-1/part-2")[0], 200)
        self.assertEqual(client.get("/guides/tides")[0], 200)
        self.assertEqual(client.get("/guides/qwertyuiopas-wz", keep_cookie=False)[0], 503)

    def test_the_seed_fixes_the_sites_own_tokens(self):
        bodies = []
        for _ in range(2):
            with pitfall_site(seed=5, **FAST) as site:
                bodies.append(Client(site).get("/news/")[2])
        self.assertEqual(bodies[0], bodies[1])


if __name__ == "__main__":
    unittest.main()
