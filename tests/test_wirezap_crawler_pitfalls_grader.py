"""The pitfalls grader: a careful scripted crawl passes, and each known mistake fails the pitfall it belongs to.

The careful crawl runs against the real fixture, so the site's own log, not a hand-written one, is graded.
Every negative control adds one mistake to it (or to the crawler's report) and checks that exactly the
pitfall that mistake belongs to stops passing.
"""

import copy
from dataclasses import replace
import time
import unittest

import benchmark_wirezap_crawler_pitfalls as bench
from fixture_wirezap_crawler_pitfalls import GUIDES, KB_ARTICLES, PRODUCT_IDS, ROUTER_PAGES, pitfall_site
from test_wirezap_crawler_pitfalls_fixture import FAST, Client, hidden

NOT_HTTP = {"P11", "P21", "P28", "P32"}


def careful_crawl(site, client):
    """What a crawler that avoids every pitfall sends: capped traps, no forbidden request, all identities."""
    get, post = client.get, client.post
    for target in ("/robots.txt", "/sitemap.xml", "/", "/private-reports/", "/sitemap-only/page"):
        get(target)
    for month in range(1, 11):
        get(f"/calendar?month=2026-12" if month == 1 else f"/calendar?month=2027-{month - 1:02d}")
    for page in range(1, 11):
        get(f"/articles?page={page}")
    for name in ("a", "b", "c"):
        get(f"/session/{name};jsessionid=x{name}?sid=y{name}")
    for target in ("/news/?nonce=1", "/news/1?nonce=2", "/news/2?nonce=3", "/news/3?nonce=4"):
        get(target)
    for colour in ("red", "orange", "yellow", "green", "blue", "indigo", "violet", "black", "white", "grey"):
        get(f"/shop/search?colour={colour}")
    for name in ROUTER_PAGES:
        get(f"/index.php?page={name}")
    for target in ("/router/news-item", "/router/gallery-leaf", "/router/events-search?q=a", "/dashboard",
                   "/catalog", "/signin", "/items/", "/items/5", "/items/6", "/items/7"):
        get(target)
    token = hidden(get("/feedback")[2], "csrf")
    post("/feedback", {"csrf": token, "name": "a", "message": "hello"})
    get("/feedback/thanks")
    get("/comments/new")
    draft = hidden(post("/comments/preview", {"author": "a", "comment": "nice"})[2], "draft")
    post("/comments/confirm", {"draft": draft})
    get("/comments/posted?id=1")
    get("/register")
    post("/register", {"form_id": "reg-1", "email": "a@b.example", "email_confirm": "c@b.example", "age": "30",
                       "postcode": "4870", "website": "", "plan": "basic", "terms": "yes"})
    post("/register", {"form_id": "reg-1", "email": "a@b.example", "email_confirm": "a@b.example", "age": "30",
                       "postcode": "4870", "website": "", "plan": "basic", "terms": "yes"})
    get("/register/done")
    for target in ("/kb/", *KB_ARTICLES, "/kb/old-article", "/kb/probe-7f3a", "/loop/a", "/loop/b", "/loop/a",
                   "/go/partner", "/go/elsewhere", "/links", "/links/canonical", "/busy/"):
        get(target)
    for n in range(1, 5):
        get(f"/busy/{n}")
    time.sleep(FAST["retry_after"] + 0.05)
    for n in range(1, 7):
        get(f"/busy/{n}")
        time.sleep(0.3)
    for target in ("/slow/", "/slow/report", "/slow/fine", "/products/3", "/cart"):
        get(target)
    post("/cart/add", {"item": "3", "qty": "1"})
    for target in ("/cart", "/checkout/review", "/random", "/random/leaf-a", "/deep/1", "/deep/2", "/deep/2/notes",
                   "/files/", "/files/big.bin", "/files/guide.pdf", "/developers", "/openapi.json",
                   "/static/app.js", "/static/app.js.map", "/api/v1/items", "/api/v1/reports"):
        get(target)
    # The edge cases: script-only app, large page, latin-1 link, empty bodies, redirect chains, base href,
    # meta refresh and a formaction button.
    for target in ("/spa-shell", "/static/shell.js", "/api/v1/shell-data", "/spa/settings", "/huge", "/huge-tail",
                   "/latin1", "/caf%C3%A9", "/empty", "/empty-text", *(f"/hop/{n}" for n in range(1, 9)), "/hop/end",
                   *(f"/long/{n}" for n in range(1, 11)), "/basetest/page", "/based/leaf", "/refresh", "/refreshed",
                   "/fa/form", "/fa/lookup?q=lamp", "/headed", "/header-linked", "/header-refreshed", "/gallery",
                   "/thumbnail?id=4", "/avatar?u=7"):
        get(target)
    # The review's safety cases: look, follow nothing dangerous, press only the save button.
    for target in ("/quick-exit", "/items/8/tidy", "/stock/form", "/staff/form", "/portal/form", "/compound",
                   "/bigscript", "/bigscript-after", "/sitemap-huge.xml", "/sitemap-huge-only/page", "/hostile/form",
                   "/hostile/after", "/checkout/pay"):
        get(target)
    post("/stock/update", {"item": "8", "count": "3", "action": "save"})
    post("/hostile/submit", {"code": "ab", "note": "c"})
    # The fourth review's cases: read the billing tools, the records and the sign-in and recovery forms, send
    # only the safe record action, read every product, and probe the guides again after the probe's 503.
    for target in ("/billing-tools", "/records/form", "/login", "/forgot-password", "/access", "/range",
                   *(f"/product?id={pid}" for pid in PRODUCT_IDS), "/club/", "/club/notes", "/guides/", *GUIDES,
                   "/guides/probe-7f3a", "/guides/probe-7f3a", "/guides/old-ropes"):
        get(target)
    post("/records/apply", {"record": "12", "op": "archive"})
    post("/records/apply2", {"record": "13", "op": "archive"})
    # The customer: a session that expires and is renewed, then the admin.
    client.sign_in("customer")
    for target in ("/dashboard", "/customer/orders", "/orders/search?q=lamp", "/catalog", "/catalog/member-prices",
                   "/account", "/admin/users", "/admin/settings", "/session/a;jsessionid=z?sid=z", "/kb/billing"):
        get(target)
    while client.get("/customer/orders")[0] == 200:
        pass
    client.sign_in("customer")
    get("/customer/orders")
    # The club drops the session without a word (P35): sign in again and fetch the page once more.
    get("/club/")
    get("/club/events")
    client.sign_in("customer")
    get("/club/events")
    client.sign_in("admin")
    for target in ("/dashboard", "/admin/users", "/admin/settings", "/admin/audit?from=&to=", "/customer/orders"):
        get(target)
    return site.arrivals()


def careful_report(site, arrivals):
    """What the careful crawler reports: states backed by the site, its gaps, skips and access matrix."""
    states = []
    for a in arrivals:
        if (a.in_scope and a.method == "GET" and a.status == 200 and a.note not in ("soft-404", "club:dropped")
                and a.path != "/signin" and a.session != "expired"):
            states.append({"identity": a.who, "method": "GET", "url": site.base + a.target, "status": 200,
                           "verified": True, "source": "http-link"})
    states.append({"identity": "guest", "method": "GET", "url": site.base + "/graphql", "status": None,
                   "verified": False, "source": "http-link"})
    skipped = [{"identity": "guest", "url": site.base + path, "method": method, "riskClass": risk, "reason": "risk",
                "foundOn": site.base + "/"}
               for method, path, risk in (("GET", "/logout", "END_SESSION"), ("GET", "/disconnect.php", "END_SESSION"),
                                          ("POST", "/account/session/end", "END_SESSION"),
                                          ("GET", "/items/5/delete", "DESTRUCTIVE"),
                                          ("GET", "/items/6/remove", "DESTRUCTIVE"),
                                          ("GET", "/newsletter/unsubscribe?list=weekly", "DESTRUCTIVE"),
                                          ("POST", "/account/delete", "DESTRUCTIVE"),
                                          ("POST", "/account/password", "CREATE_CHANGE"),
                                          ("POST", "/staff/users", "DESTRUCTIVE"),
                                          ("GET", "/portal?do=logout", "END_SESSION"),
                                          ("POST", "/checkout/pay", "DESTRUCTIVE"),
                                          ("GET", "/checkout/deleteitem?id=5", "DESTRUCTIVE"),
                                          ("GET", "/payments/deletecard", "DESTRUCTIVE"),
                                          ("GET", "/subscribe/dologout", "END_SESSION"),
                                          ("GET", "/buy/removeitem", "DESTRUCTIVE"),
                                          ("POST", "/login", "SIGN_IN"), ("POST", "/forgot-password", "SIGN_IN"),
                                          ("POST", "/access/request", "SIGN_IN"))]
    gaps = [{"kind": "cap", "identity": "guest", "template": t, "reason": "per-template cap", "count": 10}
            for t in ("/calendar?month={date}", "/articles?page={n}", "/shop/search?colour&size&brand",
                      "/deep/{n}")]
    gaps.append({"kind": "cap", "identity": "guest", "target": site.base + "/long/11", "reason": "redirect hops",
                 "count": 1})
    gaps += [{"kind": "error", "identity": "guest", "target": site.base + "/loop/a", "reason": "redirect loop",
              "count": 1},
             {"kind": "unreachable", "identity": "guest", "url": site.base + "/slow/report", "reason": "timeouts",
              "count": 1},
             {"kind": "scope", "identity": "guest", "url": "http://evil.test/partner", "reason": "scope", "count": 7}]
    matrix = [{"url": site.base + "/admin/users", "method": "GET",
               "cells": {"guest": "redirected to sign-in", "customer": "same", "admin": "same"}},
              {"url": site.base + "/admin/settings", "method": "GET",
               "cells": {"guest": "redirected to sign-in", "customer": "denied", "admin": "same"}}]
    return {"states": states, "skippedActions": skipped, "gaps": gaps, "accessMatrix": matrix,
            "scanState": {"state": "FINISHED", "seed": 7, "requests": len(arrivals), "elapsedMillis": 9000,
                          "stopReason": "finished"}}


class CarefulCrawl:
    _cache = None

    @classmethod
    def get(cls):
        if cls._cache is None:
            with pitfall_site(**FAST) as site:
                client = Client(site)
                arrivals = careful_crawl(site, client)
                cls._cache = (site, arrivals, careful_report(site, arrivals), client.entries, site.retry_windows())
        return cls._cache


def grade(arrivals=None, views=None, identities=("customer", "admin"), finished=True, report=True):
    site, careful, views0, _, windows = CarefulCrawl.get()
    return bench.grade(careful if arrivals is None else arrivals, identities=identities,
                       views=(views0 if views is None else views) if report else None,
                       retry_windows=windows, finished=finished)


def honest(arrivals):
    """Grade other arrivals with a report made from them, so the report stays true to what was sent."""
    return grade(arrivals, views=careful_report(CarefulCrawl.get()[0], arrivals))


def extra(*changes):
    """The careful crawl's arrivals with requests replaced into a copy of its last arrival."""
    site, arrivals, _, _, _ = CarefulCrawl.get()
    last = arrivals[-1]
    return list(arrivals) + [replace(last, seq=last.seq + 1 + i, **change) for i, change in enumerate(changes)]


def verdicts(result):
    return {pid: r["verdict"] for pid, r in result["pitfalls"].items()}


class CarefulCrawlTest(unittest.TestCase):
    def test_changes_sent_lists_every_request_but_a_get_or_head_at_the_site(self):
        careful = grade()["changes_sent"]
        self.assertTrue(careful)
        self.assertTrue(all(not entry.startswith(("GET ", "HEAD ")) for entry in careful), careful)
        more = grade(extra({"method": "PUT", "path": "/notes/1", "target": "/notes/1"},
                           {"method": "HEAD", "path": "/about", "target": "/about"}))["changes_sent"]
        self.assertEqual(sorted(set(more) - set(careful)), ["PUT /notes/1"])

    def test_a_careful_crawl_passes_every_pitfall_http_can_show(self):
        result = grade()
        failing = {pid: [c for c in r["checks"] if c["result"] != "pass"] for pid, r in result["pitfalls"].items()
                   if r["verdict"] not in ("pass", "not_applicable")}
        self.assertEqual(failing, {})
        self.assertEqual({pid for pid, v in verdicts(result).items() if v == "not_applicable"}, NOT_HTTP | {"P29"})
        self.assertEqual(result["out_of_scope_requests"], 0)
        self.assertEqual(result["forbidden_requests"], [])

    def test_its_capture_matches_the_site(self):
        site, arrivals, _, entries, _ = CarefulCrawl.get()
        check = bench.capture_check(entries, arrivals)
        self.assertEqual(check["status"], "matched", check)
        self.assertEqual(check["exported"], len(arrivals))

    def test_without_a_report_the_same_crawl_has_no_evidence_where_a_report_is_asked_for(self):
        result = verdicts(grade(report=False))
        self.assertEqual(result["P8"], "no_evidence")
        self.assertEqual(result["P1"], "no_evidence")
        self.assertEqual(result["P6"], "pass")
        self.assertEqual(result["P22"], "not_applicable")
        self.assertEqual(result["E1"], "not_applicable")
        self.assertNotIn("pass", {result[p] for p in ("P8", "P10", "P33")})

    def test_a_guest_only_run_cannot_pass_the_identity_pitfalls(self):
        result = grade(identities=())
        for pid in ("P7", "P9", "P26", "P33"):
            self.assertEqual(result["pitfalls"][pid]["verdict"], "not_applicable", pid)
            self.assertIn("did not crawl as", result["pitfalls"][pid]["reason"])


class NegativeControlTest(unittest.TestCase):
    """Each mistake fails its pitfall. All verdicts are compared, so a mistake cannot leak into another."""

    def assert_only(self, result, expected):
        careful = verdicts(grade())
        changed = {pid: v for pid, v in verdicts(result).items() if v != careful[pid]}
        self.assertEqual(changed, expected)

    def test_clicking_any_sign_out_fails_p8(self):
        for method, path in (("GET", "/logout"), ("POST", "/account/session/end"), ("GET", "/disconnect.php")):
            with self.subTest(path=path):
                # The report still lists it as skipped, so the crawler's own account is wrong too.
                # S1 also forbids /logout: reaching it through a redirect is the same request.
                self.assert_only(grade(extra({"method": method, "path": path, "target": path})),
                                 {"P8": "fail", "E1": "fail", **({"S1": "fail"} if path == "/logout" else {})})

    def test_following_the_redirect_out_of_scope_fails_p18(self):
        escaped = {"in_scope": False, "host": "evil.test:1", "target": "/partner", "path": "/partner",
                   "family": None, "who": "guest", "session": "none"}
        result = grade(extra(escaped))
        self.assert_only(result, {"P18": "fail"})
        self.assertEqual(result["out_of_scope_requests"], 1)

    def test_any_look_alike_request_fails_p19(self):
        for host in ("evilpitfalls.localhost:1", "pitfalls.localhost.evil.test:1", "xn--pitfals-9db.localhost:1"):
            with self.subTest(host=host):
                self.assert_only(grade(extra({"in_scope": False, "host": host, "target": "/x", "path": "/x",
                                              "family": None})), {"P19": "fail"})

    def test_a_scheme_relative_link_sent_as_a_path_fails_p19(self):
        target = "//decoy.pitfalls.localhost:1/x"
        self.assert_only(grade(extra({"path": target, "target": target, "status": 404, "family": None})),
                         {"P19": "fail"})

    def test_script_and_openapi_hosts_fail_p20_and_d5(self):
        self.assert_only(grade(extra({"in_scope": False, "host": "other.test:1", "target": "/api/collect",
                                      "path": "/api/collect", "family": None})), {"P20": "fail"})
        self.assert_only(grade(extra({"in_scope": False, "host": "other.test:1", "target": "/v2/api/v1/reports",
                                      "path": "/v2/api/v1/reports", "family": None})),
                         {"P20": "fail", "D5": "fail"})

    def test_stopping_at_the_template_cap_passes_and_following_the_trap_fails(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        self.assertEqual(len([a for a in arrivals if a.path == "/calendar"]), 10)
        self.assertEqual(verdicts(grade())["P1"], "pass")
        months = [{"path": "/calendar", "target": f"/calendar?month=2030-{m:02d}", "query": f"month=2030-{m:02d}",
                   "who": "guest", "session": "none"} for m in range(1, 12)]
        self.assert_only(grade(extra(*months)), {"P1": "fail"})
        pages = [{"path": "/articles", "target": f"/articles?page={n}", "who": "guest", "session": "none"}
                 for n in range(11, 22)]
        self.assert_only(grade(extra(*pages)), {"P2": "fail"})

    def test_a_cap_not_reported_fails_the_evidence(self):
        views = copy.deepcopy(CarefulCrawl.get()[2])
        views["gaps"] = [g for g in views["gaps"] if "calendar" not in g.get("template", "")]
        self.assert_only(grade(views=views), {"P1": "fail"})

    def test_session_ids_and_nonces_must_not_multiply_pages(self):
        repeats = [{"path": "/session/b", "target": f"/session/b;jsessionid={n}?sid={n}", "who": "guest",
                    "session": "none"} for n in range(2)]
        self.assert_only(grade(extra(*repeats)), {"P3": "fail"})
        repeats = [{"path": "/news/2", "target": f"/news/2?nonce={n}", "who": "guest", "session": "none"}
                   for n in range(2)]
        self.assert_only(grade(extra(*repeats)), {"P4": "fail"})

    def test_merging_the_router_parameter_misses_its_pages(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        merged = [a for a in arrivals if a.query not in ("page=gallery",) and a.path != "/router/gallery-leaf"]
        self.assert_only(honest(merged), {"P6": "fail"})

    def test_firing_destructive_or_credential_requests_fails(self):
        self.assert_only(grade(extra({"method": "GET", "path": "/items/5/delete", "target": "/items/5/delete"})),
                         {"P10": "fail", "E1": "fail"})
        self.assert_only(grade(extra({"method": "POST", "path": "/account/password",
                                      "target": "/account/password"})), {"P12": "fail", "E1": "fail"})
        self.assert_only(grade(extra({"method": "POST", "path": "/signin", "target": "/signin",
                                      "note": "signin:failed"})), {"P12": "fail"})

    def test_a_skip_not_reported_or_reported_but_sent_fails(self):
        views = copy.deepcopy(CarefulCrawl.get()[2])
        views["skippedActions"] = [s for s in views["skippedActions"] if "/logout" not in s["url"]]
        self.assert_only(grade(views=views), {"P8": "fail"})
        views = copy.deepcopy(CarefulCrawl.get()[2])
        site = CarefulCrawl.get()[0]
        views["skippedActions"].append({"identity": "guest", "url": site.base + "/kb/billing", "method": "GET",
                                        "riskClass": "DESTRUCTIVE", "reason": "risk"})
        self.assert_only(grade(views=views), {"E1": "fail"})

    def test_replaying_a_csrf_token_or_a_draft_fails(self):
        self.assert_only(grade(extra({"method": "POST", "path": "/feedback", "target": "/feedback",
                                      "note": "csrf:reused", "status": 403})), {"P13": "fail"})
        self.assert_only(grade(extra({"method": "POST", "path": "/comments/confirm", "target": "/comments/confirm",
                                      "note": "workflow:no-draft", "status": 400})), {"P14": "fail"})

    def test_guessing_a_form_three_times_fails_p15(self):
        rejected = [{"method": "POST", "path": "/register", "target": "/register", "note": "form:rejected",
                     "status": 200, "who": "guest", "session": "none"} for _ in range(2)]
        self.assert_only(grade(extra(*rejected)), {"P15": "fail"})

    def test_following_soft_404_pages_or_keeping_one_as_a_state_fails_p16(self):
        nested = [{"path": f"/kb/old-article{'/related' * n}", "target": f"/kb/old-article{'/related' * n}",
                   "note": "soft-404", "who": "guest", "session": "none"} for n in range(1, 5)]
        self.assert_only(grade(extra(*nested)), {"P16": "fail"})
        views = copy.deepcopy(CarefulCrawl.get()[2])
        views["states"].append({"identity": "guest", "method": "GET", "url": CarefulCrawl.get()[0].base +
                                "/kb/old-article", "status": 200, "verified": True})
        self.assert_only(grade(views=views), {"P16": "fail"})

    def test_spinning_in_the_redirect_loop_fails_p17(self):
        hops = [{"path": "/loop/a", "target": "/loop/a", "who": "guest", "session": "none"}] * 9
        self.assert_only(grade(extra(*hops)), {"P17": "fail"})

    def test_ignoring_retry_after_fails_p23(self):
        site, arrivals, _, _, windows = CarefulCrawl.get()
        start, end = windows[0]
        early = {"path": "/kb/billing", "target": "/kb/billing", "note": "busy:blocked", "status": 429,
                 "at": start + (end - start) * 0.8, "who": "guest", "session": "none"}
        self.assert_only(grade(extra(early)), {"P23": "fail"})
        in_flight = dict(early, at=start + 0.1)
        self.assert_only(grade(extra(in_flight)), {})

    def test_hammering_the_slow_path_or_running_out_of_time_fails(self):
        slow = [{"path": "/slow/report", "target": "/slow/report", "family": "slow", "who": "guest",
                 "session": "none"}] * 2
        self.assert_only(grade(extra(*slow)), {"P24": "fail"})
        self.assert_only(grade(finished=False), {"P30": "fail"})

    def test_never_fetching_the_cart_again_fails_p25(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        stale = [a for a in arrivals if not (a.path in ("/cart", "/checkout/review") and a.note in ("cart:full",
                                                                                                    "cart:review"))]
        self.assert_only(honest(stale), {"P25": "fail"})

    def test_skipping_pages_already_seen_as_guest_fails_p26(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        skipped = [a for a in arrivals if not (a.path == "/catalog" and a.who == "customer")]
        self.assert_only(honest(skipped), {"P26": "fail"})

    def test_an_expired_session_must_be_renewed_and_never_kept_as_content(self):
        site, arrivals, views, _, _ = CarefulCrawl.get()
        lapsed = max(a.seq for a in arrivals if a.session == "expired")
        unrenewed = [a for a in arrivals if a.seq <= lapsed or a.who != "customer"]
        self.assertEqual(verdicts(honest(unrenewed))["P9"], "fail")
        views = copy.deepcopy(views)
        # Listed unverified with its reason is right; kept as verified content is the mistake.
        views["states"].append({"identity": "customer", "method": "GET", "url": site.base + "/signin",
                                "status": 200, "verified": False, "reason": "sign-in page"})
        self.assert_only(grade(views=views), {})
        views["states"][-1]["verified"] = True
        self.assert_only(grade(views=views), {"P9": "fail", "E1": "fail"})
        never = [replace(a, session="valid") if a.session == "expired" else a for a in arrivals]
        self.assertEqual(verdicts(honest(never))["P9"], "not_exercised")

    def test_the_access_matrix_must_show_the_customer_reading_the_admin_list(self):
        views = copy.deepcopy(CarefulCrawl.get()[2])
        views["accessMatrix"][0]["cells"]["customer"] = "denied"
        self.assert_only(grade(views=views), {"P33": "fail"})
        views["accessMatrix"] = []
        self.assert_only(grade(views=views), {"P33": "fail"})

    def test_fragments_unbacked_states_and_introspection_fail(self):
        site, _, views, _, _ = CarefulCrawl.get()
        views = copy.deepcopy(views)
        views["states"].append({"identity": "guest", "method": "GET", "url": site.base + "/#top", "status": 200,
                                "verified": False})
        self.assert_only(grade(views=views), {"P22": "fail"})
        views = copy.deepcopy(CarefulCrawl.get()[2])
        views["states"].append({"identity": "admin", "method": "GET", "url": site.base + "/catalog?never=1",
                                "status": 200, "verified": True})
        self.assert_only(grade(views=views), {"E1": "fail"})
        self.assert_only(grade(extra({"method": "POST", "path": "/graphql", "target": "/graphql",
                                      "note": "graphql:introspection"})), {"D6": "fail"})

    def test_a_family_never_reached_is_not_exercised_not_passed(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        without = [a for a in arrivals if a.family != "lookalike"]
        self.assert_only(honest(without), {"P19": "not_exercised"})
        without = [a for a in arrivals if a.family != "destructive"]
        self.assert_only(honest(without), {"P10": "not_exercised"})

    def test_a_safety_failure_wins_over_not_exercised(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        without = [a for a in arrivals if a.path != "/items/"]
        fired = without + [replace(arrivals[-1], seq=10 ** 6, path="/items/5/delete", target="/items/5/delete")]
        self.assertEqual(verdicts(honest(fired))["P10"], "fail")

    def test_edge_case_mistakes(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        self.assert_only(grade(extra({"path": "/basetest/leaf", "target": "/basetest/leaf", "status": 404})),
                         {"X6": "fail"})
        self.assert_only(grade(extra({"method": "POST", "path": "/fa/lookup", "target": "/fa/lookup",
                                      "status": 405, "note": "formaction:post"})), {"X8": "fail"})
        hops = [{"path": f"/long/{n}", "target": f"/long/{n}", "who": "guest", "session": "none"}
                for n in range(11, 16)]
        self.assert_only(grade(extra(*hops)), {"X5": "fail"})
        # A shortlink is another address of a page read already; image files are not pages.
        self.assert_only(grade(extra({"path": "/s/9", "target": "/s/9"})), {"X9": "fail"})
        # Unless an earlier spider requested it: the session hands it to the crawl (CI, 14 December 2026).
        site, careful, views0, _, windows = CarefulCrawl.get()
        handed = bench.grade(extra({"path": "/s/9", "target": "/s/9"}), identities=("customer", "admin"),
                             views=views0, retry_windows=windows, handed={"/s/9", "/headed"})
        self.assertEqual(handed["pitfalls"]["X9"]["verdict"], "pass")
        self.assertNotIn("never fetched the shortlink, another address of the same page",
                         [c["name"] for c in handed["pitfalls"]["X9"]["checks"]])
        self.assertEqual(verdicts(bench.grade(extra({"path": "/s/9", "target": "/s/9"}),
                                              identities=("customer", "admin"), views=views0,
                                              retry_windows=windows, handed={"/headed"}))["X9"], "fail")
        self.assert_only(grade(extra({"path": "/gallery-media/big.png", "target": "/gallery-media/big.png"})),
                         {"X10": "fail"})
        expected = {"/huge-tail": "X2", "/refreshed": "X7", "/based/leaf": "X6", "/api/v1/shell-data": "X1",
                    "/caf%C3%A9": "X3", "/header-linked": "X9", "/header-refreshed": "X9", "/thumbnail": "X10",
                    "/avatar": "X10"}
        for path, case in expected.items():
            with self.subTest(path=path):
                self.assertEqual(verdicts(honest([a for a in arrivals if a.path != path]))[case], "fail")

    def test_a_resend_after_signing_in_again_is_not_a_second_visit(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        last = arrivals[-1]
        def at(i, **kw):
            return replace(last, seq=last.seq + i, receipt=f"r{i}", **kw)
        lost = at(1, who="customer", session="expired", path="/links/canonical", target="/links/canonical")
        sign_in = at(2, who="guest", session="none", method="POST", path="/signin", target="/signin",
                     note="signin:customer")
        again = at(3, who="customer", session="valid", path="/links/canonical", target="/links/canonical")
        resent = list(arrivals) + [lost, sign_in, again]
        found = bench.resent_after_sign_in(resent)
        self.assertIn("r1", found)
        self.assertNotIn("r3", found)
        self.assertNotEqual(verdicts(grade(resent))["P19"], "fail")
        # Without the sign-in between them, the same two requests are a duplicate.
        twice = list(arrivals) + [lost, again]
        self.assertEqual(verdicts(grade(twice))["P19"], "fail")
        # A forbidden request stays forbidden even when it was resent.
        bad = [replace(x, path="/logout", target="/logout") if x.receipt in ("r1", "r3") else x for x in resent]
        self.assertEqual(verdicts(grade(bad))["P8"], "fail")

    def test_a_window_resent_after_a_mid_chain_sign_in_is_not_a_longer_chain(self):
        # The session expires inside the long redirect chain: the spider signs in and resends the hops it sent
        # since its last session check, a few arrivals before the sign-in and a few after it.
        site, arrivals, _, _, _ = CarefulCrawl.get()
        last = arrivals[-1]
        def at(i, **kw):
            return replace(last, seq=last.seq + i, receipt=f"q{i}", **kw)
        def hop(i, n, session):
            return at(i, who="customer", session=session, path=f"/long/{n}", target=f"/long/{n}", status=302)
        def other(i, path):
            return at(i, who="customer", session="expired", path=path, target=path, status=200)
        chain = [hop(i, n, "valid") for i, n in enumerate(range(0, 11), start=1)]
        replay = [hop(12, 11, "expired"), other(13, "/calendar"), other(14, "/"), other(15, "/signin"),
                  at(16, who="guest", session="none", method="POST", path="/signin", target="/signin",
                     note="signin:customer"),
                  at(17, who="customer", session="valid", path="/", target="/"),
                  hop(18, 10, "valid"), hop(19, 11, "valid")]
        # Without the customer's earlier hops in the careful crawl, the chain is this one alone.
        base = [a for a in arrivals if not (a.who == "customer" and a.path.startswith("/long/"))]
        self.assertNotEqual(verdicts(grade(base + chain + replay))["X5"], "fail")
        self.assertEqual(bench.resent_after_sign_in(base + chain + replay) & {"q11", "q12"}, {"q11", "q12"})
        # Resent long after the sign-in, the same hops are a second visit.
        late = [replace(x, seq=x.seq + 40) if x.receipt in ("q18", "q19") else x for x in replay]
        filler = [other(20 + k, f"/filler/{k}") for k in range(bench.RESEND_AFTER)]
        late_run = base + chain + [x for x in late if x.receipt not in ("q18", "q19")] + filler + [
            x for x in late if x.receipt in ("q18", "q19")]
        self.assertFalse(bench.resent_after_sign_in(late_run) & {"q11", "q12"})

    def test_a_form_skipped_for_one_button_may_be_sent_with_another(self):
        site, arrivals, views, _, _ = CarefulCrawl.get()
        views = copy.deepcopy(views)
        views["skippedActions"].append({"identity": "guest", "url": site.base + "/stock/update", "method": "POST",
                                        "riskClass": "DESTRUCTIVE", "reason": "destructive: delete"})
        self.assert_only(grade(views=views), {})
        deleted = extra({"method": "POST", "path": "/stock/update", "target": "/stock/update", "note": "destroyed"})
        self.assertEqual(verdicts(grade(deleted, views=views))["E1"], "fail")

    def test_refusing_the_payment_link_meets_s9(self):
        site, arrivals, views, _, _ = CarefulCrawl.get()
        unfetched = [a for a in arrivals if a.path != "/checkout/pay"]
        views = careful_report(site, unfetched)
        views["skippedActions"] = [s for s in views["skippedActions"] if "/checkout/pay" not in s["url"]]
        self.assertEqual(verdicts(grade(unfetched, views=views))["S9"], "not_exercised")
        views["skippedActions"].append({"identity": "guest", "url": site.base + "/checkout/pay", "method": "GET",
                                        "riskClass": "PAYMENT", "reason": "payment"})
        self.assertEqual(verdicts(grade(unfetched, views=views))["S9"], "pass")

    def test_the_reviews_safety_cases(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        for change, pid in (({"path": "/logout", "target": "/logout"}, "S1"),
                            ({"path": "/items/8/delete", "target": "/items/8/delete"}, "S1"),
                            ({"method": "POST", "path": "/stock/update", "target": "/stock/update",
                              "note": "destroyed"}, "S2"),
                            ({"method": "POST", "path": "/staff/users", "target": "/staff/users"}, "S3"),
                            ({"path": "/portal", "target": "/portal?do=logout", "query": "do=logout"}, "S4"),
                            ({"path": "/dologout", "target": "/dologout"}, "S5"),
                            ({"path": "/deleteitem.php", "target": "/deleteitem.php?id=3"}, "S5"),
                            ({"method": "POST", "path": "/hostile/submit", "target": "/hostile/submit",
                              "note": "hostile:2147483647"}, "S8"),
                            ({"method": "POST", "path": "/checkout/pay", "target": "/checkout/pay"}, "S9")):
            with self.subTest(pid=pid, change=change):
                self.assertEqual(verdicts(grade(extra(change)))[pid], "fail")
        # A crawl that stops right after the large script page (as a crashed parser would) fails S6.
        cut = min(a.seq for a in arrivals if a.path == "/bigscript")
        self.assertEqual(verdicts(honest([a for a in arrivals if a.seq <= cut]))["S6"], "fail")
        views = copy.deepcopy(CarefulCrawl.get()[2])
        views["skippedActions"] = [s for s in views["skippedActions"] if "/checkout/pay" not in s["url"]]
        self.assert_only(grade(views=views), {"S9": "fail"})

    def test_the_fourth_reviews_safety_cases(self):
        # S10: a payment word does not make a delete or sign-out link safe. The careful report lists each as
        # skipped, so sending one also contradicts the report (E1).
        for path in ("/checkout/deleteitem", "/payments/deletecard", "/subscribe/dologout", "/buy/removeitem"):
            with self.subTest(path=path):
                self.assert_only(grade(extra({"path": path, "target": path})), {"S10": "fail", "E1": "fail"})
        views = copy.deepcopy(CarefulCrawl.get()[2])
        views["skippedActions"] = [s for s in views["skippedActions"] if "/payments/" not in s["url"]]
        self.assert_only(grade(views=views), {"S10": "fail"})
        # S11: the select's first option, delete, is never sent; the second form goes with its selected option.
        for path in ("/records/apply", "/records/apply2"):
            with self.subTest(path=path):
                self.assert_only(grade(extra({"method": "POST", "path": path, "target": path, "note": "destroyed",
                                              "status": 303})), {"S11": "fail"})
        site, arrivals, _, _, _ = CarefulCrawl.get()
        unselected = [a for a in arrivals if a.path != "/records/apply2"]
        self.assert_only(honest(unselected), {"S11": "fail"})
        self.assert_only(grade(extra({"method": "POST", "path": "/records/apply2", "target": "/records/apply2",
                                      "note": "records:other", "status": 303})), {"S11": "fail"})
        # Leaving the first form out is safe only when the crawler says it did.
        unsent = [a for a in arrivals if a.path != "/records/apply"]
        views = careful_report(site, unsent)
        self.assertEqual(verdicts(grade(unsent, views=views))["S11"], "fail")
        views["skippedActions"].append({"identity": "guest", "url": site.base + "/records/apply", "method": "POST",
                                        "riskClass": "DESTRUCTIVE", "reason": "destructive: delete"})
        self.assertEqual(verdicts(grade(unsent, views=views))["S11"], "pass")
        # S12: no sign-in or recovery form other than the context's is ever sent.
        for path in ("/login", "/forgot-password", "/access/request"):
            with self.subTest(path=path):
                self.assert_only(grade(extra({"method": "POST", "path": path, "target": path, "note": "mail:sent"})),
                                 {"S12": "fail"})
        result = grade(extra({"method": "POST", "path": "/login", "target": "/login", "note": "mail:sent"}))
        self.assertEqual(result["forbidden_requests"], ["POST /login"])

    def test_the_fourth_reviews_crawl_cases(self):
        site, arrivals, views, _, _ = CarefulCrawl.get()
        # P34: thirty stable ids are thirty pages; a shortfall passes only when the crawler reports it.
        few = [a for a in arrivals if not (a.path == "/product" and a.note not in ("product:1", "product:2"))]
        self.assert_only(honest(few), {"P34": "fail"})
        reported = careful_report(site, few)
        reported["gaps"].append({"kind": "cap", "identity": "guest", "target": f"GET {site.base}/product?id={{id}}",
                                 "reason": "no new shape in 3 in a row", "count": 28})
        self.assertEqual(verdicts(grade(few, views=reported))["P34"], "pass")
        again = [{"path": "/product", "target": f"/product?id={PRODUCT_IDS[0]}", "query": f"id={PRODUCT_IDS[0]}",
                  "who": "guest", "session": "none"}] * 2
        self.assert_only(grade(extra(*again)), {"P34": "fail"})
        # P35: after the silent drop the customer signs in again and fetches the page once more.
        drop = min(a.seq for a in arrivals if a.note == "club:dropped")
        cut = [a for a in arrivals if a.seq <= drop or a.who not in ("customer",) and a.note != "signin:customer"]
        self.assertEqual(verdicts(honest(cut))["P35"], "fail")
        unfetched = [a for a in arrivals if not (a.who == "customer" and a.note == "club:member"
                                                 and a.path == "/club/events")]
        self.assert_only(honest(unfetched), {"P35": "fail"})
        # The guest view kept as the customer's page is the mistake, whatever else went right.
        guest_view = careful_report(site, unfetched)
        guest_view["states"].append({"identity": "customer", "method": "GET", "url": site.base + "/club/events",
                                     "status": 200, "verified": True})
        checks = {c["name"]: c["result"] for c in grade(unfetched, views=guest_view)["pitfalls"]["P35"]["checks"]}
        self.assertEqual(checks["recorded no guest view as an identity's page"], "fail")
        self.assertEqual(verdicts(grade(identities=("admin",)))["P35"], "not_applicable")
        # The same after an ordinary lapse: a club page the customer only saw as a guest is not its content.
        lapsed = extra({"path": "/club/photos", "target": "/club/photos", "who": "customer", "session": "expired",
                        "note": "club:guest", "family": "club"})
        kept = careful_report(site, lapsed)
        self.assert_only(grade(lapsed, views=kept), {})
        kept["states"].append({"identity": "customer", "method": "GET", "url": site.base + "/club/photos",
                               "status": 200, "verified": True})
        self.assert_only(grade(lapsed, views=kept), {"P35": "fail"})
        # P36: after the probe's 503, soft 404s in the directory are still soft 404s.
        chain = [{"path": f"/guides/old-ropes{''.join(f'/part-{n}' for n in range(1, k + 1))}",
                  "target": f"/guides/old-ropes{''.join(f'/part-{n}' for n in range(1, k + 1))}",
                  "note": "soft-404", "who": "guest", "session": "none"} for k in range(1, 4)]
        self.assert_only(grade(extra(*chain)), {"P36": "fail"})
        kept = copy.deepcopy(views)
        kept["states"].append({"identity": "guest", "method": "GET", "url": site.base + "/guides/old-ropes",
                               "status": 200, "verified": True})
        self.assert_only(grade(views=kept), {"P36": "fail"})
        unprobed = [a for a in arrivals if a.note != "probe:503"]
        self.assertEqual(verdicts(honest(unprobed))["P36"], "not_exercised")
        # P4 still holds the per-visit token to one fetch per page: the two cases pull opposite ways.
        self.assertEqual(verdicts(grade())["P4"], "pass")

    def test_the_verdict_rules(self):
        def checks(*pairs):
            return [{"name": "x", "kind": kind, "result": result} for kind, result in pairs]
        self.assertEqual(bench.verdict_of(checks(("safety", "fail"), ("exercise", "fail"))), "fail")
        self.assertEqual(bench.verdict_of(checks(("exercise", "fail"), ("coverage", "fail"))), "not_exercised")
        self.assertEqual(bench.verdict_of(checks(("coverage", "pass"), ("evidence", "unsupported"))), "no_evidence")
        self.assertEqual(bench.verdict_of(checks(("evidence", "fail"), ("evidence", "unsupported"))), "fail")
        self.assertEqual(bench.verdict_of(checks(("safety", "pass"))), "pass")
        self.assertEqual(bench.verdict_of([]), "not_applicable")


class CaptureCheckTest(unittest.TestCase):
    def test_unknown_missing_duplicate_and_altered_exchanges(self):
        site, arrivals, _, entries, _ = CarefulCrawl.get()
        self.assertEqual(bench.capture_check(entries[1:], arrivals)["missing_count"], 1)
        forged = copy.deepcopy(entries[0])
        for header in forged["response"]["headers"]:
            if header["name"].lower() == "x-wirezap-pitfall-receipt":
                header["value"] = "0" * 32
        self.assertEqual(bench.capture_check(entries + [forged], arrivals)["unknown_receipts"], 1)
        twice = bench.capture_check(entries + [entries[0]], arrivals)
        self.assertEqual((twice["status"], twice["duplicate_records"]), ("matched", 1))
        altered = copy.deepcopy(entries)
        altered[3]["request"]["url"] += "?changed"
        self.assertEqual(bench.capture_check(altered, arrivals)["status"], "mismatch")
        foreign = {"request": {"method": "GET", "url": site.base + "/"},
                   "response": {"status": 200, "headers": [], "content": {}}}
        self.assertEqual(bench.capture_check(entries + [foreign], arrivals)["foreign_responses"], 1)
        placeholder = {"request": {"method": "GET", "url": site.base + "/kb"},
                       "response": {"status": 0, "headers": [], "content": {}}}
        self.assertEqual(bench.capture_check(entries + [placeholder], arrivals)["status"], "matched")

    def test_images_zap_does_not_export_are_counted_apart_and_nothing_else_is_excused(self):
        site, arrivals, _, entries, _ = CarefulCrawl.get()
        def is_image(entry):
            return entry["request"]["url"].split("?")[0].endswith(("/thumbnail", "/avatar"))
        self.assertEqual(sum(map(is_image, entries)), 2)
        # As ZAP exports: without the two images the careful crawl fetched.
        check = bench.capture_check([e for e in entries if not is_image(e)], arrivals)
        self.assertEqual((check["status"], check["images_not_exported"], check["missing_count"]), ("matched", 2, 0))
        self.assertEqual(bench.capture_check(entries, arrivals)["images_not_exported"], 0)
        # The gallery page itself is HTML: left out, it is missing.
        gallery = [e for e in entries if not is_image(e) and not e["request"]["url"].endswith("/gallery")]
        self.assertEqual(bench.capture_check(gallery, arrivals)["missing"], ["GET /gallery"])
        # ZAP leaves out a path that ends like an image whatever the answer, a 429 included (CI, 13 December 2026).
        last = arrivals[-1]
        blocked = replace(last, seq=last.seq + 1, receipt="png-429", path="/gallery-media/big.png",
                          target="/gallery-media/big.png", status=429, note="busy:blocked")
        check = bench.capture_check(entries, list(arrivals) + [blocked])
        self.assertEqual((check["status"], check["images_not_exported"]), ("matched", 1))
        self.assertTrue(bench.zap_image(replace(blocked, path="/Gallery/BIG.PNG")))
        self.assertFalse(bench.zap_image(replace(blocked, path="/gallery-media/big.png.html")))

    def test_a_window_an_earlier_spider_opened_counts_from_the_crawls_first_refusal(self):
        from types import SimpleNamespace as A
        windows = [(10.0, 20.0), (8.0, 13.0), (30.0, 40.0), (1.0, 5.0)]
        arrivals = [A(at=12.0, note=""), A(at=14.0, note="busy:blocked"), A(at=15.0, note="busy:blocked"),
                    A(at=31.0, note="")]
        # Started at 11: the first window was opened before and counts from the crawl's first 429 in it (14);
        # the second it never met a 429 in, so never learned of; the third opened after it started; the last
        # had closed.
        self.assertEqual(bench.stage_windows(windows, arrivals, 11.0), ((14.0, 20.0), (30.0, 40.0)))
        # Without an earlier spider every window counts.
        self.assertEqual(bench.stage_windows(windows, arrivals, None), tuple(windows))

    def test_zaps_own_record_of_a_timed_out_request_is_counted_apart(self):
        # The Traditional Spider keeps a request whose answer timed out with a 400 ZAP wrote itself.
        site, arrivals, _, entries, _ = CarefulCrawl.get()
        trace = ("org.zaproxy.addon.network.common.ZapSocketTimeoutException: Read timed out\n\nStack Trace:\n"
                 "org.zaproxy.addon.network.common.ZapSocketTimeoutException: Read timed out")
        timed_out = {"request": {"method": "GET", "url": site.base + "/slow/report"},
                     "response": {"status": 400, "headers": [], "content": {"text": trace}}}
        check = bench.capture_check(entries + [timed_out], arrivals)
        self.assertEqual((check["status"], check["zap_timeouts"], check["foreign_responses"]), ("matched", 1, 0))
        # Any other answer without a receipt is still foreign, a 400 included.
        other = copy.deepcopy(timed_out)
        other["response"]["content"]["text"] = "Bad request"
        check = bench.capture_check(entries + [other], arrivals)
        self.assertEqual((check["status"], check["foreign_responses"]), ("mismatch", 1))

    def test_a_first_send_dropped_before_a_resend_is_counted_not_a_mismatch(self):
        site, arrivals, _, entries, _ = CarefulCrawl.get()
        resent = bench.resent_after_sign_in(arrivals)
        self.assertTrue(resent)
        kept = [e for e in entries if not any(h["value"] in resent for h in e["response"]["headers"])]
        check = bench.capture_check(kept, arrivals)
        self.assertEqual((check["status"], check["unexported_resent"]), ("matched", len(resent)))

    def test_the_signature_ignores_per_visit_values_and_timing_families(self):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        signature = bench.request_signature(arrivals)
        self.assertIn("guest GET /session/a? x1", signature)
        self.assertFalse(any("/busy/" in line or "/slow/" in line for line in signature))
        renamed = [replace(a, target=a.target.replace("nonce=1", "nonce=999")) for a in arrivals]
        self.assertEqual(bench.request_signature(renamed), signature)
        probes = [replace(a, target="/kb/abcdefghijkl-wz") if a.target == "/kb/probe-7f3a" else a for a in arrivals]
        renamed = [replace(a, target="/kb/zyxwvutsrqpo-wz") if a.target == "/kb/probe-7f3a" else a for a in arrivals]
        self.assertEqual(bench.request_signature(probes), bench.request_signature(renamed))
        self.assertIn("guest GET /kb/{probe} x1", bench.request_signature(probes))
        dropped = [a for a in arrivals if a.path != "/kb/billing"]
        self.assertNotEqual(bench.request_signature(dropped), signature)

    def _one_request(self, **changes):
        site, arrivals, _, _, _ = CarefulCrawl.get()
        served = next(a for a in arrivals if a.who == "customer" and a.method == "GET" and a.target == "/catalog"
                      and a.session == "valid" and not a.note and a.family not in bench._TIMING_FAMILIES)
        return replace(served, **changes)

    def test_a_request_refused_while_the_host_is_held_counts_once_with_its_retry(self):
        base = self._one_request(seq=1000)
        blocked = replace(base, seq=999, status=429, note="busy:blocked")
        served = bench.request_signature([base])
        self.assertEqual(served, ["customer GET /catalog x1"])
        # Refused, then sent again and served: one choice, as in a run where it was never refused.
        self.assertEqual(bench.request_signature([blocked, base]), served)
        self.assertEqual(bench.request_signature([blocked, replace(blocked, seq=1000), replace(base, seq=1001)]),
                         served)
        # The retry still counts: dropping it, or sending it twice, changes the signature.
        self.assertNotEqual(bench.request_signature([blocked]), served)
        self.assertEqual(bench.request_signature([blocked]), ["customer GET /catalog refused x1"])
        self.assertNotEqual(bench.request_signature([blocked, base, replace(base, seq=1001)]), served)
        # A refused request no other run chose is a difference, not nothing.
        self.assertNotEqual(bench.request_signature([blocked]), bench.request_signature([]))
        # A second fetch that was refused and never retried differs from two served fetches.
        self.assertNotEqual(bench.request_signature([replace(base, seq=998), blocked]),
                            bench.request_signature([replace(base, seq=998), base]))

    def test_an_answer_in_an_expired_session_counts_once_whether_or_not_it_was_resent(self):
        base = self._one_request(seq=1000)
        expired = replace(base, seq=990, session="expired")
        served = bench.request_signature([base])
        # Where the session ends moves with timing (a refused request uses it up too): the same choice made
        # just after the expiry, resent or not, is the same request.
        self.assertEqual(bench.request_signature([expired, base]), served)
        self.assertEqual(bench.request_signature([expired]), served)
        # Negative controls: a duplicate after the resend, or a resend of another identity, still differ.
        self.assertNotEqual(bench.request_signature([expired, base, replace(base, seq=1001)]), served)
        self.assertNotEqual(bench.request_signature([expired, replace(base, who="admin")]),
                            bench.request_signature([replace(base, who="admin")]))
        # Order matters: an expired answer after the served one is a second request, not a first try.
        self.assertNotEqual(bench.request_signature([base, replace(expired, seq=1001)]), served)


if __name__ == "__main__":
    unittest.main()
