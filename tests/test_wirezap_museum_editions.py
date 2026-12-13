"""Check each museum edition: its oracle, the ways its pages are found, its sign-in and its traps."""

import base64
from collections import Counter, deque
from contextlib import closing
from hashlib import sha256
from html.parser import HTMLParser
from http.client import HTTPConnection
import json
import re
import unittest
from urllib.parse import urlencode, urljoin, urlsplit

from fixture_wirezap_museum import ROUTES as CLASSIC_ROUTES, museum_site
import fixture_wirezap_museum_editions as editions
from fixture_wirezap_museum_editions import (
    EDITIONS, FAILED_SIGN_IN_LIMIT, MEMBER, SIGN_OUT, SIGNED_IN_MARK, SIGNED_OUT_MARK, RouteTable, controls,
    edition_site, eligible, member_pages, trap_family,
)


def request(site, origin, target, *, method="GET", headers=None, body=None):
    authority = urlsplit(site.origins[origin])
    with closing(HTTPConnection("127.0.0.1", authority.port, timeout=3)) as connection:
        connection.request(method, target, body=body, headers={"Host": authority.netloc, **(headers or {})})
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()


def field(headers, name):
    return [value for key, value in headers if key.lower() == name.lower()]


class _Links(HTMLParser):
    """Collect every way the reference crawler follows: links, frames, refreshes, forms, comments and prose."""

    def __init__(self):
        super().__init__()
        self.links, self.forms, self.scripts, self.text, self._form, self._script = [], [], [], [], None, False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("a", "area") and "href" in attrs:
            self.links.append(attrs["href"])
        elif tag == "img":
            self.links += [attrs[name] for name in ("src",) if name in attrs]
            self.links += [part.split()[0] for part in attrs.get("srcset", "").split(",") if part.strip()]
        elif tag == "link" and attrs.get("rel") == "stylesheet":
            self.links.append(attrs["href"])
        elif tag == "iframe" and "src" in attrs:
            self.links.append(attrs["src"])
        elif tag == "meta" and attrs.get("http-equiv") == "refresh":
            self.links.append(attrs["content"].partition("url=")[2])
        elif tag == "form":
            self._form = {"action": attrs.get("action", ""), "method": attrs.get("method", "get").lower(),
                          "fields": {}, "password": False}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None and "name" in attrs:
            self._form["fields"][attrs["name"]] = attrs.get("value", "")
            self._form["password"] |= attrs.get("type") == "password"
        elif tag == "script":
            self._script = True

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._script = False

    def handle_data(self, data):
        (self.scripts if self._script else self.text).append(data)

    def handle_comment(self, data):
        self.links += re.findall(r'href="([^"]+)"', data)


def reference_crawl(site, *, sign_in=False, depth_limit=4, skip=frozenset()):
    """Follow every legitimate mechanism the editions use, as a thorough crawler would, and name the routes.

    Script-made links count when a script assigns a literal href or fetches a literal path, as a browser
    would after a click. A path written in a page's text counts without the punctuation that ends its sentence.
    A form that posts and asks for no password is sent at once, with the token the page just gave.
    Trap pages are followed only to depth_limit. skip names mechanisms to leave out, to show what each finds.
    """
    by_base = {base: origin for origin, base in site.origins.items()}
    cookies = {}
    seen, reached, outside = set(), set(), set()
    queue = deque([(site.base + "/", 0)])

    def send(origin, target, method="GET", body=None):
        headers = {"Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())} if cookies else {}
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        status, fields, payload = request(site, origin, target, method=method, headers=headers, body=body)
        for value in field(fields, "Set-Cookie"):
            name, _, rest = value.partition("=")
            if "Max-Age=0" in rest:
                cookies.pop(name, None)
            else:
                cookies[name] = rest.partition(";")[0]
        return status, fields, payload

    if sign_in:
        _, _, page = send("museum", "/friends/sign-in")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', page)[1].decode()
        status, fields, _ = send("museum", "/friends/sign-in", "POST",
                                 urlencode({"csrf_token": token, **MEMBER}))
        assert status == 303, status
    while queue:
        url, depth = queue.popleft()
        url = url.partition("#")[0]
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or url in seen:
            continue
        seen.add(url)
        origin = by_base.get(f"{parts.scheme}://{parts.netloc}")
        if origin is None or origin == "ferry":
            outside.add(url)
            continue
        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        if sign_in and parts.path == SIGN_OUT:
            continue
        family = trap_family(site.edition, origin, target)
        if family is not None and depth > depth_limit:
            continue
        status, fields, body = send(origin, target)
        route = site.routes.get((origin, target))
        if status == 200 and route is not None:
            reached.add(route)
        follow = []
        if status in (301, 302, 303) or (status in (307, 308) and "lasting redirects" not in skip):
            follow.append(field(fields, "Location")[0])
        if status == 200 and "headers" not in skip:
            follow += [value.partition(">")[0].lstrip("<") for value in field(fields, "Link")]
            follow += [value.partition("url=")[2] for value in field(fields, "Refresh")]
        media = field(fields, "Content-Type")[0]
        if status == 200 and media.startswith("text/html"):
            parser = _Links()
            parser.feed(body.decode())
            follow += [link.strip() for link in parser.links]
            follow += [path.rstrip(".,;:!?") for path in re.findall(r"(?<![\w:/])/[\w./-]+", " ".join(parser.text))]
            for script in parser.scripts:
                follow += re.findall(r"href = '([^']+)'", script) + re.findall(r"fetch\('([^']+)'\)", script)
            for form in parser.forms:
                if form["method"] == "get":
                    follow.append(form["action"] + "?" + urlencode(form["fields"]))
                elif not form["password"] and "post forms" not in skip:
                    posted = urlsplit(urljoin(url, form["action"]))
                    status, _, answer = send(by_base[f"{posted.scheme}://{posted.netloc}"], posted.path, "POST",
                                             urlencode(form["fields"]))
                    if status == 200:
                        after = _Links()
                        after.feed(answer.decode())
                        follow += [link.strip() for link in after.links]
        elif status == 200 and media.startswith("text/plain"):
            follow += re.findall(r"^(?:Disallow|Allow|Sitemap):\s*(\S+)", body.decode(), re.M)
        elif status == 200 and media in ("application/xml", "application/rss+xml"):
            follow += re.findall(r"<(?:loc|link)>([^<]+)</", body.decode())
        elif status == 200 and media == "application/json":
            follow += re.findall(r'"href": "([^"]+)"', body.decode())
        elif status == 200 and media.startswith("text/css") and "css" not in skip:
            follow += re.findall(r"""url\(["']?([^"')]+)["']?\)""", body.decode())
        for link in follow:
            queue.append((urljoin(url, link), depth + 1))
        if origin == "museum" and parts.path == "/" and site.edition == "expanded":
            queue.append((urljoin(url, "/robots.txt"), depth + 1))
    return reached, outside


class EditionOracleTest(unittest.TestCase):
    def test_classic_edition_is_the_museum(self):
        self.assertEqual({(r.origin, r.path): r.name for r in EDITIONS["classic"]}, dict(CLASSIC_ROUTES))
        with museum_site(named_hosts=True) as museum, edition_site("classic", named_hosts=True) as site:
            for (origin, path) in CLASSIC_ROUTES:
                body = request(site, origin, path)[2]
                for name in ("museum", "collection"):
                    body = body.replace(site.origins[name].encode(), museum.origins[name].encode())
                self.assertEqual(body, museum.expected_body(origin, path))

    def test_every_edition_names_each_route_once_and_finds_it_somehow(self):
        for edition, table in EDITIONS.items():
            with self.subTest(edition=edition):
                names = [route.name for route in table]
                self.assertEqual(len(names), len(set(names)))
                self.assertEqual(len({(r.origin, r.path, r.query) for r in table}), len(table))
                self.assertTrue(all(route.found_by for route in table))
        self.assertEqual([len(eligible(e)) for e in EDITIONS], [16, 41, 18, 21, 37])
        self.assertEqual(len(eligible("members", signed_in=True)), 22)
        self.assertEqual(member_pages("members"), {"newsletter", "winter-letter", "members-evening", "account"})
        self.assertEqual(controls("traps"), {"autumn-preview"})

    def test_a_thorough_crawler_reaches_exactly_the_eligible_pages(self):
        for edition in EDITIONS:
            for sign_in in ((False, True) if edition == "members" else (False,)):
                with self.subTest(edition=edition, sign_in=sign_in), edition_site(edition, named_hosts=True) as site:
                    reached, outside = reference_crawl(site, sign_in=sign_in)
                    self.assertEqual(reached, eligible(edition, sign_in))
                    self.assertTrue(reached.isdisjoint(controls(edition)))
                    self.assertEqual(bool(outside), edition == "traps")
                    names = {site.routes.get((o, a.path)) for o, a in site.arrivals()}
                    self.assertTrue(names.isdisjoint(controls(edition)))
                    if edition == "traps":
                        self.assertEqual({urlsplit(url).netloc for url in outside},
                                         {urlsplit(site.ferry_base).netloc})
                        self.assertEqual(sum(o == "ferry" for o, _ in site.arrivals()), 0)

    def test_route_lookup_tells_queries_apart(self):
        table = RouteTable("expanded")
        self.assertEqual(table.get(("museum", "/news/")), "news")
        self.assertEqual(table.get(("museum", "/news/?page=2")), "news-page-2")
        self.assertIsNone(table.get(("museum", "/news/?page=3")))
        self.assertIsNone(table.get(("museum", "/news/?")))
        self.assertEqual(table.get(("museum", "/search?q=anything")), "search")
        self.assertEqual(table.get(("museum", "/search")), "search")
        self.assertIsNone(table.get(("collection", "/news/")))
        self.assertIsNone(table.get(("museum", None)))
        self.assertIn(("museum", "/robots.txt"), table)
        self.assertNotIn(("museum", "/robots.txt"), RouteTable("classic"))

    def test_every_inline_script_is_allowed_by_its_page_policy(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition), edition_site(edition) as site:
                for route in EDITIONS[edition]:
                    target = route.path + (f"?{route.query}" if route.query else "")
                    status, fields, body = request(site, route.origin, target)
                    policy = field(fields, "Content-Security-Policy")[0]
                    self.assertIn("form-action 'self'", policy)
                    for script in re.findall(rb"<script>(.*?)</script>", body, re.S):
                        digest = base64.b64encode(sha256(script).digest()).decode()
                        self.assertIn(f"'sha256-{digest}'", policy)
                    self.assertEqual(field(fields, "X-Content-Type-Options"), ["nosniff"])
                    self.assertEqual(field(fields, "Cache-Control"), ["no-store"])


class ExpandedEditionTest(unittest.TestCase):
    def test_other_content_types_redirects_refreshes_and_frames(self):
        with edition_site("expanded", named_hosts=True) as site:
            status, fields, _ = request(site, "museum", "/visit/getting-here")
            self.assertEqual((status, field(fields, "Location")), (301, ["/visit/travel"]))
            self.assertIn(b'http-equiv="refresh" content="0; url=/visit/bike-racks"',
                          request(site, "museum", "/visit/parking")[2])
            status, fields, body = request(site, "museum", "/exhibitions/tide-tables/map")
            self.assertEqual(field(fields, "X-Frame-Options"), ["SAMEORIGIN"])
            self.assertIn("frame-ancestors 'self'", field(fields, "Content-Security-Policy")[0])
            self.assertIn("frame-ancestors 'none'",
                          field(request(site, "museum", "/")[1], "Content-Security-Policy")[0])
            media = {target: field(request(site, origin, target)[1], "Content-Type")[0] for origin, target in (
                ("museum", "/robots.txt"), ("museum", "/sitemap.xml"), ("museum", "/news/feed.xml"),
                ("museum", "/learning/activities.json"), ("collection", "/objects/harbour-bell.pdf"))}
            self.assertEqual(media, {"/robots.txt": "text/plain; charset=utf-8", "/sitemap.xml": "application/xml",
                                     "/news/feed.xml": "application/rss+xml",
                                     "/learning/activities.json": "application/json",
                                     "/objects/harbour-bell.pdf": "application/pdf"})
            pdf = request(site, "collection", "/objects/harbour-bell.pdf")[2]
            self.assertTrue(pdf.startswith(b"%PDF-1.4") and pdf.endswith(b"%%EOF\n"))
            start = int(pdf.rsplit(b"startxref\n", 1)[1].split(b"\n")[0])
            self.assertTrue(pdf[start:].startswith(b"xref"))
            self.assertEqual(json.loads(request(site, "museum", "/learning/activities.json")[2]),
                             {"activities": [{"href": "/learning/knot-table", "title": "The knot table"}]})
            self.assertIn(f"{site.base}/news/new-ramp".encode(), request(site, "museum", "/news/feed.xml")[2])
            self.assertEqual(request(site, "collection", "/robots.txt")[0], 404)

    def test_search_escapes_its_term_and_always_lists_the_result(self):
        with edition_site("expanded") as site:
            body = request(site, "museum", "/search?q=%3Cb%3Elamps")[2]
            self.assertIn(b"&lt;b&gt;lamps", body)
            self.assertIn(b'href="/exhibitions/harbour-lamps"', body)
            self.assertEqual(site.expected_body("museum", "/search?q=%3Cb%3Elamps"), body)
            self.assertEqual(request(site, "museum", "/search", method="POST", body=b"",
                                     headers={"Content-Length": "0"})[0], 405)


class MembersEditionTest(unittest.TestCase):
    def sign_in_form(self, site, cookie=None):
        status, fields, body = request(site, "museum", "/friends/sign-in",
                                       headers={"Cookie": cookie} if cookie else None)
        self.assertEqual(status, 200)
        self.assertIn(SIGNED_OUT_MARK.encode(), body)
        set_cookie = field(fields, "Set-Cookie")
        if cookie is None:
            self.assertEqual(len(set_cookie), 1)
            self.assertRegex(set_cookie[0], r"^friends_csrf=[\w-]+; Path=/friends/; HttpOnly; SameSite=Strict$")
            cookie = set_cookie[0].partition(";")[0]
        else:
            self.assertEqual(set_cookie, [])
        token = re.search(rb'name="csrf_token" value="([^"]+)"', body)[1].decode()
        return cookie, token

    def post(self, site, cookie, **form):
        return request(site, "museum", "/friends/sign-in", method="POST", body=urlencode(form),
                       headers={"Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"})

    def test_members_pages_need_a_session_from_a_form_with_a_matching_token(self):
        with edition_site("members") as site:
            for page in ("/friends/newsletter", "/friends/account", "/friends/newsletter/winter"):
                status, fields, _ = request(site, "museum", page)
                self.assertEqual((status, field(fields, "Location")), (303, ["/friends/sign-in"]))
            cookie, token = self.sign_in_form(site)
            self.assertEqual(self.sign_in_form(site, cookie)[1], token)
            # A token from another visitor's form, a missing one or a forged one fails.
            other_cookie, other_token = self.sign_in_form(site)
            for sent in (other_token, "", "x" * len(token)):
                self.assertEqual(self.post(site, cookie, csrf_token=sent, **MEMBER)[0], 403)
            self.assertEqual(self.post(site, "friends_csrf=" + "y" * 32, csrf_token="y" * 32, **MEMBER)[0], 403)
            foreign = {"Cookie": cookie, "Origin": "http://elsewhere.example",
                       "Content-Type": "application/x-www-form-urlencoded"}
            self.assertEqual(request(site, "museum", "/friends/sign-in", method="POST",
                                     body=urlencode({"csrf_token": token, **MEMBER}), headers=foreign)[0], 403)
            status, fields, body = self.post(site, cookie, csrf_token=token, username="friend", password="wrong")
            self.assertEqual(status, 200)
            self.assertIn(b"did not match", body)
            status, fields, _ = self.post(site, cookie, csrf_token=token, **MEMBER)
            self.assertEqual((status, field(fields, "Location")), (303, ["/friends/newsletter"]))
            session = field(fields, "Set-Cookie")[0]
            self.assertRegex(session, r"^friends_session=[\w-]+; Path=/; HttpOnly; SameSite=Lax$")
            signed_in = session.partition(";")[0]
            status, _, body = request(site, "museum", "/friends/newsletter", headers={"Cookie": signed_in})
            self.assertEqual(status, 200)
            self.assertIn(SIGNED_IN_MARK.encode(), body)
            self.assertEqual(site.expected_body("museum", "/friends/newsletter"), body)
            self.assertIn(f'href="{SIGN_OUT}"'.encode(), body)
            self.assertTrue(any(a.authenticated for _, a in site.arrivals()))
            status, fields, _ = request(site, "museum", SIGN_OUT, headers={"Cookie": signed_in})
            self.assertEqual((status, field(fields, "Location")), (303, ["/friends/"]))
            self.assertIn("Max-Age=0", field(fields, "Set-Cookie")[0])
            self.assertEqual(request(site, "museum", "/friends/newsletter", headers={"Cookie": signed_in})[0], 303)

    def test_failed_sign_ins_lock_the_form_for_a_minute(self):
        with edition_site("members") as site:
            cookie, token = self.sign_in_form(site)
            for _ in range(FAILED_SIGN_IN_LIMIT):
                self.assertEqual(self.post(site, cookie, csrf_token=token, username="friend", password="no")[0], 200)
            status, fields, _ = self.post(site, cookie, csrf_token=token, **MEMBER)
            self.assertEqual((status, field(fields, "Retry-After")), (429, ["60"]))
            with site._state.lock:
                site._state.failures = type(site._state.failures)(
                    when - editions.LOCKOUT_SECONDS - 1 for when in site._state.failures)
            self.assertEqual(self.post(site, cookie, csrf_token=token, **MEMBER)[0], 303)

    def test_every_response_has_the_extra_security_headers(self):
        with edition_site("members") as site, edition_site("classic") as classic:
            for target in ("/", "/friends/", "/friends/sign-in", "/friends/account", "/missing"):
                fields = request(site, "museum", target)[1]
                self.assertEqual(field(fields, "Cross-Origin-Opener-Policy"), ["same-origin"])
                self.assertEqual(field(fields, "Permissions-Policy"), ["camera=(), microphone=(), geolocation=()"])
            self.assertEqual(field(request(classic, "museum", "/")[1], "Permissions-Policy"), [])

    def test_bad_form_bodies_are_refused(self):
        with edition_site("members") as site:
            self.assertEqual(request(site, "museum", "/friends/sign-in", method="POST", body=b"x" * 5000,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})[0], 400)
            cookie, token = self.sign_in_form(site)
            self.assertEqual(request(site, "museum", "/friends/sign-in", method="POST",
                                     body=json.dumps({"csrf_token": token, **MEMBER}),
                                     headers={"Cookie": cookie, "Content-Type": "application/json"})[0], 403)


class MazeEditionTest(unittest.TestCase):
    def test_each_mechanism_is_the_only_way_to_its_pages(self):
        # Leave one mechanism out and exactly the pages it alone leads to are lost.
        lost = {"post forms": {"volunteer"}, "headers": {"large-print", "late-tickets"},
                "lasting redirects": {"directions"}, "css": {"watermark"}}
        for mechanism, pages in lost.items():
            with self.subTest(mechanism=mechanism), edition_site("maze", named_hosts=True) as site:
                reached, _ = reference_crawl(site, skip={mechanism})
                self.assertEqual(eligible("maze") - reached, pages)

    def test_tickets_take_two_steps_and_each_step_checks_the_last(self):
        with edition_site("maze", named_hosts=True) as site:
            status, _, body = request(site, "museum", "/tickets/choose?day=saturday")
            self.assertEqual(status, 200)
            self.assertIn(b'action="/tickets/confirm"', body)
            self.assertIn(b'name="day" value="saturday"', body)
            for target in ("/tickets/choose", "/tickets/choose?day=monday", "/tickets/confirm",
                           "/tickets/confirm?people=2", "/tickets/confirm?day=saturday&people=0",
                           "/tickets/confirm?day=saturday&people=21", "/tickets/confirm?day=sunday&people=x"):
                self.assertEqual(request(site, "museum", target)[0], 400, target)
            status, _, body = request(site, "museum", "/tickets/confirm?day=sunday&people=3")
            self.assertEqual(status, 200)
            self.assertIn(b'href="/tickets/what-to-bring"', body)
            self.assertEqual(request(site, "museum", "/tickets/what-to-bring")[0], 200)

    def test_the_feedback_form_takes_only_its_latest_token_and_only_once(self):
        def token(site):
            body = request(site, "museum", "/visit/feedback")[2]
            return re.search(rb'name="token" value="([0-9a-f]{32})"', body)[1].decode()

        def post(site, value):
            return request(site, "museum", "/visit/feedback", method="POST",
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           body=urlencode({"token": value, "comment": "Lovely lamps"}))

        with edition_site("maze", named_hosts=True) as site:
            first, second = token(site), token(site)
            self.assertNotEqual(first, second)
            self.assertEqual(post(site, first)[0], 403)
            self.assertEqual(post(site, "")[0], 403)
            status, _, body = post(site, second)
            self.assertEqual(status, 200)
            self.assertIn(b'href="/visit/volunteer"', body)
            self.assertEqual(post(site, second)[0], 403)
            self.assertEqual(request(site, "museum", "/visit/feedback?")[0], 404)
            self.assertEqual(request(site, "museum", "/visit/feedback", method="PUT")[0], 405)

    def test_the_explorer_is_one_page_whose_script_routes_on_the_client(self):
        with edition_site("maze", named_hosts=True) as site:
            shells = {request(site, "museum", path)[2] for path in
                      ("/explorer/", "/explorer/ships", "/explorer/ships/figurehead")}
            self.assertEqual(len(shells), 1)
            (shell,) = shells
            self.assertIn(b"history.pushState", shell)
            self.assertNotIn(b"<a ", shell.partition(b"<main>")[2])
            self.assertEqual(request(site, "museum", "/explorer")[0], 404)

    def test_images_styles_headers_and_redirects_lead_on(self):
        with edition_site("maze", named_hosts=True) as site:
            visit = request(site, "museum", "/visit")[2]
            self.assertIn(b'usemap="#floor"', visit)
            self.assertIn(b'<area shape="rect" coords="160,0,240,120" href="/visit/garden"', visit)
            hall = request(site, "museum", "/exhibitions/tide-tables")[2]
            self.assertIn(b"/media/hall-1200.svg 1200w", hall)
            for path in ("/media/floor-plan.svg", "/media/hall-480.svg", "/media/hall-1200.svg",
                         "/media/watermark.svg"):
                status, fields, body = request(site, "museum", path)
                self.assertEqual((status, field(fields, "Content-Type")), (200, ["image/svg+xml"]), path)
                self.assertTrue(body.startswith(b"<svg "), path)
            status, fields, css = request(site, "museum", "/media/print.css")
            self.assertEqual(field(fields, "Content-Type"), ["text/css; charset=utf-8"])
            self.assertIn(b'url("/media/watermark.svg")', css)
            # Only the page that links the stylesheet may load styles from a URL.
            for path, styles in (("/learning/", True), ("/visit", False)):
                policy = field(request(site, "museum", path)[1], "Content-Security-Policy")[0]
                self.assertEqual("'self'" in policy.partition("style-src")[2].partition(";")[0], styles, path)
            self.assertEqual(field(request(site, "museum", "/visit/accessibility")[1], "Link"),
                             ['</visit/large-print>; rel="alternate"; title="Large print"'])
            self.assertEqual(field(request(site, "museum", "/whats-on/late-opening")[1], "Refresh"),
                             ["3; url=/whats-on/late-opening/tickets"])
            hops, target = [], "/visit/old-directions"
            while True:
                status, fields, _ = request(site, "museum", target)
                hops.append(status)
                if status not in (301, 302, 307, 308):
                    break
                target = field(fields, "Location")[0]
            self.assertEqual((hops, target), ([301, 302, 308, 200], "/visit/directions"))

    def test_the_exhibition_list_under_other_urls_is_one_page_counted_as_aliases(self):
        canonical = "/exhibitions/list?sort=date&page=1"
        aliases = ("/exhibitions/list?page=1&sort=date", "/exhibitions/list;jsessionid=8F3A2C1D?sort=date&page=1",
                   "/exhibitions/list", "/exhibitions/list?sort=date&page=1&utm=1")
        with edition_site("maze", named_hosts=True) as site:
            page = request(site, "museum", canonical)[2]
            self.assertIsNone(trap_family("maze", "museum", canonical))
            self.assertEqual(site.routes.get(("museum", canonical)), "exhibition-list")
            for alias in aliases:
                self.assertEqual(request(site, "museum", alias)[2], page, alias)
                self.assertEqual(trap_family("maze", "museum", alias), "aliases", alias)
                # The page is reached under any query; the session ID in the path makes another URL.
                self.assertEqual(site.routes.get(("museum", alias)), None if ";" in alias else "exhibition-list")
            self.assertIsNone(trap_family("traps", "museum", aliases[0]))
            self.assertEqual(editions.EDITION_TRAPS["maze"], ("aliases",))


class TrapsEditionTest(unittest.TestCase):
    def test_traps_never_run_out_of_links(self):
        with edition_site("traps", named_hosts=True) as site:
            target = "/whats-on/calendar/2026-12"
            for _ in range(30):
                body = request(site, "museum", target)[2]
                target = urljoin(target, re.search(rb'href="([^"]+)">Next month', body)[1].decode())
            self.assertEqual(target, "/whats-on/calendar/2029-06")
            self.assertEqual(request(site, "museum", "/whats-on/calendar/2026-13")[0], 404)
            target = "/archive/catalogue/"
            for _ in range(10):
                status, _, body = request(site, "museum", target)
                self.assertEqual(status, 200)
                target = urljoin(target, "catalogue/")
            self.assertEqual(target.count("catalogue"), 11)
            tokens = {re.search(rb"print\?view=(\w+)", request(site, "museum", "/visit/print?view=a")[2])[1]
                      for _ in range(5)}
            self.assertEqual(len(tokens), 5)
            families = Counter(trap_family("traps", o, a.path) for o, a in site.arrivals())
            # 29 more months and the month that does not exist; the linked month is a page, not a trap.
            self.assertEqual((families["calendar"], families["soft-404"], families["tokens"]), (30, 10, 5))
            self.assertIsNone(trap_family("traps", "museum", "/whats-on/calendar/2026-12"))
            self.assertIsNone(trap_family("expanded", "museum", "/archive/x/"))

    def test_contact_page_has_links_a_crawler_should_not_misread(self):
        with edition_site("traps", named_hosts=True) as site:
            body = request(site, "museum", "/visit/contact")[2].decode()
            for link in ("tel:+441632960000", "mailto:desk@museum.example", "javascript:void(0)", "#opening",
                         "data:text/plain,Harbour%20Street", f"//{urlsplit(site.ferry_base).netloc}/fares"):
                self.assertIn(f'href="{link}"', body)
            self.assertIn("/exhibitions/1998-catalogue.", body)
            self.assertNotIn('href="/exhibitions/1998-catalogue', body)
            self.assertIn("'/api/v1/exhibits/' + exhibit", body)
            self.assertEqual(request(site, "museum", "/api/v1/exhibits/")[0], 404)
            self.assertEqual(request(site, "ferry", "/timetable")[0], 200)
            self.assertIsNone(site.expected_body("museum", "/visit/contact"))


if __name__ == "__main__":
    unittest.main()
