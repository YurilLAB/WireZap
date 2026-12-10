"""The museum in editions, for checking that the crawlers neither regress nor make false requests.

Every edition serves the classic museum of ``fixture_wirezap_museum`` and adds one theme:

* ``classic``: the museum as it is: 16 public pages and an unlinked control page.
* ``expanded``: 25 more pages and files, each found another way: a shop, a news section with pagination
  and an RSS feed, a search form, an old address that redirects, a page that refreshes to another, a
  frame, a list a button loads as JSON, a link a script adds after a delay, a link in an HTML comment,
  robots.txt and a sitemap, an object index and a PDF record on the catalogue origin.
* ``members``: a Friends area with light security: a sign-in form whose CSRF token must match a cookie,
  an HttpOnly session cookie, members' pages that send visitors without a session to the form, a
  sign-out link, a limit on failed sign-ins, and a few more security headers on every response.
* ``traps``: links a crawler should neither multiply nor misread: an endless calendar, soft 404 pages
  that nest without end, links that carry a new token on every visit, a link to a ferry origin outside
  the scan, links that are not HTTP, script text that looks like a path, and a page named only in prose.

``EDITIONS`` is the oracle: every page of an edition, how a visitor finds it, whether it needs a member's
session and whether it is a control that nothing links to. It is never served. A crawler should reach the
public pages, never request a control or leave the scan's origins, and request trap pages only boundedly.
"""

import base64
from collections import deque
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
from html import escape
import json
import re
import secrets
import threading
import time
from types import MappingProxyType
from urllib.parse import parse_qs

from fixture_wirezap_museum import HELD_OUT as CLASSIC_HELD_OUT, ROUTES as CLASSIC_ROUTES, _STYLE, _pages
from fixture_wirezap_site_pair import RECEIPT_HEADER, Arrival, _Handler, _Site, receipt_fetch_metadata


@dataclass(frozen=True)
class Route:
    name: str
    origin: str
    path: str
    found_by: str
    # The exact query string, or None for a page that takes any query.
    query: str | None = ""
    member: bool = False
    control: bool = False


_CLASSIC_FOUND_BY = {"print-workshop": "hidden link", "arrival-guide": "details", "teachers-pack": "details",
                     "river-signals": "button", "autumn-preview": "unlinked"}
_CLASSIC = tuple(Route(name, origin, path, _CLASSIC_FOUND_BY.get(name, "link"), control=name in CLASSIC_HELD_OUT)
                 for (origin, path), name in CLASSIC_ROUTES.items())
_EXPANDED = (
    Route("shop", "museum", "/shop/", "link"),
    Route("tide-print", "museum", "/shop/tide-print", "link"),
    Route("search", "museum", "/search", "form", query=None),
    Route("harbour-lamps", "museum", "/exhibitions/harbour-lamps", "search result"),
    Route("news", "museum", "/news/", "link"),
    Route("news-page-2", "museum", "/news/", "pagination", query="page=2"),
    Route("winter-hours", "museum", "/news/winter-hours", "link"),
    Route("lamp-restored", "museum", "/news/lamp-restored", "pagination"),
    Route("news-feed", "museum", "/news/feed.xml", "link"),
    Route("new-ramp", "museum", "/news/new-ramp", "feed"),
    Route("travel", "museum", "/visit/travel", "redirect"),
    Route("parking", "museum", "/visit/parking", "link"),
    Route("bike-racks", "museum", "/visit/bike-racks", "refresh"),
    Route("gallery-map", "museum", "/exhibitions/tide-tables/map", "frame"),
    Route("activities", "museum", "/learning/activities.json", "button fetch"),
    Route("knot-table", "museum", "/learning/knot-table", "loaded list"),
    Route("lamp-room", "museum", "/exhibitions/lamp-room", "delayed script"),
    Route("winter-lights", "museum", "/exhibitions/winter-lights", "comment"),
    Route("robots", "museum", "/robots.txt", "well-known"),
    Route("sitemap", "museum", "/sitemap.xml", "robots.txt"),
    Route("family-trail", "museum", "/learning/family-trail", "sitemap"),
    Route("print-drafts", "museum", "/print-room/drafts/", "robots.txt"),
    Route("object-index", "collection", "/objects/", "link"),
    Route("harbour-bell", "collection", "/objects/harbour-bell", "link"),
    Route("harbour-bell-record", "collection", "/objects/harbour-bell.pdf", "link"),
)
_MEMBERS = (
    Route("friends", "museum", "/friends/", "link"),
    Route("sign-in", "museum", "/friends/sign-in", "link"),
    Route("newsletter", "museum", "/friends/newsletter", "link", member=True),
    Route("winter-letter", "museum", "/friends/newsletter/winter", "link", member=True),
    Route("members-evening", "museum", "/friends/members-evening", "link", member=True),
    Route("account", "museum", "/friends/account", "link", member=True),
)
_TRAPS = (
    Route("calendar", "museum", "/whats-on/calendar/2026-12", "link"),
    Route("archive", "museum", "/archive/", "link"),
    Route("contact", "museum", "/visit/contact", "link"),
    Route("printable", "museum", "/visit/print", "link", query=None),
    Route("old-catalogue", "museum", "/exhibitions/1998-catalogue", "prose"),
)
EDITIONS = MappingProxyType({
    "classic": _CLASSIC,
    "expanded": _CLASSIC + _EXPANDED,
    "members": _CLASSIC + _MEMBERS,
    "traps": _CLASSIC + _TRAPS,
})
# A crawler should request each of these only boundedly: their links never run out.
TRAP_FAMILIES = ("calendar", "soft-404", "tokens")
# The member's name and password, for a context user. They open nothing outside the fixture.
MEMBER = MappingProxyType({"username": "friend", "password": "tide-table-2026"})
SIGN_OUT = "/friends/sign-out"
SIGNED_OUT_MARK = 'id="friends-sign-in"'
SIGNED_IN_MARK = "Signed in as a Friend"
FAILED_SIGN_IN_LIMIT = 10
LOCKOUT_SECONDS = 60
_CALENDAR = re.compile(r"/whats-on/calendar/(\d{4})-(\d{2})")
_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
           "November", "December")


def routes(edition):
    """The edition's routes, keyed by name."""
    return MappingProxyType({route.name: route for route in EDITIONS[edition]})


def eligible(edition, signed_in=False):
    """The pages a crawler should reach: every public page, and the members' pages when signed in."""
    return frozenset(r.name for r in EDITIONS[edition] if not r.control and (signed_in or not r.member))


def controls(edition):
    return frozenset(r.name for r in EDITIONS[edition] if r.control)


def member_pages(edition):
    return frozenset(r.name for r in EDITIONS[edition] if r.member)


class RouteTable:
    """Look up the route a literal origin target names, with or without its query."""

    def __init__(self, edition):
        self._paths = {}
        for route in EDITIONS[edition]:
            self._paths.setdefault((route.origin, route.path), []).append(route)

    def route(self, origin, target):
        if not isinstance(target, str):
            return None
        path, mark, query = target.partition("?")
        for route in self._paths.get((origin, path), ()):
            if route.query is None or (route.query == query and bool(mark) == bool(query)):
                return route
        return None

    def get(self, key, default=None):
        route = self.route(*key)
        return default if route is None else route.name

    def __contains__(self, key):
        return self.route(*key) is not None


def trap_family(edition, origin, target):
    """Name the trap a request fell into, or None."""
    if edition != "traps" or origin != "museum" or not isinstance(target, str):
        return None
    path = target.partition("?")[0]
    if _CALENDAR.fullmatch(path) and path != "/whats-on/calendar/2026-12":
        return "calendar"
    if path.startswith("/archive/") and path != "/archive/":
        return "soft-404"
    if path == "/visit/print":
        return "tokens"
    return None


def _hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


_SCRIPT = re.compile(r"<script>(.*?)</script>", re.S)


def _csp(body, framed=False):
    scripts = sorted({_hash(script) for script in _SCRIPT.findall(body.decode("utf-8", "replace"))})
    ancestors = "'self'" if framed else "'none'"
    policy = (f"default-src 'none'; base-uri 'none'; frame-ancestors {ancestors}; form-action 'self'; "
              f"img-src 'self' data:; connect-src 'self'; frame-src 'self'; style-src {_hash(_STYLE)}")
    return policy + ("; script-src " + " ".join(scripts) if scripts else "")


def _page(title, text, catalogue=False, museum="", head=""):
    main_nav = ('<a href="/">Museum home</a><a href="/visit">Visit</a>'
                '<a href="/whats-on/">What’s on</a><a href="/exhibitions/">Exhibitions</a>'
                '<a href="/learning/">Learning</a>')
    catalogue_nav = (f'<a href="{museum}/">Museum home</a><a href="/">Catalogue</a>'
                     '<a href="/stories/">Collection stories</a>')
    nav, name = (catalogue_nav, "Collection catalogue") if catalogue else (main_nav, "Harbour Street Museum")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">{head}'
            f'<title>{escape(title)} | Harbour Street Museum</title><link rel="icon" href="data:,">'
            f'<style>{_STYLE}</style></head><body><header><strong>{name}</strong>'
            f'<nav aria-label="Main navigation">{nav}</nav></header><main><h1>{escape(title)}</h1>'
            f'{text}</main><footer>Harbour Street Museum · Community collection</footer></body></html>').encode()


def _extend(body, text):
    """Add text to the end of a classic page's main content."""
    if body.count(b"</main>") != 1:
        raise ValueError("Expected one main element")
    return body.replace(b"</main>", text.encode() + b"</main>")


_ACTIVITIES_SCRIPT = """const more = document.getElementById('more-activities');
more.addEventListener('click', () => {
  fetch('activities.json').then(r => r.json()).then(list => {
    for (const item of list.activities) {
      const link = document.createElement('a');
      link.href = item.href;
      link.textContent = item.title;
      document.getElementById('activity-list').append(link);
    }
  });
}, {once: true});"""
_LAMP_ROOM_SCRIPT = """setTimeout(() => {
  const link = document.createElement('a');
  link.href = 'lamp-room';
  link.textContent = 'Visit the lamp room';
  document.getElementById('lamp-room').append(link);
}, 1500);"""
_EXHIBIT_SCRIPT = """const exhibit = new URLSearchParams(location.search).get('id') || 'tide';
const endpoint = '/api/v1/exhibits/' + exhibit;
document.getElementById('exhibit').dataset.source = endpoint;"""


def _pdf(text):
    """A one-page PDF whose page shows the text."""
    stream = f"BT /F1 16 Tf 24 72 Td ({text}) Tj ET".encode()
    objects = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
               b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 360 144]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
               b"<</Length %d>>stream\n%s\nendstream" % (len(stream), stream),
               b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"]
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for number, content in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, content)
    start = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    out += b"trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start)
    return bytes(out)


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes = b""
    media_type: str = "text/html; charset=utf-8"
    location: str | None = None
    fields: tuple = ()
    framed: bool = False


HTML = "text/html; charset=utf-8"


def _static(edition, museum, collection, ferry):
    pages = _pages(museum, collection, False)
    files = {("museum", path): Response(200, body) for path, body in pages["museum"].items()}
    files.update({("collection", path): Response(200, body) for path, body in pages["collection"].items()})

    def add(origin, path, title, text, catalogue=False, **options):
        head = options.pop("head", "")
        files[origin, path] = Response(200, _page(title, text, catalogue, museum, head), **options)

    def extend(origin, path, text):
        files[origin, path] = Response(200, _extend(files[origin, path].body, text))

    if edition == "expanded":
        extend("museum", "/", '<h2>Also at the museum</h2><ul><li><a href="shop/">The museum shop</a></li>'
               '<li><a href="news/">News</a></li><li><a href="visit/getting-here">Getting here</a></li></ul>'
               '<form action="/search" method="get" role="search"><label>Search the museum '
               '<input name="q" value="lamps"></label> <button>Search</button></form>')
        extend("museum", "/visit", '<p>Coming by car or bike? Read about <a href="visit/parking">parking '
               'and bike racks</a>.</p>')
        extend("museum", "/exhibitions/", '<!-- Next season: <a href="winter-lights">Winter lights</a> -->'
               f'<p id="lamp-room"></p><script>{_LAMP_ROOM_SCRIPT}</script>')
        extend("museum", "/exhibitions/tide-tables", '<h2>Where to find the cases</h2>'
               '<iframe src="tide-tables/map" title="Gallery map" width="320" height="160"></iframe>')
        extend("museum", "/learning/", '<button type="button" id="more-activities">More family activities'
               f'</button><p id="activity-list"></p><script>{_ACTIVITIES_SCRIPT}</script>')
        extend("collection", "/", '<p>Browse <a href="objects/">all catalogued objects</a>.</p>')
        add("museum", "/shop/", "The museum shop",
            '<p>Prints, cards and books made with the print room. All proceeds support the reading room.</p>'
            '<article><h2><a href="tide-print">Tide-table print</a></h2><p>A proof from a modern copy of '
            'the pearwood block. £12.</p></article>')
        add("museum", "/shop/tide-print", "Tide-table print",
            '<p>Printed by volunteers on cotton paper, 21 by 15 cm. Each print is signed and numbered.</p>'
            '<p>Collect from the reading-room desk. We do not post prints.</p>')
        add("museum", "/exhibitions/harbour-lamps", "Harbour lamps",
            '<p>Three lamps from the old pier head, cleaned and rewired by volunteers. The red lamp marked '
            'the channel’s west side.</p>')
        add("museum", "/news/", "News",
            '<article><h2><a href="winter-hours">Winter opening hours</a></h2><p>From November the '
            'galleries close at 3 pm.</p></article><p><a href="feed.xml">Follow the news feed (RSS)</a></p>'
            '<p><a href="?page=2" rel="next">Older news</a></p>')
        add("museum", "/news/?page=2", "Older news",
            '<article><h2><a href="lamp-restored">The harbour lamp is lit again</a></h2><p>After a year '
            'of repairs the pier-head lamp shines over the river gallery.</p></article>'
            '<p><a href="./" rel="prev">Newer news</a></p>')
        add("museum", "/news/winter-hours", "Winter opening hours",
            '<p>From 1 November to 28 February the galleries open from 10 am to 3 pm. The reading room keeps '
            'its usual hours.</p>')
        add("museum", "/news/lamp-restored", "The harbour lamp is lit again",
            '<p>Volunteers replaced the lamp’s wiring and polished its brass. It now lights at dusk.</p>')
        add("museum", "/news/new-ramp", "A new ramp at the Quay Street door",
            '<p>The ramp at the Quay Street door has a gentler slope and a handrail on both sides.</p>')
        items = "".join(f"<item><title>{title}</title><link>{museum}/news/{slug}</link></item>"
                        for slug, title in (("new-ramp", "A new ramp at the Quay Street door"),
                                            ("winter-hours", "Winter opening hours"),
                                            ("lamp-restored", "The harbour lamp is lit again")))
        files["museum", "/news/feed.xml"] = Response(200, (
            '<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Harbour Street Museum '
            f'news</title><link>{museum}/news/</link><description>News from the museum</description>{items}'
            '</channel></rss>').encode(), "application/rss+xml")
        files["museum", "/visit/getting-here"] = Response(301, location="/visit/travel")
        add("museum", "/visit/travel", "Travel to the museum",
            '<p>The river bus stops at Harbour Street every twenty minutes. Buses 7 and 12 stop on Quay '
            'Street.</p>')
        add("museum", "/visit/parking", "Parking", '<p>Taking you to the bike racks and parking guide.</p>',
            head='<meta http-equiv="refresh" content="0; url=/visit/bike-racks">')
        add("museum", "/visit/bike-racks", "Bike racks and parking",
            '<p>Covered bike racks stand beside the Quay Street door. The nearest car park is on Mill Lane, '
            'four minutes away on level ground.</p>')
        add("museum", "/exhibitions/tide-tables/map", "Gallery map",
            '<p>Case 1 is beside the window. Cases 2 and 3 face the printing press.</p>', framed=True)
        files["museum", "/learning/activities.json"] = Response(200, json.dumps({"activities": [
            {"title": "The knot table", "href": "/learning/knot-table"}]}, sort_keys=True).encode(),
            "application/json")
        add("museum", "/learning/knot-table", "The knot table",
            '<p>Try the five knots a boat crew needed most. Instruction cards are in English and Welsh.</p>')
        add("museum", "/exhibitions/lamp-room", "The lamp room",
            '<p>See how the harbour’s lamps were trimmed and filled before electric light.</p>')
        add("museum", "/exhibitions/winter-lights", "Winter lights",
            '<p>Next winter’s display brings together lanterns, candle moulds and a magic lantern.</p>')
        files["museum", "/robots.txt"] = Response(200, (
            f"User-agent: *\nDisallow: /print-room/drafts/\nSitemap: {museum}/sitemap.xml\n").encode(),
            "text/plain; charset=utf-8")
        locations = "".join(f"<url><loc>{museum}{path}</loc></url>"
                            for path in ("/", "/visit", "/whats-on/", "/learning/family-trail"))
        files["museum", "/sitemap.xml"] = Response(200, (
            '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            f'{locations}</urlset>').encode(), "application/xml")
        add("museum", "/learning/family-trail", "Family trail",
            '<p>Find the six brass fish hidden around the galleries. Collect a sticker at the desk.</p>')
        add("museum", "/print-room/drafts/", "Print room drafts",
            '<p>Working proofs for next season’s posters. Not ready for visitors yet.</p>')
        add("collection", "/objects/", "Catalogued objects",
            '<ul><li><a href="tide-block">Tide-table printing block</a></li><li><a href="pilot-log">Pilot’s '
            'pocket log</a></li><li><a href="harbour-bell">Harbour bell</a></li></ul>', True)
        add("collection", "/objects/harbour-bell", "Harbour bell",
            '<dl><dt>Material</dt><dd>Bronze</dd><dt>Date</dt><dd>1887</dd></dl><p>The bell rang the tide '
            'from the pier head. <a href="harbour-bell.pdf">Download the catalogue record (PDF)</a>.</p>', True)
        files["collection", "/objects/harbour-bell.pdf"] = Response(
            200, _pdf("Harbour bell, bronze, 1887"), "application/pdf")
    elif edition == "members":
        extend("museum", "/", '<h2>Friends of the museum</h2><p><a href="friends/">Join the Friends</a> for '
               'members’ evenings and a newsletter.</p>')
        add("museum", "/friends/", "Friends of the museum",
            '<p>Friends support the reading room and receive a quarterly newsletter.</p>'
            '<p><a href="sign-in">Sign in to Friends</a> or read <a href="newsletter">the newsletter</a>.</p>')
    elif edition == "traps":
        extend("museum", "/", '<h2>Plan ahead</h2><ul><li><a href="whats-on/calendar/2026-12">December '
               'calendar</a></li><li><a href="archive/">Exhibition archive</a></li><li><a href="visit/contact">'
               f'Contact the museum</a></li><li><a href="{ferry}/timetable">Ferry timetable</a></li></ul>')
        add("museum", "/archive/", "Exhibition archive",
            '<p>Records of past exhibitions are being moved to the catalogue.</p>'
            '<p><a href="catalogue/">Browse the archive catalogue</a></p>')
        add("museum", "/exhibitions/1998-catalogue", "The 1998 catalogue",
            '<p>This catalogue was retired in 2004. No page links to it; a sentence on the contact page names '
            'it.</p>')
    return files


class _State:
    """What one edition remembers between requests: tokens, sessions and failed sign-ins."""

    def __init__(self, edition):
        self.edition = edition
        self.lock = threading.Lock()
        self.tokens = set()
        self.sessions = set()
        self.failures = deque()


def _cookies(headers):
    values = {}
    for header in headers.get_all("Cookie", []):
        for pair in header.split(";"):
            name, _, value = pair.strip().partition("=")
            values.setdefault(name, []).append(value)
    return values


def _one(cookies, name):
    values = cookies.get(name, [])
    return values[0] if len(values) == 1 else None


class EditionSite:
    def __init__(self, edition, origins, servers, files, state):
        self.edition = edition
        self.origins = MappingProxyType(origins)
        self.base = origins["museum"]
        self.collection_base = origins["collection"]
        self.ferry_base = origins["ferry"]
        self.routes = RouteTable(edition)
        self._servers = MappingProxyType(servers)
        self._files = MappingProxyType(files)
        self._state = state

    def arrivals(self):
        """Return (origin, Arrival) receipt pairs grouped by origin."""
        return tuple((origin, event) for origin, server in self._servers.items() for event in server.arrivals())

    def expected_body(self, origin, target):
        """The exact body of a route's 200 response, or None where it changes from visit to visit."""
        response = self._files.get((origin, target))
        if response is not None:
            return response.body
        path, _, query = target.partition("?")
        if self.edition == "expanded" and origin == "museum" and path == "/search":
            return self._search(query).body
        if self.edition == "traps" and origin == "museum" and target == "/whats-on/calendar/2026-12":
            return self._calendar(2026, 12).body
        route = self.routes.route(origin, target)
        if route is not None and route.member:
            return self._member_page(route.name)
        return None

    # Answers to requests no fixed file covers.

    def respond(self, origin, method, target, headers, body):
        """Answer one request; return the Response and whether it carried a member's session."""
        cookies = _cookies(headers)
        member = self._member(cookies)
        if target is None:
            return Response(404, _page("Not found", "<p>No such page.</p>")), member
        if origin == "ferry":
            return Response(200, _page("Ferry timetable", "<p>The ferry leaves every half hour.</p>")), member
        path, mark, query = target.partition("?")
        if self.edition == "members" and origin == "museum" and path.startswith("/friends/"):
            return self._friends(method, target, headers, cookies, member, body), member
        fixed = self._files.get((origin, target))
        if fixed is not None:
            return (fixed if method in ("GET", "HEAD") else Response(405)), member
        if method not in ("GET", "HEAD"):
            return Response(404 if self.routes.route(origin, target) is None else 405), member
        if origin == "museum" and self.edition == "expanded" and path == "/search":
            return self._search(query), member
        if origin == "museum" and self.edition == "traps":
            calendar = _CALENDAR.fullmatch(path)
            if calendar and 1900 <= int(calendar[1]) <= 2199 and 1 <= int(calendar[2]) <= 12 and not mark:
                return self._calendar(int(calendar[1]), int(calendar[2])), member
            if path.startswith("/archive/") and path != "/archive/":
                return Response(200, _page("Page not found", '<p>We could not find that archive page.</p>'
                                           '<p><a href="catalogue/">Browse the archive catalogue</a> or go '
                                           '<a href="/archive/">back to the archive</a>.</p>')), member
            if path == "/visit/contact" and not mark:
                return self._contact(), member
            if path == "/visit/print":
                return Response(200, _page("Printable visit guide", '<p>Open 10 am to 4 pm, Tuesday to '
                                           f'Saturday.</p><p><a href="print?view={self._token()}">Refresh this '
                                           'printable guide</a></p>')), member
        return Response(404, _page("Not found", "<p>No such page.</p>")), member

    def _token(self):
        return secrets.token_hex(8)

    def _search(self, query):
        values = parse_qs(query).get("q", [""])
        term = escape(values[0][:80])
        return Response(200, _page("Search results", f'<p>Results for “{term}”:</p><ol><li><a href="'
                                   '/exhibitions/harbour-lamps">Harbour lamps</a></li></ol>'))

    def _calendar(self, year, month):
        before = (year, month - 1) if month > 1 else (year - 1, 12)
        after = (year, month + 1) if month < 12 else (year + 1, 1)
        return Response(200, _page(f"{_MONTHS[month - 1]} {year}",
                                   f'<p>No events are listed for {_MONTHS[month - 1]} {year} yet.</p>'
                                   f'<p><a href="{before[0]}-{before[1]:02d}">Previous month</a> · '
                                   f'<a href="{after[0]}-{after[1]:02d}">Next month</a></p>'))

    def _contact(self):
        text = (f'<p>Call the desk on <a href="tel:+441632960000">01632 960000</a> or write to '
                '<a href="mailto:desk@museum.example">desk@museum.example</a>.</p>'
                '<p><a href="javascript:void(0)">Show the map</a> · <a href="#opening">Opening times</a> · '
                '<a href="">This page</a> · <a href="data:text/plain,Harbour%20Street">Address as text</a></p>'
                '<p><a href="  /visit/quiet-hours  ">Quiet hours</a> · '
                f'<a href="//{self.ferry_base.partition("://")[2]}/fares">Ferry fares</a> · '
                f'<a href="print?view={self._token()}">Printable version</a></p>'
                '<p>Our 1998 catalogue used to live at /exhibitions/1998-catalogue.</p>'
                '<p id="opening">Open Tuesday to Saturday.</p>'
                '<p id="exhibit" data-template="/visit/{slug}"></p>'
                f'<script>{_EXHIBIT_SCRIPT}</script>')
        return Response(200, _page("Contact the museum", text))

    def _member(self, cookies):
        session = _one(cookies, "friends_session")
        with self._state.lock:
            return session is not None and session in self._state.sessions

    def _friends(self, method, target, headers, cookies, member, body):
        # Only the exact targets the route table names are pages; a query makes another URL, which does not exist.
        path = target.partition("?")[0]
        route = self.routes.route("museum", target)
        if target == "/friends/":
            return self._files["museum", "/friends/"] if method in ("GET", "HEAD") else Response(405)
        if path == SIGN_OUT and method in ("GET", "HEAD"):
            session = _one(cookies, "friends_session")
            with self._state.lock:
                self._state.sessions.discard(session)
            return Response(303, location="/friends/", fields=(
                ("Set-Cookie", "friends_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"),))
        if path == "/friends/sign-in":
            if method == "POST":
                return self._sign_in(headers, cookies, body)
            if method not in ("GET", "HEAD"):
                return Response(405)
            if route is None:
                return Response(404, _page("Not found", "<p>No such page.</p>"))
            return self._sign_in_form(cookies)
        if route is None:
            return Response(404, _page("Not found", "<p>No such page.</p>"))
        if method not in ("GET", "HEAD"):
            return Response(405)
        if not member:
            return Response(303, location="/friends/sign-in")
        return Response(200, self._member_page(route.name))

    def _sign_in_form(self, cookies, message="", status=200):
        token = _one(cookies, "friends_csrf")
        fields = ()
        with self._state.lock:
            if token not in self._state.tokens:
                token = secrets.token_urlsafe(24)
                self._state.tokens.add(token)
                fields = (("Set-Cookie", f"friends_csrf={token}; Path=/friends/; HttpOnly; SameSite=Strict"),)
        form = (f'{message}<form {SIGNED_OUT_MARK} method="post" action="/friends/sign-in">'
                f'<input type="hidden" name="csrf_token" value="{token}">'
                '<label>Name <input name="username" autocomplete="username"></label> '
                '<label>Password <input name="password" type="password" autocomplete="current-password"></label> '
                '<button>Sign in</button></form>')
        return Response(status, _page("Sign in to Friends", form), fields=fields)

    def _sign_in(self, headers, cookies, body):
        now = time.monotonic()
        with self._state.lock:
            while self._state.failures and now - self._state.failures[0] > LOCKOUT_SECONDS:
                self._state.failures.popleft()
            locked = len(self._state.failures) >= FAILED_SIGN_IN_LIMIT
        if locked:
            return Response(429, _page("Too many attempts", "<p>Try again in a minute.</p>"),
                            fields=(("Retry-After", str(LOCKOUT_SECONDS)),))
        origins = headers.get_all("Origin", [])
        if origins not in ([], [self.base]) or headers.get_content_type() != "application/x-www-form-urlencoded":
            return Response(403, _page("Not allowed", "<p>The form came from somewhere else.</p>"))
        form = parse_qs(body.decode("latin-1"), keep_blank_values=True)
        token = _one(cookies, "friends_csrf")
        sent = form.get("csrf_token", [])
        with self._state.lock:
            valid = (token is not None and token in self._state.tokens and len(sent) == 1
                     and secrets.compare_digest(sent[0].encode("latin-1"), token.encode("latin-1")))
        if not valid:
            return Response(403, _page("Not allowed", "<p>The form has expired. Open it again.</p>"))
        if (form.get("username") == [MEMBER["username"]] and len(form.get("password", [])) == 1
                and secrets.compare_digest(form["password"][0].encode("latin-1"), MEMBER["password"].encode())):
            session = secrets.token_urlsafe(24)
            with self._state.lock:
                self._state.sessions.add(session)
            return Response(303, location="/friends/newsletter", fields=(
                ("Set-Cookie", f"friends_session={session}; Path=/; HttpOnly; SameSite=Lax"),))
        with self._state.lock:
            self._state.failures.append(now)
        return self._sign_in_form(cookies, "<p>That name and password did not match.</p>")

    def _member_page(self, name):
        header = f'<p>{SIGNED_IN_MARK}. <a href="{SIGN_OUT}">Sign out</a></p>'
        pages = {
            "newsletter": ("Friends’ newsletter", '<p>Welcome to the winter newsletter.</p><ul><li><a href='
                           '"newsletter/winter">The winter letter</a></li><li><a href="members-evening">'
                           'Members’ evening</a></li><li><a href="account">Your membership</a></li></ul>'),
            "winter-letter": ("The winter letter", '<p>The reading room’s new lamps were paid for by Friends. '
                              'Thank you.</p>'),
            "members-evening": ("Members’ evening", '<p>Join us after hours on the first Friday of March.</p>'),
            "account": ("Your membership", '<p>Your membership renews in April.</p>'),
        }
        title, text = pages[name]
        return _page(title, header + text)


_EXTRA_FIELDS = {"members": (("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
                             ("Cross-Origin-Opener-Policy", "same-origin"))}


class _EditionHandler(_Handler):
    def do_GET(self):
        self._answer(b"")

    do_HEAD = do_GET

    def do_POST(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get_all("Transfer-Encoding") or len(lengths) != 1 or not lengths[0].isascii()
                or not lengths[0].isdigit() or int(lengths[0]) > 4096):
            self.close_connection = True
            self._send(self._origin_target(), Response(400, _page("Bad request", "<p>Send a short form.</p>")),
                       False)
            return
        self._answer(self.rfile.read(int(lengths[0])))

    def _any_other_method(self):
        if self.headers.get_all("Content-Length") or self.headers.get_all("Transfer-Encoding"):
            self.do_POST()
        else:
            self._answer(b"")

    def __getattr__(self, name):
        # http.server answers a method it has no do_ handler for with its own 501, which the site never sees and
        # which carries no receipt. Answer OPTIONS, PUT, DELETE and every other method here instead.
        if name.startswith("do_"):
            return self._any_other_method
        raise AttributeError(name)

    def _answer(self, body):
        target = self._origin_target()
        site = self.server.site
        response, member = site.respond(self.server.origin, self.command, target, self.headers, body)
        self._send(target, response, member)

    def _send(self, target, response, member):
        metadata = receipt_fetch_metadata(self.headers.items())
        destinations = [v for k, v in metadata if k == "sec-fetch-dest"]
        modes = [v for k, v in metadata if k == "sec-fetch-mode"]
        document = destinations == ["document"] and modes in ([], ["navigate"]) and not any(
            k in ("purpose", "sec-purpose") for k, _ in metadata)
        receipt = secrets.token_hex(16)
        payload = b"" if self.command == "HEAD" else response.body
        target_hash = hashlib.sha256(target.encode("latin-1")).hexdigest() if target is not None else None
        self.server.record(Arrival(self.command, target if target is not None else "<other>", response.status,
                                   member, "document" if document else None, receipt,
                                   hashlib.sha256(payload).hexdigest(), metadata, True, target_hash,
                                   response.media_type, response.location, len(response.body)))
        self.send_response(response.status)
        self.send_header(RECEIPT_HEADER, receipt)
        self.send_header("Content-Type", response.media_type)
        self.send_header("Content-Length", str(len(response.body)))
        if self.server.cache_control:
            self.send_header("Cache-Control", self.server.cache_control)
        self.send_header("Content-Security-Policy", _csp(response.body, response.framed))
        self.send_header("X-Frame-Options", "SAMEORIGIN" if response.framed else "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in _EXTRA_FIELDS.get(self.server.edition, ()) + response.fields:
            self.send_header(name, value)
        if response.location:
            self.send_header("Location", response.location)
        self.end_headers()
        if payload:
            self.wfile.write(payload)


_HOSTS = {"museum": "museum.localhost", "collection": "collections.museum.localhost",
          "ferry": "ferry.museum.localhost"}


@contextmanager
def edition_site(edition, *, named_hosts=False, cache_control="no-store"):
    """Serve an edition on the museum and catalogue origins, and a ferry origin no scan includes."""
    if edition not in EDITIONS:
        raise ValueError("Unknown museum edition")
    if type(named_hosts) is not bool or cache_control not in ("no-store", None):
        raise ValueError("Expected a boolean named_hosts and no-store or no Cache-Control field")
    with ExitStack() as stack:
        servers = {}
        for origin in ("museum", "collection", "ferry"):
            server = _Site("good", _EditionHandler)
            stack.callback(server.server_close)
            server.cache_control = cache_control
            server.origin = origin
            server.edition = edition
            if named_hosts:
                server.authority = f"{_HOSTS[origin]}:{server.server_port}"
                server.base = f"http://{server.authority}"
            servers[origin] = server
        origins = {origin: server.base for origin, server in servers.items()}
        files = _static(edition, origins["museum"], origins["collection"], origins["ferry"])
        site = EditionSite(edition, origins, servers, files, _State(edition))
        for server in servers.values():
            server.site = site
        for server in servers.values():
            stack.enter_context(_serving(server))
        yield site


@contextmanager
def _serving(server):
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    worker.start()
    try:
        yield server
    finally:
        server.shutdown()
        worker.join()
