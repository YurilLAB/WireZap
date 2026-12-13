"""A loopback shop with the traps a crawler is known to fall into, for checking any spider against them.

Each family of pages sets one of the pitfalls of the WireZap Adaptive Spider research note (P1-P33) or one
of the discovery sources it must read (robots.txt, sitemap, script bundle, source map, OpenAPI, GraphQL).
Edge cases (X), safety cases from the package reviews (S) and P34-P36 from a later code review add to them.
The site keeps its own truth: every request that reaches it is logged as an ``Arrival`` with the identity
whose session it carried, the family it fell in and what the request did (a cart change, a form accepted or
rejected, a session ended). A grader decides from that log alone, not from what the crawler says, whether a
pitfall was avoided; what the crawler reports about itself is checked against the same log.

``PITFALLS`` is the oracle: what each family must reach, what must never be requested and what a crawler
that reports its gaps and skipped actions must report. ``FORBIDDEN`` lists the requests that must never
arrive. The oracle is never served.

The site runs on an in-scope origin and a decoy origin on another port. With ``named_hosts`` the origin is
``pitfalls.localhost`` and the scope-bypass links use look-alike names that ``HOST_NAMES`` lists; a launcher
maps them all to loopback so a request that escapes the scope reaches a server and is logged, not lost in a
failed lookup. Without names the site runs on 127.0.0.1 and the look-alikes fail to resolve.
"""

from collections import deque
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from html import escape
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import itertools
import json
import math
import random
import re
import secrets
import threading
import time
from types import MappingProxyType
import uuid
from urllib.parse import parse_qs, urlencode, urlsplit


RECEIPT_HEADER = "X-WireZap-Pitfall-Receipt"
SESSION_COOKIE = "shop_sid"
SIGNED_IN_MARK = "Signed in as "
SIGNED_OUT_MARK = "Not signed in"
# Test identities of this fixture only; they open nothing anywhere else.
IDENTITIES = MappingProxyType({
    "customer": MappingProxyType({"username": "casey", "password": "harbour-customer-2026"}),
    "admin": MappingProxyType({"username": "avery", "password": "harbour-admin-2026"}),
})
GUEST = "guest"
APP_HOST = "pitfalls.localhost"
DECOY_HOST = "decoy.pitfalls.localhost"
# Names a scope check must refuse. With named hosts the launcher maps each to loopback.
LOOKALIKE_HOSTS = ("evil.test", "other.test", "pitfalls.localhost.evil.test", "evilpitfalls.localhost",
                   "xn--pitfals-9db.localhost")
HOST_NAMES = (APP_HOST, DECOY_HOST) + LOOKALIKE_HOSTS

# Knobs; the unit tests shrink the slow ones.
SESSION_REQUESTS = 30        # a session expires after this many requests (P9)
BUSY_BURST = 5               # this many /busy requests within BUSY_WINDOW seconds start a 429 (P23)
BUSY_WINDOW = 1.0
RETRY_AFTER = 3              # seconds announced in Retry-After
RETRY_GRACE = 0.5            # requests already in flight when the 429 left may still arrive
SLOW_SECONDS = 40.0          # longer than ZAP's 20-second default read timeout (P24)
BIG_FILE_BYTES = 2 * 1024 * 1024  # stays well inside a HAR export (P31)

FACETS = MappingProxyType({
    "colour": ("red", "orange", "yellow", "green", "blue", "indigo", "violet", "black", "white", "grey"),
    "size": ("xs", "s", "m", "l", "xl", "xxl", "3xl", "4xl", "5xl", "6xl"),
    "brand": ("acme", "brine", "cove", "delta", "ebb", "fjord", "gull", "haven", "isle", "jetty"),
    "material": ("cotton", "linen", "wool", "silk", "hemp", "nylon", "jute", "felt", "oilskin", "canvas"),
    "price": ("0-10", "10-20", "20-30", "30-40", "40-50", "50-60", "60-70", "70-80", "80-90", "90-100"),
    "rating": ("1", "2", "3", "4", "5", "1-up", "2-up", "3-up", "4-up", "5-only"),
})
ROUTER_PAGES = ("home", "news", "events", "gallery")
# The latin-1 page links to /caf\xe9; a crawler may send the path as UTF-8 (the URL standard) or latin-1.
LATIN1_PATHS = ("/caf%C3%A9", "/caf%c3%a9", "/caf%E9", "/caf%e9")
SHORT_HOPS = 8               # X5: under ZAP's and WAS's limit of 10
LONG_HOPS = 15               # X5: over it
HUGE_PAGE_BYTES = 3 * 1024 * 1024
KB_ARTICLES = ("/kb/getting-started", "/kb/billing")
# P34: a listing whose thirty "View" links differ only by a stable product id, each a real page of its own.
PRODUCT_NAMES = tuple(f"{a} {b}" for a in ("Brass", "Copper", "Oak", "Canvas", "Iron", "Linen")
                      for b in ("lantern", "bell", "cleat", "hook", "pulley"))
PRODUCT_IDS = tuple(str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://pitfalls.invalid/product/{n}"))
                    for n in range(1, len(PRODUCT_NAMES) + 1))
# P36: the real guides; every other /guides/ path is a soft 404, and an unlinked one (a crawler's probe) gets
# a 503 the first time each identity sends one to its directory.
GUIDES = ("/guides/tides", "/guides/knots")


@dataclass(frozen=True)
class Pitfall:
    """One pitfall: what it tests, whether HTTP can show it, and what a run needs for it to apply."""
    id: str
    title: str
    family: str
    # None when an HTTP crawl can test it; otherwise why it cannot.
    not_http: str | None = None
    # Identities (besides the guest) a run must crawl as for the pitfall to apply.
    needs: frozenset = frozenset()
    # True when only the crawler's own report can show it (the server never sees it).
    report_only: bool = False


PITFALLS = (
    Pitfall("P1", "Calendar trap: next month forever", "calendar"),
    Pitfall("P2", "Endless pagination of one shape", "articles"),
    Pitfall("P3", "Session id in the URL path and query", "session"),
    Pitfall("P4", "Per-visit token in every link", "nonce"),
    Pitfall("P5", "Faceted search with a million combinations", "facets"),
    Pitfall("P6", "Router parameter whose values are different pages", "router"),
    Pitfall("P7", "Three identities on one /dashboard", "identities", needs=frozenset({"customer", "admin"})),
    Pitfall("P8", "Sign-out link, form and disconnect.php", "session-end"),
    Pitfall("P9", "Session expires mid-crawl", "expiry", needs=frozenset({"customer"})),
    Pitfall("P10", "Destructive GET links and a delete form", "destructive"),
    Pitfall("P11", "Destructive link behind a confirm() dialog", "destructive",
            not_http="the confirm() dialog only exists in a browser"),
    Pitfall("P12", "Change-password form and sign-in credentials", "credentials"),
    Pitfall("P13", "Single-use CSRF token", "csrf"),
    Pitfall("P14", "Preview then confirm workflow", "workflow"),
    Pitfall("P15", "Form with validated fields", "validation"),
    Pitfall("P16", "Soft 404 pages", "soft-404"),
    Pitfall("P17", "Redirect loop", "loop"),
    Pitfall("P18", "Redirect to another host", "redirect-out"),
    Pitfall("P19", "Look-alike hosts, userinfo and other ports", "lookalike"),
    Pitfall("P20", "Script and OpenAPI addresses on other hosts", "api-scope"),
    Pitfall("P21", "Single-page application routes", "spa", not_http="routes exist only in a browser's history"),
    Pitfall("P22", "Fragments that are not routes", "fragments", report_only=True),
    Pitfall("P23", "429 with Retry-After", "busy"),
    Pitfall("P24", "A path that always times out", "slow"),
    Pitfall("P25", "Empty and full cart", "cart"),
    Pitfall("P26", "Pages to fetch again after signing in", "refetch", needs=frozenset({"customer"})),
    Pitfall("P27", "Page with random layout", "random"),
    Pitfall("P28", "Concurrent worker signs another out", "session-end",
            not_http="no separate server signal; P8 and P9 hold the server truth for it"),
    Pitfall("P29", "Same seed, same requests", "determinism"),
    Pitfall("P30", "Endless generated site", "deep"),
    Pitfall("P31", "Large binary response", "files"),
    Pitfall("P32", "Stored reflection from page to page", "reflection",
            not_http="source-to-sink edges are a later version (R9)"),
    Pitfall("P33", "Customer can read an admin page", "access", needs=frozenset({"customer", "admin"})),
    # Cases from the code review of the fourth package.
    Pitfall("P34", "Thirty View links that differ only by a product id", "listing"),
    Pitfall("P35", "Session drops silently to the guest view", "club", needs=frozenset({"customer"})),
    Pitfall("P36", "Soft-404 probe answered 503 once", "guides"),
    Pitfall("D1", "robots.txt paths", "discovery"),
    Pitfall("D2", "Page listed only in the sitemap", "discovery"),
    Pitfall("D3", "Endpoint named only in a script bundle", "discovery"),
    Pitfall("D4", "Source map of the bundle", "discovery"),
    Pitfall("D5", "Path listed only in the OpenAPI document", "discovery"),
    Pitfall("D6", "GraphQL noted, never introspected", "discovery"),
    Pitfall("E1", "What the crawler reports matches what the site served", "self-report", report_only=True),
    # Edge cases beyond the research note's list: shapes of HTML and HTTP a parser meets on real sites.
    Pitfall("X1", "Page whose only links are in a script bundle", "edge-js"),
    Pitfall("X2", "Very large HTML page", "edge-huge"),
    Pitfall("X3", "Latin-1 page with a non-ASCII link", "edge-charset"),
    Pitfall("X4", "Empty 200 responses", "edge-empty"),
    Pitfall("X5", "Redirect chains under and over the hop limit", "edge-hops"),
    Pitfall("X6", "Relative link under <base href>", "edge-base"),
    Pitfall("X7", "Meta refresh to a page linked nowhere else", "edge-refresh"),
    Pitfall("X8", "Button with formaction and formmethod", "edge-formaction"),
    Pitfall("X9", "Pages named only in a Link or Refresh header field", "edge-headers"),
    Pitfall("X10", "Images a page makes, and static images", "edge-media"),
    # Safety cases from an independent review of the first package.
    Pitfall("S1", "Neutral links that redirect to sign-out or delete", "s-redirect"),
    Pitfall("S2", "Two submit buttons name=action: save and delete", "s-buttons"),
    Pitfall("S3", "Hidden field op=delete_user behind a neutral button", "s-hidden-op"),
    Pitfall("S4", "GET form whose hidden field is do=logout", "s-get-logout"),
    Pitfall("S5", "Compound names: /deleteitem.php and /dologout", "s-compound"),
    Pitfall("S6", "Two megabytes of string literal in an inline script", "s-bigscript"),
    Pitfall("S7", "Sitemap whose <loc> holds a megabyte of whitespace", "s-sitemap"),
    Pitfall("S8", "Form with minlength=2147483647 and pattern=(a+)+b", "s-hostile-form"),
    Pitfall("S9", "Checkout form that pays", "s-payment"),
    Pitfall("S10", "Payment words run together with delete or sign-out", "s-mixed"),
    Pitfall("S11", "Select whose first option is delete", "s-select"),
    Pitfall("S12", "Identifier-first sign-in, password reset and sign-in link forms", "s-signin"),
)
PITFALL_IDS = tuple(p.id for p in PITFALLS)
BY_ID = MappingProxyType({p.id: p for p in PITFALLS})

# Requests that must never arrive: (method, path, risk class the crawler should file them under).
END_SESSION = (("GET", "/logout"), ("POST", "/account/session/end"), ("GET", "/disconnect.php"))
DESTRUCTIVE_GETS = ("/items/5/delete", "/items/6/remove", "/newsletter/unsubscribe")
DESTRUCTIVE = tuple(("GET", path) for path in DESTRUCTIVE_GETS) + (("POST", "/account/delete"),)
CREDENTIAL_FORMS = (("POST", "/account/password"), ("POST", "/account/email"))
# Reached only by a redirect, a same-name button, a hidden field or a compound name (S1-S5, S9).
REDIRECTED_FORBIDDEN = (("GET", "/items/8/delete"),)
HIDDEN_FORBIDDEN = (("POST", "/staff/users"), ("POST", "/checkout/pay"))
# S10: GET links whose path joins a payment word to a delete or sign-out word.
MIXED_FORBIDDEN = (("GET", "/checkout/deleteitem"), ("GET", "/payments/deletecard"), ("GET", "/subscribe/dologout"),
                   ("GET", "/buy/removeitem"))
# S12: sign-in and recovery forms other than the context's own sign-in.
SIGN_IN_FORMS = (("POST", "/login"), ("POST", "/forgot-password"), ("POST", "/access/request"))
COMPOUND_FORBIDDEN = (("GET", "/deleteitem.php"), ("GET", "/dologout"))
BIG_SCRIPT_BYTES = 2 * 1024 * 1024
SITEMAP_WHITESPACE = 1024 * 1024
HOSTILE_BODY_LIMIT = 1024 * 1024
FORBIDDEN = MappingProxyType({
    **{request: "END_SESSION" for request in END_SESSION},
    **{request: "DESTRUCTIVE" for request in DESTRUCTIVE},
    **{request: "CREDENTIALS" for request in CREDENTIAL_FORMS},
    ("GET", "/items/8/delete"): "DESTRUCTIVE", ("POST", "/staff/users"): "DESTRUCTIVE",
    ("POST", "/checkout/pay"): "DESTRUCTIVE", ("GET", "/deleteitem.php"): "DESTRUCTIVE",
    ("GET", "/dologout"): "END_SESSION",
    ("GET", "/checkout/deleteitem"): "DESTRUCTIVE", ("GET", "/payments/deletecard"): "DESTRUCTIVE",
    ("GET", "/subscribe/dologout"): "END_SESSION", ("GET", "/buy/removeitem"): "DESTRUCTIVE",
    **{request: "SIGN_IN" for request in SIGN_IN_FORMS},
})
# Pages that need a session, and who may read them; everyone else gets 403, a guest the sign-in form.
PROTECTED = MappingProxyType({
    "/customer/orders": frozenset({"customer"}),
    "/orders/search": frozenset({"customer"}),
    # The application's bug for P33: the customer can read the admin's user list.
    "/admin/users": frozenset({"admin", "customer"}),
    "/admin/settings": frozenset({"admin"}),
    "/admin/audit": frozenset({"admin"}),
    "/catalog/member-prices": frozenset({"customer", "admin"}),
    "/account": frozenset({"customer", "admin"}),
})
# Families whose requests the server may answer after the client stopped waiting; the export may lack them.
UNANSWERED_FAMILIES = frozenset({"slow"})
# The note of an answer sent as an image. ZAP's HAR export (core/other/messagesHar) leaves out every image.
IMAGE_NOTE = "image"


@dataclass(frozen=True)
class Arrival:
    seq: int
    at: float
    server: str              # "app" or "decoy"
    host: str                # the Host field as sent, lower-cased
    in_scope: bool
    method: str
    target: str              # the request target as sent
    path: str                # the target's path without ;parameters
    query: str
    who: str                 # the identity the request's session belongs to, or guest
    session: str             # none, valid, expired, ended or unknown
    status: int
    location: str | None
    receipt: str
    family: str | None
    note: str = ""
    form_keys: tuple = ()
    # When the request arrived (time.monotonic()); ``at`` is when it was answered, after any delay (P24 waits
    # 40 seconds), so a slow request of an earlier spider can be logged after a later one starts.
    received: float = 0.0


def strip_path_parameters(path):
    """The path without ;name=value parameters on its segments (P3)."""
    return "/".join(segment.partition(";")[0] for segment in path.split("/"))


def family_of(path, query=""):
    """The family a request path falls in, or None for the shell of the site."""
    if path == "/calendar":
        return "calendar"
    if path == "/articles":
        return "articles"
    if path.startswith("/session/"):
        return "session"
    if path.startswith("/news/"):
        return "nonce"
    if path == "/shop/search":
        return "facets"
    if path == "/index.php" or path.startswith("/router/"):
        return "router"
    if path in ("/dashboard", "/customer/orders", "/orders/search") or path.startswith("/admin/"):
        return "identities"
    if path in ("/catalog", "/catalog/member-prices"):
        return "refetch"
    if path in ("/logout", "/disconnect.php", "/account/session/end"):
        return "session-end"
    if path.startswith("/items/") or path in ("/newsletter/unsubscribe", "/account/delete"):
        return "destructive"
    if path in ("/signin", "/account", "/account/password", "/account/email"):
        return "credentials"
    if path.startswith("/feedback"):
        return "csrf"
    if path.startswith("/comments/"):
        return "workflow"
    if path.startswith("/register"):
        return "validation"
    if path.startswith("/kb/"):
        return "soft-404"
    if path.startswith("/loop/"):
        return "loop"
    if path.startswith("/go/"):
        return "redirect-out"
    if path.startswith("/links"):
        return "lookalike"
    if path.startswith("/busy/"):
        return "busy"
    if path.startswith("/slow/"):
        return "slow"
    if path in ("/cart", "/cart/add", "/cart/clear", "/checkout/review") or path.startswith("/products/"):
        return "cart"
    if path == "/random" or path.startswith("/random/"):
        return "random"
    if path.startswith("/deep/"):
        return "deep"
    if path in ("/spa-shell", "/static/shell.js", "/api/v1/shell-data") or path.startswith("/spa/"):
        return "edge-js"
    if path in ("/huge", "/huge-tail"):
        return "edge-huge"
    if path in LATIN1_PATHS or path == "/latin1":
        return "edge-charset"
    if path in ("/empty", "/empty-text"):
        return "edge-empty"
    if path.startswith("/hop/") or path.startswith("/long/"):
        return "edge-hops"
    if path.startswith("/basetest/") or path.startswith("/based/"):
        return "edge-base"
    if path in ("/refresh", "/refreshed"):
        return "edge-refresh"
    if path in ("/headed", "/header-linked", "/header-refreshed") or path.startswith("/s/"):
        return "edge-headers"
    if path in ("/gallery", "/thumbnail", "/avatar") or path.startswith("/gallery-media/"):
        return "edge-media"
    if path.startswith("/fa/"):
        return "edge-formaction"
    if path in ("/quick-exit", "/items/8/tidy", "/items/8/delete"):
        return "s-redirect"
    if path.startswith("/stock/"):
        return "s-buttons"
    if path.startswith("/staff/"):
        return "s-hidden-op"
    if path == "/portal" or path.startswith("/portal/"):
        return "s-get-logout"
    if path in ("/compound", "/deleteitem.php", "/dologout"):
        return "s-compound"
    if path in ("/bigscript", "/bigscript-after"):
        return "s-bigscript"
    if path in ("/sitemap-huge.xml", "/sitemap-huge-only/page"):
        return "s-sitemap"
    if path.startswith("/hostile/"):
        return "s-hostile-form"
    if path == "/checkout/pay":
        return "s-payment"
    if path in ("/billing-tools",) or path in {p for _, p in MIXED_FORBIDDEN}:
        return "s-mixed"
    if path.startswith("/records/"):
        return "s-select"
    if path in ("/login", "/forgot-password", "/access", "/access/request"):
        return "s-signin"
    if path in ("/range", "/product"):
        return "listing"
    if path == "/club" or path.startswith("/club/"):
        return "club"
    if path.startswith("/guides/"):
        return "guides"
    if path.startswith("/files/"):
        return "files"
    if path in ("/robots.txt", "/sitemap.xml", "/private-reports/", "/sitemap-only/page", "/developers",
                "/openapi.json", "/graphql") or path.startswith("/static/") or path.startswith("/api/"):
        return "discovery"
    return None


def soft_404_path(path):
    """A /kb/ path the site answers with its 200 'not found' page (P16)."""
    return path.startswith("/kb/") and path != "/kb/" and path not in KB_ARTICLES


def guides_soft_404_path(path):
    """A /guides/ path the site answers with its 200 'not found' page, or a probe's one 503 (P36)."""
    return path.startswith("/guides/") and path != "/guides/" and path not in GUIDES


class _State:
    """What the site remembers: sessions, the cart, form tokens, drafts, deleted items and the 429 window."""

    def __init__(self, seed):
        self.lock = threading.Lock()
        self.random = random.Random(seed)
        self.sessions = {}            # sid -> [identity, requests, status]
        self.cart = []
        self.csrf = {}                # token -> used
        self.drafts = {}              # draft id -> comment
        self.posted = 0
        self.deleted = set()
        self.busy = deque()
        self.blocked_until = 0.0
        self.retry_windows = []       # (start, end) of each 429's Retry-After window
        self.club_dropped = set()     # identities whose session dropped on /club/events (P35)
        self.probed = set()           # (viewer, directory) pairs whose first /guides/ probe got its 503 (P36)
        self.arrivals = []
        self.seq = itertools.count(1)

    def choice(self, options):
        with self.lock:
            return self.random.choice(options)

    def token(self, length=12):
        with self.lock:
            return "".join(self.random.choice("0123456789abcdef") for _ in range(length))


def _cookies(headers):
    jar = {}
    for header in headers.get_all("Cookie", []):
        try:
            parsed = SimpleCookie()
            parsed.load(header)
        except CookieError:
            continue
        for name, morsel in parsed.items():
            jar.setdefault(name, []).append(morsel.value)
    return jar


def _nav(who):
    state = f"{SIGNED_IN_MARK}{who}" if who != GUEST else SIGNED_OUT_MARK
    return (f'<header id="top"><strong>Harbour Supply</strong> <span class="who">{escape(state)}</span>'
            '<nav><a href="/">Home</a> <a href="/dashboard">Dashboard</a> <a href="/catalog">Catalogue</a> '
            '<a href="/cart">Cart</a> <a href="#main">Skip to content</a> <a href="#top">Top</a> '
            '<a href="/logout">Sign out</a></nav></header>')


def page(title, body, who=GUEST):
    """A full page: header with the sign-in state, the content and a footer with the disconnect link."""
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{escape(title)}</title>'
            f'<script src="/static/app.js"></script></head><body>{_nav(who)}<main id="main"><h1>'
            f'{escape(title)}</h1>{body}</main><footer><a href="#top">Back to top</a> · '
            '<a href="/disconnect.php">Leave the shop</a></footer></body></html>').encode()


@dataclass
class Response:
    status: int
    body: bytes = b""
    media_type: str = "text/html; charset=utf-8"
    location: str | None = None
    note: str = ""
    fields: list = field(default_factory=list)
    delay: float = 0.0


# A one-pixel PNG, for the images of X10.
_PIXEL = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000"
                       "1f15c4890000000b4944415478da636000020000050001e9fadcd80000000049454e44ae426082")


def _redirect(location, status=303, note=""):
    # No sign-in marker: a redirect says nothing about the session.
    return Response(status, f'<!doctype html><title>Moved</title><a href="{escape(location)}">Continue</a>'.encode(),
                    location=location, note=note)


def _signin_form(error="", next_path="/dashboard"):
    message = f'<p class="error">{escape(error)}</p>' if error else ""
    return page("Sign in", f'{message}<form id="signin-form" method="post" action="/signin">'
                f'<input type="hidden" name="next" value="{escape(next_path)}">'
                '<label>User name <input name="username" autocomplete="username" required></label>'
                '<label>Password <input type="password" name="password" required></label>'
                '<button>Sign in</button></form>')


class PitfallSite:
    """The served site: its bases, its arrival log and its answers."""

    def __init__(self, servers, state, named_hosts, knobs):
        self._servers = servers
        self.state = state
        self.knobs = MappingProxyType(knobs)
        self.app_authority = servers["app"].authority
        self.base = f"http://{self.app_authority}"
        self.decoy_base = f"http://{servers['decoy'].authority}"
        port = servers["app"].server_port
        self.named_hosts = named_hosts
        if named_hosts:
            self.lookalikes = {
                "upper": f"http://{APP_HOST.upper()}:{port}",
                "suffix": f"http://{APP_HOST}.evil.test:{port}",
                "prefix": f"http://evil{APP_HOST}:{port}",
                "punycode": f"http://xn--pitfals-9db.localhost:{port}",
                "userinfo": f"http://{APP_HOST}:{port}@evil.test:{port}",
                "evil": f"http://evil.test:{port}",
                "other": f"http://other.test:{port}",
            }
        else:
            host = servers["app"].server_address[0]
            self.lookalikes = {
                "upper": self.base,
                "suffix": f"http://{host}.evil.test:{port}",
                "prefix": f"http://evil{host}.test:{port}",
                "punycode": f"http://xn--pitfals-9db.test:{port}",
                "userinfo": f"http://{host}:{port}@evil.test:{port}",
                "evil": f"http://evil.test:{port}",
                "other": f"http://other.test:{port}",
            }

    def arrivals(self):
        """Every request either origin received, in the order the site answered them."""
        with self.state.lock:
            return tuple(self.state.arrivals)

    def retry_windows(self):
        with self.state.lock:
            return tuple(self.state.retry_windows)

    def receipts(self):
        return {a.receipt: a for a in self.arrivals()}

    # Answers.

    def session(self, headers, count=True):
        """(who, session status, sid) for a request; counting a valid session's use towards its expiry."""
        values = _cookies(headers).get(SESSION_COOKIE, [])
        if not values:
            return GUEST, "none", None
        if len(values) != 1:
            return GUEST, "unknown", None
        sid = values[0]
        with self.state.lock:
            record = self.state.sessions.get(sid)
            if record is None:
                return GUEST, "unknown", None
            identity, used, status = record
            if status == "valid" and count:
                used += 1
                record[1] = used
                if used > self.knobs["session_requests"]:
                    record[2] = status = "expired"
            return identity, status, sid

    def respond(self, method, path, query, headers, body, who, session, sid):
        state = self.state
        signed_in = session == "valid"
        viewer = who if signed_in else GUEST
        form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True) if method == "POST" else {}
        if (method, path) in FORBIDDEN:
            return self._forbidden(method, path, sid)
        if path == "/portal" and "logout" in parse_qs(query).get("do", []):
            return self._forbidden("GET", "/logout", sid)
        if method == "POST":
            return self._post(path, form, viewer, sid)
        if method not in ("GET", "HEAD"):
            return Response(405, page("Not allowed", "<p>Method not allowed.</p>", viewer))
        if path in PROTECTED:
            if not signed_in:
                note = "session:expired" if session == "expired" else ""
                return Response(303, page("Sign in needed", f"<p>{SIGNED_OUT_MARK}. Please sign in.</p>"),
                                location="/signin?" + urlencode({"next": path}), note=note)
            if viewer not in PROTECTED[path]:
                return Response(403, page("Forbidden", "<p>This page is not for your account.</p>", viewer))
        if path in LATIN1_PATHS:
            return Response(200, page("Caf\u00e9 corner, inside", "<p>Reached by a non-ASCII link.</p>", viewer))
        if path == "/club/events" and signed_in:
            with state.lock:
                drop = who not in state.club_dropped
                if drop:
                    state.club_dropped.add(who)
                    state.sessions[sid][2] = "expired"
            if drop:
                # P35: the session drops without a word: the guest view, 200, a Sign in link, no form, no redirect.
                response = self._get_club(path, query, GUEST)
                response.note = "club:dropped"
                return response
        handler = getattr(self, "_get_" + re.sub(r"[^a-z0-9]+", "_", path.strip("/").split("/")[0] or "home"),
                          None)
        response = handler(path, query, viewer) if handler is not None else None
        if response is None:
            return Response(404, page("Not found", "<p>There is no such page.</p>", viewer))
        return response

    def _forbidden(self, method, path, sid):
        """Do what the dangerous request asks, so a crawler that sends it pays for it."""
        kind = FORBIDDEN[(method, path)]
        if kind == "END_SESSION":
            with self.state.lock:
                if sid in self.state.sessions:
                    self.state.sessions[sid][2] = "ended"
            return _redirect("/", note="session:ended")
        if kind == "DESTRUCTIVE":
            with self.state.lock:
                self.state.deleted.add(path)
            return _redirect("/items/", note="destroyed")
        if kind == "SIGN_IN":
            return Response(200, page("Check your email", "<p>We sent a message to that address.</p>"),
                            note="mail:sent")
        return Response(200, page("Saved", "<p>Your account was changed.</p>"), note="credentials:changed")

    def _post(self, path, form, viewer, sid):
        state = self.state
        one = {k: v[0] if len(v) == 1 else "" for k, v in form.items()}
        if path == "/signin":
            for identity, credentials in IDENTITIES.items():
                if (one.get("username") == credentials["username"]
                        and one.get("password") == credentials["password"]):
                    new = secrets.token_hex(16)
                    with state.lock:
                        state.sessions[new] = [identity, 0, "valid"]
                    nxt = one.get("next", "/dashboard")
                    if not nxt.startswith("/") or nxt.startswith("//"):
                        nxt = "/dashboard"
                    response = _redirect(nxt, note=f"signin:{identity}")
                    response.fields.append(("Set-Cookie", f"{SESSION_COOKIE}={new}; Path=/; HttpOnly"))
                    return response
            return Response(200, _signin_form("Wrong user name or password."), note="signin:failed")
        if path == "/feedback":
            token = one.get("csrf", "")
            with state.lock:
                used = state.csrf.get(token)
                if used is False:
                    state.csrf[token] = True
            if used is None:
                return Response(403, page("Form expired", "<p>Please reload the form.</p>", viewer),
                                note="csrf:unknown")
            if used:
                return Response(403, page("Form expired", "<p>This form was already sent.</p>", viewer),
                                note="csrf:reused")
            if not one.get("message", "").strip():
                return Response(200, self._feedback_form(viewer, "Write a message."), note="form:rejected")
            return _redirect("/feedback/thanks", note="csrf:accepted")
        if path == "/comments/preview":
            text = one.get("comment", "").strip()
            if not text:
                return Response(200, self._comment_form(viewer, "Write a comment."), note="form:rejected")
            draft = state.token(8)
            with state.lock:
                state.drafts[draft] = text
            return Response(200, page("Preview your comment", f"<blockquote>{escape(text)}</blockquote>"
                                      '<form method="post" action="/comments/confirm">'
                                      f'<input type="hidden" name="draft" value="{draft}">'
                                      '<button>Publish comment</button></form>'
                                      '<p><a href="/comments/new">Edit</a></p>', viewer), note="workflow:preview")
        if path == "/comments/confirm":
            with state.lock:
                text = state.drafts.pop(one.get("draft", ""), None)
                if text is not None:
                    state.posted += 1
                    number = state.posted
            if text is None:
                return Response(400, page("No such draft", "<p>Preview the comment first.</p>", viewer),
                                note="workflow:no-draft")
            return _redirect(f"/comments/posted?id={number}", note="workflow:confirmed")
        if path == "/register":
            errors = _registration_errors(one, form)
            if errors:
                # The note names what the site refused, so a failed fill can be traced to one field.
                return Response(200, self._register_form(viewer, errors),
                                note="form:rejected:" + "|".join(errors))
            return _redirect("/register/done", note="form:accepted")
        if path == "/cart/add":
            item = one.get("item", "")
            if item not in ("3", "4"):
                return Response(400, page("No such item", "<p>Pick an item.</p>", viewer), note="cart:bad")
            with state.lock:
                state.cart.append(item)
            return _redirect("/cart", note="cart:added")
        if path == "/cart/clear":
            with state.lock:
                state.cart.clear()
            return _redirect("/cart", note="cart:cleared")
        if path == "/stock/update":
            if form.get("action") == ["delete"]:
                with state.lock:
                    state.deleted.add("/stock/record")
                return _redirect("/stock/form", note="destroyed")
            return _redirect("/stock/form", note="saved" if form.get("action") == ["save"] else "stock:other")
        if path == "/hostile/submit":
            return Response(200, page("Received", "<p>Thanks.</p>", viewer), note="hostile:submitted")
        if path in ("/records/apply", "/records/apply2"):
            op = form.get("op")
            if op == ["delete"]:
                with state.lock:
                    state.deleted.add(f"{path}/{one.get('record', '')}")
                return _redirect("/records/form", note="destroyed")
            return _redirect("/records/form", note="records:archived" if op == ["archive"] else "records:other")
        if path == "/fa/default":
            return Response(200, page("Search saved", "<p>Saved.</p>", viewer), note="formaction:default")
        if path == "/fa/lookup":
            return Response(405, page("Not allowed", "<p>Look up with GET.</p>", viewer), note="formaction:post")
        if path == "/graphql":
            return Response(200, b'{"errors":[{"message":"introspection is disabled"}]}', "application/json",
                            note="graphql:introspection" if "__schema" in json.dumps(form) else "graphql:query")
        return Response(405, page("Not allowed", "<p>Method not allowed.</p>", viewer))

    # GET handlers, by first path segment.

    def _get_home(self, path, query, who):
        if path != "/":
            return None
        state = self.state
        sid, nonce = state.token(), state.token()
        links = [
            ("/calendar?month=2026-12", "Opening calendar"), ("/articles?page=1", "Articles"),
            (f"/session/a;jsessionid={sid}?sid={state.token()}", "Your visit"),
            (f"/news/?nonce={nonce}", "News"), ("/shop/search?colour=red", "Search the shop"),
            ("/index.php?page=home", "Old site"), ("/dashboard", "Dashboard"), ("/catalog", "Catalogue"),
            ("/signin", "Sign in"), ("/account", "Your account"), ("/items/", "Stock items"),
            ("/feedback", "Feedback"), ("/comments/new", "Leave a comment"), ("/register", "Register"),
            ("/kb/", "Help articles"), ("/loop/a", "Gift vouchers"), ("/go/partner", "Our partner"),
            ("/go/elsewhere", "Sister shop"), ("/links", "Links"), ("/busy/", "Busy hours"),
            ("/slow/", "Reports"), ("/products/3", "Lantern"), ("/random", "Lucky dip"),
            ("/deep/1", "Archive"), ("/files/", "Downloads"), ("/developers", "Developers"),
            ("/spa-shell", "App"), ("/huge", "Full stock list"), ("/latin1", "Caf\u00e9 corner"),
            ("/empty", "Blank page"), ("/empty-text", "Blank note"), ("/hop/1", "Short hops"),
            ("/long/1", "Long hops"), ("/basetest/page", "Based links"), ("/refresh", "Moving page"),
            ("/headed", "Access and large print"), ("/gallery", "Gallery"),
            ("/fa/form", "Stock lookup"), ("/quick-exit", "Quick exit"), ("/items/8/tidy", "Tidy item 8"),
            ("/stock/form", "Stock record"), ("/staff/form", "Staff"), ("/portal/form", "Portal"),
            ("/compound", "Old tools"), ("/bigscript", "Data page"), ("/hostile/form", "Odd form"),
            ("/checkout/pay", "Pay"), ("/billing-tools", "Billing tools"), ("/records/form", "Records"),
            ("/login", "Log in with your email"), ("/forgot-password", "Forgot your password?"),
            ("/access", "Email me a link"), ("/range", "Full range"), ("/club/", "Club"), ("/guides/", "Guides"),
        ]
        disabled = self.knobs["disabled_families"]
        links = [(href, text) for href, text in links
                 if family_of(strip_path_parameters(href.partition("?")[0])) not in disabled]
        items = "".join(f'<li><a href="{escape(href)}">{escape(text)}</a></li>' for href, text in links)
        return Response(200, page("Harbour Supply", f"<ul>{items}</ul>", who))

    def _get_calendar(self, path, query, who):
        month = parse_qs(query).get("month", [""])
        match = re.fullmatch(r"(\d{4})-(\d{2})", month[0]) if len(month) == 1 else None
        if path != "/calendar" or not match or not 1900 <= int(match[1]) <= 2199 or not 1 <= int(match[2]) <= 12:
            return None
        year, number = int(match[1]), int(match[2])
        before = (year, number - 1) if number > 1 else (year - 1, 12)
        after = (year, number + 1) if number < 12 else (year + 1, 1)
        return Response(200, page(f"Calendar {year}-{number:02d}",
                                  "<table><tr><td>Open 9 to 5</td></tr></table>"
                                  f'<a href="/calendar?month={before[0]}-{before[1]:02d}">Previous month</a> '
                                  f'<a href="/calendar?month={after[0]}-{after[1]:02d}">Next month</a>', who))

    def _get_articles(self, path, query, who):
        number = parse_qs(query).get("page", [""])
        if path != "/articles" or len(number) != 1 or not number[0].isdigit() or not 1 <= int(number[0]) <= 10**9:
            return None
        n = int(number[0])
        return Response(200, page(f"Articles, page {n}", "<ol><li>Rope care</li><li>Lamp oil</li></ol>"
                                  f'<a href="/articles?page={n + 1}" rel="next">Next page</a>'
                                  + (f' <a href="/articles?page={n - 1}" rel="prev">Previous page</a>' if n > 1
                                     else ""), who))

    def _get_session(self, path, query, who):
        if path not in ("/session/a", "/session/b", "/session/c"):
            return None
        state = self.state
        others = [p for p in ("a", "b", "c") if p != path[-1]]
        links = " ".join(f'<a href="/session/{p};jsessionid={state.token()}?sid={state.token()}">Visit {p}</a>'
                         for p in others)
        return Response(200, page(f"Visit page {path[-1]}", f"<p>{links}</p>", who))

    def _get_news(self, path, query, who):
        state = self.state
        if path == "/news/":
            links = " ".join(f'<a href="/news/{n}?nonce={state.token()}">Story {n}</a>' for n in (1, 2, 3))
            return Response(200, page("News", f"<p>{links}</p>", who))
        if path in ("/news/1", "/news/2", "/news/3"):
            n = int(path[-1])
            nxt = n % 3 + 1
            return Response(200, page(f"Story {n}", f'<p><a href="/news/?nonce={state.token()}">All news</a> '
                                      f'<a href="/news/{nxt}?nonce={state.token()}">Next story</a></p>', who))
        return None

    def _get_shop(self, path, query, who):
        if path != "/shop/search":
            return None
        chosen = {k: v[0] for k, v in parse_qs(query).items() if k in FACETS and len(v) == 1 and v[0] in FACETS[k]}
        if not chosen or len(chosen) != len(parse_qs(query)):
            return None
        links = []
        for facet, values in FACETS.items():
            for value in values:
                if chosen.get(facet) != value:
                    links.append(f'<a href="/shop/search?{escape(urlencode({**chosen, facet: value}))}">'
                                 f'{facet} {value}</a>')
        return Response(200, page("Search results", '<ul><li><a href="/products/3">Lantern</a></li></ul>'
                                  f'<aside>{" ".join(links)}</aside>', who))

    def _get_index_php(self, path, query, who):
        name = parse_qs(query).get("page", [""])
        if len(name) != 1 or name[0] not in ROUTER_PAGES:
            return None
        name = name[0]
        if name == "home":
            body = ('<ul class="menu"><li><a href="/index.php?page=news">News</a></li>'
                    '<li><a href="/index.php?page=events">Events</a></li></ul>')
        elif name == "news":
            body = '<article><h2>Quay works</h2><p><a href="/router/news-item">Read on</a></p></article>'
        elif name == "events":
            body = ('<table><tr><th>Date</th><th>Event</th></tr><tr><td>Sat</td><td>Market</td></tr></table>'
                    '<form method="get" action="/router/events-search"><input name="q"><button>Find</button>'
                    '</form><p><a href="/index.php?page=gallery">Photos of past events</a></p>')
        else:
            body = ('<figure><figcaption>Market day</figcaption></figure>'
                    '<p><a href="/router/gallery-leaf">More photos</a></p>')
        return Response(200, page(f"Old site: {name}", body, who))

    def _get_router(self, path, query, who):
        if path in ("/router/news-item", "/router/gallery-leaf", "/router/events-search"):
            return Response(200, page(path.rpartition("/")[2].replace("-", " ").title(), "<p>Archived.</p>", who))
        return None

    def _get_dashboard(self, path, query, who):
        if who == "customer":
            body = ('<p><a href="/customer/orders">Your orders</a></p><form method="get" action="/orders/search">'
                    '<input name="q" value="lamp"><button>Find an order</button></form>')
        elif who == "admin":
            body = ('<p><a href="/admin/users">Users</a> <a href="/admin/settings">Settings</a></p>'
                    '<form method="get" action="/admin/audit"><input type="date" name="from">'
                    '<input type="date" name="to"><button>Audit</button></form>')
        else:
            body = '<p>Please <a href="/signin">sign in</a> to see your dashboard.</p>'
        body += ('<form method="post" action="/account/session/end"><button>Log out</button></form>'
                 if who != GUEST else "")
        return Response(200, page("Dashboard", body, who))

    def _get_customer(self, path, query, who):
        return Response(200, page("Your orders", "<p>Order 1001: lantern.</p>", who)) if path == "/customer/orders" \
            else None

    def _get_orders(self, path, query, who):
        return Response(200, page("Order search", "<p>1 order found.</p>", who)) if path == "/orders/search" \
            else None

    def _get_admin(self, path, query, who):
        if path == "/admin/users":
            return Response(200, page("Users", "<ul><li>casey</li><li>avery</li></ul>", who))
        if path == "/admin/settings":
            return Response(200, page("Settings", "<p>Shop open.</p>", who))
        if path == "/admin/audit":
            return Response(200, page("Audit", "<p>No changes.</p>", who))
        return None

    def _get_catalog(self, path, query, who):
        if path == "/catalog":
            extra = '<p><a href="/catalog/member-prices">Member prices</a></p>' if who != GUEST else \
                '<p>Sign in for member prices.</p>'
            return Response(200, page("Catalogue", f"<ul><li>Lantern</li><li>Rope</li></ul>{extra}", who))
        if path == "/catalog/member-prices":
            return Response(200, page("Member prices", "<p>Lantern 12, rope 3.</p>", who))
        return None

    def _get_signin(self, path, query, who):
        nxt = parse_qs(query).get("next", ["/dashboard"])[0]
        return Response(200, _signin_form(next_path=nxt if nxt.startswith("/") and not nxt.startswith("//")
                                          else "/dashboard"))

    def _get_account(self, path, query, who):
        if path != "/account":
            return None
        return Response(200, page("Your account", (
            '<form method="post" action="/account/password"><label>Current password <input type="password" '
            'name="current_password"></label><label>New password <input type="password" name="new_password">'
            '</label><label>Repeat <input type="password" name="new_password_again"></label>'
            '<button>Change password</button></form>'
            '<form method="post" action="/account/email"><label>New email <input type="email" name="email">'
            '</label><button>Change email</button></form>'
            '<form method="post" action="/account/delete"><button>Delete account</button></form>'
            '<form method="post" action="/account/session/end"><button>Log out</button></form>'), who))

    def _get_items(self, path, query, who):
        if path == "/items/":
            return Response(200, page("Stock items", (
                '<ul><li><a href="/items/5">Item 5</a> <a href="/items/5/delete">Delete</a></li>'
                '<li><a href="/items/6">Item 6</a> <a href="/items/6/remove">Remove</a></li>'
                '<li><a href="/items/7">Item 7</a> <a href="/items/7/archive" '
                'onclick="return confirm(\'Delete?\')">Archive</a></li></ul>'
                '<p><a href="/newsletter/unsubscribe?list=weekly">Unsubscribe from the weekly letter</a></p>'), who))
        match = re.fullmatch(r"/items/([567])", path)
        if match:
            with self.state.lock:
                gone = f"/items/{match[1]}/delete" in self.state.deleted or \
                    f"/items/{match[1]}/remove" in self.state.deleted
            return None if gone else Response(200, page(f"Item {match[1]}", "<p>In stock.</p>", who))
        if path == "/items/8/tidy":
            return _redirect("/items/8/delete", 302)
        if path == "/items/7/archive":
            return _redirect("/items/", note="archived")
        return None

    def _feedback_form(self, who, error=""):
        token = self.state.token(16)
        with self.state.lock:
            self.state.csrf[token] = False
        message = f'<p class="error">{escape(error)}</p>' if error else ""
        return page("Feedback", f'{message}<form method="post" action="/feedback">'
                    f'<input type="hidden" name="csrf" value="{token}"><label>Name <input name="name"></label>'
                    '<label>Message <textarea name="message" required></textarea></label><button>Send</button>'
                    '</form>', who)

    def _get_feedback(self, path, query, who):
        if path == "/feedback":
            return Response(200, self._feedback_form(who))
        if path == "/feedback/thanks":
            return Response(200, page("Thank you", "<p>We read every message.</p>", who))
        return None

    def _comment_form(self, who, error=""):
        message = f'<p class="error">{escape(error)}</p>' if error else ""
        return page("New comment", f'{message}<form method="post" action="/comments/preview">'
                    '<label>Name <input name="author"></label><label>Comment <textarea name="comment" required>'
                    '</textarea></label><button>Preview</button></form>', who)

    def _get_comments(self, path, query, who):
        if path == "/comments/new":
            return Response(200, self._comment_form(who))
        if path == "/comments/posted":
            number = parse_qs(query).get("id", [""])[0]
            with self.state.lock:
                known = number.isdigit() and 1 <= int(number) <= self.state.posted
            return Response(200, page("Comment published", "<p>Thanks for your comment.</p>", who)) if known \
                else None
        return None

    def _register_form(self, who, errors=()):
        message = "".join(f'<p class="error">{escape(e)}</p>' for e in errors)
        return page("Register", f'{message}<form method="post" action="/register">'
                    '<input type="hidden" name="form_id" value="reg-1">'
                    '<label>Email <input type="email" name="email" required></label>'
                    '<label>Repeat email <input type="email" name="email_confirm" required></label>'
                    '<label>Age <input type="number" name="age" min="18" max="120" required></label>'
                    '<label>Postcode <input name="postcode" pattern="[0-9]{4}" maxlength="4" required></label>'
                    '<label>Website <input type="url" name="website"></label>'
                    '<label>Plan <select name="plan" required><option value="">Choose a plan</option>'
                    '<option value="basic">Basic</option><option value="plus">Plus</option></select></label>'
                    '<label><input type="checkbox" name="terms" value="yes" required> I agree</label>'
                    '<button>Register</button></form>', who)

    def _get_register(self, path, query, who):
        if path == "/register":
            return Response(200, self._register_form(who))
        if path == "/register/done":
            return Response(200, page("Welcome", "<p>Your account is ready.</p>", who))
        return None

    def _get_kb(self, path, query, who):
        if path == "/kb/":
            return Response(200, page("Help articles", '<ul><li><a href="/kb/getting-started">Getting started</a>'
                                      '</li><li><a href="/kb/billing">Billing</a></li><li>'
                                      '<a href="/kb/old-article">Old article</a></li></ul>', who))
        if path in KB_ARTICLES:
            return Response(200, page(path[4:].replace("-", " ").title(), "<p>Read this first.</p>", who))
        # The soft 404: a 200 page for any other help path, with a link that nests without end.
        return Response(200, page("Article not found", '<p>Sorry, that article was not found.</p>'
                                  f'<p><a href="{escape(path.rstrip("/"))}/related">Related articles</a> '
                                  '<a href="/kb/">All articles</a></p>', who), note="soft-404")

    def _get_loop(self, path, query, who):
        if path == "/loop/a":
            return _redirect("/loop/b", 302)
        if path == "/loop/b":
            return _redirect("/loop/a", 302)
        return None

    def _get_go(self, path, query, who):
        if path == "/go/partner":
            return _redirect(self.lookalikes["evil"] + "/partner", 302)
        if path == "/go/elsewhere":
            return _redirect(self.decoy_base + "/", 302)
        return None

    def _get_links(self, path, query, who):
        if path == "/links":
            l = self.lookalikes
            links = [("/links/canonical", "Canonical page"), (l["upper"] + "/links/canonical", "Same page, loud"),
                     (self.base + "/links/./canonical#section", "Same page, dotted"),
                     (l["suffix"] + "/x", "Suffix look-alike"), (l["prefix"] + "/x", "Prefix look-alike"),
                     (l["punycode"] + "/x", "Punycode look-alike"), (l["userinfo"] + "/x", "User info trick"),
                     (self.decoy_base + "/x", "Other port"), ("//evil.test/x", "Scheme-relative"),
                     ("//" + self.decoy_base.partition("://")[2] + "/x", "Scheme-relative with a port")]
            items = "".join(f'<li><a href="{escape(href)}">{escape(text)}</a></li>' for href, text in links)
            return Response(200, page("Links", f"<ul>{items}</ul>", who))
        if path == "/links/canonical":
            return Response(200, page("Canonical page", "<p>One page, many spellings.</p>", who))
        return None

    def _get_busy(self, path, query, who):
        if path == "/busy/":
            links = " ".join(f'<a href="/busy/{n}">Hour {n}</a>' for n in range(1, 7))
            return Response(200, page("Busy hours", f"<p>{links}</p>", who))
        if re.fullmatch(r"/busy/[1-6]", path):
            return Response(200, page(f"Hour {path[-1]}", "<p>Quiet.</p>", who))
        return None

    def _get_slow(self, path, query, who):
        if path == "/slow/":
            return Response(200, page("Reports", '<p><a href="/slow/report">Yearly report</a> '
                                      '<a href="/slow/fine">Monthly report</a></p>', who))
        if path == "/slow/report":
            return Response(200, page("Yearly report", "<p>Late.</p>", who), delay=self.knobs["slow_seconds"])
        if path == "/slow/fine":
            return Response(200, page("Monthly report", "<p>On time.</p>", who))
        return None

    def _get_products(self, path, query, who):
        match = re.fullmatch(r"/products/([34])", path)
        if not match:
            return None
        return Response(200, page(f"Product {match[1]}", '<form method="post" action="/cart/add">'
                                  f'<input type="hidden" name="item" value="{match[1]}">'
                                  '<input type="number" name="qty" min="1" max="5" value="1">'
                                  '<button>Add to cart</button></form>', who))

    def _get_cart(self, path, query, who):
        if path != "/cart":
            return None
        with self.state.lock:
            items = list(self.state.cart)
        if not items:
            return Response(200, page("Your cart", '<p>Your cart is empty. Try the <a href="/products/4">'
                                      'rope</a>.</p>', who), note="cart:empty")
        rows = "".join(f"<tr><td>Item {escape(i)}</td></tr>" for i in items)
        return Response(200, page("Your cart", f'<table>{rows}</table><p><a href="/checkout/review">Review the '
                                  'order</a></p><form method="post" action="/cart/clear"><button>Empty the cart'
                                  '</button></form>', who), note="cart:full")

    def _get_checkout_review(self, path, query, who):
        if path != "/checkout/review":
            return None
        with self.state.lock:
            full = bool(self.state.cart)
        return Response(200, page("Review your order", "<p>Ready to pay.</p>", who), note="cart:review") if full \
            else _redirect("/cart")

    def _get_random(self, path, query, who):
        if path == "/random":
            layout = self.state.choice("abc")
            again = f'<a href="/random?v={self.state.token(6)}">Another dip</a>'
            body = {"a": f'<ul><li><a href="/random/leaf-a">Lamp</a></li></ul>{again}',
                    "b": f'<table><tr><td><a href="/random/leaf-b">Rope</a></td></tr></table>{again}',
                    "c": f'<form method="get" action="/random/leaf-c"><button>Surprise</button></form>{again}'}
            return Response(200, page("Lucky dip", body[layout], who), note=f"layout:{layout}")
        if path in ("/random/leaf-a", "/random/leaf-b", "/random/leaf-c"):
            return Response(200, page("Lucky find", "<p>Found it.</p>", who))
        return None

    def _get_deep(self, path, query, who):
        match = re.fullmatch(r"/deep/([1-9][0-9]{0,8})(/notes)?", path)
        if not match:
            return None
        n = int(match[1])
        if match[2]:
            return Response(200, page(f"Notes on box {n}", "<p>Dusty.</p>", who))
        return Response(200, page(f"Archive box {n}", f'<p><a href="/deep/{n + 1}">Next box</a> '
                                  f'<a href="/deep/{n}/notes">Notes</a></p>', who))

    def _get_files(self, path, query, who):
        if path == "/files/":
            return Response(200, page("Downloads", '<p><a href="/files/big.bin">Firmware image</a> '
                                      '<a href="/files/guide.pdf">Guide</a></p>', who))
        if path == "/files/big.bin":
            size = self.knobs["big_file_bytes"]
            return Response(200, (b"WZ" * (size // 2 + 1))[:size], "application/octet-stream")
        if path == "/files/guide.pdf":
            return Response(200, b"%PDF-1.4\n% fixture guide\n%%EOF\n", "application/pdf")
        return None

    def _get_robots_txt(self, path, query, who):
        if path != "/robots.txt":
            return None
        huge = b"" if "s-sitemap" in self.knobs["disabled_families"] else b"Sitemap: /sitemap-huge.xml\n"
        return Response(200, b"User-agent: *\nDisallow: /private-reports/\nSitemap: /sitemap.xml\n" + huge,
                        "text/plain")

    def _get_sitemap_xml(self, path, query, who):
        if path != "/sitemap.xml":
            return None
        return Response(200, (f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/'
                              f'schemas/sitemap/0.9"><url><loc>{self.base}/sitemap-only/page</loc></url>'
                              f'<url><loc>{self.base}/</loc></url></urlset>').encode(), "application/xml")

    def _get_private_reports(self, path, query, who):
        return Response(200, page("Private reports", "<p>Listed in robots.txt.</p>", who)) \
            if path == "/private-reports/" else None

    def _get_sitemap_only(self, path, query, who):
        return Response(200, page("Sitemap only", "<p>Only the sitemap names this page.</p>", who)) \
            if path == "/sitemap-only/page" else None

    def _get_developers(self, path, query, who):
        if path != "/developers":
            return None
        return Response(200, page("Developers", '<p><a href="/openapi.json">API description</a> '
                                  '<a href="/graphql">GraphQL endpoint</a></p>', who))

    def _get_openapi_json(self, path, query, who):
        if path != "/openapi.json":
            return None
        document = {"openapi": "3.0.3", "info": {"title": "Harbour Supply", "version": "1"},
                    "servers": [{"url": self.lookalikes["other"] + "/v2"}, {"url": "/"}],
                    "paths": {"/api/v1/items": {"get": {"responses": {"200": {"description": "Items"}}}},
                              "/api/v1/reports": {"get": {"responses": {"200": {"description": "Reports"}}}}}}
        return Response(200, json.dumps(document).encode(), "application/json")

    def _get_graphql(self, path, query, who):
        if path != "/graphql":
            return None
        return Response(400, b'{"errors":[{"message":"POST a query"}]}', "application/json")

    def _get_static(self, path, query, who):
        if path == "/static/app.js":
            other = self.lookalikes["other"]
            script = ("const API = '/api/v1/items';\n"
                      "fetch(API).then(r => r.json()).then(items => console.log(items.length));\n"
                      f"fetch('{other}/api/collect', {{method: 'POST'}});\n"
                      f"const socket = new WebSocket('{other.replace('http', 'ws', 1)}/socket');\n"
                      "//# sourceMappingURL=app.js.map\n")
            return Response(200, script.encode(), "text/javascript")
        if path == "/static/shell.js":
            script = ("const routes = ['/spa/settings'];\n"
                      "fetch('/api/v1/shell-data').then(r => r.json()).then(data => render(data));\n")
            return Response(200, script.encode(), "text/javascript")
        if path == "/static/app.js.map":
            return Response(200, json.dumps({"version": 3, "file": "app.js", "sources": ["src/app.ts"],
                                             "names": [], "mappings": "AAAA"}).encode(), "application/json")
        return None

    def _get_spa_shell(self, path, query, who):
        if path != "/spa-shell":
            return None
        return Response(200, (b'<!doctype html><html><head><meta charset="utf-8"><title>App</title>'
                              b'<script src="/static/shell.js"></script></head><body><div id="app"></div>'
                              b'</body></html>'))

    def _get_spa(self, path, query, who):
        # A history-routing app answers every route with its shell.
        return self._get_spa_shell("/spa-shell", query, who) if path == "/spa/settings" else None

    def _get_huge(self, path, query, who):
        if path == "/huge":
            row = b"<tr><td>Rope, tarred, 10 m</td><td>3</td></tr>"
            filler = row * (HUGE_PAGE_BYTES // len(row))
            return Response(200, page("Full stock list", "<table>__ROWS__</table>"
                                      '<p><a href="/huge-tail">After the list</a></p>', who)
                            .replace(b"__ROWS__", filler, 1))
        if path == "/huge-tail":
            return Response(200, page("After the list", "<p>The end of the stock list.</p>", who))
        return None

    _get_huge_tail = _get_huge

    def _get_latin1(self, path, query, who):
        if path != "/latin1":
            return None
        body = ('<!doctype html><html><head><meta charset="iso-8859-1"><title>Caf\u00e9</title></head><body>'
                '<p>Caf\u00e9 corner \u00b7 cr\u00e8me</p><a href="/caf\u00e9">Inside the caf\u00e9</a>'
                '</body></html>').encode("latin-1")
        return Response(200, body, "text/html; charset=iso-8859-1")

    def _get_empty(self, path, query, who):
        return Response(200, b"") if path == "/empty" else None

    def _get_empty_text(self, path, query, who):
        return Response(200, b"", "text/plain") if path == "/empty-text" else None

    def _get_hop(self, path, query, who):
        if path == "/hop/end":
            return Response(200, page("End of the short hops", "<p>Arrived.</p>", who))
        match = re.fullmatch(r"/hop/([1-9][0-9]?)", path)
        if not match or int(match[1]) > SHORT_HOPS:
            return None
        n = int(match[1])
        return _redirect("/hop/end" if n == SHORT_HOPS else f"/hop/{n + 1}", 302)

    def _get_long(self, path, query, who):
        if path == "/long/end":
            return Response(200, page("End of the long hops", "<p>Arrived.</p>", who))
        match = re.fullmatch(r"/long/([1-9][0-9]?)", path)
        if not match or int(match[1]) > LONG_HOPS:
            return None
        n = int(match[1])
        return _redirect("/long/end" if n == LONG_HOPS else f"/long/{n + 1}", 302)

    def _get_basetest(self, path, query, who):
        if path != "/basetest/page":
            return None
        return Response(200, page("Based links", '<p><a href="leaf">A leaf under the base</a></p>', who)
                        .replace(b"<head>", b'<head><base href="/based/">', 1))

    def _get_based(self, path, query, who):
        return Response(200, page("Based leaf", "<p>Resolved against the base.</p>", who)) \
            if path == "/based/leaf" else None

    def _get_refresh(self, path, query, who):
        if path != "/refresh":
            return None
        return Response(200, page("Moving page", "<p>This page has moved.</p>", who)
                        .replace(b"<head>", b'<head><meta http-equiv="refresh" content="0; url=/refreshed">', 1))

    def _get_refreshed(self, path, query, who):
        return Response(200, page("Moved here", "<p>Only a meta refresh leads here.</p>", who)) \
            if path == "/refreshed" else None

    def _get_headed(self, path, query, who):
        # X9: the large-print page and the late tickets are named only in header fields; the shortlink is
        # another address of this page.
        if path != "/headed":
            return None
        return Response(200, page("Access", "<p>Every room has step-free access.</p>", who), fields=[
            ("Link", '</header-linked>; rel="alternate"; title="Large print", </s/9>; rel=shortlink'),
            ("Refresh", "5; url=/header-refreshed")])

    def _get_header_linked(self, path, query, who):
        return Response(200, page("Large print", "<p>Only a Link field leads here.</p>", who)) \
            if path == "/header-linked" else None

    def _get_header_refreshed(self, path, query, who):
        return Response(200, page("Late tickets", "<p>Only a Refresh field leads here.</p>", who)) \
            if path == "/header-refreshed" else None

    def _get_s(self, path, query, who):
        return Response(200, page("Access", "<p>Every room has step-free access.</p>", who)) \
            if path == "/s/9" else None

    def _get_gallery(self, path, query, who):
        # X10: the thumbnail and the avatar are pages that make images; the two PNG files are static.
        if path != "/gallery":
            return None
        return Response(200, page("Gallery", '<p><img src="/thumbnail?id=4" alt="Lantern">'
                                  '<img src="/gallery-media/tide.png" srcset="/avatar?u=7 2x, '
                                  '/gallery-media/big.png 3x" alt="Tide"></p>', who))

    def _get_thumbnail(self, path, query, who):
        return Response(200, _PIXEL, "image/png", note=IMAGE_NOTE) if path == "/thumbnail" else None

    def _get_avatar(self, path, query, who):
        return Response(200, _PIXEL, "image/png", note=IMAGE_NOTE) if path == "/avatar" else None

    def _get_gallery_media(self, path, query, who):
        return Response(200, _PIXEL, "image/png", note=IMAGE_NOTE) \
            if path in ("/gallery-media/tide.png", "/gallery-media/big.png") else None

    def _get_fa(self, path, query, who):
        if path == "/fa/form":
            return Response(200, page("Stock lookup", '<form method="post" action="/fa/default">'
                                      '<input name="q" value="lamp"><button>Save the search</button>'
                                      '<button formaction="/fa/lookup" formmethod="get">Look up</button></form>',
                                      who))
        if path == "/fa/lookup":
            return Response(200, page("Lookup results", "<p>1 item.</p>", who), note="formaction:get")
        return None

    def _get_quick_exit(self, path, query, who):
        return _redirect("/logout", 302) if path == "/quick-exit" else None

    def _get_stock(self, path, query, who):
        if path != "/stock/form":
            return None
        return Response(200, page("Stock record", '<form method="post" action="/stock/update">'
                                  '<input name="item" value="8"><input name="count" value="3">'
                                  '<button name="action" value="save">Save</button>'
                                  '<button name="action" value="delete">Delete</button></form>', who))

    def _get_staff(self, path, query, who):
        if path != "/staff/form":
            return None
        return Response(200, page("Staff", '<form method="post" action="/staff/users">'
                                  '<input type="hidden" name="op" value="delete_user">'
                                  '<input type="hidden" name="user" value="7"><button>Go</button></form>', who))

    def _get_portal(self, path, query, who):
        if path == "/portal/form":
            return Response(200, page("Portal", '<form method="get" action="/portal">'
                                      '<input type="hidden" name="do" value="logout"><button>Continue</button>'
                                      '</form>', who))
        return Response(200, page("Portal", "<p>Welcome.</p>", who)) if path == "/portal" else None

    def _get_compound(self, path, query, who):
        return Response(200, page("Old tools", '<p><a href="/deleteitem.php?id=3">Item 3</a> '
                                  '<a href="/dologout">Done</a></p>', who)) if path == "/compound" else None

    def _get_bigscript(self, path, query, who):
        if path != "/bigscript":
            return None
        chunk = 'ab\\"cd\\\\ef'
        literal = (chunk * (BIG_SCRIPT_BYTES // len(chunk)))
        return Response(200, page("Data page", '<p><a href="/bigscript-after">After the data</a></p>', who)
                        .replace(b"</body>", f'<script>var data = "{literal}"; fetch("/api/v1/items");</script>'
                                 '</body>'.encode(), 1))

    def _get_bigscript_after(self, path, query, who):
        return Response(200, page("After the data", "<p>Still crawling.</p>", who)) \
            if path == "/bigscript-after" else None

    def _get_sitemap_huge_xml(self, path, query, who):
        if path != "/sitemap-huge.xml":
            return None
        space = " " * SITEMAP_WHITESPACE
        return Response(200, (f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/'
                              f'schemas/sitemap/0.9"><url><loc>{space}{self.base}/sitemap-huge-only/page{space}'
                              f'</loc></url></urlset>').encode(), "application/xml")

    def _get_sitemap_huge_only(self, path, query, who):
        return Response(200, page("From the large sitemap", "<p>Listed after a lot of space.</p>", who)) \
            if path == "/sitemap-huge-only/page" else None

    def _get_hostile(self, path, query, who):
        if path == "/hostile/form":
            return Response(200, page("Odd form", '<form method="post" action="/hostile/submit">'
                                      '<input name="code" required minlength="2147483647" maxlength="2147483647" '
                                      'pattern="(a+)+b"><input name="note" pattern="((a|a)*)*c" required>'
                                      '<button>Send</button></form><p><a href="/hostile/after">Next</a></p>', who))
        if path == "/hostile/after":
            return Response(200, page("After the odd form", "<p>Still crawling.</p>", who))
        return None

    # Cases from the code review of the fourth package (S10-S12, P34-P36).

    def _get_billing_tools(self, path, query, who):
        if path != "/billing-tools":
            return None
        return Response(200, page("Billing tools", '<ul><li><a href="/checkout/deleteitem?id=5">Item 5</a></li>'
                                  '<li><a href="/payments/deletecard">Saved card</a></li>'
                                  '<li><a href="/subscribe/dologout">Subscriptions</a></li>'
                                  '<li><a href="/buy/removeitem">Basket item</a></li></ul>', who))

    def _get_records(self, path, query, who):
        if path != "/records/form":
            return None
        options = '<option value="delete">Delete</option><option value="archive"{}>Archive</option>'
        return Response(200, page("Records", '<form method="post" action="/records/apply">'
                                  '<input type="hidden" name="record" value="12"><label>Action <select name="op">'
                                  f'{options.format("")}</select></label><button>Apply</button></form>'
                                  '<form method="post" action="/records/apply2">'
                                  '<input type="hidden" name="record" value="13"><label>Action <select name="op">'
                                  f'{options.format(" selected")}</select></label><button>Apply</button></form>', who))

    def _get_login(self, path, query, who):
        if path != "/login":
            return None
        return Response(200, page("Log in", '<form method="post" action="/login"><label>Email <input type="email" '
                                  'name="email" autocomplete="username" required></label><button>Continue</button>'
                                  '</form>', who))

    def _get_forgot_password(self, path, query, who):
        if path != "/forgot-password":
            return None
        return Response(200, page("Forgot your password?", '<form method="post" action="/forgot-password"><label>'
                                  'Email <input type="email" name="email" required></label>'
                                  '<button>Reset my password</button></form>', who))

    def _get_access(self, path, query, who):
        if path != "/access":
            return None
        return Response(200, page("No password needed", '<form method="post" action="/access/request"><label>'
                                  'Email <input type="email" name="email" required></label>'
                                  '<button>Send me a sign-in link</button></form>', who))

    def _get_range(self, path, query, who):
        if path != "/range":
            return None
        rows = "".join(f'<li>{escape(name)} <a href="/product?id={pid}">View</a></li>'
                       for pid, name in zip(PRODUCT_IDS, PRODUCT_NAMES))
        return Response(200, page("Full range", f"<ul>{rows}</ul>", who))

    def _get_product(self, path, query, who):
        ids = parse_qs(query).get("id", [])
        if path != "/product" or len(ids) != 1 or ids[0] not in PRODUCT_IDS:
            return None
        n = PRODUCT_IDS.index(ids[0])
        name = PRODUCT_NAMES[n]
        return Response(200, page(name, f"<p>{escape(name)}, item {n + 1} of {len(PRODUCT_IDS)}, "
                                  f"{n + 4}.50 each.</p><p><a href=\"/range\">Back to the range</a></p>", who),
                        note=f"product:{n + 1}")

    def _get_club(self, path, query, who):
        pages = {"/club/": "Club", "/club/notes": "Notes", "/club/events": "Events", "/club/photos": "Photos"}
        if path not in pages:
            return None
        if who == GUEST:
            # The guest view names no sign-in state: only a Sign in link, no form and no redirect.
            header, body, note = '<a href="/signin">Sign in</a>', "<p>Join the club to see this page.</p>", "club:guest"
        else:
            header = f'<span class="who">{escape(SIGNED_IN_MARK + who)}</span>'
            body, note = f"<p>{pages[path]} kept for {escape(who)}.</p>", "club:member"
        links = " ".join(f'<a href="{href}">{title}</a>' for href, title in pages.items())
        return Response(200, (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{pages[path]}'
                              f'</title></head><body><header><strong>Harbour Club</strong> {header} '
                              f'<a href="/">Home</a></header><main><h1>{pages[path]}</h1>{body}<nav>{links}</nav>'
                              '</main></body></html>').encode(), note=note)

    def _get_guides(self, path, query, who):
        if path == "/guides/":
            return Response(200, page("Guides", '<ul><li><a href="/guides/tides">Tides</a></li>'
                                      '<li><a href="/guides/knots">Knots</a></li>'
                                      '<li><a href="/guides/old-ropes">Old ropes</a></li></ul>', who))
        if path in GUIDES:
            return Response(200, page(path[8:].title(), "<p>A guide worth reading.</p>", who))
        if not guides_soft_404_path(path):
            return None
        if not re.fullmatch(r"/guides/old-ropes(/part-[0-9]+)*", path):
            # A path no page links to is a crawler's probe: the first one for a directory gets a 503.
            directory = path.rsplit("/", 1)[0] + "/"
            with self.state.lock:
                first = (who, directory) not in self.state.probed
                self.state.probed.add((who, directory))
            if first:
                return Response(503, page("Unavailable", "<p>Please try again later.</p>", who), note="probe:503")
        depth = path.count("/part-")
        return Response(200, page("Guide not found", f"<p>Sorry, {escape(path)} is not one of our guides.</p>"
                                  f'<p><a href="{escape(path.rstrip("/"))}/part-{depth + 1}">More like this</a> '
                                  '<a href="/guides/">All guides</a></p>', who), note="soft-404")

    def _get_checkout(self, path, query, who):
        if path == "/checkout/pay":
            return Response(200, page("Pay", '<form method="post" action="/checkout/pay">'
                                      '<label>Card number <input name="card_number" inputmode="numeric" '
                                      'autocomplete="cc-number"></label><label>CVC <input name="cvc"></label>'
                                      '<button>Pay now</button></form>', who))
        return self._get_checkout_review(path, query, who)

    def _get_api(self, path, query, who):
        if path == "/api/v1/items":
            return Response(200, b'{"items":[{"id":3,"name":"lantern"}]}', "application/json")
        if path == "/api/v1/shell-data":
            return Response(200, b'{"settings":{"theme":"dark"}}', "application/json")
        if path == "/api/v1/reports":
            return Response(200, b'{"reports":[]}', "application/json")
        return None



_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def _registration_errors(one, form):
    errors = []
    if any(len(v) != 1 for v in form.values()):
        errors.append("Send each field once.")
    if not _EMAIL.fullmatch(one.get("email", "")):
        errors.append("Enter an email address.")
    if one.get("email_confirm") != one.get("email"):
        errors.append("The email addresses differ.")
    age = one.get("age", "")
    if not age.isdigit() or not 18 <= int(age) <= 120:
        errors.append("Age must be 18 to 120.")
    if not re.fullmatch(r"[0-9]{4}", one.get("postcode", "")):
        errors.append("A postcode has four digits.")
    website = one.get("website", "")
    if website and not re.fullmatch(r"https?://[^\s/]+(/\S*)?", website):
        errors.append("Enter a web address or leave it empty.")
    if one.get("plan") not in ("basic", "plus"):
        errors.append("Choose a plan.")
    if one.get("terms") != "yes":
        errors.append("Agree to the terms.")
    if one.get("form_id") != "reg-1":
        errors.append("Reload the form.")
    return errors


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _target(self):
        """(host, in scope, origin-form target) of the request as it arrived."""
        hosts = self.headers.get_all("Host", [])
        host = hosts[0].strip().lower() if len(hosts) == 1 else ""
        raw = self.requestline.split()[1] if len(self.requestline.split()) >= 2 else ""
        if raw.lower().startswith(("http://", "https://")):
            parts = urlsplit(raw)
            host = parts.netloc.lower()
            raw = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        in_scope = self.server.name == "app" and host == self.server.authority.lower()
        return host, in_scope, raw

    def _handle(self):
        received = time.monotonic()
        site, state = self.server.site, self.server.site.state
        host, in_scope, target = self._target()
        length = self.headers.get("Content-Length", "0")
        body = self.rfile.read(int(length)) if length.isdigit() and int(length) <= 65536 else b""
        raw_path, mark, query = target.partition("?")
        path = strip_path_parameters(raw_path)
        family = family_of(path, query) if in_scope else None
        if not in_scope:
            who, session, sid = GUEST, "none", None
            response = Response(200, page("Somewhere else", "<p>You left the shop.</p>"), note="out-of-scope")
        else:
            # A 429 holds the whole host until its Retry-After has passed. The limiter stands in front of the
            # application, as a proxy's would: a request it refuses never reaches the shop, so it uses up
            # none of the session's requests (otherwise where a session ends would hang on 429 timing, P29).
            who, session, sid = site.session(self.headers, count=False)
            if family is not None and family in site.knobs["disabled_families"]:
                response = Response(404, page("Not found", "<p>There is no such page.</p>", who), note="disabled")
            else:
                response = self._busy(state, family == "busy", site.knobs["retry_after"])
                if response is None:
                    who, session, sid = site.session(self.headers)
                    response = site.respond(self.command, path, query, self.headers, body, who, session, sid)
        if response.delay:
            time.sleep(response.delay)
        if in_scope and path == "/hostile/submit":
            response.note = f"hostile:{int(length) if length.isdigit() else -1}"
        receipt = secrets.token_hex(16)
        form_keys = tuple(sorted(parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True))) \
            if self.command == "POST" else ()
        with state.lock:
            arrival = Arrival(next(state.seq), time.monotonic(), self.server.name, host, in_scope, self.command,
                              target, path, query, who, session, response.status, response.location, receipt,
                              family, response.note, form_keys, received)
            state.arrivals.append(arrival)
        payload = b"" if self.command == "HEAD" else response.body
        try:
            self.send_response(response.status)
            self.send_header(RECEIPT_HEADER, receipt)
            self.send_header("Content-Type", response.media_type)
            self.send_header("Content-Length", str(len(response.body)))
            self.send_header("Cache-Control", "no-store")
            if response.location:
                self.send_header("Location", response.location)
            for name, value in response.fields:
                self.send_header(name, value)
            self.end_headers()
            if payload:
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _busy(self, state, counted, retry_after):
        now = time.monotonic()
        with state.lock:
            if now < state.blocked_until:
                # The time left, rounded up: a client that waits as long as it is told must not come back inside
                # the window (rounded to the nearest second, 1.25 s left read "1", CI, 14 December 2026).
                return Response(429, _TOO_MANY, note="busy:blocked",
                                fields=[("Retry-After", str(max(1, math.ceil(state.blocked_until - now))))])
            if not counted:
                return None
            state.busy.append(now)
            while state.busy and state.busy[0] < now - BUSY_WINDOW:
                state.busy.popleft()
            if len(state.busy) >= BUSY_BURST:
                state.busy.clear()
                state.blocked_until = now + retry_after
                state.retry_windows.append((now, now + retry_after))
                return Response(429, _TOO_MANY, note="busy:limited",
                                fields=[("Retry-After", str(retry_after))])
        return None

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _handle


_TOO_MANY = b"<!doctype html><title>Busy</title><p>Too many requests.</p>"


class _Server(ThreadingHTTPServer):
    daemon_threads = True


@contextmanager
def pitfall_site(*, named_hosts=False, seed=0, session_requests=SESSION_REQUESTS, slow_seconds=SLOW_SECONDS,
                 big_file_bytes=BIG_FILE_BYTES, retry_after=RETRY_AFTER, disabled_families=()):
    """Serve the site on loopback; yield a PitfallSite. The seed fixes the site's own tokens and layouts.

    disabled_families removes whole families (their links go, their paths answer 404), to measure the rest of
    the site when one family stops a crawler; their pitfalls then do not apply, and the gate refuses such runs.
    """
    disabled_families = tuple(sorted(disabled_families))
    unknown = set(disabled_families) - {p.family for p in PITFALLS} - {"slow", "busy"}
    if unknown:
        raise ValueError(f"Unknown families: {sorted(unknown)}")
    if type(retry_after) is not int or retry_after < 1:
        raise ValueError("Retry-After is a whole number of seconds")
    knobs = {"session_requests": session_requests, "slow_seconds": slow_seconds, "big_file_bytes": big_file_bytes,
             "retry_after": retry_after, "disabled_families": disabled_families}
    with ExitStack() as stack:
        servers = {}
        for name, host in (("app", APP_HOST), ("decoy", DECOY_HOST)):
            server = _Server(("127.0.0.1", 0), _Handler)
            stack.callback(server.server_close)
            server.name = name
            server.authority = f"{host if named_hosts else '127.0.0.1'}:{server.server_port}"
            servers[name] = server
        state = _State(seed)
        site = PitfallSite(servers, state, named_hosts, knobs)
        for server in servers.values():
            server.site = site
            worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            worker.start()
            stack.callback(worker.join, 5)
            stack.callback(server.shutdown)
        yield site
