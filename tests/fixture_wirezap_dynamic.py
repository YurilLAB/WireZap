"""A loopback site whose pages change, for checking that crawl response reuse never hides a change.

Every page states the version of the state it shows in ``<meta name="wz-state" content="key=version">``.
The site records when each state changed, so a grader can tell whether a page a crawler received
was current when the crawler asked for it.

The state changes in the ways crawlers meet on real sites:

* ``/exhibits`` turns to a new room every ``rotate`` seconds, and links to it.
* Visiting ``/`` without a ``sid`` cookie starts a visitor session with ``Set-Cookie``.
* ``/members/sign-in`` and ``/members/sign-out`` are links (GET requests) that sign the visitor
  in or out on the server alone, without a new cookie. The sign-out page is the same each time.
* ``/members/cart/add?item=N`` is a link that adds to the cart; a form POSTs to empty it.
* ``/news`` is ``no-store`` with a new nonce on each load, ``/notices`` is ``no-cache``,
  ``/about`` has ``max-age=300``, ``/visit`` and ``/members/cart`` have no lifetime.
"""

from bisect import bisect_right
from contextlib import contextmanager
from dataclasses import dataclass
from html import escape
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import itertools
import re
import secrets
import threading
import time
from urllib.parse import parse_qs, urlsplit


STATE_PATTERN = re.compile(rb'<meta name="wz-state" content="([^"=]+)=([0-9]+)">')
ROUTES = {
    "/": "home", "/about": "about", "/visit": "visit", "/exhibits": "exhibits", "/news": "news",
    "/notices": "notices", "/members": "members", "/members/sign-in": "sign-in",
    "/members/sign-out": "sign-out", "/members/cart": "cart", "/members/cart/add": "cart-add",
    "/members/statement": "statement",
}
ROOM = re.compile(r"/exhibits/room-([0-9]{1,4})")
# Pages a crawler can reach by following links.
REACHABLE = frozenset(ROUTES.values()) | {"room"}
# Links whose GET changes the server state.
SIDE_EFFECTS = frozenset({"sign-in", "sign-out", "cart-add"})


_MEMBER_LINKS = "<ul>" + "".join(f'<li><a href="{p}">{p}</a></li>' for p in (
    "/members/cart", "/members/cart/add?item=1", "/members/cart/add?item=2", "/members/statement",
    "/members/sign-out")) + "</ul>"


@dataclass(frozen=True)
class Arrival:
    time: float
    method: str
    path: str
    query: str
    sid: str
    status: int


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, rotate):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.rotate = rotate
        self.start = time.time()
        self.lock = threading.Lock()
        self.sessions = {}
        self.changes = {}
        self.log = []
        self.next_sid = itertools.count(1)

    def change(self, key):
        """Record a new version of a state; return it."""
        now = time.time()
        times = self.changes.setdefault(key, [])
        times.append(now)
        return len(times)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _sid(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        morsel = cookie.get("sid")
        return morsel.value if morsel is not None and morsel.value in self.server.sessions else ""

    def _page(self, key, version, title, body):
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
                f'<meta name="wz-state" content="{key}={version}"><title>{escape(title)}</title></head>'
                f"<body><h1>{escape(title)}</h1>{body}</body></html>").encode()

    def _reply(self, status, body, fields=(), sid=""):
        # Record the arrival before answering, so a client that has its response also finds it in the log.
        parts = urlsplit(self.path)
        with self.server.lock:
            self.server.log.append(Arrival(time.time(), self.command, parts.path, parts.query, sid, status))
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in fields:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._serve()

    do_HEAD = do_GET

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(min(length, 65536))
        sid = self._sid()
        if urlsplit(self.path).path != "/members/cart/clear" or not sid:
            self._reply(405, self._page("other", 0, "Not allowed", ""), sid=sid)
            return
        with self.server.lock:
            self.server.change("cart:" + sid)
        self._reply(303, b"", [("Location", "/members/cart")], sid)

    def _serve(self):
        parts = urlsplit(self.path)
        path, server = parts.path, self.server
        sid = self._sid()
        fields = []
        links = ""
        with server.lock:
            if path == "/":
                if not sid:
                    sid = str(next(server.next_sid))
                    server.sessions[sid] = {"signed_in": False}
                    fields.append(("Set-Cookie", f"sid={sid}; Path=/; HttpOnly; SameSite=Lax"))
                links = "".join(f'<li><a href="{p}">{p}</a></li>'
                                for p in ("/about", "/visit", "/exhibits", "/news", "/notices", "/members"))
                body = self._page("home", 0, "Dynamic museum", f"<ul>{links}</ul>")
            elif path == "/about":
                fields.append(("Cache-Control", "max-age=300"))
                body = self._page("about", 0, "About", '<a href="/">Home</a>')
            elif path == "/visit":
                body = self._page("visit", 0, "Visit", '<a href="/">Home</a>')
            elif path == "/exhibits":
                room = int((time.time() - server.start) // server.rotate)
                body = self._page("exhibits", room, "Exhibits",
                                  f'<a href="/exhibits/room-{room}">Room {room}</a> <a href="/">Home</a>')
            elif ROOM.fullmatch(path):
                fields.append(("Cache-Control", "max-age=60"))
                body = self._page("room", 0, "Room", '<a href="/exhibits">Exhibits</a>')
            elif path == "/news":
                fields += [("Cache-Control", "no-store"), ("Pragma", "no-cache")]
                body = self._page("news", 0, "News", f"<p>Edition {secrets.token_hex(8)}</p>")
            elif path == "/notices":
                fields.append(("Cache-Control", "no-cache"))
                body = self._page("notices", 0, "Notices", '<a href="/">Home</a>')
            elif path.startswith("/members"):
                body = self._members(path, parts.query, sid, fields)
            else:
                body = None
        if body is None:
            self._reply(404, self._page("other", 0, "Not found", ""), sid=sid)
        else:
            self._reply(200, body, fields, sid)

    def _members(self, path, query, sid, fields):
        server = self.server
        session = server.sessions.get(sid)
        auth = "auth:" + sid
        if path == "/members/sign-in" and session is not None:
            session["signed_in"] = True
            version = server.change(auth)
            # Crawlers rarely open a page they have seen again, so link the signed-in pages here.
            return self._page(auth, version, "Signed in", _MEMBER_LINKS)
        if path == "/members/sign-out" and session is not None:
            # The same page each time, as on most sites, though it changes the session.
            if session["signed_in"]:
                session["signed_in"] = False
                server.change(auth)
            return self._page("signed-out", 0, "Signed out", '<a href="/members">Members</a>')
        if path not in ROUTES:
            return None
        if session is None or not session["signed_in"]:
            version = len(server.changes.get(auth, ())) if session is not None else 0
            return self._page(auth, version, "Members",
                              '<p>Please sign in.</p><a href="/members/sign-in">Sign in</a>')
        if path == "/members":
            return self._page(auth, len(server.changes[auth]), "Members", _MEMBER_LINKS)
        cart = "cart:" + sid
        if path == "/members/cart/add":
            item = parse_qs(query).get("item", ["0"])[0]
            version = server.change(cart)
            return self._page(cart, version, "Added", f'<p>Added item {escape(item)}.</p>'
                              '<a href="/members/cart">Cart</a>')
        if path == "/members/cart":
            fields.append(("Cache-Control", "private"))
            version = len(server.changes.get(cart, ()))
            return self._page(cart, version, "Cart",
                              f"<p>Changes: {version}</p>"
                              '<form method="post" action="/members/cart/clear"><button>Empty</button></form>'
                              '<a href="/members">Members</a>')
        # The statement.
        fields.append(("Cache-Control", "private, no-cache"))
        return self._page(auth, len(server.changes[auth]), "Statement", '<a href="/members">Members</a>')


@dataclass(frozen=True)
class DynamicSite:
    base: str
    _server: _Server

    def arrivals(self):
        with self._server.lock:
            return tuple(self._server.log)

    def version_at(self, key, when):
        """Return the version of the state at the given time, and when it took that version."""
        server = self._server
        if key == "exhibits":
            room = max(0, int((when - server.start) // server.rotate))
            return room, server.start + room * server.rotate
        with server.lock:
            times = list(server.changes.get(key, ()))
        version = bisect_right(times, when)
        return version, times[version - 1] if version else server.start


@contextmanager
def dynamic_site(rotate=8.0):
    server = _Server(rotate)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield DynamicSite(f"http://127.0.0.1:{server.server_port}", server)
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def stamp(body):
    """Return the (key, version) a page states, or None."""
    match = STATE_PATTERN.search(body)
    return None if match is None else (match.group(1).decode(), int(match.group(2)))


def route(path):
    if ROOM.fullmatch(path):
        return "room"
    return ROUTES.get(path)
