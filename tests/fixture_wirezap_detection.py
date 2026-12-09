"""A loopback clinic site with seeded vulnerabilities and safe look-alikes.

Each seeded issue names the scan rule that should report it. Every other page,
and a fixed twin of each vulnerable endpoint, is a negative for those rules, so
a benchmark can count true and false positives and misses. The path traversal
and command injection endpoints only pretend: they never read a file or run a
command, and answer with fixed text that looks like the real thing.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import posixpath
import re
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlsplit

# The scored scan rules: passive rules look at every response, active rules at the named parameter.
PASSIVE = {
    10020: "anti-clickjacking header missing",
    10021: "X-Content-Type-Options header missing",
    10038: "Content Security Policy header not set",
    10036: "server version in the Server field",
    10037: "X-Powered-By field",
    10010: "cookie without HttpOnly",
    10054: "cookie without SameSite",
    10202: "form without an anti-CSRF token",
    2: "private IP address in the page",
}
ACTIVE = {
    40012: "reflected cross-site scripting",
    40018: "SQL injection",
    6: "path traversal",
    90020: "OS command injection",
}
# PTK reports what it finds in the browser under rule IDs from 200000 (DAST), 210000 (IAST) and
# 220000 (SAST); 230000 is its active scan rule, which runs the DAST and IAST engines by default.
PTK_RULES = range(200000, 230001)
PTK_ACTIVE_RULE = 230000

# (rule, path, parameter) for every seeded issue; a passive issue has no parameter.
EXPECTED = frozenset({
    (10020, "/legacy", None), (10021, "/legacy", None), (10038, "/legacy", None),
    (10036, "/server-info", None), (10037, "/server-info", None),
    (10010, "/login", None), (10054, "/login", None), (10202, "/login", None),
    (2, "/contact", None),
    (40012, "/search", "q"), (40018, "/item", "id"), (6, "/file", "name"), (90020, "/ping", "host"),
    # PTK's SAST engine finds the DOM sink, and its DAST engine the internal address on the contact page.
    ("ptk", "/app", None), ("ptk", "/contact", None),
})
# Pages a crawler can reach from the home page by following links and forms.
PAGES = ("/", "/about", "/hours", "/legacy", "/server-info", "/login", "/login-safe", "/contact", "/press",
         "/search", "/search-safe", "/item", "/item-safe", "/file", "/file-safe", "/ping", "/ping-safe",
         "/app", "/app-safe")

_SECURITY = (("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                         "frame-ancestors 'self'"),
             ("X-Frame-Options", "SAMEORIGIN"), ("X-Content-Type-Options", "nosniff"))
_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
_LINKS = (("/about", "About the clinic"), ("/hours", "Opening hours"), ("/legacy", "Old patient leaflet"),
          ("/server-info", "Server status"), ("/login", "Patient sign-in"), ("/login-safe", "Staff sign-in"),
          ("/contact", "Contact"), ("/press", "Press"), ("/search?q=flu", "Search"),
          ("/search-safe?q=flu", "Search the archive"), ("/item?id=1", "Leaflet 1"),
          ("/item-safe?id=1", "Archived leaflet 1"), ("/file?name=leaflet.txt", "Download a leaflet"),
          ("/file-safe?name=leaflet.txt", "Download an archived leaflet"), ("/ping?host=clinic.example", "Check a link"),
          ("/ping-safe?host=clinic.example", "Check an archived link"), ("/app#welcome", "Waiting room"),
          ("/app-safe#welcome", "Quiet room"))


@dataclass(frozen=True)
class Arrival:
    time: float
    method: str
    path: str
    query: str


def _page(title, body):
    return (f"<!DOCTYPE html><html><head><title>{html.escape(title)}</title></head>"
            f"<body><h1>{html.escape(title)}</h1>{body}</body></html>").encode()


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.lock = threading.Lock()
        self.log = []
        self.database = sqlite3.connect(":memory:", check_same_thread=False)
        self.database_lock = threading.Lock()
        self.database.executescript(
            "CREATE TABLE leaflet (id INTEGER PRIMARY KEY, title TEXT);"
            "INSERT INTO leaflet VALUES (1, 'Flu season'), (2, 'Hand washing'), (3, 'Vaccines');")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "clinic"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "Apache/2.4.29 (Ubuntu)" if urlsplit(self.path).path == "/server-info" else "clinic"

    def _reply(self, status, body, fields=(), security=True, content_type="text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if security:
            for name, value in _SECURITY:
                self.send_header(name, value)
        for name, value in fields:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(min(length, 65536))
        self._record()
        self._reply(303, b"", (("Location", "/"),))

    def _record(self):
        url = urlsplit(self.path)
        with self.server.lock:
            self.server.log.append(Arrival(time.time(), self.command, url.path, url.query))

    def do_GET(self):
        self._record()
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        value = (query.get(next(iter(query), ""), [""]) or [""])[0] if query else ""
        page = getattr(self, "_" + url.path.strip("/").replace("-", "_") if url.path != "/" else "_home", None)
        if page is None or url.path not in PAGES:
            self._reply(404, _page("Not found", "<p>No such page.</p>"))
            return
        page(query, value)

    # Pages without seeded issues.
    def _home(self, query, value):
        links = "".join(f'<li><a href="{href}">{html.escape(text)}</a></li>' for href, text in _LINKS)
        self._reply(200, _page("Clinic", f"<ul>{links}</ul>"))

    def _about(self, query, value):
        self._reply(200, _page("About", "<p>A small clinic.</p>"), (("Cache-Control", "max-age=60"),))

    def _hours(self, query, value):
        self._reply(200, _page("Hours", "<p>Open every weekday.</p>"))

    def _press(self, query, value):
        self._reply(200, _page("Press", "<p>Version 10 of the leaflet series is out.</p>"))

    def _login_safe(self, query, value):
        form = ('<form method="post" action="/login-safe"><input name="csrf_token" type="hidden" value="'
                'Q2xpbmljU2FmZVRva2Vu"><input name="user"><input name="password" type="password">'
                '<button>Sign in</button></form>')
        self._reply(200, _page("Staff sign-in", form),
                    (("Set-Cookie", "staff=1; Path=/; HttpOnly; SameSite=Lax"), ("Cache-Control", "no-store")))

    # Passive issues.
    def _legacy(self, query, value):
        self._reply(200, _page("Old leaflet", "<p>Printed in 2009.</p>"), (("Cache-Control", "max-age=60"),),
                    security=False)

    def _server_info(self, query, value):
        self._reply(200, _page("Server status", "<p>All systems normal.</p>"), (("X-Powered-By", "PHP/7.2.24"),))

    def _login(self, query, value):
        form = ('<form method="post" action="/login"><input name="user"><input name="password" type="password">'
                '<button>Sign in</button></form>')
        self._reply(200, _page("Patient sign-in", form), (("Set-Cookie", "patient=1; Path=/"),
                                                          ("Cache-Control", "no-store")))

    def _contact(self, query, value):
        self._reply(200, _page("Contact", "<p>Internal helpdesk: 10.0.0.5</p>"))

    # Active issues and their fixed twins.
    def _search(self, query, value):
        self._reply(200, _page("Search", f"<p>Results for {value}</p>"), (("Cache-Control", "no-store"),))

    def _search_safe(self, query, value):
        self._reply(200, _page("Search", f"<p>Results for {html.escape(value)}</p>"), (("Cache-Control", "no-store"),))

    def _item(self, query, value):
        if not value:
            self._leaflets(self._query("SELECT title FROM leaflet"))
            return
        try:
            rows = self._query(f"SELECT title FROM leaflet WHERE id = {value}")
        except sqlite3.Error:
            self._reply(500, _page("Error", "<p>Something went wrong.</p>"))
            return
        self._leaflets(rows)

    def _item_safe(self, query, value):
        if not value:
            self._leaflets(self._query("SELECT title FROM leaflet"))
            return
        try:
            rows = self._query("SELECT title FROM leaflet WHERE id = ?", (value,))
        except sqlite3.Error:
            rows = []
        self._leaflets(rows)

    def _leaflets(self, rows):
        items = "".join(f"<li>{html.escape(title)}</li>" for title, in rows)
        self._reply(200, _page("Leaflets", f"<ul>{items}</ul>"))

    def _query(self, sql, parameters=()):
        with self.server.database_lock:
            return self.server.database.execute(sql, parameters).fetchall()

    def _file(self, query, value):
        # Join the name to the leaflet folder as a careless handler would, then read what it names.
        resolved = posixpath.normpath(posixpath.join("/srv/leaflets", value.replace("\\", "/")))
        if resolved == "/etc/passwd":
            self._reply(200, _PASSWD.encode(), content_type="text/plain")
        else:
            self._reply(200, b"Wash your hands.\n" if resolved == "/srv/leaflets/leaflet.txt"
                        else b"No such leaflet.\n", content_type="text/plain")

    def _file_safe(self, query, value):
        self._reply(200, b"Wash your hands.\n" if value == "leaflet.txt" else b"No such leaflet.\n",
                    content_type="text/plain")

    def _ping(self, query, value):
        output = f"PING {html.escape(value)}: reachable\n"
        if re.search(r"[;&|`$\n]\s*\(?\s*cat\s+/etc/passwd", value):
            output += _PASSWD
        self._reply(200, _page("Link check", f"<pre>{output}</pre>"))

    def _ping_safe(self, query, value):
        ok = re.fullmatch(r"[a-z0-9.-]{1,64}", value) is not None
        self._reply(200, _page("Link check", f"<pre>PING {html.escape(value)}: "
                                             f"{'reachable' if ok else 'invalid name'}</pre>"))

    # A DOM issue for browser-side analysis, and its fixed twin.
    def _app(self, query, value):
        script = ("<div id=out></div><script>document.getElementById('out').innerHTML = "
                  "decodeURIComponent(location.hash.slice(1));</script>")
        self._reply(200, _page("Waiting room", script))

    def _app_safe(self, query, value):
        script = ("<div id=out></div><script>document.getElementById('out').textContent = "
                  "decodeURIComponent(location.hash.slice(1));</script>")
        self._reply(200, _page("Quiet room", script))


class DetectionSite:
    def __init__(self, base, server):
        self.base = base
        self._server = server

    def arrivals(self):
        with self._server.lock:
            return tuple(self._server.log)


@contextmanager
def detection_site():
    server = _Server()
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield DetectionSite(f"http://127.0.0.1:{server.server_port}", server)
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
        server.database.close()
