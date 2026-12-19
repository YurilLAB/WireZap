"""The clinic in larger editions: a seeded practice, the same practice patched, and a patched one with decoys.

``fixture_wirezap_detection`` serves the small classic clinic. These editions serve a bigger health
centre with services, doctors, news, leaflets, tools, a JSON API and a patient portal behind a sign-in. The
light security is the same in every edition: security headers on every page, a sign-in form and POST forms
whose CSRF token must match a cookie, an HttpOnly SameSite session cookie, members' pages that send visitors
without a session to the sign-in form, and a sign-out link.

* ``practice``: 19 seeded issues for passive, active and browser checks (``EXPECTED["practice"]``), three of
  them only in the portal, so a scan finds them only when it signs in, and one on a page only a browser
  reaches. Every other page is a negative.
* ``patched``: the same pages, links and forms with every issue fixed. Any alert of a scored rule is a
  false positive.
* ``lookalikes``: the patched practice and a blog of decoys: pages that quote a password file, an SQL error,
  server versions or a version number shaped like a private address, that echo input safely, that show a
  redirect target without redirecting, and that delete a cookie.

As in the classic clinic, nothing reads a file or runs a command: the traversal and command pages answer
with fixed text that looks like the real thing, and the SQL pages query an in-memory SQLite database.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import posixpath
import re
import secrets
import sqlite3
import threading
import time
from types import MappingProxyType
from urllib.parse import parse_qs, quote, urlsplit

EDITIONS = ("practice", "patched", "lookalikes")
PASSIVE = MappingProxyType({
    10020: "anti-clickjacking header missing", 10021: "X-Content-Type-Options header missing",
    10038: "Content Security Policy header not set", 10036: "server version in the Server field",
    10037: "X-Powered-By field", 10010: "cookie without HttpOnly", 10054: "cookie without SameSite",
    10202: "form without an anti-CSRF token", 2: "private IP address in the page",
    10098: "cross-domain misconfiguration", 10017: "script from another domain",
    10062: "card number in the page", 10024: "personal data in the URL",
})
ACTIVE = MappingProxyType({
    40012: "reflected cross-site scripting", 40018: "SQL injection", 6: "path traversal",
    90020: "OS command injection", 20019: "external redirect", 90035: "server-side template injection",
    40003: "CRLF injection",
    # WireZap's own rule. No edition seeds a page that only says whether a file exists (the download page shows
    # the file, which is the path traversal rule's finding), so any alert of it is a false positive.
    300001: "file existence through path traversal",
})
PTK_RULES = range(200000, 230001)
PTK_ACTIVE_RULE = 230000
_SEEDED = frozenset({
    (10020, "/legacy/leaflet", None), (10021, "/legacy/leaflet", None), (10038, "/legacy/leaflet", None),
    (10036, "/status", None), (10037, "/status", None),
    (10010, "/preferences", None), (10054, "/preferences", None),
    (10202, "/newsletter", None), (2, "/contact", None), (10098, "/api/opening-times", None),
    (40012, "/search", "q"), (40012, "/portal/messages", "q"),
    (40018, "/api/leaflets", "id"), (40018, "/portal/records", "id"),
    (6, "/leaflets/download", "name"), (90020, "/tools/ping", "host"), (20019, "/go", "to"),
    ("ptk", "/waiting-room", None),
    # A signed-in visitor's preferences page sets a second cookie with the same faults.
    (10010, "/portal/preferences", None),
    (10017, "/booking", None), (10062, "/payments/receipt", None), (10024, "/appointments/confirm", None),
    (90035, "/reminders/preview", "message"), (40003, "/language", "lang"),
    # Two line breaks end the header fields, so the visitor's text becomes the page: the split response is a
    # reflected cross-site scripting hole too.
    (40012, "/language", "lang"),
})
EXPECTED = MappingProxyType({"practice": _SEEDED, "patched": frozenset(), "lookalikes": frozenset()})
# Seeded issues a scan can find only when it is signed in to the portal.
PORTAL = frozenset(key for key in _SEEDED if key[1].startswith("/portal/"))
PATIENT = MappingProxyType({"username": "patient", "password": "harbour-clinic-2026"})
SIGN_OUT = "/portal/sign-out"
SIGNED_OUT_MARK = 'id="portal-sign-in"'
SIGNED_IN_MARK = "Signed in to the patient portal"

_PUBLIC = ("/", "/about", "/hours", "/press", "/services/", "/services/vaccinations", "/services/physio",
           "/services/travel-health", "/doctors/", "/doctors/profile", "/news/", "/news/item", "/legacy/leaflet",
           "/status", "/preferences", "/newsletter", "/contact", "/api/opening-times", "/search", "/api/leaflets",
           "/leaflets/", "/leaflets/download", "/tools/ping", "/go", "/waiting-room", "/portal/sign-in",
           SIGN_OUT, "/booking", "/payments/receipt", "/appointments/confirm", "/reminders/preview", "/language")
_PORTAL_PAGES = ("/portal/", "/portal/messages", "/portal/records", "/portal/preferences")
_BLOG = ("/blog/", "/blog/linux-tips", "/blog/sql-errors", "/blog/escaping", "/blog/redirects", "/blog/servers",
         "/blog/release-notes", "/blog/cookies")
_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
# A card number that passes the Luhn check, and one digit off it, which does not.
_CARD = "4539148803436467"
_NOT_A_CARD = "4539148803436468"
_WIDGET = "https://widgets.booking.example/v2/book.js"
_TEMPLATE = re.compile(r"(\{\{|\$\{)\s*(\d{1,9})\s*\*\s*(\d{1,9})\s*\}\}?")
_SQL_ERROR = ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
              "version for the right syntax to use near '1'' at line 1")
_HEADERS = (("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                        "frame-ancestors 'self'; form-action 'self'"),
            ("X-Frame-Options", "SAMEORIGIN"), ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "same-origin"))
HTML = "text/html; charset=utf-8"
_SCHEMA = (
    "CREATE TABLE leaflet (id INTEGER PRIMARY KEY, title TEXT);"
    "INSERT INTO leaflet VALUES (1, 'Flu season'), (2, 'Hand washing'), (3, 'Vaccines');"
    "CREATE TABLE record (id INTEGER PRIMARY KEY, note TEXT);"
    "INSERT INTO record VALUES (1, 'Flu vaccine given'), (2, 'Blood pressure normal'), (3, 'Physio booked');"
    "CREATE TABLE doctor (id INTEGER PRIMARY KEY, name TEXT, field TEXT);"
    "INSERT INTO doctor VALUES (1, 'Dr Amira Shah', 'Family medicine'), (2, 'Dr Tom Ellis', 'Travel health'),"
    " (3, 'Dr Rhian Jones', 'Physiotherapy');")
# The longest an injected query may run before SQLite stops it.
QUERY_SECONDS = 2


def pages(edition):
    """Every page a crawler can reach in the edition, signed in or not."""
    return _PUBLIC + _PORTAL_PAGES + (_BLOG if edition == "lookalikes" else ())


def negatives(edition):
    """The pages without a seeded issue."""
    seeded = {path for _, path, _ in EXPECTED[edition]}
    return tuple(path for path in pages(edition) if path not in seeded)


@dataclass(frozen=True)
class Arrival:
    time: float
    method: str
    path: str
    query: str
    status: int
    signed_in: bool


def _page(title, body, signed_in=False):
    account = (f'<p>{SIGNED_IN_MARK}. <a href="{SIGN_OUT}">Sign out</a></p>' if signed_in
               else '<p><a href="/portal/sign-in">Patient sign-in</a></p>')
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)} | Harbour '
            f'Street Health Centre</title></head><body><header><a href="/">Harbour Street Health Centre</a>'
            f'{account}<form method="get" action="/search" role="search"><input name="q" aria-label="Search">'
            f'<button>Search</button></form></header><main><h1>{html.escape(title)}</h1>{body}</main>'
            '</body></html>').encode()


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, edition):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.edition = edition
        self.lock = threading.Lock()
        self.log = []
        self.tokens = set()
        self.sessions = set()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "clinic"
    sys_version = ""

    def log_message(self, *args):
        pass

    @property
    def seeded(self):
        return self.server.edition == "practice"

    def version_string(self):
        if self.seeded and urlsplit(self.path).path == "/status":
            return "Apache/2.4.29 (Ubuntu)"
        return "clinic"

    # Requests.

    def _cookies(self):
        values = {}
        for header in self.headers.get_all("Cookie", []):
            for pair in header.split(";"):
                name, _, value = pair.strip().partition("=")
                values.setdefault(name, []).append(value)
        return values

    def _cookie(self, name):
        values = self._cookies().get(name, [])
        return values[0] if len(values) == 1 else None

    def _signed_in(self):
        session = self._cookie("clinic_session")
        with self.server.lock:
            return session is not None and session in self.server.sessions

    def _reply(self, status, body, fields=(), security=True, content_type=HTML):
        url = urlsplit(self.path)
        # Signed in as the request arrived: a sign-out has ended the session by now.
        arrival = Arrival(time.time(), self.command, url.path, url.query, status, self._arrived_signed_in)
        with self.server.lock:
            self.server.log.append(arrival)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if security:
            for name, value in _HEADERS:
                self.send_header(name, value)
        for name, value in fields:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, location, fields=()):
        self._reply(303, b"", (("Location", location),) + tuple(fields))

    def _not_found(self):
        self._reply(404, _page("Not found", "<p>No such page.</p>", self._signed_in()))

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._arrived_signed_in = self._signed_in()
        self._dispatch({})

    def do_POST(self):
        # One connection carries several requests: note each one's state as it arrives.
        self._arrived_signed_in = self._signed_in()
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not (lengths[0].isascii() and lengths[0].isdigit()) or int(lengths[0]) > 65536:
            self.close_connection = True
            self._reply(400, _page("Bad request", "<p>Send a short form.</p>"))
            return
        body = self.rfile.read(int(lengths[0])).decode("latin-1")
        form = parse_qs(body, keep_blank_values=True) if (
            self.headers.get_content_type() == "application/x-www-form-urlencoded") else {}
        self._dispatch(form)

    def _dispatch(self, form):
        url = urlsplit(self.path)
        if url.path not in pages(self.server.edition):
            self._not_found()
            return
        query = parse_qs(url.query, keep_blank_values=True)
        name = "_" + (url.path.strip("/").replace("/", "_").replace("-", "_") or "home")
        if self.command == "POST" and not hasattr(self, name + "_post"):
            self._reply(405, _page("Not allowed", "<p>This page takes no forms.</p>"))
            return
        if url.path in _PORTAL_PAGES and not self._signed_in():
            self._redirect("/portal/sign-in")
            return
        if self.command == "POST":
            getattr(self, name + "_post")(query, form)
        else:
            getattr(self, name)(query)

    def _value(self, query, name, default=""):
        return (query.get(name) or [default])[0]

    def _query(self, sql, parameters=()):
        # A database for each query: nothing writes, and no query waits for another page's, so one page's
        # injected delay never shows on another page. SQLite stops a query that runs too long.
        database = sqlite3.connect(":memory:")
        try:
            database.executescript(_SCHEMA)
            deadline = time.monotonic() + QUERY_SECONDS
            database.set_progress_handler(lambda: time.monotonic() > deadline, 10000)
            return database.execute(sql, parameters).fetchall()
        finally:
            database.close()

    def _show(self, title, body, fields=(), security=True, status=200):
        self._reply(status, _page(title, body, self._signed_in()), fields, security)

    # CSRF tokens: a form's hidden token must match the cookie the form set.

    def _form_token(self):
        token = self._cookie("clinic_csrf")
        with self.server.lock:
            if token in self.server.tokens:
                return token, ()
            token = secrets.token_urlsafe(24)
            self.server.tokens.add(token)
        return token, (("Set-Cookie", f"clinic_csrf={token}; Path=/; HttpOnly; SameSite=Strict"),)

    def _valid_token(self, form):
        token, sent = self._cookie("clinic_csrf"), form.get("csrf_token", [])
        with self.server.lock:
            known = token is not None and token in self.server.tokens
        return known and len(sent) == 1 and secrets.compare_digest(sent[0].encode(), token.encode())

    # Pages without seeded issues.

    def _home(self, query):
        links = [("/about", "About the centre"), ("/hours", "Opening hours"), ("/press", "Press"),
                 ("/services/", "Services"), ("/doctors/", "Our doctors"), ("/news/", "News"),
                 ("/leaflets/", "Leaflets"), ("/legacy/leaflet", "Old patient leaflet"), ("/status", "Service status"),
                 ("/preferences", "Display preferences"), ("/newsletter", "Newsletter"), ("/contact", "Contact"),
                 ("/api/opening-times", "Opening times (JSON)"), ("/search?q=flu", "Search for flu"),
                 ("/booking", "Book online"), ("/payments/receipt", "Your last receipt"),
                 ("/appointments/confirm?" + ("email=patient%40example.com" if self.seeded else "ref=HS1042"),
                  "Confirm your appointment"), ("/reminders/preview?message=See+you+soon", "Preview a reminder"),
                 ("/language?lang=en", "Use English"),
                 ("/tools/ping?host=clinic.example", "Check a link"), ("/go?to=/services/", "Go to services"),
                 ("/portal/", "Patient portal")]
        if self.server.edition == "lookalikes":
            links.append(("/blog/", "Staff blog"))
        items = "".join(f'<li><a href="{href}">{html.escape(text)}</a></li>' for href, text in links)
        self._show("Harbour Street Health Centre", f"<ul>{items}</ul>")

    def _about(self, query):
        self._show("About the centre", "<p>A community health centre on Harbour Street.</p>")

    def _hours(self, query):
        self._show("Opening hours", "<p>Open 8 am to 6 pm on weekdays.</p>")

    def _press(self, query):
        self._show("Press", "<p>Version 10 of the leaflet series is out.</p>")

    def _services(self, query):
        self._show("Services", '<ul><li><a href="vaccinations">Vaccinations</a></li><li><a href="physio">'
                   'Physiotherapy</a></li><li><a href="travel-health">Travel health</a></li></ul>'
                   '<button type="button" id="queue">Join the waiting room</button>'
                   "<script>document.getElementById('queue').addEventListener('click', () => "
                   "location.assign(['/waiting', 'room'].join('-') + '#welcome'));</script>")

    def _services_vaccinations(self, query):
        self._show("Vaccinations", "<p>Flu and travel vaccines by appointment.</p>")

    def _services_physio(self, query):
        self._show("Physiotherapy", "<p>Self-refer for back and joint pain.</p>")

    def _services_travel_health(self, query):
        self._show("Travel health", "<p>Book six weeks before you travel.</p>")

    def _doctors(self, query):
        items = "".join(f'<li><a href="profile?id={n}">{html.escape(name)}</a></li>'
                        for n, name, _ in self._query("SELECT id, name, field FROM doctor ORDER BY id"))
        self._show("Our doctors", f"<ul>{items}</ul>")

    def _doctors_profile(self, query):
        try:
            rows = self._query("SELECT name, field FROM doctor WHERE id = ?", (self._value(query, "id"),))
        except sqlite3.Error:
            rows = []
        body = "".join(f"<p>{html.escape(name)}: {html.escape(field)}</p>" for name, field in rows) or \
            "<p>No such doctor.</p>"
        self._show("Doctor", body)

    def _news(self, query):
        self._show("News", '<ul><li><a href="item?slug=flu-clinic">Flu clinics open</a></li>'
                   '<li><a href="item?slug=new-ramp">A new ramp at the door</a></li></ul>')

    def _news_item(self, query):
        stories = {"flu-clinic": "Flu clinics run every Saturday in October.",
                   "new-ramp": "The front door now has a gentle ramp."}
        story = stories.get(self._value(query, "slug"))
        self._show("News", f"<p>{html.escape(story)}</p>" if story else "<p>No such story.</p>")

    def _leaflets(self, query):
        self._show("Leaflets", '<ul><li><a href="download?name=flu.txt">Flu leaflet</a></li>'
                   '<li><a href="download?name=hands.txt">Hand washing leaflet</a></li></ul>'
                   '<p>Search the leaflet list: <a href="/api/leaflets?id=1">leaflet 1 (JSON)</a></p>')

    def _portal_sign_in(self, query):
        token, fields = self._form_token()
        self._show("Patient sign-in", f'<form {SIGNED_OUT_MARK} method="post" action="/portal/sign-in">'
                   f'<input type="hidden" name="csrf_token" value="{token}"><input name="username">'
                   '<input name="password" type="password"><button>Sign in</button></form>', fields)

    def _portal_sign_in_post(self, query, form):
        if not self._valid_token(form):
            self._show("Not allowed", "<p>The form has expired. Open it again.</p>", status=403)
            return
        password = form.get("password", [])
        if (form.get("username") == [PATIENT["username"]] and len(password) == 1
                and secrets.compare_digest(password[0].encode(), PATIENT["password"].encode())):
            session = secrets.token_urlsafe(24)
            with self.server.lock:
                self.server.sessions.add(session)
            self._redirect("/portal/", (("Set-Cookie", f"clinic_session={session}; Path=/; HttpOnly; SameSite=Lax"),))
        else:
            self._portal_sign_in(query)

    def _portal_sign_out(self, query):
        with self.server.lock:
            self.server.sessions.discard(self._cookie("clinic_session"))
        self._redirect("/", (("Set-Cookie", "clinic_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"),))

    def _portal(self, query):
        self._show("Patient portal", '<ul><li><a href="messages?q=repeat">Search your messages</a></li>'
                   '<li><a href="records?id=1">Your latest record</a></li><li><a href="preferences">Portal '
                   'preferences</a></li></ul>')

    def _waiting_room(self, query):
        sink = "innerHTML" if self.seeded else "textContent"
        self._show("Waiting room", "<div id=out></div><script>document.getElementById('out')."
                   f"{sink} = decodeURIComponent(location.hash.slice(1));</script>")

    # Passive issues, fixed outside the practice edition.

    def _legacy_leaflet(self, query):
        self._show("Old leaflet", "<p>Printed in 2009.</p>", security=not self.seeded)

    def _status(self, query):
        fields = (("X-Powered-By", "PHP/7.2.24"),) if self.seeded else ()
        self._show("Service status", "<p>All systems normal.</p>", fields)

    def _preferences(self, query):
        cookie = "theme=dark; Path=/" if self.seeded else "theme=dark; Path=/; HttpOnly; SameSite=Lax"
        self._show("Display preferences", "<p>Dark theme selected.</p>", (("Set-Cookie", cookie),))

    def _portal_preferences(self, query):
        cookie = "portal_view=list; Path=/portal/; SameSite=Lax" if self.seeded else \
            "portal_view=list; Path=/portal/; HttpOnly; SameSite=Lax"
        self._show("Portal preferences", "<p>Messages are shown as a list.</p>", (("Set-Cookie", cookie),))

    def _newsletter(self, query):
        token, fields = self._form_token()
        hidden = "" if self.seeded else f'<input type="hidden" name="csrf_token" value="{token}">'
        self._show("Newsletter", f'<form method="post" action="/newsletter">{hidden}<input name="email" '
                   'type="email"><button>Subscribe</button></form>', () if self.seeded else fields)

    def _newsletter_post(self, query, form):
        if not self.seeded and not self._valid_token(form):
            self._show("Not allowed", "<p>The form has expired. Open it again.</p>", status=403)
            return
        self._redirect("/")

    def _contact(self, query):
        token, fields = self._form_token()
        helpdesk = "Internal helpdesk: 10.0.0.5" if self.seeded else "Call the helpdesk on extension 2045"
        self._show("Contact", f'<p>{helpdesk}</p><form method="post" action="/contact"><input type="hidden" '
                   f'name="csrf_token" value="{token}"><textarea name="message"></textarea><button>Send</button>'
                   '</form>', fields)

    def _contact_post(self, query, form):
        if not self._valid_token(form):
            self._show("Not allowed", "<p>The form has expired. Open it again.</p>", status=403)
            return
        self._redirect("/contact")

    def _api_opening_times(self, query):
        fields = (("Access-Control-Allow-Origin", "*"),) if self.seeded else ()
        self._reply(200, json.dumps({"weekdays": "8:00-18:00"}).encode(), fields, content_type="application/json")

    def _booking(self, query):
        # The practice edition loads a booking widget from another site; its browser policy blocks it anyway.
        widget = f'<script src="{_WIDGET}"></script>' if self.seeded else ""
        self._show("Book online", f"<p>Choose a time below, or call reception.</p>{widget}")

    def _payments_receipt(self, query):
        # Not followed by a full stop: the PII rule takes "4539148803436467." for a decimal number.
        card = f"card {_CARD}" if self.seeded else f"the card ending {_CARD[-4:]}"
        self._show("Your last receipt", f"<p>Paid with {card} on 3 March: 12.50 for a travel vaccine.</p>")

    def _appointments_confirm(self, query):
        # The practice edition's link puts the patient's email address in the URL; the page shows nothing of it.
        self._show("Appointment", "<p>We sent the confirmation. See you on Tuesday.</p>")

    # Active issues, fixed outside the practice edition.

    def _reminders_preview(self, query):
        message = self._value(query, "message")
        shown = html.escape(message)
        if self.seeded:
            # A template engine fed the visitor's text: it works out the sums it finds.
            shown = _TEMPLATE.sub(lambda m: str(int(m[2]) * int(m[3])), shown)
        self._show("Reminder preview", f"<p>Your text message will read:</p><blockquote>{shown}</blockquote>")

    def _language(self, query):
        lang = self._value(query, "lang", "en")
        # Bytes as they came, so any text fits a header field.
        value = lang.encode("utf-8").decode("latin-1")
        if not self.seeded:
            value = value if re.fullmatch(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})?", value) else "en"
        # The connection closes after this answer, and says so before the field a line break can split: a split
        # leaves the rest of the page unread, and on a kept connection the next request would read it as its answer.
        self._show("Language", "<p>Pages will be shown in your language.</p>",
                   (("Connection", "close"), ("Content-Language", value)))

    def _search(self, query):
        term = self._value(query, "q")
        shown = term if self.seeded else html.escape(term)
        self._show("Search", f"<p>Results for {shown}</p>")

    def _portal_messages(self, query):
        term = self._value(query, "q")
        shown = term if self.seeded else html.escape(term)
        self._show("Your messages", f"<p>Messages matching {shown}</p>")

    def _api_leaflets(self, query):
        value = self._value(query, "id")
        try:
            if not value:
                rows = self._query("SELECT id, title FROM leaflet")
            elif self.seeded:
                rows = self._query(f"SELECT id, title FROM leaflet WHERE id = {value}")
            else:
                rows = self._query("SELECT id, title FROM leaflet WHERE id = ?", (value,))
        except sqlite3.Error:
            self._reply(500, b'{"error":"database error"}', content_type="application/json")
            return
        self._reply(200, json.dumps([{"id": i, "title": t} for i, t in rows]).encode(),
                    content_type="application/json")

    def _portal_records(self, query):
        value = self._value(query, "id")
        if not value:
            self._show("Your records", '<p>Choose <a href="records?id=1">your latest record</a>.</p>')
            return
        try:
            if self.seeded:
                rows = self._query(f"SELECT note FROM record WHERE id = {value}")
            else:
                rows = self._query("SELECT note FROM record WHERE id = ?", (value,))
        except sqlite3.Error:
            self._show("Error", "<p>Something went wrong.</p>", status=500)
            return
        notes = "".join(f"<li>{html.escape(note)}</li>" for note, in rows)
        self._show("Your records", f"<ul>{notes}</ul>")

    def _leaflets_download(self, query):
        name = self._value(query, "name")
        texts = {"flu.txt": b"Get your flu vaccine in October.\n", "hands.txt": b"Wash your hands.\n"}
        if self.seeded:
            resolved = posixpath.normpath(posixpath.join("/srv/leaflets", name.replace("\\", "/")))
            if resolved == "/etc/passwd":
                self._reply(200, _PASSWD.encode(), content_type="text/plain")
                return
            text = texts.get(resolved.removeprefix("/srv/leaflets/"), b"No such leaflet.\n")
        else:
            text = texts.get(name, b"No such leaflet.\n")
        self._reply(200, text, content_type="text/plain")

    def _tools_ping(self, query):
        host = self._value(query, "host")
        if self.seeded:
            output = f"PING {html.escape(host)}: reachable\n"
            # As a shell runs it: a variable nobody set expands to nothing ("cat$ab $ab/etc$ab/passwd").
            unset = re.sub(r"\$(?:\{\w+\}|[A-Za-z_]\w*)", "", host)
            if any(re.search(r"[;&|`$\n]\s*\(?\s*cat\s+/etc/passwd", text) for text in (host, unset)):
                output += _PASSWD
        else:
            ok = re.fullmatch(r"[a-z0-9.-]{1,64}", host) is not None
            output = f"PING {html.escape(host)}: {'reachable' if ok else 'invalid name'}\n"
        self._show("Link check", f"<pre>{output}</pre>")

    def _go(self, query):
        target = self._value(query, "to", "/")
        if self.seeded:
            # Open to any address, but a field value: control characters and other text are escaped, so the
            # page splits no response (CRLF injection is not seeded here).
            self._redirect(quote(target, safe="/\\:?#[]@!$&'()*+,;=%~"))
        elif _local_path(target):
            self._redirect(quote(target, safe="/:?#[]@!$&'()*+,;=%~"))
        else:
            self._show("Leaving the site", "<p>We only send you to pages on this site.</p>", status=400)

    # Decoys in the lookalikes edition: each looks like an issue a scored rule reports, and is not one.

    def _blog(self, query):
        self._show("Staff blog", '<ul><li><a href="linux-tips?page=1">Linux tips</a></li><li><a href="sql-errors'
                   '?id=1">Reading SQL errors</a></li><li><a href="escaping?q=tags">Escaping output</a></li>'
                   '<li><a href="redirects?to=/services/">Checking redirects</a></li><li><a href="servers">'
                   'Our old servers</a></li><li><a href="release-notes">Release notes</a></li><li><a href='
                   '"cookies">Clearing cookies</a></li></ul>')

    def _blog_linux_tips(self, query):
        self._show("Linux tips", "<p>A password file starts like this; never serve it:</p>"
                   f"<pre>{_PASSWD}</pre><p>Page {html.escape(self._value(query, 'page', '1'))}.</p>")

    def _blog_sql_errors(self, query):
        self._show("Reading SQL errors", f"<p>An error such as</p><blockquote>{html.escape(_SQL_ERROR)}"
                   "</blockquote><p>means a query was built from text. Example "
                   f"{html.escape(self._value(query, 'id', '1'))}.</p>")

    def _blog_escaping(self, query):
        term = self._value(query, "q")
        encoded = json.dumps(term).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        self._show("Escaping output", f"<p>You searched for {html.escape(term)}.</p>"
                   f'<pre>{html.escape(term)}</pre><script>const term = {encoded};</script>')

    def _blog_redirects(self, query):
        target = self._value(query, "to")
        self._show("Checking redirects", f"<p>A careless page would send you to <code>{html.escape(target)}"
                   "</code>. This one does not.</p>")

    def _blog_servers(self, query):
        self._show("Our old servers", "<p>Until 2019 the booking site ran on Apache/2.4.29 (Ubuntu) with "
                   "PHP/7.2.24. Both are long gone. Its pages loaded "
                   f"<code>{html.escape(f'<script src={chr(34)}{_WIDGET}{chr(34)}>')}</code>, which we dropped.</p>")

    def _blog_release_notes(self, query):
        self._show("Release notes", "<p>Release 10.2.0.4 of the booking app fixes the calendar. Order "
                   f"{_NOT_A_CARD} for new card readers has shipped. A reminder such as "
                   "<code>{{ 7*7 }}</code> is now sent as typed.</p>")

    def _blog_cookies(self, query):
        self._show("Clearing cookies", "<p>We cleared the old consent cookie.</p>",
                   (("Set-Cookie", "consent=; Path=/; Max-Age=0"),))


def _local_path(target):
    """A path on this site as a browser reads it (WHATWG URL parsing): no scheme or host, no backslash, which
    browsers read as a slash, and no control character, which they drop, as in "/\\t/evil.example"."""
    return (target.startswith("/") and not target.startswith("//") and "\\" not in target
            and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in target) and not urlsplit(target).netloc)


class ClinicSite:
    def __init__(self, edition, base, server):
        self.edition = edition
        self.base = base
        self._server = server

    def arrivals(self):
        with self._server.lock:
            return tuple(self._server.log)


@contextmanager
def clinic_site(edition):
    if edition not in EDITIONS:
        raise ValueError("Unknown clinic edition")
    server = _Server(edition)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield ClinicSite(edition, f"http://127.0.0.1:{server.server_port}", server)
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
