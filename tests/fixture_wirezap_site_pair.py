"""Paired loopback sites with fixed navigation, a demo session and known response labels."""

import base64
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
from threading import Lock, Thread
from typing import NamedTuple


ROUTES = {
    "/": "home", "/guide": "guide", "/guide/topics": "topics", "/guide/topics/archive": "archive",
    "/extras": "extras", "/extras/release-notes": "release-notes", "/login": "login",
    "/dashboard": "dashboard", "/dashboard/activity": "activity", "/api/catalog": "catalog",
    "/api/profile": "profile", "/private/unlinked": "unlinked",
}
PROTECTED = frozenset({"dashboard", "activity", "profile"})
HELD_OUT = frozenset({"unlinked"})
DOCUMENT_ROUTES = frozenset(ROUTES.values()) - HELD_OUT - {"catalog", "profile"}
FINDING_ROUTES = {"credential-canary": "archive", "policy-canary": "catalog", "nosniff-missing": "catalog"}
MARKERS = {
    "credential-canary": b"WIREZAP_TEST_ONLY_NOT_A_CREDENTIAL",
    "policy-canary": b"WIREZAP_TEST_ONLY_POLICY_EXAMPLE",
}
RECEIPT_HEADER = "X-WireZap-Pair-Receipt"
_AUXILIARY = {"/favicon.ico", "/robots.txt", "/sitemap.xml"}
_DEMO_FORM = b"intent=demo"
_COOKIE = "wirezap_fixture_session"
_EXTRAS_JS = "document.querySelector('button').onclick=()=>location.assign(['/', 'extras'].join(''));"
_PROFILE_JS = "fetch('/api/profile').then(r=>r.json()).then(p=>document.querySelector('output').textContent=p.role);"
_CSP = ("default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
        "script-src " + " ".join("'sha256-" + base64.b64encode(hashlib.sha256(js.encode()).digest()).decode() + "'"
                                 for js in (_EXTRAS_JS, _PROFILE_JS)))


def _html(title, content):
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>'
            f'<link rel="icon" href="data:,"></head><body><main><h1>{title}</h1>{content}</main></body></html>').encode()


def _bodies(variant):
    if variant not in ("good", "bad"):
        raise ValueError("Unknown site variant")
    catalog = {"items": ["Field guide", "Release notes"], "classification": "public demonstration"}
    archive_note = "<!-- Synthetic archive entry. -->"
    if variant == "bad":
        archive_note = "<!-- Inert credential example: " + MARKERS["credential-canary"].decode() + " -->"
        catalog["fixture_policy_example"] = MARKERS["policy-canary"].decode()
    return {
        "/": _html("Documentation desk", '<a href="/guide">Field guide</a> <a href="/login">Sign in</a> '
                   '<a href="/dashboard">Workspace</a> <button>More resources</button>'
                   f'<script>{_EXTRAS_JS}</script>'),
        "/guide": _html("Field guide", '<a href="/guide/topics">Browse topics</a> '
                        '<a href="/api/catalog">Public catalog (JSON)</a>'),
        "/guide/topics": _html("Topics", '<details><summary>Earlier editions</summary>'
                               '<a href="/guide/topics/archive">Archive</a></details>'),
        "/guide/topics/archive": _html("Archive", "<p>Edition 1 was published in March.</p>" + archive_note),
        "/extras": _html("More resources", '<a href="/extras/release-notes">Release notes</a>'),
        "/extras/release-notes": _html("Release notes", "<p>The field guide now includes a public catalog.</p>"),
        "/login": _html("Sign in", '<p>Enter the local demo workspace.</p><form action="/login" method="post">'
                        '<input type="hidden" name="intent" value="demo"><button type="submit">Enter demo</button></form>'),
        "/dashboard": _html("Demo workspace", '<a href="/dashboard/activity">Activity</a> '
                            f'<output></output><script>{_PROFILE_JS}</script>'),
        "/dashboard/activity": _html("Activity", "<p>The demo workspace contains one sample activity.</p>"),
        "/api/catalog": json.dumps(catalog, sort_keys=True).encode(),
        "/api/profile": b'{"role":"demo","dataset":"synthetic"}',
        "/private/unlinked": _html("Unlisted control", "<p>This control has no inbound link.</p>"),
    }


_BODIES = {variant: _bodies(variant) for variant in ("good", "bad")}


def expected_body(variant, path):
    """Return the exact bytes of a successful representation at a fixed inventory path."""
    return _BODIES[variant][path]


class Arrival(NamedTuple):
    method: str
    path: str
    status: int
    authenticated: bool
    destination: str | None
    receipt: str
    body_sha256: str
    fetch_metadata: tuple
    nosniff: bool
    target_sha256: str | None
    media_type: str
    location: str | None
    content_length: int


def receipt_fetch_metadata(headers):
    """Keep the document signals readable and compare other values without recording them verbatim."""
    fields = []
    for name, value in headers:
        name = name.lower()
        if name in ("sec-fetch-dest", "sec-fetch-mode", "sec-purpose", "purpose"):
            value = value.strip(" \t")
            if value not in ("document", "navigate"):
                value = "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()
            fields.append((name, value))
    return tuple(sorted(fields))


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _origin_target(self):
        # self.path has already collapsed a leading double slash. Only the literal target counts.
        target = self.requestline.split()[1]
        if self.headers.get_all("Host") != [self.server.authority]:
            return None
        if target == self.server.base:
            return "/"
        if target.startswith(self.server.base + "/"):
            return target[len(self.server.base):]
        return target if target.startswith("/") else None

    def _path(self):
        target = self._origin_target()
        return target if target in ROUTES or target in _AUXILIARY else "<other>"

    def _authenticated(self):
        values = [pair.strip().partition("=")[2] for header in self.headers.get_all("Cookie", [])
                  for pair in header.split(";") if pair.strip().partition("=")[0] == _COOKIE]
        return len(values) == 1 and secrets.compare_digest(values[0].encode("latin-1"), self.server.token.encode())

    def _reply(self, path, authenticated, status, body=b"", *, location=None, grant=False, csp=_CSP):
        # Keep raw targets, cookies, posted form contents and unknown header values out of arrival records.
        metadata = receipt_fetch_metadata(self.headers.items())
        destinations = [v for k, v in metadata if k == "sec-fetch-dest"]
        modes = [v for k, v in metadata if k == "sec-fetch-mode"]
        document = destinations == ["document"] and modes in ([], ["navigate"]) and not any(
            k in ("purpose", "sec-purpose") for k, _ in metadata)
        nosniff = not (self.server.variant == "bad" and path == "/api/catalog" and status == 200)
        receipt = secrets.token_hex(16)
        payload = b"" if self.command == "HEAD" else body
        target = self._origin_target()
        target_hash = hashlib.sha256(target.encode("latin-1")).hexdigest() if target is not None else None
        media_type = "application/json" if path.startswith("/api/") else "text/html; charset=utf-8"
        arrival = Arrival(self.command, path, status, authenticated, "document" if document else None,
                          receipt, hashlib.sha256(payload).hexdigest(), metadata, nosniff, target_hash,
                          media_type, location, len(body))
        self.server.record(arrival)
        self.send_response(status)
        self.send_header(RECEIPT_HEADER, receipt)
        self.send_header("Content-Type", media_type)
        self.send_header("Content-Length", str(len(body)))
        if self.server.cache_control:
            self.send_header("Cache-Control", self.server.cache_control)
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        if nosniff:
            self.send_header("X-Content-Type-Options", "nosniff")
        if location:
            self.send_header("Location", location)
        if grant:
            self.send_header("Set-Cookie", f"{_COOKIE}={self.server.token}; Path=/; HttpOnly; SameSite=Strict")
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def do_GET(self):
        path, auth = self._path(), self._authenticated()
        if path not in ROUTES:
            self._reply(path, auth, 404)
        elif ROUTES[path] in PROTECTED and not auth:
            if path == "/api/profile":
                self._reply(path, False, 401, b'{"error":"demo session required"}')
            else:
                self._reply(path, False, 303, location="/login")
        else:
            self._reply(path, auth, 200, expected_body(self.server.variant, path))

    do_HEAD = do_GET

    def do_POST(self):
        path, auth = self._path(), self._authenticated()
        if path != "/login":
            self._reply(path, auth, 405 if path in ROUTES else 404)
            return
        origins = self.headers.get_all("Origin", [])
        if origins not in ([], [self.server.base]):
            self._reply(path, auth, 403)
            return
        if (self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Length") != [str(len(_DEMO_FORM))]
                or self.headers.get_content_type() != "application/x-www-form-urlencoded"
                or self.rfile.read(len(_DEMO_FORM)) != _DEMO_FORM):
            self._reply(path, auth, 400)
            return
        self._reply(path, auth, 303, location="/dashboard", grant=True)


class _Site(ThreadingHTTPServer):
    def __init__(self, variant, handler=_Handler):
        self.variant = variant
        # Every response is no-store unless an experiment omits it.
        self.cache_control = "no-store"
        self.token = secrets.token_hex(24)
        self._arrivals = []
        self._lock = Lock()
        super().__init__(("127.0.0.1", 0), handler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.base = f"http://{self.authority}"

    def record(self, arrival):
        with self._lock:
            self._arrivals.append(arrival)

    def arrivals(self):
        with self._lock:
            return tuple(self._arrivals)


@contextmanager
def _running_site(site):
    with site:
        worker = Thread(target=site.serve_forever, kwargs={"poll_interval": 0.05})
        worker.start()
        try:
            yield site
        finally:
            site.shutdown()
            worker.join()


@contextmanager
def site_pair(variant):
    if variant not in _BODIES:
        raise ValueError("Unknown site variant")
    with _running_site(_Site(variant)) as site:
        yield site
