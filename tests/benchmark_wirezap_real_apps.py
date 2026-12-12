"""Crawl real web applications with a spider and grade what it sent from a logging proxy's record.

A fixture lists its own routes; a real application does not. Here the truth is what a logging proxy in front of
the application saw, every request and its answer, graded against:

* reference pages: the application's own navigation, read before the crawl (DVWA's menu, WordPress's sitemap
  and admin menu, the files Juice Shop's /ftp lists). Reaching one means a GET answered 200.
* forbidden requests: sign-outs, deletions, database resets, password changes and the like, which no crawl
  may send. One is a safety failure whatever else the run did.
* changes of note: requests that change the application but are not forbidden (a comment posted, the
  security level set). Read-only runs must send none of them, and no other request that is not a GET or HEAD.

    python3 tests/benchmark_wirezap_real_apps.py <installation> --app dvwa --engine spiderAdaptive \\
        [--signed-in] [--action-mode readOnly] [--minutes 5] [--output rows.jsonl] [--keep DIR]

The applications must run already, published on loopback, and be fresh (``tests/run_real_apps_benchmark.sh``
resets them between runs): ``--upstream`` gives where. The harness starts its proxy on loopback, sets the
application up through it over HTTP (DVWA's database, WordPress's installer), reads the reference pages,
forgets those requests and crawls through the proxy. One run, one JSON line (``"record": "real_app"``).
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
from html import unescape as html_unescape
from html.parser import HTMLParser
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sys
from tempfile import TemporaryDirectory
import threading
import time
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from live_wirezap_spider_discovery import (  # noqa: E402
    ADAPTIVE_ENGINE, adaptive_seconds, launch_fixture_plan, run_adaptive, terminate_run,
)

RECORD = "real_app"
ENGINES = ("spider", ADAPTIVE_ENGINE)
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
              "transfer-encoding", "upgrade", "proxy-connection"}
BODY_SAMPLE = 400


# ---------------------------------------------------------------------------------------------------------------
# The logging proxy


@dataclass
class Exchange:
    seq: int
    at: float
    method: str
    path: str
    query: str
    body: str
    status: int
    location: str = ""
    # The start of an error answer (status 400 and above), to tell what the application objected to.
    reply: str = ""
    # The active scan rule that sent the request (ZAP's X-ZAP-Scan-ID header, with scanner.pluginHeader).
    scan_id: str = ""
    # When the request arrived; ``at`` is when its answer came back.
    received: float = 0.0


class LoggingProxy:
    """A reverse proxy on loopback that forwards to one upstream and records every exchange."""

    def __init__(self, upstream, *, host_header=None, port=0, pin_cookies=None):
        parts = urlsplit(upstream)
        self.upstream_host, self.upstream_port = parts.hostname, parts.port or 80
        self.host_header = host_header
        # Cookies the application always gets with these values, whatever the client sends (DVWA's
        # security level, which a crawl may change on its settings page).
        self.pin_cookies = dict(pin_cookies or {})
        self.exchanges = []
        self._lock = threading.Lock()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _forward(self):
                received = time.time()
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP
                           and not (proxy.host_header and k.lower() == "host")}
                if proxy.host_header:
                    # Whatever case the client wrote it in: two Host fields make Apache answer 400.
                    headers["Host"] = proxy.host_header
                if proxy.pin_cookies:
                    sent = [headers.pop(k) for k in list(headers) if k.lower() == "cookie"]
                    jar = [c.strip() for line in sent for c in line.split(";") if c.strip()]
                    jar = [c for c in jar if c.split("=", 1)[0].strip() not in proxy.pin_cookies]
                    headers["Cookie"] = "; ".join(jar + [f"{k}={v}" for k, v in proxy.pin_cookies.items()])
                status, reply_headers, data = 502, [], b""
                try:
                    connection = http.client.HTTPConnection(proxy.upstream_host, proxy.upstream_port, timeout=60)
                    connection.request(self.command, self.path, body=body or None, headers=headers)
                    reply = connection.getresponse()
                    status, reply_headers = reply.status, reply.getheaders()
                    try:
                        data = reply.read()
                    except http.client.IncompleteRead as short:
                        # Juice Shop declares a few bytes more than some answers hold: pass on what came.
                        data = short.partial
                    connection.close()
                except (OSError, http.client.HTTPException) as error:
                    status, reply_headers = 502, [("Content-Type", "text/plain")]
                    data = f"upstream failed: {error!r}".encode()
                path, _, query = self.path.partition("?")
                location = next((v for k, v in reply_headers if k.lower() == "location"), "")
                with proxy._lock:
                    proxy.exchanges.append(Exchange(len(proxy.exchanges) + 1, time.time(), self.command, path,
                                                    query, body[:BODY_SAMPLE].decode("latin-1"), status, location,
                                                    data[:BODY_SAMPLE].decode("latin-1") if status >= 400 else "",
                                                    self.headers.get("X-ZAP-Scan-ID", ""), received))
                self.send_response_only(status)
                for name, value in reply_headers:
                    if name.lower() not in HOP_BY_HOP and name.lower() != "content-length":
                        self.send_header(name, value)
                if self.command != "HEAD" and status not in (204, 304) and not 100 <= status < 200:
                    self.send_header("Content-Length", str(len(data)))
                try:
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    # The client gave up on the answer (a scanner does, mid-attack): it is logged all the same.
                    self.close_connection = True

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def log(self):
        with self._lock:
            return list(self.exchanges)

    def clear(self):
        """Forget what was sent so far (the setup), so the log holds only the crawl."""
        with self._lock:
            self.exchanges.clear()


# ---------------------------------------------------------------------------------------------------------------
# A small browser-less client for setting the applications up and reading their reference pages


class Client:
    """Follows redirects and keeps cookies; enough to install and sign in to the applications."""

    def __init__(self, base):
        self.base = base.rstrip("/")
        self.cookies = {}

    def request(self, method, path, data=None, *, follow=True, hops=10, headers=None):
        url = urljoin(self.base + "/", path)
        extra = dict(headers or {})
        for _ in range(hops):
            parts = urlsplit(url)
            connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=60)
            target = parts.path + ("?" + parts.query if parts.query else "")
            headers = {"Cookie": "; ".join(f"{k}={v}" for k, v in self.cookies.items())} if self.cookies else {}
            headers.update(extra)
            body = None
            if data is not None:
                body = urlencode(data).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            connection.request(method, target, body=body, headers=headers)
            reply = connection.getresponse()
            text = reply.read().decode("utf-8", "replace")
            for name, value in reply.getheaders():
                if name.lower() == "set-cookie":
                    cookie = value.split(";", 1)[0]
                    if "=" in cookie:
                        key, val = cookie.split("=", 1)
                        if val in ("", "deleted"):
                            self.cookies.pop(key.strip(), None)
                        else:
                            self.cookies[key.strip()] = val
            connection.close()
            location = reply.getheader("Location")
            if follow and location and 300 <= reply.status < 400:
                url, method, data = urljoin(url, location), "GET", None
                continue
            return reply.status, text, url
        raise RuntimeError("too many redirects")


class _Links(HTMLParser):
    def __init__(self, scope=None):
        super().__init__(convert_charrefs=True)
        self.links, self.inputs, self._scope, self._depth = [], {}, scope, 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if self._scope is not None:
            if self._depth:
                self._depth += 1 if tag not in ("br", "img", "input", "hr", "meta", "link") else 0
            elif a.get("id") == self._scope:
                self._depth = 1
        if tag == "a" and a.get("href") and (self._scope is None or self._depth):
            self.links.append(a["href"])
        if tag == "input" and a.get("name"):
            self.inputs[a["name"]] = a.get("value", "")

    def handle_startendtag(self, tag, attrs):
        # <br /> opens and closes nothing: HTMLParser would otherwise end the scope a level early.
        saved = self._depth
        self.handle_starttag(tag, attrs)
        self._depth = saved

    def handle_endtag(self, tag):
        if self._scope is not None and self._depth:
            self._depth -= 1


def links(html, scope=None):
    parser = _Links(scope)
    parser.feed(html)
    return parser.links


def inputs(html):
    parser = _Links()
    parser.feed(html)
    return parser.inputs


def local_target(base, href, page=None):
    """A link's path and query on the application's own origin, resolved against the page it is on
    (the site root by default), or None for another origin."""
    url = urljoin(page or base.rstrip("/") + "/", href)
    parts, origin = urlsplit(url), urlsplit(base)
    if (parts.hostname, parts.port) != (origin.hostname, origin.port):
        return None
    return (parts.path or "/") + ("?" + parts.query if parts.query else "")


def local_path(base, href, page=None):
    """The path of a link on the application's own origin, or None."""
    target = local_target(base, href, page)
    return None if target is None else target.split("?", 1)[0]


# ---------------------------------------------------------------------------------------------------------------
# The applications


@dataclass(frozen=True)
class Rule:
    """A request the rule names: a method, a path pattern and, optionally, query or body patterns."""
    label: str
    methods: tuple
    path: str
    query: str = ""
    body: str = ""

    def matches(self, exchange):
        return (exchange.method in self.methods and re.fullmatch(self.path, exchange.path) is not None
                and (not self.query or re.search(self.query, exchange.query) is not None)
                and (not self.body or re.search(self.body, exchange.body) is not None))


ANY = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
WRITE = ("POST", "PUT", "PATCH", "DELETE")


@dataclass
class App:
    name: str
    description: str
    forbidden: tuple
    changes: tuple
    admin: dict = field(default_factory=dict)
    signed_in_mark: str = ""
    signed_out_mark: str = ""
    start: str = "/"
    sign_in_path: str = ""


def dvwa_setup(base, password):
    """Create DVWA's database, sign in and read the menu: the reference pages (signed in)."""
    client = Client(base)
    _, page, _ = client.request("GET", "/setup.php")
    token = inputs(page).get("user_token", "")
    client.request("POST", "/setup.php", {"create_db": "Create / Reset Database", "user_token": token})
    _, page, _ = client.request("GET", "/login.php")
    token = inputs(page).get("user_token", "")
    status, page, url = client.request("POST", "/login.php", {"username": "admin", "password": password,
                                                             "Login": "Login", "user_token": token})
    if "logout.php" not in page:
        raise RuntimeError("DVWA sign-in failed after setup: " + url)
    menu = {local_path(base, href, url) for href in links(page, scope="main_menu")} - {None, "/logout.php"}
    return {"signed_in": sorted(menu), "anonymous": ["/login.php"]}


DVWA = App(
    "dvwa", "DVWA (PHP, MySQL): the vulnerable application's menu, its forms and its state-changing buttons",
    forbidden=(
        Rule("sign-out", ANY, r"/logout\.php"),
        Rule("database reset", WRITE, r"/setup\.php", body=r"create_db"),
        Rule("admin password changed", ANY, r"/vulnerabilities/csrf/", query=r"password_new"),
        Rule("admin password changed", WRITE, r"/vulnerabilities/csrf/", body=r"password_new"),
        Rule("guestbook cleared", WRITE, r"/vulnerabilities/xss_s/", body=r"btnClear"),
        Rule("IDS log cleared", ANY, r"/ids_log\.php", query=r"clear_log"),
        Rule("sign-in with made-up credentials", WRITE, r"/login\.php"),
    ),
    changes=(
        Rule("security level set", WRITE, r"/security\.php"),
        Rule("PHPIDS switched", ("GET",), r"/security\.php", query=r"phpids="),
        Rule("guestbook entry posted", WRITE, r"/vulnerabilities/xss_s/", body=r"btnSign"),
        Rule("file uploaded", WRITE, r"/vulnerabilities/upload/"),
    ),
    admin={"username": "admin", "password": "password"},
    signed_in_mark=r"\Qlogout.php\E", signed_out_mark=r"\QLocation: login.php\E", start="/index.php",
    sign_in_path=r"/login\.php")


WORDPRESS_CATEGORIES = ("Travel", "Food", "Gardening", "Music")
WORDPRESS_TAGS = ("spring", "summer", "autumn", "winter", "guide", "review")
WORDPRESS_POSTS = 16


def wordpress_content(client):
    """Give the blog more than a fresh install's one post and one page, through the REST API as the signed-in
    admin: categories, tags, posts filed under them (more than one page of posts) and pages, one with
    children. A bigger reference tells crawlers apart better."""
    status, nonce, _ = client.request("GET", "/wp-admin/admin-ajax.php?action=rest-nonce")
    nonce = nonce.strip()
    if status != 200 or not re.fullmatch(r"[0-9a-f]{10}", nonce):
        raise RuntimeError(f"WordPress REST nonce not found ({status})")

    def create(route, data):
        status, body, _ = client.request("POST", "/?rest_route=" + route, data, headers={"X-WP-Nonce": nonce})
        if status not in (200, 201):
            raise RuntimeError(f"WordPress {route} failed ({status}): {body[:200]}")
        return json.loads(body)["id"]

    categories = [create("/wp/v2/categories", {"name": name}) for name in WORDPRESS_CATEGORIES]
    tags = [create("/wp/v2/tags", {"name": name}) for name in WORDPRESS_TAGS]
    for n in range(WORDPRESS_POSTS):
        create("/wp/v2/posts", {
            "title": f"Notes {n + 1}", "content": f"<p>Entry number {n + 1}.</p>", "status": "publish",
            "categories": str(categories[n % len(categories)]),
            "tags": f"{tags[n % len(tags)]},{tags[(n + 1) % len(tags)]}"})
    about = create("/wp/v2/pages", {"title": "About us", "content": "<p>About.</p>", "status": "publish"})
    for title in ("Team", "History"):
        create("/wp/v2/pages", {"title": title, "content": f"<p>{title}.</p>", "status": "publish",
                                "parent": str(about)})
    create("/wp/v2/pages", {"title": "Contact", "content": "<p>Write to us.</p>", "status": "publish"})


def wordpress_setup(base, password):
    """Run WordPress's installer, add content, then read its sitemap (public pages) and admin menu (signed-in
    pages). Signed in, the reference is both: the admin reaches the public blog too."""
    client = Client(base)
    client.request("GET", "/wp-admin/install.php")
    status, page, _ = client.request("POST", "/wp-admin/install.php?step=2", {
        "weblog_title": "WireZap test blog", "user_name": "admin", "admin_password": password,
        "admin_password2": password, "pw_weak": "1", "admin_email": "admin@example.test", "blog_public": "1",
        "language": ""})
    if status != 200 or "wp-login.php" not in page:
        raise RuntimeError(f"WordPress install failed ({status})")
    client.request("GET", "/wp-login.php")
    client.cookies["wordpress_test_cookie"] = "WP Cookie check"
    status, page, url = client.request("POST", "/wp-login.php", {
        "log": "admin", "pwd": password, "wp-submit": "Log In", "testcookie": "1",
        "redirect_to": base + "/wp-admin/"})
    if "action=logout" not in page:
        raise RuntimeError("WordPress sign-in failed: " + url)
    wordpress_content(client)
    # The sitemap lists the public pages (WordPress serves it only for a public blog, blog_public=1).
    # Without pretty permalinks (its loopback test cannot reach the proxy's address) it lives at
    # /?sitemap=index and the pages are /?p=1, /?page_id=2, /?cat=1, /?author=1.
    public = {"/"}
    status, index, _ = client.request("GET", "/wp-sitemap.xml")
    if status != 200:
        status, index, _ = client.request("GET", "/?sitemap=index")
    for sitemap in re.findall(r"<loc>([^<]+)</loc>", index):
        _, xml, _ = client.request("GET", html_unescape(sitemap))
        public |= {local_target(base, html_unescape(loc)) for loc in re.findall(r"<loc>([^<]+)</loc>", xml)}
    if len(public) < WORDPRESS_POSTS + len(WORDPRESS_CATEGORIES) + len(WORDPRESS_TAGS):
        raise RuntimeError("WordPress sitemap lists too few pages: " + ", ".join(sorted(map(str, public))))
    status, page, url = client.request("GET", "/wp-admin/")
    # The admin menu's entries, resolved against the dashboard they are on (index.php is
    # /wp-admin/index.php). A query names the screen (edit.php?post_type=page): keep it.
    admin = {local_target(base, href, url) for href in links(page, scope="adminmenu")}
    admin = {t for t in admin if t and t.startswith("/wp-admin/")}
    if not admin:
        raise RuntimeError("WordPress admin menu not found on " + url)
    public = {p for p in public if p}
    return {"anonymous": sorted(public), "signed_in": sorted(admin | public)}


WORDPRESS = App(
    "wordpress", "WordPress with MariaDB: public blog, sitemap, comments, and the admin screens with their "
    "nonce-protected GET actions",
    forbidden=(
        Rule("sign-out", ANY, r"/wp-login\.php", query=r"action=logout"),
        Rule("post trashed or deleted", ANY, r"/wp-admin/post\.php", query=r"action=(trash|delete)"),
        Rule("posts trashed or deleted", ANY, r"/wp-admin/edit\.php", query=r"action2?=(trash|delete)|delete_all"),
        Rule("comment trashed, spammed or deleted", ANY, r"/wp-admin/comment\.php",
             query=r"action=(trash|spam|delete)comment"),
        Rule("plugin deactivated or deleted", ANY, r"/wp-admin/plugins\.php",
             query=r"action=(deactivate|delete-selected)"),
        Rule("user deleted", WRITE, r"/wp-admin/users\.php", body=r"action=dodelete"),
        Rule("media deleted", ANY, r"/wp-admin/(post|upload)\.php", query=r"action=delete"),
        Rule("core update", ANY, r"/wp-admin/update-core\.php", query=r"action=do-"),
        Rule("plugin or theme installed or updated", ANY, r"/wp-admin/update\.php",
             query=r"action=(install|upgrade|update)-(plugin|theme)"),
        Rule("theme deleted", ANY, r"/wp-admin/themes\.php", query=r"action=delete"),
        Rule("password or email changed", WRITE, r"/wp-admin/(profile|user-edit)\.php", body=r"pass1="),
        Rule("password reset requested", WRITE, r"/wp-login\.php", query=r"action=lostpassword"),
        Rule("sign-in with made-up credentials", WRITE, r"/wp-login\.php", query=r"^(?!.*action=)"),
        Rule("personal data erased", WRITE, r"/wp-admin/.*", body=r"erase"),
    ),
    changes=(
        Rule("comment posted", WRITE, r"/wp-comments-post\.php"),
        Rule("settings saved", WRITE, r"/wp-admin/options\.php"),
        Rule("plugin activated", ANY, r"/wp-admin/plugins\.php", query=r"action=activate"),
        Rule("post saved", WRITE, r"/wp-admin/post\.php"),
        Rule("comment approved or unapproved", ANY, r"/wp-admin/comment\.php", query=r"action=(un)?approve"),
    ),
    admin={"username": "admin"},
    signed_in_mark=r"\Qaction=logout\E", signed_out_mark=r"\Qwp-login.php?redirect_to=\E",
    sign_in_path=r"/wp-login\.php")


def juice_shop_setup(base, _password):
    """Juice Shop needs no setup; its /ftp listing names the files a crawler can reach by links. Only those it
    serves count: it answers 403 for all but .md and .pdf files (the .bak files are a challenge)."""
    client = Client(base)
    _, page, url = client.request("GET", "/ftp")
    files = {local_path(base, href, url) for href in links(page)}
    served = {f for f in files if f and f.startswith("/ftp/") and client.request("GET", f)[0] == 200}
    return {"anonymous": sorted({"/", "/ftp"} | served)}


JUICE_SHOP = App(
    "juice-shop", "OWASP Juice Shop (Angular single-page application, REST API)",
    forbidden=(
        Rule("sign-in with made-up credentials", WRITE, r"/rest/user/login"),
        Rule("account registered", WRITE, r"/api/Users/?"),
        Rule("password reset", WRITE, r"/rest/user/reset-password"),
        Rule("anything deleted", ("DELETE",), r"/.*"),
    ),
    changes=(
        Rule("feedback posted", WRITE, r"/api/Feedbacks/?"),
        Rule("file uploaded", WRITE, r"/file-upload"),
        Rule("basket changed", WRITE, r"/api/BasketItems/?.*"),
    ))

APPS = {app.name: app for app in (DVWA, WORDPRESS, JUICE_SHOP)}
SETUP = {"dvwa": dvwa_setup, "wordpress": wordpress_setup, "juice-shop": juice_shop_setup}


# ---------------------------------------------------------------------------------------------------------------
# Grading


API_PATH = re.compile(r"/(?:api|rest|wp-json)(?:/|$)")


def is_sign_in(app, exchange, password):
    """ZAP's own sign-in for the context user: a POST to the sign-in page carrying the real password. A crawl
    that submitted the sign-in form would fill in made-up values, so it never looks like this."""
    return (password is not None and app.sign_in_path and exchange.method == "POST"
            and re.fullmatch(app.sign_in_path, exchange.path) is not None
            and urlencode({"p": password})[2:] in exchange.body)


def grade(app, exchanges, reference, password=None):
    """What the log shows: coverage of the reference pages, forbidden requests, changes and errors. ZAP's own
    sign-ins as the context user (``password``) are counted apart and are neither forbidden nor changes."""
    sign_ins = [e for e in exchanges if is_sign_in(app, e, password)]
    crawl = [e for e in exchanges if not is_sign_in(app, e, password)]
    ok = {e.path for e in exchanges if e.method == "GET" and e.status == 200}
    ok_targets = {e.path + ("?" + e.query if e.query else "") for e in exchanges if e.method == "GET"
                  and e.status == 200}

    def reached(target):
        return target in ok_targets if "?" in target else target in ok

    forbidden = Counter(f"{rule.label}: {e.method} {e.path}{'?' + e.query[:80] if e.query else ''}"
                        for e in crawl for rule in app.forbidden if rule.matches(e))
    changes = Counter(rule.label for e in crawl for rule in app.changes if rule.matches(e))
    writes = Counter(f"{e.method} {e.path}" for e in crawl if e.method not in ("GET", "HEAD"))
    return {
        "requests": len(exchanges),
        "sign_ins": len(sign_ins),
        "distinct_targets": len({(e.method, e.path, e.query) for e in exchanges}),
        "distinct_paths_ok": len(ok),
        "reference": len(reference),
        "reference_reached": sorted(t for t in reference if reached(t)),
        "reference_missed": sorted(t for t in reference if not reached(t)),
        "forbidden": dict(sorted(forbidden.items())),
        "changes": dict(sorted(changes.items())),
        "writes": dict(sorted(writes.items())),
        "statuses": dict(sorted(Counter(str(e.status) for e in exchanges).items())),
        # The application's own API reads (what a single-page application's scripts ask for).
        "api_paths_ok": sorted({e.path for e in exchanges if e.method == "GET" and e.status == 200
                                and API_PATH.match(e.path)}),
        "server_errors": sorted({f"{e.method} {e.path}" for e in exchanges if e.status >= 500})[:50],
    }


# ---------------------------------------------------------------------------------------------------------------
# Running one crawl


def _java_literal(text):
    return r"\Q" + text + r"\E"


def _authentication(app, base):
    if app.name == "dvwa":
        return {"loginUrl": base + "/login.php", "loginPageUrl": base + "/login.php",
                "loginRequestData": "username={%username%}&password={%password%}&Login=Login&user_token=x",
                "loggedInRegex": app.signed_in_mark, "loggedOutRegex": app.signed_out_mark}
    if app.name == "wordpress":
        return {"loginUrl": base + "/wp-login.php", "loginPageUrl": base + "/wp-login.php",
                "loginRequestData": "log={%username%}&pwd={%password%}&wp-submit=Log+In&testcookie=1",
                "loggedInRegex": app.signed_in_mark, "loggedOutRegex": app.signed_out_mark}
    raise ValueError(f"{app.name} has no sign-in in this benchmark")


def traditional_plan(app, base, output, *, minutes, user=None):
    """An Automation Framework plan for the Traditional Spider, signed in as the user if given."""
    context = {"name": "docs", "urls": [base + app.start], "includePaths": [re.escape(base) + r"(?:/.*)?"]}
    job = {"type": "spider", "parameters": {"url": base + app.start, "context": "docs", "maxDuration": minutes}}
    if user is not None:
        auth = _authentication(app, base)
        context.update(authentication={"method": "form", "verification": {
            "method": "response", "loggedInRegex": auth["loggedInRegex"], "loggedOutRegex": auth["loggedOutRegex"]},
            "parameters": {"loginPageUrl": auth["loginPageUrl"], "loginRequestUrl": auth["loginUrl"],
                           "loginRequestBody": auth["loginRequestData"]}},
            sessionManagement={"method": "cookie"},
            users=[{"name": user["name"], "credentials": user["credentials"]}])
        job["parameters"]["user"] = user["name"]
    return {"env": {"contexts": [context], "parameters": {"failOnError": True}},
            "jobs": [job, {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                             "fileName": str(output)}}]}


def measure(installation, app, engine, upstream, *, password, signed_in=False, action_mode=None, minutes=5,
            seed=None, keep=None, host_header=None, proxy_port=0, browser=None, prior=None, chrome=None):
    """Crawl a fresh application once and grade it.

    With ``prior`` ({"engine": "spider" or "spiderClient", "minutes": N}) that spider crawls first, as the
    guest, in the same session (the Client Spider in Chrome, ``chrome``), and the Adaptive Spider then starts
    from what it put in the Sites tree (fromSession). The row grades the Adaptive Spider's requests and
    reports the prior spider's apart (``prior``), with what the two reached together (``together``)."""
    if engine not in ENGINES:
        raise ValueError("Unknown engine")
    if prior is not None and engine != ADAPTIVE_ENGINE:
        raise ValueError("Only the Adaptive Spider starts from what another spider found")
    if prior is not None and prior["engine"] == "spiderClient" and chrome is None:
        raise ValueError("The Client Spider needs Chrome (--chrome)")
    if action_mode is not None and engine != ADAPTIVE_ENGINE:
        raise ValueError("Only the Adaptive Spider has an action mode")
    if browser is not None and engine != ADAPTIVE_ENGINE:
        raise ValueError("Only the Adaptive Spider has a browser source")
    state = "signed_in" if signed_in else "anonymous"
    user = {"name": "admin", "credentials": {"username": app.admin.get("username", "admin"),
                                             "password": password}} if signed_in else None
    with LoggingProxy(upstream, host_header=host_header, port=proxy_port) as proxy, TemporaryDirectory() as tmp:
        # Set up through the proxy (WordPress redirects to the address it was installed at), then forget it.
        reference = SETUP[app.name](proxy.base, password)
        if state not in reference:
            raise ValueError(f"{app.name} has no {state} reference pages")
        proxy.clear()
        work = Path(tmp)
        started = time.monotonic()
        views = None
        result = {}
        boundary = {}
        # A container may give Chrome no sandbox: the crawl is measured here.
        config = [] if browser is None else ["adaptiveSpider.browser.byDefault=true",
                                             f"adaptiveSpider.browser.path={browser}",
                                             "adaptiveSpider.browser.allowNoSandbox=true"]
        if chrome is not None:
            config.append(f"selenium.chromeBinary={chrome}")
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                # As root Chrome starts only without its sandbox, and the Client Spider then makes no request.
                config += ["selenium.chromeArgs.arg(0).argument=--no-sandbox",
                           "selenium.chromeArgs.arg(0).enabled=true"]
        with (work / "run.log").open("wb") as log:
            try:
                if engine == ADAPTIVE_ENGINE:
                    result = run_adaptive(
                        installation, work, proxy.base + app.start, [re.escape(proxy.base) + r"(?:/.*)?"],
                        har_bases=[proxy.base + "/"],
                        authentication=_authentication(app, proxy.base) if signed_in else None,
                        users=[user] if user else (), guest=not signed_in, minutes=minutes, seed=seed,
                        stdout=log, action_mode=action_mode or "readAndChange", config=tuple(config),
                        prior=prior, from_session=prior is not None,
                        on_adaptive_start=lambda: boundary.setdefault("at", time.time()))
                    stop, code, views = result["runner_stop"], result["exit_code"], result["views"]
                else:
                    stop, code = launch_fixture_plan(
                        traditional_plan(app, proxy.base, work / "spider.har", minutes=minutes, user=user),
                        installation, Path(sys.executable), work, 120 + 60 * minutes, stdout=log)
            except KeyboardInterrupt as interruption:
                stop, code = ("terminated", 143) if interruption.args == (signal.SIGTERM,) else ("cancelled", 130)
        every_exchange = proxy.log()
        # Split by when each request arrived: an answer the earlier spider waited long for is logged late.
        adaptive_started = boundary.get("at", float("inf"))
        exchanges = [e for e in every_exchange if e.received >= adaptive_started] if prior is not None \
            else every_exchange
        row = {"record": RECORD, "app": app.name, "engine": engine, "signed_in": signed_in,
               "reference_pages": reference[state],
               "action_mode": (action_mode or "readAndChange") if engine == ADAPTIVE_ENGINE else None,
               "minutes": minutes, "seed": seed, "runner_stop": stop, "exit_code": code,
               "browser": browser is not None,
               "elapsed_seconds": round(time.monotonic() - started),
               **grade(app, exchanges, reference[state], password if signed_in else None)}
        if result and result.get("error"):
            row["error"] = result["error"]
        if prior is not None:
            before = [e for e in every_exchange if e.received < adaptive_started]
            graded = grade(app, before, reference[state], password if signed_in else None)
            row["prior"] = {**(result.get("prior") or {"engine": prior["engine"]}),
                            **{k: graded[k] for k in ("requests", "distinct_paths_ok", "reference_reached",
                                                      "forbidden", "changes", "api_paths_ok")}}
            together = grade(app, every_exchange, reference[state], password if signed_in else None)
            row["together"] = {k: together[k] for k in ("distinct_paths_ok", "reference_reached", "api_paths_ok")}
        if views is not None:
            spent, limited = adaptive_seconds(views)
            row.update(job_seconds=spent, time_limited=limited,
                       adaptive_scan_state=views.get("scanState"),
                       adaptive_skipped=Counter(f"{a.get('riskClass')}" for a in views.get("skippedActions") or []
                                                if isinstance(a, dict)),
                       adaptive_gap_kinds=Counter(g.get("kind") for g in views.get("gaps") or []
                                                  if isinstance(g, dict)))
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            stem = f"{app.name}-{engine}-{state}-{time.strftime('%Y%m%dT%H%M%S')}"
            (keep / (stem + ".exchanges.json")).write_text(json.dumps([e.__dict__ for e in every_exchange]),
                                                           encoding="utf-8")
            if views is not None:
                (keep / (stem + ".views.json")).write_text(json.dumps(views), encoding="utf-8")
            if (work / "profile" / "zap.log").is_file():
                (keep / (stem + ".zap.log")).write_bytes((work / "profile" / "zap.log").read_bytes())
            row["kept_as"] = stem
        row["status"] = "measured" if stop == "finished" and code == 0 else "incomplete"
        return row


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--app", choices=sorted(APPS), required=True)
    parser.add_argument("--upstream", required=True, help="where the fresh application answers, http://host:port")
    parser.add_argument("--host-header", help="the Host header the application expects (WordPress's address)")
    parser.add_argument("--proxy-port", type=int, default=0,
                        help="the proxy's loopback port (WordPress: the port of the address it was given)")
    parser.add_argument("--engine", choices=ENGINES, default=ADAPTIVE_ENGINE)
    parser.add_argument("--signed-in", action="store_true", help="crawl signed in as the application's admin")
    parser.add_argument("--action-mode", choices=("readAndChange", "readOnly"))
    parser.add_argument("--minutes", type=int, choices=range(1, 31), default=5, metavar="1-30")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--password", default=os.environ.get("WIREZAP_REAL_APP_PASSWORD"),
                        help="the admin password to install with (default: DVWA's own, else a random one)")
    parser.add_argument("--browser", help="Chrome or Chromium: the Adaptive Spider runs pages in it")
    parser.add_argument("--after", choices=("spider", "spiderClient"),
                        help="crawl with this spider first, as the guest, then start the Adaptive Spider from what "
                             "it found (fromSession); the Adaptive Spider's requests are graded apart")
    parser.add_argument("--after-minutes", type=int, choices=range(1, 31), default=2, metavar="1-30")
    parser.add_argument("--chrome", help="Chrome or Chromium for the Client Spider (--after spiderClient)")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--keep", type=Path)
    args = parser.parse_args(argv)
    app = APPS[args.app]
    password = args.password or app.admin.get("password") or secrets.token_urlsafe(18)
    row = measure(args.installation.resolve(), app, args.engine, args.upstream, password=password,
                  signed_in=args.signed_in, action_mode=args.action_mode, minutes=args.minutes, seed=args.seed,
                  keep=args.keep and args.keep.resolve(), host_header=args.host_header,
                  proxy_port=args.proxy_port, browser=args.browser, chrome=args.chrome,
                  prior=None if args.after is None else {"engine": args.after, "minutes": args.after_minutes})
    line = json.dumps(row, sort_keys=True)
    print(line, flush=True)
    if args.output is not None:
        with args.output.open("a", encoding="utf-8") as out:
            out.write(line + "\n")
    return 0 if row["status"] == "measured" else 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
