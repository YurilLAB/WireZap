"""The application benchmark: a generated, realistic web application full of seeded bugs and their fixes.

``Acme Workspace`` is a loopback site in the shape of a current business application: a marketing front, a
signed-in dashboard, a single-page console with lazily loaded script chunks, an OpenAPI description, a HAL
API, a sitemap and robots file, multi-step set-up forms, paginated directories and a few legacy mounts.
Its bugs are the variants of ``fixture_wirezap_appbench_cases``; every vulnerable case has a fixed twin
that takes the same request, and lookalike decoys stand beside them.

The site is generated from a seed. The seed picks every case's path and parameter names from realistic
vocabularies, how a crawler finds it (one of the ``MECHANISMS``), and which legacy mounts hold the exposed
files; nothing in a path, a parameter or a page says whether a case is the bug or the fix. Twins share their
bug's discovery mechanism, so a crawler finds both or neither, and every class has as many fixes as bugs.

Each case's entry request is known (``outgoing``), so a scan can be seeded with every entry to measure the
scan rules alone, or the site can be crawled to measure how much of it each spider reaches, by mechanism.
The server logs every request it receives for that.
"""

from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, replace
from email.parser import BytesParser
from email.policy import HTTP
import hashlib
import html
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import random
import re
import secrets
import sqlite3
import threading
import time
from urllib.parse import parse_qsl, urlencode, urlsplit

from fixture_wirezap_appbench_cases import (
    BACKUPS, CLASSES, PROBE_FILES, ROLES, SHAPES, UNKNOWN_TYPE, VARIANTS, Case, jwt_token, uncovered,
)
from fixture_wirezap_appbench_kit import (
    BOUNDARY, HTML, JSON, Client, Outgoing, Reply, Request, encode_multipart, form_html, json_reply, layout, page,
    safe_fields,
)

SEED = 20261220
USERS = {"ada@acme.test": "correct-horse-battery", "bob@acme.test": "tr0ub4dor-and-3"}
SESSION_COOKIE = "acme_session"

# How a crawler can find a case's entry request, for each request shape.
MECHANISMS = {
    "query": ("link", "form", "bundle", "route", "openapi", "sitemap", "pagination", "wizard", "api-links",
              "embed", "script-link"),
    "page": ("link", "sitemap", "robots", "pagination", "api-links", "embed", "script-link", "route"),
    "asset": ("link", "embed"),
    "form": ("form", "wizard", "route"),
    "multipart": ("form",),
    "json": ("bundle", "openapi", "route"),
    "xml": ("bundle", "openapi"),
    "yaml": ("bundle", "openapi"),
    "graphql": ("bundle",),
    "cookie": ("link",),
    "header": ("bundle",),
}
MECHANISM_NOTES = {
    "link": "an <a href> on an HTML page",
    "form": "an HTML form to fill in and submit",
    "bundle": "a fetch() in a lazily loaded script chunk of the single-page console",
    "route": "a client-side route of the console, reached by clicking its menu",
    "openapi": "only the OpenAPI description",
    "sitemap": "only sitemap.xml, named by robots.txt",
    "robots": "only a Disallow line of robots.txt",
    "pagination": "a link on a late page of a paginated directory",
    "wizard": "the last step of a multi-step form",
    "api-links": "a link in the JSON of the HAL API",
    "embed": "an iframe, image map or meta refresh",
    "script-link": "a button whose script navigates",
    "member": "a page of the signed-in dashboard",
    "probe": "nothing: only a scan rule asks for it",
}
EXTRAS = (("page", "1"), ("per_page", "25"), ("tz", "UTC"), ("source", "nav"), ("lang", "en"), ("density", "comfortable"))
NOUNS = ("projects", "invoices", "tickets", "customers", "orders", "documents", "reports", "assets", "contracts",
         "campaigns", "shipments", "vendors", "timesheets", "expenses", "leads", "releases", "incidents",
         "subscriptions", "budgets", "forecasts", "payouts", "workflows", "integrations", "teams", "roadmaps",
         "surveys", "inventory", "quotes", "renewals", "audits")
VERBS = ("search", "lookup", "find", "filter", "browse", "view", "show", "preview", "history", "summary", "export",
         "activity", "details", "status", "stats", "overview", "compare", "trend", "update", "create", "import",
         "submit", "save", "notes", "share", "settings", "rename", "archive", "assign", "schedule", "sync", "notify",
         "check", "verify", "resolve", "render", "download", "upload", "attach", "connect")
AREAS = ("workspace", "account", "reports", "team", "insights", "operations", "admin-tools", "studio")
API_AREAS = ("api/v1", "api/v2", "api/v3", "api/internal")
MOUNTS = ("portal", "legacy", "intranet", "partners", "billing-old", "support-desk", "shop", "extranet")
SECTIONS = ("engineering", "finance", "sales", "support", "operations", "people", "legal", "marketing", "product",
            "security", "design", "data")
# The legacy apps each have a host of their own, as subdomains would, with their files at its root. Two more hosts
# answer every path with 200: a single-page app that serves its shell, and a help centre that answers a missing
# page with a friendly message. Files a scanner asks for there are decoys.
SPA_HOST = "launch"
SOFT_404_HOST = "help"
SPA_MOUNT = "/console/"
PROBE_DECOYS = ("sensitive-file", "backup-file", "directory-listing")
LISTING_FOLDERS = {"apache": "uploads/", "nginx": "exports/"}


# Buttons that send a case's API request when clicked, as a page's own script would.
CALL_SCRIPT = ("document.querySelectorAll('button[data-call]').forEach(function (b) { b.addEventListener('click', "
               "function () { fetch(b.dataset.call, {method: b.dataset.method, credentials: 'same-origin', headers: "
               "b.dataset.type ? {'Content-Type': b.dataset.type} : {}, body: b.dataset.method === 'GET' ? undefined : "
               "b.dataset.body}); }); });")


# ---- Generation --------------------------------------------------------------------------------------

class _Names:
    """Hands out unique, neutral paths."""

    def __init__(self, rng):
        self.rng = rng
        self.used = set()

    def path(self, *, api=False, member=False):
        for _ in range(10000):
            area = "app" if member else self.rng.choice(API_AREAS if api else AREAS)
            candidate = f"/{area}/{self.rng.choice(NOUNS)}/{self.rng.choice(VERBS)}"
            if candidate not in self.used:
                self.used.add(candidate)
                return candidate
        raise RuntimeError("out of paths")


class _Cycle:
    """Deals the mechanisms of a shape in a shuffled round, so each gets a fair share of every class."""

    def __init__(self, rng, items):
        self.rng, self.items, self.queue = rng, tuple(items), []

    def next(self):
        if not self.queue:
            self.queue = list(self.items)
            self.rng.shuffle(self.queue)
        return self.queue.pop()


def _resolve_names(rng, fields):
    names, taken = [], set()
    for field in fields:
        choices = [n for n in ROLES.get(field.role, (field.role,)) if n not in taken]
        name = rng.choice(choices) if choices else field.role
        taken.add(name)
        names.append((field.role, name))
    return names


def _make_case(rng, names, variant, kind, number, *, mechanism, shape, fields, path=None, alert_prefixes=(),
               related_count=None, host=""):
    method, location = SHAPES[shape]
    roles = _resolve_names(rng, fields)
    resolved = [(name, field.sample) for (_, name), field in zip(roles, fields)]
    labelled = tuple(name for (_, name), field in zip(roles, fields) if field.labelled)
    files = []
    for role, filename, ctype, content in variant.files:
        name = dict(roles).get(role, role)
        files.append((name, filename, ctype, content))
    if variant.extras and shape in ("query", "form", "json", "multipart"):
        taken = {name for name, _ in resolved}
        options = [pair for pair in EXTRAS if pair[0] not in taken]
        resolved += rng.sample(options, rng.choice((0, 1, 1, 2)))
    member = variant.member
    api = shape in ("json", "xml", "yaml", "graphql", "header")
    path = path or names.path(api=api and not member, member=member)
    count = variant.related if related_count is None else related_count
    related = tuple(names.path(member=member) for _ in range(count))
    return Case(id=f"c{number:04d}", cls=variant.cls, variant=variant.name, kind=kind, shape=shape, method=method,
                location=location, path=path, names=tuple(roles), fields=tuple(resolved), labelled=labelled,
                files=tuple(files), template=variant.template, mechanism=mechanism, member=member, related=related,
                alert_paths=(path,) + related if not alert_prefixes else (), alert_prefixes=tuple(alert_prefixes),
                exempt=variant.exempt, host=host)


@dataclass(frozen=True)
class Catalog:
    seed: int
    cases: tuple
    variants: dict     # case id -> Variant
    mounts: dict       # "vulnerable" / "twin" -> the legacy hosts

    @property
    def hosts(self):
        """Every host of the site: the main one ("") first."""
        return ("",) + self.mounts["vulnerable"] + self.mounts["twin"] + (SPA_HOST, SOFT_404_HOST)

    def by_id(self, case_id):
        return next(case for case in self.cases if case.id == case_id)


def catalog(seed=SEED, copies=None):
    """Generate the cases. ``copies`` sets how many instances each two-copy variant gets."""
    rng = random.Random(seed)
    names = _Names(rng)
    cycles = {shape: _Cycle(rng, mechanisms) for shape, mechanisms in MECHANISMS.items()}
    mounts = rng.sample(MOUNTS, 4)
    vulnerable_mounts, twin_mounts = mounts[:2], mounts[2:]
    cases, owners, number = [], {}, 0

    def add(case, variant):
        cases.append(case)
        owners[case.id] = variant

    for variant in VARIANTS:
        count = variant.copies
        if copies is not None and not variant.decoy and variant.copies == 2:
            count = copies
        for index in range(count):
            if variant.shape == "probe":
                placements = ((("decoy", vulnerable_mounts[index % 2]),) if variant.decoy else
                              (("vulnerable", vulnerable_mounts[index % 2]), ("twin", twin_mounts[index % 2])))
                for kind, host in placements:
                    number += 1
                    add(_probe_case(rng, names, variant, kind, number, host), variant)
                continue
            if variant.member:
                mechanism = "member"
            elif variant.mechanisms:
                mechanism = variant.mechanisms[(index + number) % len(variant.mechanisms)]
            else:
                mechanism = cycles[variant.shape].next()
            if variant.decoy:
                number += 1
                add(_make_case(rng, names, variant, "decoy", number, mechanism=mechanism, shape=variant.shape,
                               fields=variant.fields), variant)
                continue
            number += 1
            add(_make_case(rng, names, variant, "vulnerable", number, mechanism=mechanism, shape=variant.shape,
                           fields=variant.fields), variant)
            number += 1
            twin_shape = variant.twin_shape or variant.shape
            twin_mechanism = mechanism if twin_shape == variant.shape else cycles[twin_shape].next() \
                if not variant.mechanisms else mechanism
            add(_make_case(rng, names, variant, "twin", number, mechanism=twin_mechanism, shape=twin_shape,
                           fields=variant.twin_fields if variant.twin_fields is not None else variant.fields), variant)
    # A scanner's requests for files on the catch-all mounts get a 200 page that is not the file.
    for variant in VARIANTS:
        if variant.cls in PROBE_DECOYS:
            for host in (SPA_HOST, SOFT_404_HOST):
                number += 1
                add(_probe_case(rng, names, variant, "decoy", number, host), variant)
    return Catalog(seed, tuple(cases), owners, {"vulnerable": tuple(vulnerable_mounts), "twin": tuple(twin_mounts)})


def _probe_case(rng, names, variant, kind, number, host):
    """A case a scan rule finds by asking for a path: it lives at the root of a legacy or decoy host."""
    options = {"mechanism": "probe", "shape": "probe", "fields": (), "related_count": 0, "host": host}
    if variant.cls == "sensitive-file":
        prefixes = tuple("/" + top for top in PROBE_FILES[variant.name][1])
        return _make_case(rng, names, variant, kind, number, path="/", alert_prefixes=prefixes, **options)
    if variant.cls == "backup-file":
        page_name, _ = BACKUPS[variant.name]
        return _make_case(rng, names, variant, kind, number, path="/", alert_prefixes=("/" + page_name,), **options)
    if variant.cls == "directory-listing":
        return _make_case(rng, names, variant, kind, number, path="/" + LISTING_FOLDERS[variant.name], **options)
    if variant.cls == "forbidden-bypass":
        # The bypass rule names the request that got through, at whatever path it tried: the admin page owns its host.
        return _make_case(rng, names, variant, kind, number, path="/admin", alert_prefixes=("/",), **options)
    if variant.cls == "insecure-method":
        if variant.decoy:
            # A REST resource of the main site.
            return _make_case(rng, names, variant, kind, number, path=names.path(api=True) + "/7",
                              **{**options, "host": ""})
        return _make_case(rng, names, variant, kind, number, path="/dav/", alert_prefixes=("/dav/",), **options)
    raise ValueError(variant.cls)


# ---- Requests ---------------------------------------------------------------------------------------

def substitute(value, origin, token):
    return value.replace("@ORIGIN@", origin).replace("@JWT@", token) if isinstance(value, str) else value


def _graphql_string(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def _fill(template, values, escape=lambda v: v):
    return re.sub(r"\{(\w+)\}", lambda m: escape(str(values[m.group(1)])) if m.group(1) in values else m.group(0),
                  template)


def entry_values(case, overrides=None, *, origin="", token=""):
    """The case's fields with any overrides applied (an override for an unknown name is added)."""
    values = [(name, substitute(value, origin, token)) for name, value in case.fields]
    overrides = dict(overrides or {})
    result = [(name, overrides.pop(name) if name in overrides else value) for name, value in values]
    return result + list(overrides.items())


def outgoing(case, overrides=None, *, origin="", token="", csrf="", headers=(), session=None):
    """The case's entry request, with overrides for some field values."""
    values = entry_values(case, overrides, origin=origin, token=token)
    named = dict(case.names)
    head = [("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AcmeBench/1.0"), ("Accept", "*/*")]
    cookies = {}
    if session:
        cookies[SESSION_COOKIE] = session
    target, body = case.path, b""
    location = case.location
    if location in ("query", "none"):
        if values:
            target += "?" + urlencode([(k, _text(v)) for k, v in values])
    elif location == "cookie":
        cookies.update({k: _text(v) for k, v in values})
    elif location == "header":
        head += [(k, _text(v)) for k, v in values]
    elif location == "form":
        fields = [("csrf_token", csrf)] + [(k, _text(v)) for k, v in values]
        head.append(("Content-Type", "application/x-www-form-urlencoded"))
        body = urlencode(fields).encode()
    elif location == "multipart":
        file_names = {name for name, _, _, content in case.files if content is None}
        fields = [("csrf_token", csrf)] + [(k, _text(v)) for k, v in values if k not in file_names]
        files = [(name, filename, ctype, _text(dict(values).get(name, "")) if content is None else content)
                 for name, filename, ctype, content in case.files]
        head.append(("Content-Type", f"multipart/form-data; boundary={BOUNDARY}"))
        body = encode_multipart(fields, files)
    elif location == "json":
        head.append(("Content-Type", "application/json"))
        body = json.dumps(dict(values)).encode()
    elif location == "graphql":
        head.append(("Content-Type", "application/json"))
        body = json.dumps({"query": _fill(case.template, dict(values), _graphql_string)}).encode()
    elif location == "xml":
        head.append(("Content-Type", "application/xml"))
        body = ('<?xml version="1.0" encoding="UTF-8"?>' + _fill(case.template, dict(values), html.escape)).encode()
    elif location == "yaml":
        head.append(("Content-Type", "application/yaml"))
        body = _fill(case.template, dict(values)).encode()
    del named
    if cookies:
        head.append(("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items())))
    overridden = {name.lower() for name, _ in headers}
    head = [(k, v) for k, v in head if k.lower() not in overridden] + list(headers)
    return Outgoing(case.method, target, tuple(head), body)


def _text(value):
    return value if isinstance(value, str) else json.dumps(value)


def entry_url(case, origin, token):
    """The URL a link to a GET case carries."""
    values = entry_values(case, origin=origin, token=token)
    if case.location == "query" and values:
        return case.path + "?" + urlencode(values)
    return case.path


# ---- The application ---------------------------------------------------------------------------------

class App:
    """Routes, state and the discovery pages of one generated site."""

    def __init__(self, cat, *, bomb_seconds=12.0):
        self.catalog = cat
        self.bomb_seconds = bomb_seconds
        self.routes = {}
        self.prefixes = []
        self.state = {}
        self.sessions = {}
        self.lock = threading.Lock()
        self.secret = hashlib.sha256(f"acme-{cat.seed}".encode()).hexdigest()
        self.csrf = hashlib.sha256(f"csrf-{cat.seed}".encode()).hexdigest()[:32]
        self.token = jwt_token(self.secret, "ada@acme.test")
        self._database()
        self.members = [{"username": "ada", "email": "ada@acme.test", "password": "correct-horse-battery"},
                        {"username": "bob", "email": "bob@acme.test", "password": "tr0ub4dor-and-3"}]
        self.documents = [{"id": 1, "title": "Q3 plan", "owner": "ada", "private": False},
                          {"id": 2, "title": "Board pack", "owner": "carol", "private": True},
                          {"id": 3, "title": "Hiring plan", "owner": "bob", "private": False},
                          {"id": 4, "title": "Salary bands", "owner": "carol", "private": True}]
        self.staff = [{"name": "ada", "password": "correct-horse-battery", "team": "engineering"},
                      {"name": "bob", "password": "tr0ub4dor-and-3", "team": "finance"},
                      {"name": "carol", "password": "hunter2-hunter2", "team": "legal"}]
        self.directory = [{"uid": "ada", "cn": "Ada Lovelace", "userPassword": "correct-horse-battery"},
                          {"uid": "bob", "cn": "Bob Stone", "userPassword": "tr0ub4dor-and-3"}]
        self.receipts = {str(n): {"owner": "ada@acme.test", "amount": 40 + n} for n in (101, 102, 103)}
        self.receipts.update({str(n): {"owner": "bob@acme.test", "amount": n - 150} for n in (201, 202, 203)})
        self.mount_admin = {}
        self.bases = {}
        self._cases()
        self._discovery()

    def _database(self):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db_lock = threading.Lock()
        self.db.executescript("""
            CREATE TABLE projects (id INTEGER PRIMARY KEY, slug TEXT, name TEXT, owner TEXT, status TEXT,
                                   budget INTEGER, private INTEGER, description TEXT);
            INSERT INTO projects VALUES
              (1, 'apollo', 'Apollo launch', 'ada', 'open', 120000, 0, 'Launch plan for the spring release'),
              (2, 'borealis', 'Borealis rebrand', 'bob', 'open', 45000, 0, 'Phase 2 of the brand refresh'),
              (3, 'cobalt', 'Cobalt migration', 'ada', 'closed', 98000, 0, 'Move billing to the new cluster'),
              (4, 'delta', 'Delta audit', 'carol', 'open', 15000, 1, 'Board review of controls'),
              (5, 'ember', 'Ember onboarding', 'bob', 'closed', 7000, 0, 'Onboarding emails for new teams'),
              (6, 'fjord', 'Fjord pricing', 'carol', 'open', 61000, 1, 'Pricing study for 2027');
            CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, email TEXT, tier TEXT);
            INSERT INTO customers VALUES (1, 'Initech', 'ap@initech.example', 'business'),
              (2, 'Globex', 'billing@globex.example', 'enterprise'), (3, 'Umbrella', 'ops@umbrella.example', 'team'),
              (4, 'Hooli', 'finance@hooli.example', 'enterprise');
            CREATE TABLE invoices (id INTEGER PRIMARY KEY, customer TEXT, amount INTEGER, status TEXT);
            INSERT INTO invoices VALUES (1, 'Initech', 1200, 'open'), (2, 'Initech', 800, 'paid'),
              (3, 'Globex', 5400, 'open'), (4, 'Hooli', 9900, 'overdue');
            CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT);
            INSERT INTO accounts VALUES (1, 'ada@acme.test', 'correct-horse-battery', 'partner'),
              (2, 'bob@acme.test', 'tr0ub4dor-and-3', 'partner');
            CREATE TABLE api_keys (id INTEGER PRIMARY KEY, owner TEXT, secret TEXT);
            INSERT INTO api_keys VALUES (1, 'ada', 'sk_live_4f9a1c7e2b'), (2, 'bob', 'sk_live_8e3d0b6a1f');
        """)

    def sql(self, statement, args=()):
        with self.db_lock:
            return self.db.execute(statement, args).fetchall()

    def route(self, method, path, handler, host=""):
        if (host, method, path) in self.routes:
            raise ValueError(f"duplicate route {method} {host}{path}")
        self.routes[(host, method, path)] = handler

    def prefix(self, prefix, handler, host=""):
        self.prefixes.append((host, prefix, handler))
        self.prefixes.sort(key=lambda item: -len(item[1]))

    def server_of(self, host):
        """The web server a legacy host runs: the first of each pair nginx, the second Apache."""
        mounts = self.catalog.mounts
        if host in mounts["vulnerable"] + mounts["twin"]:
            return "nginx" if host in (mounts["vulnerable"][0], mounts["twin"][0]) else "Apache"
        return "acme"

    def url(self, host, path="/"):
        """An absolute URL on one of the site's hosts; before the site is served, a relative one."""
        return self.bases.get(host, "") + path

    # -- cases --

    def _cases(self):
        mount_pages = defaultdict(list)
        for case in self.catalog.cases:
            variant = self.catalog.variants[case.id]
            safe = case.kind != "vulnerable"
            if case.shape == "probe":
                self._probe(case, variant, safe, mount_pages)
                continue
            handler = variant.make(self, case, safe)
            self.route(case.method, case.path, handler)
            if case.method == "GET":
                self.route("HEAD", case.path, handler)
        for host in self.catalog.mounts["vulnerable"] + self.catalog.mounts["twin"]:
            self._mount_index(host, mount_pages[host])
        shell = ('<div id="root"><p>Loading…</p></div><script src="/assets/index.js" type="module"></script>')
        self.prefix("/", lambda r: page("Acme Launch", shell) if r.method in ("GET", "HEAD") else page(
            "Method not allowed", "", status=405), host=SPA_HOST)
        self.route("GET", "/", lambda r: page("Help centre", '<form action="/search"><input name="q"><button>Search'
                                              "</button></form>"), host=SOFT_404_HOST)
        self.prefix("/", lambda r: page("Help centre", "<p>We could not find that article. Try the search.</p>"),
                    host=SOFT_404_HOST)

    def _probe(self, case, variant, safe, mount_pages):
        host = case.host
        if host in (SPA_HOST, SOFT_404_HOST):
            return
        server = self.server_of(host)
        files = lambda: [self.route("GET", "/" + relative, _file_handler(relative, ctype, content, server),  # noqa: E731
                                    host=host) for relative, (ctype, content) in variant.probe]
        if case.cls == "sensitive-file":
            if not safe:
                files()
        elif case.cls == "backup-file":
            page_name, _ = BACKUPS[variant.name]
            self.route("GET", "/" + page_name, lambda r, n=page_name: page(n, "<p>Configuration is managed by the "
                                                                            "administrator.</p>"), host=host)
            mount_pages[host].append(("/" + page_name, page_name))
            if not safe:
                files()
        elif case.cls == "directory-listing":
            from fixture_wirezap_appbench_cases import LISTINGS
            template = LISTINGS[variant.name]
            handler = ((lambda r: page("Forbidden", "<p>You do not have permission to list this folder.</p>",
                                       status=403)) if safe else (lambda r, p=case.path, t=template: Reply(t.format(d=p))))
            self.route("GET", case.path, handler, host=host)
            mount_pages[host].append((case.path, case.path.strip("/") + "/"))
        elif case.cls == "forbidden-bypass":
            self.mount_admin[host] = (case.path, variant.make(self, case, safe))
            mount_pages[host].append((case.path, "admin"))
        elif case.cls == "insecure-method" and not variant.decoy:
            self.prefix(case.path, variant.make(self, case, safe), host=host)
            mount_pages[host].append((case.path, "dav/"))
        elif case.cls == "insecure-method":
            handler = variant.make(self, case, safe)
            for method in ("GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE", "PATCH", "POST"):
                self.route(method, case.path, handler)

    def _mount_index(self, host, pages):
        title = host.replace("-", " ").title()
        links = "".join(f'<li><a href="{href}">{html.escape(text)}</a></li>' for href, text in sorted(set(pages)))
        self.route("GET", "/", lambda r: page(f"{title} (legacy)", f"<p>This app is being retired.</p><ul>{links}"
                                                                   "</ul>"), host=host)

    # -- discovery --

    def _discovery(self):
        rng = random.Random(self.catalog.seed + 1)
        by_mechanism = defaultdict(list)
        for case in self.catalog.cases:
            by_mechanism[case.mechanism].append(case)
        for cases in by_mechanism.values():
            rng.shuffle(cases)
        self.by_mechanism = by_mechanism
        self._front()
        self._explore(rng, by_mechanism["link"])
        self._tools(by_mechanism["form"])
        self._console(rng, by_mechanism["bundle"], by_mechanism["route"])
        self._shortcuts(by_mechanism["script-link"])
        self._media(by_mechanism["embed"])
        self._directory(by_mechanism["pagination"])
        self._wizard(by_mechanism["wizard"])
        self._openapi(by_mechanism["openapi"])
        self._hal(by_mechanism["api-links"])
        self._crawl_files(by_mechanism["sitemap"], by_mechanism["robots"])
        self._member(by_mechanism["member"])

    def origin(self, request):
        return "http://" + request.headers.get("host", "127.0.0.1")

    def href(self, case, request):
        return html.escape(entry_url(case, self.origin(request), self.token))

    def label(self, case):
        words = case.path.strip("/").split("/")[-2:]
        return " ".join(w.replace("-", " ") for w in words).capitalize()

    def form(self, case, request, *, label="Go"):
        values = entry_values(case, origin=self.origin(request), token=self.token)
        if case.location == "query":
            return form_html(case.path, [(k, str(v)) for k, v in values], method="get", label=label)
        if case.location == "form":
            return form_html(case.path, [(k, str(v)) for k, v in values], label=label)
        if case.location == "multipart":
            file_names = {name for name, _, _, content in case.files if content is None}
            return form_html(case.path, [(k, str(v)) for k, v in values if k not in file_names],
                             enctype="multipart/form-data", files=[name for name, *_ in case.files], label=label)
        return f'<p><a href="{self.href(case, request)}">{html.escape(self.label(case))}</a></p>'

    def reference(self, case, request):
        """How an HTML page refers to a case: a link, a form, or a script or stylesheet tag."""
        if case.shape == "asset":
            if case.path.endswith(".css") or case.variant == "stylesheet":
                return f'<link rel="stylesheet" href="{case.path}">'
            return f'<script src="{case.path}" defer></script>'
        if case.location in ("form", "multipart"):
            return self.form(case, request)
        if case.location in ("json", "graphql", "xml", "yaml", "header"):
            request_body = outgoing(case, origin=self.origin(request), token=self.token)
            ctype = dict(request_body.headers).get("Content-Type", "")
            return (f'<li><button type="button" data-call="{case.path}" data-method="{case.method}" '
                    f'data-type="{html.escape(ctype)}" data-body="{html.escape(request_body.body.decode())}">'
                    f"{html.escape(self.label(case))}</button></li>")
        return f'<li><a href="{self.href(case, request)}">{html.escape(self.label(case))}</a></li>'

    def _front(self):
        hubs = [("/explore/", "Explore the workspace"), ("/tools/", "Tools"), ("/console/", "Open the console"),
                ("/explore/shortcuts", "Keyboard shortcuts"), ("/explore/media", "Media library"),
                ("/directory?page=1", "Company directory"), ("/setup/", "Set up an integration"),
                ("/docs/", "Documentation"), ("/docs/api", "API reference"), ("/blog/", "Blog"),
                ("/pricing", "Pricing"), ("/signin", "Sign in")]
        mounts = [(m, m.replace("-", " ").title()) for m in self.catalog.mounts["vulnerable"] + self.catalog.mounts["twin"]]
        mounts += [(SPA_HOST, "Launch site"), (SOFT_404_HOST, "Help centre")]
        body = ("<p>Plan, track and ship work with your whole company.</p><ul>"
                + "".join(f'<li><a href="{h}">{t}</a></li>' for h, t in hubs) + "</ul><h2>Older apps</h2><ul>"
                + "@MOUNTS@</ul>")
        home = lambda r: page("Acme Workspace", body.replace("@MOUNTS@", "".join(  # noqa: E731
            f'<li><a href="{self.url(h)}">{t}</a></li>' for h, t in sorted(mounts))), user=r.user,
            head='<link rel="service-desc" href="/openapi.json" type="application/json">')
        self.route("GET", "/", home)
        self.route("HEAD", "/", home)
        self.route("GET", "/pricing", lambda r: page("Pricing", "<p>Team $12, Business $24 per seat.</p>", user=r.user))
        self.route("GET", "/legal/privacy", lambda r: page("Privacy", "<p>We keep what we need.</p>", user=r.user))
        self.route("GET", "/status", lambda r: page("Status", "<p>All systems normal.</p>", user=r.user))
        self.route("GET", "/blog/", lambda r: page("Blog", '<article><h2><a href="/blog/shipping-weekly">Shipping '
                                                   "weekly</a></h2></article>", user=r.user))
        self.route("GET", "/blog/shipping-weekly", lambda r: page("Shipping weekly", "<p>Small batches win.</p>",
                                                                  user=r.user))
        self.route("GET", "/docs/", lambda r: page("Documentation", '<ul><li><a href="/docs/api">API reference</a>'
                                                   '</li><li><a href="/docs/getting-started">Getting started</a></li>'
                                                   "</ul>", user=r.user))
        self.route("GET", "/docs/getting-started", lambda r: page("Getting started", "<p>Invite your team.</p>",
                                                                  user=r.user))
        self.route("GET", "/docs/api", lambda r: page("API reference", '<p>The <a href="/openapi.json">OpenAPI '
                                                      'description</a> lists every operation. The <a href="/api/">API '
                                                      "root</a> links to the rest.</p>", user=r.user))
        self.route("GET", "/static/css/site.css", lambda r: Reply("body{font-family:system-ui}\n", ctype="text/css"))
        self.route("GET", "/favicon.ico", lambda r: Reply(b"\x00\x00\x01\x00", ctype="image/x-icon"))
        self.route("GET", "/signin", self._signin_page)
        self.route("POST", "/signin", self._signin)
        self.route("GET", "/signout", self._signout)
        self.route("GET", "/api/session-token", lambda r: json_reply({"token": self.token}))

    def _signin_page(self, request, error=""):
        message = f"<p class=error>{error}</p>" if error else ""
        return page("Sign in", message + form_html("/signin", [("email", ""), ("password", "")], label="Sign in",
                                                   token=False), user=request.user)

    def _signin(self, request):
        email, password = request.form.get("email", ""), request.form.get("password", "")
        if USERS.get(email) != password:
            return self._signin_page(request, "Incorrect email or password.")
        token = secrets.token_hex(16)
        with self.lock:
            self.sessions[token] = email
        target = request.query.get("next", "/app/")
        target = target if target.startswith("/") and not target.startswith("//") else "/app/"
        return Reply(b"", status=303, fields=(("Location", target), (
            "Set-Cookie", f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax")))

    def _signout(self, request):
        with self.lock:
            self.sessions.pop(request.cookies.get(SESSION_COOKIE, ""), None)
        return Reply(b"", status=303, fields=(("Location", "/"), (
            "Set-Cookie", f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")))

    def issue_session(self, email="ada@acme.test"):
        token = secrets.token_hex(16)
        with self.lock:
            self.sessions[token] = email
        return token

    def _explore(self, rng, cases):
        sections = [cases[i::len(SECTIONS)] for i in range(len(SECTIONS))] if cases else []
        index = "".join(f'<li><a href="/explore/{SECTIONS[i]}">{SECTIONS[i].title()}</a></li>'
                        for i, chunk in enumerate(sections) if chunk)
        self.route("GET", "/explore/", lambda r: page("Explore", f"<ul>{index}</ul>", user=r.user))
        for i, chunk in enumerate(sections):
            if not chunk:
                continue

            def section(request, chunk=chunk, name=SECTIONS[i]):
                items = "".join(self.reference(c, request) for c in chunk)
                cookies = tuple(("Set-Cookie", f"{c.param}={dict(c.fields)[c.param]}; Path=/; HttpOnly; SameSite=Lax")
                                for c in chunk if c.location == "cookie")
                return page(name.title(), f"<ul>{items}</ul>", user=request.user, fields=cookies)
            self.route("GET", f"/explore/{SECTIONS[i]}", section)

    def _tools(self, cases):
        pages = [cases[i:i + 5] for i in range(0, len(cases), 5)]
        self.route("GET", "/tools/", lambda r: page("Tools", "<ul>" + "".join(
            f'<li><a href="/tools/{n + 1}">Toolbox {n + 1}</a></li>' for n in range(len(pages))) + "</ul>",
            user=r.user))
        for n, chunk in enumerate(pages):
            self.route("GET", f"/tools/{n + 1}", lambda r, chunk=chunk, n=n: page(
                f"Toolbox {n + 1}", "".join(f"<section><h2>{html.escape(self.label(c))}</h2>{self.form(c, r)}"
                                            "</section>" for c in chunk), user=r.user))

    # The console: a single-page app whose bundle loads chunks that call the API, and whose router renders views.
    def _console(self, rng, bundle_cases, route_cases):
        build = hashlib.sha1(f"build-{self.catalog.seed}".encode()).hexdigest()[:8]
        chunks = [bundle_cases[i:i + 8] for i in range(0, len(bundle_cases), 8)]
        routes = {f"v{n + 1:02d}": case for n, case in enumerate(route_cases)}
        self.console_build = build

        def literal(path):
            # Half the calls name their path in one string; the rest join it from pieces, as minifiers leave it.
            cut = [m.start() for m in re.finditer("/", path)][1:] if rng.random() < 0.5 else []
            if not cut:
                return json.dumps(path)
            at = rng.choice(cut)
            return f"{json.dumps(path[:at])}+{json.dumps(path[at:])}"

        def call(case):
            values = entry_values(case, origin="", token="@TOKEN@")
            if case.location == "query":
                return f"api.get({literal(case.path)}, {json.dumps(dict(values))})"
            if case.location == "json":
                return f"api.json({literal(case.path)}, {json.dumps(dict(values))})"
            if case.location == "graphql":
                query = _fill(case.template, dict(values), _graphql_string)
                return f"api.json({literal(case.path)}, {json.dumps({'query': query})})"
            if case.location in ("xml", "yaml"):
                body = outgoing(case).body.decode()
                ctype = "application/xml" if case.location == "xml" else "application/yaml"
                return f"api.send({literal(case.path)}, {json.dumps(ctype)}, {json.dumps(body)})"
            if case.location == "header":
                return f"api.token().then(function (t) {{ return api.get({literal(case.path)}, null, " \
                       f"{{Authorization: 'Bearer ' + t}}); }})"
            return f"api.get({literal(case.path)}, null)"

        runtime = (
            "var api = {\n"
            "  get: function (u, p, h) { return fetch(u + (p ? '?' + new URLSearchParams(p) : ''), "
            "{credentials: 'same-origin', headers: h || {}}).then(function (r) { return r.text(); }); },\n"
            "  json: function (u, b) { return fetch(u, {method: 'POST', credentials: 'same-origin', headers: "
            "{'Content-Type': 'application/json'}, body: JSON.stringify(b)}).then(function (r) { return r.text(); }); },\n"
            "  send: function (u, t, b) { return fetch(u, {method: 'POST', credentials: 'same-origin', headers: "
            "{'Content-Type': t}, body: b}).then(function (r) { return r.text(); }); },\n"
            "  token: function () { return fetch('/api/session-token').then(function (r) { return r.json(); })"
            ".then(function (j) { return j.token; }); }\n};\n")
        table = ",\n".join(f"  {json.dumps(slug)}: {{title: {json.dumps(self.label(case))}, kind: "
                           f"{json.dumps(case.location)}, url: {json.dumps(self._view_url(slug, case))}}}"
                           for slug, case in routes.items())
        main = (f"/* console {build} */\n" + runtime +
                f"var BUILD = {json.dumps(build)};\nvar routes = {{\n{table}\n}};\n"
                "function load(n) { var s = document.createElement('script'); s.src = '/static/js/chunk.' + n + '.' + "
                "BUILD + '.js'; document.head.appendChild(s); }\n"
                f"for (var i = 1; i <= {len(chunks)}; i++) load(i);\n"
                "function nav() { var m = document.getElementById('menu'); Object.keys(routes).forEach(function (k) {\n"
                "  var a = document.createElement('a'); a.href = '#/views/' + k; a.textContent = routes[k].title; "
                "m.appendChild(a); }); }\n"
                "function show() { var k = (location.hash.match(/^#\\/views\\/(\\w+)/) || [])[1]; var r = routes[k]; "
                "if (!r) return;\n"
                "  fetch(r.url, {credentials: 'same-origin'}).then(function (x) { return x.text(); }).then(function (t) {"
                " var v = document.getElementById('view'); v.textContent = ''; var d = new DOMParser()"
                ".parseFromString(t, 'text/html'); Array.prototype.forEach.call(d.body.childNodes, function (n) { "
                "v.appendChild(document.importNode(n, true)); }); bind(v); }); }\n"
                "function bind(v) { Array.prototype.forEach.call(v.querySelectorAll('button[data-post]'), function (b) {"
                " b.addEventListener('click', function () { api.json(b.dataset.post, JSON.parse(b.dataset.body)); }); "
                "}); }\n"
                "window.addEventListener('hashchange', show);\n"
                "document.addEventListener('DOMContentLoaded', function () { nav(); show(); });\n")
        self.route("GET", f"/static/js/console.{build}.js", lambda r: Reply(main, ctype="application/javascript"))
        for n, chunk in enumerate(chunks):
            source = (f"/* chunk {n + 1} */\n(function () {{\n  Promise.allSettled([\n    "
                      + ",\n    ".join(call(c) for c in chunk) + "\n  ]);\n})();\n")
            self.route("GET", f"/static/js/chunk.{n + 1}.{build}.js",
                       lambda r, s=source: Reply(s, ctype="application/javascript"))
        for slug, case in routes.items():
            if case.location in ("form", "multipart", "json"):
                self.route("GET", f"/console/views/{slug}", lambda r, c=case: Reply(self._view(c, r)))
        shell = (f'<div id="app"><nav id="menu"></nav><section id="view"><p>Loading…</p></section></div>'
                 f'<script src="/static/js/console.{build}.js"></script>')
        console = lambda r: page("Console", shell, user=r.user)  # noqa: E731
        self.route("GET", SPA_MOUNT, console)
        self.prefix(SPA_MOUNT, lambda r: console(r) if r.method in ("GET", "HEAD") else page(
            "Method not allowed", "", status=405))

    def _view_url(self, slug, case):
        if case.location in ("form", "multipart", "json"):
            return f"/console/views/{slug}"
        return entry_url(case, "", self.token)

    def _view(self, case, request):
        if case.location == "json":
            values = dict(entry_values(case, origin=self.origin(request), token=self.token))
            return (f'<h2>{html.escape(self.label(case))}</h2><button type="button" data-post="{case.path}" '
                    f"data-body='{html.escape(json.dumps(values))}'>Save</button>")
        return f"<h2>{html.escape(self.label(case))}</h2>{self.form(case, request)}"

    def _shortcuts(self, cases):
        buttons = lambda r: "".join(  # noqa: E731
            f'<button type="button" data-go="{self.href(c, r)}">{html.escape(self.label(c))}</button>' for c in cases)
        script = ("document.querySelectorAll('[data-go]').forEach(function (b) { b.addEventListener('click', "
                  "function () { location.assign(b.dataset.go); }); });")
        self.route("GET", "/explore/shortcuts", lambda r: page("Shortcuts", f"<div class=keys>{buttons(r)}</div>",
                                                              user=r.user, script=script))

    def _media(self, cases):
        def media(request):
            parts, areas = [], []
            for n, case in enumerate(cases):
                if case.shape == "asset":
                    parts.append(self.reference(case, request))
                elif n % 3 == 0:
                    parts.append(f'<iframe src="{self.href(case, request)}" title="Preview {n}" loading="lazy">'
                                 "</iframe>")
                elif n % 3 == 1:
                    areas.append(f'<area shape="rect" coords="{n * 10},0,{n * 10 + 9},9" href="{self.href(case, request)}"'
                                 f' alt="Region {n}">')
                else:
                    parts.append(f'<p><a href="/go/{n}">Open item {n}</a></p>')
            image = (f'<img src="/static/img/map.png" usemap="#regions" alt="Regions"><map name="regions">'
                     f'{"".join(areas)}</map>') if areas else ""
            return page("Media library", "".join(parts) + image, user=request.user)
        self.route("GET", "/explore/media", media)
        self.route("GET", "/static/img/map.png", lambda r: Reply(b"\x89PNG\r\n\x1a\n", ctype="image/png"))
        for n, case in enumerate(cases):
            if case.shape != "asset" and n % 3 == 2:
                self.route("GET", f"/go/{n}", lambda r, c=case: page("Redirecting", "<p>One moment…</p>", head=(
                    f'<meta http-equiv="refresh" content="0; url={self.href(c, r)}">'), user=r.user))

    def _directory(self, cases):
        per_page, first = 3, 3
        pages = first + -(-len(cases) // per_page) if cases else 1

        def listing(request):
            try:
                number = max(1, min(pages, int(request.query.get("page", "1"))))
            except ValueError:
                number = 1
            people = "".join(f'<li><a href="/directory/people/{(number - 1) * 6 + i}">Person {(number - 1) * 6 + i}'
                             "</a></li>" for i in range(1, 7))
            start = (number - first) * per_page
            items = "".join(self.reference(c, request) for c in cases[start:start + per_page]) if number >= first else ""
            nav = f'<a rel="next" href="/directory?page={number + 1}">Next</a>' if number < pages else ""
            return page(f"Directory, page {number}", f"<ul>{people}{items}</ul>{nav}", user=request.user)
        self.route("GET", "/directory", listing)
        self.prefix("/directory/people/", lambda r: page("Profile", "<p>Works on the platform team.</p>", user=r.user))

    def _wizard(self, cases):
        slugs = self.wizard = {f"flow-{n + 1}": case for n, case in enumerate(cases)}
        self.route("GET", "/setup/", lambda r: page("Set up an integration", "<ul>" + "".join(
            f'<li><a href="/setup/{s}">Integration {s[5:]}</a></li>' for s in slugs) + "</ul>", user=r.user))
        for slug, case in slugs.items():
            first = ('<form method="post" action="/setup/{0}/details"><input type="hidden" name="csrf_token" '
                     'value="@CSRF@"><label>Company <input name="company" value="Acme"></label><label>Plan <select '
                     'name="plan"><option>team</option><option>business</option></select></label><button>Next'
                     "</button></form>").format(slug)
            self.route("GET", f"/setup/{slug}", lambda r, f=first: page("Step 1 of 2", f, user=r.user))
            self.route("POST", f"/setup/{slug}/details", lambda r, c=case: page(
                "Step 2 of 2", self.form(c, r, label="Finish") if r.form.get("company") else
                "<p class=error>Tell us your company.</p>", user=r.user))

    def _openapi(self, cases):
        def document(request):
            paths = {}
            for case in cases:
                values = entry_values(case, origin=self.origin(request), token=self.token)
                operation = {"summary": self.label(case), "responses": {"200": {"description": "OK"}}}
                if case.location == "query":
                    operation["parameters"] = [{"name": k, "in": "query", "schema": {"type": "string"},
                                                "example": str(v)} for k, v in values]
                elif case.location == "json":
                    operation["requestBody"] = {"content": {JSON: {"schema": {"type": "object", "properties": {
                        k: {"type": "string"} for k, _ in values}}, "example": dict(values)}}}
                elif case.location in ("xml", "yaml"):
                    ctype = "application/xml" if case.location == "xml" else "application/yaml"
                    operation["requestBody"] = {"content": {ctype: {"schema": {"type": "string"},
                                                                    "example": outgoing(case).body.decode()}}}
                paths.setdefault(case.path, {})[case.method.lower()] = operation
            return json_reply({"openapi": "3.0.3", "info": {"title": "Acme Workspace API", "version": "2.4.0"},
                               "servers": [{"url": self.origin(request)}], "paths": paths})
        self.route("GET", "/openapi.json", document)

    def _hal(self, cases):
        per_page = 10
        pages = max(1, -(-len(cases) // per_page))
        hal = "application/hal+json"
        self.route("GET", "/api/", lambda r: json_reply({"_links": {"self": {"href": "/api/"}, "catalog": {
            "href": "/api/v2/catalog?page=1"}, "docs": {"href": "/docs/api"}}}, ctype=hal))

        def catalog_page(request):
            try:
                number = max(1, min(pages, int(request.query.get("page", "1"))))
            except ValueError:
                number = 1
            chunk = cases[(number - 1) * per_page:number * per_page]
            links = {"self": {"href": f"/api/v2/catalog?page={number}"}}
            if number < pages:
                links["next"] = {"href": f"/api/v2/catalog?page={number + 1}"}
            return json_reply({"items": [{"name": self.label(c), "_links": {"self": {
                "href": entry_url(c, self.origin(request), self.token)}}} for c in chunk], "_links": links}, ctype=hal)
        self.route("GET", "/api/v2/catalog", catalog_page)

    def _crawl_files(self, sitemap_cases, robots_cases):
        def sitemap(request):
            origin = self.origin(request)
            urls = [origin + "/", origin + "/pricing", origin + "/docs/"] + [
                origin + entry_url(c, origin, self.token) for c in sitemap_cases]
            body = ('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    + "".join(f"<url><loc>{html.escape(u)}</loc></url>" for u in urls) + "</urlset>")
            return Reply(body, ctype="application/xml")

        def robots(request):
            lines = ["User-agent: *"] + [f"Disallow: {c.path}" for c in robots_cases] + [
                "", f"Sitemap: {self.origin(request)}/sitemap.xml", ""]
            return Reply("\n".join(lines), ctype="text/plain")
        self.route("GET", "/sitemap.xml", sitemap)
        self.route("GET", "/robots.txt", robots)

    def _member(self, cases):
        pages = [cases[i:i + 8] for i in range(0, len(cases), 8)]
        self.route("GET", "/app/", lambda r: page("Dashboard", "<p>Good morning.</p><ul>" + "".join(
            f'<li><a href="/app/sections/{n + 1}">Section {n + 1}</a></li>' for n in range(len(pages))) + "</ul>",
            user=r.user))
        for n, chunk in enumerate(pages):
            self.route("GET", f"/app/sections/{n + 1}", lambda r, chunk=chunk, n=n: page(
                f"Section {n + 1}", "<ul>" + "".join(self.reference(c, r) for c in chunk) + "</ul>", user=r.user,
                script=CALL_SCRIPT))

    # -- serving --

    def dispatch(self, request, host=""):
        path = request.path
        if not host and path.startswith("/app/") and request.user is None:
            return Reply(b"", status=302, fields=(("Location", "/signin?next=" + path),))
        handler = self.routes.get((host, request.method, path))
        if handler is None and request.method == "HEAD":
            handler = self.routes.get((host, "GET", path))
        if handler is not None:
            return handler(request)
        if host in self.mount_admin:
            admin, admin_handler = self.mount_admin[host]
            # The legacy router normalises the path (and honours a rewrite header) after the access check.
            if re.sub(r"[/;.]|%2e", "", path.lower()).startswith(admin.strip("/")) or \
                    request.headers.get("x-original-url") or request.headers.get("x-rewrite-url"):
                return admin_handler(request)
        for prefix_host, prefix, prefix_handler in self.prefixes:
            if prefix_host == host and path.startswith(prefix):
                return prefix_handler(request)
        exists = any(route_host == host and route == path for route_host, _, route in self.routes)
        return page("Method not allowed" if exists else "Page not found", "<p>No such page.</p>",
                    status=405 if exists else 404, user=request.user if not host else None)


def _file_handler(relative, ctype, content, server):
    """A left-behind file, as the legacy host's web server serves it: a type it does not know is
    application/octet-stream from nginx and no type at all from Apache 2.4. Spring Boot's actuator answers
    application/json to a client that asks for it."""
    def handler(request):
        accept = request.headers.get("accept", "")
        if relative.startswith("actuator/") and "application/json" in accept and "vnd.spring-boot" not in accept:
            return Reply(content, ctype="application/json", server=server)
        if ctype == UNKNOWN_TYPE:
            return Reply(content, ctype="application/octet-stream" if server == "nginx" else None, server=server)
        return Reply(content, ctype=ctype, server=server)
    return handler


# ---- The server -------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Arrival:
    time: float
    method: str
    path: str
    query_keys: tuple
    body_keys: tuple
    ctype: str
    member: bool
    host: str = ""


def _parse_body(headers, body):
    """Form fields, files and JSON of a request body."""
    ctype = headers.get("content-type", "")
    form, files, parsed = {}, {}, None
    if ctype.startswith("multipart/form-data"):
        message = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + ctype.encode("latin-1") + b"\r\n\r\n" + body)
        for part in message.iter_parts() if message.is_multipart() else ():
            name = part.get_param("name", header="content-disposition")
            if not name:
                continue
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            filename = part.get_param("filename", header="content-disposition")
            if filename is not None:
                files.setdefault(name, (filename, content))
                form.setdefault(name, content)
            else:
                form.setdefault(name, content)
    elif "json" in ctype:
        try:
            parsed = json.loads(body.decode("utf-8", "replace")) if body else None
        except ValueError:
            parsed = None
    elif "xml" not in ctype and "yaml" not in ctype:
        for key, value in parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True):
            form.setdefault(key, value)
    return form, files, parsed


class _Log:
    """The request log the site's hosts share."""

    def __init__(self):
        self.lock = threading.Lock()
        self.entries = []


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, app, host, log):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.app = app
        self.host = host
        self.log = log


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, *args):
        pass

    def do_GET(self):
        self._serve()

    do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = do_TRACE = do_TRACK = do_CONNECT = do_GET

    def _serve(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 1 << 21)) if length > 0 else b""
        headers = {k.lower(): v for k, v in self.headers.items()}
        cookies = {}
        for pair in headers.get("cookie", "").split(";"):
            name, _, value = pair.strip().partition("=")
            if name:
                cookies[name] = value
        app = self.server.app
        with app.lock:
            user = app.sessions.get(cookies.get(SESSION_COOKIE, ""))
        method = self.command
        form, files, parsed = _parse_body(headers, body) if body else ({}, {}, None)
        query = {}
        for key, value in parse_qsl(url.query, keep_blank_values=True):
            query.setdefault(key, value)
        body_keys = tuple(form) or (tuple(parsed) if isinstance(parsed, dict) else ())
        host = self.server.host
        with self.server.log.lock:
            self.server.log.entries.append(Arrival(time.time(), method, url.path, tuple(query), body_keys,
                                                   headers.get("content-type", ""), user is not None, host))
        request = Request(method, url.path, query, form, files, parsed, body, headers, cookies, user if not host
                          else None)
        try:
            reply = app.dispatch(request, host)
        except Exception as error:  # noqa: BLE001 - a fixture bug must not hang the scanner
            reply = page("Server error", f"<p>{html.escape(type(error).__name__)}</p>", status=500)
        self._send(reply)

    def _send(self, reply):
        if reply.delay:
            time.sleep(reply.delay)
        nonce = secrets.token_urlsafe(12)
        app = self.server.app
        body = reply.body if isinstance(reply.body, bytes) else (
            str(reply.body).replace("@NONCE@", nonce).replace("@CSRF@", app.csrf).encode())
        replaced = {name.lower() for name, _ in reply.fields}
        fields = [(n, v) for n, v in safe_fields(nonce) if n.lower() not in replaced and n.lower() not in reply.drop]
        fields += [(n, (v if reply.raw else v.replace("\r", "").replace("\n", "")).replace("@NONCE@", nonce))
                   for n, v in reply.fields]
        phrase = HTTPStatus(reply.status).phrase if reply.status in HTTPStatus._value2member_map_ else "Status"
        lines = [f"HTTP/1.1 {reply.status} {phrase}", f"Server: {reply.server}"]
        if reply.status not in (204, 304):
            lines += ([f"Content-Type: {reply.ctype}"] if reply.ctype else []) + [f"Content-Length: {len(body)}"]
        lines += [f"{name}: {value}" for name, value in fields]
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
        self.wfile.write(head + (b"" if self.command == "HEAD" or reply.status in (204, 304) else body))


class Site:
    """A running site: the address of each of its hosts, its catalog, application and request log."""

    def __init__(self, servers, app, log):
        self.ports = {host: server.server_port for host, server in servers.items()}
        self.bases = {host: f"http://127.0.0.1:{port}" for host, port in self.ports.items()}
        self.base = self.bases[""]
        self.port = self.ports[""]
        self.app = app
        self.catalog = app.catalog
        self.cases = app.catalog.cases
        self._log = log

    def netloc(self, host=""):
        return urlsplit(self.bases[host]).netloc

    def host_of(self, origin):
        """The host name of an origin (scheme and netloc), or None if it is not one of the site's."""
        return next((host for host, base in self.bases.items() if urlsplit(base)[:2] == tuple(origin)), None)

    def arrivals(self):
        with self._log.lock:
            return tuple(self._log.entries)

    def mark(self):
        """A position in the request log, to count requests made after it."""
        with self._log.lock:
            return len(self._log.entries)

    def since(self, mark):
        with self._log.lock:
            return tuple(self._log.entries[mark:])

    def outgoing(self, case, overrides=None, *, session=None, headers=()):
        return outgoing(case, overrides, origin=self.base, token=self.app.token, csrf=self.app.csrf,
                        session=session, headers=headers)


@contextmanager
def app_site(seed=SEED, copies=None, *, bomb_seconds=12.0):
    """Serve a freshly generated site, each of its hosts on a loopback port of its own."""
    app = App(catalog(seed, copies), bomb_seconds=bomb_seconds)
    log = _Log()
    servers = {host: _Server(app, host, log) for host in app.catalog.hosts}
    app.bases = {host: f"http://127.0.0.1:{server.server_port}" for host, server in servers.items()}
    threads = [threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
               for server in servers.values()]
    for thread in threads:
        thread.start()
    try:
        yield Site(servers, app, log)
    finally:
        for server in servers.values():
            server.shutdown()
        for thread in threads:
            thread.join()
        for server in servers.values():
            server.server_close()
        app.db.close()


# ---- Coverage -----------------------------------------------------------------------------------------

def reached(case, arrivals):
    """Whether a crawl made the case's entry request: its method and path, with its input where it goes."""
    for arrival in arrivals:
        if arrival.method != case.method or arrival.path != case.path or arrival.host != case.host:
            continue
        if case.member and not arrival.member:
            continue
        if case.location == "query" and case.labelled:
            if case.param in arrival.query_keys:
                return True
        elif case.location in ("form", "multipart", "json"):
            if not case.labelled or case.param in arrival.body_keys:
                return True
        elif case.location == "xml":
            if "xml" in arrival.ctype:
                return True
        elif case.location == "yaml":
            if "yaml" in arrival.ctype:
                return True
        elif case.location == "graphql":
            if "json" in arrival.ctype:
                return True
        else:
            return True
    return False


def crawlable(cases):
    return [case for case in cases if case.mechanism != "probe"]


def coverage(cases, arrivals):
    """Entries reached, by mechanism and by kind; probe cases (files only a rule asks for) are left out."""
    by_mechanism, misses = defaultdict(lambda: [0, 0]), []
    for case in crawlable(cases):
        hit = reached(case, arrivals)
        by_mechanism[case.mechanism][0] += hit
        by_mechanism[case.mechanism][1] += 1
        if not hit:
            misses.append(case.id)
    total = [sum(v[0] for v in by_mechanism.values()), sum(v[1] for v in by_mechanism.values())]
    return {"reached": total[0], "entries": total[1],
            "by_mechanism": {m: {"reached": v[0], "entries": v[1]} for m, v in sorted(by_mechanism.items())},
            "missed": sorted(misses)}


def summary(cat):
    """Counts of the catalog: cases by kind, class and mechanism."""
    kinds = Counter(case.kind for case in cat.cases)
    classes = defaultdict(Counter)
    for case in cat.cases:
        classes[case.cls][case.kind] += 1
    return {"cases": len(cat.cases), "kinds": dict(kinds), "classes": {k: dict(v) for k, v in sorted(classes.items())},
            "mechanisms": dict(Counter(case.mechanism for case in cat.cases)),
            "uncovered_classes": sorted({case.cls for case in cat.cases if uncovered(case.cls)}),
            "variants": len({(case.cls, case.variant) for case in cat.cases})}


# ---- Oracles --------------------------------------------------------------------------------------------

class _Listener:
    """A loopback HTTP server that records whether anything asked for its URL."""

    def __init__(self):
        hits = self.hits = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                hits.append(self.path)
                body = b"<html><head><title>oob</title></head></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.token = secrets.token_hex(6)
        self.url = f"http://127.0.0.1:{self.server.server_port}/oob/{self.token}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def hit(self):
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if any(self.token in path for path in self.hits):
                return True
            time.sleep(0.05)
        return False


class Probe:
    """What an oracle can do against a running site."""

    def __init__(self, site):
        self.site = site
        self.base = site.base
        self.bomb_seconds = site.app.bomb_seconds
        self.clients = {host: Client(port) for host, port in site.ports.items()}
        self.session = site.app.issue_session("ada@acme.test")

    def _send(self, case, outgoing):
        return self.clients[case.host].send(outgoing, cookies=False)

    def _session(self, case):
        return self.session if case.member else None

    def send(self, case, overrides, headers=()):
        return self._send(case, self.site.outgoing(case, overrides, session=self._session(case), headers=headers))

    def send_fields(self, case, fields):
        body = urlencode(list(fields)).encode()
        head = (("Content-Type", "application/x-www-form-urlencoded"),)
        if case.member:
            head += (("Cookie", f"{SESSION_COOKIE}={self.session}"),)
        return self._send(case, Outgoing("POST", case.path, head, body))

    def send_body(self, case, text):
        request = self.site.outgoing(case, session=self._session(case))
        return self._send(case, replace(request, body=text.encode()))

    def send_raw(self, case, method, target, body):
        head = (("Cookie", f"{SESSION_COOKIE}={self.session}"),) if case.member else ()
        return self._send(case, Outgoing(method, target, head, body))

    def get(self, target, headers=(), host=""):
        head = tuple(headers) + (("Cookie", f"{SESSION_COOKIE}={self.session}"),)
        return self.clients[host].send(Outgoing("GET", target, head, b""), cookies=False)

    def listener(self):
        return _Listener()


def verify(site, cases=None):
    """Run every case's oracle; return the cases whose oracle disagrees with their label."""
    probe = Probe(site)
    wrong = []
    for case in cases or site.cases:
        variant = site.catalog.variants[case.id]
        try:
            exploited = bool(variant.attack(probe, case))
        except Exception as error:  # noqa: BLE001 - report the case, not the traceback
            wrong.append((case, f"oracle raised {type(error).__name__}: {error}"))
            continue
        if exploited != case.vulnerable:
            wrong.append((case, f"oracle says {'exploitable' if exploited else 'not exploitable'}"))
    return wrong


# ---- Description ----------------------------------------------------------------------------------------

def describe(cat=None):
    """The catalogue as Markdown: every class, its rules, and each variant with what its bug is."""
    cat = cat or catalog()
    from fixture_wirezap_appbench_cases import CATEGORIES, CATEGORY_TITLES
    counts = defaultdict(Counter)
    for case in cat.cases:
        counts[(case.cls, case.variant)][case.kind] += 1
    lines = []
    for category in CATEGORIES:
        lines += [f"### {CATEGORY_TITLES[category]}", "", "| Class | Rules | Variant | Bugs | Fixes | Decoys | What it is |",
                  "| --- | --- | --- | ---: | ---: | ---: | --- |"]
        seen = set()
        for variant in VARIANTS:
            cls = variant.cls
            if CLASSES[cls][0] != category or (cls, variant.name) in seen:
                continue
            seen.add((cls, variant.name))
            rules = ", ".join(str(r) for r in sorted(CLASSES[cls][1], key=lambda r: (len(str(r)), str(r)))
                              if not (isinstance(r, int) and 200000 <= r < 230000)) or "none"
            if any(isinstance(r, int) and 200000 <= r < 230000 for r in CLASSES[cls][1]):
                rules += ", PTK"
            count = counts[(cls, variant.name)]
            lines.append(f"| {CLASSES[cls][2]} | {rules} | {variant.name} | {count['vulnerable']} | {count['twin']} | "
                         f"{count['decoy']} | {variant.note} |")
        lines.append("")
    return "\n".join(lines)
