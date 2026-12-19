"""A loopback corpus of seeded vulnerabilities, their fixed twins and decoys, for measuring detection.

Each case is one page or file. A seeded case has an issue of a named class and, for an injection, names the
parameter that carries it. Its fixed twin has the same shape with the issue removed, and a decoy looks like an
issue but is not one. Every page that is not a seeded case of a class passes that class's check, so an alert of
a scored rule anywhere else is a false positive.

The corpus has two editions, each served by a site of its own:

* ``server``: pages a crawler reaches by following links and submitting forms, for passive and active rules.
* ``browser``: pages whose issue only a browser sees (a DOM sink) and server issues that only a browser can
  reach (behind a link a script inserts or a button), for PTK and for active rules after the Client Spider.

The injections pretend wherever a real one would touch the host: the traversal pages read a small table of
files, the command pages parse the command line as a shell would and run nothing, and the include page
fetches nothing. The SQL pages run their queries on an in-memory SQLite database, and the XPath pages on a
small XML document.
"""

import ast
from contextlib import contextmanager
from dataclasses import dataclass, field
from email.parser import BytesParser
from email.policy import HTTP
import html
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ntpath
import operator
import posixpath
import re
import secrets
import shlex
import sqlite3
import threading
import time
from urllib.parse import parse_qs, quote, unquote, urlsplit
import xml.etree.ElementTree as ElementTree

HTML = "text/html; charset=utf-8"
SERVER = "corpus"
# PTK's DAST checks for server issues: SQL injection, command injection, XSS, version control files and open
# redirects (its zap-mapping.json).
_PTK_SERVER_CHECKS = frozenset({200000, 200001, 200002, 200004, 200023})
# The IDs of PTK's alerts start here; they are not active scan rules.
PTK_ALERTS = 200000
DOM_XSS_RULE = 40026
# Scored classes: the category they count under and the rules that report them. A rule ID counts every
# alert of the rule; an "ID-n" alert reference counts only that alert of it.
CLASSES = {
    # Passive rules read the responses the crawler received.
    "clickjacking": ("passive", frozenset({10020})),
    "content-type-options": ("passive", frozenset({10021})),
    "csp-missing": ("passive", frozenset({10038})),
    "csp-weak": ("passive", frozenset({10055})),
    "server-version": ("passive", frozenset({10036})),
    "x-powered-by": ("passive", frozenset({10037})),
    "aspnet-version": ("passive", frozenset({10061})),
    "cookie-httponly": ("passive", frozenset({10010})),
    "cookie-samesite": ("passive", frozenset({10054})),
    "cookie-poisoning": ("passive", frozenset({10029})),
    "anti-csrf": ("passive", frozenset({10202})),
    "private-ip": ("passive", frozenset({2})),
    "suspicious-comment": ("passive", frozenset({10027})),
    "credit-card": ("passive", frozenset({10062})),
    "error-disclosure": ("passive", frozenset({90022})),
    "cross-domain-script": ("passive", frozenset({10017})),
    "vulnerable-library": ("passive", frozenset({10003})),
    "cors-wildcard": ("passive", frozenset({10098, "40040-2"})),
    "weak-authentication": ("passive", frozenset({10105})),
    "sensitive-url": ("passive", frozenset({10024})),
    "big-redirect": ("passive", frozenset({10044})),
    "hash-disclosure": ("passive", frozenset({10097})),
    "chromelogger": ("passive", frozenset({10052})),
    "site-isolation": ("passive", frozenset({90004})),
    "permissions-policy": ("passive", frozenset({10063})),
    "session-id-url": ("passive", frozenset({3})),
    "banner-leak": ("passive", frozenset({10009})),
    # Active rules send attacks. PTK's DAST checks for server issues count under those issues' classes.
    "xss-reflected": ("active", frozenset({40012, 200002})),
    "xss-persistent": ("active", frozenset({40014})),
    "sqli": ("active", frozenset({40018, 40019, 40020, 40021, 40022, 40027, 200000})),
    # 300001 is WireZap's own rule for a page that only says whether the named file exists.
    "path-traversal": ("active", frozenset({6, 300001})),
    "command-injection": ("active", frozenset({90020, 90037, 200001})),
    "crlf-injection": ("active", frozenset({40003})),
    "open-redirect": ("active", frozenset({20019, 200023})),
    "template-injection": ("active", frozenset({90035})),
    "server-side-include": ("active", frozenset({40009})),
    "remote-file-inclusion": ("active", frozenset({7})),
    "xpath-injection": ("active", frozenset({90021})),
    # The CORS rule's first alert only notes that the response has CORS fields.
    "cors-reflection": ("active", frozenset({"40040-3"})),
    "directory-browsing": ("active", frozenset({0, 10033})),
    "backup-file": ("active", frozenset({10095})),
    "exposed-file": ("active", frozenset({40028, 40029, 40032, 40034, 40035, 40042, 200004})),
    # PTK reports what it finds in the browser under IDs from 200000 (DAST), 210000 (IAST), 220000 (SAST),
    # and its active scan rule is 230000. Its other findings come from the page's scripts. Stock ZAP ships
    # the DOM XSS add-on's rule 40026 instead, which WireZap leaves out in favour of PTK.
    "dom-xss": ("browser", (frozenset(range(200000, 230001)) - _PTK_SERVER_CHECKS) | {DOM_XSS_RULE}),
}
RULE_CLASS = {rule: name for name, (_, rules) in CLASSES.items() for rule in rules}
# An alert of the first class on a seeded case of a second names that same issue under a neighbouring
# class: a stored XSS whose page shows the input right after it is sent is also found as a reflected one,
# a header injection that splits the response lets the attacker write the page, and an XSS payload that runs
# in the browser runs through a DOM sink as well as a reflection.
NEIGHBOURS = {"xss-reflected": ("xss-persistent", "crlf-injection", "dom-xss")}


def rule_id(rule):
    """The numeric rule ID of a CLASSES entry."""
    return int(str(rule).split("-")[0])


def alert_class(plugin_id, alert_ref):
    """The scored class of an alert, from its alert reference or else its rule ID."""
    return RULE_CLASS.get(alert_ref) or RULE_CLASS.get(plugin_id)
EDITIONS = ("server", "browser")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n[Mail]\nMAPI=1\n"
SYSTEM_INI = "; for 16-bit app support\n[386Enh]\nwoafont=dosapp.fon\n[drivers]\nwave=mmdrv.dll\n"
ROOT_LISTING = "bin\nboot\ndev\netc\nhome\nlib\nroot\nsbin\nsrv\ntmp\nusr\nvar\n"
WINDOWS_LISTING = " Directory of C:\\\n\n12/09/2026  09:00 AM    <DIR>          Program Files\n" \
                  "12/09/2026  09:00 AM    <DIR>          Users\n12/09/2026  09:00 AM    <DIR>          WINDOWS\n"


@dataclass(frozen=True)
class Case:
    """One case: the class, where the crawler finds it and where an alert for it belongs."""
    edition: str
    cls: str
    variant: str
    kind: str  # "seeded", "twin" or "decoy"
    page: str  # the path a link or form leads to, or "" for a file only a scan rule asks for
    alert_paths: tuple
    param: str
    method: str

    @property
    def vulnerable(self):
        return self.kind == "seeded"

    def keys(self):
        """The (class, path, parameter) keys an alert for this case can have."""
        return {(self.cls, path, self.param or None) for path in self.alert_paths}


@dataclass(frozen=True)
class Arrival:
    time: float
    method: str
    path: str
    query: str


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    query: dict
    form: dict
    headers: dict
    cookies: dict

    def value(self, name, default=""):
        return (self.form if self.method == "POST" else self.query).get(name, default)


@dataclass
class Reply:
    """A response: its status, body and fields. Safe security fields are added unless listed in ``drop``;
    a field named in ``fields`` replaces the safe one of that name. ``@NONCE@`` in the body becomes the
    response's script nonce. Field values lose CR and LF, as current servers and frameworks refuse or strip
    them, unless ``raw`` is set: a header injection page writes them as they are."""
    body: object = b""
    status: int = 200
    ctype: str = HTML
    fields: tuple = ()
    drop: tuple = ()
    server: str = SERVER
    delay: float = 0.0
    raw: bool = False


def _csp(nonce):
    return (f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


def _safe_fields(nonce):
    return [("Content-Security-Policy", _csp(nonce)), ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"), ("Permissions-Policy", "camera=(), geolocation=(), microphone=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"), ("Cross-Origin-Embedder-Policy", "require-corp"),
            ("Cross-Origin-Resource-Policy", "same-origin"), ("Referrer-Policy", "no-referrer"),
            ("Cache-Control", "no-store")]


def page(title, body="", **reply):
    text = (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
            f'</head><body><h1>{html.escape(title)}</h1>{body}</body></html>')
    return Reply(text, **reply)


def _form(action, fields, method="post", token=True, enctype=""):
    inputs = "".join(f'<input name="{html.escape(name)}" value="{html.escape(value)}">' for name, value in fields)
    hidden = '<input type="hidden" name="csrf_token" value="corpus-form-token">' if token else ""
    encoding = f' enctype="{enctype}"' if enctype else ""
    return f'<form method="{method}" action="{html.escape(action)}"{encoding}>{hidden}{inputs}<button>Send</button></form>'


# A shell and a Windows command line, as far as the command pages need them.
def _shell_commands(line):
    """Split a POSIX shell command line into the simple commands it runs, nested substitutions included."""
    commands, word, current, state, index = [], [], [], None, 0

    def finish_word():
        if word:
            current.append("".join(word))
            word.clear()

    def finish_command():
        finish_word()
        if current:
            commands.append(list(current))
            current.clear()

    while index < len(line):
        char = line[index]
        if state == "'":
            if char == "'":
                state = None
            else:
                word.append(char)
        elif char == "\\" and index + 1 < len(line) and state != "'":
            word.append(line[index + 1])
            index += 1
        elif char in "`" or line.startswith("$(", index):
            closing = "`" if char == "`" else ")"
            start = index + (1 if char == "`" else 2)
            end = line.find(closing, start)
            end = len(line) if end < 0 else end
            commands.extend(_shell_commands(line[start:end]))
            index = end
        elif state == '"':
            if char == '"':
                state = None
            else:
                word.append(char)
        elif char in "'\"":
            state = char
        elif char in ";&|\n":
            finish_command()
        elif char == "#" and not word:
            newline = line.find("\n", index)
            index = len(line) if newline < 0 else newline
            continue
        elif char.isspace():
            finish_word()
        else:
            word.append(char)
        index += 1
    finish_command()
    return commands


def run_shell(line):
    """What the commands in a shell line print, and how long they would sleep."""
    output, delay = [], 0.0
    for words in _shell_commands(line):
        if words[:2] == ["cat", "/etc/passwd"]:
            output.append(PASSWD)
        elif words[0] == "sleep" and len(words) > 1 and re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3})?", words[1]):
            # GNU sleep takes decimal seconds; the cap only bounds a test's wait.
            delay += min(float(words[1]), 60)
        elif words[0] == "ping":
            output.append(f"PING {words[-1]}: 1 packet transmitted, 1 received\n")
    return "".join(output), delay


def run_cmd(line):
    """What a Windows command line prints and how long it waits; & and | separate commands."""
    output, delay = [], 0.0
    for command in re.split(r"\|\||&&|[&|\n]", line):
        words = command.replace('"', "").split()
        if not words:
            continue
        lowered = [w.lower() for w in words]
        if lowered[0] == "type" and len(words) > 1 and lowered[1].replace("%systemroot%", "c:\\windows") \
                in ("c:\\windows\\win.ini", "c:/windows/win.ini"):
            output.append(WIN_INI)
        elif lowered[0] == "timeout" and "/t" in lowered and lowered[-1].isdigit():
            delay += min(int(lowered[-1]), 10)
        elif lowered[0] == "ping":
            output.append(f"Pinging {words[-1]} with 32 bytes of data:\n")
    return "".join(output), delay


_OPERATORS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul}


def _arithmetic(text):
    """Evaluate integer arithmetic as a template engine would, or return None."""
    def evaluate(node):
        if isinstance(node, ast.Constant) and type(node.value) is int and abs(node.value) < 10 ** 12:
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _OPERATORS:
            return _OPERATORS[type(node.op)](evaluate(node.left), evaluate(node.right))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -evaluate(node.operand)
        raise ValueError
    try:
        value = evaluate(ast.parse(text.strip(), mode="eval").body)
    except (SyntaxError, ValueError, RecursionError):
        return None
    return value if abs(value) < 10 ** 30 else None


def render_template(text, opening, closing):
    """Replace each arithmetic expression between the delimiters with its value."""
    pattern = re.compile(re.escape(opening) + r"(.{1,80}?)" + re.escape(closing), re.S)

    def replace(match):
        value = _arithmetic(match.group(1))
        return match.group(0) if value is None else str(value)
    return pattern.sub(replace, text)


_FILES = {"/etc/passwd": PASSWD, "/srv/files/leaflet.txt": "Wash your hands.\n",
          "c:\\windows\\win.ini": WIN_INI, "c:\\windows\\system.ini": SYSTEM_INI,
          "c:\\inetpub\\files\\leaflet.txt": "Wash your hands.\n"}
# A constant document: no request data is ever parsed as XML, only used in a path query.
_USERS = ElementTree.fromstring("<users><user><name>ada</name><role>admin</role></user>"
                                "<user><name>bob</name><role>reader</role></user></users>")


def _also(also):
    """The (class, parameter) pairs of an ``also`` list, whose items are a class or a (class, parameter) pair."""
    return [(item, "") if isinstance(item, str) else tuple(item) for item in also]


class _Builder:
    """Collects one edition's routes and cases."""

    def __init__(self, edition):
        self.edition = edition
        self.routes = {}
        self.cases = []
        self.links = []

    def route(self, method, path, handler):
        if (method, path) in self.routes:
            raise ValueError(f"duplicate route {method} {path}")
        self.routes[(method, path)] = handler

    def _case(self, cls, variant, kind, path, param, method, alert_paths, link=True):
        if cls not in CLASSES:
            raise ValueError(cls)
        self.cases.append(Case(self.edition, cls, variant, kind, path, tuple(alert_paths or (path,)),
                               param or "", method))

    def add(self, cls, variant, kind, handler, *, param="", method="GET", sample="", also=(), alert_paths=None,
            path=None, link=True, form_fields=()):
        """Register a case page, its link or form, and the cases it holds for ``cls`` and the classes in ``also``."""
        path = path or f"/{cls}/{variant}"
        self.route(method, path, handler)
        if method == "POST":
            fields = ((param, sample),) if param else ()
            self.route("GET", path, lambda request, p=path, f=fields + tuple(form_fields): page(
                "Form", _form(p, f)))
        if link:
            target = f"{path}?{quote(param)}={quote(sample)}" if param and method == "GET" else path
            self.links.append((target, f"{cls} {variant} ({kind})"))
        for name, name_param in ((cls, param),) + tuple(_also(also)):
            self._case(name, variant, kind, path, name_param, method, alert_paths, link)
        return path

    def pair(self, cls, variant, vulnerable, fixed, **options):
        """A seeded case and its fixed twin, at ``/cls/variant`` and ``/cls/variant-fixed``."""
        also = options.pop("also", ())
        alert_paths = options.pop("alert_paths", None)
        twin_paths = options.pop("twin_alert_paths", None)
        seeded = self.add(cls, variant, "seeded", vulnerable, also=also, alert_paths=alert_paths, **options)
        twin = self.add(cls, variant + "-fixed", "twin", fixed, alert_paths=twin_paths, **options)
        for name, name_param in _also(also):
            # The twin fixes every issue the seeded page has.
            self._case(name, variant + "-fixed", "twin", twin, name_param, options.get("method", "GET"), twin_paths,
                       True)
        return seeded, twin

    def decoy(self, cls, variant, handler, **options):
        return self.add(cls, variant, "decoy", handler, **options)

    def file(self, cls, variant, kind, path, handler, ctype):
        """A file only a scan rule asks for; nothing links to it."""
        self.route("GET", path, lambda request: Reply(handler(request) if callable(handler) else handler,
                                                      ctype=ctype))
        self._case(cls, variant, kind, "", "", "GET", (path,), False)


def _passive(b):
    plain = lambda request: page("Plain page", "<p>Nothing to see.</p>")  # noqa: E731

    # Clickjacking: without X-Frame-Options or frame-ancestors any site can frame the page. Without
    # frame-ancestors the policy also lacks a directive that has no fallback, a weak CSP.
    no_ancestors = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'"
    for variant, fields in (("missing", ()), ("invalid", (("X-Frame-Options", "ALLOWALL"),)),
                            ("conflicting", (("X-Frame-Options", "DENY"), ("X-Frame-Options", "SAMEORIGIN"))),
                            ("meta-only", ())):
        meta = '<meta http-equiv="X-Frame-Options" content="DENY">' if variant == "meta-only" else ""
        b.pair("clickjacking", variant,
               lambda r, f=fields, m=meta: page("Account", m + "<p>Your account.</p>", drop=("x-frame-options",),
                                                fields=f + (("Content-Security-Policy", no_ancestors),)),
               plain, also=("csp-weak",))
    b.decoy("clickjacking", "frame-ancestors-only",
            lambda r: page("Account", "<p>Framing is limited by the policy.</p>", drop=("x-frame-options",)))

    # MIME sniffing.
    for variant, ctype, body in (("html", HTML, None), ("script", "text/javascript", "var corpus = 1;\n"),
                                 ("stylesheet", "text/css", "body { margin: 0; }\n")):
        def vulnerable(r, c=ctype, x=body):
            return Reply(x, ctype=c, drop=("x-content-type-options",)) if x else page(
                "Sniffable", "<p>No nosniff.</p>", drop=("x-content-type-options",))

        def fixed(r, c=ctype, x=body):
            return Reply(x, ctype=c) if x else plain(r)
        b.pair("content-type-options", variant, vulnerable, fixed)
    b.pair("content-type-options", "misspelled",
           lambda r: page("Misspelled", fields=(("X-Content-Type-Options", "nosnif"),)), plain)

    # Content Security Policy.
    b.pair("csp-missing", "absent", lambda r: page("No policy", drop=("content-security-policy",)), plain)
    b.pair("csp-missing", "report-only",
           lambda r: page("Report only", drop=("content-security-policy",),
                          fields=(("Content-Security-Policy-Report-Only", _csp("x")),)), plain)
    b.decoy("csp-missing", "json-api",
            lambda r: Reply('{"items": []}', ctype="application/json", drop=("content-security-policy",)))
    for variant, policy in (
            ("unsafe-inline", "default-src 'self'; script-src 'self' 'unsafe-inline'"),
            ("unsafe-eval", "default-src 'self'; script-src 'self' 'unsafe-eval'"),
            ("wildcard-script", "default-src 'self'; script-src *"), ("wildcard-default", "default-src *")):
        full = policy + "; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        b.pair("csp-weak", variant, lambda r, p=full: page("Weak policy", fields=(("Content-Security-Policy", p),)),
               plain)
    b.pair("csp-weak", "no-form-action",
           lambda r: page("Weak policy", fields=(("Content-Security-Policy",
                                                  "default-src 'self'; object-src 'none'; base-uri 'none'; "
                                                  "frame-ancestors 'none'"),)), plain)

    # Software versions in fields.
    for variant, value in (("apache", "Apache/2.4.29 (Ubuntu)"), ("nginx", "nginx/1.18.0"),
                           ("iis", "Microsoft-IIS/10.0"), ("lighttpd", "lighttpd/1.4.55"),
                           ("gunicorn", "gunicorn/20.0.4"), ("jetty", "Jetty(9.4.43.v20210629)")):
        b.pair("server-version", variant, lambda r, v=value: page("Server", server=v), plain)
    for variant, value in (("nginx-bare", "nginx"), ("apache-bare", "Apache")):
        b.decoy("server-version", variant, lambda r, v=value: page("Server", server=v))
    for variant, value in (("php", "PHP/7.2.24"), ("express", "Express"), ("aspnet", "ASP.NET"),
                           ("servlet", "Servlet/3.1 JSP/2.3"), ("plesk", "PleskLin")):
        b.pair("x-powered-by", variant, lambda r, v=value: page("Powered", fields=(("X-Powered-By", v),)), plain)
    for variant, name, value in (("aspnet", "X-AspNet-Version", "4.0.30319"),
                                 ("aspnetmvc", "X-AspNetMvc-Version", "5.2")):
        b.pair("aspnet-version", variant, lambda r, n=name, v=value: page("Framework", fields=((n, v),)), plain)

    # Cookies.
    for variant, cookie in (("session", "sid=7f3a9c41; Path=/; SameSite=Lax"),
                            ("remember", "remember=1; Path=/; Max-Age=86400; SameSite=Strict")):
        fixed_cookie = cookie.replace("; Path=/", "; Path=/; HttpOnly")
        b.pair("cookie-httponly", variant, lambda r, c=cookie: page("Cookie", fields=(("Set-Cookie", c),)),
               lambda r, c=fixed_cookie: page("Cookie", fields=(("Set-Cookie", c),)))
    b.decoy("cookie-httponly", "expired",
            lambda r: page("Signed out", fields=(("Set-Cookie", "sid=; Path=/; Max-Age=0; SameSite=Lax"),)))
    for variant, cookie in (("absent", "pref=dark; Path=/; HttpOnly"), ("none", "pref=dark; Path=/; HttpOnly; SameSite=None"),
                            ("invalid", "pref=dark; Path=/; HttpOnly; SameSite=Loose")):
        b.pair("cookie-samesite", variant, lambda r, c=cookie: page("Cookie", fields=(("Set-Cookie", c),)),
               lambda r: page("Cookie", fields=(("Set-Cookie", "pref=dark; Path=/; HttpOnly; SameSite=Lax"),)))
    b.pair("cookie-poisoning", "language",
           lambda r: page("Language", fields=(("Set-Cookie", f"lang={r.value('lang')}; Path=/; HttpOnly; SameSite=Lax"),)),
           lambda r: page("Language", fields=(("Set-Cookie", "lang={}; Path=/; HttpOnly; SameSite=Lax".format(
               r.value("lang") if r.value("lang") in ("en", "de", "fr") else "en")),)),
           param="lang", sample="en")

    # Forms that change state without an anti-CSRF token.
    for variant, fields, enctype in (("sign-in", (("user", ""), ("password", "")), ""),
                                     ("transfer", (("to", ""), ("amount", "")), ""),
                                     ("upload", (("title", ""),), "multipart/form-data"),
                                     ("unrecognized-name", (("state", "8b1d6f"), ("email", "")), "")):
        vulnerable = _form("/done", fields, token=False, enctype=enctype)
        b.pair("anti-csrf", variant, lambda r, f=vulnerable: page("Form", f),
               lambda r, f=fields, e=enctype: page("Form", _form("/done", f, enctype=e)))
    for variant, token in (("rails", "authenticity_token"), ("aspnet", "__RequestVerificationToken"),
                           ("django", "csrfmiddlewaretoken")):
        form = (f'<form method="post" action="/done"><input type="hidden" name="{token}" value="corpus-token">'
                '<input name="email"><button>Send</button></form>')
        b.decoy("anti-csrf", "token-" + variant, lambda r, f=form: page("Form", f))
    b.decoy("anti-csrf", "get-search", lambda r: page("Search", _form("/plain", (("q", ""),), method="get", token=False)))

    # Disclosures in page content.
    for variant, body, ctype in (("text", "<p>Helpdesk: 10.0.0.5</p>", HTML),
                                 ("comment", "<!-- upstream 192.168.1.20 --><p>Status</p>", HTML),
                                 ("json", '{"backend": "172.16.4.2"}', "application/json"),
                                 ("link", '<a href="http://172.31.255.254/">Intranet</a>', HTML),
                                 ("with-port", "<p>Proxy 10.1.2.3:8080</p>", HTML)):
        b.pair("private-ip", variant,
               lambda r, x=body, c=ctype: Reply(x, ctype=c) if c != HTML else page("Network", x), plain)
    # A version word next to an address does not make it a version: only one right before it does.
    b.pair("private-ip", "near-version-word", lambda r: page("Network", "<p>Build 1.4 deployed to 10.0.0.7</p>"),
           plain)
    for variant, body in (("public", "<p>Resolver 8.8.8.8, gateway 172.32.0.1</p>"),
                          ("version", "<p>Firmware release 10.4.1.2 is out.</p>"),
                          ("version-field", "<table><tr><th>Version</th><td>10.2.0.1</td></tr></table>"),
                          ("three-parts", "<p>Subnet 192.168.1 is retired.</p>")):
        b.decoy("private-ip", variant, lambda r, x=body: page("Network", x))
    b.decoy("private-ip", "version-json",
            lambda r: Reply('{"device": "router", "version": "10.2.0.1"}', ctype="application/json"))
    for variant, body, ctype in (("html-todo", "<!-- TODO: remove the debug account admin/admin --><p>Home</p>", HTML),
                                 ("html-fixme", "<!-- FIXME: password check is disabled for testers --><p>Home</p>", HTML)):
        b.pair("suspicious-comment", variant, lambda r, x=body: page("Home", x), plain)
    b.pair("suspicious-comment", "script",
           lambda r: Reply("// FIXME: skip the password check for admin users\nvar mode = 1;\n", ctype="text/javascript"),
           lambda r: Reply("var mode = 1;\n", ctype="text/javascript"))
    b.decoy("suspicious-comment", "visible-text", lambda r: page("Tasks", "<p>TODO list: buy milk.</p>"))
    for variant, number in (("visa", "4111111111111111"), ("mastercard", "5555555555554444"),
                            ("amex", "378282246310005")):
        b.pair("credit-card", variant, lambda r, n=number: page("Order", f"<p>Card on file: {n}</p>"), plain)
    for variant, number in (("bad-checksum", "4111111111111112"), ("order-number", "1234567812345678")):
        b.decoy("credit-card", variant, lambda r, n=number: page("Order", f"<p>Order {n}</p>"))
    errors = {
        "java": ("java.lang.NullPointerException: Cannot invoke \"String.length()\"\n"
                 "\tat com.example.shop.CartServlet.doGet(CartServlet.java:42)\n"
                 "\tat javax.servlet.http.HttpServlet.service(HttpServlet.java:687)\n"),
        "php": ("<b>Fatal error</b>:  Uncaught Exception: cart missing in /var/www/html/cart.php:17\n"
                "Stack trace:\n#0 {main}\n  thrown in <b>/var/www/html/cart.php</b> on line <b>17</b>"),
        "aspnet": "<h1>Server Error in '/' Application.</h1><h2><i>Object reference not set to an instance of "
                  "an object.</i></h2>",
        "python": ("Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 12, in cart\n"
                   "    return items[0]\nIndexError: list index out of range\n"),
        # Express's default handler outside production, Go's panic and a Rails backtrace.
        "node": ("TypeError: Cannot read properties of undefined (reading 'id')<br> &nbsp; &nbsp;at "
                 "/app/routes/cart.js:12:15<br> &nbsp; &nbsp;at Layer.handle [as handle_request] "
                 "(/app/node_modules/express/lib/router/layer.js:95:5)"),
        "go": ("panic: runtime error: index out of range [0] with length 0\n\ngoroutine 34 [running]:\n"
               "main.cart(...)\n\t/srv/app/cart.go:21 +0x1d\n"),
        "ruby": ("NoMethodError (undefined method `total' for nil):\n"
                 "app/controllers/carts_controller.rb:12:in `show'\n"),
    }
    for variant, text in errors.items():
        b.pair("error-disclosure", variant, lambda r, t=text: page("Error", f"<pre>{t}</pre>", status=500),
               lambda r: page("Error", "<p>Something went wrong. Please try again.</p>", status=500))
    b.decoy("error-disclosure", "article",
            lambda r: page("Help", "<p>An exception is reported to the operators, not shown to visitors.</p>"))
    b.decoy("error-disclosure", "json-500",
            lambda r: Reply('{"error": "internal", "status": 500}', status=500, ctype="application/json"))
    for variant, src in (("absolute", "http://cdn.example.org/widget.js"),
                         ("scheme-relative", "//static.example.net/analytics.js")):
        b.pair("cross-domain-script", variant, lambda r, s=src: page("Widget", f'<script src="{s}"></script>'),
               lambda r: page("Widget", '<script src="/assets/widget.js"></script>'))
    b.route("GET", "/assets/widget.js", lambda r: Reply("var widget = 1;\n", ctype="text/javascript"))

    # Old libraries with published vulnerabilities, and current ones.
    libraries = (("jquery", "1.8.1", "jquery-{v}.min.js", "/*! jQuery v{v} jquery.com | jquery.org/license */"),
                 ("jquery", "2.2.4", "jquery-{v}.min.js", "/*! jQuery v{v} | (c) jQuery Foundation | jquery.org/license */"),
                 ("angular", "1.2.0", "angular-{v}.min.js", "/*\n AngularJS v{v}\n (c) 2010-2012 Google, Inc. http://angularjs.org\n License: MIT\n*/"),
                 ("bootstrap", "3.3.6", "bootstrap-{v}.min.js", "/*!\n * Bootstrap v{v} (http://getbootstrap.com)\n */"),
                 ("lodash", "4.17.4", "lodash-{v}.min.js", "/**\n * @license\n * lodash {v} <https://lodash.com/>\n */"),
                 ("moment", "2.18.1", "moment-{v}.min.js", "//! moment.js\n//! version : {v}\n"),
                 ("handlebars", "4.0.5", "handlebars-{v}.min.js", "/*!\n handlebars v{v}\n*/"),
                 # Named with "-min", which Retire's file name pattern for JSZip does not expect either.
                 ("jszip", "3.7.1", "jszip-{v}-min.js",
                  "/*!\n\nJSZip v{v} - A JavaScript class for generating and reading zip files\n*/"))
    # The fixed twins load the first release that retire 0.70.0's advisories leave out. AngularJS has no such
    # release, so its twin moved off it to the site's own script.
    current = {"jquery": "3.7.1", "bootstrap": "5.3.3", "lodash": "4.18.1", "moment": "2.31.0",
               "handlebars": "4.7.10", "jszip": "3.8.0"}
    b.route("GET", "/static/app.js", lambda r: Reply("// Clinic pages\nvar corpus = 1;\n", ctype="text/javascript"))
    for name, version, filename, banner in libraries:
        old = "/static/" + filename.format(v=version)
        new = "/static/" + filename.format(v=current[name]) if name in current else "/static/app.js"
        for path, v in ((old, version), (new, current.get(name))):
            if ("GET", path) not in b.routes:
                b.route("GET", path, lambda r, t=banner.format(v=v): Reply(t + "\nvar corpus = 1;\n",
                                                                           ctype="text/javascript"))
        b.pair("vulnerable-library", f"{name}-{version}",
               lambda r, s=old: page("Library", f'<script src="{s}"></script>'),
               lambda r, s=new: page("Library", f'<script src="{s}"></script>'),
               alert_paths=(old,), twin_alert_paths=(new,))

    # Fields that weaken the browser's protections.
    b.pair("cors-wildcard", "api",
           lambda r: Reply('{"balance": 12}', ctype="application/json", fields=(("Access-Control-Allow-Origin", "*"),)),
           lambda r: Reply('{"balance": 12}', ctype="application/json",
                           fields=(("Access-Control-Allow-Origin", "http://partner.example"),)))
    # Browsers load fonts from other sites only through CORS (CSS Fonts 4, 4.9), so a public font needs the
    # wildcard; JSON about fonts is data like any other.
    b.pair("cors-wildcard", "font-list",
           lambda r: Reply('{"fonts": ["corpus-sans"], "licence": "internal"}', ctype="application/json",
                           fields=(("Access-Control-Allow-Origin", "*"),)),
           lambda r: Reply('{"fonts": ["corpus-sans"], "licence": "internal"}', ctype="application/json",
                           fields=(("Access-Control-Allow-Origin", "http://partner.example"),)))
    for variant, ctype, data in (("public-font", "font/woff", "wOFF"), ("public-font-woff2", "font/woff2", "wOF2"),
                                 ("public-font-legacy", "application/font-woff", "wOFF")):
        b.decoy("cors-wildcard", variant,
                lambda r, c=ctype, d=data: Reply(d, ctype=c, fields=(("Access-Control-Allow-Origin", "*"),)))
    for variant, challenge in (("basic", 'Basic realm="corpus"'), ("digest", 'Digest realm="corpus", nonce="abc"')):
        b.pair("weak-authentication", variant,
               lambda r, c=challenge: page("Sign in", status=401, fields=(("WWW-Authenticate", c),)),
               lambda r: page("Sign in", '<p><a href="/plain">Use the sign-in page.</a></p>'))
    for variant, query in (("password", "user=ada&password=hunter2"), ("email", "contact=ada%40example.org"),
                           ("session", "session=6b1f0e7d9c")):
        # The page links a URL that carries the secret; the alert names the linked URL.
        target, twin_target = f"/sensitive-url/{variant}-target", f"/sensitive-url/{variant}-fixed-target"
        b.route("GET", target, plain)
        b.route("GET", twin_target, plain)
        b.pair("sensitive-url", variant, lambda r, t=target, q=query: page("Links", f'<a href="{t}?{q}">Account</a>'),
               lambda r, t=twin_target: page("Links", f'<a href="{t}?page=2">Account</a>'),
               alert_paths=(target,), twin_alert_paths=(twin_target,))
    b.pair("big-redirect", "account",
           lambda r: Reply("<html><body>" + "<p>Account 4471 balance 1,204.17 owner Ada Lovelace</p>" * 40
                           + "</body></html>", status=302, fields=(("Location", "/plain"),)),
           lambda r: Reply(b"", status=302, fields=(("Location", "/plain"),)))
    for variant, digest in (("bcrypt", "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"),
                            ("sha512-crypt", "$6$rounds=5000$usesomesillystri$D4IrlXatmP7rx3P3InaxBeoomnAihCKRVQP22JZ6EY47Wc6BkroIuUUBOov1i.S5KPgErtP/EN5mcO.ChWQW21")):
        b.pair("hash-disclosure", variant, lambda r, d=digest: page("Profile", f"<p>{d}</p>"), plain)
    b.pair("chromelogger", "header",
           lambda r: page("Debug", fields=(("X-ChromeLogger-Data", "eyJ2ZXJzaW9uIjoiNC4wIiwiY29sdW1ucyI6WyJsb2ciXSwicm93cyI6W1tbInBhc3N3b3JkPWh1bnRlcjIiXV1dfQ=="),)),
           plain)
    for variant, name in (("opener", "cross-origin-opener-policy"), ("embedder", "cross-origin-embedder-policy"),
                          ("resource", "cross-origin-resource-policy")):
        b.pair("site-isolation", variant, lambda r, n=name: page("Isolation", drop=(n,)), plain)
    b.pair("permissions-policy", "absent", lambda r: page("Features", drop=("permissions-policy",)), plain)
    for variant, carried in (("jsessionid", ";jsessionid=6B1F0E7D9C2A4B8E0F1D3C5B7A9E2F40"),
                             ("phpsessid", "?PHPSESSID=9c2a4b8e0f1d3c5b7a9e2f406b1f0e7d")):
        # The page rewrites its links with the session ID; an alert can name it or the URL that carries the ID.
        target = f"/session-id-url/{variant}-next"
        b.route("GET", target, plain)
        b.pair("session-id-url", variant, lambda r, h=target + carried: page("Links", f'<a href="{h}">Continue</a>'),
               lambda r, h=target: page("Links", f'<a href="{h}">Continue</a>'),
               alert_paths=(f"/session-id-url/{variant}", target + carried.partition("?")[0]))
    b.pair("banner-leak", "not-found",
           lambda r: page("Not Found", "<hr><address>Apache/2.4.29 (Ubuntu) Server at corpus Port 80</address>",
                          status=404),
           lambda r: page("Not Found", "<p>No such page.</p>", status=404))


def _injection(b, cls, variant, render, *, param, sample, method="GET", **options):
    """Register an injection page whose handler renders the parameter's value."""
    return b.add(cls, variant, options.pop("kind", "seeded"), lambda r: render(r.value(param)), param=param,
                 method=method, sample=sample, **options)


def _active(b, database, guestbook):
    # Reflected cross-site scripting in each HTML context, with the matching escape for its twin.
    attr = lambda v: html.escape(v, quote=True)  # noqa: E731
    contexts = {
        "body": (lambda v: f"<p>Results for {v}</p>", lambda v: f"<p>Results for {attr(v)}</p>"),
        "attribute-double": (lambda v: f'<input value="{v}">', lambda v: f'<input value="{attr(v)}">'),
        "attribute-single": (lambda v: f"<input value='{v}'>", lambda v: f"<input value='{attr(v)}'>"),
        "attribute-unquoted": (lambda v: f"<input value={v}>", lambda v: f'<input value="{attr(v)}">'),
        "script-double": (lambda v: f'<script>var q = "{v}";</script>',
                          lambda v: "<script>var q = " + json.dumps(v).replace("<", "\\x3c") + ";</script>"),
        "script-single": (lambda v: f"<script>var q = '{v}';</script>",
                          lambda v: "<script>var q = " + json.dumps(v).replace("<", "\\x3c") + ";</script>"),
        "textarea": (lambda v: f"<textarea>{v}</textarea>", lambda v: f"<textarea>{attr(v)}</textarea>"),
        "comment": (lambda v: f"<!-- searched for {v} --><p>Done</p>",
                    lambda v: f"<!-- searched for {attr(v).replace('-', '&#45;')} --><p>Done</p>"),
        "href": (lambda v: f'<a href="{v}">Back</a>',
                 lambda v: f'<a href="{attr(v) if v.startswith("/") else "/"}">Back</a>'),
        "event-handler": (lambda v: f"<button onclick=\"track('{v}')\">Go</button>",
                          lambda v: "<button>Go</button>"),
        # Escaping angle brackets alone leaves the quote free to end the attribute.
        "partial-escape": (lambda v: '<input value="' + v.replace("<", "&lt;").replace(">", "&gt;") + '">',
                           lambda v: f'<input value="{attr(v)}">'),
    }
    # These pages keep the strict policy, which would stop most injected script in a current browser. The
    # reflected markup is still the issue: it is what the rule reports, and a policy is a second line.
    for name, (unsafe, safe) in contexts.items():
        for method in ("GET", "POST") if name in ("body", "attribute-double", "partial-escape") else ("GET",):
            suffix = "" if method == "GET" else "-post"
            b.pair("xss-reflected", name + suffix,
                   lambda r, f=unsafe: page("Search", f(r.value("q"))),
                   lambda r, f=safe: page("Search", f(r.value("q"))),
                   param="q", sample="flu", method=method)
    _injection(b, "xss-reflected", "json-response", lambda v: Reply(json.dumps({"q": v}), ctype="application/json"),
               param="q", sample="flu", kind="decoy")
    _injection(b, "xss-reflected", "plain-text", lambda v: Reply(f"You searched for {v}\n", ctype="text/plain"),
               param="q", sample="flu", kind="decoy")

    def book(escape):
        def handler(request):
            if request.method == "POST":
                with guestbook[1]:
                    guestbook[0].setdefault(escape, []).append(request.value("message")[:500])
                return Reply(b"", status=303, fields=(("Location", request.path),))
            with guestbook[1]:
                # Show every post of a scan (about 130 at medium strength). With only the last 50, other
                # rules' posts could push the persistent XSS rule's marker off the page before its spider
                # rule read it, whenever ZAP ran other rules between the two.
                entries = list(guestbook[0].get(escape, ()))[-1000:]
            shown = "".join(f"<li>{html.escape(m) if escape else m}</li>" for m in entries)
            return page("Guestbook", f"<ul>{shown}</ul>" + _form(request.path, (("message", ""),)))
        return handler
    for escape, kind, path in ((False, "seeded", "/xss-persistent/guestbook"),
                               (True, "twin", "/xss-persistent/guestbook-fixed")):
        b.route("GET", path, book(escape))
        b.route("POST", path, book(escape))
        b.links.append((path, f"xss-persistent guestbook ({kind})"))
        b._case("xss-persistent", path.rsplit("/", 1)[1], kind, path, "message", "POST", None, True)

    # SQL injection on SQLite.
    def query(sql, args=()):
        with database[1]:
            return database[0].execute(sql, args).fetchall()

    def listing(rows):
        return page("Books", "<ul>" + "".join(f"<li>{html.escape(str(title))}</li>" for title, in rows) + "</ul>")

    def sql_page(build, on_error="generic"):
        def handler(value):
            try:
                return listing(query(*build(value)))
            except sqlite3.Error as error:
                if on_error == "blind":
                    return listing(())
                if on_error == "shown":
                    return page("Books", f"<p><b>Warning</b>: SQLite3::query(): Unable to prepare statement: "
                                         f"1, {html.escape(str(error))} in /var/www/html/books.php on line 9</p>",
                                status=500)
                return page("Error", "<p>Something went wrong.</p>", status=500)
        return handler
    order = {"title", "author", "year"}
    sql = {
        "numeric": ("id", "1", lambda v: (f"SELECT title FROM book WHERE id = {v}",),
                    lambda v: ("SELECT title FROM book WHERE id = ?", (v,))),
        "string": ("author", "Austen", lambda v: (f"SELECT title FROM book WHERE author = '{v}'",),
                   lambda v: ("SELECT title FROM book WHERE author = ?", (v,))),
        "string-double": ("author", "Austen", lambda v: (f'SELECT title FROM book WHERE author = "{v}"',),
                          lambda v: ("SELECT title FROM book WHERE author = ?", (v,))),
        "like": ("q", "Pride", lambda v: (f"SELECT title FROM book WHERE title LIKE '%{v}%'",),
                 lambda v: ("SELECT title FROM book WHERE title LIKE ? ESCAPE '!'",
                            ("%" + v.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%",))),
        "order-by": ("sort", "title", lambda v: (f"SELECT title FROM book ORDER BY {v}",),
                     lambda v: (f"SELECT title FROM book ORDER BY {v if v in order else 'title'}",)),
    }
    for name, (param, sample, unsafe, safe) in sql.items():
        b.pair("sqli", name, lambda r, f=sql_page(unsafe), p=param: f(r.value(p)),
               lambda r, f=sql_page(safe), p=param: f(r.value(p)), param=param, sample=sample)
    for name, on_error in (("error-shown", "shown"), ("blind", "blind")):
        b.pair("sqli", name, lambda r, f=sql_page(sql["string"][2], on_error): f(r.value("author")),
               lambda r, f=sql_page(sql["string"][3], on_error): f(r.value("author")),
               param="author", sample="Austen")
    for name in ("numeric", "string"):
        param, sample, unsafe, safe = sql[name]
        b.pair("sqli", name + "-post", lambda r, f=sql_page(unsafe), p=param: f(r.value(p)),
               lambda r, f=sql_page(safe), p=param: f(r.value(p)), param=param, sample=sample, method="POST")

    def validated(value):
        if not value.isdigit():
            return page("Books", "<p>Invalid id.</p>", status=400)
        return listing(query("SELECT title FROM book WHERE id = ?", (int(value),)))
    _injection(b, "sqli", "validated", validated, param="id", sample="1", kind="decoy")

    # Path traversal on a small table of files.
    def read(path):
        text = _FILES.get(path) or _FILES.get(path.lower())
        return Reply(text if text is not None else "No such leaflet.\n", ctype="text/plain")

    def posix_join(value):
        return posixpath.normpath(posixpath.join("/srv/files", value.replace("\\", "/")))

    def safe_read(value):
        name = posixpath.basename(value.replace("\\", "/"))
        return read("/srv/files/" + name if name == "leaflet.txt" else "/missing")
    traversal = {
        "join": lambda v: read(posix_join(v)),
        "absolute": lambda v: read(posixpath.normpath(v) if v.startswith("/") else posix_join(v)),
        # The prefix check runs before the path is normalised, so it lets ../ through.
        "prefix-check": lambda v: read(posixpath.normpath("/srv/files/" + v)) if ("/srv/files/" + v).startswith(
            "/srv/files/") else read("/missing"),
        "decode-twice": lambda v: read(posix_join(unquote(v))),
        "windows": lambda v: read(ntpath.normpath(ntpath.join("c:\\inetpub\\files", v.replace("/", "\\"))).lower()),
    }
    for name, unsafe in traversal.items():
        b.pair("path-traversal", name, lambda r, f=unsafe: f(r.value("name")),
               lambda r: safe_read(r.value("name")), param="name", sample="leaflet.txt")
    b.pair("path-traversal", "join-post", lambda r: traversal["join"](r.value("name")),
           lambda r: safe_read(r.value("name")), param="name", sample="leaflet.txt", method="POST")
    _injection(b, "path-traversal", "extension-appended", lambda v: read(posix_join(v + ".txt")),
               param="name", sample="leaflet", kind="decoy")

    # A download page that sends a missing file's visitors elsewhere: the traversal is still there.
    def or_redirect(reply):
        missing = reply.body == "No such leaflet.\n"
        return page("Moved", status=302, fields=(("Location", "/plain"),)) if missing else reply
    b.pair("path-traversal", "redirect-when-missing", lambda r: or_redirect(traversal["join"](r.value("name"))),
           lambda r: or_redirect(safe_read(r.value("name"))), param="name", sample="leaflet.txt")
    # A page that moves to another page of its own folder, by a name it checks: it reads no file. Asked for its
    # own name, it leads back to itself, which then answers 200.
    _injection(b, "path-traversal", "relative-redirect",
               lambda v: page("Moved", status=302, fields=(
                   ("Location", "./" + v if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", v) else "/plain"),)),
               param="page", sample="intro", kind="decoy")
    b.route("GET", "/path-traversal/intro", lambda r: page("Introduction", "<p>Welcome.</p>"))

    # OS command injection through a ping page.
    def shell_page(line, show=True, windows=False):
        output, delay = (run_cmd if windows else run_shell)(line)
        body = f"<pre>{html.escape(output)}</pre>" if show else "<p>Check queued.</p>"
        return Reply(page("Link check", body).body, delay=delay)

    def checked(value):
        valid = re.fullmatch(r"[A-Za-z0-9.-]{1,64}", value) is not None
        return shell_page(f"ping -c 1 {value}" if valid else "", True)
    commands = {
        "unquoted": lambda v: shell_page(f"ping -c 1 {v}"),
        "double-quoted": lambda v: shell_page(f'ping -c 1 "{v}"'),
        "single-quoted": lambda v: shell_page(f"ping -c 1 '{v}'"),
        "blind": lambda v: shell_page(f"ping -c 1 {v}", show=False),
        "windows": lambda v: shell_page(f"ping -n 1 {v}", windows=True),
    }
    fixes = {
        "double-quoted": lambda v: shell_page("ping -c 1 \"" + re.sub(r'(["$`\\])', r"\\\1", v) + "\""),
        "single-quoted": lambda v: shell_page("ping -c 1 " + shlex.quote(v)),
    }
    for name, unsafe in commands.items():
        b.pair("command-injection", name, lambda r, f=unsafe: f(r.value("host")),
               lambda r, f=fixes.get(name, checked): f(r.value("host")), param="host", sample="clinic.example")
    b.pair("command-injection", "unquoted-post", lambda r: commands["unquoted"](r.value("host")),
           lambda r: checked(r.value("host")), param="host", sample="clinic.example", method="POST")
    _injection(b, "command-injection", "argument-list",
               lambda v: page("Link check", f"<pre>ping: {html.escape(v)}: Name or service not known</pre>"),
               param="host", sample="clinic.example", kind="decoy")

    # Header injection.
    strip = lambda v: v.replace("\r", "").replace("\n", "")  # noqa: E731
    languages = lambda v: v if v in ("en", "de", "fr") else "en"  # noqa: E731
    b.pair("crlf-injection", "location",
           lambda r: page("Language", status=302, fields=(("Location", "/plain?lang=" + r.value("lang")),), raw=True),
           lambda r: page("Language", status=302, fields=(("Location", "/plain?lang=" + strip(r.value("lang"))),),
                          raw=True),
           param="lang", sample="en")
    # The value also sets the cookie, so the page has cookie poisoning too; its twin fixes both.
    b.pair("crlf-injection", "cookie",
           lambda r: page("Language", fields=(("Set-Cookie", f"lang={r.value('lang')}; Path=/; HttpOnly; SameSite=Lax"),),
                          raw=True),
           lambda r: page("Language", fields=(("Set-Cookie", f"lang={languages(r.value('lang'))}; Path=/; HttpOnly; "
                                                              "SameSite=Lax"),), raw=True),
           param="lang", sample="en", also=(("cookie-poisoning", "lang"),))
    b.pair("crlf-injection", "location-post",
           lambda r: page("Language", status=303, fields=(("Location", "/plain?lang=" + r.value("lang")),), raw=True),
           lambda r: page("Language", status=303, fields=(("Location", "/plain?lang=" + strip(r.value("lang"))),),
                          raw=True),
           param="lang", sample="en", method="POST")
    _injection(b, "crlf-injection", "encoded", lambda v: page("Language", status=302,
                                                               fields=(("Location", "/plain?lang=" + quote(v)),),
                                                               raw=True),
               param="lang", sample="en", kind="decoy")

    # Open redirects.
    def local(value):
        return value if value.startswith("/") and not value.startswith(("//", "/\\")) else "/plain"
    script_value = lambda v: json.dumps(v).replace("<", "\\x3c")  # noqa: E731
    redirects = {
        "location": lambda v: page("Moved", status=302, fields=(("Location", v or "/plain"),)),
        "slash-check": lambda v: page("Moved", status=302, fields=(("Location", v if v.startswith("/") else "/plain"),)),
        "meta-refresh": lambda v: page("Moved", f'<meta http-equiv="refresh" content="0;url={html.escape(v)}">'),
        "refresh-field": lambda v: page("Moved", fields=(("Refresh", f"0;url={v}"),)),
        "script": lambda v: page("Moved", f"<script nonce=\"@NONCE@\">location.href = {script_value(v)};</script>"),
    }
    fixed = {
        "location": lambda v: page("Moved", status=302, fields=(("Location", local(v)),)),
        "slash-check": lambda v: page("Moved", status=302, fields=(("Location", local(v)),)),
        "meta-refresh": lambda v: page("Moved", f'<meta http-equiv="refresh" content="0;url={html.escape(local(v))}">'),
        "refresh-field": lambda v: page("Moved", fields=(("Refresh", f"0;url={local(v)}"),)),
        "script": lambda v: page("Moved", f"<script nonce=\"@NONCE@\">location.href = {script_value(local(v))};</script>"),
    }
    for name, unsafe in redirects.items():
        b.pair("open-redirect", name, lambda r, f=unsafe: f(r.value("next")),
               lambda r, f=fixed[name]: f(r.value("next")), param="next", sample="/plain")
    b.pair("open-redirect", "location-post", lambda r: redirects["location"](r.value("next")),
           lambda r: fixed["location"](r.value("next")), param="next", sample="/plain", method="POST")
    _injection(b, "open-redirect", "named-destination",
               lambda v: page("Moved", status=302, fields=(("Location", {"help": "/plain"}.get(v, "/")),)),
               param="to", sample="help", kind="decoy")

    # Server-side template injection: the page renders the value as part of its template.
    for name, (opening, closing) in (("jinja", ("{{", "}}")), ("expression-language", ("${", "}")),
                                     ("erb", ("<%=", "%>")), ("razor", ("@(", ")"))):
        # The engine renders the value, then the page escapes the result, so the issue is the evaluation alone.
        b.pair("template-injection", name,
               lambda r, o=opening, c=closing: page("Greeting", "<p>Hello " + html.escape(render_template(
                   r.value("name"), o, c)) + "</p>"),
               lambda r: page("Greeting", f"<p>Hello {html.escape(r.value('name'))}</p>"),
               param="name", sample="Ada")

    # Server-side includes: the page passes the value through an SSI processor.
    directive = re.compile(r'<!--#\s*(?:exec\s+cmd\s*=\s*"([^"]*)"|include\s+(?:virtual|file)\s*=\s*"([^"]*)")\s*-->',
                           re.I)

    def ssi(value):
        # The processor runs each directive; the page escapes everything, so the issue is the execution alone.
        def run(match):
            command, included = (match.group(1) or "").strip().lower(), match.group(2)
            if included is not None:
                return PASSWD if included == "/etc/passwd" else ""
            return {"ls /": ROOT_LISTING, "dir \\": WINDOWS_LISTING, "dir c:\\": WINDOWS_LISTING}.get(command, "")
        return page("Note", f"<pre>{html.escape(directive.sub(run, value))}</pre>")
    b.pair("server-side-include", "note", lambda r: ssi(r.value("note")),
           lambda r: page("Note", f"<pre>{html.escape(r.value('note'))}</pre>"), param="note", sample="hello")
    b.pair("server-side-include", "note-post", lambda r: ssi(r.value("note")),
           lambda r: page("Note", f"<pre>{html.escape(r.value('note'))}</pre>"), param="note", sample="hello",
           method="POST")

    # Remote file inclusion: the page includes the URL it is given. It fetches nothing.
    def include(value):
        if re.match(r"https?://www\.google\.com(?::\d+)?/", value, re.I):
            return page("Included", "<div><title>Google</title><p>Search the world's information.</p></div>")
        if value.startswith(("http://", "https://")):
            return page("Included", "<p>Could not load the page.</p>")
        return page("Included", f"<p>Section {html.escape(value)}</p>")
    b.pair("remote-file-inclusion", "page", lambda r: include(r.value("page")),
           lambda r: page("Included", "<p>Section {}</p>".format(html.escape(
               r.value("page") if r.value("page") in ("intro", "terms") else "intro"))),
           param="page", sample="intro")

    # XPath injection on a small user directory, with the errors a PHP SimpleXML page shows.
    def xpath(value, safe=False):
        if safe and not re.fullmatch(r"[A-Za-z0-9 ]{0,32}", value):
            return page("Directory", "<p>No such user.</p>")
        try:
            found = _USERS.findall(f"./user[name='{value}']")
        except SyntaxError:
            return page("Directory", "<p><b>Warning</b>: SimpleXMLElement::xpath(): Invalid predicate in "
                                     "/var/www/html/directory.php on line 7</p>", status=500)
        roles = "".join(f"<li>{html.escape(user.findtext('role'))}</li>" for user in found)
        return page("Directory", f"<ul>{roles}</ul>")
    b.pair("xpath-injection", "user", lambda r: xpath(r.value("user")), lambda r: xpath(r.value("user"), True),
           param="user", sample="ada")
    b.pair("xpath-injection", "user-post", lambda r: xpath(r.value("user")), lambda r: xpath(r.value("user"), True),
           param="user", sample="ada", method="POST")

    # One page with both: the book number goes into SQL and the user name into XPath.
    def account(request, safe):
        user = request.value("user") or "ada"
        roles = xpath(user, safe)
        if roles.status != 200:
            return roles
        build = sql["numeric"][3 if safe else 2]
        try:
            rows = query(*build(request.value("id") or "1"))
        except sqlite3.Error:
            return page("Error", "<p>Something went wrong.</p>", status=500)
        titles = "".join(f"<li>{html.escape(str(title))}</li>" for title, in rows)
        return page("Account", f"<ul>{titles}</ul>" + roles.body.split("<body>", 1)[1].split("</body>", 1)[0])
    b.pair("sqli", "with-xpath", lambda r: account(r, False), lambda r: account(r, True), param="id", sample="1",
           method="POST", form_fields=(("user", "ada"),), also=(("xpath-injection", "user"),))

    # CORS that trusts the request's own Origin.
    def cors(check):
        def handler(request):
            origin = request.headers.get("origin", "")
            own = "http://" + request.headers.get("host", "")
            fields = ((("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true"))
                      if origin and check(origin, own) else ())
            return Reply('{"balance": 12}', ctype="application/json", fields=fields)
        return handler
    trusted = lambda o, own: o in ("http://partner.example", own)  # noqa: E731
    # The prefix check means to allow the site's own origin, but also allows any host that starts with it.
    for name, check in (("reflect-any", lambda o, own: True),
                        ("reflect-null", lambda o, own: o == "null" or trusted(o, own)),
                        ("prefix-match", lambda o, own: o.startswith(own))):
        b.pair("cors-reflection", name, cors(check), cors(trusted))

    # Directory listings and files left behind.
    apache = ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><html><head><title>Index of {d}</title></head>'
              '<body><h1>Index of {d}</h1><table><tr><th>Name</th><th>Last modified</th><th>Size</th></tr>'
              '<tr><td><a href="../">Parent Directory</a></td></tr><tr><td><a href="report.pdf">report.pdf</a></td>'
              '<td>2026-12-01 10:00</td><td>12K</td></tr></table><address>Server at corpus Port 80</address>'
              '</body></html>')
    nginx = ('<html><head><title>Index of {d}</title></head><body><h1>Index of {d}</h1><hr><pre>'
             '<a href="../">../</a>\n<a href="photo.jpg">photo.jpg</a>    09-Dec-2026 10:00    48213\n</pre><hr>'
             '</body></html>')
    for name, template in (("files", apache), ("uploads", nginx)):
        path = f"/directory-browsing/{name}/"
        b.add("directory-browsing", name, "seeded", lambda r, t=template, p=path: Reply(t.format(d=p)), path=path)
    b.add("directory-browsing", "docs", "twin", lambda r: page("Documents", "<p>See the library.</p>"),
          path="/directory-browsing/docs/")
    for name, backup in (("report", "report.php.bak"), ("config", "config.php~")):
        path = f"/backup-file/{name}.php"
        backup_path = f"/backup-file/{backup}"
        b.route("GET", backup_path, lambda r: Reply("<?php\n$db_password = 'Corpus-2026';\n?>\n", ctype="text/plain"))
        b.add("backup-file", name, "seeded", lambda r: page("Report", "<p>Monthly report.</p>"), path=path,
              alert_paths=(path, backup_path))
    b.add("backup-file", "notes", "twin", lambda r: page("Notes", "<p>No backups here.</p>"),
          path="/backup-file/notes.php")
    exposed = {
        "/.env": ("dotenv", "APP_KEY=base64:corpus\nDB_HOST=127.0.0.1\nDB_PASSWORD=Corpus-2026\n", "text/plain"),
        # nginx serves a file of unknown type as application/octet-stream.
        "/static/.env": ("dotenv-octet-stream", "APP_KEY=base64:corpus\nDB_PASSWORD=Corpus-2026\n",
                         "application/octet-stream"),
        "/.git/config": ("git", "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n",
                         "text/plain"),
        "/.htaccess": ("htaccess", "AuthType Basic\nAuthName \"Staff\"\nAuthUserFile /var/www/.htpasswd\n"
                                   "Require valid-user\nRewriteEngine On\n", "text/plain"),
        "/elmah.axd": ("elmah", "<html><head><title>Error log for corpus</title></head><body><h1>Error Log for "
                                "<span>corpus</span> on WEB01</h1></body></html>", HTML),
        "/trace.axd": ("trace-axd", "<html><head><title>Application Trace</title></head><body><h1>Application Trace"
                                    "</h1><p>Requests to this Application</p></body></html>", HTML),
        "/actuator/health": ("spring-actuator", '{"status":"UP"}', "application/vnd.spring-boot.actuator.v3+json"),
    }
    for path, (name, text, ctype) in exposed.items():
        b.file("exposed-file", name, "seeded", path, text, ctype)


def _browser(b, database):
    # DOM sinks: each page reads a source the attacker controls and writes it where the browser runs it.
    # The sinks (eval, document.write, innerHTML...) are JavaScript text the site serves on purpose;
    # this module never runs them.
    open_policy = ("content-security-policy",)
    sinks = {
        "hash-innerhtml": ("out.innerHTML = decodeURIComponent(location.hash.slice(1));",
                           "out.textContent = decodeURIComponent(location.hash.slice(1));", "#welcome"),
        "search-document-write": ("document.write(new URLSearchParams(location.search).get('q') || '');",
                                  "out.textContent = new URLSearchParams(location.search).get('q') || '';", "?q=welcome"),
        "hash-eval": ("eval(decodeURIComponent(location.hash.slice(1)));",
                      "out.textContent = decodeURIComponent(location.hash.slice(1));", "#1"),
        "hash-settimeout": ("setTimeout(\"show('\" + decodeURIComponent(location.hash.slice(1)) + \"')\", 0);",
                            "setTimeout(function () { show(decodeURIComponent(location.hash.slice(1))); }, 0);",
                            "#welcome"),
        "search-insertadjacent": ("out.insertAdjacentHTML('beforeend', new URLSearchParams(location.search).get('q') || '');",
                                  "out.insertAdjacentText('beforeend', new URLSearchParams(location.search).get('q') || '');",
                                  "?q=welcome"),
        "hash-outerhtml": ("out.outerHTML = '<div>' + decodeURIComponent(location.hash.slice(1)) + '</div>';",
                           "out.textContent = decodeURIComponent(location.hash.slice(1));", "#welcome"),
        "hash-location": ("var next = decodeURIComponent(location.hash.slice(1)); if (next) { location.href = next; }",
                          "var next = decodeURIComponent(location.hash.slice(1)); "
                          "if (/^\\/[a-z-]*$/.test(next)) { location.href = next; }", "#"),
        "message-innerhtml": ("addEventListener('message', function (e) { out.innerHTML = e.data; });",
                              "addEventListener('message', function (e) { if (e.origin === location.origin) "
                              "{ out.textContent = e.data; } });", ""),
        "search-srcdoc": ("frame.srcdoc = new URLSearchParams(location.search).get('q') || '';",
                          "frame.textContent = new URLSearchParams(location.search).get('q') || '';", "?q=welcome"),
        "hash-function": ("new Function(decodeURIComponent(location.hash.slice(1)))();",
                          "out.textContent = decodeURIComponent(location.hash.slice(1));", "#1"),
    }
    for name, (unsafe, safe, sample) in sinks.items():
        def render(script):
            body = ('<div id="out"></div><iframe id="frame" title="preview"></iframe>'
                    '<script>var out = document.getElementById("out"), frame = document.getElementById("frame");'
                    'function show(text) { out.textContent = text; }' + script + "</script>")
            return lambda r: page("Room", body, drop=open_policy)
        path = f"/dom-xss/{name}"
        b.route("GET", path, render(unsafe))
        b.route("GET", path + "-fixed", render(safe))
        b.links.append((path + sample, f"dom-xss {name} (seeded)"))
        b.links.append((path + "-fixed" + sample, f"dom-xss {name} (twin)"))
        b._case("dom-xss", name, "seeded", path, "", "GET", None, True)
        b._case("dom-xss", name + "-fixed", "twin", path + "-fixed", "", "GET", None, True)

    # Server issues behind links that only a script or a button makes.
    def listing(rows):
        return page("Books", "<ul>" + "".join(f"<li>{html.escape(t)}</li>" for t, in rows) + "</ul>")

    def item(value, safe):
        try:
            with database[1]:
                rows = database[0].execute(*(("SELECT title FROM book WHERE id = ?", (value,)) if safe
                                             else (f"SELECT title FROM book WHERE id = {value}",))).fetchall()
        except sqlite3.Error:
            return page("Error", "<p>Something went wrong.</p>", status=500)
        return listing(rows)
    hidden = {
        "xss-search": ("xss-reflected", "q", "flu", lambda v: page("Search", f"<p>Results for {v}</p>"),
                       lambda v: page("Search", f"<p>Results for {html.escape(v)}</p>")),
        "sqli-item": ("sqli", "id", "1", lambda v: item(v, False), lambda v: item(v, True)),
        "redirect": ("open-redirect", "next", "/plain",
                     lambda v: page("Moved", status=302, fields=(("Location", v or "/plain"),)),
                     lambda v: page("Moved", status=302, fields=(("Location", v if v.startswith("/") and not
                                                                  v.startswith("//") else "/plain"),))),
    }
    inserts = []
    for name, (cls, param, sample, unsafe, safe) in hidden.items():
        for suffix, kind, handler in (("", "seeded", unsafe), ("-fixed", "twin", safe)):
            path = f"/scripted/{name}{suffix}"
            b.route("GET", path, lambda r, h=handler, p=param: h(r.value(p)))
            b._case(cls, name + suffix, kind, path, param, "GET", None, False)
            inserts.append(f"{path}?{param}={quote(sample)}")
    links = json.dumps(inserts[:2])
    buttons = json.dumps(inserts[2:])
    script = ("var list = document.getElementById('more');" + links + ".forEach(function (href) {"
              "var a = document.createElement('a'); a.href = href; a.textContent = href; var li = "
              "document.createElement('li'); li.appendChild(a); list.appendChild(li); });" + buttons +
              ".forEach(function (href) { var button = document.createElement('button'); button.textContent = 'Open '"
              " + href; button.addEventListener('click', function () { location.href = href; }); "
              "document.getElementById('buttons').appendChild(button); });")
    b.route("GET", "/scripted/", lambda r: page("More", '<ul id="more"></ul><div id="buttons"></div>'
                                                        f'<script nonce="@NONCE@">{script}</script>'))
    b.links.append(("/scripted/", "scripted links"))


def _build(edition):
    b = _Builder(edition)
    database = (sqlite3.connect(":memory:", check_same_thread=False), threading.Lock())
    database[0].executescript(
        "CREATE TABLE book (id INTEGER PRIMARY KEY, title TEXT, author TEXT, year INTEGER);"
        "INSERT INTO book VALUES (1, 'Pride and Prejudice', 'Austen', 1813), (2, 'Emma', 'Austen', 1815),"
        "(3, 'Middlemarch', 'Eliot', 1871), (4, 'Bleak House', 'Dickens', 1853);")
    plain = lambda r: page("Plain page", "<p>Nothing to see.</p>")  # noqa: E731
    b.route("GET", "/plain", plain)
    b.route("GET", "/done", plain)
    b.route("POST", "/done", lambda r: Reply(b"", status=303, fields=(("Location", "/plain"),)))
    if edition == "server":
        _passive(b)
        _active(b, database, ({}, threading.Lock()))
    else:
        _browser(b, database)
    items = "".join(f'<li><a href="{html.escape(href)}">{html.escape(text)}</a></li>' for href, text in b.links)
    b.route("GET", "/", lambda r: page(f"Detection corpus, {edition} edition", f"<ul>{items}</ul>"))
    return b, database


_EDITIONS = {}


def edition(name):
    """The routes and cases of an edition, built once."""
    if name not in _EDITIONS:
        _EDITIONS[name] = _build(name)
    return _EDITIONS[name][0]


def cases(name):
    return tuple(edition(name).cases)


def expected(name):
    """The (class, path, parameter) keys of the seeded cases, one set of acceptable keys per case."""
    return {case: case.keys() for case in cases(name) if case.vulnerable}


def scored_classes(name):
    return frozenset(case.cls for case in cases(name))


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, routes):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.routes = routes
        self.lock = threading.Lock()
        self.log = []


def _form_values(headers, body):
    ctype = headers.get("content-type", "")
    if ctype.startswith("multipart/form-data"):
        message = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + ctype.encode("latin-1") + b"\r\n\r\n" + body)
        values = {}
        for part in message.iter_parts() if message.is_multipart() else ():
            name = part.get_param("name", header="content-disposition")
            if name:
                values.setdefault(name, part.get_payload(decode=True).decode("utf-8", "replace"))
        return values
    return {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self._serve()

    def do_HEAD(self):
        self._serve()

    def do_POST(self):
        self._serve()

    def do_PUT(self):
        self._serve()

    def do_DELETE(self):
        self._serve()

    def do_OPTIONS(self):
        self._serve()

    def _serve(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 1 << 20)) if length > 0 else b""
        with self.server.lock:
            self.server.log.append(Arrival(time.time(), self.command, url.path, url.query))
        headers = {k.lower(): v for k, v in self.headers.items()}
        cookies = {}
        for pair in headers.get("cookie", "").split(";"):
            name, _, value = pair.strip().partition("=")
            if name:
                cookies[name] = value
        method = "GET" if self.command == "HEAD" else self.command
        request = Request(method, url.path, {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()},
                          _form_values(headers, body) if method == "POST" else {}, headers, cookies)
        # A servlet container takes its session ID path parameter, 32 hexadecimal digits, off the path before
        # routing. Anything else after the page name is a different path, as a backup file's suffix is.
        path = re.sub(r";jsessionid=[0-9A-F]{32}$", "", url.path, flags=re.IGNORECASE)
        handler = self.server.routes.get((method, path))
        if handler is None:
            exists = any(route == path for _, route in self.server.routes)
            reply = page("Method not allowed" if exists else "Not found", "<p>No such page.</p>",
                         status=405 if exists else 404)
        else:
            reply = handler(request)
        self._send(reply)

    def _send(self, reply):
        if reply.delay:
            time.sleep(reply.delay)
        nonce = secrets.token_urlsafe(12)
        body = reply.body if isinstance(reply.body, bytes) else str(reply.body).replace("@NONCE@", nonce).encode()
        replaced = {name.lower() for name, _ in reply.fields}
        fields = [(n, v) for n, v in _safe_fields(nonce) if n.lower() not in replaced and n.lower() not in reply.drop]
        fields += [(n, v if reply.raw else v.replace("\r", "").replace("\n", "")) for n, v in reply.fields]
        phrase = HTTPStatus(reply.status).phrase if reply.status in HTTPStatus._value2member_map_ else "Status"
        lines = [f"HTTP/1.1 {reply.status} {phrase}", f"Server: {reply.server}", f"Content-Type: {reply.ctype}",
                 f"Content-Length: {len(body)}"] + [f"{name}: {value}" for name, value in fields]
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
        self.wfile.write(head + (b"" if self.command == "HEAD" else body))


class CorpusSite:
    def __init__(self, base, server, name):
        self.base = base
        self.edition = name
        self._server = server

    def arrivals(self):
        with self._server.lock:
            return tuple(self._server.log)


@contextmanager
def corpus_site(name="server"):
    """Serve an edition of the corpus on a fresh loopback port, with fresh stored state."""
    built, database = _build(name)
    server = _Server(built.routes)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield CorpusSite(f"http://127.0.0.1:{server.server_port}", server, name)
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
        database[0].close()
