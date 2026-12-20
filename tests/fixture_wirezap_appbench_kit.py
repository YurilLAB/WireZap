"""Shared pieces of the application benchmark (``fixture_wirezap_appbench``).

Requests and replies, the page layout, the simulated back ends the cases run on, and the HTTP client the
oracles use. Nothing here touches the host: the shells parse a command line and run nothing, the file reads
come from a small table, and the only fetches are to loopback addresses.
"""

from dataclasses import dataclass, field
import html
from http.client import HTTPConnection, HTTPException
import ipaddress
import json
import re
import secrets
import socket
import time
from urllib.parse import urlencode, urlsplit

from fixture_wirezap_detection_corpus import PASSWD, SYSTEM_INI, WIN_INI, render_template, run_cmd, run_shell

__all__ = ["HTML", "JSON", "PASSWD", "SYSTEM_INI", "WIN_INI", "render_template", "run_cmd", "run_shell"]

HTML = "text/html; charset=utf-8"
JSON = "application/json"
SERVER = "acme"
BRAND = "Acme Workspace"


@dataclass
class Reply:
    """A response. Safe security fields are added unless named in ``drop``; one named in ``fields`` replaces
    the safe one. ``@NONCE@`` in the body becomes the response's script nonce. Field values lose CR and LF
    unless ``raw`` is set."""
    body: object = b""
    status: int = 200
    ctype: str = HTML
    fields: tuple = ()
    drop: tuple = ()
    server: str = SERVER
    delay: float = 0.0
    raw: bool = False


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    query: dict
    form: dict
    files: dict
    json: object
    body: bytes
    headers: dict
    cookies: dict
    user: object
    client: str = "127.0.0.1"

    def arg(self, name, location, default=""):
        """The value of a parameter where the case reads it."""
        if location == "query":
            value = self.query.get(name, default)
        elif location in ("form", "multipart"):
            value = self.form.get(name, default)
        elif location in ("json", "graphql"):
            value = self.json.get(name, default) if isinstance(self.json, dict) else default
        elif location == "cookie":
            value = self.cookies.get(name, default)
        elif location == "header":
            value = self.headers.get(name.lower(), default)
        else:
            value = default
        return value


def csp(nonce, frame="'self'"):
    return (f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self'; img-src 'self' data:; "
            f"connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors {frame}")


def safe_fields(nonce):
    """What a hardened deployment sends on every response."""
    return [("Content-Security-Policy", csp(nonce)), ("X-Frame-Options", "SAMEORIGIN"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Permissions-Policy", "camera=(), geolocation=(), microphone=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"), ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Cache-Control", "no-store")]


NAV = (("/explore/", "Explore"), ("/tools/", "Tools"), ("/console/", "Console"), ("/docs/", "Docs"),
       ("/blog/", "Blog"), ("/pricing", "Pricing"))


def layout(title, body, *, user=None, head="", script=""):
    account = (f'<a href="/app/">Dashboard</a><span class="who">Signed in as {html.escape(user)}</span>'
               '<a href="/signout">Sign out</a>' if user else '<a href="/signin">Sign in</a>')
    nav = "".join(f'<a href="{href}">{text}</a>' for href, text in NAV)
    tail = f'<script nonce="@NONCE@">{script}</script>' if script else ""
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{html.escape(title)} · {BRAND}</title><link rel="stylesheet" href="/static/css/site.css">{head}'
            f'</head><body><header><a class="brand" href="/">{BRAND}</a><nav>{nav}{account}</nav></header>'
            f'<main><h1>{html.escape(title)}</h1>{body}</main><footer>© 2026 Acme Inc. · '
            f'<a href="/legal/privacy">Privacy</a> · <a href="/status">Status</a></footer>{tail}</body></html>')


def page(title, body="", *, user=None, head="", script="", **reply):
    return Reply(layout(title, body, user=user, head=head, script=script), **reply)


def json_reply(value, status=200, ctype=JSON, **reply):
    return Reply(json.dumps(value), status=status, ctype=ctype, **reply)


def form_html(action, fields, *, method="post", enctype="", files=(), label="Save", token=True):
    """A form with a text input per field and a file input per name in ``files``."""
    inputs = "".join(f'<label>{html.escape(name)} <input name="{html.escape(name)}" value="{html.escape(value)}">'
                     f'</label>' for name, value in fields)
    inputs += "".join(f'<label>{html.escape(name)} <input type="file" name="{html.escape(name)}"></label>'
                      for name in files)
    hidden = '<input type="hidden" name="csrf_token" value="@CSRF@">' if token and method == "post" else ""
    encoding = f' enctype="{enctype}"' if enctype else ""
    return (f'<form method="{method}" action="{html.escape(action)}"{encoding}>{hidden}{inputs}'
            f'<button type="submit">{html.escape(label)}</button></form>')


def rows_html(rows, columns):
    """An HTML table of database rows, one ``data-row`` attribute per row for the oracles to count."""
    head = "".join(f"<th>{html.escape(c)}</th>" for c in columns)
    body = "".join("<tr data-row>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in row) + "</tr>"
                   for row in rows)
    return f'<table class="grid"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def count_rows(text):
    """How many rows a listing shows: HTML ``data-row`` rows or JSON objects with an ``id``."""
    return text.count("<tr data-row>") + len(re.findall(r'"id":\s*\d', text))


# ---- Simulated back ends ------------------------------------------------------------------------------

FILES = {
    "/etc/passwd": PASSWD,
    "/etc/hostname": "app-7f9c\n",
    "/srv/acme/files/welcome.txt": "Welcome to the shared drive.\n",
    "/srv/acme/files/q3-report.txt": "Q3 revenue grew 12%.\n",
    "/srv/acme/files/handbook.txt": "Be kind. Ship often.\n",
    "c:\\windows\\win.ini": WIN_INI,
    "c:\\windows\\system.ini": SYSTEM_INI,
    "c:\\inetpub\\acme\\files\\welcome.txt": "Welcome to the shared drive.\n",
    "c:\\inetpub\\acme\\files\\q3-report.txt": "Q3 revenue grew 12%.\n",
}
FILE_ROOT = "/srv/acme/files"
WINDOWS_ROOT = "c:\\inetpub\\acme\\files"


def read_file(path):
    """The content of a file in the table, or None."""
    return FILES.get(path) if not path.lower().startswith("c:") else FILES.get(path.lower().replace("/", "\\"))


class XPathError(ValueError):
    pass


_XPATH_TOKEN = re.compile(r"\s*(?:(?P<str>'[^']*'|\"[^\"]*\")|(?P<num>\d+(?:\.\d+)?)|(?P<op>!=|=|\(|\)|,)|"
                          r"(?P<word>[A-Za-z_][A-Za-z0-9_\-]*(?:\(\))?))")


def _xpath_tokens(text):
    tokens, index = [], 0
    while index < len(text):
        if text[index:].strip() == "":
            break
        match = _XPATH_TOKEN.match(text, index)
        if not match or match.end() == index:
            raise XPathError(f"Invalid expression at {index}")
        kind = match.lastgroup
        tokens.append((kind, match.group(kind)))
        index = match.end()
    return tokens


def xpath_select(records, predicate):
    """The records (dicts of child element texts) that an XPath predicate selects.

    Enough XPath 1.0 for the cases: ``and``, ``or``, ``not()``, ``=``, ``!=``, ``contains()``,
    ``starts-with()``, ``true()``, ``false()``, string and number literals and child element names.
    """
    tokens = _xpath_tokens(predicate)

    def parse(position):
        node, position = parse_and(position)
        while position < len(tokens) and tokens[position] == ("word", "or"):
            right, position = parse_and(position + 1)
            node = ("or", node, right)
        return node, position

    def parse_and(position):
        node, position = parse_compare(position)
        while position < len(tokens) and tokens[position] == ("word", "and"):
            right, position = parse_compare(position + 1)
            node = ("and", node, right)
        return node, position

    def parse_compare(position):
        node, position = parse_operand(position)
        if position < len(tokens) and tokens[position] in (("op", "="), ("op", "!=")):
            operator = tokens[position][1]
            right, position = parse_operand(position + 1)
            node = (operator, node, right)
        return node, position

    def parse_operand(position):
        if position >= len(tokens):
            raise XPathError("Unexpected end of expression")
        kind, text = tokens[position]
        if kind == "str":
            return ("lit", text[1:-1]), position + 1
        if kind == "num":
            return ("lit", text), position + 1
        if (kind, text) == ("op", "("):
            node, position = parse(position + 1)
            return node, expect(position, ")")
        if kind == "word" and text in ("true()", "false()"):
            return ("bool", text == "true()"), position + 1
        if kind == "word" and text == "concat":
            position = expect(position + 1, "(")
            parts = []
            while True:
                part, position = parse(position)
                parts.append(part)
                if position < len(tokens) and tokens[position] == ("op", ","):
                    position += 1
                    continue
                return ("concat", parts), expect(position, ")")
        if kind == "word" and text in ("contains", "starts-with", "not"):
            position = expect(position + 1, "(")
            first, position = parse(position)
            if text == "not":
                return ("not", first), expect(position, ")")
            position = expect(position, ",")
            second, position = parse(position)
            return (text, first, second), expect(position, ")")
        if kind == "word" and not text.endswith("()") and text not in ("and", "or"):
            return ("child", text), position + 1
        raise XPathError(f"Unexpected token {text!r}")

    def expect(position, operator):
        if position >= len(tokens) or tokens[position] != ("op", operator):
            raise XPathError(f"Expected {operator!r}")
        return position + 1

    tree, end = parse(0)
    if end != len(tokens):
        raise XPathError("Extra tokens after expression")

    def value(node, record):
        kind = node[0]
        if kind == "lit":
            return node[1]
        if kind == "child":
            return record.get(node[1], "")
        if kind == "concat":
            return "".join(str(value(part, record)) for part in node[1])
        return truth(node, record)

    def truth(node, record):
        kind = node[0]
        if kind == "or":
            return truth(node[1], record) or truth(node[2], record)
        if kind == "and":
            return truth(node[1], record) and truth(node[2], record)
        if kind in ("=", "!="):
            equal = str(value(node[1], record)) == str(value(node[2], record))
            return equal if kind == "=" else not equal
        if kind == "not":
            return not truth(node[1], record)
        if kind == "contains":
            return str(value(node[2], record)) in str(value(node[1], record))
        if kind == "starts-with":
            return str(value(node[1], record)).startswith(str(value(node[2], record)))
        if kind == "bool":
            return node[1]
        if kind == "lit":
            return node[1] != ""
        if kind == "child":
            return node[1] in record
        if kind == "concat":
            return value(node, record) != ""
        raise XPathError("bad node")
    return [record for record in records if truth(tree, record)]


def xpath_literal(text):
    """An XPath string literal for any text, built with concat() when it holds both quote kinds."""
    if "'" not in text:
        return f"'{text}'"
    if '"' not in text:
        return f'"{text}"'
    return "concat(" + ", \"'\", ".join(f"'{part}'" for part in text.split("'")) + ")"


class LdapError(ValueError):
    pass


def ldap_match(entries, text):
    """The entries (dicts) that an LDAP search filter (RFC 4515) matches; a filter with trailing text fails."""
    def parse(position):
        if position >= len(text) or text[position] != "(":
            raise LdapError("Bad search filter")
        position += 1
        if position < len(text) and text[position] in "&|!":
            operator, position, parts = text[position], position + 1, []
            while position < len(text) and text[position] == "(":
                part, position = parse(position)
                parts.append(part)
            if position >= len(text) or text[position] != ")" or not parts or (operator == "!" and len(parts) != 1):
                raise LdapError("Bad search filter")
            return (operator, parts), position + 1
        end = text.find(")", position)
        if end < 0:
            raise LdapError("Bad search filter")
        attribute, equals, pattern = text[position:end].partition("=")
        if not equals or not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", attribute):
            raise LdapError("Bad search filter")
        return ("=", attribute, pattern), end + 1

    tree, end = parse(0)
    if end != len(text):
        raise LdapError("Bad search filter")

    def unescape(value):
        return re.sub(r"\\([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), value)

    def matches(node, entry):
        if node[0] == "&":
            return all(matches(part, entry) for part in node[1])
        if node[0] == "|":
            return any(matches(part, entry) for part in node[1])
        if node[0] == "!":
            return not matches(node[1][0], entry)
        _, attribute, pattern = node
        actual = entry.get(attribute)
        if actual is None:
            return False
        if pattern == "*":
            return True
        regex = ".*".join(re.escape(unescape(piece)) for piece in pattern.split("*"))
        return re.fullmatch(regex, actual, re.IGNORECASE) is not None
    return [entry for entry in entries if matches(tree, entry)]


def ldap_escape(value):
    return "".join(f"\\{ord(c):02x}" if c in "*()\\\0" else c for c in value)


class WhereError(ValueError):
    pass


_JS_TOKEN = re.compile(r"\s*(?:(?P<str>'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")|(?P<num>\d+(?:\.\d+)?)|"
                       r"(?P<op>===|!==|==|!=|&&|\|\||\(|\)|;|>=|<=|>|<)|(?P<word>[A-Za-z_$][\w$]*(?:\.[\w$]+)*))")


def where_matches(document, expression):
    """Evaluate a MongoDB ``$where`` expression against a document, as far as the cases need.

    Supports ``this.field``, string and number literals, ``==``, ``===``, ``!=``, comparisons, ``&&``,
    ``||``, ``true``, ``false``, ``sleep(n)`` (which waits, then is true) and a trailing ``;``. Returns
    (matches, seconds slept).
    """
    tokens, index = [], 0
    while index < len(expression):
        if expression[index:].strip() == "":
            break
        match = _JS_TOKEN.match(expression, index)
        if not match or match.end() == index:
            raise WhereError(f"SyntaxError: Unexpected character at {index}")
        tokens.append((match.lastgroup, match.group(match.lastgroup)))
        index = match.end()
    while tokens and tokens[-1] == ("op", ";"):
        tokens.pop()
    slept = [0.0]

    def parse_or(position):
        value, position = parse_and(position)
        while position < len(tokens) and tokens[position] == ("op", "||"):
            right, position = parse_and(position + 1)
            value = bool(value) or bool(right)
        return value, position

    def parse_and(position):
        value, position = parse_compare(position)
        while position < len(tokens) and tokens[position] == ("op", "&&"):
            right, position = parse_compare(position + 1)
            value = bool(value) and bool(right)
        return value, position

    def parse_compare(position):
        value, position = parse_atom(position)
        if position < len(tokens) and tokens[position][0] == "op" and tokens[position][1] in (
                "==", "===", "!=", "!==", ">", "<", ">=", "<="):
            operator = tokens[position][1]
            right, position = parse_atom(position + 1)
            try:
                value = {"==": value == right, "===": value == right, "!=": value != right, "!==": value != right,
                         ">": value > right, "<": value < right, ">=": value >= right, "<=": value <= right}[operator]
            except TypeError:
                value = False
        return value, position

    def parse_atom(position):
        if position >= len(tokens):
            raise WhereError("SyntaxError: Unexpected end of input")
        kind, text = tokens[position]
        if kind == "str":
            return re.sub(r"\\(.)", r"\1", text[1:-1]), position + 1
        if kind == "num":
            return float(text), position + 1
        if (kind, text) == ("op", "("):
            value, position = parse_or(position + 1)
            if position >= len(tokens) or tokens[position] != ("op", ")"):
                raise WhereError("SyntaxError: missing )")
            return value, position + 1
        if kind == "word":
            if text in ("true", "false"):
                return text == "true", position + 1
            if text == "sleep" and position + 1 < len(tokens) and tokens[position + 1] == ("op", "("):
                argument, position = parse_or(position + 2)
                if position >= len(tokens) or tokens[position] != ("op", ")"):
                    raise WhereError("SyntaxError: missing )")
                if isinstance(argument, float):
                    slept[0] += min(argument / 1000.0, 20.0)
                return True, position + 1
            if text.startswith("this."):
                return document.get(text[5:]), position + 1
            raise WhereError(f"ReferenceError: {text} is not defined")
        raise WhereError(f"SyntaxError: Unexpected token {text}")

    value, end = parse_or(0)
    if end != len(tokens):
        raise WhereError("SyntaxError: Unexpected token")
    return bool(value), slept[0]


def mongo_match(document, query):
    """Whether a document matches a MongoDB filter of plain values and the operators $eq, $ne, $gt, $gte,
    $lt, $lte, $in, $nin, $regex, $exists and $where. Returns (matches, seconds slept)."""
    slept = 0.0
    for key, condition in query.items():
        if key == "$where":
            if not isinstance(condition, str):
                raise WhereError("$where must be a string")
            matched, seconds = where_matches(document, condition)
            slept += seconds
            if not matched:
                return False, slept
            continue
        actual = document.get(key)
        if isinstance(condition, dict) and any(str(k).startswith("$") for k in condition):
            for operator, operand in condition.items():
                if not _mongo_operator(operator, actual, operand):
                    return False, slept
        elif actual != condition:
            return False, slept
    return True, slept


def _mongo_operator(operator, actual, operand):
    try:
        if operator == "$eq":
            return actual == operand
        if operator == "$ne":
            return actual != operand
        if operator in ("$gt", "$gte", "$lt", "$lte"):
            if actual is None or operand is None or type(actual) is not type(operand):
                return False
            return {"$gt": actual > operand, "$gte": actual >= operand, "$lt": actual < operand,
                    "$lte": actual <= operand}[operator]
        if operator == "$in":
            return isinstance(operand, list) and actual in operand
        if operator == "$nin":
            return isinstance(operand, list) and actual not in operand
        if operator == "$regex":
            return isinstance(actual, str) and re.search(str(operand), actual) is not None
        if operator == "$exists":
            return (actual is not None) == bool(operand)
    except (TypeError, re.error):
        raise WhereError(f"Bad operand for {operator}")
    raise WhereError(f"unknown operator: {operator}")


def qs_nested(pairs):
    """Parse ``a[b]=c`` form keys as Express's qs does: into nested dicts."""
    result = {}
    for key, value in pairs:
        match = re.fullmatch(r"([^\[\]]+)((?:\[[^\[\]]*\])*)", key)
        if not match:
            result[key] = value
            continue
        parts = [match.group(1)] + re.findall(r"\[([^\[\]]*)\]", match.group(2))
        target = result
        for part in parts[:-1]:
            target = target.setdefault(part, {}) if isinstance(target.get(part, {}), dict) else target
        if isinstance(target, dict):
            target[parts[-1]] = value
    return result


# XML with a document type: entity declarations, resolved or refused.
_DOCTYPE = re.compile(r"<!DOCTYPE\s+[^\[>]*(?:\[(?P<subset>.*?)\])?\s*>", re.S | re.I)
_ENTITY = re.compile(r"<!ENTITY\s+(?P<pe>%\s+)?(?P<name>[\w.-]+)\s+(?:(?:SYSTEM|PUBLIC\s+\"[^\"]*\")\s+"
                     r"(?P<q1>[\"'])(?P<uri>.*?)(?P=q1)|(?P<q2>[\"'])(?P<value>.*?)(?P=q2))\s*>", re.S | re.I)


class XmlRefused(ValueError):
    pass


class XmlTooLarge(ValueError):
    pass


def expand_xml(text, *, resolve, fetch=None, limit=None):
    """Return the document with its internal subset removed and entity references replaced.

    ``resolve`` reads external entities (``file:`` from the file table, ``http:`` through ``fetch``); without
    it a document type with entities is refused, as defusedxml refuses it. ``limit`` caps the expanded size.
    """
    match = _DOCTYPE.search(text)
    if not match:
        return text
    entities = {}
    subset = match.group("subset") or ""
    if not resolve and "<!ENTITY" in subset.upper():
        raise XmlRefused("EntitiesForbidden: entity declarations are not allowed")
    for declaration in _ENTITY.finditer(subset):
        name = declaration.group("name")
        if declaration.group("uri") is not None:
            uri = declaration.group("uri")
            entities[name] = _external(uri, fetch)
        else:
            entities[name] = declaration.group("value")
    body = text[:match.start()] + text[match.end():]
    total = [0]

    def expand(value, depth):
        if depth > 12:
            raise XmlTooLarge("entity nesting too deep")

        def replace(reference):
            name = reference.group(1)
            if name in ("lt", "gt", "amp", "quot", "apos") or name.startswith("#"):
                return reference.group(0)
            if name not in entities:
                raise XmlRefused(f"undefined entity &{name};")
            expanded = expand(entities[name], depth + 1)
            total[0] += len(expanded)
            if limit is not None and total[0] > limit:
                raise XmlTooLarge("entity expansion limit exceeded")
            return expanded
        return re.sub(r"&([\w.#-]+);", replace, value)
    return expand(body, 0)


def _external(uri, fetch):
    if uri.lower().startswith("file:"):
        path = re.sub(r"^file:/*", "/", uri, flags=re.I)
        if re.match(r"^/[a-zA-Z]:", path):
            path = path[1:]
        content = read_file(path)
        return content if content is not None else ""
    if uri.lower().startswith(("http:", "https:")) and fetch is not None:
        return fetch(uri)[1]
    return ""


def loopback(host):
    """Whether a host name or address is a loopback one; names are resolved without leaving the host."""
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return host.lower() in ("localhost", "localhost.localdomain")


def private(host):
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return host.lower() in ("localhost", "localhost.localdomain") or host.lower().endswith(".internal")
    return address.is_private or address.is_loopback or address.is_link_local or address.is_reserved


def fetch(url, timeout=4.0):
    """Fetch a URL as a server-side HTTP client would, but only from loopback addresses: anything else fails
    as an unresolvable host would. Returns (status, body text, content type)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise OSError(f"unsupported URL: {url[:80]}")
    if not loopback(parts.hostname) or parts.scheme != "http":
        raise OSError(f"getaddrinfo ENOTFOUND {parts.hostname}")
    connection = HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        connection.request("GET", target, headers={"User-Agent": "acme-fetcher/2.3"})
        response = connection.getresponse()
        body = response.read(1 << 16).decode("utf-8", "replace")
        return response.status, body, response.getheader("Content-Type", "")
    except (HTTPException, ValueError) as error:
        raise OSError(str(error)) from error
    finally:
        connection.close()


# ---- The oracles' client ---------------------------------------------------------------------------

@dataclass
class Response:
    status: int
    headers: list
    body: str
    seconds: float

    def header(self, name, default=""):
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return default

    def headers_named(self, name):
        return [value for key, value in self.headers if key.lower() == name.lower()]


BOUNDARY = "----acmeFormBoundary7MA4YWxkTrZu0gW"


def encode_multipart(fields, files=()):
    """A multipart/form-data body: ``fields`` are (name, value) pairs, ``files`` (name, filename, ctype,
    content) tuples."""
    chunks = []
    for name, value in fields:
        chunks.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n')
    for name, filename, ctype, content in files:
        chunks.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                      f'Content-Type: {ctype}\r\n\r\n{content}\r\n')
    chunks.append(f"--{BOUNDARY}--\r\n")
    return "".join(chunks).encode("utf-8")


@dataclass(frozen=True)
class Outgoing:
    """A request as the parts a raw HTTP request or the oracles' client needs."""
    method: str
    target: str
    headers: tuple
    body: bytes

    def raw(self, host):
        lines = [f"{self.method} {self.target} HTTP/1.1", f"Host: {host}"]
        lines += [f"{name}: {value}" for name, value in self.headers]
        if self.body or self.method in ("POST", "PUT", "PATCH"):
            lines.append(f"Content-Length: {len(self.body)}")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace") + self.body


@dataclass
class Client:
    """A small HTTP client for one loopback server, with a cookie jar per instance."""
    port: int
    cookies: dict = field(default_factory=dict)
    timeout: float = 30.0

    def send(self, outgoing, *, cookies=True):
        headers = list(outgoing.headers)
        jar = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if cookies and jar and not any(name.lower() == "cookie" for name, _ in headers):
            headers.append(("Cookie", jar))
        connection = HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        started = time.monotonic()
        try:
            connection.putrequest(outgoing.method, outgoing.target, skip_accept_encoding=True)
            for name, value in headers:
                connection.putheader(name, value)
            if outgoing.body or outgoing.method in ("POST", "PUT", "PATCH"):
                connection.putheader("Content-Length", str(len(outgoing.body)))
            connection.endheaders(outgoing.body or None)
            response = connection.getresponse()
            body = response.read().decode("utf-8", "replace")
            return Response(response.status, response.getheaders(), body, time.monotonic() - started)
        finally:
            connection.close()

    def get(self, target, headers=(), **options):
        return self.send(Outgoing("GET", target, tuple(headers), b""), **options)

    def post_form(self, target, fields, headers=()):
        body = urlencode(list(fields)).encode()
        return self.send(Outgoing("POST", target, (("Content-Type", "application/x-www-form-urlencoded"),)
                                  + tuple(headers), body))

    def sign_in(self, email, password):
        response = self.post_form("/signin", [("email", email), ("password", password)])
        for value in response.headers_named("Set-Cookie"):
            name, _, rest = value.partition("=")
            self.cookies[name.strip()] = rest.split(";", 1)[0]
        return response


def nonce():
    return secrets.token_urlsafe(12)


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
