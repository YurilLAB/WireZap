"""Prototype seeded and decoy case pairs that expose common scan rule flaws, with proofs both ways.

Each pair puts a real issue next to a page that looks the same to a careless rule and is safe:

========================  ==========================================  ==========================================
Flaw a rule can have      Seeded page                                 Decoy
========================  ==========================================  ==========================================
reflection = execution    /comment: input closes an HTML comment      /comment-inert: raw input that cannot
                                                                      close the comment
escaping = safety         /badge: escaped but unquoted attribute      /badge-safe: escaped, quoted attribute
body = document           /echo-html: JSON served as HTML             /echo: JSON served as JSON, nosniff
error text = injection    /report-live: database error on a quote     /report: the same error on every request
one slow answer = sleep   /slow-search: sleeps for SLEEP(n)           /busy: random latency, any input
prefix check = allow-list /next: any path starting with "/"           /next-safe: same-origin paths only
replayed forms            /feedback: POST field behind a one-time     /feedback-safe: the same form, escaped
                          token
redirect = file read      /view: names its own source file            /hop: local redirects, like /go
========================  ==========================================  ==========================================

The models of the rules' logic come from ``test_wirezap_clinic_edges_seeds``; the timing check follows
zap-extensions ``TimingUtils.checkTimingDependence`` (alternating high and low delays, each answer at least
its delay, regression slope and correlation near 1; the MySQL timing rule allows 0.15 and 0.30).
"""

from contextlib import contextmanager
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import random
import re
import secrets
import sqlite3
import statistics
import threading
import time
import unittest
from urllib.parse import parse_qs, quote, urljoin, urlsplit

from test_wirezap_clinic_edges_seeds import MARK, check5, check5_without_redirects, get, injected_markup

UNIT = 0.05  # seconds per "second" of an injected SLEEP
SOURCES = {"view": "<?php include $_GET['page']; ?>\n", "help.txt": "Ask at the front desk.\n"}


def safe_local_target(target):
    """A same-origin path, or None: no scheme, host, backslash or control character, as WHATWG reads it."""
    if (not target or "\\" in target or any(ord(c) < 0x20 or ord(c) == 0x7F for c in target)
            or not target.startswith("/") or target.startswith("//")):
        return None
    parts = urlsplit(target)
    return None if parts.scheme or parts.netloc else quote(target, safe="/?=&#%:@!$'()*+,;~-._")


class _CaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, status, body, content_type="text/html; charset=utf-8", fields=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in fields:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def page(self, body, status=200, fields=()):
        self.reply(status, f"<!DOCTYPE html><html><body>{body}</body></html>", fields=fields)

    def do_GET(self):
        url = urlsplit(self.path)
        value = (parse_qs(url.query, keep_blank_values=True).get(
            {"/badge": "name", "/badge-safe": "name", "/report": "id", "/report-live": "id", "/next": "url",
             "/next-safe": "url", "/view": "page", "/hop": "to"}.get(url.path, "q")) or [""])[0]
        route = getattr(self, "get_" + url.path.strip("/").replace("-", "_"), None) if url.path != "/" else self.home
        if route is None:
            self.page("<p>Not found.</p>", 404)
        else:
            route(value)

    def home(self, _):
        self.page("<p>Cases.</p>")

    def get_comment(self, q):
        self.page(f"<p>Searched.</p><!-- last search: {q} -->")

    def get_comment_inert(self, q):
        while "--" in q:
            q = q.replace("--", "")
        self.page(f"<p>Searched.</p><!-- last search: {q} -->")

    def get_badge(self, name):
        self.page(f"<input value={html.escape(name, quote=False)}>")

    def get_badge_safe(self, name):
        self.page(f'<input value="{html.escape(name)}">')

    def get_echo_html(self, q):
        self.reply(200, json.dumps({"q": q}))

    def get_echo(self, q):
        self.reply(200, json.dumps({"q": q}), "application/json", (("X-Content-Type-Options", "nosniff"),))

    def get_report_live(self, report_id):
        database = sqlite3.connect(":memory:")  # one per request: no lock couples pages' timing
        try:
            database.execute("CREATE TABLE report (id INTEGER, title TEXT)")
            database.execute("INSERT INTO report VALUES (1, 'Flu')")
            rows = database.execute(f"SELECT title FROM report WHERE id = '{report_id}'").fetchall()
            self.page("".join(f"<p>{html.escape(t)}</p>" for t, in rows))
        except sqlite3.Error as error:
            self.page(f"<pre>SQLITE_ERROR: {html.escape(str(error))}</pre>", 500)
        finally:
            database.close()

    def get_report(self, _):
        self.page("<pre>SQLITE_ERROR: no such table: report_2019 (the old reports are offline)</pre>", 500)

    def get_slow_search(self, q):
        match = re.search(r"'\s*AND\s+SLEEP\((\d+)\)\s*--", q, re.I)
        if match:
            time.sleep(int(match[1]) * UNIT)
        self.page("<p>No results.</p>")

    def get_busy(self, _):
        with self.server.lock:
            delay = self.server.jitter.uniform(0, 6 * UNIT)
        time.sleep(delay)
        self.page("<p>No results.</p>")

    def get_next(self, target):
        if target.startswith("/"):
            self.reply(303, "", fields=(("Location", target.replace("\r", "").replace("\n", "")),))
        else:
            self.page("<p>Only pages of this site.</p>", 400)

    def get_next_safe(self, target):
        location = safe_local_target(target)
        if location:
            self.reply(303, "", fields=(("Location", location),))
        else:
            self.page("<p>Only pages of this site.</p>", 400)

    def get_hop(self, target):
        self.get_next_safe(target or "/")

    def get_view(self, page):
        if page in SOURCES:
            self.reply(200, SOURCES[page], "text/plain")
        else:
            self.page("<p>Not found.</p>", 404)

    def get_feedback(self, _):
        token = secrets.token_urlsafe(16)
        with self.server.lock:
            self.server.tokens.add(token)
        self.page(f'<form method="post"><input type="hidden" name="csrf" value="{token}"><input name="topic">'
                  "<button>Send</button></form>",
                  fields=(("Set-Cookie", f"case_csrf={token}; HttpOnly; SameSite=Strict"),))

    get_feedback_safe = get_feedback

    def do_POST(self):
        url = urlsplit(self.path)
        length = self.headers.get("Content-Length", "")
        if url.path not in ("/feedback", "/feedback-safe") or not length.isascii() or not length.isdigit():
            self.page("<p>No.</p>", 400)
            return
        form = parse_qs(self.rfile.read(int(length)).decode("utf-8", "replace"), keep_blank_values=True)
        cookie = re.search(r"case_csrf=([\w-]+)", self.headers.get("Cookie", ""))
        sent = form.get("csrf", [""])[0]
        with self.server.lock:
            valid = cookie is not None and sent == cookie[1] and sent in self.server.tokens
            self.server.tokens.discard(sent)  # one use only
        if not valid:
            self.page("<p>The form has expired.</p>", 403)
            return
        topic = form.get("topic", [""])[0]
        self.page(f"<p>Thanks for your note about {topic if url.path == '/feedback' else html.escape(topic)}.</p>")


@contextmanager
def case_site(seed=20261209):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CaseHandler)
    server.daemon_threads = True
    server.lock, server.tokens, server.jitter = threading.Lock(), set(), random.Random(seed)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield type("CaseSite", (), {"base": f"http://127.0.0.1:{server.server_port}", "server": server})()
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def naive_reflection(body, payload):
    """What a careless rule checks: the payload is in the answer unchanged."""
    return payload in body


def whatwg_host(base, location):
    """The host a browser goes to (WHATWG URL parsing of an http URL): leading and trailing C0 controls and
    spaces and every tab and newline dropped, backslashes read as slashes, and any run of slashes after an
    empty scheme read as the start of a host."""
    location = "".join(c for c in location.strip("".join(map(chr, range(0x21)))) if c not in "\t\n\r")
    location = location.replace("\\", "/")
    if location.startswith("//"):
        location = "//" + location.lstrip("/")
    return urlsplit(urljoin(base, location)).hostname


def timing_dependence(send, high=5, low=1, limit=4, correlation_range=0.15, slope_range=0.30):
    """TimingUtils.checkTimingDependence: send(delay) returns the answer time in the same units."""
    xs, ys = [], []

    def add(delay):
        y = send(delay)
        if y < delay:
            return False
        xs.append(delay)
        ys.append(y)
        return len(xs) < 2 or within(0.3, 0.5)

    def within(c_range, s_range):
        if len(set(xs)) < 2:
            return True
        slope, _ = statistics.linear_regression(xs, ys)
        correlation = statistics.correlation(xs, ys) if len(set(ys)) > 1 else 0.0
        return correlation > 1 - c_range and abs(1 - slope) < s_range

    for _ in range(0, limit, 2):
        if not add(high) or not add(low):
            return False
    return within(correlation_range, slope_range)


def sleep_sender(site, path):
    def send(delay):
        started = time.monotonic()
        get(site, f"{path}?q=" + quote(f"x' AND SLEEP({delay})--"))
        return (time.monotonic() - started) / UNIT
    return send


class ReflectionContextCasesTest(unittest.TestCase):
    def test_a_comment_hides_markup_until_the_input_can_close_it(self):
        with case_site() as site:
            for probe in (f"--><{MARK}><!--", f"--!><{MARK}>"):
                self.assertTrue(injected_markup(get(site, "/comment?q=" + quote(probe, safe=""))[2]), probe)
            inert = get(site, "/comment-inert?q=" + quote(f"--><{MARK}>", safe=""))[2]
            self.assertTrue(naive_reflection(inert, f"<{MARK}>"))  # a careless rule would report this
            self.assertFalse(injected_markup(inert))

    def test_escaping_does_not_protect_an_unquoted_attribute(self):
        with case_site() as site:
            probe = f"x {MARK}=1 autofocus"
            seeded = get(site, "/badge?name=" + quote(probe))[2]
            self.assertTrue(injected_markup(seeded))
            self.assertFalse(re.search(r"<[a-z]", seeded.split("<body>")[1].replace("<input", "")))
            self.assertFalse(injected_markup(get(site, "/badge-safe?name=" + quote(probe))[2]))
            self.assertFalse(injected_markup(get(site, "/badge-safe?name=" + quote(f'" {MARK}="1'))[2]))

    def test_a_json_body_is_a_document_only_when_served_as_html(self):
        with case_site() as site:
            probe = f"<{MARK}>"
            status, fields, body, _ = get(site, "/echo-html?q=" + quote(probe))
            self.assertTrue(fields["content-type"].startswith("text/html") and injected_markup(body))
            status, fields, body, _ = get(site, "/echo?q=" + quote(probe))
            self.assertTrue(naive_reflection(body, probe))
            self.assertEqual((fields["content-type"], fields["x-content-type-options"]),
                             ("application/json", "nosniff"))


class InjectionCasesTest(unittest.TestCase):
    ERROR = re.compile("SQLITE_ERROR")

    def error_check(self, site, path, baseline=True):
        base = get(site, f"{path}?id=1")
        attack = get(site, f"{path}?id=" + quote("1'"))
        return bool(self.ERROR.search(attack[2])) and not (baseline and self.ERROR.search(base[2]))

    def status_check(self, site, path):
        """The SQL rule's 500 check: the attack fails, the original did not, and a safe value does not."""
        base, attack, safe = (get(site, f"{path}?id={v}")[0] for v in ("1", quote("1'"), "S4feV4lu3"))
        return attack == 500 and base != 500 and safe != 500

    def test_an_error_counts_only_when_the_quote_causes_it(self):
        with case_site() as site:
            self.assertTrue(self.error_check(site, "/report-live"))
            self.assertTrue(self.status_check(site, "/report-live"))
            union = get(site, "/report-live?id=" + quote("0' UNION SELECT sqlite_version()--"))[2]
            self.assertRegex(union, r"<p>3\.\d+")
            self.assertFalse(self.error_check(site, "/report"))
            self.assertTrue(self.error_check(site, "/report", baseline=False))
            self.assertFalse(self.status_check(site, "/report"))

    def test_only_a_delay_that_follows_the_payload_is_a_sleep(self):
        with case_site() as site:
            # A second try only absorbs a scheduling hiccup on a busy machine.
            self.assertTrue(any(timing_dependence(sleep_sender(site, "/slow-search")) for _ in range(2)))
            naive, regression = [], []
            for _ in range(6):
                started = time.monotonic()
                get(site, "/busy?q=" + quote("x' AND SLEEP(3)--"))
                naive.append((time.monotonic() - started) / UNIT >= 3)
                regression.append(timing_dependence(sleep_sender(site, "/busy")))
            self.assertTrue(any(naive), "one slow answer fools a single-shot check")
            self.assertFalse(any(regression))


class RedirectCasesTest(unittest.TestCase):
    BYPASSES = ("//evil.example/", "/\\evil.example/", "/\t/evil.example/", "/%2F/evil.example/",
                "/\r\n/evil.example/", "///evil.example/", "/\\/evil.example/")

    def test_a_prefix_check_is_not_an_allow_list(self):
        with case_site() as site:
            reached = {}
            for payload in self.BYPASSES:
                for path in ("/next", "/next-safe"):
                    status, fields, _, _ = get(site, f"{path}?url=" + quote(payload, safe="/%"))
                    reached[path, payload] = (whatwg_host(site.base + path, fields["location"])
                                              if status == 303 else None)
            self.assertTrue(all(reached["/next", p] == "evil.example" for p in self.BYPASSES), reached)
            self.assertTrue(all(reached["/next-safe", p] is None for p in self.BYPASSES), reached)
            status, fields, _, _ = get(site, "/next-safe?url=" + quote("/help?x=1#top"))
            self.assertEqual((status, whatwg_host(site.base, fields["location"])), (303, "127.0.0.1"))
            self.assertEqual(get(site, "/next-safe?url=" + quote("/café"))[1]["location"], "/caf%C3%A9")


class StatefulFormCasesTest(unittest.TestCase):
    def post(self, site, path, topic, token, cookie):
        import http.client
        address = urlsplit(site.base)
        connection = http.client.HTTPConnection(address.hostname, address.port, timeout=10)
        body = f"csrf={token}&topic=" + quote(topic)
        connection.request("POST", path, body, {"Content-Type": "application/x-www-form-urlencoded",
                                                "Cookie": f"case_csrf={cookie}"})
        response = connection.getresponse()
        result = response.status, response.read().decode()
        connection.close()
        return result

    def fresh_token(self, site, path):
        status, fields, body, _ = get(site, path)
        token = re.search(r'name="csrf" value="([\w-]+)"', body)[1]
        self.assertIn(f"case_csrf={token}", fields["set-cookie"])
        return token

    def test_a_post_field_is_found_only_with_a_fresh_token(self):
        with case_site() as site:
            token = self.fresh_token(site, "/feedback")
            status, body = self.post(site, "/feedback", f"<{MARK}>", token, token)
            self.assertEqual(status, 200)
            self.assertTrue(injected_markup(body))
            # A scanner that replays the recorded form sends a spent token and never sees the reflection.
            self.assertEqual(self.post(site, "/feedback", f"<{MARK}>", token, token)[0], 403)
            token = self.fresh_token(site, "/feedback-safe")
            status, body = self.post(site, "/feedback-safe", f"<{MARK}>", token, token)
            self.assertEqual(status, 200)
            self.assertFalse(injected_markup(body))


class FileNameCasesTest(unittest.TestCase):
    def test_check_5_finds_a_page_that_reads_its_own_name_and_only_the_strict_form_skips_a_redirect(self):
        with case_site() as site:
            self.assertEqual(check5(site, "/view", "page"), "view")
            self.assertEqual(check5_without_redirects(site, "/view", "page"), "view")
            self.assertEqual(check5(site, "/hop", "to"), "/hop")
            self.assertIsNone(check5_without_redirects(site, "/hop", "to"))


if __name__ == "__main__":
    unittest.main()
