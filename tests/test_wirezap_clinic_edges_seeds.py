"""Are the clinic's seeds real and its negatives clean? Checked with models of the scan rules' own logic.

Each model follows the rule source it names (zap-extensions main, December 2026) closely enough to
reproduce what the live scans of 9 December reported, and only as far as the clinic needs:

* path traversal check 5 (``PathTraversalScanRule``, alertRef 6-5): a random file name must not give 200,
  then the URL's own file name with the prefixes "", "/" and "\\" must give 200 without "error" or
  "exception", following redirects (``AbstractPlugin.sendAndReceive``);
* the SQL injection rule's expression check (``SqlInjectionScanRule.expressionBasedAttack``): "v+2-2" gives
  the original page and "v+3-2" does not, after stripping the values sent; and its error check, which needs
  the error pattern in the attack's answer and not in the original's;
* the private address rule (``InfoPrivateAddressDisclosureScanRule``, rule 2): its regular expression;
* reflected script: an injected tag or attribute the HTML parser sees as markup (a context-aware check).
"""

import html
from html.parser import HTMLParser
import http.client
from http.cookies import SimpleCookie
import json
import re
import shutil
import subprocess
import unittest
from urllib.parse import quote, urljoin, urlsplit

from fixture_wirezap_clinic_editions import EDITIONS, SIGN_OUT, clinic_site, pages
from test_wirezap_clinic_editions import Visitor

PASSWD = re.compile(r"root:.:0:0")


def get(site, target, cookies=None, follow=False):
    """GET a target; return (status, lower-case fields, body, final target). Follows up to 10 redirects."""
    for _ in range(11):
        address = urlsplit(site.base)
        connection = http.client.HTTPConnection(address.hostname, address.port, timeout=10)
        try:
            connection.request("GET", target, headers={"Cookie": cookies} if cookies else {})
            response = connection.getresponse()
            fields = {k.lower(): v for k, v in response.getheaders()}
            body = response.read().decode("utf-8", "replace")
        finally:
            connection.close()
        location = fields.get("location")
        if not follow or response.status not in (301, 302, 303, 307, 308) or location is None:
            return response.status, fields, body, target
        absolute = urljoin(site.base + target, location)
        if urlsplit(absolute).netloc != address.netloc:
            return response.status, fields, body, target
        target = absolute[len(site.base):] or "/"
    raise AssertionError("redirect loop")


def signed_in_cookie(site):
    visitor = Visitor(site).sign_in()
    return "; ".join(f"{k}={v}" for k, v in visitor.cookies.items())


# Path traversal check 5.

NON_EXISTENT = "thishouldnotexistandhopefullyitwillnot"


def check5(site, path, param, cookies=None, follow=True):
    """Return the attack value check 5 would raise an alert with, or None."""
    status, _, body, _ = get(site, f"{path}?{param}={NON_EXISTENT}", cookies, follow)
    filename = path.rstrip("/").rpartition("/")[2]
    if not filename or (200 <= status < 300 and not re.search("exception|error", body, re.I)):
        return None
    for prefix in ("", "/", "\\"):
        status, _, body, _ = get(site, f"{path}?{param}={quote(prefix + filename, safe='')}", cookies, follow)
        if 200 <= status < 300 and not re.search("exception|error", body, re.I):
            return prefix + filename
    return None


def check5_without_redirects(site, path, param, cookies=None):
    """Check 5 that judges the page it asked for: a redirect is not the parameter read as a file."""
    return check5(site, path, param, cookies, follow=False)


# SQL injection.

def _strip(body, *values):
    for value in values:
        for form in (value, quote(value), html.escape(value)):
            body = body.replace(form, "")
    return body


def expression_injection(site, path, param, value, cookies=None, confirm=True):
    """The PLUS variant of the expression check: True when it would raise an alert."""
    normal = get(site, f"{path}?{param}={quote(value)}", cookies)[2]
    same, other = f"{int(value) + 2}-2", f"{int(value) + 3}-2"
    modified = get(site, f"{path}?{param}={quote(same)}", cookies)[2]
    if _strip(normal, value, same) != _strip(modified, value, same):
        return False
    if not confirm:
        return True
    confirmation = get(site, f"{path}?{param}={quote(other)}", cookies)[2]
    return _strip(normal, value, other) != _strip(confirmation, value, other)


SQL_ERROR = re.compile(r"You have an error in your SQL syntax|SQLITE_ERROR|sqlite3\.OperationalError", re.I)


def error_injection(site, path, param, value, baseline_check=True):
    base = get(site, f"{path}?{param}={quote(value)}")[2]
    attack = get(site, f"{path}?{param}={quote(value + chr(39))}")[2]
    return bool(SQL_ERROR.search(attack)) and not (baseline_check and SQL_ERROR.search(base))


# Private addresses: rule 2's pattern, and a prototype that skips version numbers.

_OCTET = r"(25[0-5]|2[0-4]\d|[01]?\d{1,2})"
_NOT_AFTER_DOT_NUMBER, _NOT_BEFORE_DOT_NUMBER = r"(?<!\d\.)\b", r"\b(?!\.\d)"
PRIVATE_IP = re.compile(
    "(" + _NOT_AFTER_DOT_NUMBER + r"10\.(" + _OCTET + r"\.){2}" + _OCTET + _NOT_BEFORE_DOT_NUMBER
    + "|" + _NOT_AFTER_DOT_NUMBER + r"172\.(3[01]|2\d|1[6-9])\." + _OCTET + r"\." + _OCTET + _NOT_BEFORE_DOT_NUMBER
    + "|" + _NOT_AFTER_DOT_NUMBER + r"192\.168\." + _OCTET + r"\." + _OCTET + _NOT_BEFORE_DOT_NUMBER
    + r"|\bip-10-(" + _OCTET + "-){2}" + _OCTET + _NOT_BEFORE_DOT_NUMBER
    + r"|\bip-172-(3[01]|2\d|1[6-9])-" + _OCTET + "-" + _OCTET + r"\b(?!-\d)"
    + r"|\bip-192-168-" + _OCTET + "-" + _OCTET + r"\b(?!-\d)" + ")"
    + r"(:(0|[1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65([0-4]\d{2}|5[0-2]\d|53[0-5]))\b)?", re.M)
# PTK's recon_internal_ip_leak (alert 200016-1), from the bundled extension's DAST modules.
PTK_INTERNAL_IP = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
                             r"|172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b", re.I)
VERSION_WORD = re.compile(r"(?:\b(?:version|ver|release|build|revision|rev|patch|update)\b\.?:?\s*|\bv)$", re.I)


def private_ips(text, host="127.0.0.1"):
    return [m.group() for m in PRIVATE_IP.finditer(text) if m.group(1) != host]


def private_ips_without_versions(text, host="127.0.0.1"):
    """Prototype: rule 2, skipping an address written straight after a version word ("Release 10.2.0.4")."""
    return [m.group() for m in PRIVATE_IP.finditer(text)
            if m.group(1) != host and not VERSION_WORD.search(text[max(0, m.start() - 24):m.start()])]


# Reflected script: does the injected markup reach the HTML parser as markup?

MARK = "zq9x"


class _Markup(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.attributes = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes.extend(name for name, _ in attrs)


def injected_markup(body):
    parser = _Markup()
    # A browser ends a comment at "--!>" as at "-->" (HTML5). Python's parser does only with its 2025
    # security fixes, which some builds have (Ubuntu's 3.12) and others not (3.12.10, 3.13.5): read
    # every body the browser's way, whichever Python runs the test.
    parser.feed(body.replace("--!>", "-->"))
    return MARK in parser.tags or MARK in parser.attributes


XSS_PROBES = (f"<{MARK}>", f"</p><{MARK}>", f"\"><{MARK}>", f"' {MARK}='1", f"\" {MARK}=\"1", f"--><{MARK}><!--",
              f"</script><{MARK}>", f"<{MARK.upper()}>", f"\0<{MARK}>")


def reflects_markup(site, path, param, cookies=None, encode=quote):
    return [probe for probe in XSS_PROBES
            if injected_markup(get(site, f"{path}?{param}={encode(probe, safe='')}", cookies)[2])]


class SeededActiveCasesTest(unittest.TestCase):
    def test_reflected_script_in_public_and_portal_pages(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                cookies = signed_in_cookie(site)
                for path, who in (("/search", None), ("/portal/messages", cookies)):
                    found = reflects_markup(site, path, "q", who)
                    self.assertEqual(bool(found), edition == "practice", (path, found))
                    if edition == "practice":
                        # Element content: tags inject, quotes alone do not.
                        self.assertIn(f"<{MARK}>", found)
                        self.assertNotIn(f"' {MARK}='1", found)
                        from urllib.parse import quote_plus
                        self.assertTrue(reflects_markup(site, path, "q", who, encode=quote_plus))
                # Signed out, the portal page sends the scanner to the sign-in form.
                self.assertEqual(get(site, f"/portal/messages?q=<{MARK}>")[0], 303)
                # The query is decoded once, as by real servers.
                self.assertFalse(injected_markup(get(site, "/search?q=%253C" + MARK + "%253E")[2]))

    def test_sql_injection_by_expression_boolean_and_union(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                cookies = signed_in_cookie(site)
                seeded = edition == "practice"
                self.assertEqual(expression_injection(site, "/api/leaflets", "id", "1"), seeded)
                self.assertEqual(expression_injection(site, "/portal/records", "id", "1", cookies), seeded)
                self.assertFalse(expression_injection(site, "/doctors/profile", "id", "1"))
                true_rows = json.loads(get(site, "/api/leaflets?id=" + quote("1 AND 1=1"))[2])
                false_rows = json.loads(get(site, "/api/leaflets?id=" + quote("1 AND 1=2"))[2])
                self.assertEqual((len(true_rows), len(false_rows)), (1, 0) if seeded else (0, 0))
                union = get(site, "/api/leaflets?id=" + quote("0 UNION SELECT 1, sqlite_version()"))[2]
                self.assertEqual(bool(re.search(r'"title": "3\.\d+', union)), seeded)
                notes = get(site, "/portal/records?id=" + quote("0 UNION SELECT name FROM sqlite_master"), cookies)[2]
                self.assertEqual("<li>leaflet</li>" in notes, seeded)

    def test_sql_errors_are_not_shown_and_a_500_is_not_enough(self):
        with clinic_site("practice") as site:
            # The error check needs database text in the answer; the seeds answer with a bare 500.
            self.assertFalse(error_injection(site, "/api/leaflets", "id", "1"))
            # The rule's 500 check also asks for "S4feV4lu3", which fails here too, so it stays quiet.
            self.assertEqual(get(site, "/api/leaflets?id=" + quote("1'"))[0], 500)
            self.assertEqual(get(site, "/api/leaflets?id=S4feV4lu3")[0], 500)

    def test_path_traversal_payload_families(self):
        payloads = ("/etc/passwd", "../../../../etc/passwd", "../" * 16 + "etc/passwd", "..\\..\\..\\etc\\passwd",
                    "/srv/leaflets/../../etc/passwd", "flu.txt/../../../etc/passwd")
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                self.assertIsNone(PASSWD.search(get(site, "/leaflets/download?name=flu.txt")[2]))
                for payload in payloads:
                    body = get(site, "/leaflets/download?name=" + quote(payload, safe=""))[2]
                    self.assertEqual(bool(PASSWD.search(body)), edition == "practice", payload)
                # Encoded twice, the dots and slashes stay text, as on a real server.
                twice = get(site, "/leaflets/download?name=..%252F..%252F..%252Fetc%252Fpasswd")[2]
                self.assertIsNone(PASSWD.search(twice))

    def test_command_injection_answers_the_rules_payload_families(self):
        cmd = "cat /etc/passwd"
        payloads = (f"&{cmd}&", f";{cmd};", f"\"&{cmd}&\"", f"';{cmd};'", f"\n{cmd}\n", f"`{cmd}`", f"||{cmd}",
                    f"&&{cmd}", f"|{cmd}#", f";{cmd}\0", f"$({cmd})")
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                self.assertIsNone(PASSWD.search(get(site, "/tools/ping?host=clinic.example")[2]))
                for payload in payloads:
                    body = get(site, "/tools/ping?host=" + quote("clinic.example" + payload, safe=""))[2]
                    self.assertEqual(bool(PASSWD.search(body)), edition == "practice", repr(payload))
                self.assertIsNone(PASSWD.search(get(site, "/tools/ping?host=" + quote(cmd))[2]))

    def test_command_injection_answers_payloads_a_shell_runs_with_unset_variables(self):
        """Like a shell, the seeded page expands a variable nobody set to nothing, so the rule's insertUninitVar
        payloads ("cat$ab $ab/etc$ab/passwd") read the file too."""
        with clinic_site("practice") as site:
            body = get(site, "/tools/ping?host=" + quote("clinic.example;cat$ab $ab/etc$ab/passwd;", safe=""))[2]
            self.assertRegex(body, PASSWD)

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_a_shell_runs_commands_split_by_unset_variables(self):
        output = subprocess.run(["bash", "-c", "printf$ab '%s' ok$ab"], capture_output=True, text=True, check=True)
        self.assertEqual(output.stdout, "ok")

    def test_open_redirect_payloads_reach_another_host(self):
        evil = "1119480445999795492.owasp.org"
        with clinic_site("practice") as site:
            for payload in ("https://" + evil, "HtTpS://" + evil, "//" + evil, "https://" + evil + "/?/services/"):
                status, fields, _, _ = get(site, "/go?to=" + quote(payload, safe=""))
                target = urljoin(site.base + "/go", fields.get("location", ""))
                self.assertEqual((status, urlsplit(target).hostname), (303, evil), payload)
            # Without a scheme, a bare host is a relative path: no external redirect.
            self.assertEqual(urlsplit(urljoin(site.base + "/go", get(site, "/go?to=" + evil)[1]["location"])).hostname,
                             "127.0.0.1")

    @unittest.skipUnless(shutil.which("node"), "needs node")
    def test_the_waiting_room_writes_the_fragment_as_markup_only_when_seeded(self):
        payload = "<img src=x onerror=alert(1)>"
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                script = re.search(r"<script>(.*?)</script>", get(site, "/waiting-room")[2], re.S)[1]
                harness = ("const out = {}; const document = {getElementById: () => out};"
                           f"const location = {{hash: '#' + encodeURIComponent({json.dumps(payload)})}};"
                           f"{script}; process.stdout.write(JSON.stringify(out));")
                sink = json.loads(subprocess.run(["node", "-e", harness], capture_output=True, text=True,
                                                 check=True, timeout=30).stdout)
                self.assertEqual(sink, {"innerHTML" if edition == "practice" else "textContent": payload})
                services = get(site, "/services/")[2]
                self.assertNotIn('href="/waiting-room', services)
                self.assertIn("['/waiting', 'room'].join('-')", services)


class SeededPassiveCasesTest(unittest.TestCase):
    def cookie(self, fields):
        jar = SimpleCookie()
        jar.load(fields["set-cookie"])
        (morsel,) = jar.values()
        return morsel

    def test_cookie_attributes(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                theme = self.cookie(get(site, "/preferences")[1])
                portal = self.cookie(get(site, "/portal/preferences", signed_in_cookie(site))[1])
                seeded = edition == "practice"
                self.assertEqual((bool(theme["httponly"]), bool(theme["samesite"])), (not seeded, not seeded))
                self.assertEqual((bool(portal["httponly"]), portal["samesite"]), (not seeded, "Lax"))

    def test_the_tokenless_form_accepts_a_cross_site_post(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                status = Visitor(site).fetch("/newsletter", "POST", {"email": "victim@example.org"})[0]
                self.assertEqual(status, 303 if edition == "practice" else 403)

    def test_the_cors_seed_shares_only_public_data_without_credentials(self):
        # A definitional seed: "*" forbids credentialed reads (Fetch standard), and the data is public.
        with clinic_site("practice") as site:
            fields = get(site, "/api/opening-times", signed_in_cookie(site))[1]
            self.assertEqual(fields["access-control-allow-origin"], "*")
            self.assertNotIn("access-control-allow-credentials", fields)

    def test_rule_2_flags_only_the_seed_and_the_version_decoy(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                cookies = signed_in_cookie(site)
                hits = {page: private_ips(get(site, page, cookies)[2]) for page in pages(edition) if page != SIGN_OUT}
                hits = {page: found for page, found in hits.items() if found}
                expected = {"practice": {"/contact": ["10.0.0.5"]}, "patched": {},
                            "lookalikes": {"/blog/release-notes": ["10.2.0.4"]}}[edition]
                self.assertEqual(hits, expected)


class PrivateAddressPrototypeTest(unittest.TestCase):
    TRUE = ("Internal helpdesk: 10.0.0.5", "Proxy at 192.168.1.20:8080 is down", "upstream http://172.16.4.2/api",
            "host ip-10-2-3-200.ec2.internal", "<!-- db 10.1.1.1 -->", "Release server: 10.2.0.4",
            "Versions: see 10.0.0.7")
    DECOYS = ("Release 10.2.0.4 of the booking app", "Oracle Database version 10.2.0.4", "firmware v10.0.0.1",
              "Build 192.168.0.1 is signed", "1.10.2.0.4", "10.2.0.4.1", "Patch: 10.1.0.3")

    def test_rule_2_cannot_tell_a_version_from_an_address(self):
        self.assertTrue(all(private_ips(text) for text in self.TRUE))
        # "v10.0.0.1" has no word boundary before the 10, and the dotted-number guards drop the last two.
        self.assertEqual([text for text in self.DECOYS if private_ips(text)],
                         [self.DECOYS[0], self.DECOYS[1], self.DECOYS[3], self.DECOYS[6]])

    def test_the_prototype_keeps_every_address_and_drops_the_versions(self):
        self.assertTrue(all(private_ips_without_versions(text) for text in self.TRUE))
        self.assertEqual([text for text in self.DECOYS if private_ips_without_versions(text)], [])

    def test_ptk_matches_even_parts_of_longer_dotted_numbers(self):
        self.assertTrue(PTK_INTERNAL_IP.search("10.2.0.4.1"))
        self.assertTrue(PTK_INTERNAL_IP.search("1.10.2.0.4"))
        self.assertTrue(PTK_INTERNAL_IP.search("10.999.0.4"))
        self.assertIsNone(PRIVATE_IP.search("10.999.0.4"))


class DecoyTest(unittest.TestCase):
    def test_a_quoted_password_file_is_in_the_baseline(self):
        with clinic_site("lookalikes") as site:
            base = get(site, "/blog/linux-tips?page=1")[2]
            attack = get(site, "/blog/linux-tips?page=" + quote("../../../../etc/passwd"))[2]
            # Rules 6 and 90020 skip a payload whose evidence the original page already shows.
            self.assertTrue(PASSWD.search(base) and PASSWD.search(attack))

    def test_a_quoted_sql_error_needs_the_baseline_and_the_confirmation(self):
        with clinic_site("lookalikes") as site:
            self.assertFalse(error_injection(site, "/blog/sql-errors", "id", "1"))
            self.assertTrue(error_injection(site, "/blog/sql-errors", "id", "1", baseline_check=False))
            self.assertFalse(expression_injection(site, "/blog/sql-errors", "id", "1"))
            self.assertTrue(expression_injection(site, "/blog/sql-errors", "id", "1", confirm=False))

    def test_input_echoed_in_html_and_script_stays_text(self):
        hostile = ("</script><script>alert(1)</script>", "\"; alert(1); //", "'-alert(1)-'", "\\", "<!--<script>",
                   " alert(1)", "]]>", f"<{MARK}>", f"\" {MARK}=\"1")
        with clinic_site("lookalikes") as site:
            for term in hostile:
                with self.subTest(term=term):
                    body = get(site, "/blog/escaping?q=" + quote(term, safe=""))[2]
                    self.assertFalse(injected_markup(body))
                    literal = re.search(r"<script>const term = (.*?);</script>", body, re.S)[1]
                    self.assertEqual(json.loads(literal), term)
                    self.assertNotRegex(literal, r"(?i)</script|<!--")
            # PTK's IAST sweep reports a tainted value found in inline script text, escaped or not.
            self.assertIn('"tags"', get(site, "/blog/escaping?q=tags")[2])

    def test_a_shown_redirect_target_is_not_followed(self):
        with clinic_site("lookalikes") as site:
            status, fields, body, _ = get(site, "/blog/redirects?to=" + quote("https://evil.example/"))
            self.assertEqual(status, 200)
            self.assertFalse({"location", "refresh"} & set(fields))
            self.assertNotRegex(body, r"(?i)http-equiv|location\s*[.=]|window\.open")

    def test_versions_in_text_are_not_server_fields(self):
        with clinic_site("lookalikes") as site:
            status, fields, body, _ = get(site, "/blog/servers")
            self.assertEqual((fields["server"], "x-powered-by" in fields), ("clinic", False))
            self.assertIn("Apache/2.4.29", body)

    def test_a_deleted_cookie_is_expired(self):
        with clinic_site("lookalikes") as site:
            cookie = SeededPassiveCasesTest.cookie(self, get(site, "/blog/cookies")[1])
            self.assertEqual((cookie.value, cookie["max-age"]), ("", "0"))

    def test_the_version_decoy_is_only_flagged_by_a_lexical_rule(self):
        with clinic_site("lookalikes") as site:
            body = get(site, "/blog/release-notes")[2]
            self.assertEqual(private_ips(body), ["10.2.0.4"])
            self.assertEqual(private_ips_without_versions(body), [])


class PathTraversalCheck5Test(unittest.TestCase):
    """Check 5 reported /go in every edition on 9 December; the model reproduces each attack."""

    def test_check_5_reproduces_the_live_alerts_on_the_redirect_page(self):
        expected = {"practice": "go", "patched": "/go", "lookalikes": "/go"}
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                self.assertEqual(check5(site, "/go", "to"), expected[edition])

    def test_check_5_skips_pages_that_answer_any_name(self):
        with clinic_site("practice") as site:
            for path, param in (("/leaflets/download", "name"), ("/search", "q"), ("/tools/ping", "host"),
                                ("/news/item", "slug"), ("/api/leaflets", "id")):
                self.assertIsNone(check5(site, path, param), path)

    def test_judging_the_page_itself_removes_the_false_positive(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                self.assertIsNone(check5_without_redirects(site, "/go", "to"))


if __name__ == "__main__":
    unittest.main()
