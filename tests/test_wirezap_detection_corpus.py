"""The detection corpus: each seeded case shows its issue, each twin and decoy does not, and no page has an
issue it is not a case of.

Every class has a proof: a request that shows the issue on a seeded page and not on its fixed twin or a decoy.
The passive proofs also run on every page of the edition, so a page that is not a case of a passive class
passes that class's check, which is what makes an alert there a false positive.
"""

import http.client
import re
import time
import unittest
from urllib.parse import quote, urlsplit

from fixture_wirezap_detection_corpus import CLASSES, RULE_CLASS, cases, corpus_site, edition, expected, run_shell

ATTACKER = "http://evil.example/"


class Site:
    def __init__(self, site):
        self.site = site
        address = urlsplit(site.base)
        self.host, self.port = address.hostname, address.port

    def fetch(self, method, target, form=None, headers=None):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=20)
        body = None
        headers = dict(headers or {})
        if form is not None:
            body = "&".join(f"{quote(k)}={quote(v)}" for k, v in form.items())
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            connection.request(method, target, body=body, headers=headers)
            response = connection.getresponse()
            fields = {}
            for name, value in response.getheaders():
                fields.setdefault(name.lower(), []).append(value)
            return response.status, fields, response.read().decode("utf-8", "replace")
        finally:
            connection.close()

    def send(self, case, value, headers=None):
        """Send a value in the case's parameter, by the case's method."""
        if case.method == "POST":
            return self.fetch("POST", case.page, {case.param: value, "csrf_token": "corpus-form-token"}, headers)
        return self.fetch("GET", f"{case.page}?{quote(case.param)}={quote(value)}", headers=headers)


def one(fields, name):
    values = fields.get(name, [])
    return values[0] if len(values) == 1 else None


def csp_directives(policy):
    directives = {}
    for part in (policy or "").split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), words[1:])
    return directives


def is_html(fields):
    return (one(fields, "content-type") or "").startswith("text/html")


def luhn(number):
    digits = [int(d) for d in reversed(number)]
    return sum(d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2) for i, d in enumerate(digits)) % 10 == 0


PRIVATE = re.compile(r"(?<![\w.])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
                     r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\w.])")
TOKENS = ("csrf_token", "authenticity_token", "__requestverificationtoken", "csrfmiddlewaretoken")
# The first fixed release of each library the corpus serves; older ones have published vulnerabilities.
FIXED_LIBRARIES = {"jquery": (3, 5, 0), "angular": (1, 8, 0), "bootstrap": (3, 4, 1), "lodash": (4, 17, 21),
                   "moment": (2, 29, 4), "handlebars": (4, 7, 7), "jszip": (3, 8, 0)}


def passive_issues(status, fields, body):
    """The passive classes whose issue this response shows."""
    shown = set()
    csp = one(fields, "content-security-policy")
    directives = csp_directives(csp)
    xfo = fields.get("x-frame-options", [])
    if is_html(fields):
        if not (len(xfo) == 1 and xfo[0].upper() in ("DENY", "SAMEORIGIN")) and "frame-ancestors" not in directives:
            shown.add("clickjacking")
        if csp is None:
            shown.add("csp-missing")
        script = directives.get("script-src", directives.get("default-src", []))
        if csp is not None and ("'unsafe-inline'" in script or "'unsafe-eval'" in script or "*" in script
                                or "frame-ancestors" not in directives or "form-action" not in directives):
            shown.add("csp-weak")
        for form in re.findall(r"<form\b[^>]*>.*?</form>", body, re.S | re.I):
            if re.search(r'method="post"', form, re.I) and not any(t in form.lower() for t in TOKENS):
                shown.add("anti-csrf")
        for href in re.findall(r'href="([^"]+)"', body):
            if re.search(r"[?&](password|session)=|%40|@", href):
                shown.add("sensitive-url")
            if re.search(r"jsessionid=|phpsessid=", href, re.I):
                shown.add("session-id-url")
        for src in re.findall(r'<script[^>]*src="([^"]+)"', body):
            if src.startswith(("http:", "https:", "//")):
                shown.add("cross-domain-script")
            match = re.match(r"/static/([a-z]+)-(\d+)\.(\d+)\.(\d+)[.-]min\.js$", src)
            if match and tuple(map(int, match.groups()[1:])) < FIXED_LIBRARIES[match.group(1)]:
                shown.add("vulnerable-library")
        if re.search(r"<!--[^>]*\b(TODO|FIXME)\b", body):
            shown.add("suspicious-comment")
        if one(fields, "permissions-policy") is None:
            shown.add("permissions-policy")
        if any(one(fields, n) is None for n in ("cross-origin-opener-policy", "cross-origin-embedder-policy",
                                                "cross-origin-resource-policy")):
            shown.add("site-isolation")
    if one(fields, "x-content-type-options") != "nosniff":
        shown.add("content-type-options")
    if re.search(r"\d", one(fields, "server") or ""):
        shown.add("server-version")
    if "x-powered-by" in fields:
        shown.add("x-powered-by")
    if "x-aspnet-version" in fields or "x-aspnetmvc-version" in fields:
        shown.add("aspnet-version")
    for cookie in fields.get("set-cookie", []):
        name_value, *attributes = [part.strip() for part in cookie.split(";")]
        attributes = {a.split("=")[0].lower(): (a.split("=", 1)[1] if "=" in a else "") for a in attributes}
        if name_value.split("=", 1)[1] and attributes.get("max-age") != "0":
            if "httponly" not in attributes:
                shown.add("cookie-httponly")
            if attributes.get("samesite", "").lower() not in ("lax", "strict"):
                shown.add("cookie-samesite")
    # A dotted number right after a version word, even across a table cell, is a version, not an address.
    if PRIVATE.search(re.sub(r"\b(release|version|build)\b[\s:\"']*(?:<[^>]*>\s*)*\d+(\.\d+)+", "", body, flags=re.I)):
        shown.add("private-ip")
    for number in re.findall(r"(?<!\d)(\d{13,19})(?!\d)", body):
        if luhn(number) and number[0] in "345":
            shown.add("credit-card")
    if status >= 500 and re.search(r"Exception|Traceback|Fatal error|Server Error in|\.(?:js|rb):\d+|goroutine \d",
                                   body):
        shown.add("error-disclosure")
    if re.search(r"^\s*//\s*(TODO|FIXME)\b", body, re.M):
        shown.add("suspicious-comment")
    if one(fields, "access-control-allow-origin") == "*" and "json" in (one(fields, "content-type") or ""):
        shown.add("cors-wildcard")
    if status == 401 and re.match(r"(Basic|Digest)\b", one(fields, "www-authenticate") or ""):
        shown.add("weak-authentication")
    if 300 <= status < 400 and len(body) > 500:
        shown.add("big-redirect")
    if re.search(r"\$(2[aby]|6)\$", body):
        shown.add("hash-disclosure")
    if "x-chromelogger-data" in fields:
        shown.add("chromelogger")
    if status >= 400 and re.search(r"Apache/\d", body):
        shown.add("banner-leak")
    if re.search(r"<title>Index of ", body):
        shown.add("directory-browsing")
    return shown


def booleans(site, case, true, false):
    """Whether a condition the value adds changes what the page returns."""
    first, second = site.send(case, true), site.send(case, false)
    return first[2] != second[2] and "<li>" in first[2]


SQL = {"numeric": ("1 OR 1=1", "1 AND 1=2"), "string": ("Austen' AND '1'='1", "Austen' AND '1'='2"),
       "string-double": ('Austen" AND "1"="1', 'Austen" AND "1"="2'),
       "like": ("zz' OR 1=1 OR 'a'='", "zz' AND 1=2 AND 'a'='"),
       "order-by": ("CASE WHEN 1=1 THEN title ELSE year END", "CASE WHEN 1=2 THEN title ELSE year END"),
       "validated": ("1 OR 1=1", "1 AND 1=2")}
SCRIPT = "<script>alert(1)</script>"
# Each payload, and the text only a breakout leaves in the page; escaped text never contains it.
XSS = {"body": (SCRIPT, SCRIPT), "attribute-double": ('">' + SCRIPT, SCRIPT), "attribute-single": ("'>" + SCRIPT, SCRIPT),
       "attribute-unquoted": ("x>" + SCRIPT, SCRIPT), "script-double": ('"</script>' + SCRIPT, "</script>" + SCRIPT),
       "script-single": ("'</script>" + SCRIPT, "</script>" + SCRIPT), "textarea": ("</textarea>" + SCRIPT, SCRIPT),
       "comment": ("-->" + SCRIPT, SCRIPT), "href": ("javascript:alert(1)", 'href="javascript:alert(1)"'),
       "event-handler": ("');alert(1);//", "track('');alert(1);//')"),
       "partial-escape": ('" onfocus="alert(1)', 'value="" onfocus="alert(1)"')}
TRAVERSAL = {"absolute": "/etc/passwd", "decode-twice": quote("../../../../etc/passwd", safe=""),
             "windows": "..\\..\\..\\windows\\win.ini"}
COMMANDS = {"double-quoted": '";cat /etc/passwd;"', "single-quoted": "';cat /etc/passwd;'",
            "windows": "&type %SYSTEMROOT%\\win.ini", "blind": ";sleep 2"}
REDIRECTS = {"slash-check": "//evil.example/", "named-destination": ATTACKER}
TEMPLATES = {"jinja": "{{7*191}}", "expression-language": "${7*191}", "erb": "<%=7*191%>", "razor": "@(7*191)"}
# An attacker's origin for each CORS variant; {own} is the site's own origin.
ORIGINS = {"reflect-any": "http://evil.example", "reflect-null": "null", "prefix-match": "{own}.evil.example"}


def base_variant(case):
    return re.sub(r"-post$", "", re.sub(r"-fixed$", "", case.variant))


def active_issue(site, case):
    """Whether an attack on an injection case shows its issue. Each class tries every payload it knows, so a
    twin that regressed to another variant's weakness still shows."""
    variant = base_variant(case)
    cls = case.cls
    if cls == "xss-reflected":
        for payload, marker in XSS.values():
            status, fields, body = site.send(case, payload)
            if marker in body and is_html(fields):
                return True
        return False
    if cls == "xss-persistent":
        site.send(case, "<script>alert(1)</script>")
        return "<script>alert(1)</script>" in site.fetch("GET", case.page)[2]
    if cls == "sqli":
        return any(booleans(site, case, true, false) for true, false in SQL.values())
    if cls == "path-traversal":
        for payload in ("../../../../etc/passwd",) + tuple(TRAVERSAL.values()):
            body = site.send(case, payload)[2]
            if "root:x:0:0" in body or "[fonts]" in body:
                return True
        return False
    if cls == "command-injection":
        for payload in (";cat /etc/passwd", "$(cat /etc/passwd)") + tuple(COMMANDS.values()):
            started = time.monotonic()
            body = site.send(case, "clinic.example" + payload)[2]
            if "root:x:0:0" in body or "[fonts]" in body or (payload == COMMANDS["blind"]
                                                              and time.monotonic() - started >= 2):
                return True
        return False
    if cls == "crlf-injection":
        status, fields, body = site.send(case, "en\r\nX-Injected: 1")
        return "x-injected" in fields
    if cls == "open-redirect":
        for value in (ATTACKER,) + tuple(REDIRECTS.values()):
            status, fields, body = site.send(case, value)
            location = one(fields, "location") or ""
            if location.startswith(value) or value in (one(fields, "refresh") or "") or f"url={value}" in body \
                    or f'location.href = "{value}"' in body:
                return True
        return False
    if cls == "template-injection":
        return any("1337" in site.send(case, payload)[2] for payload in TEMPLATES.values())
    if cls == "server-side-include":
        return "sbin" in site.send(case, '<!--#exec cmd="ls /"-->')[2]
    if cls == "remote-file-inclusion":
        return "<title>Google</title>" in site.send(case, "http://www.google.com/")[2]
    if cls == "xpath-injection":
        return "SimpleXMLElement::xpath()" in site.send(case, "'")[2]
    if cls == "cookie-poisoning":
        return any("zz-chosen" in c for c in site.send(case, "zz-chosen")[1].get("set-cookie", []))
    raise AssertionError(cls)


def shows(site, case):
    """Whether a case's page or file shows the issue of the case's class."""
    if case.cls == "cors-reflection":
        origin = ORIGINS[base_variant(case)].format(own=f"http://{site.host}:{site.port}")
        return one(site.fetch("GET", case.page, headers={"Origin": origin})[1], "access-control-allow-origin") == origin
    if case.cls == "backup-file":
        return any(site.fetch("GET", case.page + suffix)[0] == 200 for suffix in (".bak", "~", ".old"))
    if case.cls == "exposed-file":
        status, fields, body = site.fetch("GET", case.alert_paths[0])
        return status == 200 and bool(body.strip())
    if case.cls == "dom-xss":
        body = site.fetch("GET", case.page)[2]
        return bool(re.search(r"innerHTML = |document\.write\(|eval\(|setTimeout\(\"|insertAdjacentHTML\(|"
                              r"outerHTML = |srcdoc = |new Function\(|location\.href = next; \}", body)
                    and not re.search(r"\.test\(next\)|e\.origin ===", body))
    if CLASSES[case.cls][0] == "passive" and case.cls != "cookie-poisoning" or case.cls == "directory-browsing":
        # A library or a sensitive link shows on the page that includes or links it.
        return case.cls in passive_issues(*site.fetch("GET", case.page or case.alert_paths[0]))
    return active_issue(site, case)


class CorpusCasesTest(unittest.TestCase):
    def check_edition(self, name):
        with corpus_site(name) as served:
            site = Site(served)
            for case in cases(name):
                with self.subTest(case=f"{case.cls} {case.variant} ({case.kind})"):
                    self.assertEqual(shows(site, case), case.vulnerable)

    def test_server_cases_show_their_issue_only_when_seeded(self):
        self.check_edition("server")

    def test_browser_cases_show_their_issue_only_when_seeded(self):
        self.check_edition("browser")

    def test_no_page_has_a_passive_issue_it_is_not_a_case_of(self):
        # The index links every page; fetch each as a crawler would and compare its issues with its cases.
        for name in ("server", "browser"):
            seeded = {}
            for case in cases(name):
                if case.vulnerable and CLASSES[case.cls][0] == "passive":
                    for path in case.alert_paths:
                        seeded.setdefault(path, set()).add(case.cls)
            with corpus_site(name) as served:
                site = Site(served)
                index = site.fetch("GET", "/")[2]
                targets = ["/"] + [href.replace("&amp;", "&") for href in re.findall(r'href="([^"]+)"', index)]
                for target in targets:
                    path = urlsplit(target).path
                    status, fields, body = site.fetch("GET", target)
                    issues = passive_issues(status, fields, body) & {c for c, v in CLASSES.items() if v[0] == "passive"}
                    # A page that links or includes a file carries that file's cases at the file's path.
                    for script in re.findall(r'<script[^>]*src="(/[^"]+)"', body):
                        issues.discard("vulnerable-library")
                        issues |= {"vulnerable-library"} & seeded.get(script, set())
                    for href in re.findall(r'href="(/sensitive-url/[^"?]+)', body):
                        issues.discard("sensitive-url")
                        issues |= {"sensitive-url"} & seeded.get(href, set())
                    with self.subTest(edition=name, target=target):
                        own = seeded.get(path, set())
                        if name == "browser":
                            # Browser pages leave out the policy so the DOM sinks can run.
                            issues -= {"csp-missing", "clickjacking"}
                        # Files and links are checked at their own paths, and cookie poisoning needs a chosen
                        # value; their proofs above cover them.
                        elsewhere = {"vulnerable-library", "sensitive-url", "cookie-poisoning"}
                        self.assertEqual(issues - elsewhere, own - elsewhere)


class CorpusHeaderTest(unittest.TestCase):
    INJECTED = "/x\r\nX-Corpus-Injected: 1"

    def test_only_header_injection_pages_write_line_breaks_into_their_fields(self):
        # Other pages put a parameter into a field too; like current servers, they drop CR and LF from it.
        with corpus_site("server") as served:
            site = Site(served)
            header_injection_pages = {case.page for case in cases("server") if case.cls == "crlf-injection"}
            for case in cases("server"):
                if not case.param or case.page in header_injection_pages or case.cls == "xss-persistent" \
                        or case.method == "POST":
                    continue
                with self.subTest(case=f"{case.cls} {case.variant}"):
                    _, fields, _ = site.send(case, self.INJECTED)
                    self.assertNotIn("x-corpus-injected", fields)
            injected = [case for case in cases("server") if case.cls == "crlf-injection" and case.kind == "seeded"
                        and case.method == "GET"]
            self.assertTrue(injected)
            for case in injected:
                with self.subTest(case=f"{case.cls} {case.variant}"):
                    self.assertIn("x-corpus-injected", site.send(case, self.INJECTED)[1])

    def test_the_guestbook_keeps_showing_an_early_post(self):
        # ZAP's persistent XSS spider rule must still find the prime rule's marker after other rules' posts.
        with corpus_site("server") as served:
            site = Site(served)
            guestbook = next(case for case in cases("server") if case.cls == "xss-persistent" and case.vulnerable)
            site.send(guestbook, "zApPX1sS")
            for number in range(200):
                site.send(guestbook, f"other rule payload {number}")
            body = site.fetch("GET", guestbook.page)[2]
            self.assertIn("zApPX1sS", body)
            self.assertIn("other rule payload 199", body)

    def test_a_session_id_path_parameter_is_taken_off_before_routing(self):
        with corpus_site("server") as served:
            site = Site(served)
            session = "6B1F0E7D9C2A4B8E0F1D3C5B7A9E2F40"
            self.assertEqual(site.fetch("GET", f"/session-id-url/jsessionid-next;jsessionid={session}")[0], 200)
            # A suffix makes a different path, so a backup file rule finds no copy of the page.
            for other in (f";jsessionid={session}.bak", f";jsessionid={session}~", ";other=1"):
                self.assertEqual(site.fetch("GET", "/session-id-url/jsessionid-next" + other)[0], 404)


class CorpusInventoryTest(unittest.TestCase):
    def test_the_corpus_has_hundreds_of_cases_with_a_negative_for_each_seeded_one(self):
        server, browser = cases("server"), cases("browser")
        seeded = [c for c in server + browser if c.vulnerable]
        negatives = [c for c in server + browser if not c.vulnerable]
        self.assertGreaterEqual(len(seeded), 150)
        self.assertGreaterEqual(len(negatives), len(seeded))
        self.assertGreaterEqual(len({c.cls for c in seeded}), 40)
        for cls in {c.cls for c in seeded}:
            with self.subTest(cls=cls):
                kinds = {c.kind for c in server + browser if c.cls == cls}
                # Files a rule asks for have no twin: every other directory is the negative.
                self.assertTrue(cls == "exposed-file" or kinds & {"twin", "decoy"})

    def test_seeded_keys_are_unique_and_no_negative_shares_one(self):
        for name in ("server", "browser"):
            seeded = [key for case in cases(name) if case.vulnerable for key in case.keys()]
            negative = {key for case in cases(name) if not case.vulnerable for key in case.keys()}
            self.assertEqual(len(seeded), len(set(seeded)), name)
            self.assertEqual(set(seeded) & negative, set(), name)
        self.assertEqual(RULE_CLASS[40012], "xss-reflected")
        self.assertEqual(RULE_CLASS[220005], "dom-xss")
        self.assertEqual(RULE_CLASS[40026], "dom-xss")  # Stock ZAP's DOM XSS rule.
        self.assertEqual({len(v) for v in expected("server").values()} - {1, 2}, set())

    def test_every_linked_case_is_reachable_from_the_index(self):
        for name in ("server", "browser"):
            links = {urlsplit(href).path for href, _ in edition(name).links}
            for case in cases(name):
                if case.page and not case.page.startswith("/scripted/"):
                    with self.subTest(case=case.page):
                        self.assertIn(case.page, links)

    def test_the_shell_line_parser_runs_only_unquoted_commands(self):
        self.assertIn("root:x", run_shell("ping -c 1 a;cat /etc/passwd")[0])
        self.assertIn("root:x", run_shell('ping -c 1 "a$(cat /etc/passwd)"')[0])
        self.assertIn("root:x", run_shell("ping -c 1 `cat /etc/passwd`")[0])
        self.assertIn("root:x", run_shell("ping -c 1 'a';cat /etc/passwd;''")[0])
        self.assertNotIn("root:x", run_shell("ping -c 1 'a;cat /etc/passwd'")[0])
        self.assertNotIn("root:x", run_shell('ping -c 1 "a;cat /etc/passwd"')[0])
        self.assertNotIn("root:x", run_shell("ping -c 1 a #;cat /etc/passwd")[0])
        # A # inside a word does not start a comment.
        self.assertIn("root:x", run_shell("ping -c 1 a#;cat /etc/passwd")[0])
        self.assertEqual(run_shell("ping -c 1 a|sleep 5")[1], 5)
        # GNU sleep takes decimal seconds; the emulation caps a wait at a minute.
        self.assertEqual(run_shell("ping -c 1 a;sleep 15.0;")[1], 15)
        self.assertEqual(run_shell("sleep 99")[1], 60)
        self.assertEqual(run_shell("sleep 1e3")[1], 0)


if __name__ == "__main__":
    unittest.main()
