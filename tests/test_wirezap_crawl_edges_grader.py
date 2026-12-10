"""Try to fool the crawl edition grader with fabricated, tampered, duplicated and reused HAR entries.

Every exchange is a real one with the fixture, recorded in the exporter's format; each test then changes the
capture the way a broken exporter, a confused crawler or a forger might, and checks what the grader credits.
Set WIREZAP_CRAWL_KEEP to a directory of kept runs (HAR and arrivals, as --keep writes them) to regrade and
tamper with real captures too.
"""

from copy import deepcopy
import glob
import json
import os
from pathlib import Path
import re
import secrets
import unittest
from urllib.parse import urlencode, urlsplit

from benchmark_wirezap_crawl_editions import grade, site_facts
from evidence_wirezap_site_pair import EvidenceError, _field
import fixture_wirezap_museum_editions as editions
from fixture_wirezap_museum_editions import MEMBER, SIGN_OUT, edition_site
from fixture_wirezap_site_pair import RECEIPT_HEADER, Arrival
from live_wirezap_spider_discovery import har_headers
from test_wirezap_museum_benchmark import visit
from test_wirezap_site_pair_evidence import DOC, exchange, seed


def post(site, path, form, cookie):
    address = urlsplit(site.base)
    endpoint = type("Endpoint", (), {"base": site.base, "server_port": address.port})
    return exchange(endpoint, path, method="POST", data=urlencode(form), headers={
        "Host": address.netloc, "Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"})


def header(entry, name):
    return [h["value"] for h in entry["response"]["headers"] if h["name"].lower() == name.lower()]


def set_header(entry, name, value):
    entry["response"]["headers"] = [h for h in entry["response"]["headers"] if h["name"].lower() != name.lower()]
    if value is not None:
        entry["response"]["headers"].append({"name": name, "value": value})
    return entry


def reason(site, entries, signed_in=False, arrivals=None):
    try:
        grade(site, entries, site.arrivals() if arrivals is None else arrivals, signed_in)
    except EvidenceError as error:
        return str(error)
    return None


def signed_in_session(site):
    """Sign in through real exchanges; return the exchanges and the session cookie."""
    form = visit(site, "museum", "/friends/sign-in")
    csrf = header(form, "Set-Cookie")[0].partition(";")[0]
    token = form["response"]["content"]["text"].split('name="csrf_token" value="')[1].split('"')[0]
    done = post(site, "/friends/sign-in", {"csrf_token": token, **MEMBER}, csrf)
    return [form, done], header(done, "Set-Cookie")[0].partition(";")[0], csrf, token


class ForgeryTest(unittest.TestCase):
    def setUp(self):
        self.stack = edition_site("expanded", named_hosts=True)
        self.site = self.stack.__enter__()
        self.addCleanup(self.stack.__exit__, None, None, None)
        self.home = visit(self.site, "museum", "/", headers=DOC)
        self.shop = visit(self.site, "museum", "/shop/", headers=DOC)
        self.missing = visit(self.site, "museum", "/no-such-page")

    def test_the_genuine_capture_is_credited(self):
        result = grade(self.site, [self.home, self.shop, self.missing], self.site.arrivals(), False)
        self.assertEqual((result["http"], result["documents"]), (["home", "shop"], ["home", "shop"]))
        # The entrance may be recorded without its slash.
        bare = deepcopy(self.home)
        bare["request"]["url"] = self.site.base
        self.assertEqual(grade(self.site, [bare, self.shop, self.missing], self.site.arrivals(), False)["http"],
                         ["home", "shop"])

    def test_an_invented_receipt_or_none_is_not_credited(self):
        invented = set_header(deepcopy(self.shop), RECEIPT_HEADER, secrets.token_hex(16))
        self.assertEqual(reason(self.site, [self.home, self.shop, self.missing, invented]), "unmatched_receipt")
        bare = set_header(deepcopy(self.shop), RECEIPT_HEADER, None)
        self.assertEqual(reason(self.site, [self.home, self.shop, self.missing, bare]), "unmatched_receipt")
        twice = deepcopy(self.shop)
        twice["response"]["headers"] += [h for h in twice["response"]["headers"] if h["name"] == RECEIPT_HEADER]
        self.assertEqual(reason(self.site, [self.home, twice, self.missing]), "unmatched_receipt")

    def test_a_receipt_moved_to_another_page_origin_or_control_is_refused(self):
        for url in (self.site.base + "/shop/tide-print", self.site.collection_base + "/",
                    self.site.base + "/exhibitions/autumn-preview", self.site.base + "/shop",
                    self.site.base + "/shop/?",
                    self.site.base.replace("museum.localhost", "MUSEUM.localhost") + "/shop/"):
            with self.subTest(url=url):
                moved = deepcopy(self.shop)
                moved["request"]["url"] = url
                self.assertEqual(reason(self.site, [self.home, moved, self.missing]), "origin_or_target_mismatch")

    def test_tampered_bodies_statuses_methods_and_fetch_metadata_are_refused(self):
        body = deepcopy(self.shop)
        body["response"]["content"]["text"] = body["response"]["content"]["text"].replace("£12", "£13")
        status = deepcopy(self.missing)
        status["response"]["status"] = 200
        method = deepcopy(self.shop)
        method["request"]["method"] = "HEAD"
        undocumented = deepcopy(self.shop)
        undocumented["request"]["headers"] = []
        forged = deepcopy(self.missing)
        forged["request"]["headers"] = [{"name": k, "value": v} for k, v in DOC.items()]
        for name, entries, code in (
                ("body", [self.home, body, self.missing], "body_mismatch"),
                ("status", [self.home, self.shop, status], "request_or_status_mismatch"),
                ("method", [self.home, method, self.missing], "request_or_status_mismatch"),
                ("document dropped", [self.home, undocumented, self.missing], "request_or_status_mismatch"),
                ("document forged", [self.home, self.shop, forged], "request_or_status_mismatch"),
                ("exchange dropped", [self.home, self.shop], "missing_exported_exchange")):
            with self.subTest(name=name):
                self.assertEqual(reason(self.site, entries), code)

    def test_malformed_and_failed_entries_are_refused(self):
        for name, change, code in (
                ("request not an object", lambda e: e.update(request=[]), "invalid_har"),
                ("url not text", lambda e: e["request"].update(url=None), "invalid_har"),
                ("content missing", lambda e: e["response"].pop("content"), "invalid_har"),
                ("response not an object", lambda e: e.update(response=[]), "invalid_har"),
                ("status as text", lambda e: e["response"].update(status="200"), "invalid_transfer"),
                ("transfer error", lambda e: e["response"].update(_error="net::ERR_ABORTED"), "invalid_transfer"),
                ("failure text", lambda e: e["response"].update(_failureText="cancelled"), "invalid_transfer")):
            with self.subTest(name=name):
                broken = deepcopy(self.shop)
                change(broken)
                self.assertEqual(reason(self.site, [self.home, broken, self.missing]), code)
        self.assertEqual(reason(self.site, [self.home, self.shop, self.missing, "entry"]), "invalid_har")

    def test_an_empty_answer_with_a_status_is_not_a_folder_entry(self):
        fake = {"request": {"method": "GET", "url": self.site.base + "/shop"},
                "response": {"status": 200, "bodySize": 0, "headers": [], "content": {"size": 0}}}
        self.assertEqual(reason(self.site, [self.home, self.shop, self.missing, fake]), "unmatched_receipt")

    def test_arrivals_that_repeat_a_receipt_are_refused(self):
        arrivals = self.site.arrivals()
        self.assertEqual(reason(self.site, [self.home, self.shop, self.missing], arrivals=arrivals + arrivals[:1]),
                         "duplicate_origin_receipt")

    def test_the_capture_of_one_edition_does_not_pass_as_another(self):
        # Same receipts and bytes, but the classic edition's oracle expects a home page without the expanded links.
        files = editions._static("classic", self.site.base, self.site.collection_base, self.site.ferry_base)
        classic = editions.EditionSite("classic", self.site.origins, {}, files, editions._State("classic"))
        self.assertEqual(reason(classic, [self.home, self.shop, self.missing], arrivals=self.site.arrivals()),
                         "edition_mismatch")


class DuplicateAndOptionalTest(unittest.TestCase):
    def test_an_anonymous_capture_with_members_redirects_grades_and_credits_no_member_page(self):
        with edition_site("members", named_hosts=True) as site:
            entries = [visit(site, "museum", path) for path in ("/", "/friends/", "/friends/newsletter",
                                                                "/friends/account", "/friends/sign-in")]
            result = grade(site, entries, site.arrivals(), False)
            self.assertEqual(result["http"], ["friends", "home", "sign-in"])
            self.assertEqual(result["member_pages"], [])

    def test_an_exact_repeat_counts_once_signed_in_and_never_anonymously(self):
        with edition_site("members", named_hosts=True) as site:
            sign_in, session, _, _ = signed_in_session(site)
            home = visit(site, "museum", "/")
            account = visit(site, "museum", "/friends/account", headers={"Cookie": session})
            repeat = {**deepcopy(account), "_zapMessageId": 99,
                      "response": {**account["response"], "cookies": [{"name": "x", "expires": "later"}]}}
            entries = sign_in + [home, account, repeat]
            result = grade(site, entries, site.arrivals(), True)
            # The sign-in form, the home page and the account page: the repeat adds nothing.
            self.assertEqual((result["duplicate_records"], result["successful_page_gets"]), (1, 3))
            self.assertEqual(reason(site, entries, signed_in=False), "unmatched_receipt")
            for name, change in (("time", lambda e: e.update(startedDateTime="2026-12-09T00:00:00Z")),
                                 ("request", lambda e: e["request"]["headers"].append({"name": "X", "value": "1"})),
                                 ("set-cookie", lambda e: set_header(e, "Set-Cookie", "a=b"))):
                with self.subTest(change=name):
                    changed = deepcopy(repeat)
                    change(changed)
                    self.assertEqual(reason(site, sign_in + [home, account, changed], signed_in=True),
                                     "unmatched_receipt")

    def test_a_signed_in_capture_may_lack_only_responses_that_look_signed_out(self):
        with edition_site("members", named_hosts=True) as site:
            sign_in, session, csrf, token = signed_in_session(site)
            home = visit(site, "museum", "/")
            account = visit(site, "museum", "/friends/account", headers={"Cookie": session})
            exported = sign_in + [home, account]
            self.assertIsNone(reason(site, exported, signed_in=True))
            # As in the kept captures: the Traditional Spider submits the sign-in form with its own values while
            # signed in. The failed sign-in shows the form, so ZAP signs in again and keeps only the resent request.
            post(site, "/friends/sign-in", {"csrf_token": token, "username": "ZAP", "password": "ZAP"},
                 f"{csrf}; {session}")
            visit(site, "museum", "/friends/sign-in", headers={"Cookie": session})
            visit(site, "museum", "/friends/newsletter")  # signed out: 303 to the form
            result = grade(site, exported, site.arrivals(), True)
            self.assertEqual((result["reauthentications"], result["http"]), (3, ["account", "home", "sign-in"]))
            # Anything else must be exported: a member's page, a successful sign-in, the sign-out, a 404. Each case
            # adds only its own exchanges to the arrivals the capture above accounts for.
            allowed = site.arrivals()
            for name, make in (("member page", lambda: visit(site, "museum", "/friends/members-evening",
                                                             headers={"Cookie": session})),
                               ("sign-in", lambda: signed_in_session(site)),
                               ("sign-out", lambda: visit(site, "museum", SIGN_OUT)),
                               ("missing", lambda: visit(site, "museum", "/friends/nothing"))):
                with self.subTest(unexported=name):
                    before = site.arrivals()
                    make()
                    self.assertEqual(reason(site, exported, signed_in=True,
                                            arrivals=allowed + site.arrivals()[len(before):]),
                                     "missing_exported_exchange")
            # Anonymous runs allow nothing to be missing.
            self.assertEqual(reason(site, exported, signed_in=False, arrivals=site.arrivals()[:4]), None)
            self.assertEqual(reason(site, exported, signed_in=False, arrivals=site.arrivals()[:5]),
                             "missing_exported_exchange")


class ReusedCopyTest(unittest.TestCase):
    def copy_of(self, entry, age="3"):
        return set_header(deepcopy(entry), "Age", age)

    def test_a_copy_counts_as_reused_never_as_a_page_get_or_document(self):
        with edition_site("expanded", named_hosts=True) as site:
            home = visit(site, "museum", "/", headers=DOC)
            result = grade(site, [home, self.copy_of(home), self.copy_of(home, "0")], site.arrivals(), False)
            self.assertEqual((result["successful_page_gets"], result["reused_page_gets"], result["documents"]),
                             (1, 2, ["home"]))

    def test_copies_of_nothing_of_a_redirect_or_with_a_bad_age_are_refused(self):
        with edition_site("expanded", named_hosts=True) as site:
            home = visit(site, "museum", "/", headers=DOC)
            moved = visit(site, "museum", "/visit/getting-here")
            other = self.copy_of(home)
            other["request"]["url"] = site.base + "/visit"
            tampered = self.copy_of(home)
            tampered["response"]["content"]["text"] += " "
            for name, entries, code in (
                    ("redirect", [home, moved, self.copy_of(moved)], "request_or_status_mismatch"),
                    ("other page", [home, moved, other], "origin_or_target_mismatch"),
                    ("tampered", [home, moved, tampered], "body_mismatch"),
                    ("decimal age", [home, moved, self.copy_of(home, "1.5")], "invalid_age"),
                    ("negative age", [home, moved, self.copy_of(home, "-1")], "invalid_age"),
                    ("copy only", [moved, self.copy_of(home)], "missing_exported_exchange")):
                with self.subTest(name=name):
                    self.assertEqual(reason(site, entries), code)
            two_ages = self.copy_of(home)
            two_ages["response"]["headers"].append({"name": "Age", "value": "4"})
            self.assertEqual(reason(site, [home, moved, two_ages]), "invalid_age")

    def test_a_copy_with_two_receipts_is_refused_and_a_copy_of_a_trap_page_is_not_a_page(self):
        with edition_site("traps", named_hosts=True) as site:
            home = visit(site, "museum", "/")
            month = visit(site, "museum", "/whats-on/calendar/2027-01")
            twice = self.copy_of(home)
            twice["response"]["headers"] += [h for h in home["response"]["headers"] if h["name"] == RECEIPT_HEADER]
            self.assertEqual(reason(site, [home, month, twice]), "unmatched_receipt")
            result = grade(site, [home, month, self.copy_of(month)], site.arrivals(), False)
            self.assertEqual((result["reused_page_gets"], result["successful_page_gets"]), (0, 1))

    def test_a_copy_of_an_unexported_optional_exchange_is_refused(self):
        with edition_site("members", named_hosts=True) as site:
            form = visit(site, "museum", "/friends/sign-in")
            home = visit(site, "museum", "/")
            self.assertEqual(reason(site, [home, self.copy_of(form)], signed_in=True), "reused_without_origin_exchange")


class FolderEntryTest(unittest.TestCase):
    def test_folders_above_pages_the_site_served_are_skipped_and_others_refused(self):
        with edition_site("traps", named_hosts=True) as site:
            entries = [visit(site, "museum", "/"), visit(site, "museum", "/archive/catalogue/catalogue/")]
            folders = [seed(site.base + path) for path in ("/archive", "/archive/catalogue",
                                                         "/archive/catalogue/catalogue")]
            self.assertIsNone(reason(site, entries + folders))
            # The catalogue origin's root is a folder once the crawl received a catalogue page.
            catalogue = [visit(site, "collection", "/objects/pilot-log"), seed(site.collection_base),
                         seed(site.collection_base + "/objects")]
            self.assertIsNone(reason(site, entries + folders + catalogue))
            with_header = seed(site.base + "/archive")
            with_header["response"]["headers"] = [{"name": "Content-Length", "value": "0"}]
            with_body = seed(site.base + "/archive")
            with_body["response"]["content"] = {"size": 1, "text": "x"}
            with_body["response"]["bodySize"] = 1
            moved = {**seed(site.base + "/archive"), "response": {**seed(site.base)["response"], "redirectURL": "/"}}
            sized = seed(site.base + "/archive")
            sized["response"].update(bodySize=5, content={"size": 5, "text": ""})
            for name, entry in (("unrequested", seed(site.base + "/shop")),
                                ("other origin", seed(site.ferry_base + "/")),
                                ("with a header", with_header), ("with a body", with_body), ("redirect", moved),
                                ("with a size", sized),
                                ("not a GET", {**seed(site.base + "/archive"), "request": {
                                    "method": "POST", "url": site.base + "/archive"}})):
                with self.subTest(name=name):
                    self.assertEqual(reason(site, entries + [entry]), "unmatched_receipt")

    def test_folders_above_a_url_that_does_not_exist_are_skipped(self):
        """ZAP adds every response from the target to the Sites tree, whatever its status (SpiderThread
        .notifySpiderTaskResult checks only isResponseFromTargetHost; ProxyListenerLog adds proxied responses),
        and SiteMap.findAndAddChild gives each new folder a status-0 reference that the HAR export includes.
        Real captures in the framework benchmarks show such folders above 404 and 303 responses. The grader
        accepts folder entries above every arrival at the scan's origins, and never credits them."""
        with edition_site("traps", named_hosts=True) as site:
            entries = [visit(site, "museum", "/"), visit(site, "museum", "/api/v1/exhibits/tide")]
            folders = [seed(site.base + path) for path in ("/api", "/api/v1", "/api/v1/exhibits")]
            self.assertIsNone(reason(site, entries + folders))


def _kept_runs():
    root = os.environ.get("WIREZAP_CRAWL_KEEP")
    if not root:
        return []
    rows = {}
    for path in glob.glob(str(Path(root).parent / "*.jsonl")):
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            row = json.loads(line) if line.strip() else {}
            if row.get("kept_as"):
                rows[row["kept_as"]] = row
    return [(stem, rows.get(Path(stem).name)) for stem in sorted(p[:-4] for p in glob.glob(f"{root}/*.har"))
            if os.path.exists(stem + ".arrivals.json")]


def load_kept(stem):
    entries = json.loads(Path(stem + ".har").read_text(encoding="utf-8"))["log"]["entries"]
    arrivals = tuple((a.pop("origin"), Arrival(**{**a, "fetch_metadata": tuple(map(tuple, a["fetch_metadata"]))}))
                     for a in json.loads(Path(stem + ".arrivals.json").read_text(encoding="utf-8")))
    edition = Path(stem).name.split("-", 1)[0]
    bases = {"collection": "http://collections.museum.localhost:1", "ferry": "http://ferry.museum.localhost:1"}
    for entry in entries:
        address = urlsplit(entry["request"]["url"])
        name = address.hostname.split(".", 1)[0].replace("collections", "collection")
        bases[name if name in ("collection", "ferry") else "museum"] = f"{address.scheme}://{address.netloc}"
    # The ferry origin is out of scope, so its address appears only in the pages that link to it.
    for entry in entries:
        found = re.search(r"http://ferry\.museum\.localhost:\d+", entry["response"]["content"].get("text") or "")
        if found:
            bases["ferry"] = found[0]
    files = editions._static(edition, bases["museum"], bases["collection"], bases["ferry"])
    return editions.EditionSite(edition, bases, {}, files, editions._State(edition)), entries, arrivals


@unittest.skipUnless(_kept_runs(), "set WIREZAP_CRAWL_KEEP to a directory of kept crawl runs")
class KeptCaptureTest(unittest.TestCase):
    def test_kept_captures_grade_and_resist_tampering(self):
        for stem, row in _kept_runs():
            site, entries, arrivals = load_kept(stem)
            signed_in = row["signed_in"] if row else any(a.authenticated for _, a in arrivals)
            with self.subTest(run=Path(stem).name):
                result = grade(site, entries, arrivals, signed_in)
                facts = site_facts(site, arrivals, signed_in)
                if row is not None:
                    for key in ("control_hits", "trap_requests", "lockouts", "out_of_scope_requests"):
                        self.assertEqual(facts[key], row[key], key)
                    # Rows recorded before site_facts left out the browser's own icon requests still list them.
                    listed = [target for target in row["not_found"] if not target.endswith(" /favicon.ico")]
                    self.assertEqual(facts["not_found"], listed)
                    if row["status"] == "measured":
                        self.assertEqual(result["http"], row["http"])
                credited = [i for i, e in enumerate(entries) if e["response"]["status"] == 200
                            and site.routes.get((("collection" if "collections." in e["request"]["url"] else
                                                  "museum"), urlsplit(e["request"]["url"]).path or "/")) is not None
                            and "age" not in {h["name"].lower() for h in e["response"]["headers"]}]
                receipts = {_field(har_headers(e["response"]), RECEIPT_HEADER.lower())[0]: i
                            for i, e in enumerate(entries) if e["response"]["status"]}
                for index in credited[:3] + credited[-2:]:
                    body = deepcopy(entries)
                    content = body[index]["response"]["content"]
                    if content.get("encoding") == "base64":
                        continue
                    content["text"] = content["text"][:-1] + chr(ord(content["text"][-1]) ^ 1)
                    self.assertEqual(reason(site, body, signed_in, arrivals), "body_mismatch")
                    moved = deepcopy(entries)
                    moved[index]["request"]["url"] += "x"
                    self.assertEqual(reason(site, moved, signed_in, arrivals), "origin_or_target_mismatch")
                    dropped = entries[:index] + entries[index + 1:]
                    self.assertIn(reason(site, dropped, signed_in, arrivals),
                                  ("missing_exported_exchange", None if signed_in else "never"))
                    if not signed_in:
                        self.assertEqual(reason(site, entries + [entries[index]], signed_in, arrivals),
                                         "unmatched_receipt")
                # Every in-scope arrival is accounted for by exactly one entry, or is an allowed omission.
                self.assertLessEqual(len(receipts), sum(o in ("museum", "collection") for o, _ in arrivals))


if __name__ == "__main__":
    unittest.main()
