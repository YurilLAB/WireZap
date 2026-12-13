"""The clinic editions seed, fix or imitate their issues, and the clinic gate flags regressions."""

from collections import deque
import http.client
import io
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import quote, urlencode, urljoin, urlsplit

from benchmark_wirezap_detection import edition_plan, edition_score
import check_wirezap_clinic_gate as gate
from fixture_wirezap_clinic_editions import (
    ACTIVE, EDITIONS, EXPECTED, PASSIVE, PATIENT, PORTAL, SIGN_OUT, SIGNED_IN_MARK, SIGNED_OUT_MARK, clinic_site,
    negatives, pages,
)


class Visitor:
    """A client with a cookie jar."""

    def __init__(self, site):
        self.site, self.cookies = site, {}

    def fetch(self, target, method="GET", form=None, headers=None):
        address = urlsplit(self.site.base)
        connection = http.client.HTTPConnection(address.hostname, address.port, timeout=5)
        fields = dict(headers or {})
        if self.cookies:
            fields["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        body = None
        if form is not None:
            body = urlencode(form)
            fields["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            connection.request(method, target, body=body, headers=fields)
            response = connection.getresponse()
            payload = response.read().decode("utf-8", "replace")
            for value in response.headers.get_all("Set-Cookie") or ():
                name, _, rest = value.partition("=")
                if "Max-Age=0" in rest:
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = rest.partition(";")[0]
            return response.status, {k.lower(): v for k, v in response.getheaders()}, payload
        finally:
            connection.close()

    def token(self, target):
        return re.search(r'name="csrf_token" value="([^"]+)"', self.fetch(target)[2])[1]

    def sign_in(self):
        status, fields, _ = self.fetch("/portal/sign-in", "POST",
                                       {"csrf_token": self.token("/portal/sign-in"), **PATIENT})
        assert (status, fields["location"]) == (303, "/portal/"), status
        return self


class ClinicEditionsTest(unittest.TestCase):
    def test_every_page_answers_and_the_portal_needs_a_session(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                anonymous, patient = Visitor(site), Visitor(site).sign_in()
                for page in pages(edition):
                    status, fields, _ = anonymous.fetch(page)
                    if page.startswith("/portal/") and page != "/portal/sign-in":
                        expected = (303, "/") if page == SIGN_OUT else (303, "/portal/sign-in")
                        self.assertEqual((status, fields["location"]), expected)
                    else:
                        self.assertEqual(status, 303 if page in ("/go", SIGN_OUT) else 200)
                    if page != SIGN_OUT:
                        self.assertIn(patient.fetch(page)[0], (200, 303))
                self.assertIn(SIGNED_IN_MARK, patient.fetch("/portal/")[2])
                self.assertEqual(patient.fetch("/portal/records?id=2")[0], 200)
                patient.fetch(SIGN_OUT)
                self.assertEqual(patient.fetch("/portal/records?id=2")[0], 303)
                self.assertEqual(anonymous.fetch("/missing")[0], 404)
                self.assertEqual(anonymous.fetch("/about", "POST", {})[0], 405)
                blog = anonymous.fetch("/blog/")[0]
                self.assertEqual(blog, 200 if edition == "lookalikes" else 404)

    def test_sign_in_and_forms_need_the_token_their_cookie_carries(self):
        with clinic_site("patched") as site:
            visitor, other = Visitor(site), Visitor(site)
            token, other_token = visitor.token("/portal/sign-in"), other.token("/portal/sign-in")
            for sent in (other_token, "", "forged"):
                self.assertEqual(visitor.fetch("/portal/sign-in", "POST", {"csrf_token": sent, **PATIENT})[0], 403)
            status, _, body = visitor.fetch("/portal/sign-in", "POST",
                                            {"csrf_token": token, "username": "patient", "password": "no"})
            self.assertEqual(status, 200)
            self.assertIn(SIGNED_OUT_MARK, body)
            status, fields, _ = visitor.fetch("/portal/sign-in", "POST", {"csrf_token": token, **PATIENT})
            self.assertEqual(status, 303)
            self.assertRegex(fields["set-cookie"], r"^clinic_session=[\w-]+; Path=/; HttpOnly; SameSite=Lax$")
            for page in ("/contact", "/newsletter"):
                self.assertEqual(visitor.fetch(page, "POST", {"csrf_token": "forged"})[0], 403)
                self.assertEqual(visitor.fetch(page, "POST", {"csrf_token": visitor.token(page)})[0], 303)
            self.assertEqual(visitor.fetch("/contact", "POST", form=None,
                                           headers={"Content-Length": "70000"})[0], 400)

    def test_seeded_issues_exist_only_in_the_practice_edition(self):
        script = quote("<script>alert(1)</script>")
        for edition in EDITIONS:
            seeded = edition == "practice"
            with self.subTest(edition=edition), clinic_site(edition) as site:
                anonymous, patient = Visitor(site), Visitor(site).sign_in()
                legacy = anonymous.fetch("/legacy/leaflet")[1]
                for name in ("x-frame-options", "x-content-type-options", "content-security-policy"):
                    self.assertEqual(name in legacy, not seeded)
                status = anonymous.fetch("/status")[1]
                self.assertEqual((status["server"], "x-powered-by" in status),
                                 ("Apache/2.4.29 (Ubuntu)", True) if seeded else ("clinic", False))
                self.assertEqual("HttpOnly" in anonymous.fetch("/preferences")[1]["set-cookie"], not seeded)
                self.assertEqual("HttpOnly" in patient.fetch("/portal/preferences")[1]["set-cookie"], not seeded)
                self.assertEqual('name="csrf_token"' in anonymous.fetch("/newsletter")[2], not seeded)
                self.assertEqual("10.0.0.5" in anonymous.fetch("/contact")[2], seeded)
                self.assertEqual("access-control-allow-origin" in anonymous.fetch("/api/opening-times")[1], seeded)
                self.assertEqual("<script>alert(1)</script>" in anonymous.fetch("/search?q=" + script)[2], seeded)
                self.assertEqual("<script>alert(1)</script>" in patient.fetch("/portal/messages?q=" + script)[2],
                                 seeded)
                self.assertEqual("Hand washing" in anonymous.fetch("/api/leaflets?id=" + quote("3-1"))[2], seeded)
                self.assertEqual(anonymous.fetch("/api/leaflets?id=" + quote("1'"))[0], 500 if seeded else 200)
                self.assertEqual(patient.fetch("/portal/records?id=" + quote("1'"))[0], 500 if seeded else 200)
                self.assertEqual("Blood pressure" in patient.fetch("/portal/records?id=" + quote("3-1"))[2], seeded)
                self.assertEqual("root:x:0:0" in anonymous.fetch(
                    "/leaflets/download?name=" + quote("../../../../etc/passwd"))[2], seeded)
                self.assertEqual("root:x:0:0" in anonymous.fetch(
                    "/tools/ping?host=" + quote("a;cat /etc/passwd"))[2], seeded)
                status, fields, _ = anonymous.fetch("/go?to=" + quote("http://elsewhere.example/"))
                self.assertEqual((status, fields.get("location")),
                                 (303, "http://elsewhere.example/") if seeded else (400, None))
                self.assertEqual(anonymous.fetch("/go?to=/services/")[1]["location"], "/services/")
                self.assertIn(".innerHTML" if seeded else ".textContent", anonymous.fetch("/waiting-room")[2])
                widget = '<script src="https://widgets.booking.example/v2/book.js">'
                self.assertEqual(widget in anonymous.fetch("/booking")[2], seeded)
                self.assertEqual("4539148803436467" in anonymous.fetch("/payments/receipt")[2], seeded)
                self.assertIn("ending 6467" if not seeded else "card 4539", anonymous.fetch("/payments/receipt")[2])
                self.assertEqual("/appointments/confirm?email=patient%40example.com" in anonymous.fetch("/")[2],
                                 seeded)
                preview = anonymous.fetch("/reminders/preview?message=" + quote("a {{12*34}} b ${5*6}"))[2]
                self.assertEqual(("a 408 b 30" in preview, "{{12*34}}" in preview), (seeded, not seeded))
                self.assertIn("&lt;b&gt;", anonymous.fetch("/reminders/preview?message=" + quote("<b>"))[2])
                status, fields, _ = anonymous.fetch("/language?lang=" + quote("en\r\nSet-Cookie: Tamper=1"))
                self.assertEqual(fields.get("set-cookie") == "Tamper=1", seeded)
                status, fields, split = anonymous.fetch("/language?lang=" + quote("en\r\n\r\n<b>split</b>"))
                self.assertEqual((split.startswith("<b>split</b>"), fields["connection"]), (seeded, "close"))
                self.assertEqual(anonymous.fetch("/language?lang=" + quote("pt-BR"))[1]["content-language"],
                                 "pt-BR")
                self.assertEqual(anonymous.fetch("/language?lang=" + quote("\u00e9t\u00e9"))[0], 200)
                # Parameterised pages that are never vulnerable.
                self.assertIn("No such doctor", anonymous.fetch("/doctors/profile?id=" + quote("3-1"))[2])
                self.assertIn("Dr Tom Ellis", anonymous.fetch("/doctors/profile?id=2")[2])

    def test_a_split_language_answer_never_spoils_the_next_answer_on_its_connection(self):
        # Two line breaks end the header fields early, so the client stops reading partway through the page;
        # the answer closes its connection, or the next request on it would read the rest as its own answer.
        with clinic_site("practice") as site:
            address = urlsplit(site.base)
            connection = http.client.HTTPConnection(address.hostname, address.port, timeout=5)
            try:
                connection.request("GET", "/language?lang=" + quote("en\r\n\r\n<b>split</b>"))
                first = connection.getresponse()
                self.assertTrue(first.read().startswith(b"<b>split</b>"))
                self.assertTrue(first.will_close)
                connection.request("GET", "/hours")
                second = connection.getresponse()
                self.assertEqual((second.status, b"Open 8 am" in second.read()), (200, True))
            finally:
                connection.close()

    def test_decoys_look_like_issues_without_being_them(self):
        with clinic_site("lookalikes") as site:
            visitor = Visitor(site)
            self.assertIn("root:x:0:0", visitor.fetch("/blog/linux-tips?page=1")[2])
            self.assertIn("root:x:0:0", visitor.fetch("/blog/linux-tips?page=" + quote("../../etc/passwd"))[2])
            self.assertIn("error in your SQL syntax", visitor.fetch("/blog/sql-errors?id=1")[2])
            body = visitor.fetch("/blog/escaping?q=" + quote("</script><script>alert(1)</script>"))[2]
            self.assertNotIn("<script>alert(1)", body)
            self.assertIn("\\u003c/script\\u003e", body)
            status, fields, body = visitor.fetch("/blog/redirects?to=" + quote("http://elsewhere.example/"))
            self.assertEqual((status, "location" in fields), (200, False))
            servers = visitor.fetch("/blog/servers")
            self.assertIn("Apache/2.4.29", servers[2])
            self.assertEqual(servers[1]["server"], "clinic")
            notes = visitor.fetch("/blog/release-notes")[2]
            self.assertIn("10.2.0.4", notes)
            # One digit off a card number, so it fails the Luhn check; a template shown as typed.
            self.assertIn("4539148803436468", notes)
            self.assertIn("{{ 7*7 }}", notes)
            self.assertIn("&lt;script src=&quot;https://widgets.booking.example", servers[2])
            self.assertNotIn("<script src=", servers[2])
            self.assertIn("Max-Age=0", visitor.fetch("/blog/cookies")[1]["set-cookie"])

    def test_a_signed_in_browser_like_crawl_reaches_every_page(self):
        for edition in EDITIONS:
            with self.subTest(edition=edition), clinic_site(edition) as site:
                visitor = Visitor(site).sign_in()
                seen, queue = set(), deque(["/"])
                while queue:
                    target = queue.popleft()
                    path = urlsplit(target).path
                    if target in seen or path == SIGN_OUT:
                        continue
                    seen.add(target)
                    status, fields, body = visitor.fetch(target)
                    links = re.findall(r'href="([^"#]+)', body)
                    links += [link.replace("', '", "-") for link in re.findall(r"\['(/waiting', 'room)'\]", body)]
                    if status in (301, 303):
                        links.append(fields["location"])
                    queue.extend(urljoin(target, link) for link in links if not link.startswith("http"))
                reached = {urlsplit(target).path for target in seen}
                self.assertEqual(reached - {"/portal/sign-in"}, set(pages(edition)) - {SIGN_OUT, "/portal/sign-in"})
                for _, path, _ in EXPECTED[edition]:
                    self.assertIn(path, reached)

    def test_inventory(self):
        self.assertEqual(len(EXPECTED["practice"]), 25)
        self.assertEqual({key[1] for key in PORTAL}, {"/portal/messages", "/portal/records", "/portal/preferences"})
        self.assertEqual((len(pages("practice")), len(pages("lookalikes"))), (36, 44))
        self.assertEqual((len(negatives("practice")), len(negatives("patched"))), (16, 36))
        for rule, _, param in EXPECTED["practice"]:
            self.assertTrue(rule == "ptk" or (rule in PASSIVE) == (param is None) and (rule in ACTIVE) == bool(param))


class EditionScoringTest(unittest.TestCase):
    def test_plan_signs_in_crawls_and_attacks_as_the_patient(self):
        with clinic_site("practice") as site, TemporaryDirectory() as tmp:
            plan = edition_plan(site, Path(tmp) / "alerts.json", chrome=True)
        context = plan["env"]["contexts"][0]
        self.assertEqual(context["users"], [{"name": "patient", "credentials": dict(PATIENT)}])
        self.assertRegex(site.base + SIGN_OUT, context["excludePaths"][0])
        self.assertEqual(context["authentication"]["verification"]["loggedInRegex"], r"\Q" + SIGNED_IN_MARK + r"\E")
        jobs = {job["type"]: job for job in plan["jobs"]}
        for name in ("spider", "activeScan"):
            self.assertEqual(jobs[name]["parameters"]["user"], "patient")
        self.assertNotIn("user", jobs["spiderClient"]["parameters"])
        rules = {rule["id"] for rule in jobs["activeScan"]["policyDefinition"]["rules"]}
        self.assertEqual(rules, set(ACTIVE) | {230000})
        self.assertEqual(jobs["spiderClient"]["parameters"]["browserId"], "chrome-headless")

    def test_scores_hits_false_positives_misses_and_reclassified_ptk_alerts(self):
        found = {(40012, "/search", "q"), (40012, "/about", "q"), (10020, "/legacy/leaflet", None),
                 ("ptk", "/waiting-room", None), ("ptk", "/search", None), ("ptk", "/hours", None)}
        result = edition_score(found, "practice")
        self.assertEqual(result["detected"], ["10020 /legacy/leaflet", "40012 /search q", "ptk /waiting-room"])
        self.assertEqual(result["false_positives"], ["40012 /about q", "ptk /hours"])
        self.assertEqual(result["reclassified"], ["ptk /search"])
        self.assertEqual(len(result["missed"]), 22)
        self.assertEqual(result["categories"]["active"], {"seeded": 10, "true_positives": 1, "false_positives": 1,
                                                          "missed": 9, "precision": 0.5, "recall": 0.1})
        patched = edition_score({(2, "/blog/release-notes", None)}, "lookalikes")
        self.assertEqual((patched["detected"], patched["false_positives"]), ([], ["2 /blog/release-notes"]))
        self.assertEqual(patched["categories"]["passive"]["recall"], None)


def scan(**changes):
    base = {"record": "detection_clinic", "edition": "practice", "browser": "firefox", "status": "measured",
            "seeded": 19, "negatives": 16, "detected": ["40012 /search q", "6 /leaflets/download name"],
            "false_positives": ["10202 /"], "signed_in_requests": 50, "sign_out_requests": 0,
            "elapsed_seconds": 300, "origin_requests": 4000,
            "categories": {c: {"seeded": 1, "true_positives": 1, "false_positives": 0, "missed": 0,
                               "precision": 1.0, "recall": 1.0} for c in gate.CATEGORIES}}
    return {**base, **changes}


class ClinicGateTest(unittest.TestCase):
    def setUp(self):
        self.baseline = gate.build_baseline([scan(), scan(detected=["40012 /search q"], false_positives=[])])

    def test_flags_misses_new_false_positives_and_lost_sign_ins(self):
        recorded = self.baseline["editions"]["practice"]
        self.assertEqual(recorded["detected"], ["40012 /search q"])
        self.assertEqual(recorded["flaky_detections"], ["6 /leaflets/download name"])
        self.assertEqual(gate.compare(scan(detected=[]), recorded)[0], ["missed 40012 /search q"])
        self.assertEqual(gate.compare(scan(false_positives=["10202 /", "2 /x"]), recorded)[0],
                         ["new false positive 2 /x"])
        self.assertEqual(gate.compare(scan(signed_in_requests=0), recorded)[0], ["never signed in to the portal"])
        self.assertEqual(gate.compare(scan(sign_out_requests=1), recorded)[0],
                         ["requested the excluded sign-out link 1 times (at most 0 recorded)"])
        # Where recorded scans requested it, up to twice as often passes.
        varied = gate.build_baseline([scan(sign_out_requests=2)])["editions"]["practice"]
        self.assertEqual(gate.compare(scan(sign_out_requests=4), varied)[0], [])
        self.assertEqual(gate.compare(scan(sign_out_requests=5), varied)[0],
                         ["requested the excluded sign-out link 5 times (at most 2 recorded)"])
        # Fewer requests pass and are listed, so the baseline can be raised.
        self.assertEqual(gate.compare(scan(sign_out_requests=0), varied),
                         ([], ["requested the excluded sign-out link 0 times (up to 2 recorded)"]))
        self.assertEqual(gate.compare(scan(sign_out_requests=2), varied), ([], []))
        self.assertEqual(gate.compare(scan(status="incomplete", reason="runner_incomplete"), recorded)[0],
                         ["the scan did not complete (runner_incomplete)"])
        self.assertEqual(gate.compare(scan(detected=["40012 /search q", "2 /contact"], false_positives=[]), recorded),
                         ([], ["detected 2 /contact", "no longer reported: 10202 /"]))

    def test_summary_and_command_line(self):
        text, failed = gate.summary([scan()], self.baseline, "rows.jsonl")
        self.assertFalse(failed)
        self.assertIn("practice edition, passed", text)
        self.assertTrue(gate.summary([scan(browser="chrome")], self.baseline, "r")[1])
        self.assertTrue(gate.summary([scan(edition="patched")], self.baseline, "r")[1])
        with TemporaryDirectory() as tmp:
            results, baseline = Path(tmp) / "rows.jsonl", Path(tmp) / "baseline.json"
            results.write_text(json.dumps(scan()) + "\n", encoding="utf-8")
            with patch("sys.stdout", io.StringIO()):
                self.assertEqual(gate.main(["--write", str(results), str(baseline)]), 0)
                self.assertEqual(gate.main([str(results), str(baseline)]), 0)
                results.write_text(json.dumps(scan(detected=[])) + "\n", encoding="utf-8")
                self.assertEqual(gate.main([str(results), str(baseline)]), 1)
            with patch("sys.stderr", io.StringIO()):
                self.assertEqual(gate.main([str(Path(tmp) / "none.jsonl"), str(baseline)]), 2)


class RecordedClinicBaselineTest(unittest.TestCase):
    def test_baselines_come_from_their_recorded_scans(self):
        root = Path(__file__).resolve().parents[1]
        for browser in ("chrome", "firefox"):
            baseline_file = root / f"tests/fixtures/clinic-baseline-{browser}.json"
            if browser == "firefox" and not baseline_file.exists():
                continue
            with self.subTest(browser=browser):
                # One file of rows per browser, named for it and the day the scans were made.
                (rows,) = sorted((root / "docs/benchmarks").glob(f"clinic-editions-{browser}-*.jsonl"))
                baseline = json.loads(baseline_file.read_text(encoding="utf-8"))
                recorded = gate.read_rows(rows)
                self.assertEqual(gate.build_baseline(recorded, baseline["note"]), baseline)
                self.assertEqual(set(baseline["editions"]), set(EDITIONS))
                self.assertEqual(set(baseline["editions"]["practice"]["detected"]),
                                 {gate_label(key) for key in EXPECTED["practice"]})
                self.assertFalse(gate.summary(recorded, baseline, rows)[1])

    def test_both_baselines_were_recorded_with_the_scan_browser_guard(self):
        # Since the guard, no recorded scan requests the excluded sign-out link, so any request to it fails.
        root = Path(__file__).resolve().parents[1]
        for browser in ("chrome", "firefox"):
            with self.subTest(browser=browser):
                baseline = json.loads((root / f"tests/fixtures/clinic-baseline-{browser}.json").read_text(
                    encoding="utf-8"))
                self.assertEqual({edition: recorded["most_sign_out_requests"] for edition, recorded
                                  in baseline["editions"].items()}, dict.fromkeys(EDITIONS, 0))
                (rows,) = sorted((root / "docs/benchmarks").glob(f"clinic-editions-{browser}-*.jsonl"))
                self.assertTrue(all(row["sessions_ended"] == 0 for row in gate.read_rows(rows)))

    def test_the_browser_guard_trial_record(self):
        # The trial the browser evidence plan reports: one package, guarded scans (the default) and scans
        # with -config wirezap.ascan.browserExclusions=false.
        root = Path(__file__).resolve().parents[1]
        trial = gate.read_rows(root / "docs/benchmarks/clinic-browser-guard-2026-12-10.jsonl")
        off = ["wirezap.ascan.browserExclusions=false"]
        self.assertEqual([row["config"] for row in trial].count(off), 6)
        self.assertEqual([row["config"] for row in trial].count([]), 9)
        for number, row in enumerate(trial):
            with self.subTest(scan=number):
                self.assertEqual(row["status"], "measured")
                self.assertEqual(row["browser"], "chrome")
                guarded = row["config"] == []
                self.assertEqual(row["sign_out_requests"] == 0, guarded)
                self.assertEqual(row["sessions_ended"], 0 if guarded else 1)
                if row["edition"] == "practice":
                    # Every issue the edition seeded on the day of the trial; more have been seeded since.
                    self.assertEqual(len(row["detected"]), row["seeded"])
                    self.assertLessEqual(set(row["detected"]), {gate_label(key) for key in EXPECTED["practice"]})
        # The Chrome baseline of that day was the guarded scans that ran one host process. Rebuilt from them,
        # it fails every scan made without the guard.
        single = [row for row in trial if row["config"] == [] and row["origin_requests"] < 2500]
        self.assertEqual((len(single), {row["edition"] for row in single}), (7, set(EDITIONS)))
        baseline = gate.build_baseline(single)
        self.assertEqual({edition: recorded["most_sign_out_requests"] for edition, recorded
                          in baseline["editions"].items()}, dict.fromkeys(EDITIONS, 0))
        # Every scan without the guard fails the baseline for requesting the excluded link.
        for row in trial:
            if row["config"] == off:
                regressions = gate.compare(row, baseline["editions"][row["edition"]])[0]
                self.assertIn(f"requested the excluded sign-out link {row['sign_out_requests']} times "
                              "(at most 0 recorded)", regressions)


def gate_label(key):
    rule, path, param = key
    return f"{rule} {path}" + (f" {param}" if param else "")


if __name__ == "__main__":
    unittest.main()
