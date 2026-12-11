"""The session-cookie benchmark's site: sign-in, cookies on every answer, and how rule requests are counted."""

import contextlib
import http.client
import io
import unittest
from urllib.parse import urlencode, urlsplit

import benchmark_wirezap_session_cookie as bench


def request(site, method, path, *, cookie=None, rule=False, body=None):
    parts = urlsplit(site.base)
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    if rule:
        headers["X-ZAP-Scan-ID"] = "40018"
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    response.read()
    cookies = response.headers.get_all("Set-Cookie") or []
    connection.close()
    return response.status, cookies


class SessionSiteTest(unittest.TestCase):
    def test_signing_in_sets_the_session_and_three_more_cookies(self):
        with bench.SessionSite() as site:
            status, cookies = request(site, "POST", "/login",
                                      body=urlencode({"username": bench.USER, "password": bench.PASSWORD}))
            self.assertEqual(status, 302)
            names = [c.split("=", 1)[0] for c in cookies]
            self.assertEqual(names, ["a_pref", "b_theme", "csrftoken", "sessionid"])
            status, _ = request(site, "POST", "/login", body=urlencode({"username": bench.USER, "password": "x"}))
            self.assertEqual(status, 200)
            self.assertEqual(site.counts()["sessions"], 1)

    def test_rule_requests_are_counted_by_the_session_cookie_they_carried(self):
        with bench.SessionSite() as site:
            _, cookies = request(site, "POST", "/login",
                                 body=urlencode({"username": bench.USER, "password": bench.PASSWORD}))
            sid = [c for c in cookies if c.startswith("sessionid=")][0].split(";")[0]
            status, again = request(site, "GET", "/home", cookie=sid, rule=True)
            self.assertEqual(status, 200)
            self.assertIn(sid, [c.split(";")[0] for c in again])
            self.assertEqual(request(site, "GET", "/home", rule=True)[0], 302)
            request(site, "GET", "/items/1", cookie="sessionid=gone", rule=True)
            request(site, "GET", "/items/2", cookie=sid)
            counts = site.counts()
            self.assertEqual(counts["rule_requests"], 3)
            self.assertEqual(counts["rule_without_session"], 1)
            self.assertEqual(counts["rule_stale_session"], 1)
            self.assertEqual(counts["sign_ins"], 1)
            self.assertEqual(counts["requests"], 5)

    def test_every_nth_signed_in_view_can_look_signed_out_while_the_session_works(self):
        with bench.SessionSite(signed_out_every=3) as site:
            _, cookies = request(site, "POST", "/login",
                                 body=urlencode({"username": bench.USER, "password": bench.PASSWORD}))
            sid = [c for c in cookies if c.startswith("sessionid=")][0].split(";")[0]
            statuses = [request(site, "GET", f"/items/{n}", cookie=sid)[0] for n in range(1, 7)]
            self.assertEqual(statuses, [200, 200, 302, 200, 200, 302])
            counts = site.counts()
            self.assertEqual(counts["signed_out_answers"], 2)
            self.assertEqual(counts["sessions"], 1)


    def sign_in(self, site):
        _, cookies = request(site, "POST", "/login",
                             body=urlencode({"username": bench.USER, "password": bench.PASSWORD}))
        return [c for c in cookies if c.startswith("sessionid=")][0].split(";")[0]

    def test_the_nth_view_can_end_the_session_for_real(self):
        with bench.SessionSite(signed_out_every=3, end_session=True) as site:
            sid = self.sign_in(site)
            statuses = [request(site, "GET", f"/items/{n}", cookie=sid, rule=True)[0] for n in range(1, 6)]
            self.assertEqual(statuses, [200, 200, 302, 302, 302])
            counts = site.counts()
            self.assertEqual(counts["signed_out_answers"], 1)
            self.assertEqual(counts["rule_signed_out"], 3)
            self.assertEqual(counts["rule_stale_session"], 2)
            self.assertEqual(counts["sessions"], 1)
            self.assertEqual(counts["revocations"], 0)
            # A new sign-in works again.
            self.assertEqual(request(site, "GET", "/home", cookie=self.sign_in(site))[0], 200)

    def test_signing_in_can_end_the_users_other_sessions(self):
        for single in (False, True):
            with self.subTest(single_session=single), bench.SessionSite(single_session=single) as site:
                first = self.sign_in(site)
                second = self.sign_in(site)
                self.assertEqual(request(site, "GET", "/home", cookie=first)[0], 302 if single else 200)
                self.assertEqual(request(site, "GET", "/home", cookie=second)[0], 200)
                self.assertEqual(site.counts()["sessions"], 2)

    def test_an_ended_session_coming_back_ends_every_session_with_reuse_detection(self):
        for reuse in (False, True):
            with self.subTest(reuse_detection=reuse), \
                    bench.SessionSite(single_session=True, reuse_detection=reuse) as site:
                old = self.sign_in(site)
                new = self.sign_in(site)
                self.assertEqual(request(site, "GET", "/items/1", cookie=old, rule=True)[0], 302)
                self.assertEqual(request(site, "GET", "/home", cookie=new)[0], 302 if reuse else 200)
                # Again, with no session left to end: not another revocation.
                request(site, "GET", "/items/2", cookie=old, rule=True)
                counts = site.counts()
                self.assertEqual(counts["revocations"], 1 if reuse else 0)
                self.assertEqual(counts["rule_stale_session"], 2)

    def test_a_session_the_site_never_issued_is_not_reuse(self):
        with bench.SessionSite(reuse_detection=True) as site:
            sid = self.sign_in(site)
            request(site, "GET", "/items/1", cookie="sessionid=forged", rule=True)
            self.assertEqual(request(site, "GET", "/home", cookie=sid)[0], 200)
            self.assertEqual(site.counts()["revocations"], 0)

    def test_end_session_needs_signed_out_every(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            bench.main(["/nonexistent", "--end-session"])

if __name__ == "__main__":
    unittest.main()
