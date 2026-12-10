"""The session-cookie benchmark's site: sign-in, cookies on every answer, and how rule requests are counted."""

import http.client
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


if __name__ == "__main__":
    unittest.main()
