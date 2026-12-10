"""Edge cases of the clinic editions' light security, request parsing and shared database."""

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import re
import socket
import threading
import time
import unittest
from urllib.parse import quote, urljoin, urlsplit

from fixture_wirezap_clinic_editions import PATIENT, SIGN_OUT, SIGNED_IN_MARK, clinic_site
from test_wirezap_clinic_editions import Visitor


def raw(site, request, timeout=3):
    """Send raw bytes and return the raw response, b"" if the server closed without answering."""
    address = urlsplit(site.base)
    with socket.create_connection((address.hostname, address.port), timeout=timeout) as connection:
        connection.sendall(request)
        response = b""
        try:
            while chunk := connection.recv(65536):
                response += chunk
        except socket.timeout:
            pass
    return response


def post(site, target, body, cookie="", extra=b""):
    head = (f"POST {target} HTTP/1.1\r\nHost: clinic\r\nConnection: close\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n").encode()
    if cookie:
        head += f"Cookie: {cookie}\r\n".encode()
    return raw(site, head + extra + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def quiet(site):
    """Keep a handler's traceback out of the test output; the test checks the answer instead."""
    site._server.handle_error = lambda request, address: None
    return site


def status_of(response):
    return int(response.split(b" ", 2)[1]) if response else None


def cookie_header(visitor):
    return "; ".join(f"{k}={v}" for k, v in visitor.cookies.items())


class SignInEdgeTest(unittest.TestCase):
    def test_tokens_are_double_submit_cookies(self):
        with clinic_site("patched") as site:
            alice, mallory = Visitor(site), Visitor(site)
            alice.token("/portal/sign-in")
            stolen = mallory.token("/portal/sign-in")
            # Alice's cookie with Mallory's token fails; Mallory's own pair works from any client.
            self.assertEqual(alice.fetch("/portal/sign-in", "POST", {"csrf_token": stolen, **PATIENT})[0], 403)
            alice.cookies["clinic_csrf"] = mallory.cookies["clinic_csrf"]
            self.assertEqual(alice.fetch("/portal/sign-in", "POST", {"csrf_token": stolen, **PATIENT})[0], 303)
            # A token stays valid for every form and after signing out.
            self.assertEqual(alice.fetch("/contact", "POST", {"csrf_token": stolen})[0], 303)
            alice.fetch(SIGN_OUT)
            self.assertEqual(alice.fetch("/newsletter", "POST", {"csrf_token": stolen})[0], 303)

    def test_duplicate_fields_and_cookies_are_refused(self):
        with clinic_site("patched") as site:
            visitor = Visitor(site)
            token = visitor.token("/portal/sign-in")
            cookie = cookie_header(visitor)
            for body in (f"csrf_token={token}&csrf_token={token}&username=patient&password={PATIENT['password']}",
                         f"csrf_token={token}&username=patient&username=patient&password={PATIENT['password']}",
                         f"csrf_token={token}&username=patient&password={PATIENT['password']}&password=x",
                         f"csrf_token={token}&username=Patient&password={PATIENT['password']}"):
                with self.subTest(body=body[-40:]):
                    response = post(site, "/portal/sign-in", body.encode(), cookie)
                    self.assertIn(status_of(response), (200, 403))
                    self.assertNotIn(b"clinic_session=", response)
            twice = f"clinic_csrf={visitor.cookies['clinic_csrf']}; {cookie}"
            self.assertEqual(status_of(post(site, "/contact", f"csrf_token={token}".encode(), twice)), 403)

    def test_the_session_is_issued_by_the_server(self):
        with clinic_site("patched") as site:
            visitor = Visitor(site)
            visitor.cookies["clinic_session"] = "chosen-by-the-attacker"
            self.assertEqual(visitor.fetch("/portal/")[0], 303)
            visitor.sign_in()
            self.assertNotEqual(visitor.cookies["clinic_session"], "chosen-by-the-attacker")
            self.assertIn(SIGNED_IN_MARK, visitor.fetch("/portal/")[2])

    def test_a_signed_out_or_foreign_session_sends_the_visitor_to_the_form(self):
        with clinic_site("patched") as site, clinic_site("patched") as other:
            visitor = Visitor(site).sign_in()
            session = visitor.cookies["clinic_session"]
            visitor.fetch(SIGN_OUT)
            visitor.cookies["clinic_session"] = session
            status, fields, _ = visitor.fetch("/portal/records?id=1")
            self.assertEqual((status, fields["location"]), (303, "/portal/sign-in"))
            stranger = Visitor(other).sign_in()
            visitor.cookies["clinic_session"] = stranger.cookies["clinic_session"]
            self.assertEqual(visitor.fetch("/portal/")[0], 303)

    def test_request_bodies_must_have_one_short_decimal_length(self):
        with clinic_site("patched") as site:
            visitor = Visitor(site)
            token = visitor.token("/contact")
            cookie = cookie_header(visitor)
            padded = f"csrf_token={token}&message=".encode()
            exact = padded + b"x" * (65536 - len(padded))
            self.assertEqual(status_of(post(site, "/contact", exact, cookie)), 303)
            self.assertEqual(status_of(post(site, "/contact", exact + b"x", cookie)), 400)
            for fields in (b"Content-Length: 5\r\nContent-Length: 5\r\n", b"Transfer-Encoding: chunked\r\n",
                           b"Content-Length: -1\r\n", b"Content-Length: 0x10\r\n"):
                with self.subTest(fields=fields):
                    request = (b"POST /contact HTTP/1.1\r\nHost: clinic\r\nConnection: close\r\n" + fields
                               + b"Content-Type: application/x-www-form-urlencoded\r\n\r\n")
                    self.assertEqual(status_of(raw(site, request)), 400)
            # A form posted in another type carries no token.
            self.assertEqual(status_of(post(site, "/contact", json.dumps({"csrf_token": token}).encode(), cookie,
                                            b"Content-Type: application/json\r\n")), 403)

    def test_head_answers_without_a_body_and_ends_a_session_on_the_sign_out_link(self):
        with clinic_site("patched") as site:
            visitor = Visitor(site).sign_in()
            response = raw(site, b"HEAD /about HTTP/1.1\r\nHost: clinic\r\nConnection: close\r\n\r\n")
            head, _, body = response.partition(b"\r\n\r\n")
            length = int(re.search(rb"Content-Length: (\d+)", head)[1])
            self.assertEqual((body, length), (b"", len(Visitor(site).fetch("/about")[2].encode())))
            session = visitor.cookies["clinic_session"]
            self.assertEqual(visitor.fetch(SIGN_OUT, "HEAD")[0], 303)
            visitor.cookies["clinic_session"] = session
            self.assertEqual(visitor.fetch("/portal/")[0], 303)

    def test_a_sign_out_request_is_logged_with_the_session_it_ended(self):
        """A sign-out is logged as it arrived, signed in, although its session has ended by the time it is logged."""
        with clinic_site("patched") as site:
            Visitor(site).sign_in().fetch(SIGN_OUT)
            self.assertTrue([a.signed_in for a in site.arrivals() if a.path == SIGN_OUT][0])


class RobustnessTest(unittest.TestCase):
    """Inputs a scanner can send must get an HTTP answer, not a dropped connection."""

    def test_a_length_that_looks_like_a_digit(self):
        """'²' passes str.isdigit() but not int(): the form gets a 400, not a dropped connection."""
        with clinic_site("patched") as site:
            quiet(site)
            request = (b"POST /contact HTTP/1.1\r\nHost: clinic\r\nConnection: close\r\nContent-Length: \xb2\r\n"
                       b"Content-Type: application/x-www-form-urlencoded\r\n\r\nab")
            self.assertEqual(status_of(raw(site, request)), 400)

    def test_form_values_outside_latin_1(self):
        """Sign-in compares the token and password as UTF-8: text outside Latin-1 is refused, not a crash."""
        with clinic_site("patched") as site:
            visitor = Visitor(quiet(site))
            token = visitor.token("/portal/sign-in")
            for body in (f"csrf_token={token}&username=patient&password=%E2%82%AC",
                         "csrf_token=%E2%82%AC&username=patient&password=x"):
                with self.subTest(body=body):
                    self.assertIn(status_of(post(site, "/portal/sign-in", body.encode(), cookie_header(visitor))),
                                  (200, 403))

    def test_a_redirect_target_outside_latin_1(self):
        """A target outside Latin-1 is percent-encoded, so the logged status is the one sent."""
        with clinic_site("practice") as site:
            response = raw(quiet(site), b"GET /go?to=/%E2%82%AC HTTP/1.1\r\nHost: clinic\r\nConnection: close\r\n\r\n")
            self.assertEqual(status_of(response), [a.status for a in site.arrivals()][-1])


class PatchedRedirectTest(unittest.TestCase):
    """The patched /go must only send visitors to pages of the clinic."""

    def location(self, site, target):
        response = raw(site, f"GET /go?to={target} HTTP/1.1\r\nHost: clinic\r\nConnection: close\r\n\r\n".encode())
        head = response.partition(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        return status_of(response), [line for line in head if line.lower().startswith(("location:", "set-cookie:"))]

    def test_blocked_targets(self):
        with clinic_site("patched") as site:
            for target in ("http://evil.example/", "//evil.example/", "/%5Cevil.example/", "%2F%2Fevil.example"):
                with self.subTest(target=target):
                    self.assertEqual(self.location(site, target), (400, []))
            self.assertEqual(self.location(site, "/services/"), (303, ["Location: /services/"]))

    def test_a_tab_or_newline_cannot_make_a_network_path(self):
        """Browsers drop tabs and newlines from URLs (WHATWG URL parsing, as Python's urljoin does), so Location
        '/\t/evil.example/' would lead to http://evil.example/: the patched page refuses such a target."""
        with clinic_site("patched") as site:
            status, fields = self.location(site, "/%09/evil.example/")
            if status == 303:
                target = fields[0].partition(": ")[2]
                self.assertEqual(urlsplit(urljoin(site.base + "/go", target)).hostname, "127.0.0.1")

    def test_a_target_cannot_add_header_fields(self):
        """CR LF in the target is percent-encoded and splits no response (CRLF injection, CWE-113)."""
        with clinic_site("patched") as site:
            self.assertNotIn("Set-Cookie: injected=1", self.location(site, "/%0d%0aSet-Cookie:%20injected=1")[1])


class SharedDatabaseTest(unittest.TestCase):
    def test_parallel_queries_get_their_own_rows(self):
        expected = {1: "Flu season", 2: "Hand washing", 3: "Vaccines"}
        doctors = {1: "Dr Amira Shah", 2: "Dr Tom Ellis", 3: "Dr Rhian Jones"}
        for edition in ("practice", "patched"):
            with self.subTest(edition=edition), clinic_site(edition) as site:
                patient = Visitor(site).sign_in()
                address = urlsplit(site.base)

                def fetch(n):
                    leaflet, kind = n % 3 + 1, n % 4
                    connection = http.client.HTTPConnection(address.hostname, address.port, timeout=10)
                    try:
                        if kind == 0:
                            connection.request("GET", f"/api/leaflets?id={leaflet}")
                            body = connection.getresponse().read().decode()
                            return json.loads(body) == [{"id": leaflet, "title": expected[leaflet]}]
                        if kind == 1:
                            connection.request("GET", f"/doctors/profile?id={leaflet}")
                            return doctors[leaflet] in connection.getresponse().read().decode()
                        if kind == 2:
                            connection.request("GET", "/api/leaflets?id=" + quote("1'"))
                            response = connection.getresponse()
                            response.read()
                            return response.status == (500 if edition == "practice" else 200)
                        connection.request("GET", f"/portal/records?id={leaflet}",
                                           headers={"Cookie": cookie_header(patient)})
                        response = connection.getresponse()
                        return response.status == 200 and "<li>" in response.read().decode()
                    finally:
                        connection.close()

                with ThreadPoolExecutor(16) as pool:
                    self.assertTrue(all(pool.map(fetch, range(400))))
                self.assertEqual(len(site.arrivals()), 400 + 2)  # and the sign-in's two

    def test_a_slow_query_on_one_page_does_not_slow_another(self):
        """Each query has a database of its own, so an injected heavy query on /api/leaflets does not delay the
        parameterised /doctors/profile, where a time-based rule would see the delay on a safe page."""
        heavy = ("1 AND (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c LIMIT 4000000) "
                 "SELECT count(*) FROM c) > 0")
        with clinic_site("practice") as site:
            address = urlsplit(site.base)

            def timed(target):
                connection = http.client.HTTPConnection(address.hostname, address.port, timeout=30)
                started = time.monotonic()
                connection.request("GET", target)
                connection.getresponse().read()
                connection.close()
                return time.monotonic() - started

            alone = min(timed("/doctors/profile?id=1") for _ in range(5))
            slow = threading.Thread(target=timed, args=("/api/leaflets?id=" + quote(heavy),))
            slow.start()
            time.sleep(0.05)
            during = timed("/doctors/profile?id=1")
            slow.join()
            self.assertLess(during, alone + 0.1)


if __name__ == "__main__":
    unittest.main()
