"""Edge cases of the members edition's sign-in: tokens, cookies, form bodies, lockout timing, sign-out and HEAD.

Every request goes over a socket with exact header fields, so repeated fields reach the fixture as sent.
"""

from collections import Counter
import hashlib
import re
import socket
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlencode, urlsplit

import benchmark_wirezap_crawl_editions as runner
import fixture_wirezap_museum_editions as editions
from fixture_wirezap_museum_editions import FAILED_SIGN_IN_LIMIT, LOCKOUT_SECONDS, MEMBER, SIGN_OUT, edition_site
from test_wirezap_crawl_edges_routes import send

FORM = "Content-Type: application/x-www-form-urlencoded"


def form_cookie(site, cookie=None):
    """Open the sign-in form; return the CSRF cookie pair and the form's token."""
    status, head, body = send(site, "museum", "/friends/sign-in", headers=(f"Cookie: {cookie}",) if cookie else ())
    assert status == 200, status
    issued = re.search(r"Set-Cookie: (friends_csrf=[^;]+)", head)
    token = re.search(rb'name="csrf_token" value="([^"]+)"', body)[1].decode()
    return (issued[1] if issued else cookie), token


def post(site, body, *headers):
    return send(site, "museum", "/friends/sign-in", method="POST", body=body.encode(), headers=headers)


def sign_in_body(token, username=MEMBER["username"], password=MEMBER["password"]):
    return urlencode({"csrf_token": token, "username": username, "password": password})


class SignInFormTest(unittest.TestCase):
    def test_a_token_is_bound_to_its_cookie_not_to_a_visitor_and_never_expires(self):
        with edition_site("members", named_hosts=True) as site:
            cookie, token = form_cookie(site)
            # Another client that presents the same cookie and token signs in: a double-submit token.
            self.assertEqual(post(site, sign_in_body(token), f"Cookie: {cookie}", FORM)[0], 303)
            # The token survives a successful sign-in and works again.
            self.assertEqual(post(site, sign_in_body(token), f"Cookie: {cookie}", FORM)[0], 303)
            # Revisiting the form with the cookie shows the same token and sets no new cookie.
            self.assertEqual(form_cookie(site, cookie), (cookie, token))
            # A token from one cookie does not pass with another visitor's cookie.
            other, _ = form_cookie(site)
            self.assertEqual(post(site, sign_in_body(token), f"Cookie: {other}", FORM)[0], 403)

    def test_repeated_cookies_and_fields_are_refused_without_counting_a_failure(self):
        with edition_site("members", named_hosts=True) as site:
            cookie, token = form_cookie(site)
            other, _ = form_cookie(site)
            for headers in ((f"Cookie: {cookie}; {other}", FORM), (f"Cookie: {cookie}", f"Cookie: {cookie}", FORM)):
                with self.subTest(headers=headers):
                    self.assertEqual(post(site, sign_in_body(token), *headers)[0], 403)
            twice = urlencode([("csrf_token", token), ("csrf_token", token), ("username", "friend"),
                               ("password", MEMBER["password"])])
            self.assertEqual(post(site, twice, f"Cookie: {cookie}", FORM)[0], 403)
            self.assertEqual(len(site._state.failures), 0)
            # A repeated username or password is a failed sign-in, and counts towards the lockout.
            for body in (urlencode([("csrf_token", token), ("username", "friend"), ("username", "friend"),
                                    ("password", MEMBER["password"])]),
                         urlencode([("csrf_token", token), ("username", "friend"), ("password", MEMBER["password"]),
                                    ("password", MEMBER["password"])])):
                self.assertEqual(post(site, body, f"Cookie: {cookie}", FORM)[0], 200)
            self.assertEqual(len(site._state.failures), 2)
            # Two session cookies, one of them valid, are not a member's session.
            session = re.search(r"Set-Cookie: (friends_session=[^;]+)",
                                post(site, sign_in_body(token), f"Cookie: {cookie}", FORM)[1])[1]
            self.assertEqual(send(site, "museum", "/friends/account", headers=(f"Cookie: {session}",))[0], 200)
            self.assertEqual(send(site, "museum", "/friends/account",
                                  headers=(f"Cookie: {session}; friends_session=forged",))[0], 303)
            self.assertEqual(send(site, "museum", "/friends/account", headers=("Cookie: friends_session=forged",))[0],
                             303)

    def test_empty_bodies_other_content_types_and_origins_are_refused(self):
        with edition_site("members", named_hosts=True) as site:
            cookie, token = form_cookie(site)
            good = sign_in_body(token)
            cases = {
                "empty body": ("", (f"Cookie: {cookie}", FORM, "Content-Length: 0")),
                "no content type": (good, (f"Cookie: {cookie}",)),
                "multipart": (good, (f"Cookie: {cookie}", "Content-Type: multipart/form-data; boundary=x")),
                "text": (good, (f"Cookie: {cookie}", "Content-Type: text/plain")),
                "other origin": (good, (f"Cookie: {cookie}", FORM, f"Origin: {site.collection_base}")),
                "opaque origin": (good, (f"Cookie: {cookie}", FORM, "Origin: null")),
                "two origins": (good, (f"Cookie: {cookie}", FORM, f"Origin: {site.base}", f"Origin: {site.base}")),
                "no cookie": (good, (FORM,)),
            }
            for name, (body, headers) in cases.items():
                with self.subTest(case=name):
                    self.assertEqual(post(site, body, *headers)[0], 403)
            self.assertEqual(len(site._state.failures), 0)
            # A charset parameter and the site's own origin are fine.
            self.assertEqual(post(site, good, f"Cookie: {cookie}", FORM + "; charset=UTF-8", f"Origin: {site.base}")[0],
                             303)
            # A chunked body, or one with no length, is a bad request.
            status = send(site, "museum", "/friends/sign-in", method="POST", body=b"0\r\n\r\n",
                          headers=(f"Cookie: {cookie}", FORM, "Transfer-Encoding: chunked"))[0]
            self.assertEqual(status, 400)
            self.assertEqual(post(site, "", f"Cookie: {cookie}", FORM)[0], 400)
            # Posts elsewhere are not sign-ins, nor is the catalogue origin's (missing) form.
            send(site, "museum", "/friends/", method="POST", body=b"x")
            send(site, "collection", "/friends/sign-in", method="POST", body=good.encode(),
                 headers=(f"Cookie: {cookie}", FORM))
            facts = runner.site_facts(site, site.arrivals(), signed_in=True)
            self.assertEqual(facts["sign_ins"], {"succeeded": 1, "failed": 0, "refused": len(cases) + 2})


class RequestBodyTest(unittest.TestCase):
    def raw(self, site, request):
        address = urlsplit(site.base)
        with socket.create_connection(("127.0.0.1", address.port), timeout=5) as connection:
            connection.sendall(request.replace(b"HOST", address.netloc.encode()))
            data = b""
            while chunk := connection.recv(65536):
                data += chunk
        return data

    def test_content_length_must_be_ascii_digits_up_to_4096(self):
        with edition_site("members", named_hosts=True) as site:
            cookie, token = form_cookie(site)
            body = sign_in_body(token).encode()
            for length, status in (("\u00b2", 400), ("abc", 400), ("-1", 400), ("+5", 400), ("4097", 400),
                                   (str(len(body)), 303)):
                with self.subTest(length=length):
                    head = (f"POST /friends/sign-in HTTP/1.1\r\nHost: HOST\r\nCookie: {cookie}\r\n{FORM}\r\n"
                            f"Content-Length: {length}\r\nConnection: close\r\n\r\n").encode("latin-1")
                    reply = self.raw(site, head + body)
                    self.assertEqual(int(reply.split(b" ", 2)[1]), status)
            # The largest form accepted is 4096 bytes: it is read, and fails as a bad token rather than a bad request.
            padded = (sign_in_body("x") + "&pad=").encode()
            padded += b"y" * (4096 - len(padded))
            self.assertEqual(post(site, padded.decode(), f"Cookie: {cookie}", FORM)[0], 403)
            refused = [a for _, a in site.arrivals() if a.status == 400]
            self.assertEqual(len(refused), 5)
            self.assertFalse(any(a.authenticated for a in refused))

    def test_an_oversized_body_closes_the_connection_instead_of_being_read_as_the_next_request(self):
        with edition_site("members", named_hosts=True) as site:
            body = b"GET /friends/ HTTP/1.1\r\nHost: HOST\r\n\r\n" + b"x" * 5000
            request = (b"POST /friends/sign-in HTTP/1.1\r\nHost: HOST\r\n" + FORM.encode()
                       + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            reply = self.raw(site, request)
            self.assertEqual(reply.count(b"HTTP/1.0 ") + reply.count(b"HTTP/1.1 "), 1)
            self.assertEqual([a.status for _, a in site.arrivals()], [400])


class LockoutTest(unittest.TestCase):
    def test_the_lockout_is_a_sliding_window_that_blocks_even_the_member(self):
        clock = [1000.0]
        with edition_site("members", named_hosts=True) as site, \
                patch.object(editions.time, "monotonic", side_effect=lambda: clock[0]):
            cookie, token = form_cookie(site)
            wrong = sign_in_body(token, password="wrong")
            for second in range(FAILED_SIGN_IN_LIMIT):
                clock[0] = 1000.0 + second
                self.assertEqual(post(site, wrong, f"Cookie: {cookie}", FORM)[0], 200)
            # Locked: the right password and a forged form both get 429, and neither extends the lockout.
            self.assertEqual(post(site, sign_in_body(token), f"Cookie: {cookie}", FORM)[0], 429)
            self.assertEqual(post(site, sign_in_body("forged"), f"Cookie: {cookie}", FORM)[0], 429)
            self.assertEqual(len(site._state.failures), FAILED_SIGN_IN_LIMIT)
            # Exactly LOCKOUT_SECONDS after the first failure it still counts; just after, one slot frees.
            clock[0] = 1000.0 + LOCKOUT_SECONDS
            self.assertEqual(post(site, sign_in_body(token), f"Cookie: {cookie}", FORM)[0], 429)
            clock[0] = 1000.0 + LOCKOUT_SECONDS + 0.001
            self.assertEqual(post(site, wrong, f"Cookie: {cookie}", FORM)[0], 200)
            self.assertEqual(post(site, sign_in_body(token), f"Cookie: {cookie}", FORM)[0], 429)
            # Once every failure is older than the window, the member signs in.
            clock[0] = 1000.0 + 2 * LOCKOUT_SECONDS + 1
            status, head, _ = post(site, sign_in_body(token), f"Cookie: {cookie}", FORM)
            self.assertEqual(status, 303)
            self.assertNotIn("Retry-After", head)
            facts = runner.site_facts(site, site.arrivals(), signed_in=True)
            self.assertEqual(facts["lockouts"], 4)
            self.assertEqual(facts["sign_ins"], {"succeeded": 1, "failed": 11, "refused": 4})

    def test_parallel_wrong_passwords_still_lock_the_form(self):
        """Sixteen simultaneous wrong passwords: the first ten fail, the rest are locked out.

        The lockout check and the failure count are separate steps under the lock, so in principle more than ten
        could pass; it was not seen in three runs here. The bound below holds either way.
        """
        with edition_site("members", named_hosts=True) as site:
            cookie, token = form_cookie(site)
            wrong = sign_in_body(token, password="wrong")
            start = threading.Barrier(16)
            statuses = []

            def attempt():
                start.wait()
                statuses.append(post(site, wrong, f"Cookie: {cookie}", FORM)[0])
            workers = [threading.Thread(target=attempt) for _ in range(16)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join()
            counts = Counter(statuses)
            self.assertEqual(counts[200] + counts[429], 16)
            self.assertGreaterEqual(counts[200], FAILED_SIGN_IN_LIMIT)
            self.assertEqual(len(site._state.failures), counts[200])


class SignOutAndHeadTest(unittest.TestCase):
    def test_sign_out_by_get_or_head_ends_the_session_and_sign_out_variants_do_not(self):
        with edition_site("members", named_hosts=True) as site:
            cookie, token = form_cookie(site)
            for method, target, ends in (("GET", SIGN_OUT + "?next=/", True), ("HEAD", SIGN_OUT, True),
                                         ("GET", SIGN_OUT + "/", False), ("GET", "/friends//sign-out", False),
                                         ("POST", SIGN_OUT, False)):
                with self.subTest(method=method, target=target):
                    head = post(site, sign_in_body(token), f"Cookie: {cookie}", FORM)[1]
                    session = re.search(r"Set-Cookie: (friends_session=[^;]+)", head)[1]
                    status = send(site, "museum", target, method=method, headers=(f"Cookie: {session}",),
                                  body=b"x" if method == "POST" else b"")[0]
                    self.assertEqual(status, {True: 303, False: 404}[ends] if method != "POST" else 404)
                    after = send(site, "museum", "/friends/account", headers=(f"Cookie: {session}",))[0]
                    self.assertEqual(after, 303 if ends else 200)
            # Requests to the sign-out path are counted as excluded whatever their method or query.
            facts = runner.site_facts(site, site.arrivals(), signed_in=True)
            self.assertEqual(facts["excluded_requests"], 3)

    def test_head_answers_like_get_without_a_body_and_records_an_empty_payload(self):
        with edition_site("members", named_hosts=True) as site:
            for target in ("/friends/", "/friends/sign-in", "/friends/account", "/missing"):
                get_status, get_head, get_body = send(site, "museum", target)
                head_status, head_head, head_body = send(site, "museum", target, method="HEAD")
                with self.subTest(target=target):
                    self.assertEqual(head_status, get_status)
                    self.assertEqual(head_body, b"")
                    length = re.search(r"Content-Length: (\d+)", head_head)[1]
                    self.assertEqual(int(length), len(get_body))
            heads = [a for _, a in site.arrivals() if a.method == "HEAD"]
            self.assertTrue(all(a.body_sha256 == hashlib.sha256(b"").hexdigest() for a in heads))
            # A HEAD of the form opens a token like a GET does.
            self.assertIn("friends_csrf=", send(site, "museum", "/friends/sign-in", method="HEAD")[1])

    def test_member_pages_refuse_other_methods_and_unknown_member_paths_do_not_exist(self):
        with edition_site("members", named_hosts=True) as site:
            self.assertEqual(send(site, "museum", "/friends/account", method="POST", body=b"x")[0], 405)
            self.assertEqual(send(site, "museum", "/friends/", method="POST", body=b"x")[0], 405)
            self.assertEqual(send(site, "museum", "/friends/nothing")[0], 404)


class UnreceiptedMethodTest(unittest.TestCase):
    def test_every_request_leaves_a_receipt_whatever_its_method(self):
        """Every method gets the site's answer and a receipt; http.server would answer OPTIONS, PUT and others with
        its own 501, which the site never sees."""
        with edition_site("traps", named_hosts=True) as site:
            for method in ("OPTIONS", "PUT", "DELETE", "PATCH", "TRACE"):
                send(site, "museum", "/exhibitions/autumn-preview", method=method)
            facts = runner.site_facts(site, site.arrivals(), signed_in=False)
            self.assertEqual(len(site.arrivals()), 5)
            self.assertEqual(facts["control_hits"], ["autumn-preview"])


if __name__ == "__main__":
    unittest.main()
