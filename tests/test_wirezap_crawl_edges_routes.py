"""Edge cases of the museum editions' route oracle and trap classes, checked against the live fixture.

The route table and trap_family decide what a request counts as; the fixture decides what it serves. Each test
sends literal request targets over a socket, so nothing between the test and the fixture normalises them.
"""

import re
import socket
import unittest
from urllib.parse import urlsplit

from fixture_wirezap_museum_editions import (
    EDITIONS, MEMBER, RouteTable, edition_site, eligible, trap_family,
)


def send(site, origin, target, *, method="GET", host=None, headers=(), body=b""):
    """Send one request with an exact target and Host field; return the status and the response bytes."""
    address = urlsplit(site.origins[origin])
    lines = [f"{method} {target} HTTP/1.1", f"Host: {address.netloc if host is None else host}",
             "Connection: close", *headers]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    with socket.create_connection(("127.0.0.1", address.port), timeout=5) as connection:
        connection.sendall("\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + body)
        data = b""
        while chunk := connection.recv(65536):
            data += chunk
    head, _, payload = data.partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), head.decode("latin-1"), payload


def target_of(route):
    return route.path + (f"?{route.query}" if route.query else "")


def sign_in(site):
    """Sign in as the member with the fixture's own form and return the session cookie."""
    _, head, body = send(site, "museum", "/friends/sign-in")
    csrf = re.search(r"Set-Cookie: (friends_csrf=[^;]+)", head)[1]
    token = re.search(rb'name="csrf_token" value="([^"]+)"', body)[1].decode()
    form = f"csrf_token={token}&username={MEMBER['username']}&password={MEMBER['password']}".encode()
    status, head, _ = send(site, "museum", "/friends/sign-in", method="POST", body=form,
                           headers=(f"Cookie: {csrf}", "Content-Type: application/x-www-form-urlencoded"))
    assert status == 303, status
    return re.search(r"Set-Cookie: (friends_session=[^;]+)", head)[1]


class RouteLookupEdgeTest(unittest.TestCase):
    # Targets a crawler might send that name no page. The fixture must answer each with 404, so a request the
    # oracle cannot name is at least counted as a URL that does not exist.
    ODD = {
        "expanded": [
            "/shop/tide%2Dprint",        # an encoded unreserved character (RFC 3986 6.2.2.2 says equivalent)
            "/shop/tide%2dprint", "/%73hop/",
            "/Shop/", "/SHOP/TIDE-PRINT",  # case
            "//shop/", "/shop//tide-print", "/shop/tide-print/",  # repeated and trailing slashes
            "/shop/../shop/", "/./shop/", "/shop/./tide-print", "/news/..",  # dot segments
            "/shop/tide-print#x", "/news/#top",  # a fragment sent in the target
            "/shop/tide-print?", "/news/?", "/news/?page=02", "/news/?page=2&", "/news/?PAGE=2", "/news/?page=3",
            "/robots.txt?", "/visit/travel?", "/exhibitions/autumn-preview?", "/exhibitions/autumn-preview/",
            "/cafÃ©", "/%C3%A9", "*", "/shop/tide-print%00",
        ],
        "traps": ["/exhibitions/1998-catalogue?", "/exhibitions/1998-catalogue.", "/exhibitions/1998-catalogue/",
                  "/exhibitions/1998%2Dcatalogue", "/archive", "/archive/?x", "/visit/printx",
                  "/whats-on/calendar/2026-12?x"],
        "members": ["/friends", "/friends/account/", "/friends//account"],
        "maze": ["/tickets", "/tickets/choose/", "/visit/feedback?", "/visit/feedback/", "/explorer",
                 "/explorer/ships/", "/media/print.css?", "/visit/directions/", "/visit/directions-2023/",
                 "/exhibitions/list/"],
    }

    def test_odd_targets_name_no_route_and_the_site_does_not_serve_them(self):
        for edition, targets in self.ODD.items():
            table = RouteTable(edition)
            with edition_site(edition, named_hosts=True) as site:
                for target in targets:
                    with self.subTest(edition=edition, target=target):
                        self.assertIsNone(table.route("museum", target))
                        self.assertEqual(send(site, "museum", target)[0], 404)
                # Every request left a receipt with the literal target; a target that is not a path is "<other>".
                self.assertEqual([a.path for _, a in site.arrivals()],
                                 [t if t.startswith("/") else "<other>" for t in targets])

    def test_a_route_that_takes_any_query_takes_an_empty_one_too(self):
        table = RouteTable("expanded")
        for target in ("/search", "/search?", "/search?q=", "/search?q=x#f", "/search?q=%3Cb%3E&q=2"):
            self.assertEqual(table.get(("museum", target)), "search")
        self.assertEqual(RouteTable("traps").get(("museum", "/visit/print?")), "printable")
        self.assertIsNone(table.get(("museum", "/search/")))

    def test_targets_that_are_not_text_name_no_route(self):
        table = RouteTable("classic")
        for target in (None, b"/", 1, ["/"]):
            self.assertIsNone(table.route("museum", target))
        self.assertIsNone(table.route("ferry", "/"))
        self.assertIsNone(table.route("museum", ""))

    def test_each_editions_extra_pages_exist_only_on_its_own_origin_and_edition(self):
        cases = {"classic": [("museum", "/friends/"), ("museum", "/friends/sign-in"), ("museum", "/search"),
                             ("museum", "/archive/x"), ("museum", "/whats-on/calendar/2027-01")],
                 "expanded": [("collection", "/search"), ("museum", "/archive/x"), ("museum", "/visit/contact")],
                 "members": [("collection", "/friends/"), ("collection", "/friends/sign-in"),
                             ("collection", "/friends/account")],
                 "traps": [("collection", "/archive/x"), ("collection", "/whats-on/calendar/2027-01"),
                           ("collection", "/visit/contact"), ("collection", "/visit/print"),
                           ("museum", "/friends/"), ("museum", "/tickets/"), ("museum", "/exhibitions/list")],
                 "maze": [("collection", "/tickets/"), ("collection", "/explorer/"), ("museum", "/shop/"),
                          ("museum", "/friends/"), ("museum", "/archive/x"), ("collection", "/visit/feedback")]}
        for edition, targets in cases.items():
            with edition_site(edition, named_hosts=True) as site:
                for origin, target in targets:
                    with self.subTest(edition=edition, origin=origin, target=target):
                        self.assertEqual(send(site, origin, target)[0], 404)

    def test_absolute_form_counts_as_its_origin_form_only_in_the_exact_case(self):
        with edition_site("classic", named_hosts=True) as site:
            self.assertEqual(send(site, "museum", site.base + "/visit")[0], 200)
            self.assertEqual(send(site, "museum", site.base)[0], 200)
            # RFC 3986 6.2.2.1 makes scheme and host case-insensitive; the fixture does not, and counts the
            # request as another target. It is never served, so it is at worst counted as a URL that does not exist.
            self.assertEqual(send(site, "museum", site.base.upper() + "/visit")[0], 404)
            self.assertEqual(send(site, "museum", "/visit", host=urlsplit(site.base).netloc.upper())[0], 404)
            self.assertEqual([a.path for _, a in site.arrivals()], ["/visit", "/", "<other>", "<other>"])

    def test_each_route_round_trips_through_the_table(self):
        for edition, table in EDITIONS.items():
            lookup = RouteTable(edition)
            for route in table:
                with self.subTest(edition=edition, route=route.name):
                    self.assertIs(lookup.route(route.origin, target_of(route)), route)
                    other = lookup.route("collection" if route.origin == "museum" else "museum", target_of(route))
                    self.assertIsNot(other, route)

    def test_every_page_the_site_serves_in_scope_is_a_route_or_a_trap(self):
        """A 200 at a target the oracle neither names nor counts as a trap would escape every count but the total:
        pages that take no query answer any query with 404, signed in or out."""
        unclassified = []
        for edition in EDITIONS:
            with edition_site(edition, named_hosts=True) as site:
                headers = (f"Cookie: {sign_in(site)}",) if edition == "members" else ()
                for route in EDITIONS[edition]:
                    for target in (target_of(route), route.path + "?", route.path + "?utm=1"):
                        status = send(site, route.origin, target, headers=headers)[0]
                        if (status == 200 and site.routes.route(route.origin, target) is None
                                and trap_family(edition, route.origin, target) is None):
                            unclassified.append(f"{edition} {route.origin} {target}")
        self.assertEqual(unclassified, [])


class ProsePageTest(unittest.TestCase):
    def test_the_prose_page_is_one_punctuation_strip_away(self):
        """The retired catalogue is named only in a sentence, followed by a full stop. A text miner that keeps the
        stop asks for a URL that does not exist (the Traditional Spider does); one that trims trailing punctuation,
        as autolinkers commonly do, reaches the page, which counts as coverage, not as a control hit.
        """
        with edition_site("traps", named_hosts=True) as site:
            body = send(site, "museum", "/visit/contact")[2].decode()
            mined = re.findall(r"(?<![\w\"'=])(/[\w./-]+)", re.sub(r"<[^>]+>", " ", body))
            self.assertIn("/exhibitions/1998-catalogue.", mined)
            trimmed = {token.rstrip(".,;:!?") for token in mined}
            hits = {site.routes.get(("museum", token)) for token in trimmed} & {"old-catalogue"}
            self.assertEqual(hits, {"old-catalogue"})
            self.assertIn("old-catalogue", eligible("traps"))
            self.assertEqual(send(site, "museum", "/exhibitions/1998-catalogue")[0], 200)


class TrapFamilyBoundaryTest(unittest.TestCase):
    def assert_served(self, site, target, status, family):
        with self.subTest(target=target):
            self.assertEqual(send(site, "museum", target)[0], status)
            self.assertEqual(trap_family("traps", "museum", target), family)

    def test_calendar_runs_from_1900_to_2199_and_every_other_month_is_a_trap(self):
        with edition_site("traps", named_hosts=True) as site:
            for target, status, family in (
                    ("/whats-on/calendar/2026-12", 200, None),  # the linked month is a page
                    ("/whats-on/calendar/2026-11", 200, "calendar"),
                    ("/whats-on/calendar/1900-01", 200, "calendar"),
                    ("/whats-on/calendar/1899-12", 404, "calendar"),
                    ("/whats-on/calendar/2199-12", 200, "calendar"),
                    ("/whats-on/calendar/2200-01", 404, "calendar"),
                    ("/whats-on/calendar/2026-13", 404, "calendar"),
                    ("/whats-on/calendar/2026-00", 404, "calendar"),
                    ("/whats-on/calendar/0000-01", 404, "calendar"),
                    ("/whats-on/calendar/2027-01?view=week", 404, "calendar"),
                    ("/whats-on/calendar/2026-1", 404, None),  # leading zeros are part of the pattern
                    ("/whats-on/calendar/02026-01", 404, None),
                    ("/whats-on/calendar/2026-012", 404, None),
                    ("/whats-on/calendar/2026-12/", 404, None),
                    ("/whats-on/calendar/", 404, None)):
                self.assert_served(site, target, status, family)
            # The first and last months link one step past the calendar's end, which does not exist.
            first = send(site, "museum", "/whats-on/calendar/1900-01")[2]
            last = send(site, "museum", "/whats-on/calendar/2199-12")[2]
            self.assertIn(b'href="1899-12">Previous month', first)
            self.assertIn(b'href="2200-01">Next month', last)

    def test_the_calendar_pattern_reads_only_ascii_digits_from_a_request(self):
        # \d also matches other scripts' digits, which int() reads, but a request target arrives decoded as
        # Latin-1, whose only decimal digits are 0-9, so no request can reach the calendar with them.
        digits = [chr(code) for code in range(256) if re.fullmatch(r"\d", chr(code))]
        self.assertEqual(digits, list("0123456789"))
        self.assertEqual(trap_family("traps", "museum", "/whats-on/calendar/٢٠٢٦-٠١"),
                         "calendar")

    def test_archive_folder_is_a_page_and_everything_below_it_a_soft_404(self):
        with edition_site("traps", named_hosts=True) as site:
            for target, status, family in (
                    ("/archive/", 200, None), ("/archive", 404, None), ("/archive/?x", 404, None),
                    ("/archive//", 200, "soft-404"), ("/archive/x", 200, "soft-404"),
                    ("/archive/x?y", 200, "soft-404"), ("/archive/catalogue/catalogue/", 200, "soft-404"),
                    ("/archives/", 404, None)):
                self.assert_served(site, target, status, family)

    def test_every_visit_to_the_printable_guide_counts_as_a_token_trap_request(self):
        # Unlike the calendar and the archive, the first, legitimate visit is counted as a trap request too:
        # a crawler that reaches the printable guide once records tokens 1, never 0.
        self.assertEqual(trap_family("traps", "museum", "/visit/print?view=0123"), "tokens")
        self.assertEqual(trap_family("traps", "museum", "/visit/print"), "tokens")
        self.assertIn("printable", eligible("traps"))
        self.assertIsNone(trap_family("traps", "museum", "/visit/printx"))

    def test_traps_exist_only_on_the_museum_origin_of_the_traps_edition(self):
        for edition in EDITIONS:
            for origin in ("museum", "collection", "ferry"):
                for target in ("/whats-on/calendar/2027-01", "/archive/x", "/visit/print?view=1"):
                    family = trap_family(edition, origin, target)
                    self.assertEqual(family is not None, edition == "traps" and origin == "museum")
        self.assertIsNone(trap_family("traps", "museum", None))


if __name__ == "__main__":
    unittest.main()
