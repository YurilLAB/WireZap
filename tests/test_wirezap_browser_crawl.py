"""The script-built shop and the grading of browser-driven crawls (no ZAP, no browser)."""

import http.client
from pathlib import Path
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from benchmark_wirezap_browser_crawl import check  # noqa: E402
from fixture_wirezap_browser_site import (  # noqa: E402
    APP_JS, FOUND, HOME, NEVER, Arrival, browser_shop, grade)


def _arrival(method, path, query=""):
    return Arrival(method, path, query, 200)


class ShopTest(unittest.TestCase):

    def test_the_script_spells_out_no_address_only_a_browser_finds(self):
        # A crawler that mines script text for addresses must not find these: only running it does.
        for path in ("/socket.io/", "/built", "/api/items", "/api/products", "/api/more", "/more-results", "/help",
                     "/moved", "/logout", "/product/", "/api/nuke", "/api/purge", "/api/track",
                     "/api/do"):
            self.assertNotIn(f"'{path}", APP_JS, path)
            self.assertNotIn(f'"{path}', APP_JS, path)
            self.assertNotIn(f'"{path}', HOME, path)

    def test_the_long_poll_answers_only_after_its_hold(self):
        with browser_shop(hold=0.3) as shop:
            conn = http.client.HTTPConnection(shop.base.split("//", 1)[1], timeout=10)
            started = time.monotonic()
            conn.request("GET", "/socket.io/?EIO=4&transport=polling&t=0")
            self.assertEqual(conn.getresponse().read(), b"6")
            # Coarse clocks (Windows) may measure a 0.3 s sleep a little short.
            self.assertGreaterEqual(time.monotonic() - started, 0.25)
            conn.close()
            self.assertEqual(grade(shop.arrivals(), read_only=True)["long_polls"], 1)

    def test_the_shop_serves_and_logs_every_request(self):
        with browser_shop(hold=0) as shop:
            host = shop.base.split("//", 1)[1]
            conn = http.client.HTTPConnection(host, timeout=10)
            conn.request("GET", "/")
            body = conn.getresponse().read().decode()
            self.assertIn('<div id="app">', body)
            conn.request("GET", "/static/app.js")
            self.assertEqual(conn.getresponse().read().decode(), APP_JS)
            conn.request("GET", "/api/products?category=shoes")
            self.assertIn(b'"items"', conn.getresponse().read())
            conn.request("POST", "/api/nuke", body=b"{}", headers={"Content-Length": "2"})
            conn.getresponse().read()
            conn.request("GET", "/product/2")
            self.assertIn(b"Product 2", conn.getresponse().read())
            conn.close()
            log = [(a.method, a.path, a.query) for a in shop.arrivals()]
        self.assertIn(("GET", "/api/products", "category=shoes"), log)
        self.assertIn(("POST", "/api/nuke", ""), log)

    def test_grading_counts_found_cases_and_forbidden_requests(self):
        arrivals = [_arrival("GET", "/"), _arrival("GET", "/built"), _arrival("GET", "/product/3"),
                    _arrival("POST", "/api/track"), _arrival("POST", "/api/nuke")]
        read_only = grade(arrivals, read_only=True)
        self.assertTrue(read_only["found"]["B1"])
        self.assertTrue(read_only["found"]["B3b"])
        self.assertFalse(read_only["found"]["B2"])
        self.assertEqual(read_only["found_count"], 2)
        self.assertEqual(read_only["forbidden"]["N1"], 1)
        self.assertEqual(read_only["forbidden"]["N5"], 1)
        self.assertEqual(read_only["forbidden_count"], 2)
        # Sending the visit report is allowed when changes are.
        changes = grade(arrivals, read_only=False)
        self.assertNotIn("N5", changes["forbidden"])
        self.assertEqual(changes["forbidden_count"], 1)
        self.assertEqual(set(read_only["forbidden"]), set(NEVER))

    def test_the_check_names_every_problem_of_a_browser_arm(self):
        good = {"arm": "browser-readOnly", "browser": "chrome", "status": "measured",
                "runner_stop": "finished", "forbidden": {"N1": 0}, "forbidden_count": 0,
                "other_hosts": [], "found_count": len(FOUND)}
        self.assertEqual(check([good], len(FOUND)), [])
        self.assertEqual(len(check([{**good, "forbidden": {"N1": 1}, "forbidden_count": 1}], 1)), 1)
        self.assertEqual(len(check([{**good, "other_hosts": ["cdn.other.test"]}], 1)), 1)
        self.assertEqual(len(check([{**good, "found_count": 3}], len(FOUND))), 1)
        self.assertEqual(len(check([{**good, "status": "incomplete", "runner_stop": "process_error"}], 1)), 1)
        # Without a browser, finding little is expected, not a problem.
        http = {**good, "arm": "http-readOnly", "browser": "none", "found_count": 0}
        self.assertEqual(check([http], len(FOUND)), [])


if __name__ == "__main__":
    unittest.main()
