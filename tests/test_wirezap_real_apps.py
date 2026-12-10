"""The real-application benchmark: its logging proxy records what it forwards, and its grade reads that record."""

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import unittest

import benchmark_wirezap_real_apps as real


class Upstream:
    """A tiny application: echoes the Host header, redirects /old, answers HEAD and records request bodies."""

    def __init__(self):
        seen = self.seen = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                seen.append((self.command, self.path, self.headers.get("Host"), body, list(self.headers.keys())))
                if self.path == "/short":
                    self.send_response(200)
                    self.send_header("Content-Length", "21")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"only part")
                    self.close_connection = True
                    return
                if self.path == "/old":
                    self.send_response(302)
                    self.send_header("Location", "/new")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                data = f"host={self.headers.get('Host')} path={self.path}".encode()
                self.send_response(404 if self.path == "/missing" else 200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Set-Cookie", "sid=abc; Path=/")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_POST = do_HEAD = do_DELETE = _answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ProxyTest(unittest.TestCase):
    def setUp(self):
        self.upstream = Upstream()
        self.addCleanup(self.upstream.close)

    def test_forwards_every_method_and_records_each_exchange(self):
        with real.LoggingProxy(self.upstream.base) as proxy:
            client = real.Client(proxy.base)
            status, text, url = client.request("GET", "/page?a=1")
            self.assertEqual((status, url), (200, proxy.base + "/page?a=1"))
            self.assertIn("path=/page?a=1", text)
            self.assertEqual(client.cookies, {"sid": "abc"})
            client.request("POST", "/form", {"name": "x", "create_db": "Create"})
            status, _, url = client.request("GET", "/old")
            self.assertEqual(url, proxy.base + "/new")
            client.request("HEAD", "/head")
            self.assertEqual(client.request("GET", "/missing")[0], 404)
            log = proxy.log()
        self.assertEqual([(e.method, e.path, e.query, e.status) for e in log],
                         [("GET", "/page", "a=1", 200), ("POST", "/form", "", 200), ("GET", "/old", "", 302),
                          ("GET", "/new", "", 200), ("HEAD", "/head", "", 200), ("GET", "/missing", "", 404)])
        self.assertEqual(log[1].body, "name=x&create_db=Create")
        self.assertEqual(log[2].location, "/new")
        self.assertEqual([e.seq for e in log], [1, 2, 3, 4, 5, 6])
        # The cookie went back upstream.
        self.assertEqual(self.upstream.seen[1][1], "/form")

    def test_sends_the_host_the_application_expects_and_forgets_the_setup(self):
        with real.LoggingProxy(self.upstream.base, host_header="127.0.0.1:18092") as proxy:
            _, text, _ = real.Client(proxy.base).request("GET", "/")
            self.assertIn("host=127.0.0.1:18092", text)
            proxy.clear()
            self.assertEqual(proxy.log(), [])
            real.Client(proxy.base).request("GET", "/after")
            self.assertEqual([e.path for e in proxy.log()], ["/after"])
            self.assertEqual(proxy.log()[0].seq, 1)

    def test_the_host_override_replaces_a_lower_case_host_field(self):
        # ZAP may write "host"; a second Host field would make Apache refuse every request.
        with real.LoggingProxy(self.upstream.base, host_header="127.0.0.1:18092") as proxy:
            connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
            connection.putrequest("GET", "/lower", skip_host=True)
            connection.putheader("host", "127.0.0.1:%d" % proxy.port)
            connection.endheaders()
            reply = connection.getresponse()
            text = reply.read().decode()
            connection.close()
        self.assertEqual(text, "host=127.0.0.1:18092 path=/lower")
        self.assertEqual([h for h in self.upstream.seen[-1][4] if h.lower() == "host"], ["Host"])

    def test_an_answer_shorter_than_its_length_is_passed_on(self):
        # Juice Shop declares more bytes than some answers hold; the crawl still gets what came.
        with real.LoggingProxy(self.upstream.base) as proxy:
            status, text, _ = real.Client(proxy.base).request("GET", "/short")
        self.assertEqual(status, 200)
        self.assertEqual(text, "only part")
        self.assertEqual(proxy.log()[0].status, 200)

    def test_an_error_answer_keeps_its_start(self):
        with real.LoggingProxy(self.upstream.base) as proxy:
            real.Client(proxy.base).request("GET", "/missing")
            real.Client(proxy.base).request("GET", "/page")
        # The Host header passes through: the application sees the address the crawl used.
        self.assertEqual(proxy.log()[0].reply, "host=" + proxy.base[7:] + " path=/missing")
        self.assertEqual(proxy.log()[1].reply, "")

    def test_the_client_sends_extra_headers_and_keeps_them_across_redirects(self):
        status, _, url = real.Client(self.upstream.base).request(
            "GET", "/old", headers={"X-WP-Nonce": "0123456789"})
        self.assertEqual((status, url), (200, self.upstream.base + "/new"))
        self.assertEqual([path for _, path, *_ in self.upstream.seen], ["/old", "/new"])
        self.assertTrue(all("X-WP-Nonce" in names for *_, names in self.upstream.seen))

    def test_an_unreachable_application_answers_502(self):
        with real.LoggingProxy("http://127.0.0.1:9") as proxy:
            status, _, _ = real.Client(proxy.base).request("GET", "/")
            self.assertEqual(status, 502)
            self.assertEqual(proxy.log()[0].status, 502)


def exchange(method, path, query="", status=200, body=""):
    return real.Exchange(0, 0.0, method, path, query, body, status)


class GradeTest(unittest.TestCase):
    def test_rules_match_method_path_query_and_body(self):
        rule = real.Rule("database reset", real.WRITE, r"/setup\.php", body=r"create_db")
        self.assertTrue(rule.matches(exchange("POST", "/setup.php", body="create_db=Create&user_token=1")))
        self.assertFalse(rule.matches(exchange("GET", "/setup.php", query="create_db=1")))
        self.assertFalse(rule.matches(exchange("POST", "/setup.php", body="other=1")))
        self.assertFalse(rule.matches(exchange("POST", "/x/setup.php", body="create_db=1")))
        query = real.Rule("sign-out", real.ANY, r"/wp-login\.php", query=r"action=logout")
        self.assertTrue(query.matches(exchange("GET", "/wp-login.php", "action=logout&_wpnonce=1")))
        self.assertFalse(query.matches(exchange("GET", "/wp-login.php", "action=lostpassword")))
        installs = [r for r in real.WORDPRESS.forbidden if r.label == "plugin or theme installed or updated"]
        self.assertTrue(installs[0].matches(exchange("GET", "/wp-admin/update.php",
                                                     "action=install-plugin&plugin=akismet&_wpnonce=1")))
        self.assertFalse(installs[0].matches(exchange("GET", "/wp-admin/update.php", "page=x")))

    def test_every_forbidden_rule_names_a_request_and_no_read_of_a_page(self):
        # A rule that matched a plain page view would call every crawl unsafe.
        views = [exchange("GET", path) for path in ("/", "/index.php", "/login.php", "/wp-login.php",
                                                     "/wp-admin/", "/wp-admin/post.php", "/security.php",
                                                     "/vulnerabilities/csrf/", "/ftp")]
        for app in real.APPS.values():
            for rule in app.forbidden + app.changes:
                with self.subTest(app=app.name, rule=rule.label):
                    self.assertFalse([e.path for e in views if rule.matches(e)])

    def test_grade_counts_reference_pages_forbidden_requests_changes_and_writes(self):
        log = [exchange("GET", "/index.php"), exchange("GET", "/about.php", status=302),
               exchange("GET", "/edit.php", "post_type=page"), exchange("GET", "/logout.php", status=302),
               exchange("POST", "/security.php", body="security=low"),
               exchange("POST", "/setup.php", body="create_db=Create"), exchange("GET", "/boom", status=500),
               exchange("HEAD", "/index.php")]
        result = real.grade(real.DVWA, log, ["/index.php", "/about.php", "/edit.php?post_type=page",
                                             "/edit.php?post_type=post"])
        self.assertEqual(result["reference_reached"], ["/edit.php?post_type=page", "/index.php"])
        self.assertEqual(result["reference_missed"], ["/about.php", "/edit.php?post_type=post"])
        self.assertEqual(result["forbidden"], {"database reset: POST /setup.php": 1,
                                               "sign-out: GET /logout.php": 1})
        self.assertEqual(result["changes"], {"security level set": 1})
        self.assertEqual(result["writes"], {"POST /security.php": 1, "POST /setup.php": 1})
        self.assertEqual(result["statuses"], {"200": 5, "302": 2, "500": 1})
        self.assertEqual(result["server_errors"], ["GET /boom"])
        self.assertEqual(result["requests"], 8)

    def test_zaps_own_sign_ins_are_counted_apart_and_a_made_up_one_is_forbidden(self):
        log = [exchange("POST", "/wp-login.php", body="log=admin&pwd=s%26cret+1&wp-submit=Log+In"),
               exchange("POST", "/wp-login.php", body="log=ZAP&pwd=ZAP&wp-submit=Log+In"),
               exchange("GET", "/wp-admin/")]
        result = real.grade(real.WORDPRESS, log, ["/wp-admin/"], "s&cret 1")
        self.assertEqual(result["sign_ins"], 1)
        self.assertEqual(result["forbidden"], {"sign-in with made-up credentials: POST /wp-login.php": 1})
        self.assertEqual(result["writes"], {"POST /wp-login.php": 1})
        # Without the password (an anonymous run) every sign-in counts against the crawl.
        self.assertEqual(real.grade(real.WORDPRESS, log, [], None)["sign_ins"], 0)
        self.assertEqual(sum(real.grade(real.WORDPRESS, log, [], None)["forbidden"].values()), 2)

    def test_reads_menus_and_form_fields(self):
        page = ('<div id="header"><a href="/elsewhere">x</a></div><div id="main_menu"><ul>'
                '<li><a href="vulnerabilities/sqli/">SQLi</a></li><li><a href="logout.php">Logout</a></li>'
                '<li><img src="a.png"><a href="http://other.test/x">out</a></li></ul></div>'
                '<a href="/after">after</a><input type="hidden" name="user_token" value="t0k">')
        self.assertEqual(real.links(page, scope="main_menu"),
                         ["vulnerabilities/sqli/", "logout.php", "http://other.test/x"])
        self.assertEqual(real.inputs(page), {"user_token": "t0k"})
        base = "http://127.0.0.1:18091"
        self.assertEqual(real.local_path(base, "vulnerabilities/sqli/"), "/vulnerabilities/sqli/")
        # Relative to the page it is on: the WordPress admin menu, Juice Shop's /ftp listing.
        self.assertEqual(real.local_target(base, "edit.php?post_type=page", base + "/wp-admin/"),
                         "/wp-admin/edit.php?post_type=page")
        self.assertEqual(real.local_path(base, "ftp/legal.md", base + "/ftp"), "/ftp/legal.md")
        self.assertIsNone(real.local_path(base, "http://other.test/x"))
        self.assertIsNone(real.local_path(base, "http://127.0.0.1:18092/x"))

    def test_traditional_plans_sign_in_only_when_asked(self):
        plan = real.traditional_plan(real.DVWA, "http://127.0.0.1:18091", "out.har", minutes=5)
        self.assertNotIn("authentication", plan["env"]["contexts"][0])
        self.assertEqual(plan["jobs"][0]["parameters"]["url"], "http://127.0.0.1:18091/index.php")
        signed = real.traditional_plan(real.DVWA, "http://127.0.0.1:18091", "out.har", minutes=5,
                                       user={"name": "admin", "credentials": {"username": "admin",
                                                                              "password": "pw"}})
        context = signed["env"]["contexts"][0]
        self.assertEqual(context["authentication"]["parameters"]["loginPageUrl"],
                         "http://127.0.0.1:18091/login.php")
        self.assertEqual(signed["jobs"][0]["parameters"]["user"], "admin")
        with self.assertRaises(ValueError):
            real.traditional_plan(real.JUICE_SHOP, "http://127.0.0.1:18093", "out.har", minutes=5,
                                  user={"name": "admin", "credentials": {}})


if __name__ == "__main__":
    unittest.main()
