from copy import deepcopy
from html.parser import HTMLParser
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urldefrag, urljoin

import live_wirezap_spider_discovery
from live_wirezap_spider_discovery import (
    CLIENT_ALIAS_WARNING, FIELD_GUIDE, NOT_FOUND, PAGES, RECEIPT_HEADER, Site, compare_export,
    confirmed_client_alias, discovery_counts, fixture_spider_job, launch_fixture_plan, serving,
    without_appendix_link,
)


class PeakMemoryTest(unittest.TestCase):
    def test_peak_memory_sums_the_live_processes_of_one_group(self):
        with TemporaryDirectory() as tmp:
            proc = Path(tmp)

            def process(pid, group, hwm_kb, name="java"):
                folder = proc / str(pid)
                folder.mkdir()
                (folder / "stat").write_text(f"{pid} ({name}) S 1 {group} {group} 0 -1 4194304", encoding="ascii")
                (folder / "status").write_text(f"Name:\t{name}\nVmPeak:\t9 kB\nVmHWM:\t{hwm_kb} kB\n",
                                               encoding="ascii")

            process(100, 100, 2048, "zap.sh")
            # A command name may hold brackets and spaces: the fields are read after the last one.
            process(101, 100, 512000, "java) (x 1")
            process(200, 200, 999999)
            (proc / "self").mkdir()
            (proc / "300").mkdir()  # a process that ended while /proc was read
            self.assertEqual(live_wirezap_spider_discovery.group_peak_rss_mb(100, proc), 502)
            self.assertIsNone(live_wirezap_spider_discovery.group_peak_rss_mb(400, proc))
            self.assertIsNone(live_wirezap_spider_discovery.group_peak_rss_mb(100, proc / "missing"))


class BrowserLaunchTest(unittest.TestCase):
    def launch(self, *, chrome, root):
        with TemporaryDirectory() as tmp, \
                patch.object(live_wirezap_spider_discovery, "run_fixture_job", return_value=("finished", 0)) as run, \
                patch.object(live_wirezap_spider_discovery.os, "geteuid", create=True,
                             return_value=0 if root else 1000):
            work = Path(tmp)
            browser = work / "browser-binary"
            browser.touch()
            launch_fixture_plan({"jobs": []}, Path("/opt/zap"), browser, work, 30, chrome=chrome)
            command, env = run.call_args.args[0], run.call_args.kwargs["env"]
            linked = (work / "firefox").is_symlink()
        settings = [command[i + 1] for i, item in enumerate(command) if item == "-config"]
        return settings, env, linked, str(browser), str(work)

    def test_firefox_launch_is_unchanged_by_the_chrome_option(self):
        for root in (False, True):
            settings, env, linked, browser, work = self.launch(chrome=False, root=root)
            self.assertIn("selenium.firefoxBinary=" + browser, settings)
            self.assertFalse([item for item in settings if "chrome" in item])
            self.assertTrue(linked)
            self.assertEqual("1", env["MOZ_HEADLESS"])
            self.assertTrue(env["PATH"].startswith(work))
        self.assertEqual("firefox-headless", fixture_spider_job("spiderClient", "http://h", native_ajax=False)
                         ["parameters"]["browserId"])

    def test_chrome_launch_names_its_binary_and_drops_the_sandbox_only_as_root(self):
        for root in (False, True):
            settings, env, linked, browser, _ = self.launch(chrome=True, root=root)
            self.assertIn("selenium.chromeBinary=" + browser, settings)
            self.assertFalse([item for item in settings if "firefox" in item])
            self.assertFalse(linked)
            self.assertNotIn("MOZ_HEADLESS", env)
            sandbox = [item for item in settings if item.startswith("selenium.chromeArgs.arg(0).")]
            self.assertEqual(["selenium.chromeArgs.arg(0).argument=--no-sandbox",
                              "selenium.chromeArgs.arg(0).enabled=true"] if root else [], sandbox)
        job = fixture_spider_job("spiderClient", "http://h", native_ajax=False, chrome=True)
        self.assertEqual("chrome-headless", job["parameters"]["browserId"])
        self.assertNotIn("browserId", fixture_spider_job("spider", "http://h", native_ajax=False, chrome=True)
                         ["parameters"])


class DiscoveryCountsTest(unittest.TestCase):
    def record(self, target, *, headers=(), host="127.0.0.1:8000"):
        # Feed an actual HTTP/1.1 request through the fixture's request parser.
        request = Mock()
        lines = [f"GET {target} HTTP/1.1", f"Host: {host}", *headers, "", ""]
        request.makefile.return_value = BytesIO("\r\n".join(lines).encode("ascii"))
        site = SimpleNamespace(visits=[], receipts={}, server_port=8000, pages=PAGES)
        Site(request, ("127.0.0.1", 12345), site)
        return site.visits

    def test_field_notebook_positive_and_disconnected_editions_over_http(self):
        class Links(HTMLParser):
            def __init__(self, body, path):
                super().__init__()
                self.targets = set()
                self.path = path
                self.feed(body)

            def handle_starttag(self, tag, attrs):
                href = dict(attrs).get("href")
                if tag == "a" and href:
                    self.targets.add(urldefrag(urljoin(self.path, href)).url)

        notebook = {"/field-notes/", "/field-notes/editions/winter-survey", "/field-notes/access/boardwalk"}
        for connected in (True, False):
            with self.subTest(connected=connected), ThreadingHTTPServer(("127.0.0.1", 0), Site) as site:
                site.pages = FIELD_GUIDE if connected else without_appendix_link(FIELD_GUIDE)
                site.visits, site.receipts = [], {}
                bodies = {}
                with serving(site):
                    for path in site.pages:
                        connection = HTTPConnection(*site.server_address, timeout=3)
                        try:
                            connection.request("GET", path)
                            response = connection.getresponse()
                            self.assertEqual(response.status, 200)
                            bodies[path] = response.read().decode()
                        finally:
                            connection.close()
                self.assertEqual(len(bodies), 8)
                self.assertIn("FIELD-NOTES-WINTER-01", bodies["/field-notes/editions/winter-survey"])
                graph = {path: Links(body, path).targets for path, body in bodies.items()}
                self.assertEqual(graph["/field-notes/"], notebook - {"/field-notes/"})
                self.assertEqual(graph["/appendix"], {"/field-notes/"})
                self.assertEqual(graph["/chapter"], {"/appendix"} if connected else set())
                outside = set(graph) - notebook - {"/appendix"}
                self.assertEqual(set.union(*(graph[path] for path in outside)) & (notebook | {"/appendix"}),
                                 {"/appendix"} if connected else set())
        self.assertEqual(set(FIELD_GUIDE) - set(PAGES), notebook)

    def test_notebook_counts_use_each_engines_evidence(self):
        winter, boardwalk = "/field-notes/editions/winter-survey", "/field-notes/access/boardwalk"
        visits = [("/field-notes/", "document"), (winter, "empty"), (boardwalk + "#surface", "document")]
        for engine in ("spider", "spiderClient", "spiderAjax"):
            with self.subTest(engine=engine):
                result = discovery_counts(engine, visits, FIELD_GUIDE)
                reached = {"/field-notes/", winter} if engine == "spider" else {"/field-notes/"}
                self.assertEqual(result["expected"], 8)
                self.assertEqual(set(result["field_notebook"]["reached"]), reached)
                self.assertEqual(set(result["field_notebook"]["missing"]), {"/field-notes/", winter, boardwalk} - reached)

    def test_only_exact_fixture_urls_credit_the_declared_page(self):
        for target, host, expected in (
            ("/chapter", "127.0.0.1:8000", ["/chapter"]),
            ("/chapter", "127.0.0.1:8000 \t", ["/chapter"]),
            ("http://127.0.0.1:8000/chapter", "127.0.0.1:8000", ["/chapter"]),
            ("/chapter?draft=1", "127.0.0.1:8000", []),
            ("/chapter?", "127.0.0.1:8000", []),
            ("//chapter", "127.0.0.1:8000", []),
            ("/chapter", "localhost:8000", []),
            ("http://localhost:8000/chapter", "127.0.0.1:8000", []),
        ):
            with self.subTest(target=target, host=host):
                visits = self.record(target, host=host)
                self.assertEqual(discovery_counts("spider", visits)["reached"], expected)

    def test_server_grades_document_metadata_independently(self):
        destination = "Sec-Fetch-Dest: document"
        for headers, expected in (
            ([destination], ["/chapter"]),
            ([destination, "Sec-Fetch-Mode: navigate"], ["/chapter"]),
            ([destination, "Sec-Purpose: prefetch;prerender"], []),
            ([destination, "Purpose: prefetch"], []),
            ([destination, destination], []),
            ([destination, "sec-fetch-dest: iframe"], []),
            ([destination, "Sec-Fetch-Mode: cors"], []),
            ([destination, "Sec-Fetch-Mode: navigate", "Sec-Fetch-Mode: navigate"], []),
        ):
            with self.subTest(headers=headers):
                visits = self.record("/chapter", headers=headers)
                self.assertEqual(discovery_counts("spiderClient", visits)["reached"], expected)
                self.assertEqual(discovery_counts("spider", visits)["reached"], ["/chapter"])

    def test_background_only_and_auxiliary_requests_cannot_credit_a_browser_page(self):
        visits = [
            ("/", "document"), ("/", "empty"), ("/chapter", "empty"), ("/appendix", None),
            ("/rendered-page", "iframe"), ("/button-page", "document"), ("/button-page", "document"),
            ("/missing", "document"), ("/favicon.ico", "image"),
        ]
        browser = discovery_counts("spiderClient", visits)
        self.assertEqual(browser["reached"], ["/", "/button-page"])
        self.assertEqual(browser["document_requests"], {"/": 1, "/button-page": 2, "/missing": 1})
        self.assertEqual(sum(browser["requests"].values()), len(visits))
        self.assertEqual(discovery_counts("spiderAjax", visits)["reached"], browser["reached"])
        with self.assertRaises(ValueError):
            discovery_counts("unrecognized", visits)

    def test_legacy_job_requires_the_specific_provider_warning_and_job_start(self):
        title = "Automation plan warnings:"
        lines = ["Job spiderAjax started", title, "\t" + CLIENT_ALIAS_WARNING]
        for log, reason, code, expected in (
            (lines, "process_error", 2, True),
            (lines, "finished", 0, False),
            (lines, "wall_timeout", None, False),
            (lines[1:], "process_error", 2, False),
            (lines[:-1], "process_error", 2, False),
            (lines + ["\tAdditional warning"], "process_error", 2, False),
            (["Automation plan failures:", *lines], "process_error", 2, False),
            (lines + [title], "process_error", 2, False),
        ):
            self.assertEqual(confirmed_client_alias("\n".join(log), reason, code), expected)

    def test_http_spider_counts_distinct_inventory_gets_without_browser_metadata(self):
        result = discovery_counts("spider", [("/", None), ("/", None), ("/appendix", None), ("/robots.txt", None)])
        self.assertEqual(result["reached"], ["/", "/appendix"])
        self.assertEqual(result["requests"], {"/": 2, "/appendix": 1, "/robots.txt": 1})
        self.assertNotIn("document_requests", result)

    def export_rows(self, base, visits, inventory=PAGES):
        entries, receipts = [], {}
        for i, (route, destination) in enumerate(visits):
            marker = f"origin-{i}"
            body = inventory.get(route, NOT_FOUND)
            status = 200 if route in inventory else 404
            metadata = [("sec-fetch-dest", destination)]
            receipts[marker] = (route, metadata, status, body)
            entries.append({
                "request": {"method": "GET", "url": base + route,
                            "headers": [{"name": "Sec-Fetch-Dest", "value": destination}]},
                "response": {"status": status, "headers": [
                    {"name": RECEIPT_HEADER, "value": marker},
                    {"name": "Content-Type", "value": "text/html"},
                    {"name": "Content-Length", "value": str(len(body.encode()))}
                ], "content": {"text": body, "mimeType": "text/html"}},
            })
        return entries, receipts

    def test_export_compares_exact_fixture_pages_with_independent_server_records(self):
        base = "http://fixture.invalid"
        visits = [("/chapter", "document"), ("/button-page", "empty")]
        entries, receipts = self.export_rows(base, visits)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.har"
            self.assertEqual(compare_export(path, base, visits, receipts), {"status": "missing"})
            path.write_bytes(b'{"truncated"')
            self.assertEqual(compare_export(path, base, visits, receipts), {"status": "invalid"})
            for unusable in (None, {}, {"request": {"method": "GET"}}):
                with self.subTest(unusable=unusable):
                    path.write_text(json.dumps({"log": {"version": "1.2", "entries": [*entries, unusable]}}))
                    self.assertEqual(compare_export(path, base, visits, receipts), {"status": "invalid"})
            path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
            self.assertEqual(compare_export(path, base, visits, receipts), {
                "status": "matched", "http_pages": ["/button-page", "/chapter"], "document_pages": ["/chapter"],
                "seed_placeholders": 0,
            })
            # Identical totals but a different document cannot satisfy the check.
            swapped = [("/chapter", "empty"), ("/button-page", "document")]
            self.assertEqual(compare_export(path, base, swapped, receipts)["status"], "mismatch")
            entries[0]["response"]["content"]["text"] = "Wrong page"
            path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
            self.assertEqual(compare_export(path, base, visits, receipts), {
                "status": "mismatch", "http_pages": ["/button-page"], "document_pages": [],
                "exchange_error": "body_mismatch",
            })

    def test_check_every_exchange_even_when_the_verified_page_sets_stay_identical(self):
        base = "http://fixture.invalid"
        visits = [("/", "document"), ("/", "empty"), ("/icon", "image")]
        entries, receipts = self.export_rows(base, visits)
        repeat = entries[1]
        placeholder = {"request": {"method": "GET", "url": base}, "response": {
            "status": 0, "bodySize": 0, "content": {"size": 0}, "headers": [],
        }}
        def change_repeat(field, **changes):
            modified = deepcopy(entries)
            modified[1][field].update(changes)
            return modified

        lengths = deepcopy(repeat["response"]["headers"])
        lengths[-1]["value"] = "1000"
        changes = (
            ([placeholder, *reversed(entries), placeholder], None),
            ([entries[0], entries[2]], "missing_receipt"),
            (entries[:2], "missing_receipt"),
            ([*entries, repeat], "duplicate_receipt"),
            (change_repeat("response", _failureText="interrupted"), "transfer_failed"),
            (change_repeat("response", content={"text": "Incomplete", "mimeType": "text/html"}), "body_mismatch"),
            (change_repeat("response", headers=lengths), "response_headers_mismatch"),
            (change_repeat("response", headers=[]), "unknown_receipt"),
            (change_repeat("request", url=base + "/uncaptured"), "request_mismatch"),
            (change_repeat("request", headers=[{"name": "Sec-Fetch-Dest", "value": "document"}]), "request_mismatch"),
            ([*entries, {**placeholder, "response": {**placeholder["response"], "bodySize": 50}}],
             "unexpected_placeholder"),
        )
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.har"
            for rows, error in changes:
                with self.subTest(error=error, count=len(rows)):
                    path.write_text(json.dumps({"log": {"version": "1.2", "entries": rows}}))
                    actual = compare_export(path, base, visits, receipts)
                    self.assertEqual(actual["http_pages"], ["/"])
                    self.assertEqual(actual["document_pages"], ["/"])
                    self.assertEqual(actual.get("exchange_error"), error)
                    self.assertEqual(actual["status"], "mismatch" if error else "matched")
                    if error is None:
                        self.assertEqual(actual["seed_placeholders"], 2)

    def test_reused_copies_repeat_an_exported_exchange_and_add_no_page(self):
        base = "http://fixture.invalid"
        visits = [("/", "document"), ("/icon", "image")]
        entries, receipts = self.export_rows(base, visits)

        def copy(entry, age="0", destination="empty", **response):
            row = deepcopy(entry)
            row["request"]["headers"] = [{"name": "Sec-Fetch-Dest", "value": destination}]
            row["response"]["headers"].append({"name": "Age", "value": age})
            row["response"].update(response)
            return row

        unknown = copy(entries[0])
        unknown["response"]["headers"][0]["value"] = "origin-unknown"
        moved = copy(entries[0])
        moved["request"]["url"] = base + "/chapter"
        cases = (
            ([copy(entries[0], "3"), *entries, copy(entries[0], "12", "document")], None, 2),
            ([copy(entries[0]), entries[1]], "missing_receipt", None),
            ([*entries, unknown], "copy_without_exchange", None),
            ([*entries, moved], "request_mismatch", None),
            ([*entries, copy(entries[1])], "status_mismatch", None),
            ([*entries, copy(entries[0], content={"text": "Changed", "mimeType": "text/html"})], "body_mismatch",
             None),
            *(([*entries, copy(entries[0], age)], "invalid_age", None) for age in ("", "x", "-1", "\u0663")),
        )
        two_ages = copy(entries[0])
        two_ages["response"]["headers"].append({"name": "Age", "value": "1"})
        cases += (([*entries, two_ages], "invalid_age", None),)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.har"
            for rows, error, copies in cases:
                with self.subTest(error=error, count=len(rows)):
                    path.write_text(json.dumps({"log": {"version": "1.2", "entries": rows}}))
                    actual = compare_export(path, base, visits, receipts)
                    self.assertEqual(actual.get("exchange_error"), error)
                    self.assertEqual(actual["status"], "mismatch" if error else "matched")
                    if error is None:
                        self.assertEqual((actual["http_pages"], actual["document_pages"]), (["/"], ["/"]))
                        self.assertEqual((actual["reused_copies"], actual["seed_placeholders"]), (copies, 0))
                        self.assertNotIn("directory_placeholders", actual)

    def test_only_empty_ancestors_of_observed_inventory_pages_are_ignored(self):
        base = "http://fixture.invalid"
        leaf = "/field-notes/editions/winter-survey"
        visits = [(leaf, "document")]
        entries, receipts = self.export_rows(base, visits, FIELD_GUIDE)

        def placeholder(url):
            return {"request": {"method": "GET", "url": url},
                    "response": {"status": 0, "headers": [], "bodySize": 0, "content": {"size": 0}}}

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.har"

            def grade(extra, include_real=True):
                rows = extra + (entries if include_real else [])
                path.write_text(json.dumps({"log": {"version": "1.2", "entries": rows}}))
                return compare_export(path, base, visits, receipts, FIELD_GUIDE)

            nodes = [placeholder(base + parent) for parent in ("/field-notes", "/field-notes/editions")]
            self.assertEqual(grade(nodes), {"status": "matched", "http_pages": [leaf], "document_pages": [leaf],
                                            "seed_placeholders": 0, "directory_placeholders": 2})
            mixed = grade([placeholder(base), *nodes, placeholder(base + "/")])
            self.assertEqual((mixed["seed_placeholders"], mixed["directory_placeholders"]), (2, 2))
            self.assertEqual(grade([])["directory_placeholders"], 0)
            self.assertEqual(grade(nodes, include_real=False)["exchange_error"], "missing_receipt")
            for bad in ("/field-notes/access", leaf, "/other", "/field-notes/editions/", "/field-notes?x",
                        "/field-notes#top", "/field-notes//editions"):
                with self.subTest(url=bad):
                    self.assertEqual(grade([placeholder(base + bad)])["exchange_error"], "unexpected_placeholder")
            for section, change, error in (
                ("request", {"method": "POST"}, "unexpected_placeholder"),
                ("request", {"url": "http://other.invalid/field-notes"}, "unexpected_placeholder"),
                ("response", {"status": 200}, "unknown_receipt"),
                ("response", {"headers": [{"name": "Content-Length", "value": "0"}]}, "unexpected_placeholder"),
                ("response", {"_failureText": "aborted"}, "transfer_failed"),
                ("response", {"redirectURL": base + leaf}, "response_headers_mismatch"),
                ("response", {"content": {"size": 0, "text": "page"}}, "unexpected_placeholder"),
                ("response", {"content": {"size": 0, "compression": 1}}, "unexpected_placeholder"),
                ("response", {"content": {"size": 0, "encoding": "unknown"}}, "unexpected_placeholder"),
            ):
                with self.subTest(section=section, change=change):
                    altered = deepcopy(nodes[0])
                    altered[section].update(change)
                    self.assertEqual(grade([altered])["exchange_error"], error)

    def test_only_the_empty_origin_path_is_an_alias_for_root(self):
        base = "http://fixture.invalid"
        visits = [("/", "document"), ("/", "empty")]
        entries, receipts = self.export_rows(base, visits)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.har"
            for first, second, matched in (("", "", True), ("", "/", True), ("/", "", True),
                                           ("?", "/", False), ("//", "/", False), ("/#part", "/", False)):
                with self.subTest(first=first, second=second):
                    entries[0]["request"]["url"] = base + first
                    entries[1]["request"]["url"] = base + second
                    path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}))
                    result = compare_export(path, base, visits, receipts)
                    self.assertEqual(result["status"], "matched" if matched else "mismatch")
                    if matched:
                        self.assertEqual(result["http_pages"], ["/"])
                        self.assertEqual(result["document_pages"], ["/"])

    def test_empty_seed_must_be_well_formed_and_have_no_failure_or_redirect(self):
        base = "http://fixture.invalid"
        visits = [("/", "document")]
        entries, receipts = self.export_rows(base, visits)
        seed = {"status": 0, "bodySize": 0, "content": {"size": 0}, "headers": []}
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.har"
            for changes, error in (
                ({"content": {"size": 0, "text": ""}}, None),
                ({"bodySize": 0.0, "content": {"size": 0.0}}, None),
                ({"_error": "net::ERR_FAILED"}, "transfer_failed"),
                ({"_failureText": "NS_BINDING_ABORTED"}, "transfer_failed"),
                ({"redirectURL": base + "/chapter"}, "response_headers_mismatch"),
                ({"bodySize": False}, "unexpected_placeholder"),
                ({"content": {"size": False}}, "unexpected_placeholder"),
                ({"content": {"size": 0, "text": False}}, "unexpected_placeholder"),
                ({"content": {"size": 0, "text": []}}, "unexpected_placeholder"),
                ({"content": {"size": 0, "text": {}}}, "unexpected_placeholder"),
            ):
                with self.subTest(changes=changes):
                    placeholder = {"request": {"method": "GET", "url": base}, "response": {**seed, **changes}}
                    path.write_text(json.dumps({"log": {"version": "1.2", "entries": [placeholder, *entries]}}))
                    result = compare_export(path, base, visits, receipts)
                    self.assertEqual(result["status"], "mismatch" if error else "matched")
                    self.assertEqual(result.get("exchange_error"), error)

    def test_auxiliary_404_keeps_the_known_representation_and_size_types(self):
        base = "http://fixture.invalid"
        visits = [("/", "document"), ("/favicon.ico", "image")]
        entries, receipts = self.export_rows(base, visits)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.har"
            for header in ((None, None), ("Content-Encoding", "gzip"), ("Transfer-Encoding", "chunked"),
                           ("Content-Range", "bytes 0-38/100")):
                for size in (-1, len(NOT_FOUND), float(len(NOT_FOUND)), len(NOT_FOUND) + 0.5):
                    with self.subTest(header=header, size=size):
                        rows = deepcopy(entries)
                        response = rows[1]["response"]
                        response["bodySize"] = size
                        if header[0]:
                            response["headers"].append({"name": header[0], "value": header[1]})
                        path.write_text(json.dumps({"log": {"version": "1.2", "entries": rows}}))
                        result = compare_export(path, base, visits, receipts)
                        expected = "matched" if header[0] is None and size in (-1, len(NOT_FOUND)) else "mismatch"
                        self.assertEqual(result["status"], expected)
