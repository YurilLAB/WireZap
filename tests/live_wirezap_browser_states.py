"""Check two fragment views in a real Firefox browser against an isolated HTTP fixture."""

import hashlib
import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import sys
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.wirezap.browser_map import evaluate_browser_map
from fixture_wirezap_browser_roles import check_roles
from fixture_wirezap_visibility import check_clipping, observe_visibility


SHELL = b"""<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Fragment fixture</title>
<link rel="icon" href="data:,">
<a href="#details">Show details</a>
<main>
  <h1 id="overview">Overview</h1>
  <h1 id="details" hidden>Details</h1>
  <h1 id="unavailable" hidden>Temporarily unavailable</h1>
</main>
<script>
  function render() {
    const atDetails = location.hash === "#details";
    const available = location.pathname === "/healthy";
    document.querySelector("#overview").hidden = atDetails;
    document.querySelector("#details").hidden = !atDetails || !available;
    document.querySelector("#unavailable").hidden = !atDetails || available;
    document.documentElement.dataset.settled = location.hash.slice(1);
  }
  window.addEventListener("hashchange", render);
  render();
</script></html>"""


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.arrivals.append(self.path)
        if self.path not in ("/healthy", "/missing"):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(SHELL)))
        self.end_headers()
        self.wfile.write(SHELL)


def check_views(browser, url, *, details_expected):
    from playwright.sync_api import expect

    with browser.new_context() as context:
        page = context.new_page()
        page.set_default_timeout(5000)
        # This fixture serves the same public shell to every fresh, cookieless context.
        if context.cookies():
            raise AssertionError("The fixture requires an empty browser context.")
        inventory = {
            "schema_version": 1, "run_id": "fixture", "context_id": "fresh",
            "tab_id": "fixture-tab", "role_id": "public",
            "states": [{"location_id": name, "condition_id": name} for name in ("overview", "details")],
        }
        raw_inventory = json.dumps(inventory).encode()
        events = []

        def record(kind, **fields):
            events.append({"seq": len(events) + 1, "tab_id": "fixture-tab", "kind": kind, **fields})

        def record_view(name):
            visibility, _ = observe_visibility(page, "#" + name)
            record("navigation", navigation_id=name, location_id=name, in_scope=True)
            record("visible", navigation_id=name, location_id=name, condition_id=name,
                   role_id="public", identity_verified=not context.cookies(),
                   **visibility)

        record("identity", role_id="public", verified=True)
        response = page.goto(url + "#overview")
        if response is None or response.status != 200 or response.body() != SHELL:
            raise AssertionError("The fixture did not return the expected shell.")
        record("response", location_id="overview", in_scope=True, status=response.status)
        original_document = page.evaluate_handle("document")
        overview = page.get_by_role("heading", name="Overview", exact=True)
        details = page.get_by_role("heading", name="Details", exact=True)
        unavailable = page.get_by_role("heading", name="Temporarily unavailable", exact=True)
        expect(overview).to_be_visible()
        expect(overview).to_be_in_viewport()
        expect(details).to_be_hidden()

        record_view("overview")
        details_link = page.get_by_role("link", name="Show details")
        if details_link.get_attribute("href") != "#details":
            raise AssertionError("The expected details reference was missing.")
        record("reference", location_id="details", in_scope=True)
        details_link.click()
        expect(page).to_have_url(url + "#details")
        # Wait for the final render in both fixtures before checking any absence.
        expect(page.locator("html")).to_have_attribute("data-settled", "details")
        expect(overview).to_be_hidden()
        if details_expected:
            expect(details).to_be_visible()
            expect(details).to_be_in_viewport()
            expect(unavailable).to_be_hidden()
        else:
            expect(details).to_be_hidden()
            expect(unavailable).to_be_visible()
            expect(unavailable).to_be_in_viewport()
        if not page.evaluate("original => document === original", original_document):
            raise AssertionError("Changing the fragment replaced the original document.")

        record_view("details")
        capture = {
            "schema_version": 1, "run_id": "fixture", "context_id": "fresh",
            "inventory_sha256": hashlib.sha256(raw_inventory).hexdigest(),
            "event_count": len(events), "stop_reason": "exhausted", "events": events,
        }
        report, diagnostics = evaluate_browser_map(
            raw_inventory, json.dumps(capture).encode(), include_diagnostics=True,
        )
        states = [(row["location_id"], row["condition_id"], row["visible"]) for row in diagnostics["states"]]
        if states != [("overview", "overview", True), ("details", "details", details_expected)]:
            raise AssertionError("Recorded evidence credited the wrong fragment state.")
        expected_states = {"expected": 2, "visible": 2 if details_expected else 1,
                           "unverified": 0 if details_expected else 1}
        expected_status = "complete" if details_expected else "incomplete"
        if report["states"] != expected_states or report["status"] != expected_status:
            raise AssertionError("Recorded coverage disagrees with the visible fixture headings.")
        if report["locations"] != {"expected": 2, "referenced": 1, "with_http_response": 1, "navigated": 2}:
            raise AssertionError("The evidence map confused a fragment change with another response.")


def main():
    if not __debug__:
        raise SystemExit("The browser fixture requires Python assertions. Run without -O or PYTHONOPTIMIZE.")
    namespace = Path("/proc/self/ns/net")
    if not namespace.is_symlink() or os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink(namespace):
        raise SystemExit("Run this fixture with tests/with_loopback_only.py.")
    from playwright.sync_api import sync_playwright

    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        server.arrivals = []
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            with sync_playwright() as playwright, playwright.firefox.launch(timeout=15000) as browser:
                base = f"http://127.0.0.1:{server.server_port}"
                check_views(browser, base + "/healthy", details_expected=True)
                check_views(browser, base + "/missing", details_expected=False)
                check_roles(browser)
                check_clipping(browser)
                version = browser.version
        finally:
            server.shutdown()
            thread.join()
        if Counter(server.arrivals) != {"/healthy": 1, "/missing": 1}:
            raise AssertionError(f"Unexpected fixture requests: {server.arrivals}")
    print(f"Firefox {version}: one HTTP 200 shell per run; recorded map matched 2/2 and 1/2 visible states.")


if __name__ == "__main__":
    main()
