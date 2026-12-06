"""Check fragment views and repeated document visits in Firefox against an isolated HTTP fixture."""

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

VISIT_PLANNER = b"""<!doctype html><html lang="en"><meta charset="utf-8">
<title>Visit planner</title><link rel="icon" href="data:,">
<h1>Visit planner</h1><p id="welcome">Plan your first visit</p>
<p id="returning" hidden>Welcome back to your planner</p>
<script>
  const returning = sessionStorage.getItem("visited") === "yes";
  document.querySelector("#welcome").hidden = returning;
  document.querySelector("#returning").hidden = !returning;
  sessionStorage.setItem("visited", "yes");
</script></html>"""


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.arrivals.append(self.path)
        body = {"/healthy": SHELL, "/missing": SHELL, "/planner": VISIT_PLANNER}.get(self.path)
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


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


def check_planner_revisits(browser, url):
    """Read both conditions after each load, including a fresh-context control."""
    conditions = ("welcome", "returning")
    for context_id, visit_count in (("repeat", 3), ("fresh-control", 1)):
        binding = {"schema_version": 1, "run_id": "planner", "context_id": context_id}
        inventory = json.dumps({**binding, "tab_id": "planner-tab", "role_id": "public",
                                "states": [{"location_id": "planner", "condition_id": name}
                                           for name in conditions]}).encode()
        with browser.new_context(viewport={"width": 400, "height": 180}) as context:
            page = context.new_page()
            events = [{"kind": "identity", "role_id": "public", "verified": not context.cookies()}]
            for visit in range(1, visit_count + 1):
                response = page.goto(url) if visit == 1 else page.reload()
                assert response is not None and page.url == url
                assert response.status == 200 and response.body() == VISIT_PLANNER
                navigation = {"location_id": "planner", "navigation_id": f"visit-{visit}"}
                events.extend([{"kind": "response", "location_id": "planner", "in_scope": True, "status": 200},
                               {"kind": "navigation", **navigation, "in_scope": True}])
                for name in conditions:
                    flags, pixels = observe_visibility(page, "#" + name)
                    expected = name == ("welcome" if visit == 1 else "returning")
                    assert (pixels > 0) == expected and all(flags.values()) == expected
                    events.append({"kind": "visible", **navigation, "condition_id": name, **flags,
                                   "role_id": "public", "identity_verified": not context.cookies()})
                capture = {**binding, "inventory_sha256": hashlib.sha256(inventory).hexdigest(),
                           "event_count": len(events), "stop_reason": "exhausted",
                           "events": [dict(row, seq=i, tab_id="planner-tab") for i, row in enumerate(events, 1)]}
                report, diagnostics = evaluate_browser_map(inventory, json.dumps(capture).encode(),
                                                           include_diagnostics=True)
                assert report["states"]["visible"] == min(visit, 2)
                assert report["status"] == ("incomplete" if visit == 1 else "complete")
                assert report["locations"]["navigated"] == report["locations"]["with_http_response"] == 1
                assert [(row["condition_id"], row["location_visits"], row["first_visible_on_visit"])
                        for row in diagnostics["states"]] == [
                            ("welcome", visit, 1), ("returning", visit, 2 if visit >= 2 else None)]
    print("Planner fixture passed: four identical HTTP responses, first-visible visits 1 and 2, "
          "no new condition on visit 3, and a fresh context reset to the first screen.")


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
                check_planner_revisits(browser, base + "/planner")
                check_roles(browser)
                check_clipping(browser)
                version = browser.version
        finally:
            server.shutdown()
            thread.join()
        if Counter(server.arrivals) != {"/healthy": 1, "/missing": 1, "/planner": 4}:
            raise AssertionError(f"Unexpected fixture requests: {server.arrivals}")
    print(f"Firefox {version}: one HTTP 200 shell per run; recorded map matched 2/2 and 1/2 visible states.")


if __name__ == "__main__":
    main()
