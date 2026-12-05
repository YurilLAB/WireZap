"""Check two fragment views in a real Firefox browser against an isolated HTTP fixture."""

from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
from threading import Thread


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
        response = page.goto(url + "#overview")
        if response is None or response.status != 200 or response.body() != SHELL:
            raise AssertionError("The fixture did not return the expected shell.")
        original_document = page.evaluate_handle("document")
        overview = page.get_by_role("heading", name="Overview", exact=True)
        details = page.get_by_role("heading", name="Details", exact=True)
        unavailable = page.get_by_role("heading", name="Temporarily unavailable", exact=True)
        expect(overview).to_be_visible()
        expect(overview).to_be_in_viewport()
        expect(details).to_be_hidden()

        page.get_by_role("link", name="Show details").click()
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


def main():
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
                version = browser.version
        finally:
            server.shutdown()
            thread.join()
        if Counter(server.arrivals) != {"/healthy": 1, "/missing": 1}:
            raise AssertionError(f"Unexpected fixture requests: {server.arrivals}")
    print(f"Firefox {version}: one HTTP 200 shell per run; observed 2/2 and 1/2 expected views.")


if __name__ == "__main__":
    main()
