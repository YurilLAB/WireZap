"""Measure packaged spider discovery against fixed loopback documentation sites."""

import argparse
import base64
import hashlib
from collections import Counter
from contextlib import contextmanager, nullcontext, suppress
import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import select
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.wirezap.har import MAX_HAR_BYTES, evaluate_har
from tools.wirezap.json_input import decode_json, read_bytes


PAGES = {
    "/": """<!doctype html><title>Guide</title><link rel="icon" href="data:,">
        <a href="/chapter">Chapter</a><a href="/chapter">Duplicate</a><a id="late">Rendered link</a>
        <button type="button" onclick="location.href='/button-page'">Next page</button>
        <script>document.querySelector('#late').href=['/rendered','-page'].join('')</script>""",
    "/chapter": '<a href="/appendix">Appendix</a>',
    "/appendix": "Appendix",
    "/rendered-page": "Rendered link arrived",
    "/button-page": "Button arrived",
}
# Keep the original edition available for comparisons with published five-page results.
FIELD_GUIDE = {
    **PAGES,
    "/appendix": """<!doctype html><title>Guide appendix</title><h1>Guide appendix</h1>
        <p>The field team records its survey methods and access notes after each visit.</p>
        <p><a href="/field-notes/">Read the field notebook</a></p>""",
    "/field-notes/": """<!doctype html><title>Field notebook</title><h1>Field notebook</h1>
        <p>The winter survey follows the boardwalk from the visitor centre to the creek.</p>
        <nav><a href="editions/winter-survey">Winter survey method</a>
        <a href="access/boardwalk#surface">Boardwalk access notes</a></nav>""",
    "/field-notes/editions/winter-survey": """<!doctype html><title>Winter survey</title>
        <h1>Winter survey method</h1><p>Record the tide and wind at each of the three numbered posts.
        Repeat the observation on the return walk and keep both entries in the notebook.</p>
        <p>Edition reference: FIELD-NOTES-WINTER-01.</p>""",
    "/field-notes/access/boardwalk": """<!doctype html><title>Boardwalk access notes</title>
        <h1>Boardwalk access notes</h1><h2 id="surface">Track surface</h2>
        <p>The demonstration route has a level timber deck and a rest area at the second post.
        The gravel spur beyond the last post is outside the survey route.</p>""",
}
BROWSER_ONLY = frozenset({"/rendered-page", "/button-page"})
NOTEBOOK_PATHS = frozenset(FIELD_GUIDE) - PAGES.keys()
NOT_FOUND = "<!doctype html><title>Not found</title>"
RECEIPT_HEADER = "X-WireZap-Fixture-Receipt"
FETCH_HEADERS = {"sec-fetch-dest", "sec-fetch-mode", "sec-purpose", "purpose"}
CLIENT_ALIAS_WARNING = "The AJAX Spider has been superseded by the Client Spider, so using that instead."


def browser_job(job):
    if job not in ("spider", "spiderClient", "spiderAjax"):
        raise ValueError("Unknown fixture spider job")
    return job != "spider"


def fetch_metadata(headers):
    return sorted((name.lower(), value.strip(" \t")) for name, value in headers
                  if name.lower() in FETCH_HEADERS)


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        # BaseHTTPRequestHandler normalizes leading double slashes in self.path.
        # Record the actual target so a lookalike can never credit an inventory URL.
        target = self.requestline.split()[1]
        authority = f"127.0.0.1:{self.server.server_port}"
        origin = "http://" + authority
        hosts = [value.strip(" \t") for value in self.headers.get_all("Host", [])]
        if target.startswith(origin + "/"):
            target = target[len(origin):]
        elif not target.startswith("/") or hosts != [authority]:
            target = "<other origin>"
        destinations = self.headers.get_all("Sec-Fetch-Dest", [])
        destination = destinations[0].strip(" \t") if len(destinations) == 1 else None
        if destination == "document":
            modes = [value.strip(" \t") for value in self.headers.get_all("Sec-Fetch-Mode", [])]
            if modes not in ([], ["navigate"]) or "Sec-Purpose" in self.headers or "Purpose" in self.headers:
                destination = None
        self.server.visits.append((target, destination))
        path = target.partition("?")[0]
        status = 200 if path in self.server.pages else 404
        text = self.server.pages.get(path, NOT_FOUND)
        body = text.encode()
        receipt = secrets.token_hex(16)
        self.server.receipts[receipt] = (target, fetch_metadata(self.headers.items()), status, text)
        self.send_response(status)
        self.send_header(RECEIPT_HEADER, receipt)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def discovery_counts(engine, visits, pages=PAGES):
    """Grade browser document visits independently of background resource requests."""
    requests = Counter(path for path, _ in visits)
    candidates = requests.keys()
    result = {"engine": engine, "expected": len(pages), "requests": dict(sorted(requests.items()))}
    if browser_job(engine):
        documents = Counter(path for path, destination in visits if destination == "document")
        result["document_requests"] = dict(sorted(documents.items()))
        candidates = documents.keys()
    reached = pages.keys() & candidates
    result["reached"] = sorted(reached)
    if NOTEBOOK_PATHS <= pages.keys():
        result["field_notebook"] = {
            "reached": sorted(NOTEBOOK_PATHS & reached), "missing": sorted(NOTEBOOK_PATHS - reached),
        }
    return result


def har_headers(message):
    fields = message.get("headers", [])
    if not isinstance(fields, list) or any(
        not isinstance(h, dict) or not isinstance(h.get("name"), str) or not isinstance(h.get("value"), str)
        for h in fields
    ):
        raise ValueError("Invalid fixture export headers")
    return [(h["name"].lower(), h["value"]) for h in fields]


def _tree_reference_urls(base, receipts, inventory):
    # SiteMap.createReference synthesizes GETs for the site root and intermediate
    # path components. A real successful fixture receipt must establish a descendant.
    urls = {base, base + "/"}
    for target, _, status, _ in receipts.values():
        if status != 200 or target not in inventory:
            continue
        parent = target.rpartition("/")[0]
        while parent:
            urls.add(base + parent)
            parent = parent.rpartition("/")[0]
    return urls


def _exchange_mismatch(request, response, headers, base, receipt, *, copy=False):
    target, metadata, status, text = receipt
    url = request["url"]
    if url == base:
        url += "/"  # HTTP sends a slash for the empty origin path.
    # A reused copy keeps the response but has its own request, so only its target must match.
    if request["method"] != "GET" or url != base + target or (
            not copy and fetch_metadata(har_headers(request)) != metadata):
        return "request_mismatch"
    if response["status"] != status or (copy and status != 200):
        return "status_mismatch"
    content = response.get("content")
    if not isinstance(content, dict):
        return "body_mismatch"
    size = len(text.encode())
    lengths = [value.strip(" \t") for name, value in headers if name == "content-length"]
    types = [value.strip(" \t").lower() for name, value in headers if name == "content-type"]
    # This fixed origin sends full, uncompressed, length-delimited responses, including its 404s.
    if (any(name in ("content-encoding", "transfer-encoding", "content-range") for name, _ in headers)
            or lengths != [str(size)] or types != ["text/html"]
            or str(content.get("mimeType")).lower() != "text/html"):
        return "response_headers_mismatch"
    if any(type(n) not in (int, float) or n not in (-1, size)
           for n in (response.get("bodySize", -1), content.get("size", -1))):
        return "body_mismatch"
    encoding = content.get("encoding", "")
    expected = base64.b64encode(text.encode()).decode("ascii") if encoding == "base64" else text
    if encoding not in ("", "base64") or content.get("text") != expected:
        return "body_mismatch"
    return None


def exchange_error(entries, base, receipts, inventory):
    """Check that each origin response is exported exactly once with its original request.

    Return the first error, or None, and the number of reused copies. WireZap marks a copy of a
    response it received with Age (RFC 9111, section 5.1); the fixture never sends Age.
    """
    seen = set()
    copies = []
    tree_urls = _tree_reference_urls(base, receipts, inventory)
    for entry in entries:
        request, response = entry["request"], entry.get("response")
        if not isinstance(response, dict):
            return "missing_response", 0
        headers = har_headers(response)
        markers = [value for name, value in headers if name == RECEIPT_HEADER.lower()]
        status_code = response.get("status")
        if type(status_code) is not int:
            return "status_mismatch", 0
        if any(response.get(field) not in (None, "") for field in ("_error", "_failureText")):
            return "transfer_failed", 0
        if response.get("redirectURL", "") != "":
            return "response_headers_mismatch", 0
        if status_code == 0 and not markers:
            # An empty generated tree reference supplies no evidence and consumes no receipt.
            content = response.get("content")
            if (request["method"] == "GET" and request["url"] in tree_urls and not headers
                    and isinstance(content, dict) and content.get("text", "") == ""
                    and content.get("encoding", "") in ("", "base64")
                    and all(type(n) in (int, float) and n == 0 for n in
                            (response.get("bodySize"), content.get("size"), content.get("compression", 0)))):
                continue
            return "unexpected_placeholder", 0
        ages = [value for name, value in headers if name == "age"]
        if ages and len(markers) == 1:
            if len(ages) != 1 or not ages[0].isascii() or not ages[0].isdigit():
                return "invalid_age", 0
            copies.append((request, response, headers, markers[0]))
            continue
        if len(markers) != 1 or markers[0] not in receipts:
            return "unknown_receipt", 0
        marker = markers[0]
        if marker in seen:
            return "duplicate_receipt", 0
        seen.add(marker)
        error = _exchange_mismatch(request, response, headers, base, receipts[marker])
        if error:
            return error, 0
    if len(seen) != len(receipts):
        return "missing_receipt", 0
    for request, response, headers, marker in copies:
        if marker not in seen:
            return "copy_without_exchange", 0
        error = _exchange_mismatch(request, response, headers, base, receipts[marker], copy=True)
        if error:
            return error, 0
    return None, len(copies)


def compare_export(path, base, visits, receipts, inventory=PAGES):
    """Compare the export with the fixture's own bodies and independent arrival log."""
    try:
        with path.open("rb") as capture:
            raw = read_bytes(capture, MAX_HAR_BYTES)
        digest = hashlib.sha256(raw).hexdigest()
        # HAR exporters use both spellings for GET /. Keep the raw capture and all other URLs exact.
        routes = {base + route: route for route in inventory}
        routes[base] = "/"
        pages = {}
        for kind, require_document in (("http_pages", False), ("document_pages", True)):
            rules = [
                {"route_id": url, "method": "GET", "url": url,
                 "body_sha256": hashlib.sha256(inventory[route].encode()).hexdigest(),
                 "expected_status": 200, "require_document_request": require_document}
                for url, route in routes.items()
            ]
            observations, _ = evaluate_har(raw, {"sha256": digest, "routes": rules}, list(routes))
            pages[kind] = sorted({routes[row["route_id"]] for row in observations})
        entries = decode_json(raw, allow_bom=True)["log"]["entries"]
        error, copies = exchange_error(entries, base, receipts, inventory)
    except FileNotFoundError:
        return {"status": "missing"}
    except (OSError, ValueError, RecursionError):
        return {"status": "invalid"}
    expected_http = {route for route, _ in visits if route in inventory}
    expected_documents = {route for route, dest in visits if route in inventory and dest == "document"}
    agrees = set(pages["http_pages"]) == expected_http and set(pages["document_pages"]) == expected_documents
    if error:
        return {"status": "mismatch", **pages, "exchange_error": error}
    # Every actual response has a consumed receipt, and every copy repeats one.
    # All remaining entries are validated empty references.
    placeholders = len(entries) - len(receipts) - copies
    roots = sum(entry["response"]["status"] == 0 and entry["request"]["url"] in (base, base + "/")
                for entry in entries) if placeholders else 0
    result = {"status": "matched" if agrees else "mismatch", **pages, "seed_placeholders": roots}
    if copies:
        result["reused_copies"] = copies
    if NOTEBOOK_PATHS <= inventory.keys() or placeholders > roots:
        result["directory_placeholders"] = placeholders - roots
    return result


def observed_exit_by(pid, deadline):
    """Leave the launcher waitable and require an exit observation within the budget."""
    try:
        fd = os.pidfd_open(pid)
    except (AttributeError, OSError) as error:
        if isinstance(error, OSError) and error.errno not in (errno.ENOSYS, errno.EPERM, errno.EACCES):
            raise
        # Older kernels and restricted containers can still observe without reaping.
        while True:
            exited = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
            remaining = deadline - time.monotonic()
            if exited is not None or remaining <= 0:
                return exited is not None and remaining >= 0
            time.sleep(min(0.1, remaining / 2))
    try:
        observer = select.poll()
        observer.register(fd, select.POLLIN)
        ready = observer.poll(max(0.0, deadline - time.monotonic()) * 1000)
        return bool(ready) and time.monotonic() <= deadline
    finally:
        os.close(fd)


def run_fixture_job(command, *, cwd, env, timeout, stdout=None, stderr=None):
    """Bound a fixture job and clean up remaining workers in its private process group."""
    deadline = time.monotonic() + timeout
    try:
        process = subprocess.Popen(command, cwd=cwd, env=env, start_new_session=True, stdout=stdout, stderr=stderr)
    except OSError:
        return "launch_error", None
    try:
        # Leave the leader waitable until cleanup. Its PID, also the process
        # group ID, cannot be reassigned to a different job in the meantime.
        if not observed_exit_by(process.pid, deadline):
            return "wall_timeout", None
    finally:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
    return ("finished" if process.returncode == 0 else "process_error"), process.returncode


@contextmanager
def serving(site):
    worker = Thread(target=site.serve_forever)
    worker.start()
    try:
        yield
    finally:
        try:
            site.shutdown()
            worker.join()
        except KeyboardInterrupt:
            # A signal can interrupt shutdown before the server acknowledges it.
            # Finish releasing the listener before reporting the cancellation.
            site.shutdown()
            worker.join()
            raise


def confirmed_client_alias(log, reason, code):
    """The pinned compatibility job reports a warning and the launcher exits with 2."""
    if reason != "process_error" or code != 2:
        return False
    lines = log.splitlines()
    title = "Automation plan warnings:"
    if (lines.count(title) != 1 or "Automation plan failures:" in lines
            or "Job spiderAjax started" not in lines):
        return False
    # The framework indents every warning in its final summary with a tab.
    warnings = [line.strip() for line in lines[lines.index(title) + 1:] if line.startswith("\t")]
    return bool(warnings) and all(line == CLIENT_ALIAS_WARNING for line in warnings)


def fixture_spider_job(engine, base, *, native_ajax, chrome=False, browsers=1):
    params = {"url": base + "/", "context": "docs", "maxDuration": 1}
    if browser_job(engine):
        params.update(browserId="chrome-headless" if chrome else "firefox-headless", numberOfBrowsers=browsers,
                      scopeCheck="Strict")
        if not native_ajax:
            params["shutdownTime"] = 5
    job = {"type": engine, "parameters": params}
    if native_ajax:
        job["tests"] = [{"type": "stats", "statistic": "stats.spiderAjax.urls.added",
                         "operator": ">=", "value": 1, "onFail": "error",
                         "name": "Native AJAX recorded fixture URLs"}]
    return job


def launch_fixture_plan(plan, installation, browser, work, timeout, *, stdout=None, stderr=None, chrome=False,
                        config=(), env=None):
    """Run a plan with the given Firefox executable, or a Chrome one with chrome=True.

    Each item of config is a further ``key=value`` option for ZAP; env adds environment variables.
    """
    plan_file = work / "fixture.yaml"
    plan_file.write_text(json.dumps(plan))
    env = {**os.environ, "SE_OFFLINE": "true", **(env or {})}
    sandbox = []
    if chrome:
        # The bundled ChromeDriver must match the browser's major version.
        setting = "selenium.chromeBinary=" + str(browser)
        if os.geteuid() == 0:
            # Chrome will not start as root with its sandbox, for example in a container.
            sandbox = ["-config", "selenium.chromeArgs.arg(0).argument=--no-sandbox",
                       "-config", "selenium.chromeArgs.arg(0).enabled=true"]
    else:
        (work / "firefox").symlink_to(browser)
        env.update(PATH=str(work) + os.pathsep + os.environ["PATH"], MOZ_HEADLESS="1")
        setting = "selenium.firefoxBinary=" + str(browser)
    return run_fixture_job([
        str(installation / "zap.sh"), "-cmd", "-silent", "-dir", str(work / "profile"),
        "-config", "view.locale=en_GB", "-config", "network.localServers.mainProxy.port=0",
        "-config", setting, *sandbox, *(arg for option in config for arg in ("-config", option)),
        "-autorun", str(plan_file),
    ], cwd=installation, env=env, timeout=timeout, stdout=stdout, stderr=stderr)


def measure(engine, installation, firefox, *, timeout=130, native_ajax=False, pages=PAGES, chrome=False):
    browser = browser_job(engine)
    legacy = engine == "spiderAjax" and not native_ajax
    completed = "finished_with_compatibility_warning" if legacy else "finished"
    alias_confirmed = False
    visits = []
    evidence = {"status": "unavailable"}
    exit_code = None
    try:
        with TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Site) as site:
            site.pages = pages
            site.visits = visits
            site.receipts = {}
            with serving(site):
                work = Path(tmp)
                base = f"http://127.0.0.1:{site.server_port}"
                plan = {
                    "env": {"contexts": [{"name": "docs", "urls": [base]}], "parameters": {"failOnError": True}},
                    "jobs": [
                        fixture_spider_job(engine, base, native_ajax=native_ajax, chrome=chrome),
                        {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                          "fileName": str(work / "spider.har")}},
                    ],
                }
                with ((work / "automation.log").open("w+b") if legacy else nullcontext()) as log:
                    reason, exit_code = launch_fixture_plan(plan, installation, firefox, work, timeout, stdout=log,
                                                            chrome=chrome)
                    if legacy and log.tell() <= 1024 * 1024:
                        log.seek(0)
                        output = log.read().decode("utf-8", errors="replace")
                        alias_confirmed = confirmed_client_alias(output, reason, exit_code)
                        if alias_confirmed:
                            reason = "finished_with_compatibility_warning"
                        else:
                            print(output[-4000:], file=sys.stderr)
            if reason == completed:
                evidence = compare_export(work / "spider.har", base, visits, site.receipts, pages)
    except KeyboardInterrupt as interrupted:
        reason = "terminated" if interrupted.args == (signal.SIGTERM,) else "cancelled"
    result = discovery_counts(engine, visits, pages)
    if browser:
        result["browser"] = "chrome" if chrome else "firefox"
    if legacy:
        result.update(automation_job=engine, engine="spiderClient" if alias_confirmed else None)
    elif native_ajax:
        result.update(automation_job=engine, engine="spiderAjax" if reason == "finished" else None)
    required = pages.keys() if browser else pages.keys() - BROWSER_ONLY
    result["missing_required"] = sorted(set(required).difference(result["reached"]))
    result["exported_evidence"] = evidence
    result["runner_stop"] = reason
    result["process_exit_code"] = exit_code
    result["fixture_status"] = (
        "passed" if reason == completed and evidence["status"] == "matched" and not result["missing_required"]
        else "incomplete"
    )
    print(json.dumps(result), flush=True)
    return result


def compare_spiders(installation, firefox, pages=PAGES, *, chrome=False):
    success = True
    for engine in ("spider", "spiderClient"):
        result = measure(engine, installation, firefox, pages=pages, chrome=chrome)
        if result["runner_stop"] in ("cancelled", "terminated"):
            return 143 if result["runner_stop"] == "terminated" else 130
        if result["fixture_status"] != "passed":
            success = False
    return 0 if success else 1


def without_appendix_link(pages):
    return {**pages, "/chapter": "<p>End of chapter.</p>"}


def check_removed_link(installation, firefox, pages=PAGES, *, chrome=False):
    expected = {
        "spider": ["/", "/chapter"],
        "spiderClient": ["/", "/button-page", "/chapter", "/rendered-page"],
    }
    success = True
    # Both editions have a single entrance to the appendix and its descendants.
    disconnected = {"/appendix"} | (NOTEBOOK_PATHS & pages.keys())
    control_pages = without_appendix_link(pages)
    for engine, reachable in expected.items():
        result = measure(engine, installation, firefox, pages=control_pages, chrome=chrome)
        if result["runner_stop"] in ("cancelled", "terminated"):
            return 143 if result["runner_stop"] == "terminated" else 130
        evidence = result["exported_evidence"]
        correct = (
            result["runner_stop"] == "finished" and result["process_exit_code"] == 0
            and result["fixture_status"] == "incomplete" and result["missing_required"] == sorted(disconnected)
            and result["reached"] == reachable and disconnected.isdisjoint(result["requests"])
            and evidence["status"] == "matched" and evidence["http_pages"] == reachable
            and evidence["document_pages"] == (reachable if engine == "spiderClient" else [])
        )
        print(json.dumps({"control": "removed_link", "engine": engine, "expected": len(pages),
                          "disconnected": sorted(disconnected), "passed": correct}), flush=True)
        success = success and correct
    return 0 if success else 1


def main():
    namespace = Path("/proc/self/ns/net")
    if not namespace.is_symlink() or os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink(namespace):
        raise SystemExit("Run this fixture with tests/with_loopback_only.py.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path, help="extracted Linux distribution containing zap.sh")
    parser.add_argument("firefox", type=Path, help="installed Firefox executable, or Chrome with --chrome")
    parser.add_argument("--chrome", action="store_true",
                        help="drive the browser spiders with Chrome; ChromeDriver must match its major version")
    parser.add_argument("--field-guide", action="store_true",
                        help="include the three linked field-notebook pages in the discovery inventory")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--removed-link", action="store_true",
                        help="check that both engines report the deliberately missing appendix")
    mode.add_argument("--client-alias", action="store_true",
                        help="verify the default package handles the legacy AJAX job with Client Spider")
    mode.add_argument("--native-ajax", action="store_true",
                      help="check an installation with the optional native AJAX add-on")
    args = parser.parse_args()
    installation = args.installation.resolve(strict=True)
    firefox = args.firefox.resolve(strict=True)
    pages = FIELD_GUIDE if args.field_guide else PAGES
    if args.client_alias or args.native_ajax:
        row = measure("spiderAjax", installation, firefox, native_ajax=args.native_ajax, pages=pages,
                      chrome=args.chrome)
        if row["runner_stop"] in ("cancelled", "terminated"):
            return 143 if row["runner_stop"] == "terminated" else 130
        return int(row["fixture_status"] != "passed")
    if args.removed_link:
        return check_removed_link(installation, firefox, pages, chrome=args.chrome)
    return compare_spiders(installation, firefox, pages, chrome=args.chrome)


def terminate_run(signum, _frame):
    raise KeyboardInterrupt(signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
