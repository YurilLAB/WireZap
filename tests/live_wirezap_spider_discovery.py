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
import re
from pathlib import Path
import secrets
import select
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from http.client import HTTPConnection, HTTPException
from urllib.parse import urlencode


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.wirezap.har import HAR_STRUCTURE_SCALE, MAX_HAR_BYTES, evaluate_har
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


ADAPTIVE_ENGINE = "spiderAdaptive"


def browser_job(job):
    """Whether the engine drives a browser. The Traditional and Adaptive spiders send HTTP only."""
    if job not in ("spider", "spiderClient", "spiderAjax", ADAPTIVE_ENGINE):
        raise ValueError("Unknown fixture spider job")
    return job not in ("spider", ADAPTIVE_ENGINE)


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
    # path components. A real fixture receipt must establish a descendant. The Sites tree
    # adds folders for every response it stores, a 404 included (as the museum grader
    # allows): the Adaptive Spider's soft-404 and well-known probes, such as /v3/api-docs,
    # leave such folders, so any receipt for an origin path counts, not only inventory 200s.
    urls = {base, base + "/"}
    for target, _, status, _ in receipts.values():
        if not target.startswith("/"):
            continue
        parent = target.partition("?")[0].rpartition("/")[0]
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
        if hasattr(os, "geteuid") and os.geteuid() == 0:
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


# The WireZap Adaptive Spider is opt-in and has no Automation Framework job: it starts through the API of a
# daemon. The steps follow the spec's live harness contract: daemon, context and users through the API,
# adaptiveSpider/action/scan, poll adaptiveSpider/view/scanState, HAR from core/other/messagesHar, shutdown.
ADAPTIVE_VIEWS = ("scanState", "gaps", "skippedActions", "accessMatrix", "states")
ADAPTIVE_DONE = frozenset({"FINISHED", "STOPPED"})


class ZapApiError(RuntimeError):
    pass


class ZapApi:
    """A small client for the ZAP API of a daemon on loopback."""

    def __init__(self, port, key, timeout=30):
        self.port, self.key, self.timeout = port, key, timeout

    def _get(self, path, params, timeout=None):
        query = ("?" + urlencode(params)) if params else ""
        connection = HTTPConnection("127.0.0.1", self.port, timeout=timeout or self.timeout)
        try:
            connection.request("GET", path + query, headers={"X-ZAP-API-Key": self.key})
            response = connection.getresponse()
            body = response.read()
        finally:
            connection.close()
        if response.status != 200:
            raise ZapApiError(f"{path} answered HTTP {response.status}: {body[:300]!r}")
        return body

    # Positional-only, so that an API parameter may be called "name".
    def call(self, component, kind, operation, /, **params):
        """A JSON view or action; returns the decoded object."""
        return json.loads(self._get(f"/JSON/{component}/{kind}/{operation}/", params))

    def other(self, component, operation, /, **params):
        # A whole session exported as HAR can take a while to build.
        return self._get(f"/OTHER/{component}/other/{operation}/", params, timeout=max(self.timeout, 300))


def unwrap(result, name=None):
    """The payload of an API answer: ZAP wraps a view's value in an object with one key."""
    if isinstance(result, dict) and len(result) == 1:
        (only, value), = result.items()
        if name is None or only == name:
            return value
    return result


def reserve_port():
    import socket
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


def launch_daemon(installation, work, *, stdout=None, config=(), env=None, desktop=False):
    """Start ZAP as a daemon on a free loopback port with a fresh API key; return (process, api).

    With ``desktop`` it starts the desktop window instead, on the display in ``DISPLAY``, served by the same API."""
    port, key = reserve_port(), secrets.token_hex(32)
    command = [str(installation / "zap.sh"), *(() if desktop else ("-daemon",)), "-silent", "-dir",
               str(work / "profile"),
               "-host", "127.0.0.1", "-port", str(port), "-config", f"api.key={key}",
               "-config", "start.checkForUpdates=false", "-config", "view.locale=en_GB",
               *(arg for option in config for arg in ("-config", option))]
    process = subprocess.Popen(command, cwd=installation, env={**os.environ, **(env or {})},
                               start_new_session=True, stdout=stdout, stderr=subprocess.STDOUT)
    return process, ZapApi(port, key)


def wait_for_api(api, process, deadline):
    while time.monotonic() < deadline and process.poll() is None:
        try:
            api.call("core", "view", "version")
            return True
        except (OSError, HTTPException, ZapApiError, ValueError):
            time.sleep(0.25)
    return False


def configure_context(api, name, include, *, exclude=(), authentication=None, users=()):
    """Create a context, its form sign-in and its users through the API; return the context id."""
    context = str(unwrap(api.call("context", "action", "newContext", contextName=name), "contextId"))
    for regex in include:
        api.call("context", "action", "includeInContext", contextName=name, regex=regex)
    for regex in exclude:
        api.call("context", "action", "excludeFromContext", contextName=name, regex=regex)
    if authentication is not None:
        settings = {"loginUrl": authentication["loginUrl"], "loginRequestData": authentication["loginRequestData"]}
        if authentication.get("loginPageUrl"):
            settings["loginPageUrl"] = authentication["loginPageUrl"]
        api.call("authentication", "action", "setAuthenticationMethod", contextId=context,
                 authMethodName="formBasedAuthentication", authMethodConfigParams=urlencode(settings))
        if authentication.get("loggedInRegex"):
            api.call("authentication", "action", "setLoggedInIndicator", contextId=context,
                     loggedInIndicatorRegex=authentication["loggedInRegex"])
        if authentication.get("loggedOutRegex"):
            api.call("authentication", "action", "setLoggedOutIndicator", contextId=context,
                     loggedOutIndicatorRegex=authentication["loggedOutRegex"])
        # A context made through the API keeps ZAP's default checking strategy, POLL_URL with no URL: every
        # authenticated request then fails its check and signs in again. The Automation Framework plans set
        # "response"; do the same (each response is checked against the indicators).
        strategy = authentication.get("checkingStrategy", "EACH_RESP")
        try:
            api.call("verification", "action", "setVerificationMethod", contextId=context,
                     checkingStrategy=strategy)
        except ZapApiError as error:
            # ZAP 2.17.1 and older have no verification API, and there a new context already checks each
            # response (AuthenticationMethod's default is EACH_RESP). Any other strategy cannot be set there.
            if "no_implementor" not in str(error) or strategy != "EACH_RESP":
                raise
        api.call("sessionManagement", "action", "setSessionManagementMethod", contextId=context,
                 methodName="cookieBasedSessionManagement")
    for user in users:
        user_id = str(unwrap(api.call("users", "action", "newUser", contextId=context, name=user["name"]), "userId"))
        api.call("users", "action", "setAuthenticationCredentials", contextId=context, userId=user_id,
                 authCredentialsConfigParams=urlencode(dict(user["credentials"])))
        api.call("users", "action", "setUserEnabled", contextId=context, userId=user_id, enabled="true")
    return context


def adaptive_views(api, scan):
    """The spider's own account of a scan: its state, gaps, skipped actions, access matrix and states."""
    views = {}
    for view in ADAPTIVE_VIEWS:
        try:
            views[view] = unwrap(api.call("adaptiveSpider", "view", view, scanId=scan))
        except (OSError, HTTPException, ZapApiError, ValueError) as error:
            views[view] = {"error": str(error)[:300]}
    return views


def export_har_entries(api, bases):
    """The session's messages under each base URL as HAR entries; all messages with bases None."""
    entries = []
    for base in (bases if bases is not None else (None,)):
        params = {} if base is None else {"baseurl": base}
        # A HAR entry is about 20 JSON containers: the HAR scale admits a session of some 26,000 messages
        # (a Traditional Spider loose in a faceted search sends more than the plain limits allow).
        har = decode_json(api.other("core", "messagesHar", **params), allow_bom=True,
                          structure_scale=HAR_STRUCTURE_SCALE)["log"]
        if har.get("version") != "1.2" or not isinstance(har.get("entries"), list):
            raise ValueError("invalid_har")
        entries.extend(har["entries"])
    return entries


def group_peak_rss_mb(group, proc=Path("/proc")):
    """The summed peak resident memory (VmHWM) of every live process in a process group, in MiB.

    The daemon starts as a group of its own, so this is ZAP's JVM and the script that started it (and any
    browser it runs). None where /proc cannot tell, such as on Windows."""
    total, found = 0, False
    try:
        entries = list(proc.iterdir())
    except OSError:
        return None
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            # The fifth field after the command's closing bracket is the process group.
            stat = (entry / "stat").read_text(encoding="ascii", errors="replace")
            if int(stat[stat.rindex(")") + 2:].split()[2]) != group:
                continue
            for line in (entry / "status").read_text(encoding="ascii", errors="replace").splitlines():
                if line.startswith("VmHWM:"):
                    total += int(line.split()[1])
                    found = True
                    break
        except (OSError, ValueError, IndexError):
            continue
    return round(total / 1024) if found else None


def _stop_daemon(process, api, grace=30, dump_wait=3):
    """Ask the daemon to shut down, then make sure nothing of it is left; return its exit code.

    A daemon still running after the grace is asked for a thread dump first (SIGQUIT: the JVM prints every
    thread's stack to its standard output, the run's log, and keeps running), so a hung shutdown can be read.
    Only the JVM is asked (zap.sh execs it): a browser in its process group would dump core on SIGQUIT. The whole
    group is killed after."""
    if process.poll() is None:
        with suppress(OSError, HTTPException, ZapApiError, ValueError):
            api.call("core", "action", "shutdown")
        with suppress(subprocess.TimeoutExpired):
            process.wait(timeout=grace)
    if process.poll() is None:
        with suppress(ProcessLookupError, PermissionError, AttributeError):
            os.kill(process.pid, signal.SIGQUIT)
        with suppress(subprocess.TimeoutExpired):
            process.wait(timeout=dump_wait)
    with suppress(ProcessLookupError, PermissionError, AttributeError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()
    return process.returncode


PRIOR_ENGINES = ("spider", "spiderClient")


def run_prior(api, process, prior, start_url, context, *, poll=1.0):
    """Crawl with another spider before the Adaptive Spider, in the same daemon and context, as the guest.

    ``prior`` is ``{"engine": "spider" | "spiderClient", "minutes": N}``, with ``"browser"`` (a ZAP browser id,
    default ``chrome-headless``) for the Client Spider. The spider is stopped at its budget plus a minute if
    it has not ended by then. Returns the engine, whether it ended by itself, and the seconds it took.
    """
    engine, minutes = prior["engine"], int(prior.get("minutes", 2))
    if engine not in PRIOR_ENGINES:
        raise ValueError("Unknown prior engine")
    component = "spider" if engine == "spider" else "clientSpider"
    api.call(component, "action", "setOptionMaxDuration", Integer=str(minutes))
    params = {"url": start_url, "contextName": context}
    if engine == "spider":
        params["recurse"] = "true"
    else:
        params["browser"] = prior.get("browser", "chrome-headless")
    started = time.monotonic()
    scan = str(unwrap(api.call(component, "action", "scan", **params)))
    deadline = started + 60 * minutes + 60
    ended = False
    while time.monotonic() < deadline and process.poll() is None:
        if int(unwrap(api.call(component, "view", "status", scanId=scan))) >= 100:
            ended = True
            break
        time.sleep(poll)
    if not ended:
        with suppress(OSError, HTTPException, ZapApiError, ValueError):
            api.call(component, "action", "stop", scanId=scan)
    return {"engine": engine, "minutes": minutes, "ended": ended, "seconds": round(time.monotonic() - started)}


def run_adaptive(installation, work, start_url, include, *, har_bases, exclude=(), authentication=None, users=(),
                 guest=True, minutes=3, seed=None, max_requests=None, max_depth=None, config=(), stdout=None,
                 startup=120, poll=1.0, wind_down=60, action_mode=None, prior=None, from_session=False,
                 on_adaptive_start=None):
    """Run one Adaptive Spider scan in a fresh daemon and write its HAR to ``work / "adaptive.har"``.

    With ``prior`` (see ``run_prior``) another spider crawls first, in the same daemon; with ``from_session``
    the Adaptive Spider is then offered what is in the Sites tree. ``on_adaptive_start`` is called just
    before the Adaptive Spider starts, so a caller can tell its requests from the prior spider's.

    Returns a dict: ``runner_stop`` (finished, launch_error, api_timeout, api_error, scan_timeout),
    ``exit_code`` of the daemon, ``scan`` id, the spider's ``views`` and ``all_hosts``, the hosts of every
    message in the session, including any outside ``har_bases``, and ``prior``, what the prior spider did.
    """
    result = {"runner_stop": "launch_error", "exit_code": None, "scan": None, "views": {}, "all_hosts": {}}
    started = time.monotonic()
    try:
        process, api = launch_daemon(installation, work, stdout=stdout, config=config)
    except OSError:
        return result
    try:
        if not wait_for_api(api, process, started + startup):
            result["runner_stop"] = "api_timeout"
            return result
        try:
            context = "docs"
            configure_context(api, context, include, exclude=exclude, authentication=authentication, users=users)
            if prior is not None:
                result["prior"] = run_prior(api, process, prior, start_url, context, poll=poll)
            params = {"url": start_url, "contextName": context, "guest": "true" if guest else "false",
                      "maxDuration": str(minutes)}
            if from_session:
                params["fromSession"] = "true"
            if users:
                params["userNames"] = ",".join(user["name"] for user in users)
            for name, value in (("seed", seed), ("maxRequests", max_requests), ("maxDepth", max_depth),
                                ("actionMode", action_mode)):
                if value is not None:
                    params[name] = str(value)
            if on_adaptive_start is not None:
                on_adaptive_start()
            scan = str(unwrap(api.call("adaptiveSpider", "action", "scan", **params), "scan"))
            result["scan"] = scan
            # The spider stops itself at maxDuration; allow a minute for it to wind down and report.
            deadline = time.monotonic() + 60 * minutes + wind_down
            state = None
            while time.monotonic() < deadline and process.poll() is None:
                state = unwrap(api.call("adaptiveSpider", "view", "scanState", scanId=scan))
                if isinstance(state, dict) and state.get("state") in ADAPTIVE_DONE:
                    break
                time.sleep(poll)
            else:
                state = None
            if state is None or state.get("state") not in ADAPTIVE_DONE:
                with suppress(OSError, HTTPException, ZapApiError, ValueError):
                    api.call("adaptiveSpider", "action", "stop", scanId=scan)
                result["runner_stop"] = "scan_timeout" if process.poll() is None else "process_exit"
            else:
                result["runner_stop"] = "finished"
            result["views"] = adaptive_views(api, scan)
            entries = export_har_entries(api, har_bases)
            (work / "adaptive.har").write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}),
                                               encoding="utf-8")
            hosts = Counter()
            for entry in export_har_entries(api, None):
                url = entry.get("request", {}).get("url", "") if isinstance(entry, dict) else ""
                hosts[url.split("/", 3)[2].lower() if url.count("/") >= 2 else ""] += 1
            result["all_hosts"] = dict(sorted(hosts.items()))
        except (OSError, HTTPException, ZapApiError, ValueError, KeyError, TypeError) as error:
            result["runner_stop"] = "api_error"
            result["error"] = str(error)[:500]
    finally:
        # Read before the shutdown: the peak resident memory of the daemon's processes, ZAP's JVM above all.
        result["peak_rss_mb"] = group_peak_rss_mb(process.pid)
        result["exit_code"] = _stop_daemon(process, api)
    if result["runner_stop"] == "finished" and result["exit_code"] != 0:
        result["runner_stop"] = "process_error"
    return result


def adaptive_seconds(views):
    """(seconds the scan ran, whether it stopped at its time limit) from its scanState view."""
    state = views.get("scanState")
    if not isinstance(state, dict) or type(state.get("elapsedMillis")) not in (int, float, str):
        return None, False
    try:
        seconds = round(float(state["elapsedMillis"]) / 1000)
    except ValueError:
        return None, False
    return seconds, state.get("stopReason") == "time"


def _measure_adaptive(installation, base, work):
    """The five-page fixture crawled by the Adaptive Spider; returns (runner stop, daemon exit code)."""
    with (work / "daemon.log").open("wb") as log:
        run = run_adaptive(installation, work, base + "/", [re.escape(base) + r"(?:/.*)?"], har_bases=[base + "/"],
                           minutes=1, stdout=log, action_mode="readAndChange")
    if (work / "adaptive.har").is_file():
        (work / "adaptive.har").replace(work / "spider.har")
    return run["runner_stop"], run["exit_code"]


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
                    if engine == ADAPTIVE_ENGINE:
                        reason, exit_code = _measure_adaptive(installation, base, work)
                    else:
                        reason, exit_code = launch_fixture_plan(plan, installation, firefox, work, timeout,
                                                                stdout=log, chrome=chrome)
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
    mode.add_argument("--adaptive", action="store_true",
                      help="crawl with the opt-in Adaptive Spider through the API (no browser is started)")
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
    if args.adaptive:
        row = measure(ADAPTIVE_ENGINE, installation, firefox, pages=pages, timeout=190)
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
