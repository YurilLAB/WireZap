"""Measure packaged spider discovery against five fixed, local documentation pages."""

import argparse
import hashlib
from collections import Counter
from contextlib import suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.wirezap.har import MAX_HAR_BYTES, evaluate_har
from tools.wirezap.json_input import read_bytes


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
        if path not in PAGES:
            self.send_error(404)
            return
        body = PAGES[path].encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def discovery_counts(engine, visits):
    """Grade browser document visits independently of background resource requests."""
    requests = Counter(path for path, _ in visits)
    candidates = requests.keys()
    result = {"engine": engine, "expected": len(PAGES), "requests": dict(sorted(requests.items()))}
    if engine == "spiderClient":
        documents = Counter(path for path, destination in visits if destination == "document")
        result["document_requests"] = dict(sorted(documents.items()))
        candidates = documents.keys()
    result["reached"] = sorted(PAGES.keys() & candidates)
    return result


def compare_export(path, base, visits):
    """Compare the export with the fixture's own bodies and independent arrival log."""
    try:
        with path.open("rb") as capture:
            raw = read_bytes(capture, MAX_HAR_BYTES)
        digest = hashlib.sha256(raw).hexdigest()
        pages = {}
        for kind, require_document in (("http_pages", False), ("document_pages", True)):
            rules = [
                {"route_id": route, "method": "GET", "url": base + route,
                 "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
                 "expected_status": 200, "require_document_request": require_document}
                for route, body in PAGES.items()
            ]
            observations, _ = evaluate_har(raw, {"sha256": digest, "routes": rules}, list(PAGES))
            pages[kind] = sorted(row["route_id"] for row in observations)
    except FileNotFoundError:
        return {"status": "missing"}
    except (OSError, ValueError, RecursionError):
        return {"status": "invalid"}
    expected_http = {route for route, _ in visits if route in PAGES}
    expected_documents = {route for route, dest in visits if route in PAGES and dest == "document"}
    agrees = set(pages["http_pages"]) == expected_http and set(pages["document_pages"]) == expected_documents
    return {"status": "matched" if agrees else "mismatch", **pages}


def run_fixture_job(command, *, cwd, env, timeout):
    """Bound a fixture job and clean up remaining workers in its private process group."""
    try:
        process = subprocess.Popen(command, cwd=cwd, env=env, start_new_session=True)
    except OSError:
        return "launch_error", None
    deadline = time.monotonic() + timeout
    try:
        # Leave the leader waitable until cleanup. Its PID, also the process
        # group ID, cannot be reassigned to a different job in the meantime.
        while os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "wall_timeout", None
            time.sleep(min(remaining, 0.1))
    finally:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
    return ("finished" if process.returncode == 0 else "process_error"), process.returncode


def measure(engine, installation, firefox, *, timeout=130):
    with TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Site) as site:
        site.visits = []
        evidence = {"status": "unavailable"}
        worker = Thread(target=site.serve_forever)
        worker.start()
        try:
            work = Path(tmp)
            (work / "firefox").symlink_to(firefox)
            base = f"http://127.0.0.1:{site.server_port}"
            params = {"url": base + "/", "context": "docs", "maxDuration": 1}
            if engine == "spiderClient":
                params.update(browserId="firefox-headless", numberOfBrowsers=1, scopeCheck="Strict", shutdownTime=5)
            plan = {
                "env": {"contexts": [{"name": "docs", "urls": [base]}], "parameters": {"failOnError": True}},
                "jobs": [
                    {"type": engine, "parameters": params},
                    {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                      "fileName": str(work / "spider.har")}},
                ],
            }
            plan_file = work / "fixture.yaml"
            plan_file.write_text(json.dumps(plan))
            env = {**os.environ, "PATH": str(work) + os.pathsep + os.environ["PATH"],
                   "MOZ_HEADLESS": "1", "SE_OFFLINE": "true"}
            reason, exit_code = run_fixture_job([
                str(installation / "zap.sh"), "-cmd", "-silent", "-dir", str(work / "profile"),
                "-config", "network.localServers.mainProxy.port=0", "-config", "selenium.firefoxBinary=" + str(firefox),
                "-autorun", str(plan_file),
            ], cwd=installation, env=env, timeout=timeout)
        except KeyboardInterrupt as interrupted:
            reason = "terminated" if interrupted.args == (signal.SIGTERM,) else "cancelled"
            exit_code = None
        finally:
            site.shutdown()
            worker.join()
        if reason == "finished":
            evidence = compare_export(work / "spider.har", base, site.visits)
    result = discovery_counts(engine, site.visits)
    required = PAGES.keys() if engine == "spiderClient" else {"/", "/chapter", "/appendix"}
    result["missing_required"] = sorted(set(required).difference(result["reached"]))
    result["exported_evidence"] = evidence
    result["runner_stop"] = reason
    result["process_exit_code"] = exit_code
    result["fixture_status"] = (
        "passed" if evidence["status"] == "matched" and not result["missing_required"] else "incomplete"
    )
    print(json.dumps(result), flush=True)
    return result


def compare_spiders(installation, firefox):
    success = True
    for engine in ("spider", "spiderClient"):
        result = measure(engine, installation, firefox)
        if result["runner_stop"] in ("cancelled", "terminated"):
            return 143 if result["runner_stop"] == "terminated" else 130
        if result["fixture_status"] != "passed":
            success = False
    return 0 if success else 1


def main():
    namespace = Path("/proc/self/ns/net")
    if not namespace.is_symlink() or os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink(namespace):
        raise SystemExit("Run this fixture with tests/with_loopback_only.py.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path, help="extracted Linux distribution containing zap.sh")
    parser.add_argument("firefox", type=Path, help="installed Firefox executable")
    args = parser.parse_args()
    installation = args.installation.resolve(strict=True)
    firefox = args.firefox.resolve(strict=True)
    return compare_spiders(installation, firefox)


def terminate_run(signum, _frame):
    raise KeyboardInterrupt(signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
