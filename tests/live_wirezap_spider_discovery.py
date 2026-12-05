"""Measure packaged spider discovery against five fixed, local documentation pages."""

import argparse
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit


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
        path = urlsplit(self.path).path
        self.server.visits.append((path, self.headers.get("Sec-Fetch-Dest")))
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


def measure(engine, installation, firefox):
    with TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Site) as site:
        site.visits = []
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
                "jobs": [{"type": engine, "parameters": params}],
            }
            plan_file = work / "fixture.yaml"
            plan_file.write_text(json.dumps(plan))
            env = {**os.environ, "PATH": str(work) + os.pathsep + os.environ["PATH"],
                   "MOZ_HEADLESS": "1", "SE_OFFLINE": "true"}
            subprocess.run([
                str(installation / "zap.sh"), "-cmd", "-silent", "-dir", str(work / "profile"),
                "-port", "18589", "-config", "selenium.firefoxBinary=" + str(firefox),
                "-autorun", str(plan_file),
            ], cwd=installation, env=env, check=True, timeout=130)
        finally:
            site.shutdown()
            worker.join()
    result = discovery_counts(engine, site.visits)
    print(json.dumps(result), flush=True)
    required = PAGES.keys() if engine == "spiderClient" else {"/", "/chapter", "/appendix"}
    missing = set(required).difference(result["reached"])
    if missing:
        raise AssertionError(f"{engine} missed expected fixture pages: {sorted(missing)}")


def main():
    namespace = Path("/proc/self/ns/net")
    if not namespace.is_symlink() or os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink(namespace):
        raise SystemExit("Run this fixture with tests/with_loopback_only.py.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", type=Path, help="extracted Linux distribution containing zap.sh")
    parser.add_argument("firefox", type=Path, help="installed Firefox executable")
    args = parser.parse_args()
    for engine in ("spider", "spiderClient"):
        measure(engine, args.installation.resolve(strict=True), args.firefox.resolve(strict=True))


if __name__ == "__main__":
    main()
