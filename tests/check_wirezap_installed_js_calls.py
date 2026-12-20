"""Checks that an installed WireZap carries wirezap-js-calls and that its Adaptive Spider uses it.

Run it on what an installer or archive put on disk, on the machine it was built for. It checks the files, then
starts the installed WireZap twice as a daemon on loopback against a small site this script serves:

1. as installed: the crawl must request the address that only a script builds (``fetch(base + "/" + name +
   ".json")``, written whole nowhere), which only the analyser of scripts can find;
2. with the installation's ``tools`` folder renamed: the same crawl must not request it, so the first run's
   request came from the program in ``tools`` and from nothing else.

The folder is renamed back afterwards. The daemon runs with ``-silent``, so WireZap itself makes no request
beyond loopback. It prints one JSON document and exits 1 if a check failed.

    python3 tests/check_wirezap_installed_js_calls.py --install "C:/WireZap" --work "C:/work"
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

# The address the console's script builds: no literal in the page or the script holds it whole.
HIDDEN = "/svc/catalog.json"
PAGES = {
    "/": ("text/html; charset=utf-8",
          '<!DOCTYPE html><html><head><title>Console</title><script src="/static/console.js"></script></head>'
          '<body><a href="/about">About</a></body></html>'),
    "/about": ("text/html; charset=utf-8", "<!DOCTYPE html><html><body><p>About</p></body></html>"),
    "/static/console.js": ("application/javascript",
                           "var base = '/s' + 'vc';\n"
                           "function load(name) { return fetch(base + '/' + name + '.json'); }\n"
                           "load('cata' + 'log');\n"),
    HIDDEN: ("application/json", '{"items": []}'),
}
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Site(BaseHTTPRequestHandler):
    requests = []

    def do_GET(self):  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        Site.requests.append(path)
        ctype, body = PAGES.get(path, ("text/html; charset=utf-8", "Not found"))
        raw = body.encode()
        self.send_response(200 if path in PAGES else 404)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def java():
    home = os.environ.get("JAVA_HOME")
    name = "java.exe" if os.name == "nt" else "java"
    if home and (Path(home) / "bin" / name).is_file():
        return str(Path(home) / "bin" / name)
    return shutil.which("java") or name


class Zap:
    """One daemon start of the installed WireZap, on a home of its own."""

    def __init__(self, jar, home, log):
        self.port = free_port()
        self.log = open(log, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            # 512 MiB: enough for this site, and within what a 32-bit Java can reserve.
            [java(), "-Xmx512m", "-jar", str(jar), "-daemon", "-silent", "-dir", str(home), "-host", "127.0.0.1",
             "-port", str(self.port), "-config", "api.disablekey=true"],
            cwd=jar.parent, stdout=self.log, stderr=subprocess.STDOUT)
        self.base = f"http://127.0.0.1:{self.port}"

    def api(self, path, timeout=60, **params):
        query = urllib.parse.urlencode(params)
        with DIRECT.open(f"{self.base}/JSON/{path}/" + (f"?{query}" if query else ""), timeout=timeout) as r:
            return json.load(r)

    def wait_started(self, seconds=240):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                return False
            try:
                self.api("core/view/version", timeout=5)
                return True
            except OSError:
                time.sleep(1)
        return False

    def crawl(self, url, seconds=180):
        scan = unwrap(self.api("adaptiveSpider/action/scan", url=url, maxDuration=2))
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if int(unwrap(self.api("adaptiveSpider/view/status", scanId=scan))) >= 100:
                return unwrap(self.api("adaptiveSpider/view/scanState", scanId=scan))
            time.sleep(1)
        return None

    def stop(self):
        try:
            self.api("core/action/shutdown", timeout=10)
        except OSError:
            pass
        try:
            self.process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=30)
        self.log.close()


def rename(source, target, seconds=60):
    """Renames a folder, retrying while Windows still holds a file of it: a program just stopped can."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            source.rename(target)
            return
        except PermissionError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def unwrap(value):
    if isinstance(value, dict) and len(value) == 1:
        return next(iter(value.values()))
    return value


class Checks:
    def __init__(self):
        self.items = []

    def add(self, name, ok, detail=None):
        self.items.append({"check": name, "passed": bool(ok), **({"detail": detail} if detail is not None else {})})
        return bool(ok)


def crawl_once(jar, work, label, site):
    Site.requests.clear()
    zap = Zap(jar, work / f"home-{label}", work / f"zap-{label}.log")
    try:
        if not zap.wait_started():
            return None, "WireZap did not start"
        state = zap.crawl(site + "/")
        if state is None:
            return None, "the crawl did not finish"
        return sorted(set(Site.requests)), state.get("stopReason")
    finally:
        zap.stop()


def run(install, work):
    checks = Checks()
    report = {"install": str(install)}
    exe = ".exe" if os.name == "nt" else ""
    tool = install / "tools" / f"wirezap-js-calls{exe}"
    jars = sorted(install.glob("zap-*.jar"))
    report["installed_tools"] = sorted(p.name for p in (install / "tools").glob("*")) if tool.parent.is_dir() else []
    if not checks.add("the installation has WireZap's jar at its root", len(jars) == 1,
                      [str(p.relative_to(install)) for p in install.rglob("zap-*.jar")][:5]):
        return report, checks
    jar = jars[0]
    if not checks.add(f"the installation has tools/{tool.name}", tool.is_file()):
        return report, checks
    if os.name == "nt":
        checks.add("the installation has ZAP.exe", (install / "ZAP.exe").is_file())
    version = subprocess.run([str(tool), "--version"], capture_output=True, text=True, timeout=60)
    checks.add("the installed program runs", version.returncode == 0 and version.stdout.startswith("wirezap-js-calls "),
               version.stdout.strip() or version.stderr.strip())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{server.server_port}"
    try:
        requested, stop = crawl_once(jar, work, "installed", site)
        report["installed"] = {"requested": requested, "stop": stop}
        if checks.add("the installed WireZap crawls the site", requested is not None, stop):
            checks.add(f"with tools/{tool.name} the crawl requests {HIDDEN}, which only a script builds",
                       HIDDEN in requested, requested)
        hidden = install / "tools.hidden-by-check"
        rename(install / "tools", hidden)
        try:
            requested, stop = crawl_once(jar, work, "without-tools", site)
        finally:
            rename(hidden, install / "tools")
        report["without_tools"] = {"requested": requested, "stop": stop}
        if checks.add("without the tools folder WireZap crawls the site", requested is not None, stop):
            checks.add(f"without it the crawl does not request {HIDDEN}", HIDDEN not in requested, requested)
            checks.add("without it the crawl still reads the page and the script",
                       {"/", "/static/console.js"} <= set(requested), requested)
    finally:
        server.shutdown()
    checks.add("the tools folder is back in place", tool.is_file())
    return report, checks


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--install", required=True, type=Path, help="the installed WireZap folder")
    parser.add_argument("--work", required=True, type=Path, help="a folder for the daemons' homes and logs")
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    report, checks = run(args.install.resolve(), args.work.resolve())
    report["checks"] = checks.items
    report["passed"] = all(c["passed"] for c in checks.items)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
