"""Checks an upgrade from stock ZAP to WireZap and a rollback, on one application home.

Three starts share one home directory:

1. stock ZAP on a fresh home: history through its proxy, a context with a user, a changed option and a saved
   session;
2. WireZap on that home: the option kept, the stock session opened with its history, sites, alerts, context and
   user, an Adaptive Spider scan, and a session saved by WireZap;
3. stock ZAP again on the home WireZap used: it starts, keeps the option, and opens both sessions, each in a
   start of its own.

Each start is a daemon on loopback; the site is served by this script on loopback. The script refuses to run
outside the loopback-only namespace of tests/with_loopback_only.py, so neither ZAP reaches the network (no update
checks, no add-on downloads). It prints one JSON document and exits 1 if a check failed.

    unshare --user --map-root-user --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \\
        python3 tests/check_wirezap_upgrade.py --stock ZAP_2.17.1 --wirezap ZAP_2.18.0-SNAPSHOT --work /tmp/upgrade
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

SITE_PAGES = {
    "/": '<a href="/a">A</a> <a href="/b?id=1">B</a> <a href="/form">Form</a>',
    "/a": "<p>Page A</p>",
    "/b": "<p>Page B</p>",
    "/form": '<form action="/search" method="GET"><input name="q"><input type="submit" value="Go"></form>',
    "/search": "<p>Results</p>",
}
CONTEXT = "upgrade"
USER = "alice"
MAX_DEPTH = 7


class Site(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        body = SITE_PAGES.get(path)
        status = 200 if body is not None else 404
        data = f"<!DOCTYPE html><html><head><title>Upgrade</title></head><body>{body or 'Not found'}</body></html>"
        raw = data.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Zap:
    """One daemon start on the shared home."""

    def __init__(self, install, home, log):
        self.install = Path(install)
        self.home = Path(home)
        self.port = free_port()
        self.log = open(log, "w", encoding="utf-8")
        script = self.install / "zap.sh"
        self.process = subprocess.Popen(
            [str(script), "-daemon", "-dir", str(self.home), "-host", "127.0.0.1", "-port", str(self.port),
             "-config", "api.disablekey=true"],
            cwd=self.install, stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        self.base = f"http://127.0.0.1:{self.port}"

    def api(self, path, timeout=60, **params):
        query = urllib.parse.urlencode(params)
        url = f"{self.base}/JSON/{path}/" + (f"?{query}" if query else "")
        with DIRECT.open(url, timeout=timeout) as response:
            return json.load(response)

    def wait_started(self, seconds=180):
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

    def proxy_get(self, url):
        request = urllib.request.Request(url)
        request.set_proxy(f"127.0.0.1:{self.port}", "http")
        with DIRECT.open(request, timeout=30) as response:
            return response.status

    def wait_passive(self, seconds=120):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if int(self.api("pscan/view/recordsToScan")["recordsToScan"]) == 0:
                return True
            time.sleep(0.5)
        return False

    def snapshot(self, site):
        contexts = self.api("context/view/contextList")["contextList"]
        users = []
        if CONTEXT in contexts:
            context_id = self.api("context/view/context", contextName=CONTEXT)["context"]["id"]
            users = sorted(u["name"] for u in self.api("users/view/usersList", contextId=context_id)["usersList"])
        return {
            "version": self.api("core/view/version")["version"],
            # Temporary records (history type 0) come and go: ZAP deletes them when a session closes.
            "messages": sum(1 for m in self.api("core/view/messages", baseurl=site)["messages"]
                            if m.get("type") != "0"),
            "sites": sorted(self.api("core/view/sites")["sites"]),
            "alerts": int(self.api("core/view/numberOfAlerts", baseurl=site)["numberOfAlerts"]),
            "contexts": sorted(contexts),
            "users": users,
            "spider_max_depth": int(self.api("spider/view/optionMaxDepth")["MaxDepth"]),
        }

    def add_ons(self):
        return {a["id"]: a["version"] for a in self.api("autoupdate/view/installedAddons")["installedAddons"]}

    def stop(self):
        try:
            self.wait_passive(60)
            self.api("core/action/shutdown", timeout=10)
        except OSError:
            pass
        try:
            self.process.wait(90)
        except subprocess.TimeoutExpired:
            os.killpg(self.process.pid, 9)
            self.process.wait(10)
        self.log.close()
        return self.process.returncode


def unwrap(result):
    """The payload of an API answer: ZAP wraps a view's value in an object with one key."""
    if isinstance(result, dict) and len(result) == 1:
        return next(iter(result.values()))
    return result


class Checks:
    def __init__(self):
        self.items = []

    def add(self, name, ok, detail=None):
        self.items.append({"name": name, "ok": bool(ok), "detail": detail})
        return ok

    @property
    def failed(self):
        return [c for c in self.items if not c["ok"]]


def normal_version(version):
    """85 and 85.0.0 are one version: trailing zero parts dropped."""
    parts = version.split(".")
    while len(parts) > 1 and parts[-1] == "0":
        parts.pop()
    return ".".join(parts)


def bundled_versions(install):
    """The add-ons a package ships, id to version, from the plugin file names (id-status-version.zap)."""
    versions = {}
    for f in (Path(install) / "plugin").glob("*.zap"):
        parts = f.stem.split("-")
        versions[parts[0]] = normal_version(parts[-1])
    return versions


def run(args):
    work = Path(args.work).resolve()
    if work.exists():
        shutil.rmtree(work)
    home = work / "home"
    home.mkdir(parents=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{server.server_address[1]}"
    checks = Checks()
    report = {"site": site, "phases": {}, "checks": checks.items}
    stock_session = str(home / "session-stock")
    wirezap_session = str(home / "session-wirezap")

    # 1. Stock ZAP on a fresh home.
    zap = Zap(args.stock, home, work / "stock-first.log")
    try:
        if not checks.add("stock ZAP starts on a fresh home", zap.wait_started()):
            return report, checks
        for path in ("/", "/a", "/b?id=1", "/form", "/search?q=x"):
            zap.proxy_get(site + path)
        zap.wait_passive()
        zap.api("context/action/newContext", contextName=CONTEXT)
        zap.api("context/action/includeInContext", contextName=CONTEXT, regex=site + ".*")
        context_id = zap.api("context/view/context", contextName=CONTEXT)["context"]["id"]
        zap.api("users/action/newUser", contextId=context_id, name=USER)
        zap.api("spider/action/setOptionMaxDepth", Integer=MAX_DEPTH)
        zap.api("core/action/saveSession", name=stock_session, overwrite="true")
        first = zap.snapshot(site)
        report["phases"]["stock-first"] = first
        checks.add("stock session holds the proxied history", first["messages"] >= 5, first["messages"])
    finally:
        report["phases"].setdefault("stock-first", {})["exit"] = zap.stop()

    # 2. WireZap on the same home.
    zap = Zap(args.wirezap, home, work / "wirezap.log")
    try:
        if not checks.add("WireZap starts on the stock home", zap.wait_started()):
            return report, checks
        installed = zap.add_ons()
        shipped = bundled_versions(args.wirezap)
        from_home = {i: v for i, v in installed.items() if i in shipped and shipped[i] != normal_version(v)}
        checks.add("WireZap loads the add-on versions it ships", not from_home, from_home)
        depth = int(zap.api("spider/view/optionMaxDepth")["MaxDepth"])
        checks.add("an option set in stock ZAP is kept", depth == MAX_DEPTH, depth)
        zap.api("core/action/loadSession", name=stock_session)
        opened = zap.snapshot(site)
        for key in ("messages", "sites", "alerts", "contexts", "users"):
            checks.add(f"WireZap opens the stock session: same {key}", opened[key] == first[key],
                       {"stock": first[key], "wirezap": opened[key]})
        scan = unwrap(zap.api("adaptiveSpider/action/scan", url=site + "/", maxDuration=1))
        deadline = time.monotonic() + 120
        status = 0
        while time.monotonic() < deadline:
            status = int(unwrap(zap.api("adaptiveSpider/view/status", scanId=scan)))
            if status >= 100:
                break
            time.sleep(1)
        state = unwrap(zap.api("adaptiveSpider/view/scanState", scanId=scan))
        checks.add("the Adaptive Spider runs on the upgraded home", status >= 100, state.get("stopReason"))
        checks.add("the Adaptive Spider is read-only by default", state.get("actionMode") == "readOnly",
                   state.get("actionMode"))
        zap.wait_passive()
        users_before = zap.snapshot(site)["users"]
        zap.api("core/action/saveSession", name=wirezap_session, overwrite="true")
        upgraded = zap.snapshot(site)
        checks.add("WireZap keeps the context's users after saving the session",
                   upgraded["users"] == users_before, {"before": users_before, "after": upgraded["users"]})
        upgraded["add_ons_differing_from_package"] = from_home
        upgraded["adaptive_requests"] = state.get("requests")
        report["phases"]["wirezap"] = upgraded
        checks.add("the Adaptive Spider adds to the history", upgraded["messages"] > first["messages"],
                   {"before": first["messages"], "after": upgraded["messages"]})
    finally:
        report["phases"].setdefault("wirezap", {})["exit"] = zap.stop()

    # 3. Stock ZAP again: the rollback. Each session opens in a fresh start: stock ZAP opening one session over
    # another with the same context lists its users twice (fixed in the ZAP release line WireZap is built from).
    zap = Zap(args.stock, home, work / "stock-rollback.log")
    try:
        if not checks.add("stock ZAP starts on the home WireZap used", zap.wait_started()):
            return report, checks
        depth = int(zap.api("spider/view/optionMaxDepth")["MaxDepth"])
        checks.add("the option is still kept after the rollback", depth == MAX_DEPTH, depth)
        zap.api("core/action/loadSession", name=wirezap_session)
        back = zap.snapshot(site)
        for key in ("messages", "sites", "alerts", "contexts", "users"):
            checks.add(f"stock ZAP opens the WireZap session: same {key}", back[key] == upgraded[key],
                       {"wirezap": upgraded[key], "stock": back[key]})
        report["phases"]["stock-rollback"] = back
    finally:
        report["phases"].setdefault("stock-rollback", {})["exit"] = zap.stop()

    # 4. The stock session WireZap opened and scanned in (ZAP writes to an open session in place).
    zap = Zap(args.stock, home, work / "stock-own-session.log")
    try:
        if not checks.add("stock ZAP starts again", zap.wait_started()):
            return report, checks
        zap.api("core/action/loadSession", name=stock_session)
        own = zap.snapshot(site)
        for key in ("messages", "sites", "alerts", "contexts", "users"):
            checks.add(f"stock ZAP opens its own session after WireZap wrote to it: same {key}",
                       own[key] == upgraded[key], {"wirezap": upgraded[key], "stock": own[key]})
        report["phases"]["stock-own-session"] = own
    finally:
        report["phases"].setdefault("stock-own-session", {})["exit"] = zap.stop()
        server.shutdown()
    return report, checks


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--stock", required=True, help="unpacked stock ZAP (for example ZAP_2.17.1)")
    parser.add_argument("--wirezap", required=True, help="unpacked WireZap Linux package")
    parser.add_argument("--work", required=True, help="directory for the shared home and the logs (emptied)")
    parser.add_argument("--allow-network", action="store_true",
                        help="run outside the loopback-only namespace (the daemons may check for updates)")
    args = parser.parse_args()
    if not args.allow_network and "WIREZAP_LOOPBACK_NETNS" not in os.environ:
        raise SystemExit("Run inside tests/with_loopback_only.py, or pass --allow-network.")
    report, checks = run(args)
    report["passed"] = not checks.failed
    sys.stdout.flush()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
