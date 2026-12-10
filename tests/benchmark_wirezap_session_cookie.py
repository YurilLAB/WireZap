#!/usr/bin/env python3
"""Count active-scan rule requests sent without the user's session cookie.

    benchmark_wirezap_session_cookie.py <installation> [--label LABEL] [--minutes 2] [--threads 10]
        [--signed-out-every N] [--repeats 1] [--output rows.jsonl]

The network add-on copies the user's cookies before each request and writes them back after the answer by
clearing them and adding each one again. On a plain cookie state another thread that copies in between gets
none: its request goes without the session cookie, and its write-back deletes the cookie for every thread
until an older copy puts it back (WireZap's ``SessionHttpState`` makes the write-back a change instead).

The site has one user. Signing in sets ``sessionid`` and three other cookies, and every signed-in answer sets
them again, so each write-back holds four cookies, ``sessionid`` last in the copy's name order. ZAP spiders
the site as the user, then runs an active scan as the user with ``--threads`` threads per host for
``--minutes``; the scanner marks rule requests with ``X-ZAP-Scan-ID``. The site logs every request; a rule
request counts as without the session when it carried no ``sessionid`` cookie, and as stale when it carried
one the site no longer knows (an older session, after ZAP signed in again).

With ``--signed-out-every N`` the site answers every Nth signed-in request as if signed out, although the
session still works (as the clinic does for its sign-in form). ZAP then signs in again while other threads are
sending: a request already past ZAP's authentication check when the session is dropped must still carry a
session cookie.
"""

import argparse
import json
import secrets
import sys
import threading
import time
from contextlib import suppress
from html import escape
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

from live_wirezap_spider_discovery import (ZapApiError, _stop_daemon, configure_context, launch_daemon, unwrap,
                                           wait_for_api)

RECORD = "session_cookie"
USER, PASSWORD = "scan", "Scan-Passw0rd-2026"
SIGNED_IN = "Signed in as scan"
SIGNED_OUT = "Please sign in"
EXTRA_COOKIES = ("a_pref", "b_theme", "csrftoken")


class SessionSite:
    """A small signed-in site that logs, for every request, which session cookie it carried."""

    def __init__(self, signed_out_every=0):
        self.lock = threading.Lock()
        self.sessions = set()
        self.log = []
        self.signed_out_every = signed_out_every
        self.signed_in_views = 0
        self.signed_out_answers = 0
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()

    def _handler(self):
        site = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def _body(self):
                length = self.headers.get("Content-Length", "0")
                return self.rfile.read(int(length)) if length.isdigit() and int(length) <= 65536 else b""

            def _send(self, status, html, cookies=(), location=None):
                payload = html.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                for name, value in cookies:
                    self.send_header("Set-Cookie", f"{name}={value}; Path=/; HttpOnly")
                if location:
                    self.send_header("Location", location)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            def _handle(self):
                body = self._body()
                jar = SimpleCookie()
                with suppress(Exception):
                    jar.load(self.headers.get("Cookie", ""))
                sid = jar["sessionid"].value if "sessionid" in jar else None
                path = urlsplit(self.path).path
                with site.lock:
                    valid = sid in site.sessions
                    site.log.append({"method": self.command, "path": path,
                                     "rule": self.headers.get("X-ZAP-Scan-ID") is not None,
                                     "session": "none" if sid is None else "valid" if valid else "stale"})
                if path == "/login" and self.command == "POST":
                    form = parse_qs(body.decode("utf-8", "replace"))
                    if form.get("username") == [USER] and form.get("password") == [PASSWORD]:
                        new = secrets.token_hex(16)
                        with site.lock:
                            site.sessions.add(new)
                        return self._send(302, "", site.cookies(new), location="/home")
                    return self._send(200, page("Sign in", SIGNED_OUT + "." + login_form()))
                if path == "/login":
                    return self._send(200, page("Sign in", SIGNED_OUT + "." + login_form()))
                if not valid:
                    return self._send(302, page("Sign in", SIGNED_OUT + "."), location="/login")
                with site.lock:
                    site.signed_in_views += 1
                    looks_signed_out = (site.signed_out_every
                                        and site.signed_in_views % site.signed_out_every == 0)
                    site.signed_out_answers += bool(looks_signed_out)
                if looks_signed_out:
                    return self._send(302, page("Sign in", SIGNED_OUT + "."), location="/login")
                return self._send(200, page(path, f"<p>{SIGNED_IN}</p>" + signed_in_content(path)),
                                  site.cookies(sid))

            do_GET = do_POST = do_HEAD = _handle

        return Handler

    @staticmethod
    def cookies(sid):
        # Set again on every signed-in answer, so every write-back holds four cookies.
        return [(name, secrets.token_hex(4)) for name in EXTRA_COOKIES] + [("sessionid", sid)]

    def counts(self):
        with self.lock:
            rules = [entry for entry in self.log if entry["rule"]]
            return {"requests": len(self.log), "rule_requests": len(rules),
                    "rule_without_session": sum(entry["session"] == "none" for entry in rules),
                    "rule_stale_session": sum(entry["session"] == "stale" for entry in rules),
                    "sign_ins": sum(entry["method"] == "POST" and entry["path"] == "/login" for entry in self.log),
                    "sessions": len(self.sessions), "signed_out_answers": self.signed_out_answers}


def page(title, content):
    return f"<html><head><title>{escape(title)}</title></head><body><h1>{escape(title)}</h1>{content}</body></html>"


def login_form():
    return ('<form method="post" action="/login"><input name="username"><input type="password" name="password">'
            '<button>Sign in</button></form>')


def signed_in_content(path):
    # Twenty pages with a parameter each, so the scan's rules send thousands of requests at once.
    links = "".join(f'<li><a href="/items/{n}?view=full">Item {n}</a></li>' for n in range(1, 21))
    return (f'<ul>{links}</ul><form action="/search"><input name="q" value="tea"><button>Search</button></form>'
            '<form method="post" action="/notes"><input name="note" value="hello"><button>Save</button></form>'
            '<p><a href="/profile?id=1">Profile</a> <a href="/orders?page=1&amp;sort=date">Orders</a></p>')


def measure(installation, *, label, minutes=2, threads=10, signed_out_every=0):
    with SessionSite() as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        config = ["scanner.pluginHeader=true", f"scanner.threadPerHost={threads}",
                  f"scanner.maxScanDurationInMins={minutes}", "spider.maxDuration=1"]
        with (work / "zap.out").open("wb") as out:
            process, api = launch_daemon(installation, work, stdout=out, config=config)
            started = time.monotonic()
            try:
                if not wait_for_api(api, process, time.monotonic() + 180):
                    return {"record": RECORD, "label": label, "status": "incomplete", "reason": "api_unavailable"}
                context = configure_context(
                    api, "session", [site.base + "/.*"], exclude=[site.base + "/login.*"],
                    authentication={"loginUrl": site.base + "/login",
                                    "loginRequestData": "username={%username%}&password={%password%}",
                                    "loggedInRegex": r"\Q" + SIGNED_IN + r"\E",
                                    "loggedOutRegex": r"\Q" + SIGNED_OUT + r"\E"},
                    users=[{"name": USER, "credentials": {"username": USER, "password": PASSWORD}}])
                user_id = str(unwrap(api.call("users", "view", "usersList", contextId=context))[0]["id"])
                spider = unwrap(api.call("spider", "action", "scanAsUser", contextId=context, userId=user_id,
                                         url=site.base + "/home", maxChildren="40"), "scanAsUser")
                deadline = time.monotonic() + 120
                while int(unwrap(api.call("spider", "view", "status", scanId=spider), "status")) < 100:
                    if time.monotonic() > deadline:
                        break
                    time.sleep(1)
                with site.lock:
                    site.log.clear()
                    site.signed_out_every = signed_out_every
                    site.signed_out_answers = 0
                scan = unwrap(api.call("ascan", "action", "scanAsUser", url=site.base + "/", contextId=context,
                                       userId=user_id, recurse="true"), "scanAsUser")
                deadline = time.monotonic() + 60 * minutes + 120
                while int(unwrap(api.call("ascan", "view", "status", scanId=scan), "status")) < 100:
                    if time.monotonic() > deadline:
                        break
                    time.sleep(2)
                status = "measured"
            except (OSError, ZapApiError, ValueError, KeyError, IndexError) as error:
                status = "incomplete"
                print(f"session cookie benchmark: {error}", file=sys.stderr)
            finally:
                code = _stop_daemon(process, api)
        counts = site.counts()
        rate = counts["rule_without_session"] / counts["rule_requests"] if counts["rule_requests"] else None
        return {"record": RECORD, "label": label, "status": status, "exit_code": code, "minutes": minutes,
                "threads": threads, "signed_out_every": signed_out_every, "elapsed_seconds": round(time.monotonic() - started), **counts,
                "without_session_rate": None if rate is None else round(rate, 5)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--label", default="", help="what the installation is (for example a commit)")
    parser.add_argument("--minutes", type=int, choices=range(1, 31), default=2, metavar="1-30")
    parser.add_argument("--threads", type=int, choices=range(1, 51), default=10, metavar="1-50")
    parser.add_argument("--signed-out-every", type=int, default=0, metavar="N",
                        help="answer every Nth signed-in request as signed out (0: never)")
    parser.add_argument("--repeats", type=int, choices=range(1, 21), default=1, metavar="1-20")
    parser.add_argument("--output", type=Path, help="append each row to this JSON lines file")
    args = parser.parse_args(argv)
    failed = False
    for _ in range(args.repeats):
        row = measure(args.installation.resolve(), label=args.label, minutes=args.minutes, threads=args.threads,
                      signed_out_every=max(0, args.signed_out_every))
        line = json.dumps(row, sort_keys=True)
        print(line, flush=True)
        if args.output is not None:
            with args.output.open("a", encoding="utf-8") as out:
                out.write(line + "\n")
        failed |= row["status"] != "measured"
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
