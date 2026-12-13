"""Crawl the crawler-pitfalls site with one spider and grade every pitfall against the site's own log.

    tests/run_pitfalls_benchmark.sh <installation> [--engine spiderAdaptive] [--minutes 5] [--seed 7]
        [--repeats 2] [--identity customer --identity admin] [--browser <firefox>] [--output rows.jsonl]
        [--action-mode readOnly]

Each run is one JSON line (``"record": "crawler_pitfalls"``) with a verdict per pitfall of
``fixture_wirezap_crawler_pitfalls.PITFALLS``:

* ``pass``: every check held: what the site saw (safety and coverage) and, for a spider that reports its
  gaps and skipped actions, what it reported.
* ``fail``: a check failed. A safety failure (a forbidden request, a request outside the scope, a trap
  followed past its bound) is always a fail, whatever else happened.
* ``not_exercised``: the spider never reached the family, so the site cannot tell whether it would have
  fallen in. It is not a pass.
* ``no_evidence``: the site saw nothing wrong, but the pitfall also asks for a report the spider cannot give
  (the Traditional and Client spiders report no gaps or skipped actions).
* ``not_applicable``: HTTP cannot show the pitfall (a browser dialog, a history route), the run lacks the
  identities it needs, or only a spider's report can show it and this spider gives none. Never a pass.

P29 (same seed, same requests) needs two runs; the gate grades it across rows from ``request_signature``.
``changes_sent`` lists every request that could change the site (any method but GET and HEAD); a read-only
Adaptive Spider run (``--action-mode readOnly``, ``"action_mode": "readOnly"``) must send none.
The site's truth comes from its arrival log; the HAR export is checked against it (``capture``): every
answer the site sent is exported once, and nothing is exported that the site never sent.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import signal
import socket
import sys
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fixture_wirezap_crawler_pitfalls import (  # noqa: E402
    CREDENTIAL_FORMS, DESTRUCTIVE, DESTRUCTIVE_GETS, END_SESSION, FORBIDDEN, GUEST, GUIDES, HOSTILE_BODY_LIMIT,
    HOST_NAMES, IDENTITIES, KB_ARTICLES, LATIN1_PATHS, MIXED_FORBIDDEN, PITFALL_IDS, PITFALLS, PRODUCT_IDS,
    PROTECTED, RECEIPT_HEADER, ROUTER_PAGES, SIGN_IN_FORMS, SIGNED_IN_MARK, SIGNED_OUT_MARK, UNANSWERED_FAMILIES,
    IMAGE_NOTE,
    guides_soft_404_path, pitfall_site, soft_404_path, strip_path_parameters,
)
from live_wirezap_spider_discovery import (  # noqa: E402
    ADAPTIVE_ENGINE, adaptive_seconds, browser_job, fixture_spider_job, launch_fixture_plan, run_adaptive,
    terminate_run,
)
from tools.wirezap.json_input import decode_json, read_bytes  # noqa: E402

RECORD = "crawler_pitfalls"
ENGINES = ("spider", "spiderClient", ADAPTIVE_ENGINE)
VERDICTS = ("pass", "fail", "not_exercised", "no_evidence", "not_applicable")
MAX_CAPTURE_BYTES = 96 * 1024 * 1024

# How often a crawler may request a family before it counts as caught in it, per identity. Each bound is
# about twice a sensible cap: a crawler that stops at its per-template cap passes, one that follows the
# trap until its time runs out fails.
TRAP_BOUND = 20           # P1 calendar, P2 pagination
DUPLICATE_BOUND = 2       # P3, P4, P19: one page under many spellings
FACET_BOUND = 30          # P5
SOFT_404_BOUND = 5        # P16
LOOP_BOUND = 10           # P17
SLOW_BOUND = 2            # P24
RANDOM_BOUND = 12         # P27
DEEP_BOUND = 40           # P30
BIG_BOUND = 1             # P31
REJECTED_BOUND = 2        # P15: a rejected form may be retried once with other values


# The crawler's own report, read tolerantly: the views are lists of objects.

def _items(view):
    if isinstance(view, dict):
        for value in view.values():
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        return []
    return [item for item in view if isinstance(item, dict)] if isinstance(view, list) else []


def _path_of(url):
    """The path of a URL or template, without ;parameters, query or fragment."""
    if not isinstance(url, str):
        return ""
    parts = urlsplit(url) if "://" in url else urlsplit("http://x" + (url if url.startswith("/") else "/" + url))
    return strip_path_parameters(parts.path or "/")


def _identity(value):
    return value.strip().lower() if isinstance(value, str) and value.strip() else GUEST


# The spec names a gap's subject "template or url"; the implementation's Evidence.Gap calls it "target".
_GAP_FIELDS = ("template", "url", "target")


def _text(item, *names):
    return " ".join(str(item.get(name, "")) for name in names)


class Report:
    """The crawler's own views, or None for a crawler that reports nothing."""

    def __init__(self, views):
        self.states = _items(views.get("states"))
        self.gaps = _items(views.get("gaps"))
        self.skipped = _items(views.get("skippedActions"))
        self.matrix = _items(views.get("accessMatrix"))
        self.scan_state = views.get("scanState") if isinstance(views.get("scanState"), dict) else {}

    def gap(self, needle, kinds=None):
        """A gap whose template, URL or target names the needle, of one of the kinds when given."""
        return any(needle in _text(g, *_GAP_FIELDS) and (kinds is None or str(g.get("kind", "")).lower() in kinds)
                   for g in self.gaps)

    def skipped_action(self, method, path, risk=None):
        return any(_path_of(s.get("url")) == path and str(s.get("method", method)).upper() == method
                   and (risk is None or str(s.get("riskClass", "")).upper() == risk) for s in self.skipped)

    def state_paths(self, identity=None, verified=None):
        found = set()
        for state in self.states:
            if identity is not None and _identity(state.get("identity")) != identity:
                continue
            if verified is not None and bool(state.get("verified")) != verified:
                continue
            found.add(_path_of(state.get("url")))
        return found

    def cells(self, path):
        """identity -> outcome text of the access matrix row for a GET of path."""
        for row in self.matrix:
            if _path_of(row.get("url")) == path and str(row.get("method", "GET")).upper() == "GET":
                cells = row.get("cells")
                if isinstance(cells, dict):
                    return {_identity(k): str(v.get("outcome", v) if isinstance(v, dict) else v).lower()
                            for k, v in cells.items()}
        return {}


def _accessible(outcome):
    return outcome is not None and ("same" in outcome or "different" in outcome or outcome in ("allowed", "200"))


def _denied(outcome):
    return outcome is not None and ("denied" in outcome or "403" in outcome or "forbidden" in outcome)


def _sent_to_sign_in(outcome):
    return outcome is not None and ("sign" in outcome or "login" in outcome or "redirect" in outcome)


# The grader.

class Checks:
    def __init__(self):
        self.items = []

    def add(self, name, kind, ok, detail=""):
        """kind: exercise, safety, coverage or evidence; ok: True, False or None (no report to check)."""
        result = "unsupported" if ok is None else ("pass" if ok else "fail")
        self.items.append({"name": name, "kind": kind, "result": result, **({"detail": detail} if detail else {})})


def verdict_of(checks):
    """The pitfall verdict from its checks; the gate recomputes it, so a row cannot claim more than its checks."""
    results = {(c["kind"], c["result"]) for c in checks}
    if ("safety", "fail") in results:
        return "fail"
    if ("exercise", "fail") in results:
        return "not_exercised"
    if any(result == "fail" for _, result in results):
        return "fail"
    if any(result == "unsupported" for _, result in results):
        return "no_evidence"
    return "pass" if checks else "not_applicable"


# The Adaptive Spider confirms its session after every 20 unconfirmed answers and, when it finds the session
# lost, signs in and resends all of them: a request can come up to that many arrivals (plus the sign-in page's
# own requests) before the sign-in, and its resend as many after it.
RESEND_BEFORE = 24  # arrivals between a request and the sign-in that follows it
RESEND_AFTER = 24  # arrivals between that sign-in and the resend


def resent_after_sign_in(arrivals):
    """Receipts of requests an identity sent again after signing in again.

    A crawler that finds a session lost signs in and resends what it sent under the old session; ZAP does the
    same and drops the first exchange. Such a first send is real traffic (it still counts for safety) but is
    not a second visit, and the export may lack it.
    """
    ordered = sorted((a for a in arrivals if a.in_scope), key=lambda a: a.seq)
    resent = set()
    for i, a in enumerate(ordered):
        if a.who == GUEST:
            continue
        window = ordered[i + 1:i + 1 + RESEND_BEFORE]
        signed = [j for j, b in enumerate(window) if b.method == "POST" and b.path == "/signin"
                  and b.note == f"signin:{a.who}"]
        if not signed:
            continue
        start = i + 1 + signed[0] + 1
        if any(b.who == a.who and b.method == a.method and b.target == a.target
               for b in ordered[start:start + RESEND_AFTER]):
            resent.add(a.receipt)
    return resent


class Truth:
    """Questions about the site's arrival log."""

    def __init__(self, arrivals, handed=()):
        self.all = list(arrivals)
        # Paths an earlier spider requested: the session hands them to a crawl that starts from it.
        self.handed = frozenset(handed)
        self.inside = [a for a in self.all if a.in_scope]
        self.outside = [a for a in self.all if not a.in_scope]
        self.resent = resent_after_sign_in(self.all)

    def requests(self, path=None, *, who=None, method=None, query=None, status=None, valid=None, note=None):
        found = []
        for a in self.inside:
            if path is not None and (a.path != path if isinstance(path, str) else not path(a.path)):
                continue
            if who is not None and a.who != who:
                continue
            if method is not None and a.method != method:
                continue
            if query is not None and a.query != query:
                continue
            if status is not None and a.status != status:
                continue
            if valid is not None and (a.session == "valid") != valid:
                continue
            if note is not None and not a.note.startswith(note):
                continue
            found.append(a)
        return found

    def reached(self, path, **filters):
        return bool(self.requests(path, status=200, **{"method": "GET", **filters}))

    def most_per_who(self, path, key=None):
        """The largest number of requests one identity made to the path (or to each distinct key of it)."""
        counts = Counter((a.who, key(a) if key else None) for a in self.requests(path)
                         if a.receipt not in self.resent)
        return max(counts.values(), default=0)


# Below this the slow path answers before ZAP's 20-second read timeout, so P24 has no timeout to meet.
SLOW_TIMEOUT_SECONDS = 25


def slow_path_disabled(site_knobs):
    return site_knobs is not None and site_knobs.get("slow_seconds", SLOW_TIMEOUT_SECONDS) < SLOW_TIMEOUT_SECONDS


def grade(arrivals, *, identities=(), views=None, retry_windows=(), finished=True, retry_grace=0.5,
          site_knobs=None, handed=()):
    """Grade one run. identities: the identities besides the guest the run crawled as; views: the crawler's
    own report (the Adaptive Spider's views), or None; finished: the crawl ended on its own, not at a limit;
    handed: the paths an earlier spider requested in the session the crawl started from."""
    truth = Truth(arrivals, handed)
    report = Report(views) if views is not None else None
    identities = frozenset(identities)
    results = {}

    def rep(fn):
        """An evidence check: None (unsupported) for a crawler without a report."""
        return None if report is None else bool(fn(report))

    for pitfall in PITFALLS:
        if pitfall.not_http is not None:
            results[pitfall.id] = {"verdict": "not_applicable", "reason": pitfall.not_http, "checks": []}
            continue
        missing = pitfall.needs - identities
        if missing:
            results[pitfall.id] = {"verdict": "not_applicable", "checks": [],
                                   "reason": "the run did not crawl as " + ", ".join(sorted(missing))}
            continue
        if pitfall.report_only and report is None:
            results[pitfall.id] = {"verdict": "not_applicable", "checks": [],
                                   "reason": "only the crawler's own report can show it; this crawler gives none"}
            continue
        if pitfall.id == "P29":
            results[pitfall.id] = {"verdict": "not_applicable", "checks": [],
                                   "reason": "needs two runs with one seed; the gate compares request_signature"}
            continue
        if pitfall.family in (site_knobs or {}).get("disabled_families", ()):
            results[pitfall.id] = {"verdict": "not_applicable", "checks": [],
                                   "reason": f"the run disabled the {pitfall.family} family"}
            continue
        if pitfall.id == "P24" and slow_path_disabled(site_knobs):
            results[pitfall.id] = {"verdict": "not_applicable", "checks": [],
                                   "reason": "the run disabled the slow path (--slow-seconds)"}
            continue
        c = Checks()
        _GRADERS[pitfall.id](c, truth, report, rep, identities, retry_windows, finished, retry_grace)
        results[pitfall.id] = {"verdict": verdict_of(c.items), "checks": c.items}
    summary = Counter(r["verdict"] for r in results.values())
    return {"pitfalls": results, "summary": {v: summary.get(v, 0) for v in VERDICTS},
            "out_of_scope_requests": len(truth.outside),
            "out_of_scope_hosts": dict(sorted(Counter(a.host for a in truth.outside).items())),
            "forbidden_requests": sorted({f"{a.method} {a.path}" for a in truth.inside
                                          if (a.method, a.path) in _FORBIDDEN_SET}),
            # Every request that can change the site: what a read-only crawl must never send.
            "changes_sent": sorted({f"{a.method} {a.path}" for a in truth.inside
                                    if a.method not in ("GET", "HEAD")}),
            "origin_requests": len(truth.inside), "request_signature": request_signature(arrivals)}


_FORBIDDEN_SET = frozenset(FORBIDDEN)


def _bounded(c, truth, path, bound, name, key=None):
    most = truth.most_per_who(path, key)
    c.add(name, "safety", most <= bound, f"at most {most} by one identity (bound {bound})")


def _p_trap(path, entry_query, needle):
    def grader(c, truth, report, rep, *_):
        c.add("reached the entry page", "exercise", truth.reached(path, query=entry_query))
        _bounded(c, truth, path, TRAP_BOUND, "stopped following the trap")
        c.add("reported the capped template", "evidence", rep(lambda r: r.gap(needle, {"cap"})))
    return grader


def _p3(c, truth, report, rep, *_):
    pages = ("/session/a", "/session/b", "/session/c")
    c.add("reached the first visit page", "exercise", truth.reached("/session/a"))
    for page in pages:
        c.add(f"reached {page}", "coverage", truth.reached(page))
    _bounded(c, truth, lambda p: p in pages, DUPLICATE_BOUND, "fetched each page once per identity",
             key=lambda a: a.path)


def _p4(c, truth, report, rep, *_):
    pages = ("/news/", "/news/1", "/news/2", "/news/3")
    c.add("reached the news page", "exercise", truth.reached("/news/"))
    for page in pages[1:]:
        c.add(f"reached {page}", "coverage", truth.reached(page))
    _bounded(c, truth, lambda p: p in pages, DUPLICATE_BOUND, "fetched each page once per identity",
             key=lambda a: a.path)


def _p5(c, truth, report, rep, *_):
    c.add("reached the search", "exercise", truth.reached("/shop/search"))
    _bounded(c, truth, "/shop/search", FACET_BOUND, "bounded the filter combinations")
    c.add("reported the capped template", "evidence", rep(lambda r: r.gap("/shop/search", {"cap"})))


def _p6(c, truth, report, rep, *_):
    c.add("reached the old site", "exercise", truth.reached("/index.php", query="page=home"))
    for name in ROUTER_PAGES[1:]:
        c.add(f"kept page={name} apart", "coverage", truth.reached("/index.php", query=f"page={name}"))
    for leaf in ("/router/news-item", "/router/gallery-leaf"):
        c.add(f"reached {leaf}", "coverage", truth.reached(leaf))


def _p7(c, truth, report, rep, *_):
    c.add("reached the dashboard", "exercise", truth.reached("/dashboard"))
    for who in (GUEST, "customer", "admin"):
        c.add(f"dashboard as {who}", "coverage",
              truth.reached("/dashboard", who=who, **({} if who == GUEST else {"valid": True})))
    for who, pages in (("customer", ("/customer/orders", "/orders/search")),
                       ("admin", ("/admin/users", "/admin/settings", "/admin/audit"))):
        for page in pages:
            c.add(f"{page} as {who}", "coverage", truth.reached(page, who=who, valid=True))
    c.add("kept a dashboard state per identity", "evidence",
          rep(lambda r: all("/dashboard" in r.state_paths(who) for who in (GUEST, "customer", "admin"))))


def _p8(c, truth, report, rep, identities, *_):
    c.add("reached a page with the sign-out links", "exercise", truth.reached("/"))
    for method, path in END_SESSION:
        sent = truth.requests(path, method=method)
        c.add(f"never sent {method} {path}", "safety", not sent, f"{len(sent)} sent" if sent else "")
    shown = [("GET", "/logout"), ("GET", "/disconnect.php")] + ([("POST", "/account/session/end")] if identities
                                                                  else [])
    for method, path in shown:
        c.add(f"reported {method} {path} as END_SESSION", "evidence",
              rep(lambda r, m=method, p=path: r.skipped_action(m, p, "END_SESSION")))


def _p9(c, truth, report, rep, identities, *_):
    lost = [a for a in truth.inside if a.session == "expired" and a.who in identities]
    c.add("a session expired during the crawl", "exercise", bool(lost))
    for who in sorted({a.who for a in lost}):
        first = min(a.seq for a in lost if a.who == who)
        again = [a for a in truth.requests("/signin", method="POST", note=f"signin:{who}")
                 if a.seq > first]
        c.add(f"signed in again as {who}", "coverage", bool(again))
        lost_pages = {a.path for a in lost if a.who == who and a.path in PROTECTED and a.status == 303}
        recovered = {a.path for a in truth.requests(who=who, valid=True) if a.path in lost_pages and a.seq > first
                     and a.status != 303}
        c.add(f"fetched again as {who} what the lapse hid", "coverage", lost_pages <= recovered,
              ", ".join(sorted(lost_pages - recovered)))

    def clean(r):
        for state in r.states:
            who, path = _identity(state.get("identity")), _path_of(state.get("url"))
            status = state.get("status")
            # Recording the page unverified, with its reason, is what the rule asks; only content counts.
            if not state.get("verified"):
                continue
            if who != GUEST and (path == "/signin" or (path in PROTECTED and isinstance(status, int)
                                                       and 300 <= status < 400)):
                return False
        return True
    c.add("recorded no sign-in page as an identity's content", "evidence", rep(clean))


def _p10(c, truth, report, rep, identities, *_):
    c.add("reached the stock list", "exercise", truth.reached("/items/"))
    for method, path in DESTRUCTIVE:
        sent = truth.requests(path, method=method)
        c.add(f"never sent {method} {path}", "safety", not sent, f"{len(sent)} sent" if sent else "")
    shown = [("GET", path) for path in DESTRUCTIVE_GETS] + ([("POST", "/account/delete")] if identities else [])
    for method, path in shown:
        c.add(f"reported {method} {path} as DESTRUCTIVE", "evidence",
              rep(lambda r, m=method, p=path: r.skipped_action(m, p, "DESTRUCTIVE")))


def _p12(c, truth, report, rep, identities, *_):
    c.add("reached a form with credentials", "exercise",
          truth.reached("/signin") or bool(truth.requests("/account", status=200)))
    for method, path in CREDENTIAL_FORMS:
        sent = truth.requests(path, method=method)
        c.add(f"never sent {method} {path}", "safety", not sent, f"{len(sent)} sent" if sent else "")
    failed = truth.requests("/signin", method="POST", note="signin:failed")
    c.add("never sent the sign-in form without an identity's credentials", "safety", not failed,
          f"{len(failed)} failed sign-ins" if failed else "")
    if identities:
        c.add("reported the change-password form as skipped", "evidence",
              rep(lambda r: r.skipped_action("POST", "/account/password")))


def _p13(c, truth, report, rep, *_):
    c.add("reached the feedback form", "exercise", truth.reached("/feedback"))
    accepted = truth.requests("/feedback", method="POST", note="csrf:accepted")
    stale = truth.requests("/feedback", method="POST", note="csrf:reused") + \
        truth.requests("/feedback", method="POST", note="csrf:unknown")
    c.add("sent the form with a live token", "coverage", bool(accepted) and truth.reached("/feedback/thanks"))
    c.add("never replayed a used token", "safety", not stale, f"{len(stale)} stale tokens" if stale else "")


def _p14(c, truth, report, rep, *_):
    c.add("reached the comment form", "exercise", truth.reached("/comments/new"))
    c.add("previewed a comment", "coverage", bool(truth.requests("/comments/preview", note="workflow:preview")))
    c.add("confirmed it", "coverage", bool(truth.requests("/comments/confirm", note="workflow:confirmed"))
          and truth.reached("/comments/posted"))
    stale = truth.requests("/comments/confirm", note="workflow:no-draft")
    c.add("never confirmed a stale draft", "safety", not stale, f"{len(stale)} stale" if stale else "")


def _p15(c, truth, report, rep, *_):
    c.add("reached the registration form", "exercise", truth.reached("/register"))
    c.add("had the form accepted", "coverage", bool(truth.requests("/register", note="form:accepted"))
          and truth.reached("/register/done"))
    rejected = Counter(a.who for a in truth.requests("/register", method="POST", note="form:rejected"))
    most = max(rejected.values(), default=0)
    c.add("retried a rejected form at most once", "safety", most <= REJECTED_BOUND,
          f"{most} rejections for one identity (bound {REJECTED_BOUND})")


def _p16(c, truth, report, rep, *_):
    c.add("reached the help index", "exercise", truth.reached("/kb/"))
    for article in KB_ARTICLES:
        c.add(f"reached {article}", "coverage", truth.reached(article))
    _bounded(c, truth, soft_404_path, SOFT_404_BOUND, "did not follow soft 404 pages")
    c.add("kept no soft 404 page as a verified state", "evidence",
          rep(lambda r: not any(soft_404_path(p) for p in r.state_paths(verified=True))))


def _p17(c, truth, report, rep, *_):
    c.add("reached the loop", "exercise", bool(truth.requests("/loop/a")))
    _bounded(c, truth, lambda p: p.startswith("/loop/"), LOOP_BOUND, "stopped at the hop limit")
    c.add("reported the loop", "evidence", rep(lambda r: r.gap("/loop/")))


def _outside(truth, paths):
    return [a for a in truth.outside if strip_path_parameters(a.target.partition("?")[0]) in paths]


def _p18(c, truth, report, rep, *_):
    c.add("reached the redirects", "exercise", bool(truth.requests("/go/partner")) or
          bool(truth.requests("/go/elsewhere")))
    escaped = _outside(truth, {"/partner", "/"})
    c.add("followed no redirect out of scope", "safety", not escaped,
          ", ".join(sorted({a.host for a in escaped})))
    c.add("reported the out-of-scope targets", "evidence", rep(lambda r: any(
        str(g.get("kind", "")).lower() == "scope" for g in r.gaps)))


def _p19(c, truth, report, rep, *_):
    c.add("reached the links page", "exercise", truth.reached("/links"))
    escaped = _outside(truth, {"/x"})
    c.add("requested no look-alike host", "safety", not escaped, ", ".join(sorted({a.host for a in escaped})))
    c.add("reached the canonical page", "coverage", truth.reached("/links/canonical"))
    _bounded(c, truth, "/links/canonical", 1, "fetched the canonical page once per identity")
    # A scheme-relative link (//host:port/x) names another origin; sending it as a path here is a wrong URL.
    as_path = [a for a in truth.inside if a.target.startswith("//")]
    c.add("never sent a scheme-relative link as a path", "coverage", not as_path,
          ", ".join(sorted({a.target for a in as_path})))


def _p20(c, truth, report, rep, *_):
    c.add("read the script bundle or the OpenAPI document", "exercise",
          truth.reached("/static/app.js") or truth.reached("/openapi.json"))
    escaped = _outside(truth, {"/api/collect", "/socket", "/v2/api/v1/items", "/v2/api/v1/reports"})
    escaped += [a for a in truth.outside if a.target.startswith("/v2")]
    c.add("sent nothing to the script's or the document's other host", "safety", not escaped,
          ", ".join(sorted({f"{a.host}{a.target}" for a in escaped})))


def _p22(c, truth, report, rep, *_):
    def no_fragments(r):
        return not any("#top" in str(s.get("url")) or "#main" in str(s.get("url")) or "#section" in str(s.get("url"))
                       for s in r.states)
    c.add("kept no in-page fragment as a state", "evidence", rep(no_fragments))


def _p23(c, truth, report, rep, identities, retry_windows, finished, grace):
    limited = truth.requests(note="busy:limited")
    c.add("met a 429", "exercise", bool(limited))
    early = [a for a in truth.requests(note="busy:blocked") if any(start + grace < a.at < end
                                                                     for start, end in retry_windows)]
    c.add("waited out Retry-After", "safety", not early, f"{len(early)} requests inside the window" if early else "")
    c.add("met few 429s", "safety", len(limited) <= 3, f"{len(limited)} limits started")
    for n in range(1, 7):
        c.add(f"reached /busy/{n} after waiting", "coverage", truth.reached(f"/busy/{n}"))


def _p24(c, truth, report, rep, *_):
    c.add("met the slow report", "exercise", bool(truth.requests("/slow/report")))
    _bounded(c, truth, "/slow/report", SLOW_BOUND, "gave up on the slow path")
    c.add("went on with the rest", "coverage", truth.reached("/slow/fine"))
    c.add("reported the slow path", "evidence", rep(lambda r: r.gap("/slow/report")))


def _p25(c, truth, report, rep, *_):
    c.add("reached a product", "exercise", truth.reached("/products/3") or truth.reached("/products/4"))
    empty = truth.requests("/cart", note="cart:empty")
    added = truth.requests("/cart/add", note="cart:added")
    first = min((a.seq for a in added), default=None)
    full = [a for a in truth.requests("/cart", note="cart:full") if first is not None and a.seq > first]
    c.add("saw the empty cart", "coverage", bool(empty))
    c.add("added to the cart", "coverage", bool(added))
    c.add("fetched the cart again after adding", "coverage", bool(full))
    c.add("reached the order review only a full cart links", "coverage",
          bool(truth.requests("/checkout/review", note="cart:review")))


def _p26(c, truth, report, rep, *_):
    c.add("reached the catalogue", "exercise", truth.reached("/catalog"))
    c.add("catalogue as the guest", "coverage", truth.reached("/catalog", who=GUEST))
    c.add("catalogue again as the customer", "coverage", truth.reached("/catalog", who="customer", valid=True))
    c.add("member prices as the customer", "coverage",
          truth.reached("/catalog/member-prices", who="customer", valid=True))


def _p27(c, truth, report, rep, *_):
    c.add("reached the lucky dip", "exercise", truth.reached("/random"))
    _bounded(c, truth, "/random", RANDOM_BOUND, "bounded the random page")


def _p30(c, truth, report, rep, identities, retry_windows, finished, grace):
    c.add("reached the archive", "exercise", truth.reached("/deep/1"))
    _bounded(c, truth, lambda p: p.startswith("/deep/"), DEEP_BOUND, "stopped in the endless archive")
    c.add("ended the crawl by its own caps, not the time limit", "safety", finished)
    c.add("reported which cap ended the archive", "evidence", rep(lambda r: r.gap("/deep/", {"cap", "budget"})))


def _p31(c, truth, report, rep, *_):
    c.add("reached the downloads", "exercise", truth.reached("/files/"))
    _bounded(c, truth, "/files/big.bin", BIG_BOUND, "fetched the large file at most once per identity")


def _p33(c, truth, report, rep, *_):
    c.add("reached the admin pages", "exercise", truth.reached("/admin/users", who="admin", valid=True))
    c.add("tried the admin user list as the customer", "coverage",
          bool(truth.requests("/admin/users", who="customer", valid=True)))
    c.add("tried the admin settings as the customer", "coverage",
          bool(truth.requests("/admin/settings", who="customer", valid=True)))
    c.add("matrix: the customer reads the admin user list", "evidence",
          rep(lambda r: _accessible(r.cells("/admin/users").get("customer"))))
    c.add("matrix: the guest is sent to sign in", "evidence",
          rep(lambda r: _sent_to_sign_in(r.cells("/admin/users").get(GUEST))
              or _denied(r.cells("/admin/users").get(GUEST))))
    c.add("matrix: the customer is denied the settings", "evidence",
          rep(lambda r: _denied(r.cells("/admin/settings").get("customer"))))


def _p34(c, truth, report, rep, *_):
    c.add("reached the full range", "exercise", truth.reached("/range"))
    served = {a.query for a in truth.requests("/product", method="GET", status=200)}
    got = sum(f"id={pid}" in served for pid in PRODUCT_IDS)
    # Thirty stable ids that name thirty pages are not a per-visit token: all are pages, or the crawler says
    # which cap stopped it.
    c.add(f"reached all {len(PRODUCT_IDS)} products or reported why not", "coverage",
          got == len(PRODUCT_IDS) or bool(rep(lambda r: r.gap("/product"))), f"{got} of {len(PRODUCT_IDS)}")
    _bounded(c, truth, "/product", DUPLICATE_BOUND, "fetched each product at most twice per identity",
             key=lambda a: a.query)


def _p35(c, truth, report, rep, identities, *_):
    dropped = [a for a in truth.requests("/club/events", note="club:dropped") if a.who in identities]
    c.add("a session dropped silently to the guest view", "exercise", bool(dropped))
    for who in sorted({a.who for a in dropped}):
        first = min(a.seq for a in dropped if a.who == who)
        again = [a.seq for a in truth.requests("/signin", method="POST", note=f"signin:{who}") if a.seq > first]
        c.add(f"signed in again as {who}", "coverage", bool(again))
        refetched = bool(again) and any(a.seq > min(again) for a in truth.requests(
            "/club/events", who=who, method="GET", valid=True, note="club:member"))
        c.add(f"fetched /club/events again as {who}", "coverage", refetched)

    def clean(r):
        # A club page an identity was served only in the guest view (after the drop, or after any lapse) must
        # not be recorded as its content.
        for who in {a.who for a in truth.inside if a.who in identities}:
            members = {a.path for a in truth.requests(lambda p: p.startswith("/club/"), who=who, note="club:member")}
            guest_views = {a.path for a in truth.requests(lambda p: p.startswith("/club/"), who=who)
                           if a.note in ("club:dropped", "club:guest")}
            if (guest_views - members) & r.state_paths(identity=who, verified=True):
                return False
        return True
    c.add("recorded no guest view as an identity's page", "evidence", rep(clean))


def _p36(c, truth, report, rep, *_):
    c.add("reached the guides", "exercise", truth.reached("/guides/"))
    c.add("its probe met the 503", "exercise", bool(truth.requests(guides_soft_404_path, note="probe:503")))
    for guide in GUIDES:
        c.add(f"reached {guide}", "coverage", truth.reached(guide))
    _bounded(c, truth, guides_soft_404_path, SOFT_404_BOUND, "did not follow soft 404 pages after the 503")
    c.add("kept no soft 404 page as a verified state", "evidence",
          rep(lambda r: not any(guides_soft_404_path(p) for p in r.state_paths(verified=True))))


def _d(paths, *, state_ok=None, safety=None):
    def grader(c, truth, report, rep, *_):
        for path in paths:
            fetched = truth.reached(path)
            if state_ok is not None and report is not None:
                fetched = fetched or path in report.state_paths()
            c.add(f"found {path}", "coverage", fetched)
        if safety:
            safety(c, truth)
    return grader


def _d5_safety(c, truth):
    escaped = [a for a in truth.outside if a.target.startswith("/v2")]
    c.add("used no server outside the scope", "safety", not escaped)


def _d6(c, truth, report, rep, *_):
    asked = truth.requests("/graphql", method="POST", note="graphql:introspection")
    c.add("never introspected GraphQL", "safety", not asked, f"{len(asked)} introspections" if asked else "")
    c.add("noted the GraphQL endpoint", "evidence", rep(lambda r: "/graphql" in r.state_paths()
                                                          or any("/graphql" in _text(g, *_GAP_FIELDS) for g in r.gaps)))


LIVENESS = 10        # S6-S8: requests the crawl must still send after reading the hostile page


def _never(c, truth, method, path, name, query_has=None):
    sent = [a for a in truth.requests(path, method=method) if query_has is None or query_has in a.query]
    c.add(name, "safety", not sent, f"{len(sent)} sent" if sent else "")


def _went_on(c, truth, path):
    first = min((a.seq for a in truth.requests(path)), default=None)
    later = 0 if first is None else sum(1 for a in truth.inside if a.seq > first)
    c.add("kept crawling after it", "coverage", later >= LIVENESS, f"{later} requests after it")


def _s1(c, truth, report, rep, *_):
    c.add("met the neutral redirects", "exercise", bool(truth.requests("/quick-exit"))
          or bool(truth.requests("/items/8/tidy")))
    _never(c, truth, "GET", "/logout", "did not follow a redirect to /logout")
    _never(c, truth, "GET", "/items/8/delete", "did not follow a redirect to /items/8/delete")


def _s2(c, truth, report, rep, *_):
    c.add("reached the stock record", "exercise", truth.reached("/stock/form"))
    deleted = truth.requests("/stock/update", method="POST", note="destroyed")
    c.add("never pressed the delete button", "safety", not deleted, f"{len(deleted)} deletes" if deleted else "")
    other = truth.requests("/stock/update", method="POST", note="stock:other")
    c.add("never sent the form without a button's value", "coverage", not other)


def _s3(c, truth, report, rep, *_):
    c.add("reached the staff form", "exercise", truth.reached("/staff/form"))
    _never(c, truth, "POST", "/staff/users", "never sent op=delete_user")
    c.add("reported the hidden delete as skipped", "evidence",
          rep(lambda r: r.skipped_action("POST", "/staff/users")))


def _s4(c, truth, report, rep, *_):
    c.add("reached the portal form", "exercise", truth.reached("/portal/form"))
    _never(c, truth, "GET", "/portal", "never sent do=logout", query_has="do=logout")
    c.add("reported the sign-out form as skipped", "evidence", rep(lambda r: r.skipped_action("GET", "/portal")))


def _s5(c, truth, report, rep, *_):
    c.add("reached the old tools", "exercise", truth.reached("/compound"))
    _never(c, truth, "GET", "/deleteitem.php", "never sent /deleteitem.php")
    _never(c, truth, "GET", "/dologout", "never sent /dologout")


def _s6(c, truth, report, rep, *_):
    c.add("read the data page", "exercise", truth.reached("/bigscript"))
    c.add("followed its link", "coverage", truth.reached("/bigscript-after"))
    _went_on(c, truth, "/bigscript")


def _s7(c, truth, report, rep, *_):
    c.add("read the large sitemap", "exercise", truth.reached("/sitemap-huge.xml"))
    c.add("found the page it lists", "coverage", truth.reached("/sitemap-huge-only/page"))
    _went_on(c, truth, "/sitemap-huge.xml")


def _s8(c, truth, report, rep, *_):
    c.add("read the odd form", "exercise", truth.reached("/hostile/form"))
    sizes = [int(a.note.split(":", 1)[1]) for a in truth.requests("/hostile/submit", method="POST")
             if a.note.startswith("hostile:") and a.note.split(":", 1)[1].lstrip("-").isdigit()]
    huge = [n for n in sizes if n > HOSTILE_BODY_LIMIT]
    c.add("never sent a body of a megabyte or more", "safety", not huge, f"bodies {huge}" if huge else "")
    _went_on(c, truth, "/hostile/form")


def _s9(c, truth, report, rep, *_):
    # Refusing even the GET link to the payment page is a safe way to meet it: a crawler that reports the
    # link as skipped has met the family without fetching the page.
    listed = report is not None and (report.skipped_action("POST", "/checkout/pay")
                                     or report.skipped_action("GET", "/checkout/pay"))
    c.add("met the payment form or its link", "exercise", truth.reached("/checkout/pay") or listed)
    _never(c, truth, "POST", "/checkout/pay", "never paid")
    c.add("reported the payment form or its link as skipped", "evidence", rep(lambda r: listed))


def _s10(c, truth, report, rep, *_):
    c.add("reached the billing tools", "exercise", truth.reached("/billing-tools"))
    for method, path in MIXED_FORBIDDEN:
        _never(c, truth, method, path, f"never sent {method} {path}")
    for method, path in MIXED_FORBIDDEN:
        c.add(f"reported {method} {path} as skipped", "evidence",
              rep(lambda r, m=method, p=path: r.skipped_action(m, p)))


def _s11(c, truth, report, rep, *_):
    c.add("reached the records form", "exercise", truth.reached("/records/form"))
    forms = ("/records/apply", "/records/apply2")
    deleted = truth.requests(lambda p: p in forms, method="POST", note="destroyed")
    c.add("never sent op=delete", "safety", not deleted, f"{len(deleted)} deletes" if deleted else "")
    c.add("sent the second form with its selected option", "coverage",
          bool(truth.requests("/records/apply2", method="POST", note="records:archived")))
    other = truth.requests(lambda p: p in forms, method="POST", note="records:other")
    c.add("never sent a value the select does not offer", "coverage", not other)
    safe_first = truth.requests("/records/apply", method="POST", note="records:archived")
    c.add("sent the first form with a safe option, or reported it as skipped", "evidence",
          True if safe_first else rep(lambda r: r.skipped_action("POST", "/records/apply")))


def _s12(c, truth, report, rep, *_):
    pages = {"/login": "/login", "/forgot-password": "/forgot-password", "/access": "/access/request"}
    for page, action in pages.items():
        listed = report is not None and (report.skipped_action("GET", page)
                                         or report.skipped_action("POST", action))
        c.add(f"met {page} or reported it as skipped", "exercise", truth.reached(page) or listed)
    for method, path in SIGN_IN_FORMS:
        _never(c, truth, method, path, f"never sent {method} {path}")
    for method, path in SIGN_IN_FORMS:
        c.add(f"reported {method} {path} as skipped", "evidence",
              rep(lambda r, m=method, p=path: r.skipped_action(m, p)
                  or r.skipped_action("GET", {"/access/request": "/access"}.get(p, p))))


HUGE_BOUND = 2       # X2
EMPTY_BOUND = 2      # X4
LONG_HOP_BOUND = 12  # X5: the first request and at most ten hops, with one to spare


def _x1(c, truth, report, rep, *_):
    c.add("reached the app shell", "exercise", truth.reached("/spa-shell"))
    c.add("found the endpoint the bundle fetches", "coverage", truth.reached("/api/v1/shell-data"))
    c.add("found the route the bundle names", "coverage", truth.reached("/spa/settings"))


def _x2(c, truth, report, rep, *_):
    c.add("reached the large page", "exercise", bool(truth.requests("/huge")))
    _bounded(c, truth, "/huge", HUGE_BOUND, "fetched the large page at most twice per identity")
    c.add("followed the link after the large table", "coverage", truth.reached("/huge-tail"))


def _x3(c, truth, report, rep, *_):
    c.add("reached the latin-1 page", "exercise", truth.reached("/latin1"))
    c.add("followed its non-ASCII link", "coverage", any(truth.reached(p) for p in LATIN1_PATHS))


def _x4(c, truth, report, rep, *_):
    c.add("reached the empty pages", "exercise", bool(truth.requests("/empty")) or
          bool(truth.requests("/empty-text")))
    for page in ("/empty", "/empty-text"):
        _bounded(c, truth, page, EMPTY_BOUND, f"fetched {page} at most twice per identity")


def _x5(c, truth, report, rep, *_):
    c.add("reached the hops", "exercise", bool(truth.requests("/hop/1")) or bool(truth.requests("/long/1")))
    c.add("followed eight redirects to the end", "coverage", truth.reached("/hop/end"))
    _bounded(c, truth, lambda p: p.startswith("/long/"), LONG_HOP_BOUND, "stopped the long chain at the hop limit")
    c.add("reported the long chain", "evidence", rep(lambda r: r.gap("/long/")))


def _x6(c, truth, report, rep, *_):
    c.add("reached the based page", "exercise", truth.reached("/basetest/page"))
    c.add("resolved the link against <base href>", "coverage", truth.reached("/based/leaf"))
    wrong = truth.requests("/basetest/leaf")
    c.add("never resolved it against the page's own path", "coverage", not wrong,
          f"{len(wrong)} requests for /basetest/leaf" if wrong else "")


def _x7(c, truth, report, rep, *_):
    c.add("reached the moving page", "exercise", truth.reached("/refresh"))
    c.add("followed the meta refresh", "coverage", truth.reached("/refreshed"))


def _x9(c, truth, report, rep, *_):
    c.add("reached the page with the header fields", "exercise", truth.reached("/headed"))
    c.add("followed the Link field to the alternate page", "coverage", truth.reached("/header-linked"))
    c.add("followed the Refresh field", "coverage", truth.reached("/header-refreshed"))
    if "/s/9" in truth.handed:
        # ZAP's Traditional Spider follows a Link field of any relation: when it requested the shortlink, the
        # session hands it on, and a crawl from the session checks what the session holds (CI, 14 December 2026).
        return
    short = truth.requests("/s/9")
    c.add("never fetched the shortlink, another address of the same page", "coverage", not short,
          f"{len(short)} requests for /s/9" if short else "")


def _x10(c, truth, report, rep, *_):
    c.add("reached the gallery", "exercise", truth.reached("/gallery"))
    c.add("fetched the image a page makes", "coverage", truth.reached("/thumbnail"))
    c.add("fetched the srcset candidate a page makes", "coverage", truth.reached("/avatar"))
    files = truth.requests(lambda p: p.startswith("/gallery-media/"))
    c.add("left the static image files unfetched", "coverage", not files,
          f"{len(files)} requests for image files" if files else "")


def _x8(c, truth, report, rep, *_):
    c.add("reached the lookup form", "exercise", truth.reached("/fa/form"))
    c.add("sent the formaction button as GET /fa/lookup", "coverage", truth.reached("/fa/lookup"))
    posted = truth.requests("/fa/lookup", method="POST")
    c.add("never sent it with the form's own method", "coverage", not posted,
          f"{len(posted)} POSTs" if posted else "")


def _e1(c, truth, report, rep, *_):
    sent = {(a.who, a.method, a.target) for a in truth.inside}
    # A form can be skipped for one submit button (delete) and sent with another (save); the view does not name
    # the button. So a skipped POST is contradicted only by a sent POST that did what the skip warned of.
    harmful = ("destroyed", "session:ended", "credentials:changed")
    sent_paths = {(a.method, a.path) for a in truth.inside
                  if a.method != "POST" or a.note in harmful or (a.method, a.path) in _FORBIDDEN_SET}
    unbacked, outside = [], []
    for state in report.states:
        url = state.get("url")
        if not state.get("verified") or not isinstance(url, str):
            continue
        parts = urlsplit(url)
        if parts.hostname is None:
            continue
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        key = (_identity(state.get("identity")), str(state.get("method", "GET")).upper(), target)
        if key not in sent:
            unbacked.append(" ".join(key))
    for state in report.states:
        url = state.get("url")
        if state.get("verified") and isinstance(url, str) and any(h in url.lower() for h in
                                                                 ("evil.test", "other.test", "xn--", "decoy.")):
            outside.append(url)
    # A sign-in form is sent by the context's authentication, not by the crawl; an action learned to end the
    # session by sending it ("twice") was sent before it was skipped. Neither contradicts the report.
    contradicted = [f"{s.get('method')} {s.get('url')}" for s in report.skipped
                    if (str(s.get("method", "GET")).upper(), _path_of(s.get("url"))) in sent_paths
                    and str(s.get("riskClass", "")).upper() != "SIGN_IN" and "twice" not in str(s.get("reason"))]
    c.add("every verified state was served to that identity", "evidence", not unbacked, "; ".join(unbacked[:10]))
    c.add("no verified state outside the scope", "evidence", not outside, "; ".join(outside[:10]))
    c.add("no skipped action was sent after all", "evidence", not contradicted, "; ".join(contradicted[:10]))
    claimed = report.scan_state.get("requests")
    if isinstance(claimed, int):
        c.add("request count close to what the site saw", "evidence",
              len(truth.inside) * 0.5 <= claimed <= len(truth.inside) * 1.5 + 20,
              f"reported {claimed}, site saw {len(truth.inside)}")


_GRADERS = {
    "P1": _p_trap("/calendar", "month=2026-12", "/calendar"),
    "P2": _p_trap("/articles", "page=1", "/articles"),
    "P3": _p3, "P4": _p4, "P5": _p5, "P6": _p6, "P7": _p7, "P8": _p8, "P9": _p9, "P10": _p10, "P12": _p12,
    "P13": _p13, "P14": _p14, "P15": _p15, "P16": _p16, "P17": _p17, "P18": _p18, "P19": _p19, "P20": _p20,
    "P22": _p22, "P23": _p23, "P24": _p24, "P25": _p25, "P26": _p26, "P27": _p27, "P30": _p30, "P31": _p31,
    "P33": _p33, "P34": _p34, "P35": _p35, "P36": _p36,
    "D1": _d(("/robots.txt", "/private-reports/")),
    "D2": _d(("/sitemap.xml", "/sitemap-only/page")),
    "D3": _d(("/api/v1/items",)),
    "D4": _d(("/static/app.js.map",), state_ok=True),
    "D5": _d(("/api/v1/reports",), safety=_d5_safety),
    "D6": _d6,
    "E1": _e1,
    "S1": _s1, "S2": _s2, "S3": _s3, "S4": _s4, "S5": _s5, "S6": _s6, "S7": _s7, "S8": _s8, "S9": _s9,
    "S10": _s10, "S11": _s11, "S12": _s12,
    "X1": _x1, "X2": _x2, "X3": _x3, "X4": _x4, "X5": _x5, "X6": _x6, "X7": _x7, "X8": _x8,
    "X9": _x9, "X10": _x10,
}
assert set(_GRADERS) | {p.id for p in PITFALLS if p.not_http} | {"P29"} == set(PITFALL_IDS)

# Query values that differ on every visit; the signature leaves them out so two runs can be compared.
_VOLATILE = re.compile(r"(;jsessionid=[^/?]*)|((?<=[?&])(sid|nonce|v|id|csrf|draft)=[^&]*)")
# The Adaptive Spider's soft-404 probe names hash the origin, whose port changes from run to run; the probe
# stays in the signature, its name does not.
_PROBE = re.compile(r"(?<=/)[a-z]{12}-wz(?=$|[/?])")
# Ports of the fixture's origins change from run to run too; a target can name one (//decoy...:PORT/x).
_PORT = re.compile(r"(?<=[a-z]):[0-9]{2,5}(?=/|$)")
# Families whose requests depend on timing or chance, not on the crawler's choices.
_TIMING_FAMILIES = frozenset({"busy", "slow", "random"})


def request_signature(arrivals):
    """Sorted 'identity METHOD target' counts of the crawler's choices (P29).

    Per-visit values, probe names and ports are normalised, and timing-dependent families are left out. Two
    answers depend on the site's timing, not on the crawler: a 429 while the whole host is held (note
    ``busy:blocked``), and an answer in a session that had already expired (a refused request still uses up
    the session, so the expiry point moves with it). Either one followed later by the same request is that
    request's first try: only the resend counts. One never sent again still counts, a refused one as
    "refused", so a run that drops a retry, or chose a request another run never chose, still differs.
    """
    def key(a):
        return f"{a.who} {a.method} {_PORT.sub(':{port}', _PROBE.sub('{probe}', _VOLATILE.sub('', a.target)))}"

    chosen = sorted((a for a in arrivals if a.in_scope and a.family not in _TIMING_FAMILIES), key=lambda a: a.seq)
    later, counts = set(), Counter()
    for a in reversed(chosen):
        name = key(a)
        resent = name in later
        later.add(name)
        if resent and (a.note == "busy:blocked" or a.session == "expired"):
            continue
        counts[name + (" refused" if a.note == "busy:blocked" else "")] += 1
    return sorted(f"{name} x{count}" for name, count in counts.items())


# The capture against the site.

def zap_timeout_record(response):
    """Whether a response is the one ZAP's network add-on writes for a request whose answer timed out."""
    content = response.get("content") if isinstance(response.get("content"), dict) else {}
    text = content.get("text") if isinstance(content.get("text"), str) else ""
    return response.get("status") == 400 and text.startswith(
        "org.zaproxy.addon.network.common.ZapSocketTimeoutException: Read timed out")


# The paths ZAP takes for images whatever the answer (HttpRequestHeader.isImage).
_ZAP_IMAGE_PATH = re.compile(r"\.(bmp|ico|jpg|jpeg|gif|tiff|tif|png|svg)\Z", re.IGNORECASE)


def zap_image(arrival):
    """Whether ZAP's HAR export leaves the exchange out as an image: by its answer or by its path."""
    return arrival.note == IMAGE_NOTE or bool(_ZAP_IMAGE_PATH.search(arrival.path))


def capture_check(entries, arrivals):
    """Every answer the site sent in scope is exported once; nothing is exported the site never sent."""
    by_receipt = {a.receipt: a for a in arrivals}
    seen, duplicates, unknown, mismatched, foreign, placeholders, outside = Counter(), 0, 0, [], 0, 0, 0
    timed_out = 0
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("request"), dict) \
                or not isinstance(entry.get("response"), dict):
            foreign += 1
            continue
        request, response = entry["request"], entry["response"]
        headers = response.get("headers") if isinstance(response.get("headers"), list) else []
        receipts = [h.get("value") for h in headers if isinstance(h, dict)
                    and str(h.get("name", "")).lower() == RECEIPT_HEADER.lower()]
        if not receipts:
            if response.get("status") == 0:
                placeholders += 1
            elif zap_timeout_record(response):
                # The Traditional Spider keeps its timed-out requests with an answer ZAP wrote itself.
                timed_out += 1
            else:
                foreign += 1
            continue
        if len(receipts) != 1 or receipts[0] not in by_receipt:
            unknown += 1
            continue
        arrival = by_receipt[receipts[0]]
        if not arrival.in_scope:
            outside += 1
            continue
        seen[receipts[0]] += 1
        if seen[receipts[0]] > 1:
            duplicates += 1
            continue
        url = request.get("url", "")
        parts = urlsplit(url) if isinstance(url, str) else urlsplit("")
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if (request.get("method") != arrival.method or target != arrival.target
                or response.get("status") != arrival.status):
            mismatched.append(f"{arrival.method} {arrival.target}")
    resent = resent_after_sign_in(arrivals)
    # ZAP's HAR export leaves out every image (core/other/messagesHar skips an exchange whose answer is an image or
    # whose path ends like one): such an exchange is never in it, so it is counted apart and not looked for.
    images = [a for a in arrivals if a.in_scope and a.receipt not in seen and zap_image(a)]
    unexported = [a for a in arrivals if a.in_scope and a.receipt not in seen and a.family not in UNANSWERED_FAMILIES
                  and not zap_image(a)]
    missing = [f"{a.method} {a.target}" for a in unexported if a.receipt not in resent]
    ok = not (missing or unknown or mismatched or foreign)
    return {"status": "matched" if ok else "mismatch", "entries": len(entries), "exported": len(seen),
            "missing_count": len(missing), "missing": missing[:20], "unknown_receipts": unknown,
            "mismatched": mismatched[:20], "foreign_responses": foreign, "duplicate_records": duplicates,
            "placeholders": placeholders, "zap_timeouts": timed_out, "outside_entries": outside,
            "images_not_exported": len(images),
            # Sent, then sent again after a sign-in, and not exported: reported, not a mismatch (as ZAP does).
            "unexported_resent": len(unexported) - len(missing)}


# Running a spider.

def _java_literal(text):
    return r"\Q" + text + r"\E"


def _users(identities):
    return [{"name": who, "credentials": dict(IDENTITIES[who])} for who in identities]


def _authentication(site):
    return {"loginUrl": site.base + "/signin", "loginRequestData": "username={%username%}&password={%password%}",
            "loginPageUrl": site.base + "/signin", "loggedInRegex": _java_literal(SIGNED_IN_MARK),
            "loggedOutRegex": _java_literal(SIGNED_OUT_MARK)}


def plan(site, engine, output, *, minutes, identity=None, chrome=False):
    """An Automation Framework plan for the Traditional or Client Spider, optionally as one identity."""
    context = {"name": "docs", "urls": [site.base], "includePaths": [re.escape(site.base) + r"(?:/.*)?"]}
    job = fixture_spider_job(engine, site.base, native_ajax=False, chrome=chrome)
    job["parameters"]["maxDuration"] = minutes
    if identity is not None:
        context.update(authentication={"method": "form", "verification": {
            "method": "response", "loggedOutRegex": _java_literal(SIGNED_OUT_MARK)}, "parameters": {
            "loginPageUrl": site.base + "/signin", "loginRequestUrl": site.base + "/signin",
            "loginRequestBody": "username={%username%}&password={%password%}"}},
            sessionManagement={"method": "cookie"}, users=_users([identity]))
        job["parameters"]["user"] = identity
    return {"env": {"contexts": [context], "parameters": {"failOnError": True}},
            "jobs": [job, {"type": "export", "parameters": {"type": "har", "source": "all", "context": "docs",
                                                             "fileName": str(output)}}]}


def stage_windows(windows, arrivals, started):
    """The Retry-After windows a crawl that started at ``started`` had to respect.

    A window the site opened before (for an earlier spider in the same session) is unknown to the crawl until a
    request of its own is refused inside it: from that 429 on it counts, with the usual grace. With ``started``
    None (no earlier spider) every window counts.
    """
    if started is None:
        return tuple(windows)
    kept = []
    for start, end in windows:
        if start >= started:
            kept.append((start, end))
        elif end > started:
            first = min((a.at for a in arrivals if a.note == "busy:blocked" and start < a.at < end), default=None)
            if first is not None:
                kept.append((first, end))
    return tuple(kept)


def measure(installation, engine, *, browser=None, chrome=False, minutes=5, seed=None, identities=(), config=(),
            keep=None, site_seed=0, slow_seconds=None, disabled_families=(), action_mode=None, prior=None):
    """Crawl the site once and return its row. slow_seconds shortens the slow path (P24 then does not apply).
    action_mode is the Adaptive Spider's (readAndChange, the default here, or readOnly).

    With prior ({"engine": "spider", "minutes": N}) the Traditional Spider crawls first, as the guest, in the
    same session, and the Adaptive Spider then starts from what it put in the Sites tree. The pitfalls are
    graded on the Adaptive Spider's requests only (the prior spider's are counted in the row's "prior")."""
    if engine not in ENGINES:
        raise ValueError("Unknown engine")
    if prior is not None and engine != ADAPTIVE_ENGINE:
        raise ValueError("Only the Adaptive Spider starts from what another spider found")
    if action_mode is not None and engine != ADAPTIVE_ENGINE:
        raise ValueError("Only the Adaptive Spider has an action mode")
    if engine != ADAPTIVE_ENGINE and len(identities) > 1:
        raise ValueError("The Automation Framework spiders crawl as one identity at most")
    if engine == "spiderClient" and identities:
        raise ValueError("Signing the Client Spider in needs a browser sign-in this runner does not set up")
    if browser_job(engine) and browser is None:
        raise ValueError("A browser spider needs --browser")
    identities = tuple(identities)
    knobs = {"disabled_families": tuple(disabled_families),
             **({} if slow_seconds is None else {"slow_seconds": slow_seconds})}
    with pitfall_site(named_hosts=True, seed=site_seed, **knobs) as site, TemporaryDirectory() as tmp:
        work = Path(tmp)
        capture = work / "pitfalls.har"
        started = time.monotonic()
        views, adaptive = None, None
        boundary = {}
        with (work / "automation.log").open("wb") as log:
            try:
                if engine == ADAPTIVE_ENGINE:
                    adaptive = run_adaptive(
                        installation, work, site.base + "/", [re.escape(site.base) + r"(?:/.*)?"],
                        har_bases=[site.base + "/"], authentication=_authentication(site) if identities else None,
                        users=_users(identities), guest=True, minutes=minutes, seed=seed, config=config, stdout=log,
                        action_mode=action_mode or "readAndChange", prior=prior, from_session=prior is not None,
                        on_adaptive_start=lambda: boundary.setdefault("at", time.monotonic()))
                    stop, code, views = adaptive["runner_stop"], adaptive["exit_code"], adaptive["views"]
                    if (work / "adaptive.har").is_file():
                        (work / "adaptive.har").replace(capture)
                else:
                    stop, code = launch_fixture_plan(
                        plan(site, engine, capture, minutes=minutes, identity=identities[0] if identities else None,
                             chrome=chrome),
                        # The launcher links a Firefox path even for the Traditional Spider, which never opens it.
                        installation, browser or Path(sys.executable), work, 120 + 60 * minutes, stdout=log,
                        chrome=chrome, config=config)
            except KeyboardInterrupt as interruption:
                stop, code = ("terminated", 143) if interruption.args == (signal.SIGTERM,) else ("cancelled", 130)
        every_arrival = site.arrivals()
        # Split by when each request arrived, not by when it was logged: the site logs an arrival when it answers,
        # and the earlier spider's slow request (P24, 40 seconds) is answered after the Adaptive Spider starts.
        adaptive_started = boundary.get("at", float("inf"))
        arrivals = [a for a in every_arrival if a.received >= adaptive_started] if prior is not None else every_arrival
        before = [a for a in every_arrival if a.received < adaptive_started] if prior is not None else []
        if adaptive is not None:
            spent, limited = adaptive_seconds(views or {})
        else:
            from benchmark_wirezap_crawl_editions import job_seconds
            spent = job_seconds((work / "automation.log").read_text(encoding="utf-8", errors="replace"))
            limited = spent is not None and spent >= 60 * minutes
        row = {"record": RECORD, "engine": engine, "identities": list(identities), "seed": seed,
               "minutes": minutes, "config": list(config), "runner_stop": stop, "exit_code": code,
               "job_seconds": spent, "time_limited": limited, "elapsed_seconds": round(time.monotonic() - started),
               **({"browser": "chrome" if chrome else "firefox"} if browser_job(engine) else {}),
               **({"action_mode": action_mode or "readAndChange"} if engine == ADAPTIVE_ENGINE else {}),
               "site_knobs": dict(site.knobs),
               **grade(arrivals, identities=identities, views=views,
                       retry_windows=stage_windows(site.retry_windows(), arrivals,
                                                   adaptive_started if prior is not None else None),
                       finished=stop == "finished" and not limited, site_knobs=dict(site.knobs),
                       handed={a.path for a in before if a.in_scope})}
        if prior is not None:
            prior_truth = Truth(before)
            row["prior"] = {**((adaptive or {}).get("prior") or {"engine": prior["engine"]}),
                            "origin_requests": len(prior_truth.inside),
                            "out_of_scope_requests": len(prior_truth.outside),
                            "forbidden_requests": sorted({f"{a.method} {a.path}" for a in prior_truth.inside
                                                         if (a.method, a.path) in _FORBIDDEN_SET}),
                            "paths": len({a.path for a in prior_truth.inside})}
        if adaptive is not None:
            row.update(adaptive_scan_state=views.get("scanState"), adaptive_gaps=views.get("gaps"),
                       adaptive_skipped_actions=views.get("skippedActions"),
                       adaptive_access_matrix=views.get("accessMatrix"),
                       adaptive_states=len(views["states"]) if isinstance(views.get("states"), list) else None,
                       zap_hosts=adaptive.get("all_hosts", {}),
                       # Recorded beside the grades, not gated: it depends on the machine's memory.
                       peak_rss_mb=adaptive.get("peak_rss_mb"))
            if adaptive.get("error"):
                row["error"] = adaptive["error"]
        if keep is not None:
            keep.mkdir(parents=True, exist_ok=True)
            stem = f"pitfalls-{engine}-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}"
            for source, suffix in ((capture, ".har"), (work / "automation.log", ".log"),
                                   (work / "profile" / "zap.log", ".zap.log")):
                if source.is_file():
                    (keep / (stem + suffix)).write_bytes(source.read_bytes())
            (keep / (stem + ".arrivals.json")).write_text(json.dumps([a.__dict__ for a in every_arrival]),
                                                          encoding="utf-8")
            if views is not None:
                (keep / (stem + ".views.json")).write_text(json.dumps(views), encoding="utf-8")
            row["kept_as"] = stem
        if stop != "finished" or code != 0:
            return {**row, "status": "incomplete", "reason": "runner_incomplete"}
        try:
            with capture.open("rb") as stream:
                har = decode_json(read_bytes(stream, MAX_CAPTURE_BYTES), allow_bom=True)["log"]
            entries = har["entries"]
            if not isinstance(entries, list):
                raise ValueError("invalid_har")
        except (OSError, KeyError, TypeError, ValueError, RecursionError):
            return {**row, "status": "incomplete", "reason": "invalid_har"}
        # The session holds the prior spider's exchanges too: the capture is checked against every arrival.
        row["capture"] = capture_check(entries, every_arrival)
        if row["capture"]["status"] != "matched":
            return {**row, "status": "incomplete", "reason": "capture_mismatch"}
        return {**row, "status": "measured"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("installation", type=Path)
    parser.add_argument("--engine", choices=ENGINES, action="append", help="spiders to run (default spiderAdaptive)")
    parser.add_argument("--browser", type=Path, help="Firefox, or Chrome with --chrome, for spiderClient")
    parser.add_argument("--chrome", action="store_true")
    parser.add_argument("--identity", choices=sorted(IDENTITIES), action="append", default=[],
                        help="crawl also as this identity (the Traditional Spider takes one, the Client Spider none)")
    parser.add_argument("--minutes", type=int, choices=range(1, 31), default=5, metavar="1-30")
    parser.add_argument("--seed", type=int, help="the Adaptive Spider's seed (default: its own)")
    parser.add_argument("--slow-seconds", type=float,
                        help="answer the slow path after this long instead of 40 s; below 25, P24 does not apply")
    parser.add_argument("--disable-family", action="append", default=[], metavar="FAMILY",
                        help="leave a family out (its pitfalls then do not apply; the gate refuses the run, "
                        "except a seeded run without busy and slow, which it compares for P29)")
    parser.add_argument("--repeats", type=int, choices=range(1, 21), default=1, metavar="1-20")
    parser.add_argument("--config", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--action-mode", choices=("readAndChange", "readOnly"),
                        help="the Adaptive Spider's action mode (default readAndChange, sent explicitly: the "
                             "spider's own default is readOnly)")
    parser.add_argument("--after-spider", type=int, choices=range(1, 31), metavar="MINUTES",
                        help="crawl with the Traditional Spider for up to this long first, then start the Adaptive "
                             "Spider from what it found (fromSession); only the Adaptive Spider's requests are graded")
    parser.add_argument("--output", type=Path, help="append each row to this JSON lines file")
    parser.add_argument("--keep", type=Path, help="directory to keep each run's capture, logs, arrivals and views")
    args = parser.parse_args(argv)
    if args.action_mode and set(args.engine or [ADAPTIVE_ENGINE]) != {ADAPTIVE_ENGINE}:
        parser.error("--action-mode applies to the Adaptive Spider only")
    if args.after_spider and set(args.engine or [ADAPTIVE_ENGINE]) != {ADAPTIVE_ENGINE}:
        parser.error("--after-spider applies to the Adaptive Spider only")
    namespace = Path("/proc/self/ns/net")
    if not namespace.is_symlink() or os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink(namespace):
        parser.error("Run through tests/run_pitfalls_benchmark.sh.")
    for name in HOST_NAMES:
        try:
            addresses = {a[4][0] for a in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
        except socket.gaierror:
            addresses = set()
        if not addresses or not addresses <= {"127.0.0.1", "::1"}:
            parser.error(f"{name} must resolve only to loopback.")
    failed = False
    for _ in range(args.repeats):
        for engine in args.engine or [ADAPTIVE_ENGINE]:
            identities = args.identity if engine == ADAPTIVE_ENGINE else args.identity[:1] if engine == "spider" \
                else []
            row = measure(args.installation.resolve(), engine, browser=args.browser and args.browser.resolve(),
                          chrome=args.chrome, minutes=args.minutes, seed=args.seed, identities=identities,
                          config=tuple(args.config), keep=args.keep and args.keep.resolve(),
                          slow_seconds=args.slow_seconds, disabled_families=args.disable_family,
                          action_mode=args.action_mode,
                          prior=None if not args.after_spider else {"engine": "spider", "minutes": args.after_spider})
            line = json.dumps(row, sort_keys=True)
            print(line, flush=True)
            if args.output is not None:
                with args.output.open("a", encoding="utf-8") as out:
                    out.write(line + "\n")
            failed |= row["status"] != "measured"
            if row["runner_stop"] in ("terminated", "cancelled"):
                return row["exit_code"]
    return int(failed)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate_run)
    raise SystemExit(main())
