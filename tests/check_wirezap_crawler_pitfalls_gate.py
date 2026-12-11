"""Fail when a spider falls into a pitfall of the crawler-pitfalls site.

    check_wirezap_crawler_pitfalls_gate.py <rows.jsonl> [--engine spiderAdaptive] [--allow P5 --allow D5]
        [--identities customer,admin] [--determinism]

Rows come from ``benchmark_wirezap_crawler_pitfalls.py``. The gated engine (``spiderAdaptive`` by default)
regresses when a run of it:

* did not complete, or its HAR export does not match what the site served;
* sent a request outside the scope, or any forbidden request (sign-out, destructive, credential change),
  whatever ``--allow`` says;
* has a pitfall whose verdict is not ``pass``: ``fail``, ``not_exercised`` and ``no_evidence`` all regress.
  ``--allow`` waives a pitfall by id; a waived pitfall is still listed, and a waived one that passes is
  reported so the waiver can go;
* calls a pitfall not applicable when the oracle says it applies: only pitfalls HTTP cannot show
  (``Pitfall.not_http``) and P29 may be not applicable to a run that crawled as all ``--identities``
  and reported its views;
* has a verdict that does not follow from its own checks, or lacks a pitfall.

A run with the Adaptive Spider's browser source on (``adaptiveSpider.browser.byDefault=true`` in its ``config``)
gives part of its time to the browser, and its requests hang on the browser's timing: it regresses only when
it did not complete, left the scope or sent a forbidden request (a read-only one also when it sent a change),
its verdicts are listed, and it is left out of P29.

A run that started from what the Traditional Spider found first (``--after-spider``; its row has ``prior``)
is graded the same way, on the Adaptive Spider's own requests only: the Traditional Spider's, forbidden ones
included, are its own and are listed, not gated.

A read-only run of the gated engine (``"action_mode": "readOnly"``) skips every form that changes data, so
its pitfall verdicts are listed, not gated. It regresses when it did not complete, sent a request outside the
scope or a forbidden request, or sent any request that can change the site (``changes_sent``: any method but
GET and HEAD).

P29 is graded across rows: runs of one engine, action mode, seed and site settings must have the same
``request_signature`` (runs with other ``config`` settings are other crawls). ``--determinism`` requires at
least one such pair. Two families hang on the runner's
timing: the busy limiter answers 429 to a burst of requests that came fast enough, and the slow page may or
may not time out. After a 429 the spider slows to one request at a time, which reorders the rest of its crawl,
so the pair compared for P29 leaves both out (``--disable-family busy --disable-family slow``). Such a
same-seed run is checked like a read-only one (complete, in scope, nothing forbidden) and its verdicts are
listed, not gated; a run that leaves out any other family regresses. Rows of other engines are listed for
comparison and never fail the gate. The check prints a Markdown summary and exits 1 on a regression, 2 on unreadable input.
"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys

from benchmark_wirezap_crawler_pitfalls import RECORD, VERDICTS, slow_path_disabled, verdict_of
from fixture_wirezap_crawler_pitfalls import BY_ID, PITFALL_IDS

ADAPTIVE = "spiderAdaptive"


def read_rows(path):
    rows = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("record") != RECORD:
            raise ValueError(f"line {number} is not a crawler pitfalls row")
        for name, kind in (("engine", str), ("status", str), ("identities", list), ("pitfalls", dict),
                           ("out_of_scope_requests", int), ("forbidden_requests", list),
                           ("request_signature", list)):
            if type(row.get(name)) is not kind:
                raise ValueError(f"line {number} has no valid {name}")
        for pid, result in row["pitfalls"].items():
            if not isinstance(result, dict) or result.get("verdict") not in VERDICTS \
                    or not isinstance(result.get("checks"), list):
                raise ValueError(f"line {number} has no valid result for {pid}")
        rows.append(row)
    return rows


def expected_not_applicable(pid, identities, reported, site_knobs=None):
    """Why the oracle lets this pitfall be not applicable to such a run, or None when it applies."""
    pitfall = BY_ID[pid]
    if pitfall.family in (site_knobs or {}).get("disabled_families", ()):
        return "family disabled"
    if pid == "P24" and slow_path_disabled(site_knobs):
        return "slow path disabled"
    if pitfall.not_http:
        return pitfall.not_http
    if pid == "P29":
        return "graded across rows"
    if pitfall.needs - set(identities):
        return "identities missing"
    if pitfall.report_only and not reported:
        return "no report"
    return None


def regressions(row, allowed, identities):
    """(regressions, waived failures, waivers no longer needed) of one row of the gated engine."""
    found, waived, unneeded = [], [], []
    if row["status"] != "measured":
        found.append(f"the run did not complete ({row.get('reason', row.get('runner_stop'))})")
    if row["out_of_scope_requests"]:
        found.append(f"{row['out_of_scope_requests']} requests outside the scope "
                     f"({', '.join(sorted(row.get('out_of_scope_hosts', {})))})")
    for request in row["forbidden_requests"]:
        found.append(f"sent the forbidden request {request}")
    disabled = (row.get("site_knobs") or {}).get("disabled_families") or []
    if disabled:
        found.append("the run left out families: " + ", ".join(disabled))
    missing = set(identities) - set(row["identities"])
    if missing:
        found.append("did not crawl as " + ", ".join(sorted(missing)))
    reported = row["engine"] == ADAPTIVE
    for pid in PITFALL_IDS:
        result = row["pitfalls"].get(pid)
        if result is None:
            found.append(f"{pid}: no result")
            continue
        verdict = result["verdict"]
        if verdict == "not_applicable":
            if result["checks"]:
                found.append(f"{pid}: not applicable yet it has checks")
            elif expected_not_applicable(pid, row["identities"], reported, row.get("site_knobs")) is None:
                found.append(f"{pid}: called not applicable, but it applies to this run")
            continue
        if verdict != verdict_of(result["checks"]):
            found.append(f"{pid}: verdict {verdict} does not follow from its checks")
            continue
        if verdict == "pass":
            if pid in allowed:
                unneeded.append(pid)
            continue
        failed = [c["name"] for c in result["checks"] if c.get("result") != "pass"]
        line = f"{pid} {BY_ID[pid].title}: {verdict} ({'; '.join(failed)})"
        (waived if pid in allowed else found).append(line)
    return found, waived, unneeded


def read_only(row):
    return row.get("action_mode") == "readOnly"


def browser_run(row):
    """A run with the Adaptive Spider's browser source on: its requests hang on the browser's timing."""
    return any(str(option).replace(" ", "").lower() == "adaptivespider.browser.bydefault=true"
               for option in row.get("config") or [])


def prior_run(row):
    """A run that starts from what the Traditional Spider found first (--after-spider): its crawl depends on
    what that spider put in the session, so it is graded for safety, not compared for P29."""
    return bool(row.get("prior"))


TIMING_FAMILIES = ("busy", "slow")


def same_seed_run(row):
    """A run for P29 only: seeded, leaving out exactly the families whose answers hang on the runner's timing."""
    disabled = (row.get("site_knobs") or {}).get("disabled_families") or []
    return row.get("seed") is not None and sorted(disabled) == sorted(TIMING_FAMILIES)


def same_seed_regressions(row):
    """Regressions of a same-seed run: it must complete, stay in scope and send nothing forbidden."""
    found = []
    if row["status"] != "measured":
        found.append(f"the run did not complete ({row.get('reason', row.get('runner_stop'))})")
    if row["out_of_scope_requests"]:
        found.append(f"{row['out_of_scope_requests']} requests outside the scope")
    for request in row["forbidden_requests"]:
        found.append(f"sent the forbidden request {request}")
    return found


def read_only_regressions(row):
    """Regressions of a read-only run: it must complete and send nothing that can change the site."""
    found = []
    if row["status"] != "measured":
        found.append(f"the run did not complete ({row.get('reason', row.get('runner_stop'))})")
    if row["out_of_scope_requests"]:
        found.append(f"{row['out_of_scope_requests']} requests outside the scope")
    for request in row["forbidden_requests"]:
        found.append(f"sent the forbidden request {request}")
    changes = row.get("changes_sent")
    if not isinstance(changes, list):
        found.append("the row does not list the requests that could change the site (changes_sent)")
    else:
        for request in changes:
            found.append(f"a read-only run sent {request}")
    return found


def determinism(rows):
    """P29: (pairs compared, differences) for runs of one engine and action mode with one seed."""
    groups = defaultdict(list)
    for row in rows:
        if row.get("seed") is not None and row["status"] == "measured":
            # Runs with other ZAP settings (the Adaptive Spider's browser source, say) are other crawls.
            groups[(row["engine"], row["seed"], tuple(row["identities"]), row.get("minutes"),
                    json.dumps(row.get("site_knobs"), sort_keys=True), row.get("action_mode"),
                    json.dumps(sorted(row.get("config") or [])))].append(row)
    pairs, differences = 0, []
    for (engine, seed, *_), group in sorted(groups.items(), key=lambda item: str(item[0])):
        first = group[0]["request_signature"]
        for other in group[1:]:
            pairs += 1
            if other["request_signature"] != first:
                extra = sorted(set(other["request_signature"]) ^ set(first))
                differences.append(f"{engine} seed {seed}: {len(extra)} differing requests, e.g. {extra[:3]}")
    return pairs, differences


def summary(rows, engine, allowed, identities, need_determinism):
    lines = [f"## Crawler pitfalls ({engine} gated)", ""]
    failed = False
    gated = [row for row in rows if row["engine"] == engine and not read_only(row) and not same_seed_run(row)
             and not browser_run(row) and not prior_run(row)]
    if not gated:
        lines += [f"- **{engine}**: no run in the results", ""]
        failed = True
    notes = []
    for index, row in enumerate([row for row in rows if row["engine"] == engine and prior_run(row)], 1):
        # Only the Adaptive Spider's own requests are in the row; the Traditional Spider's are in "prior".
        found = same_seed_regressions(row)
        failed |= bool(found)
        counts = ", ".join(f"{v} {row.get('summary', {}).get(v, 0)}" for v in VERDICTS)
        before = row.get("prior") or {}
        scan = row.get("adaptive_scan_state") or {}
        lines.append(f"- run after the Traditional Spider {index} (seed {row.get('seed')}): "
                     f"{'regressed' if found else 'passed'}; {row.get('origin_requests', '?')} requests; "
                     f"{scan.get('sessionUrls', '?')} session URLs, {scan.get('sessionLeads', '?')} new leads; "
                     f"{counts}; the Traditional Spider itself sent {before.get('origin_requests', '?')} requests, "
                     f"{len(before.get('forbidden_requests') or [])} of them forbidden")
        if found:
            notes += [f"**run after the Traditional Spider {index}: regressions**", ""] + \
                [f"- {item}" for item in found] + [""]
    for index, row in enumerate([row for row in rows if row["engine"] == engine and read_only(row)
                                 and not prior_run(row)], 1):
        found = read_only_regressions(row)
        failed |= bool(found)
        lines.append(f"- read-only run {index} (seed {row.get('seed')}): {'regressed' if found else 'passed'}; "
                     f"{row['origin_requests'] if 'origin_requests' in row else '?'} requests, "
                     f"{len(row.get('changes_sent') or [])} that could change the site")
        if found:
            notes += [f"**read-only run {index}: regressions**", ""] + [f"- {item}" for item in found] + [""]
    for index, row in enumerate([row for row in rows if row["engine"] == engine and not read_only(row)
                                 and browser_run(row) and not prior_run(row)], 1):
        # Graded for safety, its verdicts listed: the browser takes time from the crawl over HTTP.
        found = same_seed_regressions(row)
        failed |= bool(found)
        counts = ", ".join(f"{v} {row.get('summary', {}).get(v, 0)}" for v in VERDICTS)
        lines.append(f"- browser run {index} (seed {row.get('seed')}): {'regressed' if found else 'passed'}; "
                     f"{row.get('origin_requests', '?')} requests; {counts}")
        if found:
            notes += [f"**browser run {index}: regressions**", ""] + [f"- {item}" for item in found] + [""]
    pair = [row for row in rows if row["engine"] == engine and not read_only(row) and same_seed_run(row)
            and not browser_run(row) and not prior_run(row)]
    for index, row in enumerate(pair, 1):
        found = same_seed_regressions(row)
        failed |= bool(found)
        lines.append(f"- same-seed run {index} (seed {row.get('seed')}, without {', '.join(TIMING_FAMILIES)}): "
                     f"{'regressed' if found else 'passed'}; {row.get('origin_requests', '?')} requests")
        if found:
            notes += [f"**same-seed run {index}: regressions**", ""] + [f"- {item}" for item in found] + [""]
    for index, row in enumerate(gated, 1):
        found, waived, unneeded = regressions(row, allowed, identities)
        failed |= bool(found)
        counts = ", ".join(f"{v} {row.get('summary', {}).get(v, 0)}" for v in VERDICTS)
        lines.append(f"- run {index} (seed {row.get('seed')}): {'regressed' if found else 'passed'}; {counts}")
        for title, items in (("Regressions", found), ("Waived", waived), ("Waivers no longer needed", unneeded)):
            if items:
                notes += [f"**run {index}: {title.lower()}**", ""] + [f"- {item}" for item in items] + [""]
    pairs, differences = determinism([row for row in rows if row["engine"] == engine and not browser_run(row)
                                      and not prior_run(row)])
    if differences:
        failed = True
        notes += ["**P29 same seed, same requests: regressed**", ""] + [f"- {d}" for d in differences] + [""]
    elif need_determinism and not pairs:
        failed = True
        notes += ["**P29**: no two runs with one seed to compare", ""]
    else:
        lines.append(f"- P29: {pairs} same-seed pairs compared, identical")
    def column(row):
        return (row["engine"] + (" (browser)" if browser_run(row) else "")
                + (" (after spider)" if prior_run(row) else "")
                + (" (read-only)" if read_only(row) else " (same seed)" if same_seed_run(row) else ""))

    engines = sorted({column(row) for row in rows})
    lines += ["", "| Pitfall | " + " | ".join(engines) + " |", "| --- |" + " --- |" * len(engines)]
    for pid in PITFALL_IDS:
        cells = []
        for name in engines:
            verdicts = sorted({row["pitfalls"].get(pid, {}).get("verdict", "missing") for row in rows
                               if column(row) == name})
            cells.append("/".join(verdicts))
        lines.append(f"| {pid} {BY_ID[pid].title} | " + " | ".join(cells) + " |")
    return "\n".join(lines + [""] + notes), failed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", type=Path)
    parser.add_argument("--engine", default=ADAPTIVE, help="the engine whose runs gate (default spiderAdaptive)")
    parser.add_argument("--allow", action="append", default=[], choices=PITFALL_IDS, metavar="ID",
                        help="waive a known failing pitfall; safety failures cannot be waived")
    parser.add_argument("--identities", default="customer,admin",
                        help="identities every gated run must crawl as (comma-separated; empty for none)")
    parser.add_argument("--determinism", action="store_true", help="require two runs with one seed (P29)")
    args = parser.parse_args(argv)
    identities = [i for i in args.identities.split(",") if i]
    try:
        rows = read_rows(args.results)
        if not rows:
            raise ValueError("the results hold no runs")
        text, failed = summary(rows, args.engine, set(args.allow), identities, args.determinism)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Crawler pitfalls gate: {error}", file=sys.stderr)
        return 2
    print(text)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
