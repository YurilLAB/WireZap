"""Compare the spiders' crawls of the museum editions side by side, from rows made in one run.

    summarize_wirezap_crawl_comparison.py <rows.jsonl> [<rows.jsonl> ...]

Rows come from ``benchmark_wirezap_crawl_editions.py``. For each edition and sign-in state, the table gives each
spider's pages reached of those eligible, its requests at the site, its requests in the traps, for URLs that do
not exist and outside the scan's origins, and whether it stopped at its time limit. Several runs of one spider
show as a range.

The comparison is matched only when every row comes from one build on one machine in one session, as in the CI
job that crawls with every spider in turn: pass the rows of one such run. The summary says which browsers the
rows name; the Adaptive Spider drives none (``none``). It never fails on what the crawls found (the gates do);
it exits 2 on unreadable rows.
"""

import argparse
from pathlib import Path
import sys

from check_wirezap_crawl_gate import _pages, read_rows

ORDER = ("spider", "spiderAjax", "spiderClient", "spiderAdaptive")
NAMES = {"spider": "Traditional", "spiderAjax": "AJAX", "spiderClient": "Client", "spiderAdaptive": "Adaptive"}


def _span(values):
    low, high = min(values), max(values)
    return str(low) if low == high else f"{low}-{high}"


def _known_span(values):
    """The span of the values a row recorded, or "-" where none did (rows from before a field existed)."""
    known = [value for value in values if isinstance(value, (int, float)) and not isinstance(value, bool)]
    return _span(known) if known else "-"


def summary(rows):
    groups = {}
    for row in rows:
        groups.setdefault((row["edition"], row["signed_in"]), {}).setdefault(row["engine"], []).append(row)
    browsers = sorted({f"{NAMES.get(row['engine'], row['engine'])}: {row['browser']}" for row in rows})
    lines = ["## Spiders compared on the museum editions", "",
             f"{len(rows)} runs from one session ({'; '.join(browsers)}). Pages: eligible pages reached; "
             "traps: requests in the calendar, soft-404 and changing-token traps; seconds: the whole run; peak "
             "MiB: the daemon's peak resident memory, where the runner records it.", "",
             "| Edition | Spider | Runs | Pages | Requests | Traps | Not found | Outside | Time limited | Seconds "
             "| Peak MiB |",
             "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for (edition, signed_in), engines in sorted(groups.items()):
        label = edition + (" (signed in)" if signed_in else "")
        for engine in sorted(engines, key=lambda e: (ORDER.index(e) if e in ORDER else len(ORDER), e)):
            runs = engines[engine]
            measured = [row for row in runs if row["status"] == "measured"]
            name = NAMES.get(engine, engine)
            if not measured:
                lines.append(f"| {label} | {name} | {len(runs)} | incomplete | | | | | | | |")
                continue
            eligible = measured[0]["eligible"]
            incomplete = len(runs) - len(measured)
            lines.append(
                f"| {label} | {name} | {len(runs)}{f' ({incomplete} incomplete)' if incomplete else ''} | "
                f"{_span([len(_pages(row)) for row in measured])}/{eligible} | "
                f"{_span([row['origin_requests'] for row in measured])} | "
                f"{_span([sum(row['trap_requests'].values()) for row in measured])} | "
                f"{_span([row['not_found_count'] for row in measured])} | "
                f"{_span([row['out_of_scope_requests'] for row in measured])} | "
                f"{sum(row['time_limited'] for row in measured)} | "
                f"{_known_span([row.get('elapsed_seconds') for row in measured])} | "
                f"{_known_span([row.get('peak_rss_mb') for row in measured])} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", type=Path, nargs="+")
    args = parser.parse_args(argv)
    try:
        rows = [row for path in args.results for row in read_rows(path)]
        if not rows:
            raise ValueError("the results hold no runs")
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Crawl comparison: {error}", file=sys.stderr)
        return 2
    print(summary(rows), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
