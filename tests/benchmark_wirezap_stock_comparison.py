"""Compare stock ZAP and WireZap on the seeded detection corpus, with the same plan, rules and browser.

``measure`` scans each corpus edition with both installations, alternating which goes first, and appends one
row per scan to a JSON lines file. ``summarize`` prints a Markdown comparison of those rows: precision and
recall by category, the cases only one product found in every run, the false positives only one reported,
and run time and requests. Both use ``benchmark_wirezap_detection_corpus``, so the products get the same
crawl, the same active rules at the same strength and the same report. A rule an installation lacks shows
as a warning in its plan and as misses in its results. Run ``measure`` in a loopback-only namespace::

    unshare --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \\
        python3 tests/benchmark_wirezap_stock_comparison.py measure <stock> <wirezap> <firefox> <rows.jsonl>
"""

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import sys

from benchmark_wirezap_detection_corpus import CATEGORIES, measure as measure_corpus
from fixture_wirezap_detection_corpus import EDITIONS

PRODUCTS = ("stock", "wirezap")


def add_ons(installation):
    """The add-on files an installation ships, by add-on name."""
    found = {}
    for path in sorted((installation / "plugin").glob("*.zap")):
        name = path.stem.split("-")[0]
        found[name] = path.name
    return found


def order(repeat):
    """Which product scans first in a repeat: stock first, then WireZap first, and so on."""
    return PRODUCTS if repeat % 2 == 0 else PRODUCTS[::-1]


def measure(installations, browser, editions, repeats, output, keep=None):
    failed = False
    for repeat in range(repeats):
        for edition in editions:
            for product in order(repeat):
                row = measure_corpus(installations[product], browser, edition,
                                     keep=keep / product if keep else None)
                row.update(product=product, repeat=repeat, installation=installations[product].name,
                           add_ons=add_ons(installations[product]))
                line = json.dumps(row, sort_keys=True)
                print(line, flush=True)
                with output.open("a", encoding="utf-8") as stream:
                    stream.write(line + "\n")
                failed |= row.get("status") != "measured"
    return int(failed)


def _rows(path):
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        row = json.loads(line)
        if row.get("record") != "detection_corpus" or row.get("product") not in PRODUCTS:
            raise ValueError(f"line {number} is not a comparison row")
        rows.append(row)
    return rows


def _mean(values):
    values = [value for value in values if value is not None]
    return round(sum(values) / len(values), 3) if values else None


def compare(rows):
    """The comparison of measured rows, by edition."""
    by_edition = defaultdict(lambda: defaultdict(list))
    for row in rows:
        if row.get("status") == "measured":
            by_edition[row["edition"]][row["product"]].append(row)
    result = {}
    for edition, products in sorted(by_edition.items()):
        if set(products) != set(PRODUCTS):
            result[edition] = {"error": "both products need a measured run"}
            continue
        stable = {product: set.intersection(*(set(row["detected"]) for row in runs))
                  for product, runs in products.items()}
        reported = {product: set.union(*(set(row["false_positives"]) for row in runs))
                    for product, runs in products.items()}
        categories = {}
        for category in CATEGORIES:
            per_product = {}
            for product, runs in products.items():
                metrics = [row["categories"][category] for row in runs if category in row["categories"]]
                if metrics:
                    per_product[product] = {
                        "seeded": metrics[0]["seeded"],
                        "true_positives": _mean(m["true_positives"] for m in metrics),
                        "false_positives": _mean(m["false_positives"] for m in metrics),
                        "precision": _mean(m["precision"] for m in metrics),
                        "recall": _mean(m["recall"] for m in metrics)}
            if per_product:
                categories[category] = per_product
        add_on_sets = {product: runs[0].get("add_ons", {}) for product, runs in products.items()}
        result[edition] = {
            "runs": {product: len(runs) for product, runs in products.items()},
            "categories": categories,
            "only_found_by": {product: sorted(stable[product] - stable[other])
                              for product, other in zip(PRODUCTS, PRODUCTS[::-1])},
            "only_reported_by": {product: sorted(reported[product] - reported[other])
                                 for product, other in zip(PRODUCTS, PRODUCTS[::-1])},
            "seconds": {product: _mean(row["elapsed_seconds"] for row in runs) for product, runs in products.items()},
            "requests": {product: _mean(row["origin_requests"] for row in runs) for product, runs in products.items()},
            "different_add_ons": {name: {product: add_on_sets[product].get(name) for product in PRODUCTS}
                                  for name in sorted(set(add_on_sets["stock"]) | set(add_on_sets["wirezap"]))
                                  if add_on_sets["stock"].get(name) != add_on_sets["wirezap"].get(name)},
        }
    return result


def markdown(result):
    lines = ["# Stock ZAP and WireZap on the detection corpus", ""]
    for edition, data in result.items():
        lines += [f"## {edition.title()} edition", ""]
        if "error" in data:
            lines += [data["error"], ""]
            continue
        lines += ["| Category | Seeded | Stock found, false | WireZap found, false | Stock precision, recall | "
                  "WireZap precision, recall |", "| --- | ---: | --- | --- | --- | --- |"]
        for category, products in data["categories"].items():
            cells = []
            for product in PRODUCTS:
                m = products.get(product)
                cells.append(f"{m['true_positives']}, {m['false_positives']}" if m else "")
            for product in PRODUCTS:
                m = products.get(product)
                cells.append(f"{m['precision']}, {m['recall']}" if m else "")
            seeded = next(iter(products.values()))["seeded"]
            lines.append(f"| {category} | {seeded} | " + " | ".join(cells) + " |")
        lines.append("")
        for title, key in (("Found in every run by only", "only_found_by"),
                           ("False positives reported by only", "only_reported_by")):
            for product in PRODUCTS:
                items = data[key][product]
                lines.append(f"- {title} {product}: " + (", ".join(f"`{item}`" for item in items) if items else "none"))
        lines += ["", f"Runs: {data['runs']['stock']} stock, {data['runs']['wirezap']} WireZap. Mean seconds: "
                      f"{data['seconds']['stock']} stock, {data['seconds']['wirezap']} WireZap. Mean requests at the "
                      f"site: {data['requests']['stock']} stock, {data['requests']['wirezap']} WireZap.", ""]
        if data["different_add_ons"]:
            lines.append("Add-ons that differ: " + "; ".join(
                f"{name} {versions['stock'] or 'absent'} and {versions['wirezap'] or 'absent'}"
                for name, versions in data["different_add_ons"].items()) + ".")
            lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("measure")
    run.add_argument("stock", type=Path)
    run.add_argument("wirezap", type=Path)
    run.add_argument("browser", type=Path, help="installed Firefox executable")
    run.add_argument("output", type=Path, help="JSON lines file to append rows to")
    run.add_argument("--edition", choices=EDITIONS, action="append")
    run.add_argument("--repeats", type=int, default=2)
    run.add_argument("--keep", type=Path, help="directory to keep each report and log in")
    summary = commands.add_parser("summarize")
    summary.add_argument("rows", type=Path)
    args = parser.parse_args()
    if args.command == "summarize":
        try:
            print(markdown(compare(_rows(args.rows))))
        except (OSError, ValueError, KeyError) as error:
            print(f"Comparison: {error}", file=sys.stderr)
            return 2
        return 0
    if not 1 <= args.repeats <= 10:
        parser.error("repeats must be 1 to 10")
    if os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink("/proc/self/ns/net"):
        parser.error("Run through tests/with_loopback_only.py.")
    installations = {"stock": args.stock.resolve(), "wirezap": args.wirezap.resolve()}
    for product, path in installations.items():
        if not (path / "zap.sh").is_file():
            parser.error(f"{product}: {path} has no zap.sh")
    return measure(installations, args.browser.resolve(), args.edition or ["server"], args.repeats, args.output,
                   args.keep)


if __name__ == "__main__":
    sys.exit(main())
