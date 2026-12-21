"""Check, summarize and chart recorded application benchmark runs of WireZap and ZAP.

    summarize_wirezap_appbench.py <rows.jsonl> [--rounds 2] [--charts DIR] [--markdown FILE] [--json FILE]
    summarize_wirezap_appbench.py <rows.jsonl> --assess [--charts DIR] [--markdown FILE] [--json FILE]

The rows are those ``benchmark_wirezap_appbench.py --output`` writes, labelled ``wirezap`` and ``stock``. Before
anything is summarized every row is checked against the site the seed makes: a run recorded twice, a product or
engine with more or fewer rounds than ``--rounds``, a run that did not complete, runs made on different sites or
with mixed versions of one product, and a row whose counts do not add up to the site's cases are all refused, so
a published comparison cannot include an incomplete or duplicated measurement.

``--assess`` summarizes whole assessments (``--mode assess``) of two builds of WireZap instead, labelled
``java-reader`` (the last build with the Java reader of scripts) and ``rust-reader``: the median of each phase's
time, of the peak memory of the JVM, of the Rust programs and of both at once, of the processor time, and the
findings, which must be the same for a comparison to stand. Both builds need the same number of rounds, on the
same site, in the same way (desktop or daemon, spider).
"""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import statistics
import sys

from benchmark_wirezap_zap_comparison import NAMES, PRODUCTS, figure
from fixture_wirezap_appbench import MECHANISM_NOTES, catalog, crawlable
from fixture_wirezap_appbench_cases import CATEGORIES, CATEGORY_TITLES, CLASSES, rule_id, uncovered

RECORD = "appbench"
ENGINE_NAMES = {"spider": "HTTP spider", "client": "Client spider", "ajax": "AJAX spider",
                "adaptive": "Adaptive spider, read-only", "adaptive-changes": "Adaptive spider, sending changes",
                "adaptive-browser": "Adaptive spider, sending changes"}
FALSE_KINDS = ("twin", "decoy", "parameter", "elsewhere")
FALSE_LABELS = {"twin": "on a fixed twin", "decoy": "on a decoy", "parameter": "on another parameter of a bug's page",
                "elsewhere": "on a page with no bug"}


def read_rows(path):
    rows = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.startswith("{"):
            # The loopback wrapper prints a line of its own first.
            continue
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("record") != RECORD:
            raise ValueError(f"line {number} is not an application benchmark row")
        rows.append(row)
    return rows


def key(row):
    if row.get("mode") == "detect":
        return "detect" + (" browser" if row.get("browser") else "")
    return f"crawl {row.get('engine')}" + (f" {row['browser']}" if row.get("browser") else "") + (
        "" if row.get("signed_in", True) else " anonymous")


def installed(row):
    """The scored rules a detection run had: the active ones it enabled and the passive ones installed."""
    return frozenset(row["rules_enabled"]) | frozenset(row["passive_rules"])


def class_rules(cls, row):
    return frozenset(rule_id(rule) for rule in CLASSES[cls][1]) & installed(row)


def _check_detect(row, name, cases):
    seeded = {case.id for case in cases if case.vulnerable}
    detected, missed = set(row["detected"]), set(row["missed"])
    if detected & missed:
        raise ValueError(f"{name}: {len(detected & missed)} bugs are both detected and missed")
    if detected | missed != seeded:
        unknown, absent = (detected | missed) - seeded, seeded - (detected | missed)
        raise ValueError(f"{name}: the detected and missed bugs are not the site's bugs "
                         f"({len(unknown)} unknown, {len(absent)} missing)")
    totals = row["totals"]
    if (totals["seeded"], totals["detected"], totals["false_positives"]) != (
            len(seeded), len(detected), len(row["false_positives"])):
        raise ValueError(f"{name}: the totals do not match the detected bugs and false positives listed")
    for part in ("categories", "classes"):
        groups = row[part].values()
        if (sum(g["seeded"] for g in groups), sum(g["detected"] for g in groups),
                sum(g["false_positives"] for g in groups)) != (totals["seeded"], totals["detected"],
                                                               totals["false_positives"]):
            raise ValueError(f"{name}: the {part} do not add up to the totals")
    if set(row["classes"]) != {case.cls for case in cases}:
        raise ValueError(f"{name}: the classes are not the site's")


def _check_crawl(row, name, cases):
    entries = {case.id for case in crawlable(cases)}
    coverage = row["coverage"]
    missed = set(coverage["missed"])
    if not missed <= entries or len(missed) != len(coverage["missed"]):
        raise ValueError(f"{name}: the missed entries are not the site's or are listed twice")
    mechanisms = coverage["by_mechanism"].values()
    if (coverage["entries"], coverage["reached"]) != (len(entries), len(entries) - len(missed)) or (
            sum(m["entries"] for m in mechanisms), sum(m["reached"] for m in mechanisms)) != (
            coverage["entries"], coverage["reached"]):
        raise ValueError(f"{name}: the reached entries do not add up")


def validate(rows, rounds):
    """Refuse rows that would make a summary wrong; returns {product: {key: [rows]}} and the site's cases."""
    if not rows:
        raise ValueError("no rows")
    runs, seen = defaultdict(lambda: defaultdict(list)), set()
    for row in rows:
        label = row.get("label")
        if label not in PRODUCTS:
            raise ValueError(f"a row is labelled {label!r}; expected one of {', '.join(PRODUCTS)}")
        name = f"{label} {key(row)}"
        if not row.get("run_id") or not row.get("started"):
            raise ValueError(f"{name}: a row has no run identity; record it again with the current runner")
        if row["run_id"] in seen:
            raise ValueError(f"{name}: run {row['run_id']} is recorded twice")
        seen.add(row["run_id"])
        if row.get("status") != "measured":
            raise ValueError(f"{name}: the run started {row['started']} did not complete")
        runs[label][key(row)].append(row)
    sites = {(row["seed"], row["copies"]) for row in rows}
    if len(sites) != 1:
        raise ValueError(f"the runs were made on different sites: {sorted(sites, key=str)}")
    (seed, copies), = sites
    cases = catalog(seed, copies).cases
    versions = {}
    for product in PRODUCTS:
        if "detect" not in runs[product]:
            raise ValueError(f"{product}: no detection run")
        found = {row.get("version") for group in runs[product].values() for row in group}
        if len(found) != 1:
            raise ValueError(f"{product}: the runs were made with different versions: {sorted(found, key=str)}")
        versions[product] = found.pop()
        if len({installed(row) for row in runs[product]["detect"]}) != 1:
            raise ValueError(f"{product}: the detection rounds ran different rules")
        for run_key, group in runs[product].items():
            if len(group) != rounds:
                raise ValueError(f"{product} {run_key}: {len(group)} rounds recorded, expected {rounds}")
            for index, row in enumerate(group, 1):
                check = _check_detect if row["mode"] == "detect" else _check_crawl
                check(row, f"{product} {run_key} round {index}", cases)
    if versions["wirezap"] == versions["stock"]:
        raise ValueError(f"both products report version {versions['wirezap']}")
    return runs, cases


def _mean(values):
    return statistics.mean(values) if values else 0


def summarize(rows, rounds=2):
    runs, cases = validate(rows, rounds)
    kinds = Counter(case.kind for case in cases)
    seed_row = next(iter(rows))
    result = {"seed": seed_row["seed"], "copies": seed_row["copies"], "rounds": rounds,
              "site": {"cases": len(cases), "bugs": kinds["vulnerable"], "twins": kinds["twin"],
                       "decoys": kinds["decoy"], "entries": len(crawlable(cases)),
                       "covered_bugs": sum(case.vulnerable and not uncovered(case.cls) for case in cases)},
              "detect": {}, "crawl": {}, "variants": {}}
    for case in cases:
        if case.vulnerable:
            entry = result["variants"].setdefault(f"{case.cls} {case.variant}", {
                "class": case.cls, "variant": case.variant, "bugs": 0, "covered": not uncovered(case.cls),
                **{product: [0] * rounds for product in PRODUCTS}})
            entry["bugs"] += 1
            for product in PRODUCTS:
                for index, row in enumerate(runs[product]["detect"]):
                    entry[product][index] += case.id in row["detected"]
    first = {product: runs[product]["detect"][0] for product in PRODUCTS}
    shared = sorted(cls for cls in CLASSES if class_rules(cls, first["stock"])
                    and class_rules(cls, first["stock"]) == class_rules(cls, first["wirezap"]))
    result["like_for_like"] = {"classes": shared, "bugs": sum(first["stock"]["classes"][c]["seeded"] for c in shared)}
    scored = {rule_id(rule) for _, rules, _ in CLASSES.values() for rule in rules}
    result["rules_only"] = {product: sorted((installed(first[product]) - installed(first[other])) & scored)
                            for product, other in (("stock", "wirezap"), ("wirezap", "stock"))}
    for product in PRODUCTS:
        group = runs[product]["detect"]
        result["like_for_like"][product] = {
            field: [sum(row["classes"][c][field] for c in shared) for row in group]
            for field in ("detected", "false_positives")}
        false_kinds = {kind: [row["totals"]["false_by_kind"].get(kind, 0) for row in group] for kind in FALSE_KINDS}
        result["detect"][product] = {
            "version": group[0]["version"],
            "detected": [row["totals"]["detected"] for row in group],
            "covered_detected": [row["covered_totals"]["detected"] for row in group],
            "false_positives": [row["totals"]["false_positives"] for row in group],
            "false_by_kind": false_kinds,
            "precision": [row["totals"]["precision"] for row in group],
            "recall": [row["totals"]["recall"] for row in group],
            "covered_recall": [row["covered_totals"]["recall"] for row in group],
            "scan_seconds": [row["scan_seconds"] for row in group],
            "scan_requests": [row["scan_requests"] for row in group],
            "categories": {category: {"seeded": group[0]["categories"][category]["seeded"],
                                      "detected": [row["categories"][category]["detected"] for row in group],
                                      "false_positives": [row["categories"][category]["false_positives"]
                                                          for row in group]} for category in CATEGORIES},
            "classes": {cls: {"seeded": group[0]["classes"][cls]["seeded"],
                              "detected": [row["classes"][cls]["detected"] for row in group],
                              "false_positives": [row["classes"][cls]["false_positives"] for row in group]}
                        for cls in sorted(group[0]["classes"])},
            "always_detected": sorted(set.intersection(*(set(row["detected"]) for row in group))),
            "false_positive_labels": sorted(set().union(*(row["false_positives"] for row in group))),
        }
        for run_key, crawls in sorted(runs[product].items()):
            if run_key.startswith("detect"):
                continue
            one = crawls[0]
            result["crawl"].setdefault(product, {})[run_key] = {
                "engine": one["engine"], "browser": one.get("browser"), "minutes": one.get("minutes"),
                "entries": one["coverage"]["entries"],
                "reached": [row["coverage"]["reached"] for row in crawls],
                "origin_requests": [row.get("origin_requests") for row in crawls],
                "by_mechanism": {m: {"entries": v["entries"],
                                     "reached": [row["coverage"]["by_mechanism"][m]["reached"] for row in crawls]}
                                 for m, v in one["coverage"]["by_mechanism"].items()},
                "always_missed": sorted(set.intersection(*(set(row["coverage"]["missed"]) for row in crawls))),
            }
    return result


def _span(values, form="{:,}"):
    low, high = min(values), max(values)
    return form.format(low) if low == high else f"{form.format(low)} to {form.format(high)}"


def _rate(values):
    return _span([v for v in values if v is not None], "{:.3f}")


def _engine_label(entry):
    name = ENGINE_NAMES[entry["engine"]]
    return name + (f", {entry['browser'].capitalize()}" if entry.get("browser") else "")


def _crawls(summary, product):
    """A product's crawl results, simplest spider first."""
    return sorted(summary["crawl"].get(product, {}).values(), key=lambda entry: list(ENGINE_NAMES).index(entry["engine"]))


def _best_crawl(summary, product):
    crawls = summary["crawl"].get(product, {})
    return max(crawls.values(), key=lambda entry: _mean(entry["reached"]), default=None)


def _order(variant):
    """Variants in the order of the catalogue's classes."""
    cls = variant["class"]
    return CATEGORIES.index(CLASSES[cls][0]), list(CLASSES).index(cls), variant["variant"]


def markdown(summary):
    site, detect = summary["site"], summary["detect"]
    stock, ours = detect["stock"], detect["wirezap"]
    lines = [f"| Measure | ZAP {stock['version']} | WireZap |", "| --- | ---: | ---: |"]

    def row(label, field, form="{:,}", rate=False):
        values = [(_rate if rate else lambda v: _span(v, form))(detect[p][field]) for p in ("stock", "wirezap")]
        lines.append(f"| {label} | {values[0]} | {values[1]} |")
    row(f"Bugs found, of {site['bugs']}", "detected")
    row(f"Bugs found in the classes a rule covers, of {site['covered_bugs']}", "covered_detected")
    row("Recall, every class", "recall", rate=True)
    row("Recall, the classes a rule covers", "covered_recall", rate=True)
    row("False positives (distinct class, page and parameter)", "false_positives")
    for kind in FALSE_KINDS:
        values = [_span(detect[p]["false_by_kind"][kind]) for p in ("stock", "wirezap")]
        lines.append(f"| &nbsp;&nbsp;{FALSE_LABELS[kind]} | {values[0]} | {values[1]} |")
    row("Precision", "precision", rate=True)
    only = summary["rules_only"]
    lines.append(f"| Scored rules only this product has | {', '.join(map(str, only['stock'])) or 'none'} | "
                 f"{', '.join(map(str, only['wirezap'])) or 'none'} |")
    same = summary["like_for_like"]
    lines.append(f"| Bugs found in the {len(same['classes'])} classes where both ran the same rules, of {same['bugs']} | "
                 f"{_span(same['stock']['detected'])} | {_span(same['wirezap']['detected'])} |")
    lines.append(f"| False positives in those classes | {_span(same['stock']['false_positives'])} | "
                 f"{_span(same['wirezap']['false_positives'])} |")
    row("Scan time, seconds", "scan_seconds", "{:,.0f}")
    row("Scan requests", "scan_requests")
    best = {p: _best_crawl(summary, p) for p in ("stock", "wirezap")}
    if all(best.values()):
        lines.append(f"| Entries reached by the best spider in {best['wirezap']['minutes']} minutes, of "
                     f"{site['entries']} | {_span(best['stock']['reached'])} ({_engine_label(best['stock'])}) | "
                     f"{_span(best['wirezap']['reached'])} ({_engine_label(best['wirezap'])}) |")
    lines += ["", "### By category", "", "| Category | Bugs | Found by ZAP | Found by WireZap | ZAP false positives | "
              "WireZap false positives |", "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for category in CATEGORIES:
        s, w = stock["categories"][category], ours["categories"][category]
        lines.append(f"| {CATEGORY_TITLES[category]} | {s['seeded']} | {_span(s['detected'])} | {_span(w['detected'])} | "
                     f"{_span(s['false_positives'])} | {_span(w['false_positives'])} |")
    lines += ["", "### By class", "", "| Class | Rules | Bugs | Found by ZAP | Found by WireZap | ZAP false positives | "
              "WireZap false positives |", "| --- | --- | ---: | ---: | ---: | ---: | ---: |"]
    for category in CATEGORIES:
        for cls, (cat, rules, title) in CLASSES.items():
            if cat != category:
                continue
            s, w = stock["classes"][cls], ours["classes"][cls]
            shown = "none" if uncovered(cls) else ", ".join(
                str(r) for r in sorted(rules, key=lambda r: (len(str(r)), str(r)))
                if not (isinstance(r, int) and 200000 <= r < 230000)) or "PTK"
            if any(isinstance(r, int) and 200000 <= r < 230000 for r in rules) and shown != "PTK":
                shown += ", PTK"
            lines.append(f"| {title} | {shown} | {s['seeded']} | {_span(s['detected'])} | {_span(w['detected'])} | "
                         f"{_span(s['false_positives'])} | {_span(w['false_positives'])} |")
    variants = summary["variants"].values()
    differ = [v for v in variants if _span(v["stock"]) != _span(v["wirezap"])]
    lines += ["", "### Where the products differ", "", "| Class | Variant | Bugs | Found by ZAP | Found by WireZap |",
              "| --- | --- | ---: | ---: | ---: |"]
    lines += [f"| {CLASSES[v['class']][2]} | {v['variant']} | {v['bugs']} | {_span(v['stock'])} | "
              f"{_span(v['wirezap'])} |" for v in sorted(differ, key=_order)]
    missed = [v for v in variants if v["covered"] and max(v["stock"] + v["wirezap"]) == 0]
    lines += ["", "### What both miss", "", "Variants of the classes a rule covers that neither product found in any "
              "round:", ""]
    lines += [f"- {CLASSES[v['class']][2]}: {v['variant']}" for v in sorted(missed, key=_order)]
    if summary["crawl"]:
        lines += ["", "### Crawl coverage", "", "| Spider | Product | Entries reached | Requests to the site |",
                  "| --- | --- | ---: | ---: |"]
        for product in ("stock", "wirezap"):
            for entry in _crawls(summary, product):
                lines.append(f"| {_engine_label(entry)} | {NAMES[product]} | {_span(entry['reached'])} of "
                             f"{entry['entries']} | {_span([r or 0 for r in entry['origin_requests']])} |")
        columns = [(product, entry) for product in ("stock", "wirezap") for entry in _crawls(summary, product)]
        lines += ["", "| Found through | Entries | " + " | ".join(
                      f"{'ZAP' if p == 'stock' else 'WireZap'}, {_engine_label(e)}" for p, e in columns) + " |",
                  "| --- | ---: |" + " ---: |" * len(columns)]
        for mechanism in MECHANISM_NOTES:
            if mechanism not in columns[0][1]["by_mechanism"]:
                continue
            entries = columns[0][1]["by_mechanism"][mechanism]["entries"]
            lines.append(f"| `{mechanism}` | {entries} | " + " | ".join(
                _span(e["by_mechanism"][mechanism]["reached"]) for _, e in columns) + " |")
    return "\n".join(lines) + "\n"


def _percent(value):
    return f"{value:.0f}%" if value >= 10 or value == 0 else f"{value:.1f}%"


def _count(value):
    return f"{value:.1f}" if 0 < value < 10 and value != int(value) else f"{value:,.0f}"


def charts(summary):
    detect = summary["detect"]
    rounds = summary["rounds"]
    found = [(f"{CATEGORY_TITLES[category]} ({detect['wirezap']['categories'][category]['seeded']})",
              {p: 100 * _mean(detect[p]["categories"][category]["detected"]) /
               detect[p]["categories"][category]["seeded"] for p in PRODUCTS}) for category in CATEGORIES]
    covered = summary["site"]["covered_bugs"]
    same = summary["like_for_like"]
    found[:0] = [(f"Classes a rule covers ({covered})",
                  {p: 100 * _mean(detect[p]["covered_detected"]) / covered for p in PRODUCTS}),
                 (f"Classes with the same rules ({same['bugs']})",
                  {p: 100 * _mean(same[p]["detected"]) / same["bugs"] for p in PRODUCTS})]
    false = [(label, {p: _mean(detect[p]["false_by_kind"][kind]) for p in PRODUCTS})
             for kind, label in (("twin", "On a fixed twin"), ("decoy", "On a decoy"),
                                 ("parameter", "On another parameter"), ("elsewhere", "On a page with no bug"))]
    false.append(("All, in classes with the same rules", {p: _mean(same[p]["false_positives"]) for p in PRODUCTS}))
    detection = figure(
        "Application benchmark: bugs found and false positives",
        f"{summary['site']['bugs']} bugs, {summary['site']['twins']} fixed twins and {summary['site']['decoys']} decoys; "
        f"mean of {rounds} rounds.",
        "Share of bugs found by category, and false positives by kind. " + "; ".join(
            f"{label}: " + ", ".join(f"{NAMES[p]} {values[p]:.1f}" for p in PRODUCTS) for label, values in found + false),
        [("Bugs found", "Category (bugs). Higher is better.", found, "%", _percent),
         ("False positives", "Distinct class, page and parameter. Lower is better.", false, "", _count)],
        columns=2, panel_width=520)
    if not summary["crawl"]:
        return {"appbench-detection.svg": detection}
    engines = []
    for engine in ENGINE_NAMES:
        values = {}
        for product in PRODUCTS:
            for entry in summary["crawl"].get(product, {}).values():
                if entry["engine"] == engine:
                    values[product] = 100 * _mean(entry["reached"]) / entry["entries"]
        if values:
            engines.append((ENGINE_NAMES[engine] + (", Chrome" if engine == "adaptive-browser" else ""), values))
    best = {p: _best_crawl(summary, p) for p in PRODUCTS}
    mechanisms = [(f"{m} ({best['wirezap']['by_mechanism'][m]['entries']})",
                   {p: 100 * _mean(best[p]["by_mechanism"][m]["reached"]) / best[p]["by_mechanism"][m]["entries"]
                    for p in PRODUCTS if best[p]}) for m in MECHANISM_NOTES
                  if m in best["wirezap"]["by_mechanism"]]
    minutes = best["wirezap"]["minutes"]
    crawl = figure(
        "Application benchmark: what each spider reached",
        f"Entries reached in {minutes} minutes, signed in; mean of {rounds} rounds. Higher is better.",
        "Share of entries reached. " + "; ".join(
            f"{label}: " + ", ".join(f"{NAMES[p]} {values[p]:.1f}%" for p in PRODUCTS if p in values)
            for label, values in engines + mechanisms),
        [("By spider", f"Of {summary['site']['entries']} entries; a product without a spider has no bar.", engines,
          "%", _percent),
         ("By the way an entry is found, each product's best spider",
          " ".join(f"{NAMES[p]}: {_engine_label(best[p])}." for p in PRODUCTS if best[p]), mechanisms, "%",
          _percent)],
        columns=2, panel_width=520)
    return {"appbench-detection.svg": detection, "appbench-crawl.svg": crawl}


ASSESS_LABELS = ("rust-reader", "java-reader")
ASSESS_SERIES = [("rust-reader", "Rust reader (after)", "#257de0"), ("java-reader", "Java reader (before)", "#8a8a8a")]
ASSESS_MEASURES = {
    "crawl_seconds": ("phase_seconds", "crawl"), "active_seconds": ("phase_seconds", "active"),
    "report_seconds": ("phase_seconds", "report"), "total_seconds": ("phase_seconds", "total"),
    "java_mib": ("resources", "peak_mib", "java"), "rust_mib": ("resources", "peak_mib", "rust"),
    "combined_mib": ("resources", "peak_mib", "combined"), "java_vmhwm_mib": ("java_vmhwm_mib",),
    "java_cpu": ("resources", "cpu_seconds", "java"), "rust_cpu": ("resources", "cpu_seconds", "rust"),
    "combined_cpu": ("resources", "cpu_seconds", "combined"), "reached": ("coverage", "reached"),
    "detected": ("totals", "detected"), "false_positives": ("totals", "false_positives"),
    "crawl_requests": ("crawl_requests",), "scan_requests": ("scan_requests",),
    "rust_processes": ("resources", "rust_processes_at_once"),
}


def _field(row, path):
    for part in path:
        row = row[part]
    return row


def summarize_assessments(rows):
    """Medians and ranges of each build's whole assessments; refuses rows that do not make one comparison."""
    rows = [row for row in rows if row.get("mode") == "assess"]
    runs = defaultdict(list)
    for row in rows:
        if row.get("label") not in ASSESS_LABELS:
            raise ValueError(f"an assessment is labelled {row.get('label')!r}; expected {' or '.join(ASSESS_LABELS)}")
        if row.get("status") != "measured":
            raise ValueError(f"{row['label']}: an assessment did not complete ({row.get('reason')})")
        runs[row["label"]].append(row)
    if set(runs) != set(ASSESS_LABELS) or len({len(found) for found in runs.values()}) != 1:
        raise ValueError("both builds need the same number of assessments: " +
                         ", ".join(f"{label} {len(runs[label])}" for label in ASSESS_LABELS))
    ways = {(row["seed"], row["copies"], row["desktop"], row["engine"], row["threads"]) for row in rows}
    if len(ways) != 1:
        raise ValueError(f"the assessments were not run the same way: {sorted(ways, key=str)}")
    if len({row["run_id"] for row in rows}) != len(rows):
        raise ValueError("an assessment is recorded twice")
    summary = {"rounds": len(runs[ASSESS_LABELS[0]]), "desktop": rows[0]["desktop"], "engine": rows[0]["engine"],
               "entries": rows[0]["entries"], "builds": {}}
    for label, found in runs.items():
        versions = {row["version"] for row in found}
        values = {name: [_field(row, path) for row in found] for name, path in ASSESS_MEASURES.items()}
        summary["builds"][label] = {
            "version": versions.pop() if len(versions) == 1 else sorted(versions),
            "median": {name: statistics.median(v) for name, v in values.items()},
            "range": {name: [min(v), max(v)] for name, v in values.items()},
        }
    return summary


def assessment_markdown(summary):
    builds = summary["builds"]
    names = {"crawl_seconds": "Crawl, seconds", "active_seconds": "Active scan, seconds",
             "report_seconds": "Passive scan's end and report, seconds", "total_seconds": "Whole assessment, seconds",
             "java_mib": "Peak memory of the JVM, MiB", "rust_mib": "Peak memory of the Rust programs together, MiB",
             "combined_mib": "Peak memory of both at once, MiB", "java_vmhwm_mib": "The JVM's own peak (VmHWM), MiB",
             "java_cpu": "Processor time of the JVM, seconds", "rust_cpu": "Processor time of the Rust programs, seconds",
             "combined_cpu": "Processor time of both, seconds", "rust_processes": "Rust programs running at once, most",
             "reached": f"Entries the crawl reached, of {summary['entries']}", "detected": "Bugs found",
             "false_positives": "False positives", "crawl_requests": "Requests of the crawl",
             "scan_requests": "Requests of the active scan"}
    lines = [f"| Median of {summary['rounds']} rounds (range) | Java reader (before) | Rust reader (after) |",
             "| --- | ---: | ---: |"]

    def cell(label, name):
        median, (low, high) = builds[label]["median"][name], builds[label]["range"][name]
        form = (lambda v: f"{v:,.0f}") if all(float(v).is_integer() for v in (median, low, high)) else \
            (lambda v: f"{v:,.1f}")
        return form(median) if low == high else f"{form(median)} ({form(low)} to {form(high)})"
    for name, title in names.items():
        lines.append(f"| {title} | {cell('java-reader', name)} | {cell('rust-reader', name)} |")
    return "\n".join(lines) + "\n"


def assessment_charts(summary):
    builds, rounds = summary["builds"], summary["rounds"]
    median = lambda name: {label: builds[label]["median"][name] for label in ASSESS_LABELS}  # noqa: E731
    time_rows = [("Crawl", median("crawl_seconds")), ("Active scan", median("active_seconds")),
                 ("Report", median("report_seconds")), ("Whole assessment", median("total_seconds"))]
    memory_rows = [("JVM", median("java_mib")), ("Rust programs", median("rust_mib")),
                   ("Both at once", median("combined_mib"))]
    cpu_rows = [("JVM", median("java_cpu")), ("Rust programs", median("rust_cpu")), ("Both", median("combined_cpu"))]
    # False positives are in the table, not here: in a crawled assessment they swing from run to run in both
    # builds alike (Java serialization alerts on pages without that bug), which says nothing of the reader.
    outcome_rows = [(f"Entries reached, of {summary['entries']}", median("reached")),
                    ("Bugs found", median("detected"))]
    where = "in the desktop" if summary["desktop"] else "in the daemon"
    every = [(label, values) for label, values in time_rows + memory_rows + cpu_rows + outcome_rows]
    chart = figure(
        "Whole assessments before and after the reader of scripts in Rust",
        f"The application benchmark, {where}: Adaptive Spider crawl, passive and active scan, report; "
        f"median of {rounds} rounds each, builds alternating.",
        "Median of each build. " + "; ".join(
            f"{label}: " + ", ".join(f"{name} {values[key]:,.1f}" for key, name, _ in ASSESS_SERIES)
            for label, values in every),
        [("Time", "Seconds. Lower is better.", time_rows, "", _count),
         ("Peak memory", "MiB resident, sampled every 0.2 s. Lower is better.", memory_rows, "", _count),
         ("Processor time", "Seconds of CPU, user and system. Lower is better.", cpu_rows, "", _count),
         ("Outcome", "The same site, crawl and scan: the results should match.", outcome_rows, "", _count)],
        columns=2, panel_width=520, series=ASSESS_SERIES)
    return {"assessment-before-after.svg": chart}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("rows", type=Path)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--charts", type=Path, help="directory to write the SVG charts to")
    parser.add_argument("--markdown", type=Path, help="file to write the result tables to")
    parser.add_argument("--json", type=Path, help="file to write the summary to")
    parser.add_argument("--assess", action="store_true", help="summarize whole assessments of two builds")
    args = parser.parse_args(argv)
    if args.assess:
        try:
            summary = summarize_assessments(read_rows(args.rows))
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(f"Assessment summary: {error}", file=sys.stderr)
            return 2
        text, drawn = assessment_markdown(summary), assessment_charts(summary)
    try:
        if not args.assess:
            summary = summarize(read_rows(args.rows), args.rounds)
            text, drawn = markdown(summary), None
    except (OSError, ValueError, KeyError) as error:
        print(f"Application benchmark summary: {error}", file=sys.stderr)
        return 2
    if args.markdown:
        args.markdown.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text)
    if args.json:
        args.json.write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8", newline="\n")
    if args.charts:
        args.charts.mkdir(parents=True, exist_ok=True)
        for name, svg in (drawn or charts(summary)).items():
            (args.charts / name).write_text(svg, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
