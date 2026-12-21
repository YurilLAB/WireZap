"""Summarize a stock ZAP and WireZap comparison and draw its charts.

    benchmark_wirezap_zap_comparison.py summarize <rows.jsonl> <summary.json>
    benchmark_wirezap_zap_comparison.py tables <summary.json>
    benchmark_wirezap_zap_comparison.py charts <summary.json> <directory>

The rows are those of ``benchmark_wirezap_owasp_benchmark.py`` and ``benchmark_wirezap_detection_corpus.py``,
each with ``product`` ("stock" or "wirezap") and ``round`` added, and one ``resources`` row for each scan:
the peak resident memory and CPU time of the scan's ZAP process, sampled from ``/proc`` while it ran.
``summarize`` first checks that the rows make one complete comparison (``validate``): no scan measured twice,
every round of every part of every benchmark present for both products, one resources row for each scan, and one
answer key for each part. It then reduces them to what the charts and the README show; ``tables`` prints them as Markdown;
``charts`` writes one SVG for each of
detection, false positives and accuracy, performance, and reliability. The charts are static images for a
Markdown page: WireZap is drawn in blue and stock ZAP in gray, each bar is labelled with its value, and each
chart's ``<title>`` and ``<desc>`` say what it shows.
"""

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
import statistics
import sys
from xml.sax.saxutils import escape

PRODUCTS = ("wirezap", "stock")
OWASP_SECTIONS = (("cmdi", "Command injection"), ("sqli", "SQL injection"), ("xss", "Cross-site scripting"),
                  ("pathtraver", "Path traversal"))
CORPUS_CATEGORIES = (("active", "Corpus, active"), ("passive", "Corpus, passive"))


MEASUREMENTS = {"owasp_benchmark": "owasp", "detection_corpus": "corpus", "dvwa_detection": "dvwa"}
RESOURCE_FIELDS = ("peak_rss_mib", "cpu_seconds")


def read_rows(path):
    rows = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        round_ = row.get("round") if isinstance(row, dict) else None
        if row.get("product") not in PRODUCTS or not isinstance(round_, int) or isinstance(round_, bool):
            raise ValueError(f"line {number} has no product or round")
        rows.append(row)
    return rows


def _unit(row):
    """The benchmark and the part of it a row measures: a Benchmark section, a corpus edition, or DVWA."""
    record = row.get("record")
    if record == "resources":
        return row.get("benchmark"), row.get("section")
    benchmark = MEASUREMENTS.get(record)
    if benchmark == "owasp":
        return benchmark, row.get("section")
    if benchmark == "corpus":
        return benchmark, row.get("edition")
    if benchmark == "dvwa":
        return benchmark, None
    raise ValueError(f"unknown record {record!r}")


def _name(key):
    benchmark, product, round_, unit = key
    return f"{benchmark} {product} round {round_}" + (f" {unit}" if unit else "")


def validate(rows):
    """Refuse rows that would make a comparison incomplete or count a scan twice.

    Every scan is one measurement row, keyed by benchmark, product, round and section (or corpus edition), with
    one ``resources`` row of the same key. Within a comparison every part of every benchmark has rounds 1 to N
    for both products, with one N for all; every row of a part was scored against the same answer key. A scan
    that did not complete is refused, unless the row says why it is left out (``excluded``): then it counts as a
    scan that did not complete and is left out of every other figure, and its round must be run again.

    Returns the measurement rows, the resources by key and the excluded rows."""
    measured, resources, excluded = {}, {}, []
    for row in rows:
        if row["round"] < 1:
            raise ValueError(f"{row.get('record')} {row['product']} has round {row['round']}: rounds start at 1")
        benchmark, unit = _unit(row)
        key = (benchmark, row["product"], row["round"], unit)
        if benchmark == "owasp" and unit not in dict(OWASP_SECTIONS):
            raise ValueError(f"{_name(key)}: unknown Benchmark section")
        if row["record"] == "resources":
            if benchmark not in MEASUREMENTS.values():
                raise ValueError(f"resources row for unknown benchmark {benchmark!r}")
            if key in resources:
                raise ValueError(f"duplicate resources row for {_name(key)}")
            for name in RESOURCE_FIELDS:
                value = row.get(name)
                if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
                    raise ValueError(f"resources row for {_name(key)} has no {name}")
            resources[key] = row
        elif row.get("status") != "measured":
            if not row.get("excluded"):
                raise ValueError(f"{_name(key)} did not complete ({row.get('status')!r}): run it again, or keep it "
                                 "with an 'excluded' reason")
            excluded.append(row)
        else:
            if row.get("excluded"):
                raise ValueError(f"{_name(key)} is measured and excluded at once")
            if key in measured:
                raise ValueError(f"duplicate measurement of {_name(key)}")
            measured[key] = row
    editions = {unit for benchmark, _, _, unit in measured if benchmark == "corpus"}
    if len(editions) > 1:
        raise ValueError(f"one corpus edition per comparison, not {sorted(editions)}")
    for key in resources:
        if key not in measured:
            raise ValueError(f"resources row for {_name(key)}, which has no measurement")
    for key in measured:
        if key not in resources:
            raise ValueError(f"no resources row for {_name(key)}")
    rounds = defaultdict(set)
    for benchmark, product, round_, unit in measured:
        rounds[(benchmark, unit, product)].add(round_)
    for benchmark, unit in {(b, u) for b, _, _, u in measured}:
        for product in PRODUCTS:
            if not rounds.get((benchmark, unit, product)):
                raise ValueError(f"no {product} measurement of {benchmark}" + (f" {unit}" if unit else ""))
    counts = set()
    for (benchmark, unit, product), numbers in sorted(rounds.items(), key=str):
        if numbers != set(range(1, len(numbers) + 1)):
            missing = sorted(set(range(1, max(numbers) + 1)) - numbers)
            raise ValueError(f"{benchmark} {product}" + (f" {unit}" if unit else "") + f" is missing round(s) {missing}")
        counts.add(len(numbers))
    if len(counts) > 1:
        raise ValueError(f"the benchmarks were run a different number of rounds: {sorted(counts)}")
    keys = defaultdict(set)
    for (benchmark, product, round_, unit), row in measured.items():
        if benchmark == "owasp":
            answer = (row["true_positives"] + row["false_negatives"], row["false_positives"] + row["true_negatives"])
        elif benchmark == "corpus":
            answer = tuple(sorted((c, row["categories"][c]["seeded"]) for c, _ in CORPUS_CATEGORIES))
        else:
            answer = len(row["detected"]) + len(row["missed"])
        keys[(benchmark, unit)].add(answer)
    for (benchmark, unit), answers in keys.items():
        if len(answers) > 1:
            raise ValueError(f"{benchmark}" + (f" {unit}" if unit else "") + f" was scored against different answer keys: "
                             f"{sorted(answers, key=str)}")
    return measured, resources, excluded


def _mean(values):
    return statistics.fmean(values) if values else 0.0


def _agreement(sets):
    """What share of the findings any round had, every round had: 1.0 when the rounds agree."""
    union = set().union(*sets) if sets else set()
    if not union:
        return 1.0
    return len(set.intersection(*sets)) / len(union)


def _signed_out(row):
    """The scan's requests DVWA answered with its sign-in page: sent without a live session."""
    value = row.get("scan_signed_out") or 0
    if isinstance(value, dict):
        return sum(value.values())
    if isinstance(value, list):
        return len(value)
    return value


def summarize(rows):
    measured, resources, excluded = validate(rows)
    owasp = defaultdict(lambda: defaultdict(list))
    corpus = defaultdict(list)
    dvwa = defaultdict(list)
    resources = {key: row for key, row in resources.items()}
    for (benchmark, product, _, unit), row in measured.items():
        if benchmark == "owasp":
            owasp[unit][product].append(row)
        elif benchmark == "corpus":
            corpus[product].append(row)
        else:
            dvwa[product].append(row)
    summary = {"owasp": {}, "corpus": {}, "runs": {}}
    for product in PRODUCTS:
        done = sum(1 for key in measured if key[1] == product)
        failed = sum(1 for row in excluded if row["product"] == product)
        summary["runs"][product] = {"scans": done + failed, "completed": done}
    for section, _ in OWASP_SECTIONS:
        summary["owasp"][section] = {}
        for product in PRODUCTS:
            runs = sorted(owasp[section][product], key=lambda row: row["round"])
            if not runs:
                raise ValueError(f"no {product} run of the Benchmark's {section} section")
            vulnerable = runs[0]["true_positives"] + runs[0]["false_negatives"]
            safe = runs[0]["false_positives"] + runs[0]["true_negatives"]
            used = [resources[("owasp", product, row["round"], section)] for row in runs]
            summary["owasp"][section][product] = {
                "rounds": len(runs), "vulnerable": vulnerable, "safe": safe,
                "found": [row["true_positives"] for row in runs],
                "false_positives": [row["false_positives"] for row in runs],
                "score": [row["score"] for row in runs],
                "scan_seconds": [row["scan_seconds"] for row in runs],
                "requests": [row["scan_requests"] for row in runs],
                "peak_rss_mib": [r["peak_rss_mib"] for r in used],
                "cpu_seconds": [r["cpu_seconds"] for r in used],
                "agreement": _agreement([set(row["reported_vulnerable"]) | set(row["reported_safe"])
                                         for row in runs]),
            }
    for product in PRODUCTS:
        runs = sorted(corpus[product], key=lambda row: row["round"])
        if not runs:
            raise ValueError(f"no {product} run of the corpus")
        used = [resources[("corpus", product, row["round"], row["edition"])] for row in runs]
        entry = {"rounds": len(runs), "categories": {},
                 "seconds": [row["elapsed_seconds"] for row in runs],
                 "requests": [row["origin_requests"] for row in runs],
                 "peak_rss_mib": [r["peak_rss_mib"] for r in used],
                 "cpu_seconds": [r["cpu_seconds"] for r in used],
                 "agreement": _agreement([set(row["detected"]) | set(row["false_positives"]) for row in runs])}
        for category, _ in CORPUS_CATEGORIES:
            numbers = [row["categories"][category] for row in runs]
            entry["categories"][category] = {
                "seeded": numbers[0]["seeded"],
                "found": [n["true_positives"] for n in numbers],
                "false_positives": [n["false_positives"] for n in numbers],
                "precision": [n["precision"] for n in numbers],
                "recall": [n["recall"] for n in numbers],
            }
        summary["corpus"][product] = entry
    if dvwa:
        summary["dvwa"] = {}
        for product in PRODUCTS:
            runs = sorted(dvwa[product], key=lambda row: row["round"])
            if not runs:
                raise ValueError(f"no {product} run of DVWA")
            used = [resources[("dvwa", product, row["round"], None)] for row in runs]
            summary["dvwa"][product] = {
                "rounds": len(runs),
                "modules": len(runs[0]["detected"]) + len(runs[0]["missed"]),
                "found": [len(row["detected"]) for row in runs],
                "alerts": [row["alerts"] for row in runs],
                "seconds": [row["elapsed_seconds"] for row in runs],
                "requests": [row["scan_requests"] for row in runs],
                "signed_out": [_signed_out(row) for row in runs],
                "peak_rss_mib": [r["peak_rss_mib"] for r in used],
                "cpu_seconds": [r["cpu_seconds"] for r in used],
                "agreement": _agreement([set(row["detected"]) for row in runs]),
            }
    if excluded:
        summary["excluded"] = [f"{_name((_unit(row)[0], row['product'], row['round'], _unit(row)[1]))}: "
                               f"{row['excluded']}" for row in excluded]
    return summary


# ---- Charts -------------------------------------------------------------------------------------------------

FONT = 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif'
SURFACE = "#ffffff"
INK = "#191919"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
COLORS = {"wirezap": "#257de0", "stock": "#8a8a8a"}
NAMES = {"wirezap": "WireZap", "stock": "ZAP 2.17.1"}
BAR = 14
PAIR_GAP = 2
ROW_GAP = 14
LABEL_MIN = 96


def _text_width(text, size):
    """A generous width of system-ui text, enough to keep labels clear of the bars."""
    return len(text) * size * 0.6


def _ticks(most):
    """Clean ticks from zero to just past ``most``: at most five steps of 1, 2, 2.5 or 5 times a power of ten."""
    if most <= 0:
        return [0, 1]
    power = 10 ** math.floor(math.log10(most))
    for magnitude in (power / 10, power, power * 10):
        for multiple in (1, 2, 2.5, 5):
            step = multiple * magnitude
            count = math.ceil(most / step - 1e-9)
            if count <= 5:
                return [round(i * step, 6) for i in range(count + 1)]
    raise AssertionError("unreachable")


def _tick_label(value, unit):
    if unit == "%":
        return f"{value:g}%"
    if value >= 10_000:
        return f"{value / 1000:g}K"
    return f"{value:,.0f}" if value == int(value) else f"{value:g}"


def _bar_path(x, y, length, thickness):
    """A bar from the baseline, square there, with 4px rounded corners at its end."""
    if length <= 0:
        return ""
    r = min(4, length, thickness / 2)
    return (f"M{x:.1f},{y:.1f}h{length - r:.1f}a{r},{r} 0 0 1 {r},{r}v{thickness - 2 * r:.1f}"
            f"a{r},{r} 0 0 1 {-r},{r}h{-(length - r):.1f}z")


def _series(series):
    """The bars of each row, in order: (key, name, colour); WireZap and ZAP 2.17.1 unless given."""
    return series or [(product, NAMES[product], COLORS[product]) for product in PRODUCTS]


def panel(x, y, width, title, subtitle, rows, unit, value_format, series=None):
    """One horizontal grouped-bar panel: ``rows`` is a list of (label, {product: value})."""
    series = _series(series)
    parts = [f'<text x="{x}" y="{y + 14}" font-size="14" font-weight="600" fill="{INK}">{escape(title)}</text>',
             f'<text x="{x}" y="{y + 32}" font-size="12" fill="{INK_2}">{escape(subtitle)}</text>']
    top = y + 48
    label_width = max([LABEL_MIN] + [_text_width(label, 12) + 16 for label, _ in rows])
    plot_x = x + label_width
    value_room = 56
    plot_width = width - label_width - value_room
    most = max((v for _, values in rows for v in values.values()), default=0)
    if unit == "%":
        ticks = [0, 25, 50, 75, 100]
    else:
        ticks = _ticks(most)
    scale = plot_width / ticks[-1] if ticks[-1] else 0
    band = len(series) * (BAR + PAIR_GAP) - PAIR_GAP + ROW_GAP
    height = len(rows) * band
    for tick in ticks:
        tx = plot_x + tick * scale
        colour = AXIS if tick == 0 else GRID
        parts.append(f'<line x1="{tx:.1f}" y1="{top - 4}" x2="{tx:.1f}" y2="{top + height - ROW_GAP + 4}" '
                     f'stroke="{colour}" stroke-width="1"/>')
        parts.append(f'<text x="{tx:.1f}" y="{top + height - ROW_GAP + 20}" font-size="11" fill="{INK_2}" '
                     f'text-anchor="middle" style="font-variant-numeric: tabular-nums">'
                     f'{escape(_tick_label(tick, unit))}</text>')
    for index, (label, values) in enumerate(rows):
        row_top = top + index * band
        parts.append(f'<text x="{x}" y="{row_top + BAR + PAIR_GAP / 2 + 4}" font-size="12" fill="{INK}">'
                     f'{escape(label)}</text>')
        for offset, (product, name, colour) in enumerate(series):
            if product not in values:
                continue
            value = values[product]
            bar_y = row_top + offset * (BAR + PAIR_GAP)
            length = value * scale
            path = _bar_path(plot_x, bar_y, length, BAR)
            if path:
                parts.append(f'<path d="{path}" fill="{colour}"><title>{escape(name)}, '
                             f'{escape(label)}: {escape(value_format(value))}</title></path>')
            parts.append(f'<text x="{plot_x + max(length, 0) + 6:.1f}" y="{bar_y + BAR - 3}" font-size="11" '
                         f'fill="{INK}" style="font-variant-numeric: tabular-nums">'
                         f'{escape(value_format(value))}</text>')
    return "\n".join(parts), 48 + height - ROW_GAP + 28


def legend(x, y, series=None):
    parts = []
    cursor = x
    for _, name, colour in _series(series):
        parts.append(f'<rect x="{cursor}" y="{y}" width="10" height="10" rx="2" fill="{colour}"/>')
        parts.append(f'<text x="{cursor + 16}" y="{y + 9}" font-size="12" fill="{INK}">{escape(name)}</text>')
        cursor += 16 + _text_width(name, 12) + 20
    return "\n".join(parts)


def figure(title, subtitle, description, panels, columns=1, panel_width=640, series=None):
    """An SVG of panels laid out in ``columns``, with a title, a legend and a note."""
    margin = 24
    header = 70
    body = []
    heights = []
    for index, spec in enumerate(panels):
        column = index % columns
        line = index // columns
        while len(heights) <= line:
            heights.append(0)
        _, height = panel(0, 0, panel_width, *spec, series=series)
        heights[line] = max(heights[line], height)
    y = margin + header
    for line in range(len(heights)):
        for column in range(columns):
            index = line * columns + column
            if index >= len(panels):
                break
            px = margin + column * (panel_width + 32)
            svg, _ = panel(px, y, panel_width, *panels[index], series=series)
            body.append(svg)
        y += heights[line] + 20
    width = margin * 2 + columns * panel_width + (columns - 1) * 32
    height = y + margin - 20
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0f}" height="{height:.0f}" '
        f'viewBox="0 0 {width:.0f} {height:.0f}" font-family=\'{FONT}\' role="img" aria-labelledby="t d">',
        f'<title id="t">{escape(title)}</title>',
        f'<desc id="d">{escape(description)}</desc>',
        f'<rect width="100%" height="100%" rx="8" fill="{SURFACE}"/>',
        f'<text x="{margin}" y="{margin + 16}" font-size="17" font-weight="600" fill="{INK}">{escape(title)}</text>',
        f'<text x="{margin}" y="{margin + 36}" font-size="12" fill="{INK_2}">{escape(subtitle)}</text>',
        legend(margin, margin + 48, series),
        *body,
        "</svg>",
    ]) + "\n"


def _percent(value):
    return f"{value:.0f}%" if value >= 10 or value == 0 else f"{value:.1f}%"


def _count(value):
    return f"{value:.1f}" if 0 < value < 10 and value != int(value) else f"{value:,.0f}"


def _describe(rows, unit):
    return "; ".join(f"{label}: " + ", ".join(f"{NAMES[p]} {values[p]:.1f}{unit}" for p in PRODUCTS if p in values)
                     for label, values in rows)


def charts(summary, date):
    owasp = summary["owasp"]
    corpus = summary["corpus"]
    rounds = owasp["cmdi"]["wirezap"]["rounds"]
    found_rows = []
    for section, label in OWASP_SECTIONS:
        n = owasp[section]["wirezap"]["vulnerable"]
        found_rows.append((f"{label} ({n})", {p: 100 * _mean(owasp[section][p]["found"]) / n for p in PRODUCTS}))
    for category, label in CORPUS_CATEGORIES:
        n = corpus["wirezap"]["categories"][category]["seeded"]
        found_rows.append((f"{label} ({n})", {p: 100 * _mean(corpus[p]["categories"][category]["found"]) / n
                                              for p in PRODUCTS}))
    dvwa = summary.get("dvwa")
    if dvwa:
        n = dvwa["wirezap"]["modules"]
        found_rows.append((f"DVWA modules ({n})", {p: 100 * _mean(dvwa[p]["found"]) / n for p in PRODUCTS}))
    detection = figure(
        "Vulnerabilities found",
        f"Share of the known vulnerable cases each product reported, mean of {rounds} rounds. Higher is better.",
        "Share of vulnerable cases found. " + _describe(found_rows, "%"),
        [("OWASP Benchmark 1.2, the seeded corpus" + (" and DVWA" if dvwa else ""),
          "Benchmark section, corpus category or application (vulnerable cases)", found_rows, "%", _percent)])

    fp_rows = []
    for section, label in OWASP_SECTIONS:
        fp_rows.append((label, {p: max(owasp[section][p]["false_positives"]) for p in PRODUCTS}))
    for category, label in CORPUS_CATEGORIES:
        fp_rows.append((label, {p: max(corpus[p]["categories"][category]["false_positives"]) for p in PRODUCTS}))
    score_rows = []
    for section, label in OWASP_SECTIONS:
        score_rows.append((label, {p: 100 * _mean(owasp[section][p]["score"]) for p in PRODUCTS}))
    score_rows.append(("Mean of the four", {p: 100 * _mean([_mean(owasp[s][p]["score"]) for s, _ in OWASP_SECTIONS])
                                            for p in PRODUCTS}))
    precision_rows = [(label, {p: 100 * _mean(corpus[p]["categories"][category]["precision"]) for p in PRODUCTS})
                      for category, label in CORPUS_CATEGORIES]
    accuracy = figure(
        "False positives and accuracy",
        "How often each product reported a safe case, and how that weighs against what it found.",
        "False positives, lower is better: " + _describe(fp_rows, "") + ". OWASP Benchmark score, higher is better: "
        + _describe(score_rows, "%") + ". Corpus precision, higher is better: " + _describe(precision_rows, "%"),
        [("False positives", "Safe cases reported as vulnerable, the most in one round. Lower is better.",
          fp_rows, "", _count),
         ("OWASP Benchmark score", "True positive rate minus false positive rate, mean of the rounds. Higher is "
          "better.", score_rows, "%", _percent),
         ("Seeded corpus precision", "Of the issues reported, the share that were real. Higher is better.",
          precision_rows, "%", _percent)])

    def owasp_total(product, key):
        return sum(_mean(owasp[s][product][key]) for s, _ in OWASP_SECTIONS)

    def owasp_peak(product):
        return max(max(owasp[s][product]["peak_rss_mib"] or [0]) for s, _ in OWASP_SECTIONS)

    def rows_of(owasp_value, corpus_value, dvwa_value):
        rows = [("OWASP Benchmark", {p: owasp_value(p) for p in PRODUCTS}),
                ("Seeded corpus", {p: corpus_value(p) for p in PRODUCTS})]
        if dvwa:
            rows.append(("DVWA", {p: dvwa_value(p) for p in PRODUCTS}))
        return rows

    perf_panels = [
        ("Scan time", "Seconds, mean of the rounds (Benchmark: its four sections). Lower is better.",
         rows_of(lambda p: owasp_total(p, "scan_seconds"), lambda p: _mean(corpus[p]["seconds"]),
                 lambda p: _mean(dvwa[p]["seconds"])), "", _count),
        ("CPU time", "Seconds of processor time ZAP used, start to stop. Lower is better.",
         rows_of(lambda p: owasp_total(p, "cpu_seconds"), lambda p: _mean(corpus[p]["cpu_seconds"]),
                 lambda p: _mean(dvwa[p]["cpu_seconds"])), "", _count),
        ("Peak memory", "Most resident memory ZAP used in one scan, MiB. Lower is better.",
         rows_of(owasp_peak, lambda p: max(corpus[p]["peak_rss_mib"] or [0]),
                 lambda p: max(dvwa[p]["peak_rss_mib"] or [0])), "", _count),
        ("Requests sent", "Requests the scans sent to the site, mean of the rounds.",
         rows_of(lambda p: owasp_total(p, "requests"), lambda p: _mean(corpus[p]["requests"]),
                 lambda p: _mean(dvwa[p]["requests"])), "", _count),
    ]
    performance = figure(
        "Speed, CPU and memory",
        "The same scans, on one 4-core machine with 15 GiB, each product with its launcher's default heap.",
        "; ".join(f"{spec[0]}: " + _describe(spec[2], "") for spec in perf_panels),
        perf_panels, columns=2, panel_width=420)

    agree_rows = [(label, {p: 100 * owasp[s][p]["agreement"] for p in PRODUCTS}) for s, label in OWASP_SECTIONS]
    agree_rows.append(("Seeded corpus", {p: 100 * corpus[p]["agreement"] for p in PRODUCTS}))
    if dvwa:
        agree_rows.append(("DVWA modules", {p: 100 * dvwa[p]["agreement"] for p in PRODUCTS}))
    runs = summary["runs"]
    completed_rows = [("All scans", {p: 100 * runs[p]["completed"] / runs[p]["scans"] for p in PRODUCTS})]
    panels = [("Same findings in every round", "Findings every round reported, of those any round reported.",
               agree_rows, "%", _percent),
              ("Scans that completed", f"Of the {runs['wirezap']['scans']} scans each product ran.",
               completed_rows, "%", _percent)]
    description = ("Findings reported in every round, of those reported in any: " + _describe(agree_rows, "%")
                   + ". Scans that completed: " + _describe(completed_rows, "%"))
    if dvwa:
        lost_rows = [(f"Round {i + 1}", {p: dvwa[p]["signed_out"][i] for p in PRODUCTS})
                     for i in range(min(dvwa[p]["rounds"] for p in PRODUCTS))]
        panels.append(("DVWA answers that were the sign-in page",
                       "Scan requests sent without a live session, so their answers test nothing. Lower is better.",
                       lost_rows, "", _count))
        description += ". DVWA requests answered with the sign-in page: " + _describe(lost_rows, "")
    reliability = figure(
        "Reliability",
        f"Whether a scan gives the same findings when it is run again ({rounds} rounds), completes, and keeps "
        "its session.",
        description, panels)
    return {"comparison-detection.svg": detection, "comparison-accuracy.svg": accuracy,
            "comparison-performance.svg": performance, "comparison-reliability.svg": reliability}


def _span(values, form="{:,.0f}"):
    """One value, or the lowest and highest of the rounds."""
    low, high = min(values), max(values)
    return form.format(low) if low == high else f"{form.format(low)} to {form.format(high)}"


def tables(summary):
    """The comparison as Markdown: the results at a glance, then each benchmark by round."""
    owasp = summary["owasp"]
    corpus = summary["corpus"]
    dvwa = summary.get("dvwa")
    sections = [s for s, _ in OWASP_SECTIONS]

    def owasp_sum(product, key):
        rounds = owasp["cmdi"][product]["rounds"]
        return [sum(owasp[s][product][key][i] for s in sections) for i in range(rounds)]

    def mean_score(product):
        return _mean([_mean(owasp[s][product]["score"]) for s in sections])

    vulnerable = sum(owasp[s]["wirezap"]["vulnerable"] for s in sections)
    safe = sum(owasp[s]["wirezap"]["safe"] for s in sections)
    seeded = sum(corpus["wirezap"]["categories"][c]["seeded"] for c, _ in CORPUS_CATEGORIES)

    def corpus_sum(product, key):
        cats = corpus[product]["categories"]
        return [sum(cats[c][key][i] for c, _ in CORPUS_CATEGORIES) for i in range(corpus[product]["rounds"])]

    glance = [
        ("OWASP Benchmark score, mean of four sections (higher is better)",
         {p: f"{mean_score(p):.3f}" for p in PRODUCTS}),
        (f"Benchmark vulnerable cases found, of {vulnerable:,}", {p: _span(owasp_sum(p, "found")) for p in PRODUCTS}),
        (f"Benchmark safe cases reported, of {safe:,}", {p: _span(owasp_sum(p, "false_positives"))
                                                          for p in PRODUCTS}),
        (f"Corpus issues found, of {seeded}", {p: _span(corpus_sum(p, "found")) for p in PRODUCTS}),
        ("Corpus false positives", {p: _span(corpus_sum(p, "false_positives")) for p in PRODUCTS}),
    ]
    if dvwa:
        glance.append((f"DVWA modules found, of {dvwa['wirezap']['modules']}",
                       {p: _span(dvwa[p]["found"]) for p in PRODUCTS}))
        glance.append(("DVWA requests answered with the sign-in page",
                       {p: _span(dvwa[p]["signed_out"]) for p in PRODUCTS}))
    glance += [
        ("Benchmark scan time, four sections, seconds", {p: _span(owasp_sum(p, "scan_seconds")) for p in PRODUCTS}),
        ("Benchmark CPU time, four scans, seconds", {p: _span(owasp_sum(p, "cpu_seconds")) for p in PRODUCTS}),
        ("Benchmark peak memory of the largest scan, MiB",
         {p: _span([max(max(owasp[s][p]["peak_rss_mib"]) for s in sections)]) for p in PRODUCTS}),
        ("Benchmark requests, four sections", {p: _span(owasp_sum(p, "requests")) for p in PRODUCTS}),
        ("Corpus scan time, seconds", {p: _span(corpus[p]["seconds"]) for p in PRODUCTS}),
        ("Corpus CPU time, seconds", {p: _span(corpus[p]["cpu_seconds"]) for p in PRODUCTS}),
        ("Corpus peak memory, MiB", {p: _span(corpus[p]["peak_rss_mib"]) for p in PRODUCTS}),
        ("Corpus requests", {p: _span(corpus[p]["requests"]) for p in PRODUCTS}),
    ]
    if dvwa:
        glance += [
            ("DVWA scan time, seconds", {p: _span(dvwa[p]["seconds"]) for p in PRODUCTS}),
            ("DVWA CPU time, seconds", {p: _span(dvwa[p]["cpu_seconds"]) for p in PRODUCTS}),
            ("DVWA peak memory, MiB", {p: _span(dvwa[p]["peak_rss_mib"]) for p in PRODUCTS}),
            ("DVWA requests", {p: _span(dvwa[p]["requests"]) for p in PRODUCTS}),
        ]
    runs = summary["runs"]
    glance.append(("Scans that completed", {p: f"{runs[p]['completed']} of {runs[p]['scans']}" for p in PRODUCTS}))
    lines = [f"| Measure | {NAMES['stock']} | {NAMES['wirezap']} |", "| --- | ---: | ---: |"]
    lines += [f"| {label} | {values['stock']} | {values['wirezap']} |" for label, values in glance]
    lines += ["", f"| Benchmark section | Cases (vulnerable, safe) | {NAMES['stock']}: found, false positives | "
              f"{NAMES['wirezap']}: found, false positives | {NAMES['stock']} score | {NAMES['wirezap']} score |",
              "| --- | --- | --- | --- | ---: | ---: |"]
    for section, label in OWASP_SECTIONS:
        s, w = owasp[section]["stock"], owasp[section]["wirezap"]
        lines.append(f"| {label} | {w['vulnerable']}, {w['safe']} | {_span(s['found'])}, {_span(s['false_positives'])} | "
                     f"{_span(w['found'])}, {_span(w['false_positives'])} | {_mean(s['score']):.3f} | "
                     f"{_mean(w['score']):.3f} |")
    lines += ["", f"| Corpus category | Seeded | {NAMES['stock']}: found, false positives | "
              f"{NAMES['wirezap']}: found, false positives | {NAMES['stock']} precision, recall | "
              f"{NAMES['wirezap']} precision, recall |", "| --- | ---: | --- | --- | --- | --- |"]
    for category, label in CORPUS_CATEGORIES:
        s, w = corpus["stock"]["categories"][category], corpus["wirezap"]["categories"][category]
        lines.append(f"| {label.split(', ')[1].capitalize()} | {w['seeded']} | {_span(s['found'])}, "
                     f"{_span(s['false_positives'])} | {_span(w['found'])}, {_span(w['false_positives'])} | "
                     f"{_mean(s['precision']):.3f}, {_mean(s['recall']):.3f} | "
                     f"{_mean(w['precision']):.3f}, {_mean(w['recall']):.3f} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    summarize_command = commands.add_parser("summarize")
    summarize_command.add_argument("rows", type=Path)
    summarize_command.add_argument("summary", type=Path)
    tables_command = commands.add_parser("tables")
    tables_command.add_argument("summary", type=Path)
    charts_command = commands.add_parser("charts")
    charts_command.add_argument("summary", type=Path)
    charts_command.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    if args.command == "summarize":
        try:
            summary = summarize(read_rows(args.rows))
        except (ValueError, KeyError) as error:
            # Nothing is written: a comparison that is incomplete or counts a scan twice is not summarized.
            print(f"refused: {error}", file=sys.stderr)
            return 2
        args.summary.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return 0
    summary = json.loads(args.summary.read_text(encoding="utf-8"))
    if args.command == "tables":
        sys.stdout.write(tables(summary))
        return 0
    args.directory.mkdir(parents=True, exist_ok=True)
    for name, svg in charts(summary, None).items():
        (args.directory / name).write_text(svg, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
