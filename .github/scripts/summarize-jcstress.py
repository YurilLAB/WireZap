#!/usr/bin/env python3
"""Summarize a jcstress HTML report (its index.html) as Markdown for a GitHub step summary.

Usage: summarize-jcstress.py <report directory>
"""

import html
import pathlib
import re
import sys

ROW = re.compile(
    r'<tr class="cell\d">\s*<td>(?:&nbsp;)*<a href="[^"]+">([^<]+)</a></td>\s*'
    r'<td>([^<]*)(?:<sup>(\d+)</sup>)?</td>\s*<td class="(\w+)">([^<]*)</td>\s*'
    r'<td class="(\w*)">([^<]*)</td>',
    re.S)


def main(argv):
    index = pathlib.Path(argv[0]) / "index.html"
    if not index.is_file():
        print("## jcstress\n\nNo report was written: the run did not start or did not finish.")
        return 0
    # The index lists a test once in its section (failed, interesting) and once with all the
    # tests: one row each.
    rows = list({r[0]: r for r in ROW.findall(index.read_text(encoding="utf-8"))}.values())
    out = ["## jcstress", "", "| Test | Samples | Result | Interesting |", "|---|---:|---|---|"]
    failed = 0
    for name, base, power, _, result, _, interesting in rows:
        samples = f"{base}^{power}" if power else base
        result = html.unescape(result).strip() or "?"
        failed += result != "PASSED"
        test = name.rsplit(".", 2)
        out.append(f"| `{test[-2]}.{test[-1]}` | {samples} | {result} | {html.unescape(interesting).strip()} |")
    out.insert(2, f"{len(rows) - failed} of {len(rows)} tests passed."
               + (" An *interesting* outcome is one a control test expects: it shows the race the"
                  " tested code prevents." if any(r[6].strip() for r in rows) else ""))
    out.insert(3, "")
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
