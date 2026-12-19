#!/usr/bin/env python3
"""List the Jazzer fuzz tests of a source tree, one per line, or as a JSON matrix with --json.

Each @FuzzTest method is a target: <package>.<Class>.<method>, as Gradle's --tests takes it.
"""

import json
import pathlib
import re
import sys

FUZZ_TEST = re.compile(r"@FuzzTest\b[^;{]*?\bvoid\s+(\w+)\s*\(", re.S)
PACKAGE = re.compile(r"^package\s+([\w.]+);", re.M)


def targets(root):
    found = []
    for path in sorted(pathlib.Path(root).rglob("*.java")):
        text = path.read_text(encoding="utf-8")
        package = PACKAGE.search(text)
        for method in FUZZ_TEST.findall(text):
            cls = path.stem
            found.append({"test": f"{package.group(1)}.{cls}.{method}" if package else f"{cls}.{method}",
                          "name": f"{cls}-{method}"})
    return found


if __name__ == "__main__":
    as_json = "--json" in sys.argv[1:]
    roots = [a for a in sys.argv[1:] if a != "--json"] or ["zap/src/testFuzz/java"]
    found = [t for root in roots for t in targets(root)]
    if not found:
        sys.exit("No @FuzzTest methods found under " + ", ".join(roots))
    print(json.dumps(found) if as_json else "\n".join(t["test"] for t in found))
