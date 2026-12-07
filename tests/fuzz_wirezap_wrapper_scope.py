"""Fuzz the Automation Framework exclusion syntax with an independent token generator."""

from pathlib import Path
import re
import sys

import atheris

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docker"))
with atheris.instrument_imports():
    from zap_scope import MAX_PATTERN_CHARS, af_scope_pattern_supported


# Each pair contains a fixed-width expression and one character it accepts.
ATOMS = (("a", "a"), ("/", "/"), ("7", "7"), (".", "x"), (r"\.", "."),
         (r"\?", "?"), (r"\[", "["), (r"\^", "^"), (r"\\", "\\"), (",", ","))


def test_one_input(data):
    if not data:
        return
    flags = data[0]
    pairs = [ATOMS[n % len(ATOMS)] for n in data[1:513]]
    middle = (sum(data[:9]) % (len(pairs) + 1))
    prefix = "".join(atom for atom, _ in pairs[:middle])
    suffix = "".join(atom for atom, _ in pairs[middle:])
    wildcard = ".*" if flags & 1 else ""
    expression = ("^" if flags & 2 else "") + prefix + wildcard + suffix + ("$" if flags & 4 else "")
    if af_scope_pattern_supported(expression) != (len(expression) <= MAX_PATTERN_CHARS):
        raise AssertionError("Wrong result for generated in-grammar expression")
    if len(expression) <= MAX_PATTERN_CHARS:
        example = "".join(c for _, c in pairs[:middle]) + ("help" if wildcard else "")
        example += "".join(c for _, c in pairs[middle:])
        if re.fullmatch(expression, example) is None:
            raise AssertionError("Accepted expression failed its constructed example")
    # All of these tokens are outside the supported Java-plan grammar.
    token = ("(x)", "[abc]", "a|b", r"\d", "${name}", "a+", ".*.*", "é")[flags % 8]
    if af_scope_pattern_supported(prefix + token + suffix):
        raise AssertionError("Unsupported plan expression was accepted")


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
