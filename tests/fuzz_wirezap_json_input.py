"""Fuzz bounded JSON decoding against Python's parser and independently measured structure.

Each input picks small structure limits, then either raw bytes or a generated document with
duplicate names, escapes, non-finite numbers, structural characters inside strings and
surrogate halves that may or may not pair up.
"""

import json
import math
import sys

import atheris

with atheris.instrument_imports():
    from tools.wirezap import json_input


LIMITS = ("MAX_JSON_DEPTH", "MAX_JSON_ITEMS", "MAX_JSON_CONTAINERS", "MAX_JSON_SLOTS")
BOM = b"\xef\xbb\xbf"
TRICKY = ['"', "\\", "[", "]", "{", "}", ",", ":", "\\u0022", "\u00e9", "\U0001f512", "\u2028", "\x7f",
          "\ud83d", "\ude00", "\udbff", "\udc00", "\\ud800"]
LONE = "Lone surrogate in JSON text"


class Constant:
    def __init__(self, name):
        self.name = name


def reference(raw):
    """Parse with no hooks that reject input, then check the documented rules separately."""
    text = raw.decode("utf-8")
    return json.loads(text, object_pairs_hook=lambda pairs: ("object", pairs), parse_constant=Constant)


def violations(value):
    if isinstance(value, Constant) or (type(value) is float and not math.isfinite(value)):
        return True
    if type(value) is tuple:
        names = [name for name, _ in value[1]]
        return len(set(names)) != len(names) or any(violations(item) for _, item in value[1])
    if type(value) is list:
        return any(violations(item) for item in value)
    return False


def lone(value):
    """Return whether any name or string still holds a surrogate after pairs were combined."""
    if type(value) is str:
        return any(0xD800 <= ord(c) <= 0xDFFF for c in value)
    if type(value) is tuple:
        return any(lone(name) or lone(item) for name, item in value[1])
    if type(value) is list:
        return any(lone(item) for item in value)
    return False


def measure(value, depth=1):
    """Return depth, containers, widest container and the sum of max(1, width) over containers."""
    if type(value) is tuple:
        items = [item for _, item in value[1]]
    elif type(value) is list:
        items = value
    else:
        return 0, 0, 0, 0
    deepest, containers, widest, slots = depth, 1, len(items), max(1, len(items))
    for item in items:
        d, c, w, s = measure(item, depth + 1)
        deepest, containers, widest, slots = max(deepest, d), containers + c, max(widest, w), slots + s
    return deepest, containers, widest, slots


def plain(value):
    if type(value) is tuple:
        return {name: plain(item) for name, item in value[1]}
    if type(value) is list:
        return [plain(item) for item in value]
    return value


def identical(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return list(left) == list(right) and all(identical(left[k], right[k]) for k in left)
    if type(left) is list:
        return len(left) == len(right) and all(map(identical, left, right))
    if type(left) is float:
        return left.hex() == right.hex()
    return left == right


def string(source):
    pieces = [source.PickValueInList(TRICKY) if source.ConsumeBool() else source.ConsumeUnicode(4)
              for _ in range(source.ConsumeIntInRange(0, 3))]
    text = "".join(pieces)
    if source.ConsumeBool():
        return json.dumps(text, ensure_ascii=source.ConsumeBool())
    # Spell every character as an escape so a quote or backslash never appears raw.
    spelling = "\\u{:04X}" if source.ConsumeBool() else "\\u{:04x}"
    return '"' + "".join(spelling.format(ord(c)) if ord(c) < 0x10000 else json.dumps(c)[1:-1] for c in text) + '"'


def document(source, depth=0):
    kind = source.ConsumeIntInRange(0, 9 if depth < 5 else 6)
    if kind == 0:
        return source.PickValueInList(["null", "true", "false", "NaN", "-Infinity", "1e999", "-0",
                                       "0.5e-400", "12345678901234567890", "-1.5E+3"])
    if kind in (1, 2):
        return str(source.ConsumeIntInRange(-10**6, 10**6))
    if kind == 3:
        return repr(source.ConsumeRegularFloat())
    if kind in (4, 5, 6):
        return string(source)
    space = source.PickValueInList(["", " ", "\n\t", "\r\n  "])
    members = []
    for _ in range(source.ConsumeIntInRange(0, 4)):
        if kind == 7:
            members.append(document(source, depth + 1))
        else:
            name = source.PickValueInList(['"a"', '"\\u0061"', '"b"', '""', string(source)])
            members.append(f"{name}{space}:{space}{document(source, depth + 1)}")
    body = f"{space},{space}".join(members)
    return f"[{space}{body}{space}]" if kind == 7 else f"{{{space}{body}{space}}}"


def decode(raw, **options):
    try:
        return "accepted", json_input.decode_json(raw, **options)
    except ValueError as error:
        return "rejected", str(error)


def fuzz_json_input(data):
    source = atheris.FuzzedDataProvider(data)
    limits = {name: source.ConsumeIntInRange(1, 8 if name != "MAX_JSON_SLOTS" else 24) for name in LIMITS}
    raw = document(source).encode("utf-8", "surrogatepass") if source.ConsumeBool() else source.ConsumeBytes(256)
    saved = {name: getattr(json_input, name) for name in LIMITS}
    for name, value in limits.items():
        setattr(json_input, name, value)
    try:
        outcome, value = decode(raw)
        permissive, kept = decode(raw, allow_lone_surrogates=True)
        try:
            parsed, valid = reference(raw), True
        except (ValueError, RecursionError):
            parsed, valid = None, False
        if not valid or violations(parsed):
            assert outcome == permissive == "rejected", raw
        else:
            depth, containers, widest, slots = measure(parsed)
            within = (depth <= limits["MAX_JSON_DEPTH"] and containers <= limits["MAX_JSON_CONTAINERS"]
                      and widest <= limits["MAX_JSON_ITEMS"] and slots <= limits["MAX_JSON_SLOTS"])
            if within:
                assert permissive == "accepted" and identical(kept, plain(parsed)), raw
                if lone(parsed):
                    assert outcome == "rejected" and value == LONE, raw
                else:
                    assert outcome == "accepted" and identical(value, plain(parsed)), raw
            else:
                assert outcome == permissive == "rejected", raw
                assert value == kept == "JSON structure limit exceeded", raw
        if not raw.startswith(BOM):
            assert decode(BOM + raw)[0] == "rejected"
            with_bom = decode(BOM + raw, allow_bom=True)
            assert with_bom[0] == outcome
            assert outcome == "rejected" or identical(with_bom[1], value)
    finally:
        for name, value in saved.items():
            setattr(json_input, name, value)


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_json_input, enable_python_coverage=True)
    atheris.Fuzz()
