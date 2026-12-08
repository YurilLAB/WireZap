"""Read bounded, unambiguous JSON evidence."""

import json
from math import isfinite
import re


# The browser recorder accepts up to 50,000 events. Budget their fields separately
# from their containing objects so that a normal full-length recording still fits.
MAX_JSON_DEPTH = 128
MAX_JSON_ITEMS = 65_536
MAX_JSON_CONTAINERS = 131_072
MAX_JSON_SLOTS = 1_048_576
_STRUCTURE = re.compile(rb'\\.|["{}\[\],]')


def _check_structure(raw, scale=1):
    """Bound the decoded graph before json.loads allocates lists, dicts and their values.

    A larger input may scale the container and slot budgets; depth and width stay fixed.
    """
    widths = []
    quoted = False
    containers = slots = 0
    for token in _STRUCTURE.finditer(raw):
        marker = token[0]
        if marker == b'"':
            quoted = not quoted
        elif quoted:
            # A backslash and the following byte form one match, including an escaped quote.
            continue
        elif marker in (b'{', b'['):
            containers += 1
            slots += 1
            if len(widths) >= MAX_JSON_DEPTH or containers > MAX_JSON_CONTAINERS * scale:
                raise ValueError("JSON structure limit exceeded")
            # Reserve a first item even for an empty container. Every additional
            # array element or object member in valid JSON requires one comma.
            widths.append(1)
        elif marker == b',' and widths:
            widths[-1] += 1
            slots += 1
            if widths[-1] > MAX_JSON_ITEMS:
                raise ValueError("JSON structure limit exceeded")
        elif marker in (b'}', b']') and widths:
            widths.pop()
        if slots > MAX_JSON_SLOTS * scale:
            raise ValueError("JSON structure limit exceeded")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ValueError("Non-finite JSON value")


def _finite_float(raw):
    value = float(raw)
    if not isfinite(value):
        raise ValueError("Non-finite JSON value")
    return value


def read_bytes(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Input exceeds the size limit")
    return data


def decode_json(raw, *, allow_bom=False, structure_scale=1):
    _check_structure(raw, structure_scale)
    return json.loads(
        raw.decode("utf-8-sig" if allow_bom else "utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
        parse_float=_finite_float,
    )
