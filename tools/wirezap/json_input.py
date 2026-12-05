"""Read bounded, unambiguous JSON evidence."""

import json
from math import isfinite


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


def decode_json(raw, *, allow_bom=False):
    return json.loads(
        raw.decode("utf-8-sig" if allow_bom else "utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
        parse_float=_finite_float,
    )
