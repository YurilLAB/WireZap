"""Fuzz the evidence check for a saved decision against an independent reading of the review.

Each input saves a real review, optionally damages its bytes or name, then supplies the
assessment and capture as matching, altered, oversized, missing, linked or non-regular files.
The JSON statuses and exit status must follow from byte equality with the recorded digests.
"""

import contextlib
import hashlib
import io
import json
import math
import os
from pathlib import Path
import sys
import tempfile

import atheris

with atheris.instrument_imports():
    from tools.wirezap import review_evidence
    from tools.wirezap.review import append_review

from fuzz_wirezap_review import FINDING, VARIANTS


HEX = frozenset("0123456789abcdef")
ALNUM = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
FIELDS = {"schema_version", "revision", "project_id", "assessment_id", "finding_id", "assessment_sha256",
          "author", "decision", "reason", "expected_revision"}
FAILURE = "Could not check evidence. Check the numbered review and supplied inputs.\n"
STATES = ["matches", "matches", "changed", "missing", "directory", "symlink", "dangling", "none"]
SCRATCH = "/dev/shm" if os.path.isdir("/dev/shm") else None
if hasattr(os, "mkfifo"):
    STATES.append("fifo")


def saved_review(variant, decision):
    with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
        edit = {"author": "private-author-canary", "decision": decision,
                "reason": "private-reason-canary", "expected_revision": 0}
        append_review(Path(directory), variant.raw, FINDING, edit, variant.har)
        return (Path(directory) / f"{FINDING}.1.json").read_bytes()


TEMPLATES = [(variant, saved_review(variant, decision))
             for variant in VARIANTS[:3] for decision in ("confirmed", "dismissed", "needs_review")]


def selector(value):
    return (type(value) is str and 1 <= len(value) <= 128 and value[0] in ALNUM
            and all(c in ALNUM or c in "_-" for c in value))


def digest(value, prefix=""):
    return (type(value) is str and value.startswith(prefix) and len(value) == len(prefix) + 64
            and set(value[len(prefix):]) <= HEX)


def reject(constant):
    raise ValueError(constant)


def independent_review(raw, name):
    """Return the entry only if it meets every documented rule for a numbered revision."""
    def unique(pairs):
        if len({key for key, _ in pairs}) != len(pairs):
            raise ValueError("duplicate")
        return dict(pairs)

    if len(raw) > 64 * 1024:
        return None
    try:
        entry = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)
    except (ValueError, RecursionError):
        return None
    if type(entry) is not dict or set(entry) not in (FIELDS, FIELDS | {"har_sha256"}):
        return None
    if any(type(v) is float and not math.isfinite(v) for v in entry.values()):
        return None
    previous, revision, reason = entry["expected_revision"], entry["revision"], entry["reason"]
    checks = (
        type(entry["schema_version"]) is int and entry["schema_version"] == 1,
        selector(entry["author"]) and selector(entry["project_id"]),
        type(entry["decision"]) is str and entry["decision"] in ("confirmed", "dismissed", "needs_review"),
        type(reason) is str and reason.strip() != "" and len(reason) <= 4096,
        type(previous) is int and 0 <= previous < 10**9,
        type(revision) is int and revision == (previous + 1 if type(previous) is int else None),
        digest(entry["finding_id"], "wz1-") and digest(entry["assessment_id"], "wza1-"),
        digest(entry["assessment_sha256"]) and ("har_sha256" not in entry or digest(entry["har_sha256"])),
    )
    if not all(checks) or name != f"{entry['finding_id']}.{revision}.json":
        return None
    return entry


def mutate(source, raw):
    data = bytearray(raw)
    for _ in range(source.ConsumeIntInRange(0, 3)):
        kind = source.ConsumeIntInRange(0, 4)
        position = source.ConsumeIntInRange(0, max(len(data) - 1, 0))
        if kind == 0 and data:
            data[position] = source.ConsumeIntInRange(0, 255)
        elif kind == 1 and data:
            del data[position]
        elif kind == 2:
            data.insert(position, source.ConsumeIntInRange(0, 255))
        elif kind == 3:
            # Change one digest digit: the review stays valid but no longer matches the file.
            hexes = [i for i in range(len(data)) if 0x30 <= data[i] <= 0x39]
            if hexes:
                index = hexes[position % len(hexes)]
                data[index] = 0x30 + (data[index] - 0x30 + 1) % 10
        else:
            old, new = source.PickValueInList([(b'"revision": 1', b'"revision": 2'),
                                               (b'"dismissed"', b'"confirmed"'),
                                               (b'"schema_version": 1', b'"schema_version": true'),
                                               (b'"expected_revision": 0', b'"expected_revision": 0.0')])
            data = bytearray(bytes(data).replace(old, new, 1))
    return bytes(data)


def supply(source, folder, label, original, state):
    path = folder / label
    if state == "none":
        return None, None
    if state in ("matches", "symlink"):
        target = folder / f"{label}-target" if state == "symlink" else path
        target.write_bytes(original)
        if state == "symlink":
            path.symlink_to(target)
        return path, original
    if state == "changed":
        data = mutate(source, original) if source.ConsumeBool() else source.ConsumeBytes(48)
        path.write_bytes(data)
        return path, data
    if state == "directory":
        path.mkdir()
    elif state == "fifo":
        os.mkfifo(path)
    elif state == "dangling":
        path.symlink_to(folder / f"{label}-gone")
    return path, None


def status(path, data, expected, limit):
    if expected is None:
        return "not_recorded"
    if path is None:
        return "not_supplied"
    if data is None:
        return "unreadable" if path.exists() or path.is_dir() else "missing"
    return "matches" if len(data) <= limit and hashlib.sha256(data).hexdigest() == expected else "changed"


def fuzz_review_evidence(data):
    source = atheris.FuzzedDataProvider(data)
    variant, original = source.PickValueInList(TEMPLATES)
    raw = mutate(source, original) if source.ConsumeIntInRange(0, 2) == 0 else original
    revision = source.PickValueInList([1] * 7 + [2])
    name = source.PickValueInList([f"{FINDING}.{revision}.json"] * 7 + [".wirezap-copy"])
    # A capture for a review saved without one is an error, so supply it only occasionally.
    states = [source.PickValueInList(STATES),
              source.PickValueInList(STATES if variant.har is not None else ["none"] * 24 + STATES)]
    limits = [source.PickValueInList([len(original), len(original), len(original) - 1, len(original) + 1])
              for original in (variant.raw, variant.har or b"")]
    if os.name != "posix":
        states = ["none" if state in ("symlink", "dangling", "fifo") else state for state in states]
    saved = review_evidence.MAX_INPUT_BYTES, review_evidence.MAX_HAR_BYTES
    with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
        folder = Path(directory)
        review_path = folder / name
        review_path.write_bytes(raw)
        record_path, record_data = supply(source, folder, "private-assessment", variant.raw, states[0])
        har_path, har_data = supply(source, folder, "private-capture", variant.har or b"{}", states[1])
        argv = [str(review_path)]
        if record_path is not None:
            argv += ["--record", str(record_path)]
        if har_path is not None:
            argv += ["--har", str(har_path)]
        review_evidence.MAX_INPUT_BYTES, review_evidence.MAX_HAR_BYTES = limits
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = review_evidence.main(argv)
        finally:
            review_evidence.MAX_INPUT_BYTES, review_evidence.MAX_HAR_BYTES = saved
        assert review_path.read_bytes() == raw
        assert "canary" not in out.getvalue() + err.getvalue()
        entry = independent_review(raw, name)
        if entry is None or ("har_sha256" not in entry and har_path is not None):
            assert (code, out.getvalue(), err.getvalue()) == (1, "", FAILURE), (code, raw, name)
            return
        evidence = {
            "assessment": status(record_path, record_data, entry["assessment_sha256"], limits[0]),
            "har": status(har_path, har_data, entry.get("har_sha256"), limits[1]),
        }
        expected = {"schema_version": 1, "revision": entry["revision"], "decision": entry["decision"],
                    "evidence": evidence}
        text = json.dumps(expected, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
        assert (out.getvalue(), err.getvalue()) == (text, ""), (out.getvalue(), text, err.getvalue())
        determinate = all(value in ("matches", "not_recorded") for value in evidence.values())
        assert code == (0 if determinate else 3)
        if raw == original and name.endswith(".1.json") and states[0] == "matches" and limits[0] >= len(variant.raw):
            assert evidence["assessment"] == "matches"


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_review_evidence, enable_python_coverage=True)
    atheris.Fuzz()
