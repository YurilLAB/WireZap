"""Fuzz the private review history as a state machine against an in-memory model.

Each input runs a short sequence of appends, retries, stale edits and damaged entries through
the library and the command line. After every step the directory must hold exactly the
entries the model expects, byte for byte, and each outcome must match its exit status.
"""

import contextlib
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

import atheris

with atheris.instrument_imports():
    from tools.wirezap import review
    from tools.wirezap.assessment import report_from_record

from test_wirezap_cli import assessment
from test_wirezap_har import archive, entry, record_for


SELECTOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
DECISIONS = ("confirmed", "dismissed", "needs_review")
CONFLICT = "Revision conflict. Read the current review before submitting another decision.\n"
FAILURE = "Could not record the review. Check the private inputs and directory.\n"
VALID_AUTHORS = ["alice", "bob", "Reviewer_2", "a" * 128, "CON"]
AUTHORS = [*VALID_AUTHORS, "", "-alice", "a" * 129, "al ice", "\N{LATIN SMALL LETTER A WITH ACUTE}lice",
           "alice\n", 7, None]
VALID_REASONS = ["Reviewed", "Recheck after the role change", "x" * 4096, "\U0001f512" * 4096,
                 "e\N{COMBINING ACUTE ACCENT}", "\N{ZERO WIDTH SPACE}"]
REASONS = [*VALID_REASONS, chr(0xD800), "r" + chr(0xDFFF), " ", "\t\n", "\N{NO-BREAK SPACE}", "x" * 4097, "\U0001f512" * 4097, 5, None, ["x"]]
BADLY_TYPED = [True, False, -1, 1.0, "1", None, 10**9, 10**9 - 1, 2**64]
# A rewritten entry is valid on its own; only the link in the entry after it can reveal it.
DAMAGE = ["junk", "foreign", "misfiled", "rewritten", "directory", "symlink"]
SCRATCH = "/dev/shm" if os.path.isdir("/dev/shm") else None


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Variant:
    def __init__(self, name, record, har=None, raw=None):
        self.name = name
        self.raw = json.dumps(record).encode() if raw is None else raw
        self.har = har
        self.report = report_from_record(json.loads(self.raw), har=har)

    def write(self, folder):
        """Write the private inputs for the command line. libFuzzer exits without cleanup,
        so each input keeps them in its own temporary directory."""
        path = folder / f"{self.name}.json"
        path.write_bytes(self.raw)
        if self.har is None:
            return path, None
        har_path = folder / f"{self.name}.har"
        har_path.write_bytes(self.har)
        return path, har_path


_base = assessment()
_capture = archive(entry())
_other = assessment()
_other["project_id"] = _other["coverage"]["project_id"] = "other-project"
for _row in (_other["findings"][0], _other["findings"][0]["evidence_checks"]["context"]):
    _row["project_id"] = "other-project"
VARIANTS = [
    Variant("plain", _base),
    Variant("spaced", _base, raw=json.dumps(_base).encode() + b"\n"),
    Variant("captured", record_for(_capture), har=_capture),
    Variant("other-project", _other),
]
FINDING = VARIANTS[0].report["findings"][0]["finding_id"]
ASSESSMENT_ID = VARIANTS[0].report["assessment_id"]
assert all(v.report["findings"][0]["finding_id"] == FINDING for v in VARIANTS[:3])
assert VARIANTS[3].report["findings"][0]["finding_id"] != FINDING


def strict_json(raw):
    """Independent reading of the documented input rules: UTF-8, unique names, finite numbers."""
    def unique(pairs):
        names = [name for name, _ in pairs]
        if len(set(names)) != len(names):
            raise ValueError("duplicate")
        return dict(pairs)

    def constant(_):
        raise ValueError("constant")

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=constant)
    # Inputs are at most 160 bytes, so their nesting stays below the 128-level structure limit.
    if any(type(item) is float and not math.isfinite(item) for item in walk(value)):
        raise ValueError("overflow")
    return value


def walk(value):
    yield value
    if type(value) is dict:
        for item in value.values():
            yield from walk(item)
    elif type(value) is list:
        for item in value:
            yield from walk(item)


def valid_edit(edit):
    if type(edit) is not dict or set(edit) != {"author", "decision", "reason", "expected_revision"}:
        return False
    author, reason, previous = edit["author"], edit["reason"], edit["expected_revision"]
    return (type(author) is str and SELECTOR.match(author) is not None
            and type(edit["decision"]) is str and edit["decision"] in DECISIONS
            and type(reason) is str and reason.strip() != "" and len(reason) <= 4096
            and not any(0xD800 <= ord(c) <= 0xDFFF for c in reason)
            and type(previous) is int and 0 <= previous < 10**9)


def entry_bytes(variant, edit, project="private-project-canary", revision=None, link=None):
    document = {"schema_version": 2, "revision": edit["expected_revision"] + 1 if revision is None else revision,
                "project_id": project, "assessment_id": ASSESSMENT_ID, "finding_id": FINDING,
                "assessment_sha256": sha(variant.raw), "previous_sha256": link, **edit}
    if variant.har is not None:
        document["har_sha256"] = sha(variant.har)
    return (json.dumps(document, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True)
            + "\n").encode("ascii")


class Model:
    def __init__(self, folder):
        self.folder = folder
        self.history = {}
        self.damaged = {}
        self.accepted = []
        self.inputs = {variant.name: variant.write(folder.parent) for variant in VARIANTS}

    def path(self, revision):
        return self.folder / f"{FINDING}.{revision}.json"

    def link(self, previous):
        return sha(self.history[previous]) if previous else None

    def intact(self, revision):
        """Every entry from revision down to 1 is present and has the bytes its successor recorded."""
        while revision > 1:
            expected = json.loads(self.history[revision])["previous_sha256"]
            revision -= 1
            if revision not in self.history or sha(self.history[revision]) != expected:
                return False
        return True

    def expect(self, variant, edit, folder_exists=True):
        if variant is VARIANTS[3] or not valid_edit(edit) or not folder_exists:
            return "error", None
        previous = edit["expected_revision"]
        if previous:
            if previous in self.damaged:
                return "error", None
            if previous not in self.history:
                return "conflict", None
            if not self.intact(previous):
                return "error", None
        target = previous + 1
        payload = entry_bytes(variant, edit, link=self.link(previous))
        if target in self.damaged:
            return ("error" if self.damaged[target] in ("directory", "symlink") else "conflict"), None
        if target in self.history:
            return ("accepted", target) if self.history[target] == payload else ("conflict", None)
        return "created", target

    def apply(self, outcome, variant, edit):
        if outcome[0] == "created":
            self.history[outcome[1]] = entry_bytes(variant, edit, link=self.link(edit["expected_revision"]))
        if outcome[0] in ("created", "accepted"):
            self.accepted.append((variant, dict(edit)))

    def damage(self, revision, kind, filler):
        path = self.path(revision)
        self.clear(revision)
        if kind == "junk":
            path.write_bytes(b"\x00" + filler)
        elif kind == "foreign":
            edit = {"author": "mallory", "decision": "dismissed", "reason": "forged",
                    "expected_revision": revision - 1}
            path.write_bytes(entry_bytes(VARIANTS[0], edit, project="other-project"))
        elif kind == "misfiled":
            edit = {"author": "mallory", "decision": "dismissed", "reason": "misfiled",
                    "expected_revision": revision}
            path.write_bytes(entry_bytes(VARIANTS[0], edit))
        elif kind == "rewritten":
            edit = {"author": "mallory", "decision": "dismissed", "reason": "rewritten",
                    "expected_revision": revision - 1}
            link = sha(self.history.get(revision - 1, b"")) if revision > 1 else None
            path.write_bytes(entry_bytes(VARIANTS[0], edit, link=link))
            path.chmod(0o600)
            self.history[revision] = path.read_bytes()
            return
        elif kind == "directory":
            path.mkdir()
        else:
            path.symlink_to(self.folder.parent / "outside-target")
        self.damaged[revision] = kind

    def clear(self, revision):
        path = self.path(revision)
        if path.is_dir() and not path.is_symlink():
            path.rmdir()
        elif path.is_symlink() or path.exists():
            path.unlink()
        self.history.pop(revision, None)
        self.damaged.pop(revision, None)

    def check(self):
        names = sorted(path.name for path in self.folder.iterdir())
        expected = sorted(self.path(r).name for r in (*self.history, *self.damaged))
        assert names == expected, (names, expected)
        assert not (self.folder.parent / "outside-target").exists()
        for revision, payload in self.history.items():
            path = self.path(revision)
            assert path.read_bytes() == payload
            assert review.read_review(path) == json.loads(payload)
            if os.name == "posix":
                assert stat.S_IMODE(path.lstat().st_mode) & 0o077 == 0


def run_cli(inputs, folder, stdin):
    record_path, har_path = inputs
    argv = [str(record_path), "--directory", str(folder), "--finding", FINDING]
    if har_path is not None:
        argv += ["--har", str(har_path)]
    out, err, saved = io.StringIO(), io.StringIO(), sys.stdin
    sys.stdin = io.TextIOWrapper(io.BytesIO(stdin))
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = review.main(argv)
    finally:
        sys.stdin = saved
    return code, out.getvalue(), err.getvalue()


def generate_edit(source, model):
    # Most edits are well formed so that the revision rules, not field validation, decide them.
    malformed = source.ConsumeIntInRange(0, 3) == 3
    latest = max(model.history, default=0)
    previous = source.PickValueInList([latest, latest, latest - 1 if latest else 0, latest + 1, 0,
                                       source.ConsumeIntInRange(0, 6), *(BADLY_TYPED if malformed else ())])
    if source.ConsumeBool():
        reason = source.ConsumeUnicode(12) if malformed else "r" + source.ConsumeUnicode(12)
    else:
        reason = source.PickValueInList(REASONS if malformed else VALID_REASONS)
    decisions = [*DECISIONS, "Confirmed", "", None, "rejected"] if malformed else list(DECISIONS)
    edit = {"author": source.PickValueInList(AUTHORS if malformed else VALID_AUTHORS),
            "decision": source.PickValueInList(decisions), "reason": reason, "expected_revision": previous}
    if malformed and source.ConsumeIntInRange(0, 3) == 0:
        edit["comment"] = "extra"
    if malformed and source.ConsumeIntInRange(0, 3) == 0:
        del edit[source.PickValueInList(sorted(edit))]
    return edit


def attempt(source, model, variant, edit, raw=None):
    # An exhausted provider returns 0, so short inputs use the real folder.
    folder_exists = source.ConsumeIntInRange(0, 31) != 31
    folder = model.folder if folder_exists else model.folder.parent / "mistyped"
    expected = model.expect(variant, edit, folder_exists) if raw is None else None
    if raw is not None:
        try:
            parsed = strict_json(raw)
        except (ValueError, RecursionError):
            expected = ("error", None)
        else:
            expected = model.expect(variant, parsed, folder_exists)
            edit = parsed
    if raw is None and source.ConsumeBool():
        try:
            outcome = ("created", review.append_review(folder, variant.raw, FINDING, edit, variant.har))
        except review.RevisionConflict:
            outcome = ("conflict", None)
        except (ValueError, OSError):
            outcome = ("error", None)
        if outcome[0] == "created" and expected[0] == "accepted":
            outcome = ("accepted", outcome[1])
        assert outcome == expected, (outcome, expected, edit)
    else:
        stdin = json.dumps(edit).encode() if raw is None else raw
        code, out, err = run_cli(model.inputs[variant.name], folder, stdin)
        if expected[0] in ("created", "accepted"):
            assert (code, out, err) == (0, f"Recorded revision {expected[1]}.\n", ""), (code, err)
        elif expected[0] == "conflict":
            assert (code, out, err) == (2, "", CONFLICT), (code, out, err, edit)
        else:
            assert (code, out, err) == (1, "", FAILURE), (code, out, err, edit)
    model.apply(expected, variant, edit)


def fuzz_review(data):
    source = atheris.FuzzedDataProvider(data)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
        model = Model(Path(directory) / "reviews")
        model.folder.mkdir(mode=0o700)
        # libFuzzer starts with very short inputs. Begin from a short accepted history so that they
        # also reach the link checks: an exhausted provider returns 0, which gives two entries.
        for _ in range(2 - source.ConsumeIntInRange(0, 2)):
            attempt(source, model, VARIANTS[0], {"author": "alice", "decision": "confirmed",
                                                 "reason": "Initial review",
                                                 "expected_revision": max(model.history, default=0)})
            model.check()
        for _ in range(source.ConsumeIntInRange(1, 8)):
            operation = source.ConsumeIntInRange(0, 9)
            variant = source.PickValueInList(VARIANTS[:3] * 4 + VARIANTS[3:])
            if operation <= 4 or (operation <= 6 and not model.accepted):
                attempt(source, model, variant, generate_edit(source, model))
            elif operation <= 6:
                # An exact retry, or a stale writer that changes one field of an earlier edit.
                old_variant, edit = source.PickValueInList(model.accepted)
                edit = dict(edit)
                if operation == 6:
                    field = source.PickValueInList(["decision", "reason", "author"])
                    edit[field] = {"decision": "needs_review", "reason": "Changed my mind",
                                   "author": "carol"}[field]
                attempt(source, model, old_variant if source.ConsumeBool() else variant, edit)
            elif operation == 7:
                kinds = DAMAGE if hasattr(os, "symlink") and os.name == "posix" else DAMAGE[:5]
                revision = source.ConsumeIntInRange(1, max(model.history, default=0) + 2)
                model.damage(revision, source.PickValueInList(kinds), source.ConsumeBytes(32))
            elif operation == 8:
                present = sorted((*model.history, *model.damaged))
                if present:
                    model.clear(source.PickValueInList(present))
            else:
                attempt(source, model, variant, None, raw=source.ConsumeBytes(160))
            model.check()
        if len(model.history) > 1:
            # Finally rewrite an entry below the latest, which only the next entry's link reveals,
            # and try to extend the history: the model expects a refusal unless the chain holds.
            model.damage(source.PickValueInList(sorted(model.history)[:-1]), "rewritten", b"")
            model.check()
            attempt(source, model, VARIANTS[0], {"author": "alice", "decision": "needs_review",
                                                 "reason": "Extend the history",
                                                 "expected_revision": max(model.history)})
            model.check()


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_review, enable_python_coverage=True)
    atheris.Fuzz()
