"""Fuzz the manual ticket handoff ledger as a state machine against an in-memory model.

Each input prepares, records and checks handoffs for two findings whose recipient drafts are
identical, across tracker aliases that differ only in case, with crafted ticket IDs, altered
approvals and damaged ledger files. The ledger must hold exactly the files the model expects.
"""

import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import zipfile

import atheris

with atheris.instrument_imports():
    from tools.wirezap import handoff
    from tools.wirezap.assessment import report_from_record
    from tools.wirezap.draft import draft_from_record
    from tools.wirezap.sharing import write_recipient_zip

from test_wirezap_cli import assessment
from test_wirezap_har import archive, entry, record_for


ALNUM = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
CONFLICT = "A different handoff already exists. Check its local status and the tracker.\n"
FAILURE = "Could not complete the handoff. Check the local inputs and private directory.\n"
SCRATCH = "/dev/shm" if os.path.isdir("/dev/shm") else None
VALID_DESTINATIONS = ["board-A", "board-a", "CON", "nul", "x" * 128, "engineering"]
DESTINATIONS = [*VALID_DESTINATIONS, "", "a b", "../board", "b\N{LATIN SMALL LETTER O WITH DIAERESIS}rd",
                "x" * 129, ".board", "-board"]
VALID_TICKETS = ["ENG-42", "eng-42", "42", "T_1", "x" * 128, "CON"]
TICKETS = [*VALID_TICKETS, "", "#42", "owner/repo#42", "ENG 42", "../42", "ENG-42\n",
           "\N{CYRILLIC CAPITAL LETTER IE}NG-42", "x" * 129, "-1", "ENG-42\N{ZERO WIDTH SPACE}"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True) + "\n").encode()


def selector(value):
    return (1 <= len(value) <= 128 and value[0] in ALNUM and all(c in ALNUM or c in "_-" for c in value))


class Evidence:
    def __init__(self, name, record, har=None, raw=None):
        self.name = name
        self.raw = json.dumps(record).encode() if raw is None else raw
        self.har = har
        self.findings = [row["finding_id"] for row in report_from_record(record, har=har)["findings"]]
        self.approved = {}
        for finding in self.findings:
            draft, _ = draft_from_record(record, finding, har=har, redacted=True)
            stream = io.BytesIO()
            write_recipient_zip(stream, "finding", (draft + "\n").encode())
            self.approved[finding] = stream.getvalue()


_record = assessment()
_second = copy.deepcopy(_record["findings"][0])
_second["evidence_checks"]["context"]["route_id"] = _second["route_id"] = "second-route"
_record["findings"].append(_second)
_capture = archive(entry())
EVIDENCE = [
    Evidence("two-findings", _record),
    Evidence("spaced", _record, raw=json.dumps(_record).encode() + b" "),
    Evidence("captured", record_for(_capture), har=_capture),
]
# The capture covers only the original route; the second finding exists only without it.
FIRST, = EVIDENCE[2].findings
SECOND, = set(EVIDENCE[0].findings) - {FIRST}
assert EVIDENCE[0].approved[FIRST] == EVIDENCE[0].approved[SECOND]
FINDINGS = [FIRST, SECOND, FIRST, SECOND]
BAD_FINDINGS = [FIRST.upper(), FIRST[:-1], "wz1-" + "g" * 64, "../" + FIRST, FIRST + "\n", ""]


def stem(destination, finding):
    return "wzh1-" + sha(canonical([destination, finding]))


class Ledger:
    def __init__(self, folder):
        self.folder = folder
        self.files = {}

    def expect_receipt(self, key, reservation, created):
        receipt = self.files.get(f"{key}.ticket.json")
        if receipt is None:
            return "ok", {"status": "prepared" if created else "pending", "ticket": None}
        try:
            document = json.loads(receipt)
        except ValueError:
            return "error", None
        if (type(document) is not dict or set(document) != {"reservation_sha256", "ticket"}
                or document["reservation_sha256"] != sha(reservation)
                or type(document["ticket"]) is not str or not selector(document["ticket"])):
            return "error", None
        return "ok", {"status": "recorded", "ticket": document["ticket"]}

    def expect(self, action, destination, finding, ticket=None, prepared=None):
        if not selector(destination) or finding not in (FIRST, SECOND):
            return "error", None
        key = stem(destination, finding)
        reservation_name = f"{key}.prepared.json"
        current = self.files.get(reservation_name)
        if action == "prepare":
            if prepared is None:
                return "error", None
            if current is not None and current != prepared:
                return "conflict", None
            created = current is None
            self.files[reservation_name] = prepared
            return self.expect_receipt(key, prepared, created)
        if current is None or not self.valid_reservation(current, destination, finding):
            return "error", None
        if action == "status":
            return self.expect_receipt(key, current, False)
        if not selector(ticket):
            return "error", None
        receipt = canonical({"reservation_sha256": sha(current), "ticket": ticket})
        existing = self.files.setdefault(f"{key}.ticket.json", receipt)
        return ("ok", {"status": "recorded", "ticket": ticket}) if existing == receipt else ("conflict", None)

    @staticmethod
    def valid_reservation(raw, destination, finding):
        try:
            document = json.loads(raw)
        except ValueError:
            return False
        return (type(document) is dict and document.get("destination") == destination
                and document.get("finding_id") == finding and len(document) == 7)

    def check(self):
        names = sorted(path.name for path in self.folder.iterdir())
        assert names == sorted(self.files), (names, sorted(self.files))
        assert len({name.casefold() for name in names}) == len(names)
        for name, data in self.files.items():
            path = self.folder / name
            assert path.read_bytes() == data
            if os.name == "posix":
                assert path.lstat().st_mode & 0o077 == 0


def expected_reservation(evidence, finding, destination, approved, with_har):
    """Build the reservation from the approved archive's own bytes, or None when prepare must fail."""
    if finding not in evidence.findings or with_har != (evidence.har is not None):
        return None
    if approved != evidence.approved[finding]:
        return None
    with zipfile.ZipFile(io.BytesIO(approved)) as recipient:
        draft = recipient.read("finding.txt")
    return canonical({
        "schema_version": 1, "finding_id": finding, "destination": destination,
        "assessment_sha256": sha(evidence.raw), "har_sha256": sha(evidence.har) if with_har else None,
        "draft_sha256": sha(draft), "archive_sha256": sha(approved),
    })


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = handoff.main(argv)
    return code, out.getvalue(), err.getvalue()


def approval(source, evidence, finding):
    choice = source.ConsumeIntInRange(0, 11)
    exact = evidence.approved.get(finding, EVIDENCE[0].approved[FIRST])
    if choice <= 8:
        return exact
    if choice == 9:
        return exact[:-1]
    if choice == 10:
        data = bytearray(exact)
        position = source.ConsumeIntInRange(0, len(data) - 1)
        data[position] ^= source.ConsumeIntInRange(1, 255)
        return bytes(data)
    return exact + b"\x00" * (64 * 1024)


def fuzz_handoff(data):
    source = atheris.FuzzedDataProvider(data)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
        root = Path(directory)
        ledger = Ledger(root / "ledger")
        ledger.folder.mkdir(mode=0o700)
        approved_path = root / "approved.zip"
        # libFuzzer exits without cleanup, so private inputs live in each input's directory.
        for evidence in EVIDENCE:
            (root / f"{evidence.name}.json").write_bytes(evidence.raw)
            if evidence.har is not None:
                (root / f"{evidence.name}.har").write_bytes(evidence.har)
        used = []
        for _ in range(source.ConsumeIntInRange(1, 10)):
            operation = source.ConsumeIntInRange(0, 9)
            if used and source.ConsumeIntInRange(0, 3):
                # Mostly revisit a handoff that already exists, so later steps see its state.
                destination, finding = source.PickValueInList(used)
            else:
                finding = source.PickValueInList(FINDINGS if source.ConsumeIntInRange(0, 7) else BAD_FINDINGS)
                destination = source.PickValueInList(
                    VALID_DESTINATIONS if source.ConsumeIntInRange(0, 5) else DESTINATIONS)
            common = [f"--finding={finding}", f"--destination={destination}", f"--directory={ledger.folder}"]
            if operation <= 3:
                evidence = source.PickValueInList(EVIDENCE)
                with_har = (evidence.har is not None) == (source.ConsumeIntInRange(0, 7) != 0)
                approved = approval(source, evidence, finding)
                approved_path.write_bytes(approved)
                argv = ["prepare", str(root / f"{evidence.name}.json"), *common, f"--approved-zip={approved_path}"]
                if with_har:
                    argv.append(f"--har={root / evidence.name}.har")
                prepared = expected_reservation(evidence, finding, destination, approved, with_har)
                expected = ledger.expect("prepare", destination, finding, prepared=prepared)
            elif operation <= 5:
                argv = ["status", *common]
                expected = ledger.expect("status", destination, finding)
            elif operation <= 8:
                ticket = source.PickValueInList(VALID_TICKETS if source.ConsumeIntInRange(0, 3) else TICKETS)
                argv = ["record", *common, f"--ticket={ticket}"]
                expected = ledger.expect("record", destination, finding, ticket=ticket)
            else:
                if ledger.files:
                    name = source.PickValueInList(sorted(ledger.files))
                    junk = b"\x00" + source.ConsumeBytes(24) if source.ConsumeBool() else b'{"ticket":"T-1"}'
                    (ledger.folder / name).write_bytes(junk)
                    ledger.files[name] = junk
                ledger.check()
                continue
            code, out, err = run(argv)
            outcome, result = expected
            if f"{stem(destination, finding)}.prepared.json" in ledger.files:
                used.append((destination, finding))
            if outcome == "ok":
                assert (code, out, err) == (0, json.dumps(result, indent=2, sort_keys=True) + "\n", ""), (
                    code, out, err, argv, result)
            elif outcome == "conflict":
                assert (code, out, err) == (2, "", CONFLICT), (code, out, err, argv)
            else:
                assert (code, out, err) == (1, "", FAILURE), (code, out, err, argv)
            ledger.check()


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_handoff, enable_python_coverage=True)
    atheris.Fuzz()
