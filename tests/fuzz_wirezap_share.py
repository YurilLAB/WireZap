"""Fuzz recipient-visible report bytes across equivalent private assessment records."""

from collections import Counter
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import zipfile

import atheris

with atheris.instrument_imports():
    from tools.wirezap.assessment import report_from_record
    from tools.wirezap.comparison import compare_assessments
    from tools.wirezap.draft import draft_from_record
    from tools.wirezap.sharing import assessment_document, comparison_document, write_share

from test_wirezap_share import private_record


def verdict(observed):
    if observed is None:
        return "inconclusive"
    return "reproduced" if observed else "did_not_reproduce"


def state(row):
    return None if row is None else (row[2], verdict(row[3]))


def public_state(value):
    if value is None:
        return None
    assert set(value) == {"severity", "verification"}
    return value["severity"], value["verification"]


def check_groups(groups, expected, comparison):
    actual = {}
    for row in groups:
        fields = {"before", "after"} if comparison else {"severity", "verification"}
        assert set(row) == (fields | {"rule_id", "count"})
        if comparison:
            key = (row["rule_id"], public_state(row["before"]), public_state(row["after"]))
        else:
            key = (row["rule_id"], row["severity"], row["verification"])
        assert key not in actual and type(row["count"]) is int and row["count"] > 0
        actual[key] = row["count"]
    assert actual == expected


def fuzz_share(data):
    source = atheris.FuzzedDataProvider(data)
    kind = source.PickValueInList(["assessment", "comparison", "finding"])
    package = source.ConsumeIntInRange(0, 15) == 0
    ready = source.ConsumeBool()
    before, after = {}, {}
    # Use the same rule for different identities so accidental merging or splitting is visible.
    for slot in range(source.ConsumeIntInRange(0, 5)):
        rule = source.ConsumeIntInRange(1, 3)
        for side in (before, after):
            if source.ConsumeBool():
                severity = source.PickValueInList(["low", "medium", "high"])
                observed = source.PickValueInList([True, False, None])
                side[slot] = (slot, rule, severity, observed)
    marker = "PRIVATE-METADATA/" + source.ConsumeUnicodeNoSurrogates(32)
    if kind == "finding" and not before:
        before[0] = (0, 1, "low", None)

    copies = []
    for label, reverse in (("private-one", False), ("private-two", True)):
        records = []
        for rows, run in ((before, "before"), (after, "after")):
            ordered = list(rows.values())
            if reverse:
                ordered.reverse()
            record = private_record(label, run, ordered)
            record["coverage"]["browser_ready"] = ready
            for obj in (record, record["coverage"], *record["findings"]):
                obj["metadata"] = {"author": marker, "comment": [marker, label]}
            records.append(record)
        baseline, current = records
        if kind == "finding":
            # Pin selection by its private target, independent of the source row ordering.
            selected = min(before)
            single = dict(baseline, findings=[r for r in baseline["findings"]
                                              if r["target_id"] == f"{label}-{selected}"])
            ref = report_from_record(single)["findings"][0]["finding_id"]
            draft, limited = draft_from_record(baseline, ref, redacted=True)
            row = before[selected]
            assert limited == (not ready or row[3] is None)
            phrase = {True: "checks reproduced", False: "did not reproduce", None: "were inconclusive"}
            assert phrase[row[3]] in draft and f"rule {row[1]}" in draft
            assert ref[4:16] not in draft
            content = draft.encode()
        elif kind == "assessment":
            document = assessment_document(report_from_record(baseline))
            assert set(document) == {"schema_version", "report_type", "coverage", "findings"}
            assert document["coverage"] == {
                "expected": 1, "reached": 1, "status": "complete" if ready else "incomplete",
            }
            expected = Counter((row[1], *state(row)) for row in before.values())
            check_groups(document["findings"], expected, False)
            content = json.dumps(document, sort_keys=True).encode()
        else:
            document = comparison_document(compare_assessments(baseline, current))
            assert set(document) == {
                "schema_version", "report_type", "before", "after", "comparison_limits", "findings",
            }
            expected = Counter(((before.get(slot) or after[slot])[1],
                                state(before.get(slot)), state(after.get(slot)))
                               for slot in before.keys() | after.keys())
            check_groups(document["findings"], expected, True)
            content = json.dumps(document, sort_keys=True).encode()
        for secret in (b"PRIVATE-METADATA", b"private-", b"wza1-", b"wz1-"):
            assert secret not in content
        if package:
            with TemporaryDirectory() as directory:
                write_share(Path(directory), kind, content)
                raw = (Path(directory) / f"wirezap-{kind}.zip").read_bytes()
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                member, = archive.infolist()
                assert member.date_time == (1980, 1, 1, 0, 0, 0)
                assert archive.comment == member.comment == member.extra == b""
                assert archive.read(member) == content
            content = raw
        copies.append(content)
    assert copies[0] == copies[1]


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_share, enable_python_coverage=True)
    atheris.Fuzz()
