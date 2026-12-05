"""Optional structured Atheris check for redaction and finding selection in issue drafts."""

import hashlib
import json
import re
import sys

import atheris

with atheris.instrument_imports():
    from tools.wirezap.draft import draft_from_record

from fuzz_wirezap_comparison import assessment


def reference(prefix, identity):
    encoded = json.dumps(identity, separators=(",", ":")).encode("ascii")
    return prefix + hashlib.sha256(encoded).hexdigest()


PROJECT = "private-project-canary"
ASSESSMENT = reference("wza1-", ["wirezap-assessment-v1", PROJECT, "private-draft-canary"])
FINDINGS = {
    rule: reference("wz1-", [
        "wirezap-finding-v1", PROJECT, "private-target-canary", rule,
        "", "GET", "private-route-canary", "",
    ])
    for rule in range(1, 6)
}
OUTCOMES = {
    "reproduced": "The recorded checks reproduced the finding.",
    "did_not_reproduce": "The recorded checks did not reproduce the finding in this assessment.",
    "inconclusive": "The recorded checks were inconclusive.",
}


def fuzz_draft(data):
    source = atheris.FuzzedDataProvider(data)
    selected = source.ConsumeIntInRange(1, 5)
    truncated = source.ConsumeBool()
    duplicate = source.ConsumeBool()
    reverse = source.ConsumeBool()
    record, expected, coverage, har, _ = assessment(source, "draft")
    marker = "FZ-PVT:" + source.ConsumeUnicodeNoSurrogates(80)
    record["notes"] = marker
    record["coverage"]["notes"] = marker
    for finding in record["findings"]:
        finding.update({"title": marker, "evidence": marker, "verification": "reproduced"})
    if reverse:
        record["findings"].reverse()
    if duplicate and record["findings"]:
        record["findings"].append(record["findings"][0])

    finding_id = FINDINGS[selected]
    if truncated:
        finding_id = finding_id[:-1]
    must_reject = truncated or selected not in expected or duplicate
    try:
        draft, limited = draft_from_record(record, finding_id, har=har)
    except ValueError as error:
        assert must_reject
        assert marker not in str(error)
        return

    assert not must_reject
    row = expected[selected]
    assert draft.splitlines()[0] == f"Review WireZap finding {finding_id[4:16]} for rule {selected}"
    assert f"Reported severity is {row['severity']}." in draft
    assert re.findall(r"wza1-[0-9a-f]{64}", draft) == [ASSESSMENT]
    assert re.findall(r"wz1-[0-9a-f]{64}", draft) == [FINDINGS[selected]]
    assert {name for name, text in OUTCOMES.items() if text in draft} == {row["verification"]}
    assert f"Assessment coverage is {coverage['status']}" in draft
    assert f"({coverage['reached']}/{coverage['expected']} expected routes reached)" in draft
    assert limited == (coverage["status"] == "incomplete" or row["verification"] == "inconclusive")
    assert "private-" not in draft and marker not in draft
    assert re.fullmatch(r"[A-Za-z0-9 ./()\n-]+", draft)


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_draft, enable_python_coverage=True)
    atheris.Fuzz()
