"""Fuzz finding verification directly and through the assessment command.

Each input builds recorded checks of mixed types, optionally binds them to a finding with a
matching or subtly different context, and compares the verdict, its reasons and the command's
exit status with the documented rules.
"""

import contextlib
import copy
import io
import json
import os
import sys
import tempfile

import atheris

with atheris.instrument_imports():
    from tools.wirezap.__main__ import main
    from tools.wirezap.assessment import report_from_record
    from tools.wirezap.verification import verify_finding

from test_wirezap_cli import assessment


PREREQUISITES = {
    "target_matched": "target_not_confirmed", "scope_matched": "scope_not_confirmed",
    "identity_matched": "identity_not_confirmed", "rule_matched": "rule_not_confirmed",
    "rule_executed": "rule_execution_not_confirmed", "processing_complete": "processing_not_confirmed",
    "response_verified": "response_not_confirmed",
}
ORDER = [*PREREQUISITES.values(), "successful_response_not_confirmed", "origin_response_not_confirmed",
         "complete_response_not_confirmed",
         "evidence_observation_not_confirmed"]
CHECK_VALUES = [True, True, True, True, False, None, 1, 0, "true", 1.0, [], {}]
STATUSES = [200, 200, 204, 299, 203, 206, 226, 199, 300, 404, -1, 2**63, True, 200.0, "200", None]
OBSERVED = [True, False, True, False, None, 0, 1, "false", {}]
CONTEXT_CHANGES = [("rule_id", True), ("rule_id", "1"), ("rule_id", 1.0), ("rule_id", 2),
                   ("method", "get"), ("target_id", "other-target"), ("run_id", "other-run"),
                   ("variant", None), ("variant", "v2"), ("input_id", "i2"), ("variant", "")]
SCRATCH = "/dev/shm" if os.path.isdir("/dev/shm") else None


def documented_verdict(data):
    """The rules in assessment-evidence.md: every prerequisite exactly true, a complete 2xx
    response, and an explicit boolean observation; otherwise inconclusive with every blocker."""
    reasons = {reason for key, reason in PREREQUISITES.items() if data.get(key, None) is not True}
    status = data.get("response_status")
    if isinstance(status, bool) or not isinstance(status, int) or not 200 <= status < 300:
        reasons.add("successful_response_not_confirmed")
    elif status == 203:
        reasons.add("origin_response_not_confirmed")
    elif status in (206, 226):
        reasons.add("complete_response_not_confirmed")
    if not isinstance(data.get("evidence_observed"), bool):
        reasons.add("evidence_observation_not_confirmed")
    if reasons:
        return {"result": "inconclusive", "reasons": [reason for reason in ORDER if reason in reasons]}
    return {"result": "reproduced" if data["evidence_observed"] else "did_not_reproduce", "reasons": []}


def random_value(source, key):
    if key == "response_status":
        return source.PickValueInList(STATUSES) if source.ConsumeBool() else source.ConsumeIntInRange(100, 599)
    return source.PickValueInList(OBSERVED if key == "evidence_observed" else CHECK_VALUES)


def checks(source):
    keys = [*PREREQUISITES, "response_status", "evidence_observed"]
    if source.ConsumeBool():
        # Start from complete evidence and break a few fields, so determinate verdicts are common.
        data = {**dict.fromkeys(PREREQUISITES, True), "response_status": 200,
                "evidence_observed": source.ConsumeBool()}
        for _ in range(source.ConsumeIntInRange(0, 2)):
            key = source.PickValueInList(keys)
            if source.ConsumeIntInRange(0, 3) == 0:
                data.pop(key, None)
            else:
                data[key] = random_value(source, key)
    else:
        data = {key: random_value(source, key) for key in keys if source.ConsumeIntInRange(0, 7)}
    if source.ConsumeIntInRange(0, 3) == 0:
        data["response_body"] = "private-body-canary"
    return data


def run_assessment(record):
    with tempfile.NamedTemporaryFile(dir=SCRATCH, suffix=".json") as file:
        file.write(json.dumps(record).encode())
        file.flush()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([file.name])
    return code, out.getvalue(), err.getvalue()


def fuzz_verification(data):
    source = atheris.FuzzedDataProvider(data)
    if source.ConsumeIntInRange(0, 15) == 0:
        value = source.PickValueInList([None, [], ["private-value"], "", True, 0])
        try:
            verify_finding(value)
        except ValueError as error:
            assert str(error) == "Finding verification evidence must be an object"
        else:
            raise AssertionError("non-object evidence accepted")
        return
    evidence = checks(source)
    original = copy.deepcopy(evidence)
    verdict = verify_finding(evidence)
    assert evidence == original
    assert verdict == documented_verdict(evidence), (evidence, verdict)
    assert verify_finding({**evidence, "unknown_field": source.PickValueInList([True, None, "x"])}) == verdict

    record = assessment()
    finding = record["findings"][0]
    if source.ConsumeBool():
        finding["variant"] = "v1"
    if source.ConsumeBool():
        finding["input_id"] = "i1"
    context = {key: finding[key] for key in ("project_id", "run_id", "target_id", "rule_id", "method",
                                             "route_id", "variant", "input_id") if key in finding}
    bound = True
    change = source.ConsumeIntInRange(0, 5)
    if change == 0:
        key, value = source.PickValueInList(CONTEXT_CHANGES)
        before = context.get(key, finding.get(key, "") if key in ("variant", "input_id") else None)
        context[key] = value
        # Required fields compare type and value; optional ones compare with an empty default.
        bound = (type(value) is type(before) and value == before) if key not in ("variant", "input_id") \
            else value == finding.get(key, "")
    elif change == 1:
        del context[source.PickValueInList(sorted(k for k in context if k not in ("variant", "input_id")))]
        bound = False
    elif change == 2 and source.ConsumeBool():
        context = source.PickValueInList([None, [], "context"])
        bound = False
    finding["evidence_checks"] = {**evidence, "context": context}
    automated = report_from_record(record)["findings"][0]["verification"]
    assert automated == (verdict["result"] if bound else "inconclusive"), (bound, context, automated)

    code, out, err = run_assessment(record)
    assert err == "" and "canary" not in out
    assert json.loads(out)["findings"][0]["verification"] == automated
    assert code == (3 if automated == "inconclusive" else 0)

    if source.ConsumeIntInRange(0, 7) == 0:
        finding["evidence_checks"] = source.PickValueInList([[], "checks", 1])
        code, out, err = run_assessment(record)
        assert (code, out, err) == (1, "", "Invalid WireZap assessment record.\n")


if __name__ == "__main__":
    atheris.Setup(sys.argv, fuzz_verification, enable_python_coverage=True)
    atheris.Fuzz()
