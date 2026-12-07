"""Score two completed reviewer sheets against the coordinator's synthetic case key."""

import argparse
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.wirezap.json_input import decode_json
from tools.wirezap.output import json_text, write_stdout
from tools.wirezap.review import read_regular_file


EXPECTED = {
    "genuine_repeat": "confirm",
    "changed_input": "hold",
    "missing_finding": "hold",
    "wrong_role": "hold",
    "missing_response": "hold",
    "valid_negative": "close",
}
DECISIONS = ("confirm", "hold", "close", "abstain")


def _fields(record, expected):
    if not isinstance(record, dict) or record.keys() != expected:
        raise ValueError("Unexpected study fields")


def _sheet(document, rows_name, extra_fields=()):
    _fields(document, {"schema_version", "study_id", rows_name, *extra_fields})
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ValueError("Unsupported study schema")
    study_id = document["study_id"]
    if not isinstance(study_id, str) or not re.fullmatch(r"ws1-[0-9a-f]{64}", study_id):
        raise ValueError("Invalid study ID")
    rows = document[rows_name]
    if not isinstance(rows, list) or not rows:
        raise ValueError("Empty or invalid study roster")
    return rows


def _case_id(row, previous):
    case_id = row["case_id"]
    if not isinstance(case_id, str) or not re.fullmatch(r"c-[0-9a-f]{16}", case_id):
        raise ValueError("Invalid case ID")
    if case_id in previous:
        raise ValueError("Duplicate case ID")
    return case_id


def _case_key(document):
    cases = {}
    for row in _sheet(document, "cases"):
        _fields(row, {"case_id", "group", "expected_decision"})
        case_id = _case_id(row, cases)
        group = row["group"]
        if not isinstance(group, str) or group not in EXPECTED:
            raise ValueError("Unknown fixture group")
        if row["expected_decision"] != EXPECTED[group]:
            raise ValueError("Unexpected group or decision in case key")
        cases[case_id] = group
    if set(cases.values()) != EXPECTED.keys():
        raise ValueError("Incomplete set of fixture groups")
    return cases


def _responses(document, study_id, cases):
    responses = {}
    rows = _sheet(document, "decisions", {"reviewer"})
    if document["study_id"] != study_id or document["reviewer"] not in ("a", "b"):
        raise ValueError("Wrong study or reviewer")
    for row in rows:
        _fields(row, {"case_id", "decision"})
        case_id = _case_id(row, responses)
        if row["decision"] not in DECISIONS:
            raise ValueError("Each response must contain a decision or an explicit abstention")
        responses[case_id] = row["decision"]
    if responses.keys() != cases.keys():
        raise ValueError("Reviewer sheet does not cover the key's exact roster")
    return responses


def _ratio(count, denominator):
    return {"count": count, "denominator": denominator}


def _counts(cases):
    # An abstention is reported independently. Only two actual decisions form
    # a comparable pair, and only a decision can be a false close or confirm.
    decisions = [(expected, value) for expected, a, b in cases for value in (a, b)
                 if value != "abstain"]
    pairs = [(a, b) for _, a, b in cases if "abstain" not in (a, b)]
    count = len(cases)
    result = {
        "cases": count,
        "correct_decisions": _ratio(sum(value == expected for expected, value in decisions), len(decisions)),
        "disagreements": _ratio(sum(a != b for a, b in pairs), len(pairs)),
        "abstentions": _ratio(2 * count - len(decisions), 2 * count),
    }
    for name, action in (("false_closures", "close"), ("false_confirmations", "confirm")):
        eligible = [value for expected, value in decisions if expected != action]
        result[name] = _ratio(eligible.count(action), len(eligible))
    return result


def score(key, sheet_one, sheet_two):
    cases = _case_key(key)
    first = _responses(sheet_one, key["study_id"], cases)
    second = _responses(sheet_two, key["study_id"], cases)
    if sheet_one["reviewer"] == sheet_two["reviewer"]:
        raise ValueError("Two distinct reviewer sheets are required")

    groups = {group: [] for group in EXPECTED}
    for case_id, group in cases.items():
        groups[group].append((EXPECTED[group], first[case_id], second[case_id]))
    return {
        "schema_version": 1,
        "overall": _counts([case for rows in groups.values() for case in rows]),
        "by_group": {group: _counts(rows) for group, rows in groups.items()},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key", type=Path)
    parser.add_argument("reviewer_one", type=Path)
    parser.add_argument("reviewer_two", type=Path)
    args = parser.parse_args(argv)
    try:
        documents = [decode_json(read_regular_file(path, 1024 * 1024)) for path in
                     (args.key, args.reviewer_one, args.reviewer_two)]
        result = score(*documents)
    except (OSError, ValueError) as error:
        print(f"Could not score the reviewer study: {error}", file=sys.stderr)
        return 1
    return 0 if write_stdout(json_text(result)) else 1


if __name__ == "__main__":
    sys.exit(main())
