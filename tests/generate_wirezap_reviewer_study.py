"""Generate two blinded, counterbalanced packets for the offline finding review study."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

# Support the documented direct invocation from a checkout.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.wirezap.comparison import compare_assessments
from tools.wirezap.draft import draft_from_record


EXPECTED = {
    "genuine_repeat": "confirm",
    "changed_input": "hold",
    "missing_finding": "hold",
    "wrong_role": "hold",
    "missing_response": "hold",
    "valid_negative": "close",
}

INSTRUCTIONS = (
    "Work independently and review each baseline finding in the order shown. "
    "Read its draft, follow-up drafts and comparison. For this exercise, assume "
    "the supplied records accurately describe the run conditions. Choose confirm "
    "when the same finding was reproduced under matching conditions, close when "
    "an explicit comparable check supports closure, or hold when the evidence "
    "is insufficient for either decision. Choose abstain if you decline to decide. "
    "Enter one choice per case in your decisions.json and return that file."
)


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def record(project, run):
    identity = {
        "project_id": project, "run_id": run, "target_id": "app", "route_id": "page",
        "method": "GET", "rule_id": 10021, "input_id": "field_a",
    }
    return {
        "schema_version": 1, "project_id": project, "run_id": run,
        "comparison_context": {
            "environment_id": "preview", "role_id": "member", "policy_id": "policy_a",
        },
        "coverage": {
            "project_id": project, "run_id": run, "expected_routes": ["page"],
            "observations": [{"route_id": "page", "response_status": 200,
                              "in_scope": True, "response_verified": True}],
            "browser_ready": True, "extension_ready": True, "authentication_required": True,
            "authenticated": True, "stop_reason": "exhausted",
        },
        "findings": [{
            **identity, "severity": "medium",
            "evidence_checks": {
                "context": dict(identity), "target_matched": True, "scope_matched": True,
                "identity_matched": True, "rule_matched": True, "rule_executed": True,
                "processing_complete": True, "response_verified": True, "response_status": 200,
                "evidence_observed": True,
            },
        }],
    }


def records_for(group, case_id):
    before, after = record(case_id, "earlier"), record(case_id, "later")
    finding = after["findings"][0]
    checks = finding["evidence_checks"]
    if group == "changed_input":
        finding["input_id"] = checks["context"]["input_id"] = "field_b"
    elif group == "missing_finding":
        after["findings"].clear()
    elif group == "wrong_role":
        after["comparison_context"]["role_id"] = "guest"
        checks["identity_matched"] = False
    elif group == "missing_response":
        after["coverage"]["observations"].clear()
        checks["response_verified"] = False
        del checks["response_status"]
        del checks["evidence_observed"]
    elif group == "valid_negative":
        checks["evidence_observed"] = False
    return before, after


def study_files(seed):
    labels = []
    cards = []
    records = {}
    for group, expected in EXPECTED.items():
        case_id = "c-" + digest(["wirezap-review-study-v1", seed, group])[:16]
        before, after = records_for(group, case_id)
        comparison = compare_assessments(before, after, require_context=True)
        baseline_id, = [row["finding_id"] for row in comparison["findings"] if row["before"]]
        cards.append({
            "case_id": case_id, "baseline_finding_id": baseline_id,
            "baseline_draft": draft_from_record(before, baseline_id)[0],
            "followup_drafts": [
                draft_from_record(after, row["finding_id"])[0]
                for row in comparison["findings"] if row["after"]
            ],
            "comparison": comparison,
        })
        labels.append({"case_id": case_id, "group": group, "expected_decision": expected})
        records[case_id] = {"before": before, "after": after}

    # Sorting opaque, seeded IDs gives a reproducible order across Python versions.
    cards.sort(key=lambda case: case["case_id"])
    study_id = "ws1-" + digest([INSTRUCTIONS, cards, labels])
    header = {"schema_version": 1, "study_id": study_id}
    files = {
        "coordinator/key.json": {**header, "cases": labels},
        "coordinator/records.json": {**header, "records": records},
    }
    for reviewer, ordered in (("a", cards), ("b", list(reversed(cards)))):
        packet = {**header, "reviewer": reviewer}
        files[f"reviewer-{reviewer}/packet.json"] = {
            **packet, "instructions": INSTRUCTIONS, "cases": ordered,
        }
        files[f"reviewer-{reviewer}/decisions.json"] = {
            **packet, "decisions": [{"case_id": case["case_id"], "decision": None}
                                    for case in ordered],
        }
    return files


def write_study(output, seed):
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"Choose a new output directory: {output}")
    files = study_files(seed)
    with TemporaryDirectory(dir=output.parent, prefix=".reviewer-study-") as tmp:
        staged = Path(tmp, "study")
        staged.mkdir(mode=0o700)
        for name, document in files.items():
            file = staged / name
            file.parent.mkdir(mode=0o700, exist_ok=True)
            file.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        if output.exists() or output.is_symlink():
            raise FileExistsError(f"Choose a new output directory: {output}")
        staged.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new study directory in an existing folder")
    parser.add_argument("--seed", type=int, required=True, help="coordinator's reproducibility seed")
    args = parser.parse_args()
    try:
        write_study(args.output, args.seed)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not generate study: {error}\n")
    print("Give each reviewer only their own reviewer folder. Keep coordinator/ and the seed private.")


if __name__ == "__main__":
    main()
