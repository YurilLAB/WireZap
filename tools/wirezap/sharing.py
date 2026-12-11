"""Build recipient documents from validated results and publish neutral ZIP files."""

from collections import Counter
from pathlib import Path
import sys
from zipfile import ZipFile, ZipInfo

from .output import json_text, new_output
from .report import coverage_counts, validate_rule_id, validate_severity, validate_verdict

_MEMBERS = {
    "assessment": "report.json", "comparison": "report.json",
    "finding": "finding.txt", "browser-states": "report.json",
}
_ARCHIVE_TIME = (1980, 1, 1, 0, 0, 0)
_FILE_TIME = 315532800
# An unrecognised future reason must be reviewed before it can be shared externally.
_PUBLIC_LIMITS = frozenset({
    "before_coverage_incomplete", "after_coverage_incomplete",
    "before_coverage_from_copies", "after_coverage_from_copies",
    "before_findings_inconclusive", "after_findings_inconclusive",
    "route_inventory_changed", "authentication_requirement_unknown",
    "authentication_requirement_changed", "evidence_source_changed",
    "har_route_rules_changed", "har_capture_reused", "finding_set_changed",
    "comparison_context_missing", "environment_changed", "role_changed", "policy_changed",
    "spider_provider_changed", "spider_provider_unknown",
})


def add_share_option(parser):
    parser.add_argument(
        "--share-to", type=Path, metavar="DIRECTORY",
        help="write a new redacted ZIP in an existing directory and omit internal references",
    )


def json_document(value):
    return (json_text(value) + "\n").encode("ascii")


def _state_key(state):
    if type(state) is not dict:
        raise ValueError("Invalid public finding state")
    return validate_severity(state.get("severity")), validate_verdict(state.get("verification"))


def assessment_document(report):
    """Group equivalent public rows independently of confidential finding identities."""
    groups = Counter(
        (validate_rule_id(row["rule_id"]), *_state_key(row)) for row in report["findings"]
    )
    return {
        "schema_version": 1, "report_type": "assessment", "coverage": coverage_counts(report["coverage"]),
        "findings": [
            {"rule_id": rule, "severity": severity, "verification": verdict, "count": count}
            for (rule, severity, verdict), count in sorted(groups.items())
        ],
    }


def _comparison_key(row):
    before, after = row["before"], row["after"]
    if before is None and after is None:
        raise ValueError("Missing public finding state")
    return (
        validate_rule_id(row["rule_id"]),
        () if before is None else _state_key(before),
        () if after is None else _state_key(after),
    )


def _state(key):
    return {"severity": key[0], "verification": key[1]} if key else None


def comparison_document(result):
    """Keep each before/after pair intact when combining equivalent public rows."""
    limits = result["comparison_limits"]
    if type(limits) is not list or any(
        type(limit) is not str or limit not in _PUBLIC_LIMITS for limit in limits
    ):
        raise ValueError("Unsupported public comparison limit")
    groups = Counter(_comparison_key(row) for row in result["findings"])
    return {
        "schema_version": 1, "report_type": "comparison",
        "before": coverage_counts(result["before"]["coverage"]),
        "after": coverage_counts(result["after"]["coverage"]),
        "comparison_limits": sorted(limits),
        "findings": [
            {"rule_id": rule, "before": _state(before), "after": _state(after), "count": count}
            for (rule, before, after), count in sorted(groups.items())
        ],
    }


def write_recipient_zip(file, kind, content):
    """Package freshly rendered bytes. Never attach a source document or filesystem entry."""
    member = ZipInfo(_MEMBERS[kind], date_time=_ARCHIVE_TIME)
    member.create_system = 0  # Use neutral DOS archive attributes on every host.
    member.external_attr = 0x20
    with ZipFile(file, "w", allowZip64=False) as archive:
        archive.writestr(member, content)


def write_share(directory, kind, content):
    with new_output(directory / f"wirezap-{kind}.zip", timestamp=_FILE_TIME) as file:
        write_recipient_zip(file, kind, content)


def publish_share(directory, kind, content):
    try:
        write_share(directory, kind, content)
    except FileExistsError:
        print(f"wirezap-{kind}.zip already exists. Choose another output directory.", file=sys.stderr)
        return False
    except OSError:
        print(
            "Could not publish the ZIP. Choose an existing writable directory that supports hard links.",
            file=sys.stderr,
        )
        return False
    return True
