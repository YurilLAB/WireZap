"""Validate private assessment inputs and produce shareable evidence."""

from .coverage import evaluate_coverage, observed_spider_provider
from .har import MAX_HAR_BYTES, evaluate_har
from .json_input import decode_json, read_bytes
from .report import build_report
from .verification import verify_finding


MAX_INPUT_BYTES = 4 * 1024 * 1024
REQUIRED_FINDING_KEYS = (
    "project_id",
    "run_id",
    "target_id",
    "rule_id",
    "method",
    "route_id",
)
OPTIONAL_FINDING_KEYS = ("variant", "input_id")


def read_input(stream):
    return decode_json(read_bytes(stream, MAX_INPUT_BYTES))


def read_record(path):
    with path.open("rb") as stream:
        return read_input(stream)


def read_har(path):
    with path.open("rb") as stream:
        return read_bytes(stream, MAX_HAR_BYTES)


def evidence_for_finding(finding):
    evidence = finding.get("evidence_checks", {})
    if not isinstance(evidence, dict):
        raise ValueError("Invalid finding evidence")
    context = evidence.get("context")
    if not isinstance(context, dict):
        return {}

    for key in REQUIRED_FINDING_KEYS:
        if key not in context or type(context[key]) is not type(finding[key]):
            return {}
        if context[key] != finding[key]:
            return {}
    if any(context.get(key, "") != finding.get(key, "") for key in OPTIONAL_FINDING_KEYS):
        return {}
    return evidence


def assessment_reports(record, *, har=None):
    if not isinstance(record, dict):
        raise ValueError("Assessment must be an object")
    version = record.get("schema_version")
    if type(version) is not int or version not in (1, 2, 3, 4):
        raise ValueError("Unsupported assessment schema")
    project_id = record.get("project_id")
    run_id = record.get("run_id")
    if not isinstance(project_id, str) or not isinstance(run_id, str):
        raise ValueError("Assessment requires a project and run")

    coverage = record.get("coverage")
    if not isinstance(coverage, dict):
        raise ValueError("Assessment requires coverage evidence")
    if coverage.get("project_id") != project_id or coverage.get("run_id") != run_id:
        raise ValueError("Coverage refers to another assessment")
    if ("har" in record) != (har is not None):
        raise ValueError("A HAR and its specification are both required")
    route_diagnostics = None
    if har is not None:
        if coverage.get("observations", []) != []:
            raise ValueError("HAR coverage cannot be combined with supplied observations")
        observations, route_diagnostics = evaluate_har(
            har, record["har"], coverage.get("expected_routes"),
            allow_status_constraint=version >= 2, allow_document_constraint=version >= 3,
        )
        coverage = {**coverage, "observations": observations}

    findings = record.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Findings must be an array")
    reviewed = []
    for finding in findings:
        if not isinstance(finding, dict) or any(key not in finding for key in REQUIRED_FINDING_KEYS):
            raise ValueError("Invalid finding record")
        if finding["project_id"] != project_id or finding["run_id"] != run_id:
            raise ValueError("Finding refers to another assessment")
        fields = (*REQUIRED_FINDING_KEYS, *OPTIONAL_FINDING_KEYS, "severity")
        row = {key: finding[key] for key in fields if key in finding}
        row["verification"] = verify_finding(evidence_for_finding(finding))
        reviewed.append(row)
    coverage_result = evaluate_coverage(coverage, require_spider_run=version == 4)
    report = build_report(project_id, run_id, coverage_result, reviewed)
    if route_diagnostics is None:
        return report, None
    document_rules = any(rule.get("require_document_request") for rule in record["har"]["routes"])
    if version == 4 and document_rules and observed_spider_provider(coverage) == "spider":
        raise ValueError("A Traditional Spider run cannot attest to browser document requests")
    return report, {
        "schema_version": 2 if document_rules else 1,
        "assessment_id": report["assessment_id"],
        "coverage": coverage_result,
        "routes": route_diagnostics,
    }


def report_from_record(record, *, har=None):
    report, _ = assessment_reports(record, har=har)
    return report
