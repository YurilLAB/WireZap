# Offline assessment evidence

WireZap reads a private assessment record and turns the evidence into a summary, a comparison of two runs, or a draft about one finding. Use a redacted archive for an external recipient. Use the standard output when teammates need stable finding IDs to track a case. An analyst or trusted recorder establishes browser readiness, identity and rule execution.

## Table of contents

- [Export alert counts from the desktop](#export-alert-counts-from-the-desktop)
- [Share a redacted archive](#share-a-redacted-archive)
- [Run the evidence check](#run-the-evidence-check)
- [Prepare the assessment record](#prepare-the-assessment-record)
  - [Example assessment record](#example-assessment-record)
  - [Coverage and finding prerequisites](#coverage-and-finding-prerequisites)
- [Route evidence from a recorded HAR](#route-evidence-from-a-recorded-har)
- [Private route diagnostics](#private-route-diagnostics)
- [Team reports and stable IDs](#team-reports-and-stable-ids)
- [Compare two assessment runs](#compare-two-assessment-runs)
- [Draft a finding for a teammate](#draft-a-finding-for-a-teammate)
- [Live loopback check](#live-loopback-check)
- [Optional HAR fuzz check](#optional-har-fuzz-check)
- [Optional comparison fuzz check](#optional-comparison-fuzz-check)
- [Optional issue draft fuzz check](#optional-issue-draft-fuzz-check)
- [Optional redacted archive fuzz check](#optional-redacted-archive-fuzz-check)

## Export alert counts from the desktop

Choose **Report > Export Redacted Alert Summary...**, select an existing directory on a filesystem that supports hard links, and send `wirezap-alert-summary.txt`. The UTF-8 file groups retained alert instances by High, Medium, Low and Informational. Alerts marked false positive have their own count and are excluded from those four groups. Imported alerts with an unrecognized risk appear under Unclassified.

WireZap counts the whole Alerts tree after you select the directory, including entries hidden by its scope filter. If the session changed while the chooser was open, reopen the export in the intended session. The command requires the Alerts tree and is unavailable in low-memory mode. Repeated instances that the tree deduplicated or suppressed under its configured limits are outside this count. The file excludes alert names, IDs, locations, timestamps, HTTP messages and analyst notes. If the file already exists, choose a different directory or move the earlier file. Canceling leaves the directory alone. WireZap sets the new file’s access and modification times to a fixed value. Copying or sending the file can create new metadata.

## Share a redacted archive

Create a directory you control on a filesystem that supports hard links. Run the command for the document you want to send. Add the usual HAR options when an assessment declares a capture. For the single-finding draft, take the full `finding_id` from your local team report.

```sh
mkdir outgoing
python3 -m tools.wirezap assessment.json --share-to outgoing
python3 -m tools.wirezap.compare baseline.json followup.json --share-to outgoing
python3 -m tools.wirezap.draft assessment.json --finding "$finding_id" --share-to outgoing
```

| File to send | What the recipient can read |
| --- | --- |
| `wirezap-assessment.zip` | `report.json` contains coverage status and route totals. Each group gives the rule, severity, verification result and number of findings with those values. |
| `wirezap-comparison.zip` | `report.json` contains coverage for each run, comparison limits and counts of findings with the same rule and before/after states. An absent finding on either side remains `null`. |
| `wirezap-finding.zip` | `finding.txt` contains the selected rule, severity, evidence verdict, run coverage and a suggested review step. |

The command builds a new document from the permitted results. It omits stable finding and assessment IDs, input paths, URLs, HTTP messages, notes and capture metadata. Each ZIP contains one fixed-name file with a fixed date of 1 January 1980. It carries no source filename, author, ZIP comment, or extra fields. A recipient can still recognize distinctive findings, counts or changes between runs.

To preview the assessment exactly as a recipient will read it, run `unzip -p outgoing/wirezap-assessment.zip report.json`. Send the generated ZIP itself. The archive is unencrypted. At publication WireZap sets the ZIP file’s access and modification times to a fixed value. Reading or copying a file can give it new timestamps. The filesystem supplies the owner, access controls and creation or change time. Email, ticketing and file-sharing services can record the sender, recipient and transfer time. Renaming the archive after a client or packaging its parent directory can disclose identifying details.

WireZap requires a new destination filename. If the archive already exists, use another directory for the next export. Earlier reports and backups retain their original contents. Generate private route diagnostics separately and keep them with the assessment and HAR. Exit code 3 still produces an archive and indicates limits in the evidence.

The desktop **Generate Report** command uses separate add-on templates. Its traditional JSON template includes the generation time, request URIs and alert evidence. Treat existing desktop reports, PDFs and office documents as separate artifacts that require their own review. [Pinned report template](https://github.com/zaproxy/zap-extensions/blob/reports-v0.46.0/addOns/reports/src/main/zapHomeFiles/reports/traditional-json/report.json)

## Run the evidence check

Run from the repository root with Python 3.12.

```sh
python3 -m tools.wirezap assessment.json > team-summary.json
```

Use [recorded HAR evidence](#route-evidence-from-a-recorded-har) when you have the capture and know the expected responses. See [roadmap status](roadmap-status.md) for browser collection and desktop integration.

| Exit code | Result |
| --- | --- |
| 0 | The summary was written. Coverage and every supplied finding had enough evidence for a determinate result. |
| 1 | Input, validation or output failed. A failed archive write leaves no new archive. Discard any partial output from shell redirection. |
| 2 | The command arguments were invalid, such as requesting private route diagnostics without a HAR. |
| 3 | The summary was written with incomplete coverage or an inconclusive finding. |

## Prepare the assessment record

Use UTF-8 JSON up to 4 MiB. Assign opaque identifiers to the project, run, target, route, variant, and input. Keep them independent of tokens, account names, and captured URLs. Use up to 128 ASCII letters, digits, hyphens, and underscores for finding identifiers, starting with a letter or digit. Use a bounded uppercase HTTP method and a positive integer rule ID.

### Example assessment record

The following record describes one expected route, an authenticated browser visit, and a finding whose evidence was reproduced. The optional `variant` and `input_id` keys can be added to both the finding and its evidence context.

```json
{
  "schema_version": 1,
  "project_id": "project_a",
  "run_id": "run_001",
  "coverage": {
    "project_id": "project_a",
    "run_id": "run_001",
    "expected_routes": ["start_page"],
    "observations": [
      {
        "route_id": "start_page",
        "response_status": 200,
        "in_scope": true,
        "response_verified": true
      }
    ],
    "browser_ready": true,
    "extension_ready": true,
    "authentication_required": true,
    "authenticated": true,
    "stop_reason": "exhausted"
  },
  "findings": [
    {
      "project_id": "project_a",
      "run_id": "run_001",
      "target_id": "service_a",
      "route_id": "start_page",
      "rule_id": 10021,
      "method": "GET",
      "severity": "low",
      "evidence_checks": {
        "context": {
          "project_id": "project_a",
          "run_id": "run_001",
          "target_id": "service_a",
          "route_id": "start_page",
          "rule_id": 10021,
          "method": "GET"
        },
        "target_matched": true,
        "scope_matched": true,
        "identity_matched": true,
        "rule_matched": true,
        "rule_executed": true,
        "processing_complete": true,
        "response_verified": true,
        "response_status": 200,
        "evidence_observed": true
      }
    }
  ]
}
```

### Coverage and finding prerequisites

Include the intended start route in `expected_routes`. A reached route needs a verified in-scope 2xx response in a single observation. The check excludes HTTP 206 partial and 226 delta responses. An empty inventory, failed readiness, unverified required login, missing routes, or a stop reason other than `exhausted` leaves coverage incomplete.

Bind each finding and its evidence context to the assessment's project and run. Use `target_matched` for the target and expected build check and `rule_matched` for the rule, version, and policy check. Confirm the expected identity for anonymous findings too. Use `info`, `low`, `medium`, or `high` for severity. Give distinct affected inputs their own identifiers. Duplicate finding identities fail validation.

A finding becomes `reproduced` or `did_not_reproduce` when all prerequisites pass and evidence presence or absence is observed. Missing prerequisites and mismatched evidence context yield `inconclusive`. The verifier treats HTTP 206 partial responses and 226 delta responses as inconclusive for full-response checks. [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110.html#name-206-partial-content), [HTTP delta encoding](https://datatracker.ietf.org/doc/html/rfc3229#section-10.4.1)

## Route evidence from a recorded HAR

Use `--har` with a private HTTP Archive (HAR) 1.2 export from the assessment session. ZAP can export recorded messages through its Import/Export add-on or through the Core API's `messagesHar` operation. Keep the export with the associated private assessment record. [ZAP Import/Export documentation](https://www.zaproxy.org/docs/desktop/addons/import-export/)

```sh
python3 -m tools.wirezap assessment.json --har recorded.har > team-summary.json
```

Omit `coverage.observations` and add a top-level `har` object to the record. Replace the example digest strings with the actual 64-digit hexadecimal values.

```json
{
  "har": {
    "sha256": "<SHA-256 of recorded.har>",
    "routes": [
      {
        "route_id": "start_page",
        "method": "GET",
        "url": "https://fixture.invalid/start",
        "body_sha256": "<SHA-256 of the known expected body>"
      }
    ]
  }
}
```

- The HAR file is limited to 16 MiB. Its digest covers the exact exported bytes. Record the digest when you capture the evidence and keep both inputs private. The digest links the report input to those bytes. The recorder still establishes which run produced them.
- Supply one rule per expected route using the exact captured method and URL, including the query when present. Use unique route IDs and unique method and URL pairs. Get expected body digests from a known-good response for the intended fixture and identity. For HAR text, hash the text encoded as UTF-8. For base64, hash the decoded bytes. HAR text may already represent a decoded HTTP body. [HAR 1.2 specification](https://w3c.github.io/web-performance/specs/HAR/Overview.html)
- A route counts once when a matching request carries a qualifying successful response and the expected body. A partial (206) or delta (226) response is insufficient. A HEAD, 204 or 205 response can match the empty-body digest when the capture shows an empty body. If ZAP omits the text, both the recorded content size and transfer body size must be zero. Contradictory sizes disqualify the entry. The Content-Length header on HEAD can describe the corresponding GET representation. For an ordinary GET returning 200 with omitted text, the body stays unknown even when both sizes are zero. [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110.html#name-head), [ZAP HAR exporter](../zap/src/main/java/org/zaproxy/zap/utils/HarUtils.java)
- A successful 201 Created can include a Location identifying the new resource. ZAP copies this into the HAR `redirectURL` field. For a populated field on 201, WireZap checks for one matching Location header and a relative or HTTP(S) reference, then checks the response body for the original request. Ambiguous values, including a literal comma that could join two headers, remain unverified. No visit is credited to the created resource. [HTTP Location semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2)
- Browser readiness, required authentication, normal termination, and finding evidence still need their own observations. HAR input only establishes qualifying route visits. The command reads the export locally without replaying its requests.

## Private route diagnostics

When running with a HAR, request a separate diagnostics file to see the evidence available for each expected route. Create it in a private directory on a filesystem that supports hard links. The output path must be new. On POSIX, WireZap checks the file permission bits before writing private content.

```sh
python3 -m tools.wirezap assessment.json --har recorded.har --route-diagnostics private-diagnostics.json > team-summary.json
```

The private file has schema version 1, the same opaque assessment ID as the team summary, and coverage totals and reasons. It lists routes in the order they appear in `expected_routes`. Each row counts entries whose method and URL exactly match the rule.

| Route status | Meaning |
| --- | --- |
| `verified` | At least one matching entry verified the response. Other entries for that route do not change the result. |
| `request_not_seen` | The supplied capture had no entry with that route rule's exact method and URL. |
| `response_not_verified` | Matching entries were present and none verified the response. Fixed reason codes describe the evidence gap. |

If none of the matching responses verifies the route, the file lists each distinct first failure across those responses. For example, this can show an outage and a different body when they occurred in two separate entries.

| Check | Reason codes |
| --- | --- |
| Response | `response_missing` |
| HTTP status | `status_invalid`, `status_unsuccessful`, `status_partial`, `status_delta` |
| Redirect | `redirect_invalid`, `redirect_present` |
| Body | `body_missing`, `body_encoding_invalid`, `body_digest_mismatch`, `body_inconsistent` |

These reasons describe the supplied capture. Keep the file with the private inputs because it retains caller-assigned route IDs.

<a id="shareable-output"></a>

## Team reports and stable IDs

The default JSON output is a team report. It contains an assessment ID, route totals and status, and a stable reference, rule ID, severity and verification result for each finding. It omits raw URLs, selectors, HTTP messages and free text. Keep the assessment record, HAR and diagnostics with the private evidence.

The same project and run produce the same assessment ID. Finding references hash versioned identity fields including the project and target, so a teammate can follow one finding across runs. A recipient can link repeated values across reports and test guesses about predictable source IDs. Use the redacted archive when the recipient only needs results. [Share a redacted archive](#share-a-redacted-archive)

An analyst can use a negative verification result to review a fix. A failed visit, a mismatched identity, or missing rule data remains inconclusive even when the original alert disappears.

## Compare two assessment runs

Use private assessment records from two distinct runs of the same project. Use the same opaque identifiers for the target, route, variant, and affected input when they refer to the same finding identity. Run from the repository root.

```sh
python3 -m tools.wirezap.compare baseline.json followup.json > comparison.json
```

For assessments with recorded HAR evidence, pass the HAR file for each run that declares one.

```sh
python3 -m tools.wirezap.compare baseline.json followup.json \
  --before-har baseline.har --after-har followup.har > comparison.json
```

The JSON comparison has schema version 1, a `before` and `after` assessment identifier and coverage summary, `comparison_limits`, and findings sorted by stable identifier. Each finding shows its rule ID and each run's severity and verification status.

| Baseline | Follow-up | How to read the row |
| --- | --- | --- |
| `reproduced` | `did_not_reproduce` | The follow-up has a recorded negative verification. Confirm the build, scope, identity, and policy before closing a finding. |
| `reproduced` | `inconclusive` | The follow-up lacks enough evidence for a new verdict. Review the private follow-up record. |
| `reproduced` | `null` | The follow-up has no matching finding entry. The reviewer needs evidence for this finding before changing its status. |

| Comparison limit | Meaning |
| --- | --- |
| `before_coverage_incomplete`, `after_coverage_incomplete` | The named run has incomplete coverage. |
| `before_findings_inconclusive`, `after_findings_inconclusive` | At least one finding in the named run has inconclusive evidence. |
| `route_inventory_changed` | The runs declared different sets of expected routes. |
| `authentication_requirement_unknown`, `authentication_requirement_changed` | A run omitted its authentication requirement, or the requirements differ. |
| `evidence_source_changed` | One run uses a recorded HAR and the other uses supplied observations. |
| `har_route_rules_changed` | At least one route present in both HAR inventories changed its expected request method, URL, or body digest. |
| `har_capture_reused` | The validated HAR inputs have the same SHA-256 digest. Confirm which run produced the capture. |
| `finding_set_changed` | At least one finding identity appears in only one run. |
| `comparison_context_missing` | Only one run declares its comparison context, or context was required and neither run declares it. |
| `environment_changed`, `role_changed`, `policy_changed` | The runs declare different environments, roles or rule policies. Each difference has its own code. A mismatch preserves both finding verdicts for review. |

An expected body change between builds can trigger a comparison limit. Keep both input records and their captures private so reviewers can resolve those differences. Use `comparison.json` for a team review that needs stable finding IDs. For an external reader, create the comparison archive described above.

For a review that depends on testing under the same conditions, add this top-level field to **each private assessment** and run the comparison with `--require-context`.

```json
{
  "comparison_context": {
    "environment_id": "staging",
    "role_id": "reader",
    "policy_id": "standard_v2"
  }
}
```

Choose stable opaque labels for the deployment environment, the intended role and the exact rule configuration. All three fields are required when the object is present. The comparison checks the declarations literally and only exports fixed difference codes. A matching label is a recorder assertion. Verify the actual role, build revision, configuration and scope against the private evidence before closing a finding. With legacy records that both omit this object, the default command retains its original behavior.

| Exit code | Result |
| --- | --- |
| 0 | The comparison was written with complete coverage, determinate findings, and an empty list of comparison limits. |
| 1 | Input or validation failed. This includes mixed projects, duplicate run identifiers, and missing or invalid HAR input. |
| 2 | The command arguments were invalid. |
| 3 | The comparison was written with at least one comparison limit or an inconclusive finding. |

## Draft a finding for a teammate

Choose the full `finding_id` from the [team summary](#team-reports-and-stable-ids) and pass it with the same private inputs. Use `--har capture.har` when the record declares a capture.

```sh
python3 -m tools.wirezap.draft assessment.json --finding "$finding_id" > issue-draft.txt
```

The text names the finding and assessment, gives the rule, severity, recorded verdict and run coverage, and suggests what the reviewer should check. A negative verdict prompts review of the earlier evidence. By default the command writes the draft to standard output. Use `--share-to` for an external draft without the stable IDs. Both modes work locally. An incomplete run or inconclusive selected finding produces a draft and exit code 3. Code 0 means the selected evidence is determinate and the run coverage is complete. Code 1 means the input failed validation or the selected finding was absent. Argument errors return 2.

## Live loopback check

With Java 17 or 21 available, run the local test against a Linux preview archive. Set `wirezap_archive` to its path and `wirezap_sha256` to the verified digest for that exact archive.

```sh
python3 tests/live_wirezap_har.py "$wirezap_archive" --sha256 "$wirezap_sha256"
```

The test starts the packaged daemon in a temporary profile. A local fixture provides synthetic responses and the daemon exports recorded traffic from two separate sessions. The test checks route evidence, private output permissions on POSIX, shareable report redaction, and the comparison of the two captures. The fixture uses ordinary loopback HTTP requests.

On Linux with `unshare` and unprivileged user and network namespaces enabled, run the same test in a fresh namespace with loopback as its only network interface. The helper checks the namespace and verifies that non-loopback routing is unavailable before starting the fixture.

```sh
python3 tests/with_loopback_only.py python3 tests/live_wirezap_har.py \
  "$wirezap_archive" --sha256 "$wirezap_sha256"
```

## Optional HAR fuzz check

Run the offline unit and CLI tests from the repository root before a fuzz check.

```sh
python3 -m unittest discover -s tests -p 'test_wirezap_*.py'
```

With Atheris installed, use a writable scratch corpus for each mode. Seed raw mode with small synthetic HARs, including text and base64 responses for `GET https://fixture.invalid/start` with the body `expected fixture`. Structured mode generates labeled responses and checks which visits should count, including cases where the exporter omits the body.

```sh
PYTHONPATH=. python3 tests/fuzz_wirezap_har.py -runs=100000 -max_len=4096 -seed=6021 /path/to/synthetic-har-corpus
PYTHONPATH=. python3 tests/fuzz_wirezap_har.py --structured -runs=100000 -max_len=256 -seed=6022 /path/to/structured-corpus
```

## Optional comparison fuzz check

The comparison target mixes manual and recorded evidence, reused captures, mismatched role, environment and policy labels, and changes in finding identity. It checks coverage, verdicts, comparison limits and privacy against independent expectations.

```sh
PYTHONPATH=. python3 tests/fuzz_wirezap_comparison.py -runs=250000 -max_len=256 \
  -seed=1151962 /path/to/synthetic-corpus
```

## Optional issue draft fuzz check

The draft target varies the selected finding and its recording. It checks the displayed verdict and coverage limits, omits private input and neighboring findings, and exercises invalid selections.

```sh
PYTHONPATH=. python3 tests/fuzz_wirezap_draft.py -runs=100000 -max_len=256 -seed=6023 /path/to/draft-corpus
```

## Optional redacted archive fuzz check

The sharing target varies assessment, comparison and single-finding inputs and checks which public counts and verdicts survive export. It also compares exports with different private identifiers.

```sh
PYTHONPATH=. python3 tests/fuzz_wirezap_share.py -runs=100000 -max_len=256 \
  -seed=31807 /path/to/synthetic-corpus
```
