# Offline assessment evidence

WireZap reads a private assessment record and turns the evidence into a summary, a comparison of two runs, or a draft about one finding. Use a redacted archive for an external recipient. Use the standard output when teammates need stable finding IDs to track a case. An analyst or trusted recorder establishes browser readiness, identity and rule execution.

## Table of contents

- [Packaged scan scope and raw reports](#packaged-scan-scope-and-raw-reports)
  - [Rule configuration and exclusions](#rule-configuration-and-exclusions)
  - [Report and plan destinations](#report-and-plan-destinations)
- [Export alert counts from the desktop](#export-alert-counts-from-the-desktop)
- [Review a report and redact text](#review-a-report-and-redact-text)
- [Save, copy or email a reviewed PDF](#save-copy-or-email-a-reviewed-pdf)
- [Recover a protected original](#recover-a-protected-original)
- [Share a redacted archive](#share-a-redacted-archive)
- [Run the evidence check](#run-the-evidence-check)
- [Prepare the assessment record](#prepare-the-assessment-record)
  - [Example assessment record](#example-assessment-record)
  - [Coverage and finding prerequisites](#coverage-and-finding-prerequisites)
- [Route evidence from a recorded HAR](#route-evidence-from-a-recorded-har)
- [Check HTTP route accuracy](#check-http-route-accuracy)
- [Read a recorded browser-state map](#read-a-recorded-browser-state-map)
- [Private route diagnostics](#private-route-diagnostics)
- [Team reports and stable IDs](#team-reports-and-stable-ids)
- [Compare two assessment runs](#compare-two-assessment-runs)
- [Draft a finding for a teammate](#draft-a-finding-for-a-teammate)
- [Track a manual ticket handoff](#track-a-manual-ticket-handoff)
- [Record an analyst decision](#record-an-analyst-decision)
- [Check the evidence for a saved decision](#check-the-evidence-for-a-saved-decision)
- [Live loopback check](#live-loopback-check)
- [Optional HAR fuzz check](#optional-har-fuzz-check)
- [Optional comparison fuzz check](#optional-comparison-fuzz-check)
- [Optional issue draft fuzz check](#optional-issue-draft-fuzz-check)
- [Optional redacted archive fuzz check](#optional-redacted-archive-fuzz-check)
- [Optional team workflow fuzz check](#optional-team-workflow-fuzz-check)

## Packaged scan scope and raw reports

The legacy baseline and full Docker scripts accept a starting URL with `-t`. With an imported context (`-n`), they pass that URL to the scan stages and use it for the console alert summary. The context controls which URLs the provider may visit. Without a context the legacy scripts first open the supplied URL and then use the site root for scanning and the console summary. The API scan script selects its target from the API definition and host settings.

The baseline wrapper applies the configured job lifetime to both its legacy and Automation Framework runs. Set `ZAP_JOB_TIMEOUT_SECONDS` to a positive whole number to change the one-hour default. `-T` separately controls startup and passive processing. A whole-job timeout exits with code 3 and starts cleanup of resources owned by that invocation.

Each packaged scan error is logged with a category code, such as `WZ-TIME-LIMIT` for that timeout. [Error codes](error-codes.md) lists the categories and explains `WIREZAP_EXIT_CODES=detailed`, which gives each category its own exit code.

For console grading, WireZap examines the URLs returned for the selected Core API prefix. A path can contain percent-encoded bytes that do not form UTF-8 text. The wrapper compares path segments without changing the recorded URL. If an actionable alert has uncertain target membership, the command reports an incomplete result (exit 3). [URI percent-encoding](https://www.rfc-editor.org/rfc/rfc3986#section-2.1)

In legacy mode, the HTML, JSON, Markdown and XML files requested with `-r`, `-J`, `-w` and `-x` are raw reports from the entire current ZAP session. A reused session can include another application's alerts. Use a separate session for each assessment and review the report before sharing it.

### Rule configuration and exclusions

Use `-c rules.conf` for a trusted local file. For `-u`, supply the final HTTPS URL and a certificate trusted by the wrapper. Redirects are rejected. Teams migrating an internal HTTP service can use a local copy until HTTPS is available. Both forms are read as UTF-8 on every platform. A byte order mark at the start is ignored.

An `OUTOFSCOPE` rule has different effects across scan modes. In legacy wrappers it filters findings for the console summary. Python evaluates the applicable rules within a time budget for each URL. A timeout retains the current and remaining findings and writes a warning. Raw session reports still contain the original alert data.

For an Automation Framework baseline, a global exclusion restricts the context and a rule-specific exclusion changes matching alerts to false positives. The wrapper accepts literal URL characters, escaped punctuation, optional anchors, single dots and at most one `.*`. It checks expressions before generating or running the plan. If a rule is rejected, simplify it and review the result in the intended mode. The wrapper keeps the chosen scan mode.

### Report and plan destinations

Select a writable directory and ordinary file names for reports, `-g` configuration and `zap.yaml`. Use the real directory path if a path component is a symbolic link or Windows junction. Existing regular outputs can be replaced. The wrapper refuses symbolic links, hard-linked destinations and special files. For containers, mount the output directory so that a complete file can be renamed into place.

During a packaged Automation Framework baseline, the report add-on renders the selected formats in a private run directory. The wrapper checks the files before publishing them. Use literal parent directories and expand environment variables in the report path before invoking the wrapper. A saved `--plan-only` plan contains the requested report destinations. If you later run that plan directly in ZAP, that execution uses the destination handling of the running report add-on.

## Export alert counts from the desktop

Choose **Report > Export Redacted Alert Summary...**, select an existing directory on a filesystem that supports hard links, and send `wirezap-alert-summary.txt`. The UTF-8 file groups retained alert instances by High, Medium, Low and Informational. Alerts marked false positive have their own count and are excluded from those four groups. Imported alerts with an unrecognized risk appear under Unclassified.

WireZap counts the whole Alerts tree after you select the directory, including entries hidden by its scope filter. If the session changed while the chooser was open, reopen the export in the intended session. The command requires the Alerts tree and is unavailable in low-memory mode. Repeated instances that the tree deduplicated or suppressed under its configured limits are outside this count. The file excludes alert names, IDs, locations, timestamps, HTTP messages and analyst notes. If the file already exists, choose a different directory or move the earlier file. Canceling leaves the directory alone. WireZap sets the new file’s access and modification times to a fixed value. Copying or sending the file can create new metadata.

## Review a report and redact text

1. Open **Report > Review and Redact Report...** to read a findings report of the current session, written for people: a summary by risk, the issues to fix first, then each finding with what it is, how to fix it, where it was found, its evidence and references, most serious first. A place is a method, URL and parameter: alerts raised at one place count once, however many there were. Evidence keeps its line breaks, so a private key in it is still recognized. Findings that share a name and risk are joined, informational alerts are listed by name, and alerts marked as false positives are counted but left out. Choose **Alert Counts Only** above the text for the count summary instead, or **Open Report...** to review a different report or to start in low-memory mode. The viewer displays UTF-8 `.txt` files, `.json` files and the contents of WireZap recipient ZIPs as plain text. A recipient ZIP must contain exactly one `report.json` or `finding.txt` entry. The text limit is 1 MiB. The viewer refuses text with control characters, bidirectional formatting characters or Unicode tag characters (U+E0000 to U+E007F), which are invisible but can spell out hidden text. Other invisible characters, such as a zero-width space or soft hyphen, are kept. Press **Escape** or choose **Close** to leave the window. If the preview has unsaved redactions, WireZap asks before closing.

   The line above the actions reports each outcome, such as a saved file or a folder to avoid. When an action finishes, keyboard focus returns to its button, or to the report text if that action is no longer available. That control also carries the outcome as its description, so screen readers read it until focus moves on.
2. If someone will need the original later, use **Protect Original...** before the first redaction. Choose a private recovery directory and confirm a strong, unique password of 12 to 1,024 characters. Accented letters can be typed precomposed or with combining marks: WireZap compares passwords in Unicode NFC, as RFC 8265 recommends, and earlier recovery files still open with the password as it was typed. If the two entries differ or the password is too short, the prompt asks again and keeps the directory you chose. Keep that directory separate from the folder used to share the edited copy.
3. The list beside the text shows every likely secret in the report, and the text highlights each one; text already redacted is shaded. Select an item to show it in the text, choose **Redact This Item** to remove it with the usual confirmation, or **Redact All Listed** to remove every listed item in one step, after a confirmation that counts them by kind. The list shows the first 2,000 items; its title gives the total when there are more. Hover over an item, or scroll the list sideways, to read all of it. **Undo Redaction** reverses that step as a whole. You can also highlight the text to remove, or choose **Find Sensitive Text** to select the next likely secret. It finds email addresses, Authorization and Cookie header values, Bearer and Basic credentials, known API key and token formats, password or secret values, private keys and IP addresses. A four-part number after a version word or product name, such as `version 1.2.3.4` or `Chrome/120.0.0.0`, counts as a version, not an address. It also stops at text that matches an earlier redaction. When one finding starts inside another, such as a private key whose first line ends a Cookie header, the rest of the later finding is still selected. An email address after an encoded delimiter, as in `u%3Dbob%40example.org`, starts after `%3D`. The status line names what it found and on which line. Nothing changes until you redact. The search runs on this computer. It cannot recognize names or every secret format, so read the whole report as well.

   **Redact Selection** replaces that occurrence with `[REDACTED]`, and its confirmation counts the matching text that stays visible, including a match that the selection only partly removes. **Redact All Matches** counts every exact, case-sensitive match before you confirm. If the value also appears in another letter case, with or without accents, in full-width characters, as an escaped form such as `%40`, `%2540`, `\u0040` or `&#64;`, inside Base64 text such as a Basic credential, broken across lines, or broken up by invisible characters such as a zero-width space, soft hyphen or word joiner, the confirmation counts those other forms and lets you include them. Escaped forms are searched in the text as written and after each round of decoding, so `1bc` is found in `%4&#49;bc` as `&#49;bc`, although a later round turns that text into `%41bc`. A form that an exact match only partly covers, such as `A1B2C3D4a` beside `a1b2c3d4a`, counts as another form, and including other forms removes all of it, so no part stays visible. Inside Base64, the Base64 characters that encode the value are redacted. The selection stays highlighted while you confirm.

   Check the values of [`code_verifier`](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.5), [`client_assertion`](https://www.rfc-editor.org/rfc/rfc7521.html#section-4.2) and [`device_code`](https://www.rfc-editor.org/rfc/rfc8628.html#section-3.2) before sharing OAuth examples. The reviewer suggests those values for redaction. It leaves bare JSON `null`, `true` and `false` alone in these fields, but suggests quoted strings such as `"false"` and form values such as `password=false`. Escaped quotes inside a JSON value stay in the selection. [Report review tests and timings](benchmarks/report-review-2026-12-21.md)

   **Undo Redaction** (Ctrl+Z) restores the text before the latest redaction and selects the restored passage. **Redo Redaction** (Ctrl+Y or Ctrl+Shift+Z) applies the redaction you undid again. A new redaction clears anything left to redo. Both change only the preview: a protected original and earlier exports keep their contents. After you undo every redaction, **Protect Original...** is available again.

   For Undo, Redo and Find Sensitive Text, the review window keeps the earlier versions of the text and the passages you redacted until it closes. It holds them encrypted in memory with a random key that exists only for that window and is overwritten when the window closes. Beyond about 8 million characters of earlier versions, the oldest Undo steps are dropped. Java cannot erase every copy of text that was shown on screen, so close the review window when you finish.
4. Read the edited preview, then choose **Save Shareable Copy...**. A findings report with nothing redacted asks first, because it shows the scanned sites’ addresses, parameters and evidence. Send `wirezap-reviewed-report.txt`. The exported UTF-8 text contains the visible replacements. A selected part of a multi-code-point character expands to the complete visible character. Editing a JSON report also produces a text file. Review all remaining text for information that could identify the subject indirectly.

The session summary is a snapshot. The file you originally opened, earlier exports, backups and clipboard copies each keep their own contents. Handle those as private material.

## Save, copy or email a reviewed PDF

Open **Report > Review and Redact Report...** and check the final text in the preview. Each action below uses that version. Choose a recipient folder you control, separate from the protected original.

| Action in the review window | Result |
| --- | --- |
| **Save PDF...** | Saves `wirezap-reviewed-report.pdf` in your chosen folder. |
| **Copy PDF...** | Saves the same PDF and puts the file on the desktop clipboard. Paste it into a file manager, message or ticket field that accepts files. Keep the file in place until you paste it. |
| **Email PDF...** | Saves `wirezap-report-draft.eml` with one PDF attachment and asks the desktop to open it. Review the attachment, choose the recipients and send from your mail client. If the draft opens read-only or has no registered mail app, use **Save PDF...** and attach the file to a new message. |

The PDF is generated from the reviewed text. A report whose first line starts with `# `, such as the findings report, gets a laid-out PDF: lines that start with `# ` to `#### ` become headings, a finding that starts with a risk level gets a coloured tag, `- ` or a number such as `1. ` starts a list item, a line indented by four spaces is quoted evidence and `[REDACTED]` is drawn on a dark bar. The marks themselves are not drawn; every other character is. Other text keeps the plain layout. The original report, private recovery data and input file metadata are excluded. The email draft has a fixed subject and an empty recipient list. Its subject and one-line message follow the desktop language. Text outside ASCII is encoded as UTF-8 for mail clients. Once you paste a file or open the draft, the receiving application controls its copies, metadata and account activity. A desktop clipboard manager can see the local file path.

Text covered by the embedded typeface and its supported scripts produces a searchable PDF. For supported mixed or complex scripts, WireZap shapes the reviewed text with fonts installed on the desktop and saves the pages as images. After saving, copying or preparing a draft, the review window tells you if it created an image-only PDF. Choose **Save Shareable Copy...** for text selection or screen-reader use with those reports. The searchable layout accepts up to 512 A4 pages. The image layout accepts up to 12 pages, 32,768 UTF-16 units in total and 4,096 per paragraph. Both have an 8 MiB output limit. WireZap refuses the export if the available fonts cannot display a character or the report exceeds a layout limit.

WireZap can reuse an identical PDF or draft in your chosen folder. WireZap checks the contents, modification time and attached file metadata before reusing it. If the file differs or WireZap cannot check its attributes, choose another folder. WireZap leaves that file in place. If the window reports an interrupted or ongoing export, retry later or choose another folder. If the folder contains a protected original from an earlier session, choose a separate folder for sharing. Use **Save Shareable Copy...** for UTF-8 text when the PDF renderer reports an unsupported character or layout limit. [Desktop privacy settings](desktop-privacy.md)

For a repeatable recipient check, export the same reviewed, short-line fixture as text, PDF and email draft. With Python and `pypdf` installed, run the following command from the repository root. It checks the PDF objects and metadata, compares the nonblank text rows and verifies that the single draft attachment matches the PDF byte for byte. Image-based PDFs need a visual comparison.

```sh
python3 tests/check_wirezap_pdf_delivery.py outgoing/wirezap-reviewed-report.txt \
    outgoing/wirezap-reviewed-report.pdf outgoing/wirezap-report-draft.eml
```

The check expects the English draft wording. For a draft saved in another desktop language, add `--subject` and `--body` with the subject and message text shown in your mail app.

## Recover a protected original

**Protect Original...** creates `wirezap-private-recovery.wzr` containing an encrypted copy of the full text displayed before the first edit. When opening a file, WireZap removes a leading UTF-8 byte-order mark and normalizes line endings. Recovery preserves that displayed text and opens it in a read-only view, which **Escape** closes. Keep a private source copy separately if you need the original file bytes or ZIP container. A recipient who only receives `wirezap-reviewed-report.txt` has no embedded recovery data. Keep the recovery file private and arrange authorization and password delivery through your team's existing process.

After approval, select **Open Recovery...**, choose the private recovery file and enter its password. The password must contain 12 to 1,024 Unicode characters. WireZap authenticates the encrypted contents before displaying any text. The original opens in its own read-only view. During this review, WireZap keeps the folder used for recovery separate from folders used for shareable copies. A wrong password or damaged recovery file produces an error and leaves the edited report as it was. Recovery requires both the file and password. Keep an independently protected backup if losing either would prevent a required review.

## Share a redacted archive

Create a directory you control on a filesystem that supports hard links. Run the command for the document you want to send. Add the usual HAR options when an assessment declares a capture. For the single-finding draft, take the full `finding_id` from your local team report.

```sh
mkdir outgoing
python3 -m tools.wirezap assessment.json --share-to outgoing
python3 -m tools.wirezap.compare baseline.json followup.json --share-to outgoing
python3 -m tools.wirezap.draft assessment.json --finding "$finding_id" --share-to outgoing
python3 -m tools.wirezap.browser_map inventory.json capture.json --share-to outgoing
```

| File to send | What the recipient can read |
| --- | --- |
| `wirezap-assessment.zip` | `report.json` contains coverage status and route totals. Each group gives the rule, severity, verification result and number of findings with those values. |
| `wirezap-comparison.zip` | `report.json` contains coverage for each run, comparison limits and counts of findings with the same rule and before/after states. An absent finding on either side remains `null`. |
| `wirezap-finding.zip` | `finding.txt` contains the selected rule, severity, evidence verdict, run coverage and a suggested review step. |
| `wirezap-browser-states.zip` | `report.json` contains counts for references, responses, navigations and visible conditions. Private route and role identifiers stay with the inputs. |

The command builds a new document from the permitted results. It omits stable finding and assessment IDs, input paths, URLs, HTTP messages, notes and capture metadata. Each ZIP contains one fixed-name file with a fixed date of 1 January 1980. It carries no source filename, author, ZIP comment, or extra fields. A recipient can still recognize distinctive findings, counts or changes between runs.

To read the recipient document in the desktop, open the ZIP in **Review and Redact Report...**. To inspect it in a terminal, run `unzip -p outgoing/wirezap-assessment.zip report.json`. Send the generated ZIP itself. The archive is unencrypted. At publication WireZap sets the ZIP file’s access and modification times to a fixed value. Reading or copying a file can give it new timestamps. The filesystem supplies the owner, access controls and creation or change time. Email, ticketing and file-sharing services can record the sender, recipient and transfer time. Renaming the archive after a client or packaging its parent directory can disclose identifying details.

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

The [error codes](error-codes.md#offline-evidence-commands) page lists the exit codes that all the offline commands share.

## Prepare the assessment record

Use UTF-8 JSON up to 4 MiB. WireZap follows I-JSON: it refuses duplicate names and an escaped lone surrogate such as `\ud800`. It also refuses non-finite numbers. An escaped surrogate pair such as `\ud83d\udd12` is one character and is accepted. A HAR capture, browser recording or embedded SBOM may still contain a lone surrogate, because browsers and other tools write them. [I-JSON](https://www.rfc-editor.org/rfc/rfc7493#section-2.1) Assign opaque identifiers to the project, run, target, route, variant, and input. Keep them independent of tokens, account names, and captured URLs. Use up to 128 ASCII letters, digits, hyphens, and underscores for finding identifiers, starting with a letter or digit. Use a bounded uppercase HTTP method and a positive integer rule ID.

### Example assessment record

Save the JSON below as `assessment.json` and run the [evidence check](#run-the-evidence-check) from the repository root. The example describes one expected route, an authenticated browser visit and a finding whose evidence was reproduced. It should exit with code 0. The optional `variant` and `input_id` keys can be added to both the finding and its evidence context.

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

Include the intended start route in `expected_routes`. A reached route needs a verified in-scope 2xx response in a single observation. An observation can name its `evidence_source` as `origin`, `reused_copy` or `browser_cache`; without the field it counts as `origin`. Routes reached only through copies are counted separately as `reached_from_copies`. The check excludes HTTP 203 responses, whose content a transforming proxy modified, and 206 partial and 226 delta responses. An empty inventory, failed readiness, unverified required login, missing routes, or a stop reason other than `exhausted` leaves coverage incomplete.

Use assessment schema version 4 to record which spider started. For example, add `"spider_run": {"job": "spiderAjax", "started_by": "client"}` inside `coverage` if the Client add-on handled a legacy AJAX job. Record `started_by` from a trusted runtime observation for this run. A configured job, installed add-on, or earlier session alone cannot establish that the provider started. Keep the capture and observations specific to that engine and run. If the provider is unknown, omit `started_by` and coverage remains incomplete.

| Automation job | Observed add-on ID | Required readiness in addition to verified routes, identity and termination |
| --- | --- | --- |
| `spider` | `spider` | The Traditional Spider started. It can provide HTTP route evidence. |
| `spiderAjax` | `spiderAjax` | The native AJAX Spider started and its browser was ready. |
| `spiderClient` or `spiderAjax` | `client` | The Client Spider started, its browser was ready and the extension was ready. |

Versions 1–3 retain their original browser and extension checks. A version 4 Traditional Spider assessment rejects a HAR rule that requires a browser document request. [Browser evidence guide](browser-evidence-plan.md)

Bind each finding and its evidence context to the assessment's project and run. Use `target_matched` for the target and expected build check and `rule_matched` for the rule, version, and policy check. Confirm the expected identity for anonymous findings too. Use `info`, `low`, `medium`, or `high` for severity. Give distinct affected inputs their own identifiers. Duplicate finding identities fail validation.

A finding becomes `reproduced` or `did_not_reproduce` when all prerequisites pass and evidence presence or absence is observed. Missing prerequisites and mismatched evidence context yield `inconclusive`. The verifier treats HTTP 206 partial responses and 226 delta responses as inconclusive for full-response checks (`complete_response_not_confirmed`). A 203 response is also inconclusive (`origin_response_not_confirmed`), because a transforming proxy modified the origin server's content. [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110.html#name-206-partial-content), [HTTP delta encoding](https://datatracker.ietf.org/doc/html/rfc3229#section-10.4.1)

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

Write each rule URL as a browser sends it: a lower-case host, no default port, a path that starts with `/`, and no dot segments or fragment. Matching is exact, so a rule written another way, such as `https://Fixture.invalid:443/start`, never matches and its route reports `request_not_seen`.

When the status helps distinguish outcomes, use private assessment schema version `2` or `3` and add an integer `expected_status` to the relevant HAR route rule. For example, use `"expected_status": 201` when a creation response must be distinguished from a `202 Accepted` response with the same body. A later matching response can still verify the route. Use a status from 200 to 299 except 203, 206 and 226. Rules that omit the field keep the existing successful-response policy. Version 1 remains supported for older records. Using the new field with version 1 fails validation. The public report format retains schema version 1.

When a route represents a page visit, use assessment schema version `3` and set `"require_document_request": true` on that route's HAR rule. The same exchange must contain the expected response and exactly one `Sec-Fetch-Dest: document` request header. If a `Sec-Fetch-Mode` request header was captured it must be `navigate`. Prefetch or prerender markers in `Sec-Purpose` or `Purpose` disqualify that exchange. Missing destination evidence, ambiguous metadata and unknown purpose values leave the document request unverified. Fetch Metadata is normally sent for potentially trustworthy URLs. A browser capture that omitted these headers may therefore leave a genuine visit unverified. [Fetch Metadata](https://www.w3.org/TR/fetch-metadata/), [Chrome prerender metadata](https://developer.chrome.com/docs/web-platform/prerender-pages#detect-and-disable-prerender-server-side)

When the archive retains HTTP/2 request pseudo-headers, a document rule also checks the method, scheme, authority, and path with its query against the HAR request. A conflicting field or duplicate leaves the document unverified. An exporter may omit these fields. Repeated visits are evaluated independently, so a later corroborated visit can still count. [HTTP/2 request pseudo-headers](https://httpwg.org/specs/rfc9113.html#RequestPseudoHeaders)

This option expects a trustworthy capture of the browser's outgoing request. Use the browser state recording to verify the intended role, tab and foreground screen. For a Traditional Spider HTTP route or an API request, omit `require_document_request` to keep counting matching verified HTTP exchanges. An explicit `false` has the same effect in version 3. Versions 1 and 2 reject this field. The public report retains its existing format. [Browser coverage](browser-evidence-plan.md#review-a-recorded-browser-map)

- The HAR file is limited to 16 MiB. A body-free browser export of that size, about 6,800 requests, can be read. Its digest covers the exact exported bytes. Record the digest when you capture the evidence and keep both inputs private. The digest links the report input to those bytes. The recorder still establishes which run produced them.
- Supply one rule per expected route using the exact captured method and URL, including the query when present. Use unique route IDs and unique method and URL pairs. Get expected body digests from a known-good response for the intended fixture and identity. For HAR text, hash the text encoded as UTF-8. For base64, hash the decoded bytes. HAR text may already represent a decoded HTTP body. [HAR 1.2 specification](https://w3c.github.io/web-performance/specs/HAR/Overview.html)
- A route counts once when a matching request carries a qualifying successful response and the expected body. A transformed (203), partial (206) or delta (226) response is insufficient. A HEAD, 204 or 205 response can match the empty-body digest when the capture shows an empty body. If ZAP omits the text, both the recorded content size and transfer body size must be zero. Contradictory sizes disqualify the entry. A nonzero or inconsistent Content-Length on a 204 or 205 leaves the exchange unverified. A recorded zero is accepted for compatibility with existing exports. On an ordinary HEAD response, Content-Length can describe the corresponding GET representation. A successful CONNECT can verify an empty response. Bytes carried through the established tunnel cannot verify response content. For an ordinary GET returning 200 with omitted text, the body stays unknown even when both sizes are zero. [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110.html#name-head), [ZAP HAR exporter](../zap/src/main/java/org/zaproxy/zap/utils/HarUtils.java)
- If present, the HAR header list must contain valid fields. A captured HTTP/2 `:status` must appear once and agree with the numeric status. A `Content-Range` field on an otherwise qualifying response leaves a full-route visit unverified. Existing captures can omit the headers array unless a populated `redirectURL` on 201 or 202 needs corroboration. [Content-Range semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.4)
- A 201 Created can use Location to identify a new resource. A 202 Accepted can use it to identify the status monitor for an asynchronous operation. ZAP copies both into the HAR `redirectURL` field. For either status, WireZap requires one matching Location header and a relative or HTTP(S) reference when that field is populated. It then checks the body of the original response. Ambiguous values, including a literal comma that could join two headers, remain unverified. Crediting the linked resource requires a separate captured request and response. A 202 confirms acceptance of the request. Verifying eventual completion requires additional evidence. [HTTP Location semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2), [Microsoft asynchronous request-reply pattern](https://learn.microsoft.com/en-us/azure/architecture/patterns/asynchronous-request-reply)
- An exchange that reached the origin counts ahead of a copy. WireZap marks a response it reused for a repeated crawl request with `Cache-Status: WireZap; hit`, the field a cache adds to a response it serves (RFC 9211). Exports from earlier preview builds carry only the note "WireZap reused the response received at ...". Chromium marks a response its cache supplied with `_fromCache` or zero transfer bytes. Such a copy still verifies its route when nothing else does, but the result names it as a copy. The team report then counts `reached_from_copies`, and the route's diagnostics row says `reused_copy` or `browser_cache`. An origin that sends a WireZap `Cache-Status` member itself is also counted as a copy, which can only understate fresh evidence. [Cache-Status](https://www.rfc-editor.org/rfc/rfc9211.html), [crawl response reuse](browser-evidence-plan.md#repeat-crawl-requests)
- Browser readiness, required authentication, normal termination, and finding evidence still need their own observations. HAR input only establishes qualifying route visits. The command reads the export locally without replaying its requests.

## Check HTTP route accuracy

Run this check from the repository root with Python 3. It uses the repository’s HAR and assessment fixtures and enumerates every combination. It needs no random seed, saved traffic or earlier checkout.

```sh
PYTHONPATH=. python3 tests/test_wirezap_har_accuracy.py
```

The matrix covers 12 response statuses, six route rules, eight header profiles, two bodies and five arrangements of captured requests. It checks 952 expected visits and 4,808 negatives against private diagnostics and a recipient report. The baseline comparison in the roadmap used the earlier commit separately. These cases measure recorded HTTP coverage. Browser visibility and vulnerability verdicts need separate evidence.

## Read a recorded browser-state map

When a single-page application reuses one HTTP document for several screens, review the browser observations alongside route coverage. Prepare a private inventory of expected locations and visible conditions, plus an ordered recording for the same run and browser context. The recorder must establish role, tab, visibility and navigation identity. [Browser evidence format and limitations](browser-evidence-plan.md)

```sh
python3 -m tools.wirezap.browser_map inventory.json capture.json --share-to outgoing
```

Open `wirezap-browser-states.zip` in the desktop review or read its `report.json`. The location counts distinguish references, responses and navigations. The separate visible-state count requires an expected condition visible in the viewport during the matching navigation and verified role. A valid HTTP response can be an error page. A recorded reference can point to a screen the user never opened. Exit code 3 means the report was written with incomplete evidence. Treat these counts separately from verified HTTP route totals and vulnerability verdicts.

To see which visit first revealed each screen, run the same inventory and capture with `--state-diagnostics private-states.json`. Each row records the location's qualifying navigation count and the first visit that showed that condition. A missing first visit is represented by `null`. The file also preserves partial observations when a run ends early. [Browser-state evidence](browser-evidence-plan.md)

## Private route diagnostics

When running with a HAR, request a separate diagnostics file to see the evidence available for each expected route. Create it in a private directory on a filesystem that supports hard links. The output path must be new. On POSIX, WireZap checks the file permission bits before writing private content.

```sh
python3 -m tools.wirezap assessment.json --har recorded.har --route-diagnostics private-diagnostics.json > team-summary.json
```

The private file contains the same opaque assessment ID as the team summary, along with coverage totals and reasons. It uses schema version 2 when any route requires document request evidence and version 1 for the existing HTTP rules. It lists routes in the order they appear in `expected_routes`. Each row counts entries whose method and URL exactly match the rule. A verified row whose only verifying exchanges were copies of a stored response adds `"evidence": "reused_copy"` for a WireZap copy or `"evidence": "browser_cache"` for a browser cache hit. Rows verified by an exchange that reached the origin have no `evidence` field.

| Route status | Meaning |
| --- | --- |
| `verified` | At least one matching entry verified the response. Other entries for that route do not change the result. |
| `request_not_seen` | The supplied capture had no entry with that route rule's exact method and URL. |
| `document_request_not_verified` | The method and URL matched, but none of those requests met the document requirement. |
| `response_not_verified` | At least one matching request met its request requirements, but no qualifying exchange verified the response. |

If no exchange verifies the route, the file lists each distinct first failure across the matching entries. For example, this can show an outage and a different body when they occurred in two separate entries.

| Check | Reason codes |
| --- | --- |
| Browser document request | `document_metadata_missing`, `document_metadata_invalid`, `request_not_document`, `request_speculative` |
| Response | `response_missing` |
| HTTP status | `status_invalid`, `status_unsuccessful`, `status_transformed`, `status_partial`, `status_delta`, `status_mismatch` |
| Recorder transfer status | `transfer_failed`, `transfer_status_invalid` |
| Captured headers | `headers_invalid`, `status_inconsistent`, `range_unexpected` |
| Redirect | `redirect_invalid`, `redirect_present` |
| Body | `body_missing`, `body_encoding_invalid`, `body_digest_mismatch`, `body_inconsistent` |

A Chrome DevTools response can record a transfer failure in `_error`, and Playwright uses `_failureText`. A nonempty error string prevents that entry from verifying a route even when its HTTP status and body digest match. An unexpected field type also prevents verification. A successful later exchange can still verify the route. Raw error text stays out of the diagnostics. [Chrome DevTools HAR exporter](https://github.com/ChromeDevTools/devtools-frontend/blob/main/front_end/models/har/Log.ts), [Playwright HAR recorder](https://github.com/microsoft/playwright/blob/main/packages/playwright-core/src/server/har/harTracer.ts)

An HTTP/1.0 or HTTP/1.1 capture can also expose a short response without an error marker. When Content-Length governs the response and the HAR records fewer transferred body bytes than that length, WireZap reports `body_inconsistent`. Repeated or comma-joined Content-Length values must agree numerically. Malformed or conflicting lengths produce `headers_invalid`. The check uses the transferred byte count. For a zero-byte body it also requires a recorded empty representation and positive network transfer evidence. Encoded responses need a separately recorded decoded size that differs from the transfer size. Cached responses marked with zero transfer bytes, unknown sizes, transfer-coded messages and responses to HEAD use the other evidence checks. A proxy can decode a response and rewrite its length before exporting it. Such an export can verify the downstream representation while leaving the original transfer length unknown. [HTTP/1.1 message length](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3), [HAR response fields](https://w3c.github.io/web-performance/specs/HAR/Overview.html#response)

Firefox 153's native DevTools exporter identifies HTTP/1.x as `HTTP/1`. In a live capture it included the response headers in `bodySize` and recorded the encoded payload length in `content.size`, including for gzip. WireZap uses that payload count when the creator and browser identify the same Firefox version, the header count is positive, and the two sizes add up exactly. This allows the original Content-Length to be checked on plain, compressed and empty transfers. For native gzip the decoded body can differ in size from the encoded payload and must still match the expected digest. The same comparison on 45 real native exports across three header layouts distinguished all 30 complete controls from all 15 short transfers. Exports missing these corroborating fields use the ordinary HAR checks. A capture-size limit can affect the stored text. Obtain the expected digest independently from the original application or fixture. [Firefox HAR builder](https://searchfox.org/firefox-main/source/devtools/client/netmonitor/src/har/har-builder.js), [Firefox network response listener](https://searchfox.org/firefox-main/source/devtools/shared/network-observer/NetworkResponseListener.sys.mjs)

These reasons describe the supplied capture. Keep the file with the private inputs because it retains caller-assigned route IDs.

<a id="shareable-output"></a>

## Team reports and stable IDs

The default JSON output is a team report. It contains an assessment ID, route totals and status, and a stable reference, rule ID, severity and verification result for each finding. When some reached routes were verified only by a reused or cached copy, the coverage totals add `reached_from_copies` with their number, and the finding draft says so. The coverage status keeps its meaning: such a route still counts as reached. It omits raw URLs, selectors, HTTP messages and free text. Keep the assessment record, HAR and diagnostics with the private evidence.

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
| `before_coverage_from_copies`, `after_coverage_from_copies` | Some routes of the named run were verified only by a reused or cached copy, not by an exchange that reached the origin. |
| `before_findings_inconclusive`, `after_findings_inconclusive` | At least one finding in the named run has inconclusive evidence. |
| `route_inventory_changed` | The runs declared different sets of expected routes. |
| `authentication_requirement_unknown`, `authentication_requirement_changed` | A run omitted its authentication requirement, or the requirements differ. |
| `evidence_source_changed` | One run uses a recorded HAR and the other uses supplied observations. |
| `har_route_rules_changed` | At least one route present in both HAR inventories changed its method, URL, expected body digest, status constraint or document request requirement. |
| `har_capture_reused` | The validated HAR inputs have the same SHA-256 digest. Confirm which run produced the capture. |
| `finding_set_changed` | At least one finding identity appears in only one run. |
| `spider_provider_changed`, `spider_provider_unknown` | At least one input uses schema version 4. The observed providers differ, or one could not be established. Two job names handled by the same observed provider compare as the same engine. |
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

To include an analyst decision in a team draft, select a numbered revision from your trusted private review directory. For example, this command includes the decision as it stood at revision 1. Add `--har capture.har` if the assessment used a capture.

```sh
python3 -m tools.wirezap.draft assessment.json --finding "$finding_id" \
    --review "private-reviews/$finding_id.1.json"
```

The draft names the selected revision, its decision and the SHA-256 digest of that entry alongside the automated verdict. WireZap refuses the draft when an earlier entry in the selected history has changed or is missing. Coverage and verification still determine the exit code. WireZap checks the project, assessment, finding and exact bytes of each evidence file. Changing the recorded role, run or even JSON whitespace requires a fresh review for those bytes. A mismatch returns 1 before writing a draft. The author's name and free-text reason stay in the private history. Use `--review` for internal drafts and `--share-to` for recipient archives.

## Track a manual ticket handoff

Use a private directory shared by the operators who handle the same tracker queue. Keep using the same directory and destination alias across retries. Choose the full finding ID in the private team summary. Different findings can produce identical redacted text, so verify the finding and the tracker destination yourself before submission.

From the repository root, create the recipient ZIP and read exactly what the recipient will see. Use a new outgoing directory for each draft. These examples use a local directory called `outgoing` and the tracker alias `engineering`.

```sh
mkdir -m 700 outgoing private-handoffs
python3 -m tools.wirezap.draft assessment.json --finding "$finding_id" --share-to outgoing
unzip -p outgoing/wirezap-finding.zip finding.txt
```

Once you approve the contents, reserve the handoff. Supply the same `--har capture.har` to both commands if the assessment uses a capture.

```sh
python3 -m tools.wirezap.handoff prepare assessment.json --finding "$finding_id" --destination engineering --directory private-handoffs --approved-zip outgoing/wirezap-finding.zip
```

| Status | Next action |
| --- | --- |
| `prepared` | This invocation created the local reservation. Check the tracker for an existing ticket and submit the approved draft manually if needed. |
| `pending` | A reservation already exists without a ticket ID. Check with the original operator and reconcile the tracker before attempting another submission. |
| `recorded` | Use the ticket ID in the result. |

After observing the ticket in the tracker, record its ID. Use `status` after a restart or a lost response. Recording the same ID again is safe. Ticket IDs are compared exactly, so `eng-42` after `ENG-42` is a conflict. A conflicting ticket or changed evidence returns exit code 2 and preserves the original reservation. If the tracker later renames the ticket, for example when a Jira issue moves to another project, the receipt keeps the ID recorded at submission.

```sh
python3 -m tools.wirezap.handoff record --finding "$finding_id" --destination engineering --directory private-handoffs --ticket ENG-42
python3 -m tools.wirezap.handoff status --finding "$finding_id" --destination engineering --directory private-handoffs
```

The private receipt ties the approved archive and evidence bytes to the finding and destination. Tracker permissions, submission and confirmation remain with the operator. Back up the private directory if you need the history on another machine.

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

With Atheris installed, use a writable scratch corpus for each mode. Pass the checked-in text, base64 and incomplete-transfer seeds as a second input directory. libFuzzer writes new discoveries to the first directory. A corpus of tiny malformed inputs can finish thousands of runs while exercising only the rejection paths. With identical settings and 50,000 executions, adding the three seeds raised libFuzzer’s final coverage counter from 46 to 203. That counter belongs to this instrumented build. The offline tests check the expected verdict for each seed. [Raw HAR seeds](../tests/fixtures/har-fuzz) The dictionary supplies HAR 1.2 and exporter field names. Raw mode accepts a well-formed log within the reader limits and checks each envelope error. Near-miss URL spellings, such as a different case, an explicit default port, a trailing dot or slash, a fragment or a percent-encoded letter, never count as a visit.

Structured mode generates labeled responses and checks which visits should count, including cases where the exporter omits the body. It adds the extension fields that Chrome, Firefox, Playwright and ZAP write, and data, blob, WebSocket and extension entries, none of which may change the result.

```sh
PYTHONPATH=. python3 tests/fuzz_wirezap_har.py -runs=100000 -max_len=4096 -seed=6021 -dict=tests/fixtures/har.dict /path/to/synthetic-har-corpus tests/fixtures/har-fuzz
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

## Optional team workflow fuzz check

Five targets check the review and handoff commands against independent models. The review and handoff targets append, retry, conflict and damage entries through the library and the command line, then compare the directory byte for byte with the model. The review target also rewrites an earlier entry so that only the next entry's link reveals it. The evidence target saves a linked history of up to three revisions, sometimes starting with an entry saved before links, damages earlier entries, and supplies matching, altered, oversized, missing and special-file evidence. The verification target checks each verdict and its reasons against the documented rules. The JSON target compares the strict decoder with Python's parser under random structure limits, with surrogate halves that may or may not pair up. Use a writable scratch corpus for each target.

```sh
PYTHONPATH=. python3 tests/fuzz_wirezap_review.py -runs=100000 -max_len=512 -seed=7302 /path/to/review-corpus
PYTHONPATH=. python3 tests/fuzz_wirezap_handoff.py -runs=100000 -max_len=512 -seed=7304 /path/to/handoff-corpus
PYTHONPATH=. python3 tests/fuzz_wirezap_review_evidence.py -runs=100000 -max_len=256 -seed=7303 /path/to/evidence-corpus
PYTHONPATH=. python3 tests/fuzz_wirezap_verification.py -runs=100000 -max_len=256 -seed=7305 /path/to/verification-corpus
PYTHONPATH=. python3 tests/fuzz_wirezap_json_input.py -runs=100000 -max_len=4096 -seed=7301 /path/to/json-corpus
```

## Record an analyst decision

Use the full finding ID from the local assessment report. Choose a private directory on a local filesystem that supports hard links. Limit access to trusted reviewers with operating-system permissions. The author field is a reviewer-supplied label. The command reads the decision from standard input and validates the finding against the assessment. Supply the original HAR with `--har` when the assessment requires one.

```sh
python3 -m tools.wirezap.review assessment.json --finding "$finding_id" --directory private-reviews <<'JSON'
{"author":"reviewer-a","decision":"needs_review","reason":"Recheck after the role change","expected_revision":0}
JSON
```

Decisions are `confirmed`, `dismissed`, or `needs_review`. The reason must be Unicode text: a decision with an escaped lone surrogate is refused, but entries saved by earlier versions with one still open. Read the numbered JSON files for that finding in revision order. Use zero for the first edit, then the last accepted revision number. Exit code 2 means a revision conflict. Read the accepted entry before resubmitting. Repeating an identical accepted edit returns its original revision; the retry needs write access to the directory. A missing directory, or a path that is not a directory, exits with code 1. On Linux the command flushes the entry and the directory's record of its name before it reports the revision, so an accepted entry survives a crash or power loss. Windows offers no such directory flush. An interrupted process can leave a private temporary file. Only numbered entries are accepted decisions.

Before appending a decision, WireZap checks the preceding numbered entry’s structure, finding and project. Numbered entries must be regular files in the private history directory. A damaged entry stops the append so the reviewer can inspect the history. Each new entry records `previous_sha256`, the SHA-256 digest of the exact bytes of the entry before it, so the entries form a hash chain. WireZap follows the chain back to revision 1 before it appends, and refuses when an earlier entry is missing or no longer matches its link. Entries saved before December 2026 have no link: a chain that reaches one stops there, and those older entries can still change undetected. Earlier WireZap versions cannot read the new entries. Each entry identifies the project, assessment, finding, author and evidence digests. Retain the original assessment and HAR separately to revisit the evidence. The command leaves those inputs and automated verdicts intact. Review reasons may contain sensitive details. Keep the directory out of recipient exports.

## Check the evidence for a saved decision

Reopen a numbered review to see whether the original assessment and HTTP capture are still available. Supply their current paths even if the files have moved. Omit `--har` for a review that used only an assessment.

```sh
python3 -m tools.wirezap.review_evidence "private-reviews/$finding_id.1.json" \
    --record assessment.json --har capture.har
```

The JSON output gives the revision, decision and a separate status for each input. It also reports `review_sha256`, the digest of the selected entry, and a `history` status for the entries before it.

| Status | Meaning |
| --- | --- |
| `matches` | The file matches the SHA-256 digest recorded when the reviewer saved the decision. |
| `changed` | The bytes differ or exceed the size allowed for the original input. |
| `missing` | The supplied path could not be found. |
| `unreadable` | WireZap could not read the supplied path as a regular file. |
| `not_supplied` | The review records a digest, but the command received no path to check. |
| `not_recorded` | The review was saved without a HAR. |

| History | Meaning |
| --- | --- |
| `linked` | Every earlier entry back to revision 1 has the bytes its successor recorded. |
| `unlinked` | The links hold back to an entry saved before December 2026; entries before that one cannot be checked. |
| `changed` | An earlier entry differs from its link, is invalid or belongs to another project. |
| `missing` | An earlier numbered entry is gone. |
| `unreadable` | An earlier entry is not a regular file. |

Exit 0 means every recorded input matches and the history is `linked` or `unlinked`. Exit 3 preserves the historical decision in the output and identifies an evidence or history gap. Exit 1 indicates an invalid review, an unexpected capture or a command failure. The check reads the files without modifying the decision. People with write access to the history directory can still change the latest entry, or rewrite every entry and its links. A team draft therefore ends its decision line with the selected entry's SHA-256 digest. Compare that digest with `review_sha256` later: if they match and the history is `linked`, neither that entry nor any before it has changed since the draft.
