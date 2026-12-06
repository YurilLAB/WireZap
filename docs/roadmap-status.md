# WireZap roadmap status

The first fork bundle was validated at `3a1fd80`. Commit `4d158f4` added the Linux archive and offline assessment checks. Each validation below describes the revision or fixture that was exercised. [Fork commit](https://github.com/YurilLAB/WireZap/commit/3a1fd80cfc255a67007a902e9ef9fb3ed97d5b6c), [initial bundle validation](validation.md)

## Table of contents

- [Status labels](#status-labels)
- [Work items](#work-items)
- [Acceptance checks still open](#acceptance-checks-still-open)
- [Local validation](#local-validation)
- [December evidence and handoff checks](#december-evidence-and-handoff-checks)
- [Test artifact](#test-artifact)

## Status labels

| Status | Meaning |
| --- | --- |
| Pending | The work is planned and implementation or validation has yet to begin. |
| In progress | Implementation, review, or acceptance checks are underway. |
| Completed | A discrete deliverable meets its acceptance criteria in the recorded scope. |
| Tested and validated | A specific check passed for the recorded revision, artifact, and environment. |
| Not completed | An attempted acceptance check remains open or blocked. The row gives the reason and the next check. |

## Work items

| Work item | Status | Evidence and remaining checks |
| --- | --- | --- |
| Interactive desktop onboarding | In progress | The Linux Help menu opens 16 practice steps for settings, History and report sharing. A live desktop run checked all 16 steps, 4,096 seeded navigation actions, reopening at step one and clipboard preservation. Compact-window tests check that the result scrolls into view and that the focused navigation button exposes the result to accessibility tools. Native Windows and macOS walkthroughs and screen-reader checks remain open. [Walkthrough guide](desktop-walkthrough.md) |
| Desktop appearance and keyboard access | In progress | The Linux desktop passed live checks for toolbar overflow, keyboard access, theme switching, and filtered History. Windows and macOS visual checks remain pending. [Desktop screenshots](desktop-appearance.md) |
| Build-only CI and Linux preview | In progress | The Java 17 and 21 test suites, package verification, and isolated Linux daemon smoke passed locally. Java CI and CodeQL also passed for the published baseline. Signing, publication and broader platform checks remain open. |
| Local Linux preview startup and footprint | Completed | Verified the stock and WireZap archives, then completed six fresh-profile pairs and two confirmation pairs under loopback-only isolation. The roadmap records exact installed inventories, startup, memory, disk footprint, and shutdown data. |
| Crawl readiness and route coverage | In progress | The offline evaluator checks intended route visits from private HAR exports. Full coverage also requires browser and extension readiness, confirmation of required login, and normal termination. The optional private diagnostics file explains route-level evidence gaps. The packaged Client Spider passed the [fixed-site discovery and HAR checks](browser-evidence-plan.md). Recording authenticated roles during packaged runs remains open. |
| Finding accuracy | In progress | The offline verifier binds evidence to the finding context and requires the expected response, rule, and completed processing. The team draft displays the selected analyst decision alongside the automated finding verdict when the evidence matches. Live assessment and desktop review integration remain open. |
| Private HAR diagnostics | Completed | The offline CLI writes a separate route evidence file with fixed reason codes. Regression tests, publication checks, and a packaged loopback capture passed. [Private route diagnostics](assessment-evidence.md#private-route-diagnostics) |
| Interactive report redaction and protected recovery | In progress | The desktop can redact text, save or copy a recipient PDF, prepare an email draft and save a separate password-protected original. The desktop clipboard transfers the PDF file. The mail client handles addressing and delivery. Native PDF file transfer and draft contents passed on Windows and macOS. Full desktop review and mail-client composition on those systems remain open. [Report guide](assessment-evidence.md#save-copy-or-email-a-reviewed-pdf) |
| Metadata-redacted recipient archives | In progress | The offline commands build recipient archives with fixed metadata. A dedicated desktop command exports aggregate alert counts. The CLI handoff passed the recipient checks below. Windows and macOS desktop checks remain pending. [Export formats](assessment-evidence.md#export-alert-counts-from-the-desktop) |
| Linkable team JSON summary | Completed | The offline CLI reports coverage totals and findings through an allowlist. Stable finding references, redaction, malformed input, and exit status checks passed. [Team reports and stable IDs](assessment-evidence.md#team-reports-and-stable-ids) |
| Offline assessment comparison | Completed | The CLI compares two distinct recorded runs from one project. Offline tests and a packaged two-session capture passed for changed evidence conditions, absent findings, privacy, and stable result ordering. [Compare two assessment runs](assessment-evidence.md#compare-two-assessment-runs) |
| Local single-finding handoff | Completed | The issue draft displays one finding and its evidence limits. Unit, CLI, fuzz and private-data checks passed. [Issue draft](assessment-evidence.md#draft-a-finding-for-a-teammate) |
| Comparison of declared run conditions | Completed | The optional context and strict comparison mode flag a missing declaration or changed environment, role or policy. Actual browser identity and policy collection remain open. |
| Shared review history and issue synchronization | In progress | The [private review command](assessment-evidence.md#record-an-analyst-decision) preserves accepted revisions across process restarts, rejects competing edits and tolerates identical retries. The [retention check](assessment-evidence.md#check-the-evidence-for-a-saved-decision) distinguishes missing and changed evidence for each revision. Tracker integration remains open. [Testable proposals](burp-professional-comparison.md#planned-improvements-and-acceptance-checks) |
| Preview signing, upgrade, and full packaged-component SBOM | Pending | The remaining release work includes signing, upgrade and rollback, and a whole-distribution component inventory. |

## Acceptance checks still open

| Check | Status | Evidence required |
| --- | --- | --- |
| Packaged desktop and browser startup with outbound isolation | In progress | Java 17 CI runs Firefox and the packaged spiders in a loopback-only namespace. Opening the desktop UI, launching its browser and verifying the extension in that same session remains open. [Java CI on the reviewed main revision](https://github.com/YurilLAB/WireZap/actions/runs/47593407183) |
| Real mail-client composition | Pending | Open a saved draft in a named Windows and macOS mail client, check its addressing fields, inspect the attachment, and close without sending. The automated checks exercise native file transfer and parse the draft. |
| First-run privacy during desktop report review | In progress | Fresh profiles start with usage telemetry disabled. Existing preferences, explicit opt-in and startup flags were checked through a normal Linux desktop shutdown. Update and news requests have separate controls. Windows and macOS validation remains open. [Desktop privacy](desktop-privacy.md) |
| Packaged authenticated Client Spider | In progress | Record a browser launch and extension handshake, prove the expected start and role-specific routes, and verify completion reasons against fixture behavior. |
| Local Chrome Client Spider comparison | Not completed | The earlier browser launch failed with a workspace socket permission error. Rerun in a browser-capable environment and require fixture requests before comparing coverage. |
| Per-role browser evidence | In progress | A fixed Firefox fixture uses two server-verified roles and a session that expires before an in-scope sign-in redirect. The offline reader preserves earlier coverage and records loss of the final identity. Integration with the packaged Client Spider recorder remains open. [Browser evidence plan](browser-evidence-plan.md) |

## Local validation

| Check | Status | Result |
| --- | --- | --- |
| Retained review evidence and draft handoff | Tested and validated | The CLI tests exercise 25 combinations of assessment and capture availability, a role change under the same finding ID, historical revisions and an inconclusive automated verdict. A seeded check compares 1,024 binary inputs against byte equality. Run `python3 -m unittest discover -s tests -p test_wirezap_review_evidence.py`. |
| Published baseline on GitHub | Tested and validated | Java 17 and 21 build, package and GUI checks passed at `4d158f4`. CodeQL passed for that commit. [Java CI](https://github.com/YurilLAB/WireZap/actions/runs/47476683788), [CodeQL](https://github.com/YurilLAB/WireZap/actions/runs/47476683752) |
| Offline coverage tests | Tested and validated | Unit tests and 6,500 seeded checks exercised missing readiness, 503 responses, empty scope, duplicate visits, and evidence split across observations. |
| Offline finding tests | Tested and validated | Unit tests and 32,805 combinations exercised absent, mismatched, and ambiguous prerequisites, including 503 responses, incorrect identities, and incomplete processing. |
| External archive inspection | Tested and validated | Ran the three documented exports on Linux with different project and target IDs, paths, source extended attributes, input timestamps and process time zones. Matching public results produced byte-identical ZIPs. Python and Info-ZIP confirmed one fixed-name member, its 1980 timestamp and absent comments. Python also checked empty extra fields. Existing archives survived repeated export attempts. |
| External report privacy | Tested and validated | 128 offline tests passed. Five Atheris targets each ran 100,000 inputs covering recipient documents, raw and structured HAR files, comparisons and finding drafts. Recipient checks inspected both ZIP headers, file attributes, absent versus negative findings, concurrent exports and interrupted writes. |
| Desktop alert count export on Linux | Tested and validated | The running desktop exported two high instances, one low instance and one marked false positive. Cancel and session-change checks produced no file. A second export preserved the existing file. A fresh session exported zero counts. |
| Recorded HTTP status and header corroboration | Tested and validated | In 5,760 labeled private assessments, the evaluator credited 964 expected visits and withheld 4,796. The matrix varied exact status, invalid and contradictory evidence, valid retries, duplicate entries and unrelated requests. The baseline at `b185ffc` credited 796 additional cases against those labels. Its schema could not express the new exact-status expectation. The current results can be reproduced with the [offline truth table](assessment-evidence.md#check-http-route-accuracy). |
| Cost of recorded HTTP checks | Tested and validated | Two local measurements each used 12 shuffled rounds and a 6,000-entry, 3.16 MB synthetic archive. With 6,000 distinct valid routes, median process CPU time increased from 80.81 ms at `b185ffc` to 83.54 and 84.63 ms. Repeated or mostly unlisted routes cost less than 2 ms extra in each measurement. The evaluator reads local bytes and sends no requests. |
| Browser role, tab and navigation evidence | Tested and validated | An 8,192-case synthetic truth table varied the recorded identity, tab, navigation, location, condition, visibility and response status. Only two cases satisfied all declared conditions. Replaying each trace with exact duplicate events preserved every result. [Read the state map](assessment-evidence.md#read-a-recorded-browser-state-map) |
| HTTP coverage versus the rendered screen | Tested and validated | In three fresh Firefox healthy/missing pairs, six actual HAR files and server logs each showed one shell request. The DOM checks saw two of two expected screens on the healthy page and one of two on the missing page. For a separate two-route HTTP inventory, every report verified only the shell. |
| Roles and session expiry in Firefox | Tested and validated | Healthy and wrong-role runs visited the same fixed panel. Expiring the session sent the browser to an unlisted sign-in page that returned HTTP 200. The original evaluator reported complete after that redirect. The fixed version marks the final identity unverified. Tests also covered stale events and unrelated tabs. |
| Desktop startup privacy on Linux | Tested and validated | Eleven isolated desktop runs produced identical reviewed recipient text. A fresh profile made no telemetry lookup. Opting in through the UI enabled it on restart. A separate test confirmed that silent mode retained the saved preference and that the dedicated local review settings bound the callback listener to loopback. [Test coverage](desktop-privacy.md#what-the-desktop-tests-measured) |
| PDF layout and recipient data | Tested and validated | The searchable renderer preserved 1,048,576 repeated characters across 446 pages. A separate 144-document check compared 92,251 reviewed characters and every draft attachment with the PDFs. Arabic, Hebrew, Japanese and Devanagari fixtures produced visible page images with no hidden text or embedded original. The image layout uses fonts available on the desktop. |
| Linux reviewed PDF, clipboard and email draft | Tested and validated | On Linux with Java 17 and 21, the running desktop created a four-page PDF whose 153 nonblank lines matched the reviewed text in three readers. A separate desktop process pasted the PDF file. A local handler opened the unsent draft and its one attachment matched the PDF byte for byte. The local handler recorded the request without sending mail. |
| Native recipient files on Windows and macOS | Tested and validated | On Java 21, a separate native process read the saved PDF from the system clipboard. An independent parser recovered all four expected nonblank rows and verified the draft’s single attachment matched the saved PDF. Reuse was refused for both PDFs and drafts carrying a Windows alternate data stream, a macOS Finder tag or a macOS resource fork. Existing file contents and annotations were preserved. [Hosted platform tests](https://github.com/YurilLAB/WireZap/actions/runs/47504695637) |
| Linux report sharing feedback and file preservation | Tested and validated | The review window identified image-only PDFs after save, copy and draft creation. A pending export and a protected original in the chosen folder produced different messages. Two independent sets of eight seeds per JDK exercised 2,880 file operations and made 9,091 comparisons of existing file contents on Java 17 and again on Java 21. The measured operations preserved the existing bytes. |
| Redaction across linked characters | Tested and validated | On Java 17 and 21, all 853 Unicode 18 grapheme test rows and all 2,321 single UTF-16-unit selections matched the published boundaries. Selecting one outlined scissors now preserves its independent neighbor. Linked emoji and Indic conjuncts stay together. A separate ICU comparison exercised every Unicode scalar value in six contexts and 100,000 mixed strings per JDK. [Unicode text segmentation](https://www.unicode.org/reports/tr29/tr29-49.html) |
| Selected redaction and recovery on the Linux desktop | Tested and validated | Four GUI regressions passed on Java 17 and 21. In the running desktop, the tester opened a recipient ZIP, removed multilingual text and compared the saved bytes with the preview. Opening a separate protected original required the correct password and left the recipient file unchanged. The desktop rejected damaged files and a public copy offered as recovery input. |
| Recipient archive intake | Tested and validated | Across 12,000 mutations of a recipient ZIP, 210 produced exactly the original text and 11,790 were rejected. The check exposed a malformed UTF-8 entry name that previously raised an unchecked exception. The importer now refuses it and a regression test covers it. |
| Report redaction and identity tests | Tested and validated | Unit tests and 1,000 seeded checks exercised mixed project and run records, duplicate findings, malformed selectors, and synthetic credential omission. |
| CLI integration | Tested and validated | End-to-end tests covered context binding, reports without private input, duplicate or malformed JSON, early browser failures, and distinct incomplete and invalid outcomes. |
| Recorded HAR route checks | Tested and validated | Regression tests and two independent input matrices checked exact request matching, body identity, duplicate visits, malformed archives, stale digests, and report redaction. Atheris 3.0.0 ran 100,000 coverage-guided inputs without a crash or assertion failure. |
| Live loopback HAR export | Tested and validated | The source-built Linux daemon exported eight fixture requests. The CLI verified two of seven expected routes and rejected the false-green sign-in page, redirect, 503, partial response, and unexpected query. Synthetic request secrets stayed out of the report. |
| Private route diagnostics | Tested and validated | All 67 offline unit and CLI tests passed. Two independent input checks covered 6,000 structured cases and 9,000 archive and digest variations. A concurrency check exercised 32 competing writers. |
| HAR diagnostics fuzz checks | Tested and validated | Atheris passed 100,000 inputs on the main target, 150,000 in a comparison against the previous parser, and 120,000 in a separate run with a larger input limit. |
| Comparison and response evidence regressions | Tested and validated | All 89 offline tests passed. Independent review exercised 10,000 prior/current report inputs, 12,000 assessment pairs, and file-size boundaries. |
| Current comparison and HAR fuzz checks | Tested and validated | Atheris passed 250,000 structured manual comparison inputs, 150,000 independent mixed-format comparison inputs, and 150,000 HAR inputs covering body checks and diagnostics. |
| Live diagnostics and report privacy | Tested and validated | The Java 17 preview exported eight loopback requests. The CLI checked all seven private route rows, verified two intended routes, and kept the shareable summary free of fixture secrets. The harness checked file permissions, refusal to overwrite, stale capture rejection, and shutdown. [Live loopback check](assessment-evidence.md#live-loopback-check) |
| Live comparison of two captures | Tested and validated | The Java 17-built archive passed under Java 17, Debian OpenJDK 21, and Temurin 21. The Java 21-built archive also passed under Temurin 21. In loopback-only namespaces the fixture exported eight and one requests. WireZap verified two and one of seven expected routes and kept both runs incomplete. The fixture exercised redaction, stale capture rejection, and clean shutdown. [Live loopback check](assessment-evidence.md#live-loopback-check) |
| Java 17 source build and archive verification | Tested and validated | `assemble`, `check`, and `:zap:verifyLinuxPackage` passed with the verified pins and cached dependencies. Fresh test XML confirmed 2,776 core tests passed, 4 skipped, and 136 bundle tests passed. The build used a local Mockito startup agent for the test JVMs. |
| Java 21 source tests and archive verification | Tested and validated | Temurin 21 test JVMs recorded 2,776 core tests passed, 4 skipped, and 136 bundle tests passed. Gradle verified the Java 21-built Linux archive. An earlier run as mapped namespace UID 0 failed the unreadable-file check. It passed in the full rerun under the ordinary user. |
| Daemon startup with outbound isolation | Tested and validated | Both archives started with only loopback available in the Linux network namespace. WireZap also passed with normal update settings in fresh and reused profiles. An invalid profile path was refused and its existing file was preserved. |
| Linux archive and startup | Tested and validated | The source-built tar matched 53 pinned hashes, had unique safe paths and both third-party notices, and installed all 53 add-ons in a fresh profile before shutting down cleanly. |
| Linux archive rejection | Tested and validated | The actual Gradle verifier rejected tampered, missing, and duplicated add-on entries in temporary archives. The original build output was restored and rechecked by SHA-256. |
| Manifest and smoke edge cases | Tested and validated | The 55 real pins validated. Separate fixtures rejected 11 malformed manifests and exercised 11 runtime cases, including unsafe archive entries, an unauthorized API, and mismatched or unloaded add-ons. |

The HAR intake changes passed 53 unit and CLI tests before private diagnostics were added. Earlier validation also checked 2,000 seeded records against an independent coverage and verification model and kept synthetic private input out of the results.

## December evidence and handoff checks

| Check | Status | Scope and result |
| --- | --- | --- |
| Two-origin museum navigation | Tested and validated | A scripted Firefox visitor reached 16 of 16 public pages and 15 after the publisher removed one object link. Neither visit requested the unlinked brochure. [Museum controls and packaged measurements](browser-evidence-plan.md#museum-coverage-and-shared-session-history) |
| First visible state on a repeat visit | Tested and validated | A Firefox fixture served four identical HTML responses. Returning to the same URL in the same tab revealed a new condition on visit two. Visit three added no state, and a fresh context reset. Private diagnostics retain the first qualifying visit. [Browser evidence](browser-evidence-plan.md) |
| Packaged spider handoff and repeat traffic | In progress | Two independent trials on the same 16-page edition reached 16 and 15 pages. In a shared session, the Client stage added one page after Traditional and made 52 of its 54 page GETs to previously reached routes. The host and removed-link controls passed. Provider stop reasons and browser-side causes of repeat visits still need measurement. [Museum evidence](browser-evidence-plan.md#museum-coverage-and-shared-session-history) |
| Hosted CI for the evidence and handoff changes | Tested and validated | GitHub Actions passed the changes in `c66a4ff`. Java 17 ran the offline suite, checked the packaged archive, and passed the new isolated HTTP evidence fixture. Both Java 17 and Java 21 passed the build, checks and GUI tests. CodeQL passed for Java, JavaScript and Python. [Java CI](https://github.com/YurilLAB/WireZap/actions/runs/47478957149), [CodeQL](https://github.com/YurilLAB/WireZap/actions/runs/47478957188) |
| Evidence, comparison and draft CLI regressions | Tested and validated | 113 offline unit and CLI tests passed. An independent 216-case check varied the choice of finding, verdict, severity, order and readiness. Synthetic markers and the other finding's ID stayed out of the selected draft. |
| Fuzz tests of captured evidence and reports | Tested and validated | Atheris ran 250,000 inputs each for raw HAR, structured HAR, assessment comparison and issue draft. A second pass ran 100,000 per target with different seeds. The four targets processed 1.4 million inputs in total. In a separate sensitivity check, the targets detected all 14 deliberately changed behaviors. These results measure the evidence tools on their test inputs. |
| Live daemon and session separation | Tested and validated | The packaged fixture loads all 53 add-ons and exports 17 requests from one session and one from the next. It expects 9 of 16 routes and 1 of 16, respectively. The short HTTP/1.x transfer stays unverified even though its prefix matches the expected digest. The fixture also checks session markers, stale digest rejection, recipient redaction and shutdown. |
| Java build and package | Tested and validated | Local Java 17 and 21 runs of `assemble`, `check` and `:zap:verifyLinuxPackage` passed with verified cached inputs. For each JDK the test output recorded 2,776 passing core tests, four skipped and 136 passing bundle tests. |
| Scope-filtered Client Map export | Tested and validated | The pinned 0.35.0 exporter wrote four structural or content nodes for two in-scope URLs and retained a synthetic private parent label. Its output matched expected node names, URLs and visit fields in 256 scope and visit combinations. Treat this map as private input. [Browser evidence plan](browser-evidence-plan.md) |
| Real Firefox fragment rendering | Tested and validated | In fresh Firefox 153.0 contexts the same shell returned HTTP 200 once per run. The positive fixture displayed two of two expected screens. The negative fixture displayed one of two. A server-side request count and browser-side visible headings confirmed both outcomes. [Run the fixture](browser-evidence-plan.md#delivery-and-validation) |
| Detection accuracy and team workflow | In progress | The fixed Firefox wrong-role fixture passed. Offline review tests cover a changed role under the same finding ID, missing evidence and a selected historical revision. A licensed Burp comparison, labeled reviewer study and tracker retry tests remain open. [Comparison and acceptance checks](burp-professional-comparison.md) |

Both fuzz passes used Python 3.12 and Atheris 3.0.0. The second pass used copies of the synthetic corpora as starting inputs. Input counts include mutations and repeated corpus entries.

| Fuzz target | Seed for 250,000 inputs | Seed for independent 100,000 inputs |
| --- | --- | --- |
| Raw HAR | 17338 | 90482 |
| Structured HAR | 17337 | 90481 |
| Assessment comparison | 17336 | 90483 |
| Issue draft | 1283321 | 90484 |

The local daemon fixture verified the archive digest before each launch. These hashes identify the exact locally built packages used for the December checks.

| Build and runtime | Linux archive SHA-256 |
| --- | --- |
| Temurin 17 | `37da5bfa8cd173457cfc993585ab76f9196ac07fe231f0a74dc99a549ba89820` |
| Temurin 21 | `db895fc312e12f5998a9387713a9c1c26f75ce4fda03092b27a81e59ff8b9af6` |

## Test artifact

The Java 17 smoke used `ZAP_2.18.0-SNAPSHOT_Linux.tar.gz` with SHA-256
`7c2604d8e242afb405904311685760d7a35460997ceb6222a544f3826f85b5cf`.
A separate optional formatter run reported five build-source Java files. Their bytes matched the starting commit, and the changed Java build sources passed that formatting comparison.
