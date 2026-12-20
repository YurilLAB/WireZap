# WireZap roadmap

Updated on 20 December 2026: new code and components are written in Rust. Earlier, on 8 December 2026, for packaged Client Spider run health, categorised packaged scan errors and the end of macOS support. Historical measurements below identify their own revisions and fixtures.

WireZap is YurilLAB's ZAP-based web application security testing proxy. The fork builds from the ZAP 2.18.0-SNAPSHOT source line and pins its default add-ons. Earlier loopback experiments used upstream ZAP 2.17.1 as a stable comparison.

The current priorities are a reproducible Linux preview, evidence of which routes and screens an assessment reached, and finding summaries that teams can share. The Linux package and its public-page browser fixture run in CI. WireZap supports Linux and Windows. It removed macOS packaging in December 2026. Release signing, packaged role verification, and tracker delivery remain open.

For current implementation status and open acceptance checks, see the [status tracker](roadmap-status.md). For task instructions, use the [project guide links](../README.md).

## Table of contents

- [Priorities from the Burp Suite Professional comparison](#priorities-from-the-burp-suite-professional-comparison)
- [Repository and release baseline](#repository-and-release-baseline)
- [Architecture and engineering priorities](#architecture-and-engineering-priorities)
  - [Proxy, API, and certificate boundaries](#proxy-api-and-certificate-boundaries)
  - [Sessions, storage, and upgrade compatibility](#sessions-storage-and-upgrade-compatibility)
  - [Browser authentication and user coverage](#browser-authentication-and-user-coverage)
  - [API import and scope](#api-import-and-scope)
  - [Assessment completeness and performance](#assessment-completeness-and-performance)
  - [Findings and shareable evidence](#findings-and-shareable-evidence)
  - [Compatibility, updates, and the WireZap name](#compatibility-updates-and-the-wirezap-name)
- [Modern crawler and team workflow](#modern-crawler-and-team-workflow)
  - [Crawler coverage and remaining gaps](#crawler-coverage-and-remaining-gaps)
  - [Browser evidence and fixture plan](#browser-evidence-and-fixture-plan)
  - [Finding verification and team decisions](#finding-verification-and-team-decisions)
  - [Shared finding history](#shared-finding-history)
- [Default add-ons and candidates](#default-add-ons-and-candidates)
- [Delivery phases](#delivery-phases)
  - [Status and acceptance](#status-and-acceptance)
  - [Build and package validation](#build-and-package-validation)
  - [Preview performance and isolation](#preview-performance-and-isolation)
  - [Offline assessment tooling](#offline-assessment-tooling)
  - [Recorded route evidence from HAR](#recorded-route-evidence-from-har)
  - [Private route diagnostics](#private-route-diagnostics)
  - [Offline comparison of assessment runs](#offline-comparison-of-assessment-runs)
- [Preview inputs and verification](#preview-inputs-and-verification)
  - [Local crawler and validation results](#local-crawler-and-validation-results)

## Priorities from the Burp Suite Professional comparison

Burp Professional gives reviewers the first path the crawler discovered to a location. Its Organizer lets analysts share selected HTTP messages. ZAP already has a browser-aware Client Spider, configurable reports and alert review. For WireZap, the immediate questions are what one run actually observed, what a developer needs to review a finding, and when an apparent improvement came from a change in test conditions. The comparison used published product documentation. A licensed, same-fixture assessment of Burp and WireZap remains pending. [Desktop workflow comparison](burp-professional-comparison.md), [browser evidence plan](browser-evidence-plan.md)

| Priority | Status | Deliverable and next acceptance check |
| --- | --- | --- |
| Explain coverage of modern websites | In progress | The public-page fixture verifies captured responses against server arrivals. Separate browser tests cover visible screens, wrong roles, expired sessions and observations from other tabs. Packaged scans now report whether the Client Spider ended normally, reached its time limit or never completed a browser task. The next check is to collect those observations during a packaged Client Spider run and bind them to its run, navigation and role. [Browser evidence plan](browser-evidence-plan.md) |
| Hand one finding to a developer | In progress | The local issue draft includes the selected finding, rule, recorded verdict and run coverage. Test analyst handoffs with labeled cases, including negative and inconclusive outcomes. Persistent decisions and tracker delivery have separate acceptance checks. [Draft guide](assessment-evidence.md#draft-a-finding-for-a-teammate) |
| Compare runs under known conditions | In progress | Reviewers can require matching declarations for environment, role and rule policy. Missing declarations or differences produce fixed review codes without exporting private labels. Collection and independent validation of these declarations remain open. [Comparison guide](assessment-evidence.md#compare-two-assessment-runs) |
| Keep HTTP evidence reliable across releases | In progress | Java 17 CI checks captured HTTP evidence and exercises the packaged Traditional and Firefox Client spiders in a loopback-only network namespace. The remaining packaged browser check is to verify the intended role across login and session expiry. [Java CI at `66df34d`](https://github.com/YurilLAB/WireZap/actions/runs/47593407183) |
| Preserve a team's review decision | In progress | The private review command records numbered decisions for a finding, links them to assessment evidence, and survives process restarts. Tests cover competing edits, identical retries and interruption before publication. Tracker permissions, delivery and retry checks remain open. [Review guide](assessment-evidence.md#record-an-analyst-decision) |

Two fixtures put the coverage problem in concrete terms. The pinned ZAP Client Map exporter produced four nodes for two in-scope URLs and included an out-of-context parent's label. In Firefox 153.0, one HTTP 200 shell produced both expected screens in one run and only one screen in the negative control. A shared report needs separate counts for verified responses and observed screens, and a private record of which run and role supplied them. The browser fixture is runnable today. Product collection and a licensed Burp comparison are still pending. [Fixture and acceptance criteria](browser-evidence-plan.md#delivery-and-validation)

## Repository and release baseline

| Area | Result |
| --- | --- |
| Fork versus upstream | Fork `main` was one commit ahead of the upstream base `c59b316f` when this work began. Fork commit `3a1fd80` adds curated defaults and packaging checks. GitHub Java CI and CodeQL passed at that exact revision. |
| Stable versus development | The upstream 2.17.1 stable release was published on 29 November. The fork's `2.18.0-SNAPSHOT` source and pinned bundle are the targets for the Linux preview. |
| Actual stable bundle | The official 2.17.1 Linux archive matched its published SHA-256. A fresh command-line launch listed 48 add-ons. Client Side Integration, Authentication Helper, Automation Framework, OpenAPI, GraphQL, Postman, Alert Filters, Requester, Replacer, Reports, WebSockets, and Retire.js were already included. |
| Fork distribution build | `zap/src/main/main-add-ons.yml` declares 54 exact pins, including 22 for the minimal Core ZIP and 53 for portable Linux after platform filtering. The default SNAPSHOT and source launch use the pinned staging tasks. `-PuseLocalAddOns=true` selects developer-built add-ons explicitly. The weekly distribution uses its separate source selection. |
| Container build | The inherited Stable and Bare Dockerfiles download upstream's stable Linux archive and refresh add-ons from the Marketplace at build time. Fork images need to consume the fork's staged bundle. The Stable Docker build also expects a Webswing secret. |
| GitHub publishing | The current fork guards upstream publication jobs by repository. Java CI validates builds on Java 17 and 21. Own publication destinations and credentials are a future release task. |

[Fork commit](https://github.com/YurilLAB/WireZap/commit/3a1fd80cfc255a67007a902e9ef9fb3ed97d5b6c), [Java CI](https://github.com/YurilLAB/WireZap/actions/runs/47452309097), [CodeQL](https://github.com/YurilLAB/WireZap/actions/runs/47452309124), [Upstream stable release](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1), [Fork add-on manifest](https://github.com/YurilLAB/WireZap/blob/3a1fd80cfc255a67007a902e9ef9fb3ed97d5b6c/zap/src/main/main-add-ons.yml), [Initial fork validation](https://github.com/YurilLAB/WireZap/blob/3a1fd80cfc255a67007a902e9ef9fb3ed97d5b6c/docs/validation.md)

## Architecture and engineering priorities

From 20 December 2026 all new code and components are written in Rust, and a component that is rewritten is
rewritten in Rust. The Java core, the bundled add-ons and the existing Python tools stay as they are until
replaced; a component that needs ZAP keeps a thin Java adapter around Rust logic. [New code in Rust](rust.md)

This review followed the stable core and the release tags for Network, Client Side Integration, Authentication Helper, Passive Scanner, Database, Reports, OpenAPI, GraphQL, and Postman. It also checked the fork's current development head where behavior differs from stable.

### Proxy, API, and certificate boundaries

Network owns listeners, TLS certificates, and host pass-through. A listener can offer proxying, the API, or both. Core checks the caller address and Host header before serving ordinary API requests. ZAP's assessment scope controls applicable testing operations. Proxy forwarding, TLS inspection, API access, and inclusion in assessment results each have their own controls. In the local scope test, both HTTP requests reached their fixtures, while only the in-scope response produced the expected image finding.

**WireZap action.** Give the first-run screen a compact summary of listener addresses, API access, the current mode and scope, and whether selected hosts are inspected or passed through. Use loopback and a managed test-browser trust profile for first run. Document how to remove that profile's CA trust and keep private CA material out of reports, configuration exports, and artifacts. Treat any remote administration profile as an explicit configuration. Test API access from intended clients, ordinary HTTP forwarding, HTTPS through a test-only CA, designated TLS pass-through, HTTPS redirects, and clean closure for SSE and WebSockets.

[Network listener and pass-through settings](https://www.zaproxy.org/docs/desktop/addons/network/options/localservers/), [API options](https://www.zaproxy.org/docs/desktop/ui/dialogs/options/api/), [Stable core API](https://github.com/zaproxy/zaproxy/blob/v2.17.1/zap/src/main/java/org/zaproxy/zap/extension/api/API.java), [Server Certificates](https://www.zaproxy.org/docs/desktop/addons/network/options/servercertificates/), [ZAP modes](https://www.zaproxy.org/docs/desktop/start/features/modes/)

### Sessions, storage, and upgrade compatibility

The application session is backed by an HSQLDB file database. Context definitions, browser state, persisted history, and reports have different lifetimes. The fork's current development head includes upstream change **#9600**, which resets user and forced-user state through session listeners. Treat that as a specific stable-to-development compatibility item. The local stable test confirmed a narrower behavior: a new session cleared the test sites, alerts, and named context.

**WireZap action.** Give each headless CI job its own application home, browser profile, and output directory. In the desktop, explain when captured request and response data is persisted. Test reopening a saved 2.17.1 session, importing a copy of its context, and rolling back to the previous supported artifact. Run back-to-back fixtures with different identities and assert that the second run starts with a fresh context, forced user, and session token state. Keep disposable run data separate from user-saved sessions.

**Status (11 December 2026).** `tests/check_wirezap_upgrade.py` (CI job `upgrade-rollback`) upgrades a stock 2.17.1 home and session to WireZap and rolls back. It found that the session listeners #9600 added ("Discard all user data on new session") also cleared users and forced users on a save, because ZAP fires the same events for one; WireZap now keeps them for a save of the same session and still discards them for a new or another opened session.

[Session database](https://www.zaproxy.org/docs/developer/zap-session-db/), [Stable session lifecycle](https://github.com/zaproxy/zaproxy/blob/v2.17.1/zap/src/main/java/org/parosproxy/paros/model/Session.java), [Upstream session reset change](https://github.com/zaproxy/zaproxy/pull/9600)

### Browser authentication and user coverage

Authentication Helper and Client Spider already provide browser and authentication primitives. WireZap's opportunity is a shorter path from choosing a context to proving that a specific identity can reach specific routes. In the pinned Authentication Helper, verification detection can schedule HTTP requests when looking for a usable verification endpoint. The starter profile therefore needs an explicit capture-only option and a separate, user-started authentication setup that makes verification traffic visible.

**WireZap action.** Reuse Authentication Tester and existing verification strategies. Present browser availability, login success, session validity, and authenticated routes as separate checks. Teach the preset to verify an identity-specific response from a benign endpoint and surface a redirect to login, an expired session, or a browser startup failure. Use a local app with an anonymous visitor and two roles to test ordinary login, role-specific route visibility, expiry, and an allowed identity-provider redirect. Keep test credentials out of reusable plans and sanitize diagnostics exports.

[Authentication Tester](https://www.zaproxy.org/docs/desktop/addons/authentication-helper/auth-tester/), [Verification strategies](https://www.zaproxy.org/docs/desktop/start/features/authstrategies/), [Client Spider](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/spider/), [Authentication Helper verification processor](https://github.com/zaproxy/zap-extensions/blob/authhelper-v0.44.0/addOns/authhelper/src/main/java/org/zaproxy/addon/authhelper/VerificationDetectionProcessor.java)

### API import and scope

OpenAPI can take a definition plus an explicit target URL. Postman resolves collection variables and follows redirects, so the documented `maxMessages` is a soft limit. GraphQL can take a schema or request introspection from an endpoint. These differences matter when users expect an import to be a local preview.

**WireZap action.** Show the input source, resolved destinations, unresolved variables, and requested operations before running an import. Use a local definitions preview with networking disabled. An execution profile should apply the selected assessment scope across redirects and require explicit selection for operations that change state. Use one local API fixture and a second local receiver to verify that a cross-scope redirect produces zero requests to the second receiver. Cover OpenAPI server overrides, Postman variables and redirect limits, and GraphQL with a local schema when introspection is unavailable.

[OpenAPI automation](https://www.zaproxy.org/docs/desktop/addons/openapi-support/automation/), [Postman automation](https://www.zaproxy.org/docs/desktop/addons/postman-support/automation/), [GraphQL automation](https://www.zaproxy.org/docs/desktop/addons/graphql-support/automation/), [Pinned GraphQL job](https://github.com/zaproxy/zap-extensions/blob/graphql-v0.35.0/addOns/graphql/src/main/java/org/zaproxy/addon/graphql/automation/GraphQlJob.java)

### Assessment completeness and performance

The passive scanner works through a queue. The pinned `passiveScan-wait` implementation can return at a time limit with work remaining. Upstream also documents that limiting passive rules to in-scope traffic with an empty scope yields no passive alerts. A useful run summary needs separate signals for scope, reachable routes, authentication, queue completion, and findings.

**WireZap action.** Report attempted and reached routes, verified identity, transport failures, rules enabled, records pending, and the reason a run ended. Use the known route inventory as the denominator for local fixtures and explicitly label coverage unknown when a target has no route inventory. Show `incomplete` when a required verification fails or a queue limit leaves work pending. Run a small repeatable workload against stock 2.17.1 and WireZap, recording median startup, p95 added proxy latency, peak memory, peak queue depth, drain time, and session size. Include a long-lived SSE stream and a batch of ordinary HTTP responses. Set performance budgets after gathering comparable runs.

The packaged scan scripts now name the category of every failure, such as a time limit, a crash, an unreachable target or a browser that never completed a task. They keep exit code 3 by default and can give each category its own exit code. Route and queue counts in the run summary remain open. [Error codes](error-codes.md)

[Passive Scanner configuration](https://www.zaproxy.org/docs/desktop/addons/automation-framework/job-pscanconf/), [Pinned passive wait implementation](https://github.com/zaproxy/zap-extensions/blob/pscan-v0.6.0/addOns/pscan/src/main/java/org/zaproxy/addon/pscan/automation/jobs/PassiveScanWaitJob.java), [Internal statistics](https://www.zaproxy.org/docs/internal-statistics/), [Insights](https://www.zaproxy.org/docs/desktop/addons/insights/)

### Findings and shareable evidence

ZAP's traditional JSON omits full HTTP exchanges and still serializes alert evidence and request URIs. In an earlier local test, it preserved a synthetic URL query value and GPS-derived evidence. The version with full messages also retained a synthetic cookie. A follow-up loopback fixture exercised the fork-pinned Reports 0.46.0 templates on stock 2.17.1. All four tested exports retained the query marker. Both JSON-plus and Risk and Confidence HTML retained the test cookies, Authorization value, and response body. SARIF masked Authorization and retained both cookies and the response body. The existing templates therefore need explicit handling outside the proposed shareable export.

**WireZap action.** Create an allowlisted shareable export with rule ID, risk, confidence, sanitized route, count, and remediation. Prefer route templates over captured paths and strip query values, raw headers, bodies, evidence, and free-form details. Give analyst evidence an explicit export path. Verify HTML, JSON, and SARIF independently with synthetic values in the URL, header, body, and alert evidence. Preserve a stable finding identity for comparisons and record the rule, reason, and owner whenever an alert is suppressed.

[Report template catalogue](https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/), [Pinned traditional JSON template](https://github.com/zaproxy/zap-extensions/blob/reports-v0.46.0/addOns/reports/src/main/zapHomeFiles/reports/traditional-json/report.json), [Template with full messages](https://github.com/zaproxy/zap-extensions/blob/reports-v0.46.0/addOns/reports/src/main/zapHomeFiles/reports/traditional-json-plus/report.json)

### Compatibility, updates, and the WireZap name

WireZap can ship reproducible preview artifacts while retaining compatibility with upstream add-on IDs and automation contracts. The stable manifest and current bundled add-ons already give the fork a versioned starting point. Runtime Marketplace updates and WireZap application releases need distinct labels and provenance so users can tell which component is being updated.

**WireZap action.** Apply the name to the project documentation, preview artifacts, and first-run UI. Carry upstream notices and a visible base-version record. Use WireZap-owned release destinations, compare upstream fixes on each stable release, and record add-on versions, hashes, compatibility, and build provenance. Verify that a failed update preserves a usable profile and lets users return to the prior release. Keep the add-on loader, API names, and session formats as compatibility interfaces during branding work.

[Stable update implementation](https://github.com/zaproxy/zaproxy/blob/v2.17.1/zap/src/main/java/org/zaproxy/zap/extension/autoupdate/ExtensionAutoUpdate.java), [Stable add-on lock list](https://github.com/zaproxy/zaproxy/blob/v2.17.1/zap/src/main/main-add-ons.yml), [Upstream legal notices](https://github.com/zaproxy/zaproxy/blob/v2.17.1/LEGALNOTICE.md)

## Modern crawler and team workflow

### Crawler coverage and remaining gaps

ZAP recommends Client Spider for modern apps and pairs it with the traditional Spider for coverage. The Client Map records browser events and page state. The table shows published counts from separate crawler runs. A route can appear in more than one column.

| Published fixture | Traditional Spider | AJAX Spider | Client Spider |
| --- | ---: | ---: | ---: |
| Crawlground | 21 | 29 | 46 |
| Google Security Crawl Maze | 61 | 29 | 42 |

The Crawl Maze snapshot still has gaps on multi-step interactions. Client Spider uses adaptive waits and has limits for time, depth, child states, and scope. The pinned 0.35.0 release added a browser-ready notification after browser startup and authentication. These signals are inputs for the planned coverage report.

On the local synthetic app, the traditional Spider reached two of six named routes. Client Spider using Firefox reached five of six, including a native button action, a hash-driven request, and a delayed control. Both baseline Firefox runs missed a route behind a custom `div` with `role="button"`. The fixture reached all six after the control was styled with `cursor: pointer`. The pinned click selector handles native controls explicitly and checks pointer interaction on other elements. The next local fixture can record how unmatched custom controls appear to a reviewer.

The proposed modern assessment report shows which crawler discovered a URL, which routes returned the expected response, and which identity was verified. A known time limit, scope block, or browser failure should give a reviewer a reason for a gap. Route grouping should preserve app states and role differences that affect the outcome. An authenticated route needs an expected response for that identity, since a public sign-in page can return HTTP 200.

Use Strict scope for self-contained fixtures. For apps that need a separate identity provider or asset host, make the approved request destinations explicit and record third-party loads separately from assessed routes. ZAP's Flexible scope permits out-of-scope resources to load. Test what the profile actually allows during startup, authentication, redirects, and crawling independently. Treat ZAP's optional modern-app detection as a hint. A missed detection should be visible rather than silently skipping the browser phase of an explicitly selected modern assessment.

Keep adaptive waits for general navigation. For known app journeys, add bounded readiness checks tied to an element or expected response and explain when they time out. A page can change after traffic settles, and an event stream can stay open while the page is usable. Add local fixtures for delayed rendering, hash routes, role-gated navigation, pagination, and an idle stream. Compare traditional-only, browser-only, and combined runs with pinned browser and add-on versions, the same request and time budgets, and repeated runs. Track extra eligible routes, repeated visits, skipped state-changing controls, zero requests to unapproved fixture origins, p95 run time, and peak memory. Require each known route to be reached or reported with a reason before calling the fixture complete.

The modern profile should fail its browser readiness check when the browser cannot start or its extension cannot communicate. The packaged baseline already fails a run whose Client Spider browser completed no task. Detecting an extension that cannot communicate remains open. Require an observed response from the intended start route before a crawl can count as complete. Keep the traditional Spider results available when the browser phase is blocked and mark the combined assessment incomplete.

[ZAP's Client Spider recommendation](https://www.zaproxy.org/blog/2026-07-06-client-spider-now-recommended/), [Crawlground results](https://www.zaproxy.org/docs/scans/crawlground/), [Crawl Maze results](https://www.zaproxy.org/docs/scans/crawlmaze/), [Client Spider options](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/spider-options/), [Pinned click selection](https://github.com/zaproxy/zap-extensions/blob/client-v0.35.0/addOns/client/src/main/java/org/zaproxy/addon/client/spider/actions/ClickElement.java), [Pinned wait strategy](https://github.com/zaproxy/zap-extensions/blob/client-v0.35.0/addOns/client/src/main/java/org/zaproxy/addon/client/spider/AdaptiveWaitStrategy.java), [Client add-on changelog](https://www.zaproxy.org/docs/addons/client/changelog/), [Browser readiness in Playwright](https://playwright.dev/docs/api/class-page#page-wait-for-load-state)

### Browser evidence and fixture plan

Client Spider 0.35.0 returns progress `100` for a stopped run. A time limit can stop the run, and an explicit stop starts cleanup on another thread. Wait for the collection to finish and store the reason the run ended before using `exhausted` in an assessment. The packaged scans follow this rule. They wait for the terminal status and use ZAP's statistics to tell a normal end from a time limit or a browser that completed no task. [Run health](browser-evidence-plan.md#run-health-and-exported-evidence) [Pinned status view](https://github.com/zaproxy/zap-extensions/blob/client-v0.35.0/addOns/client/src/main/java/org/zaproxy/addon/client/spider/ClientSpiderApi.java#L280-L282), [pinned time-limit handling](https://github.com/zaproxy/zap-extensions/blob/client-v0.35.0/addOns/client/src/main/java/org/zaproxy/addon/client/spider/ClientSpider.java#L242-L250), [pinned stop and cleanup handling](https://github.com/zaproxy/zap-extensions/blob/client-v0.35.0/addOns/client/src/main/java/org/zaproxy/addon/client/spider/ClientSpider.java#L882-L905)

The pinned Client Spider applies its Strict proxy filter after Selenium returns the driver. Selenium 15.62.0 can run browser hooks and synchronous launch scripts before returning. Measure actual fixture arrivals separately during startup, authentication, navigation, and redirects. The code review identifies when to measure. Packaged browser checks remain in progress. [Pinned Strict filter order](https://github.com/zaproxy/zap-extensions/blob/client-v0.35.0/addOns/client/src/main/java/org/zaproxy/addon/client/spider/ClientSpider.java#L1138-L1161), [pinned Selenium launch order](https://github.com/zaproxy/zap-extensions/blob/selenium-v15.62.0/addOns/selenium/src/main/java/org/zaproxy/zap/extension/selenium/ExtensionSelenium.java#L925-L968)

The next browser fixture should use a fresh capture session for each run and role. The fixture logs the request arrival, the capture verifies the intended HTTP result, and the browser observation verifies the expected application state. Record the termination cause and when the capture finished before evaluating coverage.

| Synthetic fixture | Acceptance check |
| --- | --- |
| Delayed page content with an open event stream | A known element appears within its own time budget and the response and visible state are recorded separately. |
| Two roles with separate pages, an expired session, and an HTTP 200 sign-in page | The expected role's response and visible state verify correctly. The wrong role, expired session, and sign-in page leave authenticated coverage incomplete. |
| Approved resource and an unapproved second fixture origin | Expected resource arrivals and the unapproved receiver's arrival count are checked independently during startup, login, navigation, and redirects. The unapproved count must be zero. |
| Normal end, cancellation, and a short time limit | Only the normal end can satisfy completion. Each other outcome keeps its own reason even when progress reads `100`. |
| Duplicate, stale, and cached observations | Duplicates count as one verified route. Stale evidence and an earlier response can't confirm the current run. Cached UI states are recorded as browser observations with their own evidence. |

### Finding verification and team decisions

ZAP represents alerts as potential findings with separate risk and confidence. Its bundled Retest add-on can generate Automation Framework plans and assess whether a matching alert is present or absent. The pinned generator copies request URLs and bodies and can include alert evidence in the plan. Its generated checks look for alert absence. A changed rule, missing credentials, or a failed request can also lead to an absent match.

**WireZap action.** Preserve the original rule output and put verification in its own record. Capture target environment and build, authorized scope, authenticated identity when applicable, route and expected response, rule version and policy, validation method, observed evidence, and reviewer. Reuse ZAP Retest and Automation Framework checks where they fit. Keep raw plans private and treat any replay that can change state as a separate explicit action. Provide a shareable verification summary with no runnable replay material.

| Verification result | Meaning | Team action |
| --- | --- | --- |
| Reproduced | The intended route, identity, and rule ran and the expected evidence was observed. | Send the verified finding to its owner with a sanitized description of expected and observed behavior. |
| Did not reproduce | The prerequisite checks passed and the same relevant coverage produced a valid negative result. | Propose closure with the environment, revision, evidence, and reviewer decision. |
| Inconclusive | A prerequisite failed, the rule did not run, a queue was still pending, or relevant evidence could not be obtained. | Leave the finding open and show the blocker. |
| Dismissed | A reviewer recorded why the observation is a false positive or outside the agreed scope. | Retain the decision, original finding, and any expiry or review date. |

Verify the decision logic on labeled positive and negative fixtures, plus wrong-role, disabled-rule, timeout, and unavailable-target cases. Track false matches and missed expected matches on that labeled set. Record scanner confidence separately from human verification and workflow status. A finding can stay open while its latest verification is inconclusive.

A local check of ZAP's passive rule `10021` illustrates the distinction. An ordinary response missing the expected header raised the alert. Both a corrected response and a simulated service outage returning HTTP 503 produced no matching alert. The corrected response is eligible for a negative verification result. The outage belongs in the inconclusive state.

[ZAP alert fields](https://www.zaproxy.org/docs/desktop/start/features/alerts/), [Retest documentation](https://www.zaproxy.org/docs/desktop/addons/retest/), [Pinned Retest generator](https://github.com/zaproxy/zap-extensions/blob/retest-v0.11.0/addOns/retest/src/main/java/org/zaproxy/addon/retest/RetestPlanGenerator.java), [Automation alert tests](https://www.zaproxy.org/docs/desktop/addons/automation-framework/test-alert/), [Upstream false-positive guidance](https://www.zaproxy.org/faq/how-do-i-handle-a-false-positive/)

### Shared finding history

ZAP can export reports and has a Bug Tracker add-on for creating issues. Build the WireZap workflow around a durable finding record first. Use a versioned identifier based on the target, rule and alert variant, method, route template, and affected input where relevant. Keep run, role, code revision, and observations as history. That lets a team see repeated observations on one finding and distinguish two behaviors when they genuinely require different fixes.

**WireZap action.** Start with a redacted report bundle and an issue draft. Give each finding an owner, workflow status, last verified revision, reviewer decision, next action, and optional issue link. Include a run summary with scope, excluded or unreachable areas, verified coverage, new findings, changes, and items awaiting review. Put manual notes and verification results in an ordered activity history. Separate assessment permissions from the right to export detailed evidence. With connected trackers, show the destination and content for review, link back to the same finding, and reuse that issue on subsequent runs.

The desktop review now supports saving a PDF, copying the file to another app and preparing an unsent email draft. The next acceptance check is to open the draft in a real Windows mail client, inspect the attachment and close without sending. Keep external approval and password delivery separate from the recipient file. [Report sharing guide](assessment-evidence.md#save-copy-or-email-a-reviewed-pdf)

Produce human-readable HTML or Markdown plus structured JSON from the same sanitized finding data. Keep SARIF optional for repository workflows with a meaningful source mapping and stable fingerprints. Test that sharing the same run twice produces the same finding identifiers, reopening after a regression keeps the original history, and a stale team edit cannot silently replace a later review. Test redaction across exports, private links, and issue drafts using synthetic values. Hosted team access and issue synchronization follow after the local bundle and state transitions are stable.

[ZAP Bug Tracker](https://www.zaproxy.org/docs/desktop/addons/bug-tracker/), [Report template catalogue](https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/), [GitHub SARIF upload and fingerprints](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

## Default add-ons and candidates

| Add-on | Decision | Release acceptance |
| --- | --- | --- |
| Server-Sent Events (`sse` 15, alpha) | Candidate outside the current default pins. It adds visibility into event streams used by live dashboards and other streaming web apps. | Verify two ordered events in the desktop UI, clean closure, and behavior alongside ordinary HTTP and WebSocket traffic. |
| Image Location and Privacy Scanner (`imagelocationscanner` 9, beta) | Candidate outside the current default pins. It finds GPS and other identifying metadata in images already passing through the proxy. | Verify synthetic tagged and clean images, size and parsing limits, and redacted sharing before adding it to the supported defaults. |
| Client Side Integration (`client`), Authentication Helper (`authhelper`), Automation Framework (`automation`) | Build the proposed browser and authentication workflow with these existing defaults. Surface browser availability and login verification during setup. Packaged scans already report a browser that never completed a task. | A clean profile can run the local browser/authentication fixture. A missing browser or an expired session produces a clear error. Cover legacy AJAX jobs with a compatibility fixture. |
| OpenAPI (`openapi`), GraphQL (`graphql`), Postman (`postman`), Reports (`reports`) | Expose these existing defaults in the fork's documentation, CI examples, and first-run setup. | Local definitions load successfully, API requests stay within the selected fixture scope, and CI produces a readable summary and an appropriate machine-readable report. |
| Alert Filters (`alertFilters`), Requester (`requester`), Replacer (`replacer`), WebSockets (`websocket`), Retire.js (`retire`) | Use these existing defaults for triage, manual verification, and passive workflows. | Verify installed IDs and versions against the published inventory on clean install and upgrade. |
| Params (`params`), HTTPS Info (`httpsInfo`) | Both are pinned defaults at the current fork revision. Params is part of the migration from the legacy core extension, which is still present in the source. HTTPS Info includes an active rule and retains its alpha label. | Verify stored-session and API compatibility for Params. Verify scope and explicit activation before exercising HTTPS Info's active feature. |
| Access Control Testing, beta rule packs, Custom Payloads, and OWASP PTK | Pinned defaults at the current fork revision. The PTK browser runtime has a separate AGPL notice. Check the fork manifest for exact versions and upstream maturity levels. | Measure browser features and rule behavior separately from installation. Preserve matching upstream notices and source links. |
| gRPC (`grpc`), MCP (`mcp`) | Optional add-ons for future evaluation. | Validate the intended workflow, permissions, and new runtime requests before promotion. |

The verified upstream 2.17.1 Linux archive shipped AJAX Spider and the standalone DOM XSS rule. The current fork's pinned defaults omit both. Legacy AJAX job compatibility needs a check against the actual fork bundle.

[Marketplace](https://www.zaproxy.org/addons/), [SSE documentation](https://www.zaproxy.org/docs/desktop/addons/server-sent-events/), [Image privacy scanner documentation](https://www.zaproxy.org/docs/desktop/addons/image-location-and-privacy-scanner/), [Params migration release](https://github.com/zaproxy/zap-extensions/releases/tag/params-v0.1.0), [Upstream crawler transition](https://www.zaproxy.org/blog/2026-10-01-zap-updates-september-2026/)

## Delivery phases

| Phase | Status | Work | Exit criteria |
| --- | --- | --- | --- |
| 0. Establish WireZap CI | **In progress** | Extend the existing Java 17 and 21 build checks with a portable Linux archive and fresh-profile startup gate. Separate validation from publishing. | Both CI matrix jobs pass on the new changes and the Linux gate checks the generated archive. Publication jobs use WireZap destinations and explicit triggers. |
| 1. Ship a packaging preview | **In progress** | Validate the WireZap portable Linux archive built from the current fork source and pinned manifest. Build any headless image from the same staged inventory. Evaluate SSE and image privacy separately. | The first launch loads the expected add-ons with outbound access blocked. Publish inventory and checksum with the archive. Pass listener, certificate, session reset, proxy, and add-on smoke checks. |
| 2. Make assessment results trustworthy | **In progress** | The offline evaluator, finding classifier, shareable export, and comparison of recorded runs are implemented and tested locally. Team drafts can include a numbered review bound to the original assessment and capture. Connecting crawler and authentication evidence to live assessments remains open. | The SPA, two-role app, and API fixtures pass. Tests distinguish reached, verified, and inconclusive outcomes, block unapproved fixture requests, and confirm redaction and stable finding IDs across exports. |
| 3. Broaden distribution and maintain compatibility | **In progress** | The Linux preview has a [file-level CycloneDX inventory and embedded BOM coverage report](../RELEASING.md) checked against the finished archive. Expand to a Windows portable package and multi-architecture containers. Add native installers after signing and packaging are verified. Upstream's 2.17.1 release was its first with signed Windows packages, which let ZAP join the Microsoft Store. WireZap's Windows signing remains open. Compare upstream fixes at each stable update and review new add-on versions independently. | Each supported artifact has a verified inventory, checksum and dependency/SBOM record, an upgrade test from a previous release, and a documented rollback to a known artifact. |

On first launch, present the local proxy and let the user choose the inspection profile. Give automatic authentication requests, crawler traffic, and active scans explicit entry points. Preserve API authentication, keep fixture evidence synthetic, and identify WireZap downloads clearly alongside upstream attribution.

The initial delivery sequence below started at `4d158f4`. The current archive smoke test uses a fresh ZAP home and verifies the installed inventory. The [preview measurements](#preview-performance-and-isolation) record archive size, fresh-profile startup and memory against stock 2.17.1.

The offline workflow checks browser readiness, route evidence, and finding verification prerequisites. Stable finding identifiers support comparisons between runs. A team draft can include a saved reviewer decision alongside those results. The retention command checks each original evidence file against that revision. The [manual ticket handoff](assessment-evidence.md#track-a-manual-ticket-handoff) reserves the reviewed bytes and records an observed ticket. Connected tracker synchronization remains open.

[Upstream Java CI](https://github.com/YurilLAB/WireZap/blob/c59b316f021dc68a9e733a0903721b7c05864ed8/.github/workflows/ci.yml), [Automation Framework](https://www.zaproxy.org/docs/automate/automation-framework/), [ZAP API security defaults](https://www.zaproxy.org/faq/why-is-an-api-key-required-by-default/), [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)

### Status and acceptance

| Status | Use |
| --- | --- |
| Pending | The work is planned and implementation or validation has yet to begin. |
| In progress | Implementation, review, or acceptance checks are underway. Record the checks remaining. |
| Completed | A discrete deliverable meets its stated acceptance criteria. Link to the evidence and name the tested scope. |
| Tested and validated | A specific check passed for the recorded revision, artifact, environment, and fixture. |
| Not completed | An attempted acceptance check remains open or blocked. Record what stopped the check and what would allow it to proceed. |

Each phase has its own exit criteria. Passing a local check advances that item and leaves broader browser, hosted CI, or release criteria open where they still need evidence.

The [December validation record](roadmap-status.md#december-evidence-and-handoff-checks) lists the new isolated daemon fixture, source builds, independent review of the pinned Client Map exporter, and the exact test and fuzz coverage for the assessment and handoff changes.

### Build and package validation

| Check | Status | Evidence |
| --- | --- | --- |
| Default pin provenance | Tested and validated | All 55 filenames, URLs, and SHA-256 values match the pinned upstream catalogue and the actual add-on bytes. The manifest then included the macOS WebDriver, removed in December 2026. An independent dependency check passed for the full, core, and Linux selections. |
| Linux archive validation | Tested and validated | The source-built Linux archive contains 53 pinned add-ons. Gradle and an independent tar inspection checked their names and hashes. Companion fixtures rejected altered, missing, duplicate, nested, and wrong-platform entries. |
| Fresh-profile startup | Tested and validated | On Temurin Java 17 and 21, the authenticated loopback API reported exactly 53 installed add-ons with matching archive filenames. Both applications shut down cleanly. |
| Earlier local Java 17 and 21 builds | Tested and validated | `assemble check :zap:verifyLinuxPackage` passed on both. Each run had 2,776 passing core tests, 4 skipped, and 136 passing bundle tests. The local runs used a test-only Mockito agent. |
| Current local Java 17 build and package verification | Tested and validated | `assemble`, `check`, and `:zap:verifyLinuxPackage` passed using the verified pins and cached dependencies. The core and bundle tests ran again. Test output recorded 2,776 core tests passed, 4 skipped, and 136 bundle tests passed. |
| Current local Java 21 tests and package verification | Tested and validated | A verified Temurin 21 JDK compiled the current sources, then ran the core and bundle suites in fresh JVMs under the ordinary user. Results were 2,776 core tests passed, 4 skipped, and 136 bundle tests passed. `:zap:verifyLinuxPackage` passed using the pinned local add-ons. |
| Download and manifest updates | Tested and validated | Real fetch, wrong digest, cleanup, retry, malformed manifest, and catalogue update checks passed. The unchanged official catalogue yielded all 55 existing pin values. |
| Hosted CI and preview release | In progress | GitHub Java CI and CodeQL passed for the published packaging and assessment changes at `4d158f4`. This iteration adds an isolated HTTP evidence check. Signing, release preparation and publication remain open. [Java CI](https://github.com/YurilLAB/WireZap/actions/runs/47476683788), [CodeQL](https://github.com/YurilLAB/WireZap/actions/runs/47476683752) |
| Byte-for-byte archive reproducibility and component SBOM | In progress | Two builds of one commit give the same core JAR and Linux archive, byte for byte: the Java dependency BOM is written in the CycloneDX reproducible mode (no timestamp, a serial number derived from its contents), `SOURCE_DATE_EPOCH` fixes the manifest date and the archive's file modes no longer follow the checkout's umask. Java CI checks this on every push. The add-on hash inventory establishes exact inputs. The preview reports which components carry readable embedded BOMs. Transitive dependency completeness remains open. |

The previous iteration's validated Java 17 artifact was `ZAP_2.18.0-SNAPSHOT_Linux.tar.gz` with SHA-256 `4396fe6ae8f929a830b4f8db1ee080b33e560ba252f0ec8cb44ed25df611105c`. Its tar passed an independent check for unique paths, the launcher, and both third-party notice files. CI keeps the package inventory test separate from browser and detection tests.

The first Java 21 unit run used a namespace that mapped the test user to UID 0. It failed the unreadable-file fixture. An independent mode-000 file check confirmed that the mapped user could read bytes the ordinary user could not read. The full suite ran again under the ordinary user and passed with its existing skip count. The packaged daemon smoke continued to run in the loopback-only namespace.

### Preview performance and isolation

The footprint checks used the official stock 2.17.1 Linux archive and the verified WireZap 2.18.0-SNAPSHOT Linux archive identified below. The WireZap check matched all 53 bundled add-on digests against the manifest and verified both third-party notice files. Extracted sizes sum regular file lengths. [Upstream release catalogue](https://github.com/zaproxy/zap-admin/blob/master/ZapVersions.xml)

| Measured item | Stock ZAP 2.17.1 | WireZap preview |
| --- | ---: | ---: |
| Bundled add-ons | 48 | 53 |
| Archive bytes | 252,379,499 | 273,015,481 |
| Extracted file bytes | 288,715,822 | 310,297,739 |
| Extracted regular files | 148 | 154 |

Six launches per archive used Temurin 17.0.21.1 and separate fresh profiles. The order alternated across pairs after one warmup per archive. The timing runs used warmed filesystem caches, silent daemon mode, and start-up update checks disabled. Readiness was the first complete authenticated add-on inventory from the local API. The harness verified the exact installed inventory, rejected requests with missing or invalid keys, and waited for clean shutdown. JVM memory was read from Linux `/proc` at readiness.

| Measure across six launches | Stock ZAP 2.17.1 median (range) | WireZap preview median (range) |
| --- | ---: | ---: |
| Start to verified inventory, seconds | 4.47 (4.21 to 4.89) | 4.75 (4.41 to 5.13) |
| JVM resident memory at readiness, KiB | 554,006 (535,396 to 569,104) | 568,242 (548,312 to 627,728) |
| JVM high-water memory by readiness, KiB | 554,006 (535,396 to 569,104) | 568,242 (548,312 to 629,296) |
| Shutdown request to process exit, seconds | 5.18 (5.18 to 5.20) | 5.18 (5.18 to 5.20) |
| Profile bytes after shutdown | 191,972,340 (191,972,320 to 191,972,340) | 235,849,123 (235,849,123 to 235,849,123) |

Two separate confirmation pairs used opposite launch orders and yielded startup ranges of 4.476 to 4.929 seconds for stock and 4.427 to 4.451 seconds for the preview. The startup ordering differed between the two series. All 16 timed starts and two untimed warmups passed the exact inventory and shutdown checks. CPU and memory were shared with other processes on the host. Use repeated runs on other environments before setting startup and memory budgets.

| Startup pair | First launch | Stock to ready, seconds | Preview to ready, seconds |
| --- | --- | ---: | ---: |
| Primary 1 | Stock | 4.891 | 4.698 |
| Primary 2 | Preview | 4.210 | 4.408 |
| Primary 3 | Stock | 4.681 | 4.483 |
| Primary 4 | Preview | 4.433 | 4.870 |
| Primary 5 | Stock | 4.505 | 5.135 |
| Primary 6 | Preview | 4.390 | 4.794 |
| Confirmation 1 | Stock | 4.929 | 4.451 |
| Confirmation 2 | Preview | 4.476 | 4.427 |

| Check | Status | Evidence and remaining work |
| --- | --- | --- |
| Linux archive footprint | Tested and validated | Both archive digests were verified before extraction. The byte counts are specific to the verified Linux artifacts. |
| Local startup and memory comparison | Completed | Six isolated fresh-profile launches per package passed the inventory and shutdown checks, followed by two confirmation pairs. The table records the primary measurements and their range. |
| Enforced outbound isolation for timed daemon startup | Tested and validated | The test namespace exposed only loopback. Route probes for non-loopback IPv4 and IPv6 destinations found no route. The stock and WireZap daemon launches validated the inventory and shut down within that namespace. |
| Isolated preview with normal update settings | Tested and validated | The WireZap daemon loaded all 53 add-ons in fresh and reused profiles with its update settings unchanged and startup messages enabled. Missing and incorrect API keys were rejected. The authenticated shutdown returned exit 0. |
| Invalid profile path | Tested and validated | Pointing the isolated WireZap daemon's profile path at an ordinary file returned exit 1, preserved the file, and left the API port closed. |
| Proxy and passive scanner performance | Pending | Measure a separate traffic fixture with ordinary HTTP and a long-lived stream. Record response latency, queue behavior, and session growth before setting release budgets. |

### Offline assessment tooling

Published commit `4d158f4` added the Linux archive verifier, verified downloads, loopback startup check and offline assessment tests on top of `3a1fd80`. GitHub Java CI passed on Java 17 and 21, and CodeQL passed for that revision.

The restored package checks passed locally on Java 17. The current Linux tar matched all 53 pins and independently matched the expected launcher and third-party notices. Its fresh profile installed all 53 add-ons and shut down cleanly. The normal Gradle build, tests, and archive verification passed. Negative tests confirmed the verifier rejected altered, missing, and duplicate add-on entries. The source-built tar's SHA-256 for this iteration is `7c2604d8e242afb405904311685760d7a35460997ceb6222a544f3826f85b5cf`.

The table records the original offline assessment checks. The [status tracker](roadmap-status.md#work-items) covers subsequent desktop reporting, private review history and packaged browser work.

| Item | Status | Evidence and remaining work |
| --- | --- | --- |
| Crawl coverage assessment | Tested and validated | Synthetic records reject false greens from absent readiness, wrong or absent authentication, missing routes, duplicate visits, and failed responses. The evaluator counts only verified in-scope observations. |
| Finding verification | Tested and validated | Positive and negative verdicts both require the matching target, scope, identity, rule, intended response, and completed processing. Mixed evidence or a 503 remains inconclusive. |
| Local allowlisted JSON export | Completed | The offline command emits a shareable assessment summary. Fixture tests passed for stable assessment and finding IDs, duplicate findings, mixed-run rejection, and exclusion of private values. |
| Live collection and team workflow | In progress | The offline command accepts a private assessment with optional recorded HAR route evidence and emits an allowlisted summary. The offline team draft accepts a matching analyst revision. Live Client Spider evidence collection and desktop analyst-review integration remain open. |

Run `python3 -m tools.wirezap assessment.json` from the repository root. The command produces a JSON summary and returns exit 3 if coverage is incomplete or any finding is inconclusive. Assessment IDs identify project-and-run pairs. Finding IDs correlate occurrences across runs. These checks evaluate supplied assertions. Live WireZap evidence collection and detection accuracy require their own fixtures.

Before HAR input was added, the offline suite passed 45 unit and CLI tests. Independent checks covered 6,500 crawl cases, 32,805 verification combinations, 1,000 redaction cases, and 2,000 combined assessment records. The documented CLI example also passed.

### Recorded route evidence from HAR

The `--har` option checks the supplied archive digest, exact declared request method and URL, and known response-body digest. Each route counts once. Browser and extension readiness, required authentication, normal termination, and finding verdicts remain separate checks. The shareable summary contains the coverage totals and allowlisted finding fields. An optional private diagnostics file keeps the evidence status and reason codes for each expected route.

| Check | Status | Result |
| --- | --- | --- |
| Offline regressions | Tested and validated | All 53 unit and CLI tests passed. New tests covered Unicode text and base64 bodies, partial and delta responses, stale or oversized archives, duplicate JSON fields, and privacy. |
| Independent reviews | Tested and validated | Two offline input matrices exercised 19,800 and 1,296 combinations. A separate 24 readiness, authentication, and termination mutations stayed incomplete. |
| Coverage-guided fuzzing | Tested and validated | Atheris 3.0.0 processed 100,000 seeded inputs with no crash or assertion failure. |
| Live export and offline evaluation | Tested and validated | A fresh profile on the source-built Java 17 Linux daemon loaded all 53 add-ons and exported eight loopback fixture requests. The evaluator verified two of seven expected routes. A 200 sign-in page, 302, 503, 206, and a changed query stayed unverified. A modified capture was rejected, the summary omitted synthetic private data, and the daemon shut down cleanly. |
| Client Spider evidence and authenticated coverage | In progress | The initial daemon test used ordinary loopback requests. The packaged Firefox Client Spider now verifies public-page requests against the server log. A separate Firefox fixture checks two roles and session expiry. Collecting equivalent identity evidence from the packaged spider remains open. [Browser checks](browser-evidence-plan.md) |
| Local Chrome Client Spider comparison | Completed | The earlier fixture could not launch Chrome. In December, Chrome for Testing 158 and Firefox 161 reached the same pages with the same request counts on the eight-page field-guide fixture, including the removed-link control and the legacy AJAX job. [Chrome and Firefox comparison](browser-evidence-plan.md) |
| Bodyless HAR exports and created resources | Tested and validated | A real daemon export supplied two zero sizes and omitted text for HEAD, 204, 205 and ordinary empty GET 200. WireZap verified the first three and kept the GET unverified. A POST returning 201 with a corroborated Location and expected body verified the original request. A redirect, stale digest and inconsistent size fixtures remained ineligible. [Evidence guide](assessment-evidence.md#route-evidence-from-a-recorded-har) |

### Private route diagnostics

The optional `--route-diagnostics` file records each expected route's evidence status and matching request count. Use it to distinguish a request absent from the capture from an observed request that failed response checks. A verified response takes precedence when the capture contains several visits to the same route. Manual and HAR route coverage both exclude HTTP 206 partial and 226 delta responses.

The file retains the private route identifiers and coverage blockers. Keep it with the original assessment record and HAR. The regular command output is the shareable summary. Packaged browser evidence collection is still in progress.

| Check | Status | Result |
| --- | --- | --- |
| Local private diagnostics file | Completed | The offline CLI writes per-route evidence to a new private file. Tests passed for separate shareable output, permissions, and refusal to overwrite an earlier file. |
| Unit and CLI tests | Tested and validated | All 67 tests passed. Checks covered existing output behavior, evidence reasons, order, and privacy. |
| Independent input checks | Tested and validated | Review exercised 6,000 structured records and 9,000 archive and digest variations. A separate check exercised 2,000 manual coverage cases. A concurrency check exercised 32 competing writers. |
| Coverage-guided fuzzing | Tested and validated | Atheris passed 100,000 inputs on the main target, 150,000 on a comparison against the previous parser, and 120,000 in a separate run with a larger input limit. |
| Live diagnostics and report privacy | Tested and validated | The Java 17 preview installed 53 add-ons and exported eight local fixture requests. The CLI checked all seven private route rows and verified two intended routes. The shareable summary omitted fixture secrets. The harness also checked file permissions, refusal to overwrite, stale capture rejection, and clean shutdown. |

### Offline comparison of assessment runs

The comparison reads two distinct runs from the same project and produces a shareable view of coverage and finding evidence. It uses the same checks as the individual assessment reports. A finding appears under its stable identifier with a separate value for each run. An absent entry stays absent. A recorded negative verification remains visible as `did_not_reproduce`.

Coverage and comparison limits help reviewers spot changes in the input conditions. The comparison uses the recorded route inventory, authentication requirement, evidence source and request rules. Optional private context labels expose changes in deployment environment, intended role or rule policy. Check the actual build, policy, scope, and identity before drawing a conclusion about a fix.

| Work item | Status | Acceptance criteria |
| --- | --- | --- |
| Local comparison command | Completed | Distinct same-project runs produce deterministic, allowlisted results. Fixtures passed for invalid inputs, same-run and mixed-project refusal, absent and inconclusive findings, changed capture conditions, and repeated use of the same HAR digest. |
| Persistent team review and issue synchronization | In progress | The [local review history](assessment-evidence.md#record-an-analyst-decision) records reviewer decisions against specific evidence. The offline draft checks the selected revision against the assessment and capture. The local handoff handles repeated reservations and ticket IDs. Connected tracker permission, delivery and retry checks remain open. |

| Check | Status | Result |
| --- | --- | --- |
| Offline regressions | Tested and validated | All 89 unit and CLI tests passed. Response checks keep HTTP 206 and 226 findings inconclusive and reject nonempty captured content on `HEAD`, HTTP 204, and HTTP 205 responses. |
| Independent comparison checks | Tested and validated | Independent checks exercised 10,000 prior/current report inputs, 12,000 assessment pairs, and file-size boundaries. |
| Coverage-guided fuzzing | Tested and validated | Atheris passed 250,000 structured manual comparison inputs, 150,000 independent mixed-format comparison inputs, and 150,000 HAR body and diagnostics inputs. |
| Live comparison of two captures | Tested and validated | The Java 17-built preview loaded all 53 add-ons under Java 17, Debian OpenJDK 21, and Temurin 21 in loopback-only namespaces. The separately built Java 21 preview passed the same fixture on Temurin 21. Two sessions per run exported eight and one requests. WireZap verified two and one of seven expected routes and kept both runs incomplete. The fixture checked stale HAR rejection, report redaction, and clean shutdown. |

## Preview inputs and verification

| Artifact | SHA-256 |
| --- | --- |
| `ZAP_2.17.1_Linux.tar.gz` | `422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58` |
| `ZAP_2.18.0-SNAPSHOT_Linux.tar.gz` built on Java 17 | `7c2604d8e242afb405904311685760d7a35460997ceb6222a544f3826f85b5cf` |
| `ZAP_2.18.0-SNAPSHOT_Linux.tar.gz` built on Java 21 | `d189c4c544d914f4278385673113337ed87582217fd7e73a89b845955636136a` |
| `sse-alpha-15.zap` | `b404360c6b83fca35830b0baed8344fdd14fa36425c2bbcf366da27f4c3f4dea` |
| `imagelocationscanner-beta-9.zap` | `376b1cbb42f1e9a664fb448ef1a4e92aedf85def8aac168a996c1fd866a55feb` |

- The upstream archive and both add-on files matched their release digests. Both add-on manifests specify ZAP 2.17.0 as their minimum. Image Location and Privacy Scanner requires Common Library `>=1.40.0 & <2.0.0`, and the shipped version is 1.44.0.
- A clean Linux command-line launch with the add-ons staged inside the application package saw 50 installed add-ons, up from 48, with the same versions of all 48 upstream add-ons. Both launches used a clean profile and silent mode. The subsequent headless browser fixture used Firefox ESR and the stable Linux bundle's GeckoDriver.
- A two-event SSE response traversed the local proxy intact. On a synthetic JPEG pair, the enabled image privacy rule `10103` flagged only the image carrying identifying EXIF fields. End-to-end SSE event rendering, large-image behavior, and shareable-report redaction remain release checks.
- A separate loopback daemon accepted its API key and rejected missing or invalid keys. Two fixture requests reached their servers, and passive scanning restricted to the configured scope raised rule `10103` only for the in-scope image. Creating a new session cleared the fixture sites, alerts, and named context.
- Public CA exports from two fresh application homes produced different certificates. Restarting with the same home reused its CA. The public exports contained certificates only. An end-to-end HTTPS and browser-trust test remains pending.
- Traditional JSON included a synthetic query value and GPS-derived alert evidence. The full-message template also included a synthetic cookie value. These tests exercised the pinned stable upstream templates, prior to implementing a WireZap export.
- The earlier local Gradle `check` at upstream baseline `c59b316f` recorded **2,776 passed, 4 skipped, 0 failed**. Local tests used Mockito as a startup agent to work around restricted self-attachment. GitHub later passed Java 17 and 21 `assemble`, `check`, and GUI tests for fork commit `3a1fd80`. This evidence is tied to those revisions.
- The add-on experiment ran against a local copy of the upstream Linux release.

[Linux release files](https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1), [SSE 15 release](https://github.com/zaproxy/zap-extensions/releases/tag/sse-v15), [Image Location and Privacy Scanner 9 release](https://github.com/zaproxy/zap-extensions/releases/tag/imagelocationscanner-v9), [Mockito's Java 21 instrumentation setup](https://javadoc.io/static/org.mockito/mockito-core/5.24.0/org.mockito/org/mockito/Mockito.html)

### Local crawler and validation results

The figures below are single runs against a six-route loopback fixture using ZAP 2.17.1, Client Side Integration 0.35.0, and, for the browser runs, Firefox 153.8.0 ESR with GeckoDriver 0.37.1. The second local server hosted one image. Successful HTTP requests recorded by the fixture server determine route coverage.

| Profile | Named routes reached | Requests to the assessed fixture | Requests to the second fixture |
| --- | ---: | ---: | ---: |
| Traditional Spider | 2 of 6 | 5 | 0 |
| Firefox Client Spider, Strict | 5 of 6 | 14 | 0 |
| Firefox Client Spider, Flexible | 5 of 6 | 14 | 7 |
| Firefox Client Spider, Strict, with pointer styling on the custom control | 6 of 6 | 18 | 0 |

The Chrome for Testing launch preflight failed with a workspace socket permission error. Despite this, both Chrome Client Spider plans exited successfully and the fixture logged zero requests. This demonstrates why WireZap should gate crawl success on a working browser and observed coverage. The packaged scans now fail a Client Spider run whose browser completed no task. These trials did not compare supported Chrome coverage, authenticated navigation, or performance under load.

The separate rule `10021` fixture verified the alert-present baseline and the two alert-absent outcomes with different HTTP results. Local verification and shareable JSON shipped in fork commit `4d158f4`. Commit `9e6e554` subsequently added private review history. Comparing runs using the identity and visible screen recorded by the packaged browser remains open.
