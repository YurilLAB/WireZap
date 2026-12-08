# Project research and development priorities

Research date: **5 December 2026**. Starting upstream/fork commit:
[`c59b316f021dc68a9e733a0903721b7c05864ed8`](https://github.com/zaproxy/zaproxy/commit/c59b316f021dc68a9e733a0903721b7c05864ed8).
This is a separate web and API security testing project. The goal is to improve its usefulness and reliability through measurable changes.

## Assessment

ZAP supplies an established scanning application, extensible request and response handling, a desktop interface, daemon/API operation,
authentication/session infrastructure, and a large add-on ecosystem. The fork can build on that foundation.
An improved default installation is a useful first milestone, but a larger add-on count by itself does not establish better detection,
fewer false positives, faster scans, or more reliable authentication.

The initial changes therefore focus on a reproducible bundle, automatic provisioning for ordinary development builds,
artifact integrity, dependency compatibility, and clear build instructions. Subsequent work should compare against a pinned upstream baseline
using the same targets, credentials, scope, policies, resource limits, and evaluation rules.
For the first comparison, keep the core revision identical and vary only the default add-on selection and intended scan configuration.
A comparison with the latest stable product is also useful, but should be reported separately so development-branch changes are not attributed to this fork.

## The core and the add-on ecosystem

The fork contains ZAP's application core. It does not contain the source of every feature installed with the application.
Most add-ons are maintained in [`zaproxy/zap-extensions`](https://github.com/zaproxy/zap-extensions), while some live in dedicated repositories.
The [official source-build guide](https://www.zaproxy.org/docs/developer/quick-start-build/) describes installing mandatory add-ons before running the core.

| Responsibility | Main implementation location | Development consequence |
| --- | --- | --- |
| Startup, desktop/daemon/command-line selection | Core `ZAP`, bootstrap classes | Changes must work in both GUI and headless use. |
| Sessions, contexts, history, site tree, alerts | Core model, controller, database and history packages | Changes must preserve lifecycle and evidence integrity. |
| Extension lifecycle and API contracts | Core `ExtensionLoader`, `ExtensionHook`, `AddOnLoader` | Compatibility with separately released add-ons matters. |
| Active scan scheduling and input variants | Core scanner and active-scan extension | Useful for orchestration, concurrency and scheduling changes. |
| Active/passive vulnerability rules | Add-ons, including `ascanrules` and `pscanrules` | Detection improvements usually belong in a rule or add-on. |
| Modern HTTP transport and proxy implementation | Network add-on | Changing old core proxy classes may not change the current runtime path. |
| Passive scan engine | Passive Scanner add-on | Completion and backlog handling must be considered separately from active scans. |
| Browser crawling, authentication helpers, API imports, automation, reporting | Their respective add-ons | Pin and test the combined installation, not only the core commit. |

Core `Proxy.java` is deprecated in favor of the Network add-on, and core `ExtensionPassiveScan` includes compatibility delegates.
The [Network](https://www.zaproxy.org/docs/desktop/addons/network/),
[Passive Scanner](https://www.zaproxy.org/docs/desktop/addons/passive-scanner/), and
[scanner-rule](https://www.zaproxy.org/docs/desktop/start/checks/) documentation describe these boundaries.

The reviewed core has a shared model/controller and a current session. A context is useful scan configuration, but it should not be treated as a
complete independent-tenant security boundary. Separate processes and home directories are a straightforward choice for independent jobs
with different credentials or data-retention requirements. This is an architectural recommendation, not a claim that concurrent scans are unsupported.

The default session database is HSQLDB through `ParosDatabase`; the experimental alternate SQL backend is a separate configuration path.
History and site-tree updates, database writes, browser activity, response parsing, and passive queues are all reasonable profiling targets.
No performance bottleneck has been established by source inspection alone.

## Useful capabilities already present upstream

The [Automation Framework](https://www.zaproxy.org/docs/automate/automation-framework/) provides YAML orchestration, authentication and session settings,
scan/import/report jobs, and outcome tests. It is a better starting point for repeatable workflows than introducing another orchestration system immediately.

[Client Spider](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/spider/) and browser-side integration are central to modern JavaScript applications.
Upstream has been moving away from the legacy AJAX Spider and DOM XSS packages in development distributions.
This fork follows that default direction while retaining selected components' actual alpha/beta maturity labels.

[Authentication Helper](https://www.zaproxy.org/docs/desktop/addons/authentication-helper/) supports several authentication approaches and diagnostics.
Authentication should be measured continuously: reaching a login page is not evidence that a protected feature was scanned as the intended user.
Configured logged-in indicators, required endpoint checks, and success/failure statistics can distinguish valid coverage from an apparently successful empty scan.

OpenAPI, GraphQL, Postman, and SOAP support expand API discovery. Schema import still needs suitable authentication and test data.
[Sequence Scanner](https://www.zaproxy.org/docs/desktop/addons/sequence-scanner/) supports stateful workflows;
[Retest](https://www.zaproxy.org/docs/desktop/addons/retest/) can generate plans for selected findings.
These are useful foundations for improving reproducibility and verification.

The [Access Control Testing add-on](https://www.zaproxy.org/docs/desktop/addons/access-control-testing/) evaluates explicitly configured user/resource expectations.
Its presence does not mean the scanner can infer every application's business authorization rules.

Current upstream also has [AI and MCP-related functionality](https://www.zaproxy.org/docs/ai-features/).
Adding an LLM wrapper alone would therefore not establish a novel capability. Any future AI feature should be evaluated for useful outcomes,
data handling, controllability, and reproducibility, with a reliable non-AI path for the underlying operation.

## Version and quality baseline

The starting `main` branch identifies itself as **2.18.0-SNAPSHOT**. The latest stable release observed during this research was
[2.17.1](https://www.zaproxy.org/docs/desktop/releases/2.17.1/), published on 29 November 2026.
A development branch and a stable release are different baselines even when they share most of the application code.

Observed upstream checks at the starting commit:

| Check | Observation | Limit |
| --- | --- | --- |
| [Java CI](https://github.com/zaproxy/zaproxy/actions/runs/47318046469) | Successful | Upstream run, before fork changes. |
| [CodeQL](https://github.com/zaproxy/zaproxy/actions/runs/47318046342) | Successful | Static analysis is not a proof of correctness. |
| [Docker integration run](https://github.com/zaproxy/zaproxy/actions/runs/47244278506) | Successful on `81c523d9...` | This is an earlier commit. |
| [Check For ZAP Errors](https://github.com/zaproxy/zaproxy/actions/runs/47332285049) | Failed | Published nightly/all-add-on environment, not a clean isolated core reproduction. |

The failing error-check log reports a Graal.js concurrent-access error in `SuspiciousInputTransformation.js`. The workflow updates and installs all add-ons
into published images. That establishes a specific ecosystem integration failure in that run; it does not establish a new exploitable core vulnerability.
It also demonstrates why installing every available add-on is a poor substitute for validating a selected combination.

The core CI runs `assemble`, `check`, and separate GUI tests on Java 17 and 21. The project has binary compatibility checks, CodeQL,
JaCoCo/Sonar integration, formatting rules, dependency update automation, and CycloneDX support. GUI tests are not implied by `check` alone.
Error Prone's current configuration enables only a small set of rules; it should not be described as comprehensive security analysis.

The starting macOS packaging source pinned JRE `17.0.17+10`, while the 2.17.1 security release pins `17.0.21.1+2` with new SHA-256 values.
The fork's packaging change carries forward those patched runtime pins and verification hashes from the release.
The [official announcement](https://www.zaproxy.org/blog/2026-11-29-zap-2-17-1/) describes the security reason and affected runtime/hardware conditions.
WireZap removed macOS packaging in December 2026, so it no longer builds these runtime pins.

Several inherited workflows use upstream container images, bot secrets, registry destinations, or service project identifiers.
For example, `docker/Dockerfile-tests` uses the upstream nightly image. Future integration CI must contain the actual fork-built core and selected add-ons,
otherwise a green run can largely validate upstream binaries. Publishing and signing identities must be configured separately for this fork.

The initial fork configuration adds an exact upstream-repository condition to the 18 service jobs across 17 inherited workflows.
This keeps upstream publishing, announcements, CLA handling, issue bots, external-target checks, and service uploads inactive in the fork.
Java CI, CodeQL, and the Python packaged-scan tests remain available. Java CI and CodeQL also support manual dispatch so the first
fork commit can be tested after enabling GitHub Actions. Java CI and packaged-scan tests explicitly request read-only repository contents.
The guarded jobs need deliberate adaptation before becoming part of this project's release or integration pipeline.

## Development priorities

### 1. Establish a reproducible application

Keep a recorded core commit, add-on manifest, Java version, browser/WebDriver versions, and scan policy for each evaluated build.
Verify both full and minimal packages. Test startup from a fresh home, then test upgrades with an existing home.
Keep local add-on development explicit so it cannot silently alter a distributed default bundle.

### 2. Improve coverage and explain incomplete scans

Build controlled fixtures for traditional sites, JavaScript navigation, authenticated pages, API schemas, and stateful transactions.
Record the intended endpoints and operations, which were reached, and why others were missed.
Treat authentication loss, browser failures, rate limits, disconnected targets, unsupported features, and unfinished passive analysis as distinct outcomes.
The [target-scanning issues guide](https://www.zaproxy.org/docs/getting-further/automation/target-scanning-issues/) is a useful starting point.

A report should make the scope and evidence of a completed scan understandable. A zero-alert result without coverage evidence is inconclusive.

### 3. Improve detection with attributable test cases

For every new or changed rule, maintain vulnerable and non-vulnerable fixtures, a clear expected result, and an explanation of the distinguishing evidence.
Measure false positives as carefully as successful detections. Keep separate results for rule families and application types so improvements in one category
do not hide regressions elsewhere. Confirm findings where practical and retain enough evidence to reproduce them without retaining unnecessary credentials.

Use a fixed comparison set for the fork and upstream, and retain a separate set that was not used while tuning the rules.
Report counts, denominators, exclusions, and inconclusive runs. Do not generalize a benchmark score into a claim of universal superiority.

### 4. Profile before optimizing

Measure elapsed time, memory, CPU, request counts, browser time, storage growth, and queue sizes on the same controlled workload.
Identify whether the limiting resource is crawling, application latency, authentication, rule execution, database writes, or UI work.
Changing concurrency can change both load and evidence quality; compare resulting coverage and error rates as well as speed.

### 5. Preserve modularity and operational safety

Prefer a custom add-on or a narrowly scoped core change when the extension contracts support it.
Retain API-key and network access controls when exposing the daemon. Keep job data and credentials isolated.
External callback services, browser integrations, and future model providers need explicit configuration appropriate to the deployment.

The immediate deliverable is a better-defined development and packaging baseline. A claim that the fork outperforms upstream should follow measured
improvements in coverage, accuracy, usability, or resource use, supported by reproducible evidence.
