# WireZap documentation

Start with what you want to do. Each guide says what it covers at the top, and the
[README](../README.md) covers downloading, installing and a first scan.

```mermaid
flowchart LR
    q{"I want to..."}
    q --> learn["learn the desktop"] --> walk["Desktop walkthrough"]
    q --> crawl["find every page"] --> spider["Adaptive Spider"]
    q --> scan["test for vulnerabilities"] --> how["How WireZap works"]
    q --> share["share findings safely"] --> evidence["Assessment evidence"]
    q --> ci["scan in a CI pipeline"] --> codes["Error codes"]
    q --> compare["compare WireZap with ZAP"] --> results["Comparison with ZAP"]
    q --> build["build or change WireZap"] --> building["Build and test"]
```

## Contents

- [Start here](#start-here)
- [Use the desktop](#use-the-desktop)
- [Find pages and test them](#find-pages-and-test-them)
- [Report and share findings](#report-and-share-findings)
- [Automate scans](#automate-scans)
- [Results and benchmarks](#results-and-benchmarks)
- [The project](#the-project)
- [Develop WireZap](#develop-wirezap)
- [Glossary](#glossary)
- [Questions people ask](#questions-people-ask)

## Start here

| Guide | What it covers |
| --- | --- |
| [README](../README.md) | What WireZap is, downloads, checking a download, installing, and a first scan. |
| [How WireZap works](how-wirezap-works.md) | The parts of WireZap, how a scan moves through them and where your data stays, in diagrams. |
| [Desktop walkthrough](desktop-walkthrough.md) | The guided tour of the window, a practice session, and fixes for common problems. |

## Use the desktop

| Guide | What it covers |
| --- | --- |
| [Desktop walkthrough](desktop-walkthrough.md) | The tour from **Help > WireZap Walkthrough...**, what each stop shows, and troubleshooting. |
| [Appearance](desktop-appearance.md) | The WireZap Light and Dark themes, smaller windows, reading History, Quick Start and the start-up screen. |
| [Privacy settings](desktop-privacy.md) | Telemetry (off by default), update checks, profile folders and launch options. |
| [Bundled add-ons](default-addons.md) | The 54 add-ons WireZap ships, their pinned versions, and how to add or update one. |

In the desktop, **Help > WireZap Help** opens these guides, and the **WireZap** menu holds WireZap's own features in
one place.

## Find pages and test them

| Guide | What it covers |
| --- | --- |
| [Adaptive Spider](adaptive-spider.md) | WireZap's own crawler: what it reads, what it will and will not send, browser discovery, and its measured limits. |
| [Scan rules](scanners.md) | Every scan rule ID, including WireZap's own rule 300001. |
| [Request volume](request-volume.md) | How many requests a scan sends, how fast, and the settings that lower the load on a site. |
| [Kb (knowledge base)](Kb.md) | For rule authors: where scan rules share what they learned about a site. |

## Report and share findings

| Guide | What it covers |
| --- | --- |
| [Assessment evidence](assessment-evidence.md) | Reviewing and redacting a report, saving or emailing a PDF, protecting the original, redacted archives, team summaries and stable finding IDs. |
| [Browser coverage evidence](browser-evidence-plan.md) | Which pages and screens a browser actually reached, and the measurements behind WireZap's scanner changes. |
| [Finding review compared with Burp Suite Professional](burp-professional-comparison.md) | How finding review and sharing compare across ZAP, Burp Suite Professional and WireZap. |

## Automate scans

| Guide | What it covers |
| --- | --- |
| [Error codes](error-codes.md) | Exit statuses of the packaged scans, the `WZ-` categories, and what to check first for each. |
| [API file transfer](api-file-transfer.md) | Uploading and downloading files through the API, and its limits on Windows. |
| [Bundled add-ons](default-addons.md#api-request-bodies-and-secure-only-mode) | API request bodies and secure-only mode. |

## Results and benchmarks

| Guide | What it covers |
| --- | --- |
| [Comparison with ZAP 2.17.1](zap-comparison.md) | WireZap and ZAP on the OWASP Benchmark, a seeded corpus and DVWA: method, every result, and what it does not show. |
| [The application benchmark](app-benchmark.md) | A 584-case business application with modern bugs, fixed twins and decoys, and how both products did. |
| [Recorded runs](benchmarks/) | The raw rows each chart and table is drawn from, by date. |
| [History table checks](benchmarks/history-2026-12-21.md) · [Report review checks](benchmarks/report-review-2026-12-21.md) · [Reader of scripts in Rust](benchmarks/js-reader-2026-12-21.md) | Accuracy and timing of the History table and the report reviewer's suggestions, and of the reader of scripts against the Java reader it replaced, alone and in whole desktop assessments. |

## The project

| Guide | What it covers |
| --- | --- |
| [Roadmap](roadmap.md) | Where WireZap is going and why. |
| [Roadmap status](roadmap-status.md) | What has shipped, which checks passed and what is still open. |
| [Release notes, 1.0.0](releases/1.0.0.md) | What the first release contains. |
| [Fork research](fork-research.md) | Why the fork exists and the priorities it started from. |
| [Validation record](validation.md) | How the first bundle was validated. |
| [Security policy](../SECURITY.md) | How to report a vulnerability privately. |
| [Third-party notices](../LEGALNOTICE.md) | Copyright, licences and bundled components. |

## Develop WireZap

| Guide | What it covers |
| --- | --- |
| [Build and test](../BUILDING.md) | Running WireZap from source, the Rust components, the Docker image, distributions and installers. |
| [Contribute](../CONTRIBUTING.md) | Reporting an issue and sending a change. |
| [New code in Rust](rust.md) | Why new components are written in Rust, and how they work with ZAP's Java. |
| [Fuzzing, mutation and concurrency testing](continuous-testing.md) | Jazzer, Atheris, PIT and jcstress, on every push and every night. |
| [Prepare a release](../RELEASING.md) | Building, checking and publishing a release. |

## Glossary

| Term | Meaning |
| --- | --- |
| **Active scan** | Sending attacks to each place a request takes input, to see whether the application is vulnerable. It changes data on the target, so run it only where you may. |
| **Adaptive Spider** | WireZap's own crawler. Opt-in and read-only by default. |
| **Add-on** | A plug-in that adds features, such as a spider, scan rules or report templates. WireZap bundles 54. |
| **Alert** | A finding: a possible vulnerability with its risk, confidence and evidence. |
| **Context** | A named set of URLs that belong to one application, with its users and how they sign in. |
| **History** | The list of every request and response WireZap has seen in the session. |
| **Mode** | Safe, Protected, Standard or ATTACK: limits what WireZap may do. |
| **Packaged scan** | `zap-baseline.py`, `zap-full-scan.py` or `zap-api-scan.py`: a scan run from a script, for CI. |
| **Passive scan** | Reading each response for problems without sending anything extra. |
| **Proxy** | WireZap sits between your browser and the application and records the traffic. |
| **Recipient ZIP** | A redacted archive made for someone outside the team. |
| **Scope** | The URLs you have said are in bounds. Protected mode only attacks what is in scope. |
| **Session** | Everything recorded in one piece of work: History, the Sites tree and alerts. |
| **Sites tree** | Every address WireZap has seen, as a tree of hosts and paths. |
| **Spider** | A crawler that finds pages by following links, forms and scripts. |

## Questions people ask

**Is WireZap free?** Yes. It is open source under the Apache License 2.0, like ZAP.

**Does it replace ZAP?** It is ZAP with changes: the same core, API and add-on system, with a different scanner
behaviour, its own spider and report tools.
[What WireZap changes](../README.md#what-wirezap-changes)

**Can I use ZAP add-ons?** Add-ons built for ZAP's 2.18 core can run in WireZap. The add-ons WireZap bundles are
pinned to versions it has tested. [Bundled add-ons](default-addons.md)

**Does WireZap send data anywhere?** A profile WireZap creates starts with usage statistics turned off. Update
checks and news have their own settings. Reports are reviewed on your machine. [Privacy settings](desktop-privacy.md)

**Is the Adaptive Spider safe on a live site?** It is read-only by default and refuses what looks like a
sign-out, a deletion, a payment, a sign-in or a credential change. Those classes are heuristics, though, and a crawl still sends
many requests. Crawl only what you may, and read [its known limits](adaptive-spider.md#known-limits) and
[request volume](request-volume.md) first.

**Which systems does it run on?** Windows x64 and Linux x86-64. The MSI and the Debian package include Java; the
Linux archive needs Java 17 or 21. macOS is not supported.

**Why does `-version` say ZAP's version?** The API, add-ons and `-version` report the compatible ZAP core version,
so add-ons and scripts keep working. The desktop shows WireZap's release version.

**Where do I report a problem?** Bugs go to [GitHub issues](https://github.com/YurilLAB/WireZap/issues/new).
Suspected vulnerabilities go through the [security policy](../SECURITY.md), not a public issue.
