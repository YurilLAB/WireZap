# WireZap

<p align="center"><img src="docs/images/wirezap-logo.png" width="600" alt="WireZap logo"></p>

[![License: Apache 2.0](docs/images/license-apache-2.0.svg)](LICENSE)
[![Java CI](https://github.com/YurilLAB/WireZap/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/YurilLAB/WireZap/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![CodeQL](https://github.com/YurilLAB/WireZap/actions/workflows/codeql.yml/badge.svg?branch=main&event=push)](https://github.com/YurilLAB/WireZap/actions/workflows/codeql.yml?query=branch%3Amain+event%3Apush)
[![Report platform compatibility](https://github.com/YurilLAB/WireZap/actions/workflows/report-platforms.yml/badge.svg?branch=main&event=push)](https://github.com/YurilLAB/WireZap/actions/workflows/report-platforms.yml?query=branch%3Amain+event%3Apush)

WireZap is YurilLAB’s fork of the Zed Attack Proxy for inspecting web and API traffic. It combines a desktop proxy and a pinned set of add-ons with tools for answering two questions after an assessment: which parts of the application did we actually reach, and what evidence can we share with the team?

## Run the desktop

From a checkout of this repository, use a JDK supported by the build (Java 17 and 21 are tested in CI). On Linux or macOS, run:

```sh
./gradlew :zap:run
```

On Windows, run `gradlew.bat :zap:run` from Command Prompt. The first build downloads dependencies and checks the pinned add-ons before staging the desktop in `zap/build/run/`. Open **Help > WireZap Walkthrough...** to practice reviewing and redacting a sample report. [Build instructions](BUILDING.md) · [Walkthrough](docs/desktop-walkthrough.md) · [Desktop appearance](docs/desktop-appearance.md) · [API file transfer](docs/api-file-transfer.md)

## Work with an assessment

| Task | What WireZap provides |
| --- | --- |
| Inspect traffic and explore an application | Review requests in History and use the bundled Traditional or Client Spider. The live benchmark compares both with the optional native AJAX Spider and shows which pages and findings each contributes on paired good and bad sites. [Bundled add-ons](docs/default-addons.md) · [Spider benchmark](docs/browser-evidence-plan.md#good-and-bad-site-benchmark) |
| Verify coverage and findings | Check a recorded assessment against its expected routes, inspect missing evidence, and compare two runs. [Assessment guide](docs/assessment-evidence.md) |
| Record a review decision | Keep a private revision history, check whether the original evidence is still available, and include a selected decision in a team draft. [Analyst review](docs/assessment-evidence.md#record-an-analyst-decision) |
| Share a reviewed report | Redact selected text, save a recipient PDF, copy it or prepare an email draft. Keep any protected original separately. [Report review](docs/assessment-evidence.md#review-a-report-and-redact-text) · [Desktop privacy](docs/desktop-privacy.md) |

## Project and development

Use the [status tracker](docs/roadmap-status.md) for completed checks and open work, and the [roadmap](docs/roadmap.md) for priorities. The [research notes](docs/fork-research.md) and [Burp Suite Professional comparison](docs/burp-professional-comparison.md) explain the choices behind them.

[Contribute](CONTRIBUTING.md) · [Report a security concern](SECURITY.md) · [Prepare a preview build](RELEASING.md) · [License](LICENSE) · [Third-party notices](LEGALNOTICE.md)
