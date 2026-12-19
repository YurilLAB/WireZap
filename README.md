# WireZap

<p align="center"><img src="docs/images/wirezap-logo.png" width="600" alt="WireZap logo"></p>

[![License: Apache 2.0](docs/images/license-apache-2.0.svg)](LICENSE)
[![Java CI](https://github.com/YurilLAB/WireZap/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/YurilLAB/WireZap/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![CodeQL](https://github.com/YurilLAB/WireZap/actions/workflows/codeql.yml/badge.svg?branch=main&event=push)](https://github.com/YurilLAB/WireZap/actions/workflows/codeql.yml?query=branch%3Amain+event%3Apush)
[![Report platform compatibility](https://github.com/YurilLAB/WireZap/actions/workflows/report-platforms.yml/badge.svg?branch=main&event=push)](https://github.com/YurilLAB/WireZap/actions/workflows/report-platforms.yml?query=branch%3Amain+event%3Apush)

WireZap is YurilLAB’s fork of ZAP (Zed Attack Proxy). When you browse an application through the desktop proxy, the **History** tab shows the requests and responses, and the **Sites** tree shows the addresses encountered in the session. WireZap uses those records to help you check which parts of the application you actually reached and decide which evidence to share with a teammate.

The fork ships a pinned set of add-ons, tools for checking recorded crawl evidence, and a desktop report editor where you can redact text before exporting a copy. You can try the editor on a fictional report in the built-in walkthrough.

## Table of contents

- [Getting started](#getting-started)
  - [Run the desktop](#run-the-desktop)
  - [Basic commands](#basic-commands)
- [What WireZap changes](#what-wirezap-changes)
  - [Spiders and coverage](#spiders-and-coverage)
  - [Report review and sharing](#report-review-and-sharing)
- [Help and troubleshooting](#help-and-troubleshooting)
  - [Find a guide](#find-a-guide)
  - [Report a problem](#report-a-problem)
- [Development](#development)
  - [Where the changes live](#where-the-changes-live)
  - [Roadmap and validation](#roadmap-and-validation)

## Getting started

### Run the desktop

WireZap supports Linux and Windows. macOS is not supported. From the root of this checkout, use JDK 17 or 21 (both run in CI). On Linux, run the Gradle wrapper.

```sh
./gradlew :zap:run
```

On Windows, run `gradlew.bat :zap:run` in Command Prompt or `.\gradlew.bat :zap:run` in PowerShell. The first build downloads dependencies, verifies the pinned add-on hashes and stages the desktop in `zap/build/run/`.

Once the window opens, choose **Help > WireZap Walkthrough...** to practice on a sample session. To inspect your own traffic, open **Quick Start > Manual Explore**, enter your application’s URL, choose a browser and select **Launch Browser**. Select a request in **History** to see what the browser sent and what the server returned. [Desktop walkthrough](docs/desktop-walkthrough.md) · [ZAP getting started](https://www.zaproxy.org/getting-started/)

### Basic commands

Run these from the repository root. The offline tools use Python 3.12. To try the summary command, save the [example assessment record](docs/assessment-evidence.md#example-assessment-record) as `assessment.json` in that directory.

| What you want to do | Command |
| --- | --- |
| Prepare the desktop without opening a window | `./gradlew :zap:prepareRun` |
| List assessment inputs and output options | `python3 -m tools.wirezap --help` |
| Write a team summary from the example record | `python3 -m tools.wirezap assessment.json > team-summary.json` |
| Run the desktop build checks | `./gradlew check` |
| Run the offline evidence tests | `python3 -m unittest discover -s tests -p "test_wirezap_*.py"` |

## What WireZap changes

### Spiders and coverage

The standard bundle includes ZAP’s **Traditional Spider**, which follows references in HTTP responses, and **Client Spider**, which drives a browser and can see navigation created by JavaScript. Native **AJAX Spider** is optional. In the packaged baseline, Traditional and the selected browser spider share a session and Sites tree. Both start from the target, so the same URL can appear twice in History. A later visit can provide the first evidence that a browser opened that page. [Bundled add-ons](docs/default-addons.md) · [Measured shared-session behavior](docs/browser-evidence-plan.md#museum-coverage-and-shared-session-history)

WireZap’s offline tools check recorded observations against the routes you expected. A link seen on a page, a successful HTTP request and a screen visibly rendered are different observations. Keeping them separate lets you tell which evidence is missing when a run stops early. [HTTP route evidence](docs/assessment-evidence.md#route-evidence-from-a-recorded-har) · [Browser-state evidence](docs/assessment-evidence.md#read-a-recorded-browser-state-map) · [Compare two runs](docs/assessment-evidence.md#compare-two-assessment-runs)

### Report review and sharing

Open **Report > Review and Redact Report...** to read a plain-language findings report of the session, or to review text, JSON or a WireZap recipient ZIP. Likely secrets are listed and highlighted; redact them one at a time or all at once, then read the preview before choosing **Save Shareable Copy...** or **Save PDF...**. **Email PDF...** prepares a draft for you to review and send. If you need to recover the original later, choose **Protect Original...** *before* editing and keep the recovery file and password separate from the recipient copy. [Report review and export](docs/desktop-walkthrough.md#open-and-redact-a-report) · [Recovery guide](docs/assessment-evidence.md#recover-a-protected-original)

## Help and troubleshooting

### Find a guide

| When you need help with… | Start here |
| --- | --- |
| An empty History tab, an incomplete summary or an email draft that will not open | [Troubleshoot common problems](docs/desktop-walkthrough.md#troubleshoot-common-problems) |
| Proxy setup, browser configuration or a standard ZAP desktop control | [ZAP getting started](https://www.zaproxy.org/getting-started/) · [Desktop user guide](https://www.zaproxy.org/docs/desktop/) |
| Installed add-ons, themes or telemetry preferences | [Installed add-ons](docs/desktop-walkthrough.md#find-the-bundled-add-ons) · [Appearance](docs/desktop-appearance.md) · [Privacy settings](docs/desktop-privacy.md) |
| Saving an analyst decision or handing a finding to a tracker | [Analyst decisions](docs/assessment-evidence.md#record-an-analyst-decision) · [Finding drafts](docs/assessment-evidence.md#draft-a-finding-for-a-teammate) · [Manual ticket handoff](docs/assessment-evidence.md#track-a-manual-ticket-handoff) |
| A packaged scan rejected a rule URL, exclusion or output filename | [Rule configuration](docs/assessment-evidence.md#rule-configuration-and-exclusions) · [Report destinations](docs/assessment-evidence.md#report-and-plan-destinations) |
| A packaged scan exited with status 3 or logged a `WZ-` error code | [Error codes](docs/error-codes.md) |
| Transferring a file through the API | [API file transfer](docs/api-file-transfer.md) |

### Report a problem

For a bug, include your WireZap commit or package version, OS, Java version, and the smallest steps that show the problem. Remove private assessment data from examples. Use the private reporting instructions for a suspected vulnerability. [Bug reporting](CONTRIBUTING.md#report-an-issue) · [Security reporting](SECURITY.md)

## Development

### Where the changes live

| Change | Location in the repository |
| --- | --- |
| Default add-ons and version pins | [Bundle manifest](zap/src/main/main-add-ons.yml) |
| Packaged spider sequence and shared-session benchmark | [Baseline wrapper](docker/zap-baseline.py) · [Museum benchmark](tests/benchmark_wirezap_museum_session.py) |
| Offline HTTP coverage and browser-state checks | [HAR reader](tools/wirezap/har.py) · [Browser map](tools/wirezap/browser_map.py) |
| Manual ticket handoff and reviewer study | [Handoff command](tools/wirezap/handoff.py) · [Reviewer study instructions](docs/burp-professional-comparison.md#run-the-reviewer-study) |
| Linux preview dependency inventory | [Inventory command](tools/wirezap/package_inventory.py) · [Release checks](RELEASING.md) |
| Desktop walkthrough and report editor | [Walkthrough dialog](zap/src/main/java/org/zaproxy/zap/extension/help/WireZapWalkthroughDialog.java) · [Report review dialog](zap/src/main/java/org/zaproxy/zap/extension/alert/ReportReviewDialog.java) |

### Roadmap and validation

The [roadmap](docs/roadmap.md) explains the priorities. The [status tracker](docs/roadmap-status.md) records what has shipped, which checks passed and what remains open. For the reasoning behind the fork, read the [research notes](docs/fork-research.md) and [Burp Suite Professional comparison](docs/burp-professional-comparison.md). [Fuzzing, mutation and concurrency testing](docs/continuous-testing.md) describes the Jazzer, Atheris, PIT and jcstress checks that run on every push and every night.

[Build and test](BUILDING.md) · [Contribute](CONTRIBUTING.md) · [Prepare a preview](RELEASING.md) · [License](LICENSE) · [Third-party notices](LEGALNOTICE.md)
