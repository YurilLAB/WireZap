# WireZap — Open-source web application security scanner (DAST)

<p align="center"><img src="docs/images/wirezap-logo.png" width="600" alt="WireZap logo"></p>

[![License: Apache 2.0](docs/images/license-apache-2.0.svg)](LICENSE)
[![Java CI](https://github.com/YurilLAB/WireZap/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/YurilLAB/WireZap/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![CodeQL](https://github.com/YurilLAB/WireZap/actions/workflows/codeql.yml/badge.svg?branch=main&event=push)](https://github.com/YurilLAB/WireZap/actions/workflows/codeql.yml?query=branch%3Amain+event%3Apush)
[![Report platform compatibility](https://github.com/YurilLAB/WireZap/actions/workflows/report-platforms.yml/badge.svg?branch=main&event=push)](https://github.com/YurilLAB/WireZap/actions/workflows/report-platforms.yml?query=branch%3Amain+event%3Apush)

**WireZap is a free, open-source security scanner and intercepting proxy for web applications.** It sits between your browser and a web application, records the traffic, finds the application's pages and tests them for vulnerabilities such as SQL injection and cross-site scripting. Then it helps you share what it found without leaking secrets.

WireZap is a fork of [ZAP (Zed Attack Proxy)](https://www.zaproxy.org/), maintained by the WireZap Development Team under [YurilLAB](https://github.com/YurilLAB). It runs on Windows and Linux, supports dynamic application security testing (DAST), and is licensed under [Apache-2.0](LICENSE). **Use WireZap only on applications you own or are authorized to assess.**

<p align="center"><img src="docs/images/wirezap-tour.png" width="860" alt="The WireZap desktop showing the Welcome to WireZap start page with Automated Scan, Manual Explore and Learn More. The guided tour has dimmed the window, outlined the Quick Start tab and explains it in a card below it: stop 5 of 14."></p>

[Download](#download-wirezap) · [Your first scan](#your-first-scan) · [How WireZap works](docs/how-wirezap-works.md) · [All guides](docs/README.md) · [WireZap vs ZAP](#wirezap-compared-with-zap) · [Security reporting](SECURITY.md) · [Cite this software](CITATION.cff)

## Why WireZap

| | |
| --- | --- |
| **Finds more, with fewer false alarms** | On four OWASP Benchmark categories it found 711 of 777 vulnerable cases, against 547 to 548 for ZAP 2.17.1. On a seeded corpus it reported 4 false positives, against ZAP's 28. [The comparison](#wirezap-compared-with-zap) |
| **A crawler that knows what not to click** | The opt-in [Adaptive Spider](docs/adaptive-spider.md) reads HTML, scripts and API definitions and crawls as each user you choose. It is read-only by default and refuses what looks like a sign-out, a deletion, a payment, a sign-in or a password change. |
| **Safer sharing** | **Review and Redact Report** finds likely secrets in a report, lets you redact them, and saves a shareable copy or a PDF. [Report review](#report-review-and-sharing) |
| **A guided desktop** | A WireZap start page, a tour that outlines each part of the window as it explains it, a **WireZap** menu with WireZap's own tools, and **Help > WireZap Help** for the guides. [The desktop](#the-desktop) |
| **Private by default** | New profiles start with usage statistics turned off. [Privacy settings](docs/desktop-privacy.md) |
| **Ready for pipelines** | The packaged scans name every failure with a `WZ-` code and can give each kind its own exit status. [Error codes](docs/error-codes.md) |
| **Checked on every push** | Detection and crawl benchmarks fail a change that finds less or reaches fewer pages, alongside fuzzing, mutation and concurrency tests. [How it is tested](docs/how-wirezap-works.md#how-wirezap-is-tested) |

### How it fits together

```mermaid
flowchart LR
    browser["Your browser"] -- "traffic" --> wz
    subgraph wz["WireZap"]
        direction TB
        explore["Explore<br>proxy and spiders"] --> passive["Passive scan<br>reads each response"]
        explore --> active["Active scan<br>sends attacks"]
        passive --> alerts["Alerts"]
        active --> alerts
        alerts --> review["Review and redact"]
    end
    wz -- "requests" --> app["The application<br>you may test"]
    review --> share["A report or PDF<br>to share"]
```

[How WireZap works](docs/how-wirezap-works.md) follows a scan through each part, with diagrams of the active scan, the Adaptive Spider's choices, the packaged scans and report review.

## Contents

- [Download WireZap](#download-wirezap)
- [Getting started](#getting-started)
  - [Check your download](#check-your-download)
  - [Install WireZap](#install-wirezap)
  - [Your first scan](#your-first-scan)
  - [Run the desktop from source](#run-the-desktop-from-source)
  - [Basic commands](#basic-commands)
- [WireZap compared with ZAP](#wirezap-compared-with-zap)
- [What WireZap changes](#what-wirezap-changes)
  - [Scanning and detection](#scanning-and-detection)
  - [Spiders and coverage](#spiders-and-coverage)
  - [Report review and sharing](#report-review-and-sharing)
  - [The desktop](#the-desktop)
- [Documentation](#documentation)
- [Help and troubleshooting](#help-and-troubleshooting)
- [Development](#development)
- [License and copyright](#license-and-copyright)

## Download WireZap

<!-- wirezap:downloads -->

**[Latest release · 1.0.1](https://github.com/YurilLAB/WireZap/releases/latest)** · [Check your download](#check-your-download) · [Installation](#install-wirezap) · [SHA256SUMS](https://github.com/YurilLAB/WireZap/releases/download/wirezap-v1.0.1/SHA256SUMS)

| Download for 1.0.1 | SHA-256 |
| --- | --- |
| [Windows x64 · MSI](https://github.com/YurilLAB/WireZap/releases/download/wirezap-v1.0.1/WireZap_1.0.1_Windows_x64.msi) | `22fb29d1a6733d54089a1ea1131b5facb05a08ded12469b062b648f7d79ec7ae` |
| [Debian / Ubuntu · DEB](https://github.com/YurilLAB/WireZap/releases/download/wirezap-v1.0.1/WireZap_1.0.1_Linux_amd64.deb) | `051f1aaef80c9add478deefaa1a6f631c634850abede0c0e270525ec7e7e607c` |
| [Linux x86-64 · tar.gz](https://github.com/YurilLAB/WireZap/releases/download/wirezap-v1.0.1/WireZap_1.0.1_Linux_x86_64.tar.gz) | `f4f5351fb37316afd98d118b198871515448f9062af63a90c322ea5523af29a6` |

The MSI and DEB include Java. The Linux archive requires Java 17 or 21. [Release notes](https://github.com/YurilLAB/WireZap/releases/tag/wirezap-v1.0.1) · [GitHub build attestations](https://github.com/YurilLAB/WireZap/attestations) · [Roadmap and validation](docs/roadmap-status.md)

<!-- /wirezap:downloads -->

## Getting started

### Check your download

<!-- wirezap:instructions -->

Open a terminal in the folder where you saved the [1.0.1 download](#download-wirezap). Copy the command for your file and keep the original filename. It reads the file locally and compares its SHA-256 with the published value. **Only install if you see `OK`.** If the check fails, verify the filename and version, then download a fresh copy from the release page.

**Windows x64 installer · PowerShell**

```powershell
& {
    $file = 'WireZap_1.0.1_Windows_x64.msi'
    $expected = '22fb29d1a6733d54089a1ea1131b5facb05a08ded12469b062b648f7d79ec7ae'
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($actual -ne $expected) { throw 'SHA-256 mismatch. Do not install this file.' }
    "$file OK"
}
```

**Debian or Ubuntu installer · Terminal**

```sh
printf '%s\n' '051f1aaef80c9add478deefaa1a6f631c634850abede0c0e270525ec7e7e607c  WireZap_1.0.1_Linux_amd64.deb' | sha256sum --check --strict -
```

**Linux archive · Terminal**

```sh
printf '%s\n' 'f4f5351fb37316afd98d118b198871515448f9062af63a90c322ea5523af29a6  WireZap_1.0.1_Linux_x86_64.tar.gz' | sha256sum --check --strict -
```

**Verify the build origin** (optional). A matching checksum confirms the file matches the bytes listed here. To check GitHub's signed record of which workflow and source commit produced the download, install the [GitHub CLI](https://cli.github.com/) and replace `FILE` below with the name of the MSI, DEB or archive.

```sh
gh attestation verify FILE --repo YurilLAB/WireZap --source-digest 25148fba3f3204fc6e4539acb9841b167f32c12f --signer-workflow YurilLAB/WireZap/.github/workflows/ci.yml --deny-self-hosted-runners
```

The Windows MSI has no Authenticode signature. Windows may still show an unknown publisher warning.

### Install WireZap

After [checking the file](#check-your-download), install it for your platform.

| Platform | Download | Launch |
| --- | --- | --- |
| Windows x64 | Open `WireZap_1.0.1_Windows_x64.msi`. | **Start → WireZap** |
| Ubuntu or Debian amd64 | Run `sudo apt install ./WireZap_1.0.1_Linux_amd64.deb` in the download folder. | Applications menu or `/opt/wirezap/bin/WireZap` |
| Other Linux x86-64 | Extract `WireZap_1.0.1_Linux_x86_64.tar.gz` and install Java 17 or 21. | Run `./zap.sh` from the extracted directory. |

<!-- /wirezap:instructions -->

The Debian package is tested on Ubuntu 24.04. Use the archive if your system lacks the required libraries.

The desktop displays the WireZap release version. The API, add-ons and `-version` command use the compatible ZAP core version. See the [release guide](RELEASING.md) for the full verification procedure.

### Your first scan

<p align="center"><img src="docs/images/wirezap-automated-scan.png" width="760" alt="The Automated Scan page of the WireZap desktop: URL to attack, Scan Policy, the traditional spider check box, and Use modern spider set to Adaptive Spider (WireZap, read only), with the Attack button below."></p>

1. **Start WireZap.** The start page, **Welcome to WireZap**, offers three ways in. If the window is new to you, choose **WireZap > WireZap Walkthrough...** first: the tour dims the window and outlines each part as it explains it, and **Show me** does each step for you.
2. **Choose Automated Scan.** Enter the address of an application you may test in **URL to attack** and select **Attack**. WireZap crawls the site, then actively scans what it found. To add WireZap's own crawler, pick **Adaptive Spider (WireZap, read only)** under **Use modern spider** and set it to **Always**.
3. **Watch it work.** Requests fill **History**, addresses fill the **Sites** tree, and **Progress** shows each stage.
4. **Read the alerts.** The **Alerts** tab groups the findings by risk. Select one to see what was found, the evidence, and how to fix it; its request and response open in the **Request** and **Response** tabs.
5. **Share the results.** **Report > Review and Redact Report...** shows the findings in plain language, highlights likely secrets, and saves a redacted copy or a PDF.

> [!WARNING]
> **Automated Scan sends attacks** and can change data on the site. To look around without attacking, choose **Manual Explore**: it opens a browser whose traffic goes through WireZap, which records it and checks it passively.

[Desktop walkthrough](docs/desktop-walkthrough.md) · [A scan, step by step](docs/how-wirezap-works.md#a-scan-step-by-step) · [Request volume](docs/request-volume.md)

### Run the desktop from source

WireZap supports Linux and Windows. macOS is not supported. From the root of this checkout, use JDK 17 or 21 (both run in CI). On Linux, run the Gradle wrapper.

```sh
./gradlew :zap:run
```

On Windows, run `gradlew.bat :zap:run` in Command Prompt or `.\gradlew.bat :zap:run` in PowerShell. The first build downloads dependencies, verifies the pinned add-on hashes and stages the desktop in `zap/build/run/`.

**Rust is needed too.** The Adaptive Spider reads scripts with `wirezap-js-calls`, a program written in Rust that runs beside the Java desktop. Install [rustup](https://rustup.rs) before the first build; it installs the pinned toolchain (Rust 1.97.0, set in `rust/rust-toolchain.toml`) the first time Cargo runs. Then `:zap:run` and the tests build the program and tell WireZap where it is:

| Situation | What happens |
| --- | --- |
| Cargo is installed | `:zap:run` builds `rust/target/debug/wirezap-js-calls` and starts the desktop with it. |
| Cargo is missing | The build warns and still succeeds. The desktop runs without the reader of scripts: the Adaptive Spider's scan dialog says so before you start, and every page with scripts records the gap `scripts not read: wirezap-js-calls, the reader of scripts, is not installed`. The other spiders and the scanners do not use it. |
| Started from an IDE | Build it with `cargo build -p wirezap-js-calls` in `rust/` and add `-Dwirezap.jsExtract=rust/target/debug/wirezap-js-calls` (`.exe` on Windows) to the JVM options. |
| A package you build | `./gradlew :zap:distLinux -PbundleRust=true` puts the program in the archive's `tools` folder. Without the option the archive is named `Linux-no-rust` and has no reader. The release packages always carry it. |
| The program fails | After three failures in a row it rests for a minute and is tried again; if it fails again, the rest doubles, up to 15 minutes. A program installed while WireZap runs is found within a minute. Each page it could not read records why. |

[Building the Rust components](BUILDING.md#rust-components) · [The reader of scripts](docs/adaptive-spider.md#the-reader-of-scripts)

Once the window opens, choose **Help > WireZap Walkthrough...** to practice on a sample session. To inspect your own traffic, open **Quick Start > Manual Explore**, enter your application’s URL, choose a browser and select **Launch Browser**. Select a request in **History** to see what the browser sent and what the server returned. [Desktop walkthrough](docs/desktop-walkthrough.md) · [ZAP getting started](https://www.zaproxy.org/getting-started/)

### Basic commands

Run these from the repository root. The offline tools use Python 3.12. To try the summary command, save the [example assessment record](docs/assessment-evidence.md#example-assessment-record) as `assessment.json` in that directory.

| What you want to do | Command |
| --- | --- |
| Prepare the desktop without opening a window | `./gradlew :zap:prepareRun` |
| Build the reader of scripts on its own | `cd rust && cargo build -p wirezap-js-calls` |
| List assessment inputs and output options | `python3 -m tools.wirezap --help` |
| Write a team summary from the example record | `python3 -m tools.wirezap assessment.json > team-summary.json` |
| Run the desktop build checks | `./gradlew check` |
| Run the offline evidence tests | `python3 -m unittest discover -s tests -p "test_wirezap_*.py"` |

## WireZap compared with ZAP

On 20 December 2026 WireZap (`cc64afa`) and the official ZAP 2.17.1 release scanned three targets with the same settings on the same machine, twice each: the command injection, SQL injection, cross-site scripting and path traversal sections of the [OWASP Benchmark](https://owasp.org/www-project-benchmark/) 1.2, an outside answer key of 1,478 test cases; WireZap's seeded detection corpus; and [DVWA](https://github.com/digininja/DVWA), a vulnerable application neither project wrote. Each product ran with the add-ons it ships. In the charts WireZap is blue and ZAP gray.

**In short:** On 20 December 2026, WireZap found 711 of 777 vulnerable cases in four selected OWASP Benchmark Java categories, versus 547–548 for ZAP 2.17.1. In a separate 584-case simulated application benchmark, run again on 21 December, it detected 198 of 265 vulnerabilities and reported 8 false positives, compared with 161–164 and 30 for stock ZAP. These are project-run tests of specific revisions and configurations, not independent certification or results for the entire OWASP Benchmark. The methods, limitations and recorded results are available for review.

### Results at a glance

| Measure | ZAP 2.17.1 | WireZap |
| --- | ---: | ---: |
| OWASP Benchmark score, mean of four sections (higher is better) | 0.646 | **0.873** |
| OWASP Benchmark vulnerable cases found, of 777 | 547 to 548 | **711** |
| OWASP Benchmark safe cases reported, of 701 | 2 to 3 | 1 to 3 |
| Corpus issues found, of 161 | 145 | **156** |
| Corpus false positives | 28 | **4** |
| DVWA modules found, of 7 | 6 to 7 | 7 |
| DVWA scan requests answered with the sign-in page | 44 to 355 | **0** |
| Scan time in seconds: Benchmark, corpus, DVWA | 286, 104, **448** | **184**, **70**, 520 |
| Peak memory of the largest scan, MiB | 1,737 | 1,503 |
| Scans that completed | 12 of 12 | 12 of 12 |

Where the rounds differed the table gives both ends. Bold marks the better result where the two differ by more than the rounds varied. Every scan's result is in [the full tables](docs/zap-comparison.md#results).

### Vulnerabilities found

WireZap found every SQL injection and cross-site scripting case in the Benchmark, 18 more command injection cases and 53 more path traversal cases than ZAP. On the corpus it found 156 of 161 seeded issues against ZAP's 145, and on DVWA all seven graded modules in both rounds, where ZAP found six and then seven. The Benchmark gain comes from WireZap's own scanner changes, listed in [Scanning and detection](#scanning-and-detection): before them WireZap found the same 100, 239, 186 and 22 cases ZAP finds here. On the corpus and DVWA, rules WireZap bundles that ZAP's archive leaves out add to it.

<p align="center"><img src="docs/images/comparison/comparison-detection.svg" width="720" alt="Bar chart of the share of known vulnerable cases each product found, by OWASP Benchmark section, corpus category and DVWA."></p>

### False positives and accuracy

Neither product reported a safe Benchmark case outside SQL injection. There both reported two or three of the same few safe cases, from the boolean check of the SQL injection rule they share. On the corpus ZAP reported 28 false positives and WireZap 4, mostly because WireZap drops an alert its own response disproves. The OWASP Benchmark's own score, the true positive rate minus the false positive rate, was 0.646 for ZAP and 0.873 for WireZap.

<p align="center"><img src="docs/images/comparison/comparison-accuracy.svg" width="720" alt="Bar charts of false positives, OWASP Benchmark score and corpus precision for each product."></p>

### Speed, CPU and memory

WireZap finished the Benchmark in 184 seconds against 286, and the corpus in 70 against 104, while sending more requests: its active scan starts the next request as soon as a thread is free, where ZAP's waited for 200 ms. On DVWA it took 520 seconds against 448, because it ran more rules and sent 52% more requests. Its peak memory was no higher than ZAP's on any target, and varied about as much between rounds as between the products. Its CPU time was lower on the Benchmark and higher on the corpus and DVWA, where it did more work.

<p align="center"><img src="docs/images/comparison/comparison-performance.svg" width="900" alt="Bar charts of scan time, CPU time, peak memory and requests sent for each product on each target."></p>

### Reliability

Every scan of both products completed, and each gave the same findings in both rounds on the Benchmark and the corpus, apart from the few SQL injection false positives that come and go in both. On DVWA, ZAP's scans lost their session: DVWA answered 355 and then 44 of their requests with its sign-in page, so those requests tested nothing, and in the first round ZAP missed the brute-force module. WireZap kept its session in both rounds and found all seven modules each time; it fixed the race that sends a request without the session cookie ([details](docs/browser-evidence-plan.md#requests-sent-without-the-session-cookie)).

<p align="center"><img src="docs/images/comparison/comparison-reliability.svg" width="720" alt="Bar charts of how often each product reported the same findings in both rounds, how many scans completed, and how many DVWA requests were answered with the sign-in page."></p>

### How it was measured

- Both products scanned each target twice, alternating which went first, on one Linux machine with 4 processors and 15 GiB, each with its launcher's default heap.
- The Benchmark's four sections each ran in a fresh container with no network but ZAP's, with only that section's rules at medium strength and threshold. Stock ZAP has no rule 300001, WireZap's own, so its path traversal scans ran rule 6 alone.
- Peak memory and CPU time were read from `/proc` for the ZAP process four times a second, from its start to its stop.
- Part of WireZap's lead on the corpus and DVWA comes from rules it bundles that ZAP's archive does not ship. The OWASP Benchmark comparison also includes WireZap's own path-traversal rule, which stock ZAP does not have.

The full method, every result by round, what each difference comes from and what the comparison does not show are in [WireZap compared with ZAP 2.17.1](docs/zap-comparison.md). The charts are drawn from the [recorded rows](docs/benchmarks/zap-comparison-2026-12-20.jsonl) by [a script](tests/benchmark_wirezap_zap_comparison.py) you can run again.

### The application benchmark

WireZap now finds almost every case in the OWASP Benchmark sections above, and the seeded corpus was written alongside WireZap's own changes, so neither can show much more. The [application benchmark](docs/app-benchmark.md) is larger, harder and written to be fair to both products: a generated business application with 584 cases in 44 classes of bug, from JSON, GraphQL, XML and YAML APIs to a single-page console, a signed-in dashboard and legacy apps on hosts of their own. It holds current bugs and their modern lookalikes: injection in ORDER BY clauses, cookies and MongoDB operators, SSRF in webhooks and link previews, CORS and open-redirect bypasses, left-behind `.env`, `.git` and Actuator files, scripts from the polyfill.io domains, and more. Every bug has a fixed twin that takes the same request, 54 decoys look like bugs and are not, and every label is proven by an exploit no scanner wrote, in Chrome for cross-site scripting.

<p align="center"><img src="docs/images/appbench/appbench-detection.svg" width="900" alt="Bar charts of the share of bugs each product found by category, and of false positives by kind."></p>

| Measure | ZAP 2.17.1 | WireZap |
| --- | ---: | ---: |
| Bugs found, of 265 | 161 to 164 | **198** |
| Bugs found where both ran the same rules, of 169 | 131 to 134 | **138** |
| False positives | 30 | **8** |
| False positives where both ran the same rules | 28 | **6** |
| Precision, every class | 0.843 to 0.845 | **0.961** |
| Entries the best spider reached in 5 minutes, of 496 | 273 | **463** |
| Scan time in seconds | 208 | **162** |

Two rounds of each on 21 December 2026, WireZap on the build with the reader of scripts in Rust. WireZap found 34 to 37 more bugs, mostly through rules it bundles that ZAP's archive does not ship. Where both ran the same rules it found a few more, 138 against 131 to 134, with a fifth of the false positives. Its 8 false positives are decoys ZAP reports too: two theme cookies, a public price list shared with any origin and a payment page's test card numbers, which take knowing what the data means to tell from bugs. Five kinds of alert are now checked against a control or the alert's own response, which removed 10 more on fixed twins and decoys. Two bundled beta rules had reported 30 more on pages with no bug; they now check each alert against a control request. The out-of-band detections the OAST add-on lost under a concurrent scan are no longer lost. Both products missed the same modern variants: SQL injection in an ORDER BY clause, MongoDB operators in JSON, XPath and LDAP injection, XSS through Markdown links and `iframe srcdoc`, CORS and open-redirect bypasses. Those are the next work this benchmark points to. [Results, method and every case](docs/app-benchmark.md)

Crawling the same site, WireZap's Adaptive Spider, sending changes, reached 463 of 496 entries in 3 seconds without a browser, and 445 to 463 with its own Chrome. The runs that fell short had read the console's script chunks before the bundle that defines the wrappers they call through, which depended only on the crawl's seed; since 22 December 2026 scripts read too early are read again once their wrappers are known ([details](docs/benchmarks/js-reader-2026-12-21.md#crawls-with-the-adaptive-spiders-own-chrome)). The HTTP spider both products ship reached 273, and ZAP's AJAX spider 239 to 242 in five minutes, more than on 20 December because this machine let it send three times the requests. The Adaptive Spider now reaches every entry that only an OpenAPI description lists. It also reaches every call the single-page console's scripts build, without running them: `wirezap-js-calls`, WireZap's first component in Rust, evaluates them. Read-only, its default, it reached 314, since it does not submit POST forms or other writes.

<p align="center"><img src="docs/images/appbench/appbench-crawl.svg" width="900" alt="Bar charts of the share of entries each spider reached, overall and by the way an entry is found."></p>

## What WireZap changes

### Scanning and detection

WireZap changes how ZAP's active scan reaches and checks an application. Each change was measured against the OWASP Benchmark, the seeded corpus and DVWA before it shipped, and a regression in any of them fails CI.

| Change | What it finds or fixes | Details |
| --- | --- | --- |
| Parameter names are attacked after a probe | Applications that read a parameter's name as data, which ZAP never attacks | [OWASP Benchmark](docs/browser-evidence-plan.md#owasp-benchmark) |
| Cookie attacks a cookie cannot carry are percent-encoded | Payloads with `;` that ZAP sends cut in two | [OWASP Benchmark](docs/browser-evidence-plan.md#owasp-benchmark) |
| One more character for values whose last character is dropped | Reflected XSS in pages that trim the value they echo | [Values and files](docs/browser-evidence-plan.md#values-with-a-dropped-last-character-and-files-that-only-exist) |
| Rule 300001, Path Traversal (File Existence) | Pages that only say whether a file exists | [Values and files](docs/browser-evidence-plan.md#values-with-a-dropped-last-character-and-files-that-only-exist) · [Rule IDs](docs/scanners.md) |
| SQL injection's boolean alerts are checked again | False positives where the page changed for another reason | [OWASP Benchmark](docs/browser-evidence-plan.md#owasp-benchmark) |
| Alerts their own response disproves are dropped | False positives such as a status 500 with no error in it | [Alert checks](docs/browser-evidence-plan.md#alerts-their-own-response-disproves) |
| Requests that destroy state are scanned last | Stored XSS lost when a "clear" request ran between priming and reading | [Scanned last](docs/browser-evidence-plan.md#requests-that-destroy-state-scanned-last) |
| Threads start work as soon as they are free | Scans that waited 200 ms for each free thread | [Without waiting](docs/browser-evidence-plan.md#starting-active-scan-work-without-waiting) |
| Back-off when a site throttles | Scans that overload a site or are blocked by it | [Throttling](docs/browser-evidence-plan.md#load-on-the-site-and-sites-that-throttle-the-scan) |

### Spiders and coverage

WireZap's own **Adaptive Spider** reads HTML, header fields, scripts, sitemaps and OpenAPI definitions, can load pages in a headless browser to find what only their scripts show, and crawls as the guest and then as each user you choose. It sorts every link and form into one of seven classes before sending it, and is read-only by default. It is opt-in: start it from the **WireZap** menu, **Tools > Adaptive Spider...**, **Attack > Adaptive Spider...** on a site's right-click menu, or Quick Start. No baseline, full or packaged scan runs it. [Adaptive Spider](docs/adaptive-spider.md) · [How it decides what to send](docs/how-wirezap-works.md#how-the-adaptive-spider-decides-what-to-send)

The Adaptive Spider reads every script it fetches, and every inline script and event handler, with **`wirezap-js-calls`, a program in Rust** that replaced the Java reader on 21 December 2026. On every build Java CI checks that both readers make the same calls to the crawl on 20,000 generated pages, then times them: on Java 17, which the MSI and DEB carry, the Rust reader was 9 times faster once warm and left the JVM 40 times less garbage. [The comparison](docs/benchmarks/js-reader-2026-12-21.md) · [The reader](docs/adaptive-spider.md#the-reader-of-scripts)

<p align="center"><img src="docs/images/js-reader/js-reader-java17.svg" width="900" alt="Bar charts of the reader of scripts in Rust against the Java reader it replaced, on Java 17 in Java CI: warm pass 32.4 against 304 milliseconds, first pass 193 against 595, garbage in the JVM 1.30 against 51.4 megabytes, one small page 79 against 1,053 microseconds."></p>

In whole desktop assessments of the application benchmark (crawl, passive and active scan, report; three rounds of each build, alternating), the build with the Rust reader reached the same 463 entries and finished in 241 seconds against 251. The JVM and the Rust programs together peaked at about 2 GiB with either build, almost all of it the JVM's heap; the reader added 3.3 MiB.

<p align="center"><img src="docs/images/js-reader/assessment-before-after.svg" width="900" alt="Bar charts of whole desktop assessments, median of three rounds each: the whole assessment 241 seconds with the Rust reader against 251 with the Java reader; peak memory of the JVM and the Rust programs together 2,044 against 2,129 MiB; processor time 463 against 468 seconds; the same 463 entries reached."></p>

The standard bundle includes ZAP’s **Traditional Spider**, which follows references in HTTP responses, and **Client Spider**, which drives a browser and can see navigation created by JavaScript. Native **AJAX Spider** is optional. In the packaged baseline, Traditional and the selected browser spider share a session and Sites tree. Both start from the target, so the same URL can appear twice in History. A later visit can provide the first evidence that a browser opened that page. [Bundled add-ons](docs/default-addons.md) · [Measured shared-session behavior](docs/browser-evidence-plan.md#museum-coverage-and-shared-session-history)

WireZap’s offline tools check recorded observations against the routes you expected. A link seen on a page, a successful HTTP request and a screen visibly rendered are different observations. Keeping them separate lets you tell which evidence is missing when a run stops early. [HTTP route evidence](docs/assessment-evidence.md#route-evidence-from-a-recorded-har) · [Browser-state evidence](docs/assessment-evidence.md#read-a-recorded-browser-state-map) · [Compare two runs](docs/assessment-evidence.md#compare-two-assessment-runs)

### Report review and sharing

Open **Report > Review and Redact Report...** to read a plain-language findings report of the session, or to review text, JSON or a WireZap recipient ZIP. Likely secrets are listed and highlighted; redact them one at a time or all at once, then read the preview before choosing **Save Shareable Copy...** or **Save PDF...**. **Email PDF...** prepares a draft for you to review and send. If you need to recover the original later, choose **Protect Original...** *before* editing and keep the recovery file and password separate from the recipient copy. [Report review and export](docs/desktop-walkthrough.md#open-and-redact-a-report) · [Recovery guide](docs/assessment-evidence.md#recover-a-protected-original)

### The desktop

| Change | What you see | Details |
| --- | --- | --- |
| Start page | **Welcome to WireZap**, with WireZap's own icons for Automated Scan, Manual Explore and Learn More | [Quick Start](docs/desktop-appearance.md#quick-start) |
| Guided tour | **Help > WireZap Walkthrough...** dims the window and outlines 14 parts in turn; **Show me** does each step for you | [Desktop walkthrough](docs/desktop-walkthrough.md) |
| WireZap menu | The Adaptive Spider, report review, the redacted alert summary, the tour and the guides in one place | [Starting the spider](docs/adaptive-spider.md#starting-it-from-the-desktop) |
| WireZap Help | **Help > WireZap Help** opens each of WireZap's guides | [Find WireZap's guides](docs/desktop-walkthrough.md#find-wirezaps-guides) |
| Start-up screen | WireZap's name and version, a progress bar and a tip while it loads | [Start-up screen](docs/desktop-appearance.md#start-up-screen) |
| Themes | WireZap Light and WireZap Dark | [Light and dark themes](docs/desktop-appearance.md#light-and-dark-themes) |
| Privacy | Usage statistics off for new profiles, and private profile folders | [Privacy settings](docs/desktop-privacy.md) |
| About | WireZap's copyright and licence, with credit to ZAP and Paros | [License and copyright](#license-and-copyright) |

## Documentation

The [documentation index](docs/README.md) lists every guide by task, with a glossary and answers to common questions. The guides most people need:

| Guide | Read it to |
| --- | --- |
| [How WireZap works](docs/how-wirezap-works.md) | See the parts of WireZap, a scan step by step and where your data stays, in diagrams |
| [Desktop walkthrough](docs/desktop-walkthrough.md) | Learn the window, and fix common problems |
| [Adaptive Spider](docs/adaptive-spider.md) | Crawl a site, signed in, without sending what you should not |
| [Assessment evidence](docs/assessment-evidence.md) | Review, redact and share findings |
| [Error codes](docs/error-codes.md) | Run packaged scans in a CI pipeline and act on their failures |
| [Comparison with ZAP](docs/zap-comparison.md) | Check the measurements behind WireZap's results |

## Help and troubleshooting

### Find a guide

| When you need help with… | Start here |
| --- | --- |
| What WireZap is made of and what happens in a scan | [How WireZap works](docs/how-wirezap-works.md) |
| A word in the desktop or the guides | [Glossary](docs/README.md#glossary) · [Questions people ask](docs/README.md#questions-people-ask) |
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

### Languages

New code and components are written in Rust, from tools and parsers to benchmark harnesses. The Java core, the bundled ZAP add-ons and the existing Python tools stay in their languages, and fixes to them stay there too; a component that needs ZAP keeps a thin Java adapter and puts its logic in Rust. [New code in Rust](docs/rust.md)

### Where the changes live

| Change | Location in the repository |
| --- | --- |
| Default add-ons and version pins | [Bundle manifest](zap/src/main/main-add-ons.yml) |
| Active scan changes and WireZap's own rule | [Scanner core](zap/src/main/java/org/parosproxy/paros/core/scanner/) · [Rule 300001](zap/src/main/java/org/zaproxy/zap/extension/ascan/FileExistenceScanRule.java) |
| Comparison with ZAP and its charts | [Results and method](docs/zap-comparison.md) · [Request volume](docs/request-volume.md) · [Chart script](tests/benchmark_wirezap_zap_comparison.py) · [OWASP Benchmark harness](tests/benchmark_wirezap_owasp_benchmark.py) |
| Application benchmark and its CI gate | [Results, method and cases](docs/app-benchmark.md) · [Site](tests/fixture_wirezap_appbench.py) · [Cases](tests/fixture_wirezap_appbench_cases.py) · [Runner](tests/benchmark_wirezap_appbench.py) · [Summary and charts](tests/summarize_wirezap_appbench.py) · [Gate](tests/check_wirezap_appbench_gate.py) |
| Packaged spider sequence and shared-session benchmark | [Baseline wrapper](docker/zap-baseline.py) · [Museum benchmark](tests/benchmark_wirezap_museum_session.py) |
| Offline HTTP coverage and browser-state checks | [HAR reader](tools/wirezap/har.py) · [Browser map](tools/wirezap/browser_map.py) |
| Manual ticket handoff and reviewer study | [Handoff command](tools/wirezap/handoff.py) · [Reviewer study instructions](docs/burp-professional-comparison.md#run-the-reviewer-study) |
| Linux archive file inventory | [Inventory command](tools/wirezap/package_inventory.py) · [Release checks](RELEASING.md) |
| Desktop walkthrough and report editor | [Walkthrough dialog](zap/src/main/java/org/zaproxy/zap/extension/help/WireZapWalkthroughDialog.java) · [Report review dialog](zap/src/main/java/org/zaproxy/zap/extension/alert/ReportReviewDialog.java) |

### Roadmap and validation

The [roadmap](docs/roadmap.md) explains the priorities. The [status tracker](docs/roadmap-status.md) records what has shipped, which checks passed and what remains open. For the reasoning behind the fork, read the [research notes](docs/fork-research.md) and [Burp Suite Professional comparison](docs/burp-professional-comparison.md). [Fuzzing, mutation and concurrency testing](docs/continuous-testing.md) describes the Jazzer, Atheris, PIT and jcstress checks that run on every push and every night.

## License and copyright

WireZap is licensed under the [Apache License 2.0](LICENSE). WireZap's own code and its changes to ZAP are copyright the WireZap Development Team. WireZap is based on ZAP, whose code remains copyright the ZAP Development Team, and ZAP is based on Paros Proxy. Source files that come from ZAP keep ZAP's notice, and those WireZap has changed say so under it. The About dialog shows the same notice, and [LEGALNOTICE.md](LEGALNOTICE.md) lists it with every bundled component's licence.

[Build and test](BUILDING.md) · [Contribute](CONTRIBUTING.md) · [Prepare a release](RELEASING.md) · [License](LICENSE) · [Third-party notices](LEGALNOTICE.md)
