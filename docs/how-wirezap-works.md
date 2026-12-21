# How WireZap works

This page explains what WireZap is made of, how a scan moves through it, and where your data goes. It is the
overview; each section links to the guide with the details. Use WireZap only on applications you own or are
authorized to assess.

## Contents

- [The big picture](#the-big-picture)
- [The parts and their languages](#the-parts-and-their-languages)
- [A scan, step by step](#a-scan-step-by-step)
- [Modes: what WireZap may do](#modes-what-wirezap-may-do)
- [How WireZap changes the active scan](#how-wirezap-changes-the-active-scan)
- [How the Adaptive Spider decides what to send](#how-the-adaptive-spider-decides-what-to-send)
- [Packaged scans and their exit statuses](#packaged-scans-and-their-exit-statuses)
- [Reviewing and sharing a report](#reviewing-and-sharing-a-report)
- [Where your data stays](#where-your-data-stays)
- [How WireZap is tested](#how-wirezap-is-tested)

## The big picture

WireZap is one Java program with a desktop window. It sits between a browser and the web application you are
testing, records every request and response, finds the application's pages, and tests them for vulnerabilities
such as SQL injection and cross-site scripting. The same engine runs without the window, driven by its API or by
the packaged scan scripts.

```mermaid
flowchart LR
    you["You<br>(desktop, API or a script)"] --> wirezap
    browser["Your browser"] -- "traffic" --> proxy
    subgraph wirezap["WireZap"]
        direction TB
        proxy["Proxy<br>records each request"] --> tree["History and Sites tree"]
        spiders["Spiders<br>find more pages"] --> tree
        tree --> pscan["Passive scan<br>reads each response"]
        tree --> ascan["Active scan<br>sends attacks"]
        pscan --> alerts["Alerts"]
        ascan --> alerts
        alerts --> review["Report review<br>and redaction"]
        spiders -. "scripts to read" .-> jscalls["wirezap-js-calls<br>(Rust)"]
    end
    wirezap -- "requests and attacks" --> target["The application<br>you may test"]
    review --> report["Shareable report or PDF"]
```

WireZap is a fork of [ZAP](https://www.zaproxy.org/). It keeps ZAP's core, its API and its add-on system, so
add-ons built for ZAP's 2.18 core can run in WireZap, and it changes the parts listed in
[What WireZap changes](../README.md#what-wirezap-changes).

## The parts and their languages

| Part | Language | Where it lives | What it does |
| --- | --- | --- | --- |
| Desktop and engine | Java | [`zap/`](../zap) | The proxy, History, Sites tree, spiders, scanners, API and desktop window: ZAP's core with WireZap's changes. |
| Bundled add-ons | Java | [`main-add-ons.yml`](../zap/src/main/main-add-ons.yml) | 54 version-pinned add-ons, from the Client Spider to API importers and report templates. [Details](default-addons.md) |
| `wirezap-js-calls` | Rust | [`rust/js-calls`](../rust/js-calls) | Reads a page's scripts for the Adaptive Spider, for the addresses in them, and works out the requests they build, without running them. |
| History and report checks | Rust | [`rust/history-benchmark`](../rust/history-benchmark), [`rust/report-benchmark`](../rust/report-benchmark) | Check the History table and the report reviewer's suggestions against independent models, and time them. |
| Download table updater | Rust | [`rust/release-readme`](../rust/release-readme) | Writes the download links and checksums in the README for each release. |
| Packaged scan scripts | Python | [`docker/`](../docker) | Baseline, full and API scans for CI pipelines, with an error code for each kind of failure. [Error codes](error-codes.md) |
| Offline evidence tools | Python | [`tools/wirezap`](../tools/wirezap) | Turn a recorded assessment into a team summary, a comparison of two runs or a finding draft. [Details](assessment-evidence.md) |

Since 20 December 2026 new code and components are written in Rust; the Java core, the add-ons and the existing
Python tools stay in their languages. A Rust component that needs ZAP keeps a thin Java adapter, such as the one
that starts `wirezap-js-calls` as a separate process. [New code in Rust](rust.md)

## A scan, step by step

```mermaid
flowchart TD
    explore["1. Explore<br>browse through the proxy, or run a spider"]
    record["2. Record<br>each request lands in History and the Sites tree"]
    passive["3. Passive scan<br>every response is read for problems; nothing extra is sent"]
    active["4. Active scan, when you start it<br>each rule sends attacks to each parameter"]
    alert["5. Alerts<br>grouped by risk and confidence"]
    share["6. Review and share<br>redact secrets, then save a copy or a PDF"]
    explore --> record --> passive --> alert
    record --> active --> alert
    alert --> share
```

1. **Explore.** Point a browser at WireZap's proxy and use the application, or let a spider find pages for you.
   The Traditional Spider follows links in the HTML, the Client Spider drives a real browser, and WireZap's own
   [Adaptive Spider](adaptive-spider.md) reads HTML, scripts and API definitions and crawls as each user you
   choose.
2. **Record.** Every request and response is kept in **History**, and each address is added to the **Sites**
   tree.
3. **Passive scan.** Each response is checked as it arrives, for problems such as missing security headers or
   leaked error messages. The passive scan sends nothing of its own.
4. **Active scan.** Only when you start it, each scan rule sends attacks to each parameter it finds: in the
   query, forms, cookies, headers, JSON and more. This changes data on the target and can be heavy; see
   [request volume](request-volume.md) before scanning anything shared.
5. **Alerts.** Each finding is an alert with a risk (High, Medium, Low or Informational), a confidence, the
   evidence and the rule that raised it. WireZap keeps ZAP's rule IDs, so reports compare across tools.
   [Rule IDs](scanners.md)
6. **Review and share.** **Report > Review and Redact Report...** lists likely secrets in the findings before you
   share them. [Reviewing and sharing a report](#reviewing-and-sharing-a-report)

## Modes: what WireZap may do

The mode in the toolbar limits what WireZap may do, whatever you click.

| Mode | What it allows |
| --- | --- |
| Safe | Nothing potentially dangerous, such as an active scan. |
| Protected | Potentially dangerous actions, but only on URLs in scope. |
| Standard | Anything you ask for, on any URL. |
| ATTACK | Like Protected, and new nodes in scope are actively scanned as they are found. |

A scan that ends having found nothing says why, for example that Protected mode refused a start URL outside
scope.

## How WireZap changes the active scan

ZAP's active scan finds the places a request takes input, and each scan rule sends its attacks there. WireZap
changes three things along that path, each measured against the OWASP Benchmark, a seeded corpus and DVWA before it
shipped.

```mermaid
flowchart TD
    request["A request from the Sites tree"]
    places["Find where it takes input<br>query, form, cookie, header, JSON, XML"]
    names["WireZap: attack parameter names too,<br>after a probe shows the page reads them"]
    rules["Each rule sends its attacks<br>WireZap: percent-encodes cookie payloads a cookie cannot carry"]
    check{"Does the response<br>show the problem?"}
    recheck{"WireZap: does its own<br>response disprove it?"}
    alert["Alert"]
    dropped["Dropped as a false positive"]
    nothing["No alert"]

    request --> places --> names --> rules --> check
    check -- "yes" --> recheck
    check -- "no" --> nothing
    recheck -- "no" --> alert
    recheck -- "yes" --> dropped
```

It also changes when work runs:

- **Threads start work as soon as they are free.** ZAP waited 200 ms for each free thread.
- **Requests that destroy state are scanned last**, so a "clear all" request no longer wipes out stored data
  before the rule that reads it runs.
- **The scan backs off when a site throttles it**, instead of overloading the site or being blocked.

WireZap adds one rule of its own: **300001 Path Traversal (File Existence)**, for pages that only say whether a
file exists. [Every change, with its measurements](../README.md#scanning-and-detection)

## How the Adaptive Spider decides what to send

The Adaptive Spider is off unless you start it, and it is never part of a baseline, a full scan or any packaged
scan. Before it follows a link or submits a form, it sorts the action into one of seven classes:

```mermaid
flowchart TD
    found["A link or form the spider found"]
    classify{"What does it do?"}
    read["READ<br>links, GET forms"]
    change["CHANGE<br>posted forms, cart changes"]
    never["END_SESSION, DESTRUCTIVE, PAYMENT,<br>SIGN_IN, CHANGE_CREDENTIALS"]
    policy{"Action policy"}
    send["Sent"]
    notsent["Not sent<br>listed under Not Sent with the reason"]

    found --> classify
    classify --> read --> send
    classify --> change --> policy
    classify --> never --> notsent
    policy -- "readOnly (the default)" --> notsent
    policy -- "readAndChange<br>(URL on its allowlist, if it has one)" --> send
```

Even a read is refused in read-only mode when it may still change something, for example a GET that carries an
anti-CSRF token. The classes are heuristics: a harmful action with a neutral name can still look like an
ordinary change, which is why read-only is the default. [The Adaptive Spider in full](adaptive-spider.md)

## Packaged scans and their exit statuses

The packaged scan scripts run WireZap without a window, for CI pipelines: `zap-baseline.py` (spider and passive
scan), `zap-full-scan.py` (adds the active scan) and `zap-api-scan.py` (imports an OpenAPI, SOAP or GraphQL
definition first).

```mermaid
flowchart LR
    start["Start WireZap"] --> crawl["Spider the target"] --> scan["Passive scan<br>(and active scan in full and API scans)"] --> report["Write the report"] --> status{"Exit status"}
    status --> s0["0: no rule warned or failed"]
    status --> s1["1: a rule failed"]
    status --> s2["2: a rule warned"]
    status --> s3["3: the scan did not finish<br>the log names a WZ- code"]
```

Every failure is logged once with a category such as `WZ-START`, `WZ-TARGET` or `WZ-TIME-LIMIT`. Set
`WIREZAP_EXIT_CODES=detailed` to get a separate exit status, 10 to 21, for each category instead of 3.
[Error codes and what to check](error-codes.md)

## Reviewing and sharing a report

```mermaid
flowchart LR
    open["Open a report<br>session findings, text, JSON<br>or a recipient ZIP"]
    protect["Protect Original<br>(optional, before editing)"]
    find["Likely secrets<br>are listed and highlighted"]
    redact["Redact them<br>one at a time or all at once"]
    preview["Read the preview"]
    save["Save Shareable Copy<br>or Save PDF"]
    email["Email PDF<br>a draft you send yourself"]
    open --> protect --> find
    open --> find --> redact --> preview --> save
    preview --> email
```

The reviewer works on your computer; nothing is uploaded. **Protect Original** keeps an encrypted copy of the
original so it can be recovered later; keep its recovery file and password apart from the copy you share.
[Report review and export](assessment-evidence.md#review-a-report-and-redact-text) ·
[Recover a protected original](assessment-evidence.md#recover-a-protected-original)

## Where your data stays

- **No usage statistics by default.** A profile WireZap creates starts with telemetry turned off. News and add-on
  update checks have their own settings. [Privacy settings](desktop-privacy.md)
- **A private profile folder.** A profile can hold credentials, session traffic and logs. On Linux WireZap creates
  it readable only by you, and warns when an existing folder is open to others.
- **Reports stay local.** The report reviewer, the offline evidence tools and the Adaptive Spider's script reader
  run on your machine. **Email PDF** only saves a draft with the PDF attached and opens it in your mail
  program, for you to address and send.
- **Other services are separate settings.** Update checks, news, and add-ons that use an outside service, such as
  out-of-band testing, each have their own options.

## How WireZap is tested

```mermaid
flowchart LR
    push["Every push"] --> unit["Unit and GUI tests"]
    push --> gates["Detection and crawl gates<br>OWASP Benchmark, seeded corpus,<br>application benchmark, museum sites"]
    push --> packages["Install and remove<br>the MSI and the Debian package"]
    push --> repro["Reproducible build<br>and signed provenance"]
    push --> quick["Short fuzzing and<br>concurrency tests"]
    nightly["Every night"] --> deep["Long fuzzing,<br>mutation testing (PIT),<br>full concurrency runs"]
```

A change that makes WireZap find fewer vulnerabilities, report more false positives or reach fewer pages fails
CI. [Fuzzing, mutation and concurrency testing](continuous-testing.md) ·
[Build and test](../BUILDING.md)
