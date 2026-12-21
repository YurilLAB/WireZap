# New code in Rust

From 20 December 2026, all new code and components in WireZap are written in Rust: tools, command-line programs,
services, parsers, analysers, benchmark harnesses and test fixtures alike. This page says what that covers, what
stays as it is, and the rules a Rust component follows.

- [What the rule covers](#what-the-rule-covers)
- [What stays in its current language](#what-stays-in-its-current-language)
- [Working with ZAP's Java](#working-with-zaps-java)
- [Rules for Rust code](#rules-for-rust-code)
- [Layout, build and CI](#layout-build-and-ci)

## What the rule covers

A change is new code when it adds a component, a program, a module or a test harness that did not exist before.
Write it in Rust. For example:

- a new tool beside those in `tools/wirezap/`, such as a HAR reader, an evidence exporter or a report checker;
- a new parser, analyser or crawler component;
- a new benchmark, fixture site or gate;
- a replacement for an existing component, when one is rewritten anyway.

A reviewer asks for the Rust version of a new component written in another language, unless it falls under the
next section.

## What stays in its current language

- **Fixes and small changes to existing code** stay in the language of that code: a bug fix in the Java core, a new
  case in a Python benchmark, a check added to an existing test.
- **Existing components** stay as they are until they are replaced. That includes the Java core and its tests, the
  Python tools and benchmarks, and the application benchmark added on 20 December 2026, which was written before
  this rule. A component that is rewritten is rewritten in Rust.
- **Upstream add-ons** WireZap bundles are pinned upstream releases and are not rewritten here.
- **Build and CI glue**, the Gradle build, workflow files and short shell scripts, stays in its own language.

## Working with ZAP's Java

WireZap runs inside ZAP, a Java application, and an extension, a scan rule or an API endpoint that ZAP loads has to
be a JVM class. A new component that needs ZAP keeps its Java side to a thin adapter and puts its logic in Rust:

- **A separate process** is preferred: a Rust program that the Java side starts, or that talks to ZAP through its
  API, with a documented JSON or command-line interface. It is the simplest to test, to fuzz and to ship.
- **A native library** is used only when a process would be too slow. WireZap supports Java 17 and 21, so it is
  called through JNI until the minimum Java version has the Foreign Function and Memory API (final in Java 22).
  It needs a build for each supported platform (Linux and Windows) and a review of every value that crosses the
  boundary.

The adapter holds no logic of its own beyond translating calls, so the Rust side carries the tests.

## Rules for Rust code

- **Toolchain:** the stable Rust release, pinned in `rust-toolchain.toml`, with the 2024 edition.
- **Safety:** `#![forbid(unsafe_code)]` in every crate. A native library's boundary is the only place `unsafe` is
  allowed, in one module, with a comment on each block that says why it is sound.
- **Checks:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` pass on every change.
- **Dependencies:** `Cargo.lock` is committed; `cargo deny check` refuses unknown licences, yanked crates and
  advisories. Prefer few, widely used crates.
- **Errors:** no `unwrap` or `expect` on input from outside the program; a library returns typed errors and a
  program reports them with a non-zero exit.
- **Fuzzing:** a parser of outside input has a `cargo fuzz` target, as the Java and Python parsers have Jazzer and
  Atheris targets, and a seeded test of generated input that `cargo test` runs on every push, since the fuzz targets
  need a nightly toolchain and run only each night.
- **Tests and evidence:** the same standard as the rest of WireZap: regression tests for bugs, measured results
  for performance claims, and a CI gate for any benchmark.

## Layout, build and CI

Rust code lives in a Cargo workspace in `rust/`, one crate per component, each with a README. The workspace has
`rust-toolchain.toml` (Rust 1.97.0), `deny.toml`, and the `rust` job in Java CI, which runs the checks above on Linux
and Windows. A component's fuzz targets run every night in the Deep testing workflow, beside the Jazzer and Atheris
targets. [Build and test](../BUILDING.md#rust-components)

| Component | What it does | Java side |
|---|---|---|
| [`js-calls`](../rust/js-calls/README.md) (20 December 2026) | Finds the requests a page's scripts build without running them: calls through wrappers, chunks loaded in loops, handlers that read data attributes. Since 21 December 2026 it is also the Adaptive Spider's reader of scripts, which replaced the Java `JsExtractor`: the endpoints where scripts use them and their path literals. | `JsCalls`, which starts `wirezap-js-calls serve` and speaks its line protocol; `JsExtractor`, which starts copies of `wirezap-js-calls extract` and speaks its binary protocol |
| [`js-extract-check`](../rust/js-extract-check/README.md) | Checks the reader of scripts against the Java reader it replaced, call for call, times both and draws the timings as a chart. Excluded from distributions. | The bridge in `CrawlPartsUnitTest` |
| [`js-calls-fixture`](../rust/js-calls-fixture/README.md) | Simulates child process failures and replies for adapter tests. Excluded from distributions. | `JsCallsUnitTest` |
| [`report-benchmark`](../rust/report-benchmark/README.md) | Checks the exact sensitive text highlighted in synthetic desktop reports and measures review time on Java 17 and 21. Excluded from distributions. | `ReportSensitiveTextUnitTest` |
| [`history-benchmark`](../rust/history-benchmark/README.md) | Checks the desktop History table's row order, lookups, tags and note filtering while timing edits. Excluded from distributions. | `HistoryTableUnitTest` |
| [`release-readme`](../rust/release-readme/README.md) | Renders the download links, SHA-256 checks and installation instructions for published releases. Excluded from distributions. | None |

On Linux, `./gradlew :zap:distLinux -PbundleRust=true` runs a locked release build of the shipping crate
and puts the executable in `tools/`. All Linux benchmarks and both reproducibility builds use this variant.
Before signing, CI compares the archived executable with Cargo's output, checks its executable bit and
requires the entire archive to match the one that passed the application benchmark.
The development build without Rust has a separate `_Linux-no-rust.tar.gz` suffix.
CodeQL includes Rust. The separate fuzz workspace forbids unsafe code and has its own CI checks.

The public Windows MSI carries the x64 program in `app/tools`. The Debian installer carries the Linux program
in `lib/app/tools`. Java CI checks their installed bytes against the staged files and starts both packages.

For the separate install4j builds, the component is
cross-compiled there for `x86_64-pc-windows-gnu` and `i686-pc-windows-gnu`, and `./gradlew :zap:installers
-PbundleRust=true` puts each program in its installer's `tools` folder
([build steps](../BUILDING.md#rust-components)). Java CI checks every push in two jobs:

- On Linux, it cross-compiles both programs, checks that they need only libraries Windows has, and stages them
  as the installers would carry them.
- On Windows, it sends those two files the same scripts and compares every answer with a build made on that
  machine (`tests/shipped.rs`). It then runs a crawl through each with the Java adapter.

The [install4j workflow](../.github/workflows/windows-installer.yml) runs weekly, on
demand, and on pushes that change the components, the installer build or the Adaptive Spider. It checks a
64-bit installation on a 64-bit Java and a 32-bit one on a 32-bit Java.
It checks that the installed program is the one built for that Windows and that it runs. Then it starts the
installed WireZap and crawls a small site whose only link to one page is built by a script: the crawl must request
that page, and must not once the `tools` folder is renamed
([check](../rust/js-calls/tests/installed.rs), which runs on any installation named in `WIREZAP_INSTALLED`).

Both runs must report `stopReason=finished`. Progress reaches 100 even after a timeout or an error.
With the repository secret `INSTALL4J_LICENSE`, the workflow builds and runs the real installers.
Tags matching `v*` and default manual runs require the licence. Branch pushes, scheduled runs and manual
runs with `require_installers` disabled can check assembled folders when the secret is unavailable.
Those checks leave install4j's packing and installation steps unverified.
