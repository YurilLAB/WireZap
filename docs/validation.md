# Initial default-bundle validation

Validation date: **5 December 2026**. The implementation starts from upstream commit
[`c59b316f021dc68a9e733a0903721b7c05864ed8`](https://github.com/zaproxy/zaproxy/commit/c59b316f021dc68a9e733a0903721b7c05864ed8).
The exact add-on versions, URLs, SHA-256 digests, and upstream metadata revision are recorded in
[`main-add-ons.yml`](../zap/src/main/main-add-ons.yml).

This record describes the initial implementation's local validation. Later commits should be assessed against their own CI results.

## Build and tests

The build used the repository's Gradle 8.13 wrapper on Linux with checksum-verified Temurin JDK **21.0.13.1+2**.
The following tasks completed successfully against the modified source:

```sh
./gradlew assemble check \
  :zap:distCrossplatform :zap:distCore :zap:prepareRun \
  :zap:prepareCommonInstallerData :zap:prepareLinuxInstallerData
```

| Check | Result |
| --- | --- |
| Build scripts and application compilation | Passed |
| Standard `assemble` / daily ZIP | Passed |
| Spotless formatting and license checks | Passed |
| `japicmp` binary compatibility check | Passed |
| Core JUnit suite | 2,780 tests reported; 0 failures, 0 errors, 4 skipped |
| New `testAddOnBundle` suite | 136 tests; 0 failures, 0 errors, 0 skipped |
| Full and core cross-platform ZIP tasks | Passed |
| Source-run installation staging | Passed |
| Common and Linux installer staging | Passed |

The four skipped core tests are pre-existing `@Disabled` placeholders in
[`KbUnitTest`](../zap/src/test/java/org/parosproxy/paros/core/scanner/KbUnitTest.java), each marked as not yet implemented.
No test was disabled or excluded to obtain this result.

The local runner does not support Mockito's external self-attachment. The successful invocation therefore used a temporary Gradle init script
that added the resolved `mockito-core-5.24.0.jar` as a `-javaagent` to `Test` JVMs only. Its declared premain class is
`org.mockito.internal.PremainAttach`. This follows Mockito's
[documented startup instrumentation approach](https://javadoc.io/static/org.mockito/mockito-core/5.24.0/org.mockito/org/mockito/Mockito.html#0.3).
The script did not change application source, skip tests, or change runtime launch arguments. The initial attempt without this setup failed during
mock initialization; the complete suite was rerun successfully after correcting the test environment.

## What the bundle tests establish

The tests inspect the actual downloaded archives using ZAP's own add-on parser and dependency resolver. They verify:

- Exactly the 55 pinned default add-ons and 22 selected core add-ons are staged, without extra directory entries or duplicate IDs.
- The selected default capabilities are present and the retired default packages are absent.
- Every staged default artifact retains its pinned SHA-256 digest and expected add-on identity.
- Each selected add-on's declared Java requirement accepts Java 17 and its ZAP requirement accepts the fork's version.
- Required dependency closure is satisfied independently for the full and core selections.
- Source installation resources and the additional component notices are present.

These tests inspect metadata without executing add-on code. They do not establish the detection accuracy or browser behavior of the included scanners.

## Packaged contents

The actual ZIP contents and prepared installation trees were inspected in addition to checking that the Gradle tasks succeeded.
Every included add-on matched the expected manifest filename and SHA-256 digest.

| Output | Verified add-ons |
| --- | ---: |
| Daily ZIP | 55 |
| Cross-platform ZIP | 55 |
| Core ZIP | 22 |
| Source-run plugin directory | 55 |
| Linux installer plugin directory | 53 |

The Linux installer selection excludes the two WebDriver add-ons for other operating systems. Common installer staging intentionally contains
shared resources without plugins; the platform staging step adds them. Both added component-notice files were verified against their source bytes
inside all three ZIP packages.

## Java 17 runtime

The extracted cross-platform package was started with checksum-verified Temurin **17.0.21.1+2**, a fresh ZAP home,
and `-silent`. The API listener was explicitly bound to `127.0.0.1` and retained API-key authentication with a temporary test key.

The application API reported exactly **55 add-ons**, all with `installationStatus: INSTALLED` and the selected versions.
The authenticated shutdown action returned `OK`, and the process exited with status `0`.
This establishes actual startup and add-on installation on the minimum supported Java major version.
The runtime check did not crawl or scan a target application.

The actual source-launch task was also executed with `:zap:run --args='-cmd -silent -addonlist -dir <fresh-home>'`.
It exited successfully and listed exactly the same 55 manifest IDs, exercising the new JavaExec working directory and source classpath.

## Packaging regression fixtures

Temporary fixtures exercised the failure and transition paths that a clean build alone would miss:

| Scenario | Result |
| --- | --- |
| Unselected local plugin content present during a default build | Excluded from default outputs |
| An unrelated report already exists in the source-run directory | Preserved after resource preparation |
| Explicit local directory contains only uppercase `.ZAP` files | Rejected, matching the loader's lowercase filename convention |
| Explicit local directory contains two versions of one add-on ID | Rejected |
| Switch from a populated pinned build to an empty local selection | Rejected instead of silently reusing the old bundle |
| Switch from pinned to a populated local selection | Stale pinned artifacts removed from managed output |
| Restore the pinned selection after the fixtures | Exact default outputs restored; build and checks passed again |

All seven checks passed. Temporary source fixtures were removed before committing the implementation.

## Workflow and source review

The official **actionlint 1.7.12** release was verified against its published SHA-256 before use.
It reported **zero diagnostics across all 20 workflow files**, both for the modified files and the unchanged upstream baseline.
Independent YAML inspection confirmed that all 18 upstream service jobs across 17 workflow files have the exact repository guard.
Java CI, CodeQL, and Test Packaged Scans remain available in the fork; manual triggers and scoped repository permissions were checked.

Source review covered separation of local plugins from the default bundle, preservation of source-run output files,
empty local selections, duplicate add-on versions, runtime filename matching, and artifact verification behavior.
The PTK archive's digest, embedded runtime version, readable source correspondence, and license notices were also reviewed;
the detailed component/source mapping is in the [distribution notices](../zap/src/main/dist/third-party-addons/README.md).

## Limits of this local validation

GUI tests require Xvfb, which was unavailable in the local runner. The Java CI workflow runs them separately on Java 17 and 21.
Native Windows packaging, installer signing, browser-driven crawling, authenticated target scans, upgrade behavior with existing user homes,
and comparative detection/performance benchmarks require their own validation.
The macOS JRE version and both archive digests were matched to upstream's 2.17.1 security release; no macOS disk image was built locally.
WireZap removed macOS packaging and the macOS WebDriver pin in December 2026.
