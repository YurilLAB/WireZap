# Default add-ons

This fork includes a curated, version-pinned add-on set in standard distributions and source launches.
It is intended as a general-purpose web and API security testing platform.

## What is bundled

The complete source of truth is [`zap/src/main/main-add-ons.yml`](../zap/src/main/main-add-ons.yml).
The selection contains **54 add-ons**, including required libraries, the Linux and Windows WebDrivers, and supporting components.
These are not 54 independent vulnerability detectors. The minimal `distCore` package selects the **22** entries marked `core: true`.

Many useful features already existed in upstream's release selection. The fork retains and updates those components,
then adds the following defaults:

| Add-on | ID | Pinned version | Upstream maturity | Purpose |
| --- | --- | --- | --- | --- |
| Access Control Testing | `accessControl` | 13 | Alpha | Test explicitly configured user/resource access expectations. |
| Active scanner rules, beta | `ascanrulesBeta` | 68 | Beta | Extend the released active rule set with separately identified beta rules. |
| Custom Payloads | `custompayloads` | 0.16.0 | Release | Supply reusable payloads to supported rules. |
| HTTPS Info | `httpsInfo` | 17 | Alpha | Inspect TLS configuration and supported HTTPS checks. |
| Params | `params` | 0.1.0 | Release | Track observed parameters; preserve functionality moved out of core. |
| Passive scanner rules, beta | `pscanrulesBeta` | 50 | Beta | Extend passive analysis with separately identified beta rules. |
| OWASP PTK | `ptk` | 0.11.0 | Beta | Add browser-side security analysis through the PTK integration. |

Upstream maturity labels are retained. Inclusion does not promote an alpha or beta add-on to release status.
The selection does not enable every experimental scan pack or make every add-on action run automatically.
Authentication methods, access rules, scan scope, active scanning, and external service configuration still require the relevant setup.

The retained set covers:

| Area | Representative add-ons |
| --- | --- |
| Crawling and browser integration | `spider`, `client`, `selenium`, platform WebDrivers |
| Authentication and stateful flows | `authhelper`, `formhandler`, `sequence`, `zest` |
| API import and testing | `openapi`, `graphql`, `postman`, `soap` |
| Core scanning and transport | `ascanrules`, `pscan`, `pscanrules`, `network`, `websocket`, `oast` |
| Repeatable testing and evidence | `automation`, `reports`, `exim`, `retest`, `insights`, `alertFilters` |
| Manual testing and customization | `requester`, `fuzz`, `replacer`, `encoder`, `scripts`, `graaljs` |
| Client dependency detection | `retire` |

`spiderAjax` and `domxss` are removed from the default manifest, following upstream's move toward Client Spider and PTK.
See the [September 2026 upstream update](https://www.zaproxy.org/blog/2026-10-01-zap-updates-september-2026/).
These add-ons remain available separately upstream. LLM/MCP integrations, broad alpha rule packs, and gRPC are optional choices for now.

## API request bodies and secure-only mode

Form POSTs may supply their API key or nonce in an unencoded request body up to 1 MiB (1,048,576 bytes).
For a larger or content-encoded POST, send the credential in `X-ZAP-API-Key` or `X-ZAP-API-Nonce`.
GET requests and API shortcuts can also use their existing query credentials. Registered callback URLs supply their own credential.
When core cannot verify a credential before reading, it returns HTTP 413 for a larger body or HTTP 415 for an encoded body. With the key disabled (`api.disablekey=true`) no credential is needed, and bodies are not limited.
The pinned Network 0.34.0 listener assembles the request before calling core, so the core limit applies to subsequent reading and form decoding.

With the secure-only API option enabled, use TLS with HTTP/1.1. Network 0.34.0 reports the client connection's TLS state for HTTP/1.
Its HTTP/2 adapter supplies the request scheme, so secure-only mode declines HTTP/2 requests with this version.
[Network HTTP/1 decoder](https://github.com/zaproxy/zap-extensions/blob/network-v0.34.0/addOns/network/src/main/java/org/zaproxy/addon/network/internal/codec/HttpRequestDecoder.java) · [Network HTTP/2 adapter](https://github.com/zaproxy/zap-extensions/blob/network-v0.34.0/addOns/network/src/main/java/org/zaproxy/addon/network/internal/codec/Http2MessageHelper.java)

## How installation works

The build uses this sequence:

1. `downloadMainAddOns` checks the manifest for unique IDs, fixed HTTPS URLs, and SHA-256 pins.
2. Existing downloads are reused only when their digest matches. New downloads are staged temporarily and enter the cache after digest verification.
3. `prepareBundledAddOns` stages the selected artifacts under `zap/build/bundledAddOns/` and rejects duplicate add-on IDs.
4. `prepareRun` copies application resources into `zap/build/run/`, and its `prepareRunAddOns` dependency synchronizes only the managed `plugin/` directory.
5. Standard distribution and installer tasks include the same prepared artifacts, with the normal platform filters where applicable.

A download or checksum failure fails the build. The process does not silently replace a missing pin with the latest Marketplace version.
After a successful build, the bundled add-ons are present in the installation; initial launch does not need to download them from the Marketplace.
Normal user-driven Marketplace updates remain available after installation.

Downloaded `.zap` binaries and generated installations are not checked into Git. The build prepares its own output directories;
it does not populate or clean the user's ZAP home. Existing user-home add-ons and preferences remain a separate runtime input,
so use a fresh `-dir` when validating a reproducible installation.

## Build and validation commands

From the repository root, using the Gradle wrapper and JDK 17 or later:

```sh
# Prepare the installation without starting the desktop.
./gradlew :zap:prepareRun

# Launch from source with the pinned add-ons.
./gradlew :zap:run

# Check the real add-on bundle, including required dependency closure.
./gradlew :zap:testAddOnBundle

# Run ordinary build checks, including the add-on bundle tests.
./gradlew assemble check

# Build the full and minimal cross-platform distributions.
./gradlew :zap:distCrossplatform :zap:distCore

# Build the Linux archive and verify its pinned add-on inventory.
./gradlew :zap:verifyLinuxPackage

# Check loaded versions from the Linux archive with Python 3.12 or later.
python3 .github/scripts/verify-linux-install.py zap/build/distributions/*_Linux.tar.gz
```

The tests use ZAP's own artifact parser and dependency resolver. They check required capabilities, exact selected files,
manifest identity, SHA-256 preservation, Java 17 requirements, ZAP version requirements, and the full/minimal dependency sets.
They inspect add-on metadata without executing add-on code. A headless launch and controlled application smoke test are additional runtime checks;
passing metadata tests alone does not establish detection accuracy or browser compatibility.

The Linux GUI-test command used by CI is:

```sh
xvfb-run -a ./gradlew :zap:testGui
```

## Local add-on development

Developers can select the add-ons they build themselves:

```sh
./gradlew :zap:run -PuseLocalAddOns=true
```

This selects `zap/src/main/dist/plugin/` instead of merging local files into the pinned bundle.
Populate it with the mandatory add-ons and the add-ons being developed. The source directory is not overwritten.
Duplicate versions of an add-on cause a build failure. The pinned-bundle tests are skipped in this explicit local mode;
run them without the property before changing or releasing the default bundle.

An empty local add-on directory fails explicitly. Source-run report and session files outside the managed `plugin/` directory
are preserved when preparing the installation again.

The existing `runAddOnTests` task continues to use the local add-on development layout.
The explicit `distWeekly` task continues to build the separate source-based selection in `weekly-add-ons.json`.
Use daily, cross-platform, Linux or installer tasks when the locked default bundle is required.

## Bundled component licenses

Add-ons retain their own licenses and embedded dependency notices. The PTK ZAP wrapper is Apache-2.0, while its embedded
PTK browser runtime is AGPL-3.0-only. The distribution includes the full AGPL license, component attribution, and links to
the exact corresponding source in [`third-party-addons`](../zap/src/main/dist/third-party-addons/README.md).
The complete bundle must not be described as Apache-only. Changes to embedded components require a review of the affected
licenses, notices, and matching source along with the technical compatibility checks.

## Updating the pins

[Maintain WireZap add-ons](https://github.com/YurilLAB/WireZap/actions/workflows/wirezap-addons.yml)
checks the official 2.17 catalog every day at 05:37 UTC. The [manifest](../zap/src/main/main-add-ons.yml)
records the catalog commit and blob used for the current pins. Builds always use those pins.

The job keeps the selection, core flags, publishers and maturity labels fixed. It accepts only higher
numeric versions and checks each changed SHA-256 against the publisher's release asset. It then
tests both bundles, checks the packaged archive and starts it in a network namespace with only
loopback. Every installed add-on must report its expected ID, version, maturity and filename.
The bundle tests also check extension class files, declared resources, both platforms' drivers and
the source notices for the seven curated additions.

Only an update that passed every check can change the manifest on `main`. After the package checks, the
bot runs the whole of [Java CI](../.github/workflows/ci.yml) on the candidate pins before it commits
anything: the unit and GUI tests, the packages and installers, and the detection, crawl, scan and
benchmark gates. The candidate never leaves the run: each Java CI job writes the candidate manifest over
its checkout. Only when every job passes, and neither repository moved meanwhile, does the bot commit the
pins; it then starts Java CI and CodeQL again on the landed commit, which a release needs. If `main`
moved while the checks ran, nothing lands and the next day's run checks the update against the new
`main`. Published downloads and installed user profiles stay unchanged. The Windows installer job compares the installed inventory against its 53 staged packages.
A catalog error, a downgrade, a changed hash at the same URL or stale source notices stop the update.
Review the workflow failure, update any affected source notices and rerun the checks.

### Versions held back

An update that passes the package checks can still make WireZap find less or crawl less, which only Java CI's
detection and crawl gates show. Since 22 December 2026 those gates run before the update lands, so such an update
fails the maintenance run and `main` keeps its pins; before then the bot pushed first and the gates ran after.
Until the failing version is held back, the bot tries it again each day and fails each time: pin the add-on to its
last good version if it changed, and list the failing version under `skippedVersions` in the manifest. The bot then keeps that pin
while the catalog offers a skipped version, logs that it skipped it, and moves on as soon as a later version is
published, which Java CI's gates then check again. Listing the pinned version itself as skipped stops the job.

| Add-on | Pinned | Skipped | Why |
| --- | --- | --- | --- |
| Client (`client`) | 0.35.0 | 0.36.0 | With 0.36.0 and the other updates of 21 December 2026, the Client Spider reached 30 of the 37 pages of the museum maze where 32 is the baseline. 0.36.0 makes the browser stop waiting for slow pages sooner. |
| OWASP PTK (`ptk`) | 0.11.0 | 0.12.0, 0.13.0 | With 0.12.0, which bundles PTK 10.0.0 and its new catalogues, PTK reported DOM XSS on the corpus page `/scripted/`, whose script writes only fixed addresses to `location.href`. Browser-edition precision fell from 0.909 to 0.833. 0.13.0 ships the same browser files as 0.12.0, byte for byte; only its ZAP side changed. |

To release a hold, remove the version from `skippedVersions`, pin it, and let Java CI's gates pass with it.

To check the current selection without pushing changes, use the manual preview. It runs the package
checks and the whole of Java CI on the selection, even when all pins match, and commits nothing.

```sh
gh workflow run wirezap-addons.yml --ref main
```

After reviewing a change you can also dispatch the workflow with `-f apply=true`.
For changes requiring a manual review, follow these steps.

1. Obtain an appropriate `ZapVersions` XML from the official `zaproxy/zap-admin` repository at a reviewed commit.
2. Add or remove IDs in `main-add-ons.yml` deliberately, then run `:zap:updateMainAddOns --zap-versions=<path>` against that file.
3. Review every URL, version, hash, maturity label, minimum runtime, required dependency, and redistribution notice affected by the update.
4. Update the provenance comment and this document where the default capabilities change.
5. Run bundle tests, standard checks, packaging checks, and a launch using a fresh ZAP home.

Optional extensions can legitimately require an add-on that is not installed. The bundle tests require complete dependencies for each selected
add-on itself; they do not require every optional integration to be enabled. Installer signing, release credentials, and publishing destinations
must be configured for this fork separately.
