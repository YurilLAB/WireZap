# Building WireZap

Run the Gradle wrapper from the repository root. Windows Command Prompt users can substitute `gradlew.bat` for `./gradlew`. The core Gradle module is named `:zap`.

## Run WireZap
To run WireZap directly from source, use `./gradlew :zap:run` with a JDK 17 or later.
The build downloads the [pinned default add-ons], verifies their SHA-256 hashes, and stages an installation in
`zap/build/run/`. The add-ons are already present when WireZap starts. Downloaded binaries are build outputs and are not committed to Git.

For local add-on development, use `./gradlew :zap:run -PuseLocalAddOns=true`. This explicitly selects the add-ons in
[zap/src/main/dist/plugin/] instead of the pinned default bundle. Populate that directory with the mandatory add-ons and
the add-ons being developed before using this option. Multiple versions of the same add-on are rejected.
The staging tasks do not write to the source plugin directory or the user's ZAP home.

See [Default add-ons](docs/default-addons.md) for the selection, update procedure, and build-channel differences.

### Tests
To execute the tests run the task `:zap:test`. Install rustup and the [pinned Rust toolchain](#rust-components)
first. Gradle builds the [adapter test fixture](rust/js-calls-fixture/README.md) automatically with Cargo.

`./gradlew check` also runs `:zap:testAddOnBundle`. The bundle tests inspect the real artifacts with ZAP's add-on parser,
check the staged file set and hashes, and verify required dependencies and Java/ZAP compatibility for both full and minimal bundles.
They are skipped when the explicit local add-on mode is selected. GUI tests are separate:
`xvfb-run -a ./gradlew :zap:testGui` on Linux.

`./gradlew check` also replays every saved Jazzer fuzz input (`:zap:testFuzz`). The stress tests (`:zap:testStress`),
the jcstress tests (`:zap:jcstress`) and mutation testing (`:zap:pitest -Ppit.area=...`) run separately; see
[Fuzzing, mutation and concurrency testing](docs/continuous-testing.md).

Java CI checks the fork on Java 17 and 21 and runs the GUI tests under Xvfb. Six integration jobs use the same reproducible Linux archive as the Debian installer. The Windows packaging job retains Gradle's cached plugin metadata between runs and can download missing pinned add-ons. The Linux runners use [`gradle-retry.sh`](.github/scripts/gradle-retry.sh) for up to five attempts, with growing waits, when a repository returns HTTP 429 or 5xx. A test or checksum failure stops the build even if another task reported a download error.

Java CI and CodeQL support manual runs through
GitHub Actions as well as their normal code-change triggers. For the packaged-wrapper suite, choose **Actions > Test Packaged Scans > Run workflow**. It also runs when a pull request or a push to `main` changes `docker/` or the workflow. The jobs cover the Python suite, worker cleanup on Windows and a real Docker control API session.
Inherited upstream publishing, service uploads, scheduled external-target checks, and bot jobs are guarded to run only in `zaproxy/zaproxy`.
Configure release destinations and integration targets for this project before adapting those jobs.

### Dependency checksums
Gradle checks every artifact the build resolves, its plugins and `buildSrc`'s included, against the SHA-256 recorded in
[gradle/verification-metadata.xml](gradle/verification-metadata.xml), whether it was downloaded or came from the local cache;
a missing or different checksum fails the build. The Gradle distribution is pinned by `distributionSha256Sum` in
`gradle/wrapper/gradle-wrapper.properties`, and the bundled add-ons by the hashes in the [pinned default add-ons].
After adding or updating a dependency or a plugin, record its checksums from the tasks CI runs, in an empty Gradle home
(Gradle reads parent POMs and `.module` files only when it downloads them, so a warm cache leaves them out and a fresh CI
runner then fails), and review the change to the file like any other:

```sh
./gradlew -g "$(mktemp -d)" --write-verification-metadata sha256 resolveAllDependencies assemble check \
    -x test -x testGui :zap:jarWithBom :zap:distLinux :zap:verifyLinuxPackage
```

The checksums are taken from what was downloaded: compare a new artifact's with its publisher's where they publish one.
Old entries are kept; remove those no longer used when a dependency is dropped.

## Rust components

New code and components are written in Rust ([New code in Rust](docs/rust.md)). They live in a Cargo workspace in
`rust/`, with the toolchain pinned in `rust-toolchain.toml`; `rustup toolchain install` in `rust/` installs it. From
the repository root:

```bash
cd rust
rustup toolchain install
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
cargo deny --manifest-path js-calls/fuzz/Cargo.toml check
cargo fmt --manifest-path js-calls/fuzz/Cargo.toml --all --check
cargo clippy --locked --manifest-path js-calls/fuzz/Cargo.toml --all-targets -- -D warnings
cargo build --release --locked -p wirezap-js-calls
cd ..
```

The Java tests that crawl read scripts with `wirezap-js-calls extract`: every Gradle test task builds it first with
`cargo build`, and without cargo those tests record that scripts were not read, and fail. `:zap:run` builds it the same
way and starts the desktop with it; without cargo the desktop starts without the reader of scripts, and the Adaptive
Spider's scan dialog says so. To check the reader against
the Java reader it replaced, and time both, run the following from the repository root
([what it compares](rust/js-extract-check/README.md)).

```bash
./gradlew :zap:testClasses :zap:writeTestRuntimeClasspath
(cd rust && cargo build --locked && cargo run --locked --quiet -p wirezap-js-extract-check -- --cases 20000)
```

For the two offline desktop benchmarks, run the following from the repository root.

```bash
./gradlew :zap:benchmarkHistory
(cd rust && cargo run --locked --quiet -p wirezap-report-benchmark -- --timings)
```

The Gradle task also compiles the Java test bridge used by the report benchmark.
Both benchmarks check their results during timing. See the [History](rust/history-benchmark/README.md)
and [report review](rust/report-benchmark/README.md) instructions for comparing builds.

The Java tests that run a component for real (`JsCallsUnitTest`'s live tests) find it in `rust/target/release` or
`rust/target/debug`, or at `-Pwirezap.jsCalls=PATH`, and skip without it. On Linux, Gradle builds the
release executable separately in `rust/target/linux-package` and puts it in the archive's `tools/` directory.

```bash
./gradlew :zap:distLinux -PbundleRust=true
```

The Windows Rust programs are cross-compiled on Linux. The public MSI uses x64. The install4j builds
also support 32-bit Windows. Building both requires the MinGW-w64 linkers and both Windows targets.

```bash
sudo apt-get install gcc-mingw-w64-x86-64 gcc-mingw-w64-i686
cd rust
rustup target add x86_64-pc-windows-gnu i686-pc-windows-gnu
cargo build --release --locked -p wirezap-js-calls --target x86_64-pc-windows-gnu
cargo build --release --locked -p wirezap-js-calls --target i686-pc-windows-gnu
cd ..
./gradlew :zap:installers -PbundleRust=true
```

Each Windows installer then puts `wirezap-js-calls.exe` in the installation's `tools` folder. The build stops if a
program is missing or was built for the other architecture. To check a build made elsewhere against the one on
your machine, name it in `WIREZAP_JS_CALLS_BUILDS` (separated as `PATH` is) and run
`cargo test --manifest-path rust/Cargo.toml --test shipped`. Java CI does that on Windows with both programs.
The Linux installer does not carry the components; the Linux archive does.

The fuzz targets need a nightly toolchain and `cargo-fuzz`:

```bash
cd rust/js-calls/fuzz && cargo +nightly fuzz run analyze -- -max_total_time=300
cd rust/js-calls/fuzz && cargo +nightly fuzz run extract -- -max_total_time=300
```

## Standalone Docker wrapper image

When the baseline, full or API wrapper launches Docker itself, it pulls the upstream ZAP weekly image by its immutable multi-platform index digest. The pinned edition is `20261203-weekly` for Linux amd64 and arm64. Docker chooses the matching platform manifest. The wrappers' existing add-on update options still apply. [Upstream image and dated release](https://github.com/zaproxy/zaproxy/pkgs/container/zaproxy/1691553707?tag=20261203-weekly)

To review an update, choose a dated weekly release and inspect both the GHCR index and its corresponding Docker Hub release. The first digest printed for each reference should match. Check that the index lists both required Linux architectures and that the source annotation identifies `https://github.com/zaproxy/zaproxy`.

```sh
edition=20261203
docker buildx imagetools inspect "ghcr.io/zaproxy/zaproxy:${edition}-weekly"
docker buildx imagetools inspect "zaproxy/zap-weekly:${edition}"
docker buildx imagetools inspect --raw "ghcr.io/zaproxy/zaproxy:${edition}-weekly"
```

Update `STANDALONE_ZAP_IMAGE` in `docker/zap_common.py` with the index digest, update the edition above, and run `python3 docker/tests/suite.py`.

With `-n`, a standalone wrapper opens the selected local context, copies up to 64 MiB into a private temporary directory and mounts that one file read-only at `/zap/wrk/wirezap-selected.context`. The temporary directory is removed when the invocation finishes. The Docker daemon must be able to bind files from the client's temporary directory. When you run the wrapper inside an existing container, continue to supply the context path visible inside that container.

## Distributions
The distributions bundle WireZap and its dependencies. Standard snapshot and release distributions use the same
[pinned default add-ons], downloaded and verified at build time. This applies to daily, cross-platform, Linux
and installer inputs. `-PuseLocalAddOns=true` selects locally built add-ons instead.
The explicit weekly source-build channel is described separately below.

The distributions are built into `zap/build/distributions/`. WireZap supports Linux and Windows. It does not build a macOS package.

### Daily
A ZIP package with a date-stamped version, which does not target a specific OS. It includes the pinned default bundle
unless local add-on mode is explicitly selected.

To build it run the task `:zap:distDaily`.

(This distribution is built by default, it is a dependency of `assemble` task.)

### Weekly
A zip package with a day stamped version, does not target any specific OS, it bundles only [weekly add-ons] (built automatically from
source when the distribution is built).
This task prepares the weekly source-build package.

To build it run the task `:zap:distWeekly`.

The build also provides the task `:zap:copyWeeklyAddOns` which builds and copies the weekly add-ons into the plugin directory,
using existing repositories in the file system at the same level as the WireZap checkout.

### Cross Platform
A zip package, does not target any specific OS.

To build it run the task `:zap:distCrossplatform`.

### Core
Same as cross platform distribution but with just the essential add-ons, making the distribution smaller.

To build it run the task `:zap:distCore`.

### Linux
A tar.gz package. The Windows-specific add-ons are excluded from this distribution.

Build the release archive with `./gradlew :zap:distLinux -PbundleRust=true` on Linux. Its filename ends
in `_Linux.tar.gz`. Omitting the flag produces a development archive ending in `_Linux-no-rust.tar.gz`.

## Installers

### Public Windows and Linux downloads

[Java CI](.github/workflows/ci.yml) uses JDK 17 [jpackage](https://docs.oracle.com/en/java/javase/17/docs/specs/man/jpackage.html) on each target OS. Both installers include a private runtime. The release workflow takes the exact tested artifacts from Java CI. See [Releasing WireZap](RELEASING.md) for verification and publication.

For the Windows x64 MSI, build the x64 Rust program above on Linux. With JDK 17 and `SOURCE_DATE_EPOCH` set to the commit time, run the following in the repository root.

```bash
./gradlew :zap:prepareCommonInstallerData :zap:prepareWin64InstallerData -PbundleRust=true
mkdir windows-input
cp -a zap/build/installerData/common/. windows-input/
rm windows-input/zap.sh
cp -a zap/build/installerData/win64/{plugin,tools} windows-input/
```

Copy `windows-input` to a Windows x64 checkout at the same revision, or download the `wirezap-windows-input` CI artifact into that directory. Set `JAVA_HOME` to a 64-bit JDK 17. Put [WiX 3.14.1](https://github.com/wixtoolset/wix3/releases/tag/wix3141rtm) on `PATH`. Java CI pins the SHA-256 of `wix314-binaries.zip`.

```powershell
.\.github\scripts\windows-msi.ps1 -Payload .\windows-input -OutputDir .\packages
```

For the Debian package, start from the verified archive in a Linux x86-64 checkout with JDK 17, `dpkg-dev`, `fakeroot` and `xdg-utils` installed.

```bash
mkdir linux-input
tar -xzf zap/build/distributions/ZAP_*_Linux.tar.gz -C linux-input --strip-components=1
bash .github/scripts/linux-deb.sh "$PWD/linux-input" "$PWD/packages"
```

### Legacy install4j packages

The separate [install4j] build for Linux and Windows uses [launch4j] through [gradle-launch4j] to produce its Windows executable.

To build the installers run the task `:zap:installers`. With `-PbundleRust=true` the Windows installers carry the
[Rust components](#rust-components), built beforehand.

Once the build is finished the installers will be located in the directory `zap/build/install4j/`.

The [Windows installer workflow](.github/workflows/windows-installer.yml) builds them with the Rust components,
installs each on Windows without a user and crawls with the installed WireZap. It needs the repository secret
`INSTALL4J_LICENSE`. Release tags matching `v*` and default manual runs fail if the secret is missing.
Without the licence, branch and scheduled runs check assembled folders. A manual run can also allow this
by clearing `require_installers`. The job and artifact names identify which checks ran.

**NOTE:** The following properties must be defined (e.g. in file `GRADLE_HOME/gradle.properties` ) to successfully and properly build the installers:
 - `install4jHomeDir` - install4j installation directory;
 - `install4jLicense` - install4j license key.

[zap/src/main/dist/plugin/]: zap/src/main/dist/plugin/
[pinned default add-ons]: zap/src/main/main-add-ons.yml
[weekly add-ons]: zap/src/main/weekly-add-ons.json
[install4j]: https://www.ej-technologies.com/products/install4j/overview.html
[launch4j]: http://launch4j.sourceforge.net/
[gradle-launch4j]: https://github.com/TheBoegl/gradle-launch4j
