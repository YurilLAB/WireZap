# Preparing a WireZap preview

WireZap’s reproducible package checks cover the Rust-enabled Linux preview. On pushes to `main`, CI signs the package only after the application benchmark passes and its archive digest matches the reproducible build (step 6). [Release status](docs/roadmap-status.md)

1. Record the source commit and review changes to the pinned add-on manifest, the dependency checksums in `gradle/verification-metadata.xml` and bundled license notices. [Default add-ons](docs/default-addons.md) · [Bundled source and licenses](zap/src/main/dist/third-party-addons/README.md)
2. Build and check the same checkout with the wrapper from the repository root.

   ```sh
   (cd rust && rustup toolchain install && cargo build --locked)
   SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" ./gradlew assemble check :zap:verifyLinuxPackage -PbundleRust=true
   python3 .github/scripts/verify-linux-install.py zap/build/distributions/*_Linux.tar.gz
   ```

3. Generate the Linux file inventory from the verified archive. In Bash on Linux, run the following from the repository root with Python 3.12. Use the single archive produced by this build.

   ```sh
   archives=(zap/build/distributions/*_Linux.tar.gz)
   [[ ${#archives[@]} -eq 1 && -f "${archives[0]}" ]] || exit 1
   archive=${archives[0]}
   python3 -m tools.wirezap.package_inventory "$archive" > wirezap-linux.cdx.json
   digest=$(sha256sum "$archive")
   python3 tests/check_wirezap_package_inventory.py "$archive" wirezap-linux.cdx.json "${digest%% *}"
   ```

   The CycloneDX 1.6 document identifies the compressed archive by SHA-256 and lists each regular file with its archive path and checksum. The checker hashes the same archive bytes it reads for the file list, so an archive with the same files but different bytes fails. This covers the core JAR, runtime libraries, packaged add-ons, scripts, configuration and other shipped files. Files nested inside JARs or add-ons have separate dependency records where their authors supply them. The packaged desktop’s `-sbomzip <path>` option collects those available SBOMs. [CycloneDX 1.6 format](https://cyclonedx.org/docs/1.6/json/)

   To see which packaged components supply dependency metadata, run the separate embedded BOM check on the same archive.

   ```sh
   coverage_status=0
   python3 -m tools.wirezap.package_inventory --embedded-sboms "$archive" > wirezap-embedded-sboms.json || coverage_status=$?
   case "$coverage_status" in 0|3) ;; *) exit "$coverage_status" ;; esac
   python3 tests/check_wirezap_embedded_sboms.py "$archive" wirezap-embedded-sboms.json "${digest%% *}"
   ```

   Each core JAR and bundled add-on gets one row. `present` means a readable root `bom.json` passed structural checks. The row includes its SHA-256, the number of declared components and the number of dependency records. An omitted dependency list appears as `null`. `missing` means the archive has no root `bom.json`. `invalid` identifies unsupported, malformed or oversized input. The command exits 0 for complete document coverage, 3 for a report with gaps and 1 on archive failure. CI independently reopens the archive, checks the digests and hashes the bytes it read against the archive digest. It requires a readable core BOM and reports every add-on without one. Full transitive dependency coverage still needs independent evidence.

4. Check that a home and a session from the last stock ZAP release survive the upgrade and a rollback. Java CI's `upgrade-rollback` job does this for every push; to run it by hand, unpack ZAP 2.17.1 (check its SHA-256 against the one ZAP publishes) and the archive this build produced, then run the check in a network namespace with loopback only:

   ```sh
   unshare --user --map-root-user --net -- python3 tests/with_loopback_only.py --inside "$(readlink /proc/self/ns/net)" \
       python3 tests/check_wirezap_upgrade.py --stock ZAP_2.17.1 --wirezap <unpacked-wirezap> --work <empty-dir>
   ```

   Stock ZAP starts on a fresh home, records history through its proxy, creates a context with a user, changes an option and saves a session. WireZap then starts on that home, keeps the option, opens the session with the same history, sites, alerts, context and user, runs an Adaptive Spider scan (read-only by default) and saves a session of its own; its add-ons are the versions it ships. ZAP loads the newest version of an add-on it finds, in the home or the installation, so a home holding newer add-ons than WireZap pins would use those; on 11 December 2026 all 53 pins were the newest releases, so no such home could be built to test. Stock ZAP then starts on the home WireZap used, keeps the option and opens both sessions, each in a fresh start. The check prints one JSON report and exits 1 if anything differs.

5. Check that the build is reproducible: two builds of the same commit must give the same core JAR and Linux archive, byte for byte. Java CI's `reproducible-build` job builds twice for every push, in two checkouts, the second with another time zone, locale and umask and group-writable files, and compares them. To check a published archive yourself, build the commit with the same `SOURCE_DATE_EPOCH` (the commit time) and the build cache off, and compare:

   ```sh
   SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" ./gradlew --no-build-cache :zap:jarWithBom :zap:distLinux -PbundleRust=true
   python3 tests/check_wirezap_reproducible_build.py <this checkout> <the other checkout>
   ```

   `SOURCE_DATE_EPOCH` sets the `Create-Date` in the JAR manifest; without it a build on another day differs there. The core JAR's `bom.json` is written in the CycloneDX reproducible mode: no build timestamp, the property `cdx:reproducible=enabled`, and a serial number derived from the BOM's own contents (a name-based UUID of `org.zaproxy:zap:<version>` and the SHA-256 of the BOM), so the same contents always get the same serial number and any change gets a new one. The checker works the serial number out again on its own, and names every member that differs when two archives do. Temurin 17.0.21.1+2 and Ubuntu's OpenJDK 17.0.21.1 give the same class files; another release of `javac` may not.

6. Check the signed provenance. For each push to `main`, Java CI's `provenance` job signs, with GitHub artifact attestations (Sigstore, keyless: the signing certificate names the workflow, the repository and the commit), the SHA-256 of the reproducible build's Linux archive and core JAR, and attaches the Linux file inventory to the archive as a signed CycloneDX SBOM (the inventory's serial number is a name-based UUID of the archive's SHA-256, so the same archive always gets the same one). The job that signs only downloads the digests and the inventory that the `reproducible-build` job recorded after its two builds matched; it checks out nothing and builds nothing. Build the commit as in step 5 and check the archive against the attestation, which needs only the GitHub CLI:

   ```sh
   gh attestation verify zap/build/distributions/ZAP_*_Linux.tar.gz --repo YurilLAB/WireZap \
       --signer-workflow YurilLAB/WireZap/.github/workflows/ci.yml --source-ref refs/heads/main
   gh attestation verify zap/build/distributions/ZAP_*_Linux.tar.gz --repo YurilLAB/WireZap \
       --predicate-type https://cyclonedx.org/bom
   ```

   A pass means you built, from that commit, the bytes CI signed. On 13 December 2026 a rebuild of `cb78165` on another machine, in Docker with Temurin 17.0.21.1+2 or with Ubuntu's OpenJDK 17.0.21.1 (the two give the same bytes), matched CI's archive and core JAR byte for byte, and both commands above passed. The first rebuilds differed in one file, the core JAR: the CycloneDX plugin wrote the checkout's `git remote` URL into its `bom.json`. The build now always records `https://github.com/YurilLAB/WireZap` there, and the `reproducible-build` job's second build uses a fork's SSH remote, so a build that depends on where it was cloned from fails that job. Commits before the fix give CI's bytes only from a checkout whose `origin` is `https://github.com/YurilLAB/WireZap`. Without a rebuild, `gh api repos/YurilLAB/WireZap/attestations/sha256:<digest>` lists the commits CI built a digest from (one archive is signed again for each commit that changes no shipped file).

   The attestations are public: they go to the Sigstore transparency log, which keeps them. They hold what the public repository and its Actions runs already show: the repository, workflow, branch, commit and run, the owner account's URL and IDs, the runner type, and each shipped file's name and SHA-256. The signing certificate names the same workflow, commit and owner; neither holds a secret or an email address.
7. Check the Java CI results for that commit. Download `wirezap-linux-inventory` and `wirezap-embedded-sboms` from the run’s **Artifacts** section. The Linux job checks installed add-ons, exported HTTP evidence and both packaged spiders. Record the archive filename, SHA-256 and workflow run alongside the preview. [Java CI](.github/workflows/ci.yml)
8. For Windows, run [Windows packaging](.github/workflows/windows-installer.yml) on the release revision with
   `require_installers` enabled. Confirm both `Verify installers` jobs passed. This requires the
   `INSTALL4J_LICENSE` repository secret. An `assembled-folders` result covers only the staged files.
9. Before publishing, confirm the WireZap destination, whether the attestations above (what they hold: step 6) are the signing you want for published files, and supported platforms. The inherited upstream publishing workflows are repository-guarded.

For other package formats and their platform requirements, see [Building WireZap](BUILDING.md).
