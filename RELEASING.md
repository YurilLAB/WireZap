# Preparing a WireZap preview

WireZap’s reproducible package checks cover the Linux preview. Signing, publication and wider platform verification are tracked separately. [Release status](docs/roadmap-status.md)

1. Record the source commit and review changes to the pinned add-on manifest and bundled license notices. [Default add-ons](docs/default-addons.md) · [Bundled source and licenses](zap/src/main/dist/third-party-addons/README.md)
2. Build and check the same checkout with the wrapper from the repository root.

   ```sh
   ./gradlew assemble check :zap:verifyLinuxPackage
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

   The CycloneDX 1.6 document identifies the compressed archive by SHA-256 and lists each regular file with its archive path and checksum. This covers the core JAR, runtime libraries, packaged add-ons, scripts, configuration and other shipped files. Files nested inside JARs or add-ons have separate dependency records where their authors supply them. The packaged desktop’s `-sbomzip <path>` option collects those available SBOMs. [CycloneDX 1.6 format](https://cyclonedx.org/docs/1.6/json/)

4. Check the Java CI results for that commit. Download `wirezap-linux-inventory` from the run’s **Artifacts** section. The Linux job checks installed add-ons, exported HTTP evidence and both packaged spiders. Record the archive filename, SHA-256 and workflow run alongside the preview. [Java CI](.github/workflows/ci.yml)
5. Before publishing, confirm the WireZap destination, signing arrangements and supported platforms. The inherited upstream publishing workflows are repository-guarded.

For other package formats and their platform requirements, see [Building WireZap](BUILDING.md).
