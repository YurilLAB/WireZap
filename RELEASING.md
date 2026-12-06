# Preparing a WireZap preview

WireZap’s reproducible package checks cover the Linux preview. Signing, publication and wider platform verification are tracked separately. [Release status](docs/roadmap-status.md)

1. Record the source commit and review changes to the pinned add-on manifest and bundled license notices. [Default add-ons](docs/default-addons.md) · [Bundled source and licenses](zap/src/main/dist/third-party-addons/README.md)
2. Build and check the same checkout with the wrapper from the repository root.

   ```sh
   ./gradlew assemble check :zap:verifyLinuxPackage
   python3 .github/scripts/verify-linux-install.py zap/build/distributions/*_Linux.tar.gz
   ```

3. Check the Java CI results for that commit. The Linux job checks installed add-ons, exported HTTP evidence and both packaged spiders. Record the archive filename, SHA-256 and workflow run alongside the preview. [Java CI](.github/workflows/ci.yml)
4. Before publishing, confirm the WireZap destination, signing arrangements and supported platforms. The inherited upstream publishing workflows are repository-guarded.

For other package formats and their platform requirements, see [Building WireZap](BUILDING.md).
