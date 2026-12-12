# Contributing to WireZap

Check the [roadmap status](docs/roadmap-status.md) before starting a feature. Record the user-facing problem, the behavior you expect and a way to check the result. For a change to the bundled add-ons, include the component version, source, license and compatibility evidence. [Add-on guide](docs/default-addons.md)

## Report an issue

Use the [WireZap repository](https://github.com/YurilLAB/WireZap) for bugs and feature requests about this fork. Include the commit or package version, OS, Java version and a minimal example. Remove private hosts, credentials and assessment data from logs and screenshots. For a vulnerability, follow the [security reporting instructions](SECURITY.md).

## Submit a change

Start from the current `main` branch and open a pull request against WireZap. Explain what changed, how you tested it and which platforms you exercised. Include regression coverage for a bug when the existing suite would miss it. Java formatting is checked by Spotless. A change to a dependency or a plugin also updates `gradle/verification-metadata.xml`, which Gradle checks every artifact against. Use the repository’s Gradle wrapper to run checks. [Build and test guide](BUILDING.md) · [Dependency checksums](BUILDING.md#dependency-checksums)

Sign off commits with `git commit -s` under the [Developer Certificate of Origin](https://developercertificate.org/). Review the repository’s [contributor licensing agreement](CLA.md) and preserve applicable source and third-party notices.
