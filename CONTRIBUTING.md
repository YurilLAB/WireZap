# Contributing to WireZap

Check the [roadmap status](docs/roadmap-status.md) before starting a feature. New code and components are written in Rust; fixes to existing Java and Python code stay in that language. [New code in Rust](docs/rust.md) Record the user-facing problem, the behavior you expect and a way to check the result. For a change to the bundled add-ons, include the component version, source, license and compatibility evidence. [Add-on guide](docs/default-addons.md)

## Report an issue

Use the [WireZap repository](https://github.com/YurilLAB/WireZap) for bugs and feature requests about this fork. Include the commit or package version, OS, Java version and a minimal example. Remove private hosts, credentials and assessment data from logs and screenshots. For a vulnerability, follow the [security reporting instructions](SECURITY.md).

## Submit a change

Start from the current `main` branch and open a pull request against WireZap. Explain what changed, how you tested it and which platforms you exercised. Include regression coverage for a bug when the existing suite would miss it. A new component is a Rust crate in the `rust/` workspace that passes `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and `cargo deny check`. Java formatting is checked by Spotless. A change to a dependency or a plugin also updates `gradle/verification-metadata.xml`, which Gradle checks every artifact against. Use the repository’s Gradle wrapper to run checks. [Build and test guide](BUILDING.md) · [Dependency checksums](BUILDING.md#dependency-checksums)

Java files WireZap wrote carry the WireZap Development Team notice ([template](gradle/spotless/license-wirezap.java)) and are listed in [`gradle/spotless/wirezap-files.txt`](gradle/spotless/wirezap-files.txt); Spotless checks each file against its notice. Files that came from ZAP keep the ZAP Development Team notice, as the Apache License requires, even when WireZap changes them.

Sign off commits with `git commit -s` under the [Developer Certificate of Origin](https://developercertificate.org/). Review the repository’s [contributor licensing agreement](CLA.md) and preserve applicable source and third-party notices.
