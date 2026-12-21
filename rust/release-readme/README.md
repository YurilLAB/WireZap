# WireZap release README

[Update WireZap downloads](../../.github/workflows/wirezap-downloads.yml) verifies the latest release before calling this tool. The command reads the repository README on standard input and writes the complete updated Markdown to standard output. It uses only the standard library and needs no network access or GitHub credentials.

From `rust/`, run the tests or preview with verified values from the same release.

```sh
cargo test --locked -p wirezap-release-readme
cargo run --locked -q -p wirezap-release-readme -- \
  "$TAG" "$COMMIT" "$MSI_SHA256" "$DEB_SHA256" "$ARCHIVE_SHA256" < ../README.md
```

Use a tag such as `wirezap-v1.0.0`, its full commit ID and three 64-digit SHA-256 values. The workflow checks the GitHub release data and attestation. This tool checks the argument formats and the presence, uniqueness and order of the two pairs of HTML comments.

Edit [downloads.md.in](downloads.md.in) and [instructions.md.in](instructions.md.in) to change the sections inside the comments. The templates use Rust format strings, so double any literal braces. Changes outside the comments are preserved. See the [release guide](../../RELEASING.md) for a read-only preview on GitHub.
