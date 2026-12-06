# WireZap security reports

Identify the WireZap commit or package you tested, the affected component and the impact. Keep credentials, private captures and vulnerability details out of public issues.

Check the [WireZap Security page](https://github.com/YurilLAB/WireZap/security) for a private reporting option. If none is shown, ask YurilLAB for a private contact channel using only a brief, non-sensitive request. Include detailed evidence once a private channel is available.

The [status tracker](docs/roadmap-status.md) records which fork builds and checks have been exercised. Upstream version support announcements apply to the upstream project.

## CI and release controls

WireZap runs build and test jobs with read-only repository access. CodeQL grants its analysis job the additional permission to upload security results. Checkout steps disable credential persistence. The active workflows pin external actions to full commit SHAs, and Dependabot checks for GitHub Actions updates weekly. When reviewing an update, match the new SHA to a release from the action’s own repository. [GitHub Actions security guidance](https://docs.github.com/en/actions/reference/security/secure-use) · [OpenSSF pinned-dependency guidance](https://github.com/ossf/scorecard/blob/main/docs/checks.md#pinned-dependencies)

The Gradle wrapper configuration pins the distribution checksum. The Java CodeQL job also validates the wrapper JAR before building repository code. Linux package checks verify the pinned add-ons and run the packaged spiders against a loopback fixture. Upstream publishing jobs are guarded by repository identity. [Wrapper configuration](gradle/wrapper/gradle-wrapper.properties) · [Build checks](.github/workflows/ci.yml) · [Preview release guide](RELEASING.md)
