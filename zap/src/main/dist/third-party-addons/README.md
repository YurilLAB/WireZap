# Bundled add-on notices and source

This fork distributes the pinned upstream add-on archives without changing their
contents. The source manifest, `zap/src/main/main-add-ons.yml`, records each
artifact URL and SHA-256 digest. These notices supplement the licenses and
copyright notices inside the add-ons; they do not replace them.

The version information below describes the full pinned default bundle. Minimal
builds omit optional add-ons. Explicit local add-on builds and the weekly source
build channel can contain other versions and need matching component notices.

## Additions to the default bundle

The following licenses apply to the add-on projects' own code. Dependencies and
embedded applications retain their separate licenses.

| Add-on | Pinned version | Project license and source |
| --- | --- | --- |
| Access Control Testing (`accessControl`) | 13 | [Apache-2.0 / release source](https://github.com/zaproxy/zap-extensions/tree/accessControl-v13/addOns/accessControl) |
| Active Scan Rules (beta) (`ascanrulesBeta`) | 68 | [Apache-2.0 / release source](https://github.com/zaproxy/zap-extensions/tree/ascanrulesBeta-v68/addOns/ascanrulesBeta) |
| Custom Payloads (`custompayloads`) | 0.16.0 | [Apache-2.0 / release source](https://github.com/zaproxy/zap-extensions/tree/custompayloads-v0.16.0/addOns/custompayloads) |
| HTTPS Info (`httpsInfo`) | 17 | [Apache-2.0 / release source](https://github.com/zaproxy/zap-extensions/tree/httpsInfo-v17/addOns/httpsInfo) |
| Params (`params`) | 0.1.0 | [Apache-2.0 / release source](https://github.com/zaproxy/zap-extensions/tree/params-v0.1.0/addOns/params) |
| Passive Scan Rules (beta) (`pscanrulesBeta`) | 50 | [Apache-2.0 / release source](https://github.com/zaproxy/zap-extensions/tree/pscanrulesBeta-v50/addOns/pscanrulesBeta) |
| OWASP PTK ZAP integration (`ptk`) | 0.11.0 | [Apache-2.0 wrapper / release source](https://github.com/zaproxy-addons/ptk/tree/48751e73af1adaf3ad852d9b4a61cc6947260ba5); embedded browser runtime: **AGPL-3.0-only**, as described below |

The six `zap-extensions` release tags above each contain the project's
[Apache-2.0 LICENSE](https://github.com/zaproxy/zap-extensions/blob/accessControl-v13/LICENSE).
The distribution also includes the Apache License in
`license/ApacheLicense-2.0.txt`.

## OWASP Penetration Testing Kit

OWASP Penetration Testing Kit (PTK), by Denis Podgurskii and its contributors,
contains two separately licensed components:

- The ZAP integration wrapper is published under
  [Apache-2.0](https://github.com/zaproxy-addons/ptk/blob/48751e73af1adaf3ad852d9b4a61cc6947260ba5/LICENSE).
- The embedded OWASP PTK browser extension is published under
  **GNU Affero General Public License, version 3 only (AGPL-3.0-only)**.
  Its upstream [package metadata](https://github.com/DenisPodgurskii/pentestkit/blob/60a78367f397db3109208318d3e861c3833f1151/package.json)
  declares that license, and its full license text is included here as
  [PTK-AGPL-3.0.txt](PTK-AGPL-3.0.txt).

The wrapper's Apache license does not describe the entire embedded PTK browser
runtime. Do not describe the complete PTK add-on as Apache-only.

### Artifact and matching source

The included artifact is
[`ptk-beta-0.11.0.zap`](https://github.com/zaproxy-addons/ptk/releases/download/v0.11.0/ptk-beta-0.11.0.zap),
with SHA-256
`24dc508dcf9e5fa2a5ba4524560ed60594a9aadeb6127d2f1b9a8e713eec3c95`.
Both its unpacked Chromium runtime and its signed Firefox XPI identify the
browser extension as **9.9.10**.

The exact ZAP integration and vendored runtime source is available at the
immutable release commit
[`48751e73af1adaf3ad852d9b4a61cc6947260ba5`](https://github.com/zaproxy-addons/ptk/tree/48751e73af1adaf3ad852d9b4a61cc6947260ba5)
(tag `v0.11.0`):

- [Complete source archive, including the Gradle build](https://github.com/zaproxy-addons/ptk/archive/48751e73af1adaf3ad852d9b4a61cc6947260ba5.zip)
- [Readable browser runtime source](https://github.com/zaproxy-addons/ptk/tree/48751e73af1adaf3ad852d9b4a61cc6947260ba5/src/main/zapHomeFiles/selenium/extensions/ptk-latest)
- [Firefox XPI, including its readable JavaScript and platform manifest](https://github.com/zaproxy-addons/ptk/blob/48751e73af1adaf3ad852d9b4a61cc6947260ba5/src/main/zapHomeFiles/selenium/extensions/ptk-latest.xpi)

The vendored source files are also carried unchanged inside the distributed
`.zap` archive, under `selenium/extensions/ptk-latest/`. The Firefox XPI
contains the same runtime files, with a Firefox-specific `manifest.json` and
signature metadata.

The browser project's
[upstream 9.9.9 source and packaging scripts](https://github.com/DenisPodgurskii/pentestkit/tree/60a78367f397db3109208318d3e861c3833f1151)
provide the earlier source baseline and build tooling. The exact bundled
9.9.10 code is the vendored release source linked above: its manifest,
`zapBridge.js`, and `zapTransport.js` differ from that 9.9.9 baseline.
The included AGPL text is copied from the baseline's
[`LICENSE.txt`](https://github.com/DenisPodgurskii/pentestkit/blob/60a78367f397db3109208318d3e861c3833f1151/LICENSE.txt).

### Embedded third-party notices

PTK also includes separately licensed libraries and assets. Their original
notices remain inside both the unpacked runtime and the Firefox XPI. These
include MIT notices for js-yaml, jsPDF, jsPDF-AutoTable and lodash; Apache-2.0
for Swagger UI; the SIL Open Font License for Lato; and the Font Awesome
notice covering its CC-BY-4.0 icons, OFL fonts and MIT code.

Keep these embedded notices, this file and the accompanying AGPL text with
redistributed copies. Preserve the source links alongside binary downloads.
Changes to the bundled component versions or code require a new review of
their matching source and notices.
