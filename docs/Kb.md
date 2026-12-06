# WireZap scanner knowledgebase

This file documents the places the `Kb` (Knowledgebase) is used by the inherited proxy core and upstream zap-extensions add-ons. (`org.parosproxy.paros.core.scanner.Kb`)

Use of `Kb` is currently exposed through `AbstractPlugin` and `HostProcess` `getKb()` methods.

## URI Level

- `org.zaproxy.zap.extension.ascanrules.SqlInjectionScanRule` tracks
    - `sql/<rdbms_name>`
