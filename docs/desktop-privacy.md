# Desktop privacy during report review

WireZap starts with usage telemetry turned off when it creates a profile from the bundled settings. You can review a report locally with this setting. News and add-on update checks have separate controls.

## Table of contents

- [Protect local profile data](#protect-local-profile-data)
- [Read request labels in the Sites tree](#read-request-labels-in-the-sites-tree)
- [Choose a profile preference](#choose-a-profile-preference)
- [Choose a launch option](#choose-a-launch-option)
- [Use a dedicated local review profile](#use-a-dedicated-local-review-profile)
- [What the desktop tests measured](#what-the-desktop-tests-measured)

## Protect local profile data

A profile can contain credentials, session traffic and logs. Place it under a parent directory you control. On POSIX filesystems WireZap creates a new profile directory with owner-only access (mode 0700). At startup it removes group and other permissions from an existing default directory owned by the current account. This restricts access through the directory while preserving its contents and the owner's permissions.

An existing directory selected with `-dir` keeps its access settings. WireZap reports group or other permission bits so the operator can select a private directory. A default profile linked to a directory with those bits requires the operator to secure the target or choose a different profile. On filesystems without POSIX modes, the new directory inherits the parent's access controls. Check inherited ACLs on filesystems that enforce them alongside POSIX modes.

## Read request labels in the Sites tree

WireZap uses JSON field names and XML element names to label structured requests in the Sites tree. It examines up to 16 KiB of decoded body data and 32 nesting levels. Malformed or over-nested declared JSON and XML receive the labels `{...}` and `<...>`. The same labels cover recognizable malformed JSON and XML without a Content-Type. A structured or headerless body over the byte limit receives `...`. The same marker applies if the decoded size is still unknown, so building a label does not trigger decompression. History retains the captured request body, which may contain sensitive values.

## Choose a profile preference

Open **Tools → Options → Call Home**. Select **Telemetry Enabled** to share usage statistics with upstream ZAP, or clear it to turn telemetry off. Choose **OK** to save your choice in this profile. The panel also displays the last telemetry data sent. Upstream describes the data as add-on usage and internal statistics. [ZAP Call Home guide](https://www.zaproxy.org/docs/desktop/addons/call-home/)

A reused or imported profile keeps its settings. An older profile can lack the telemetry preference entirely. In that case the bundled Call Home 0.23.0 add-on defaults to enabled. For the first launch with an older profile, use `-silent` if you want to check the preference before any automatic calls home.

## Choose a launch option

| Goal | Linux launch command | Effect |
| --- | --- | --- |
| Turn off usage telemetry | `./zap.sh -notel` | The add-on turns off the profile preference. WireZap saves that change on normal exit. Update and news checks can still run. |
| Suppress automatic calls home for one launch | `./zap.sh -silent` | Silent mode preserves the profile preference. Upstream notes that actions you explicitly initiate can still contact a service. |

These flags can also be passed to the Windows launcher, `zap.bat`. For review that requires network isolation, use an operating-system or network-level outbound restriction. The application flags govern specific application behavior. [ZAP guidance on silent mode](https://www.zaproxy.org/blog/2025-10-21-zap-was-not-so-silent/)

## Use a dedicated local review profile

The bundled OAST add-on starts an incoming callback listener on all local addresses by default, including in silent mode. For a Linux profile dedicated to reading reports, the following command restricts both the main proxy and the callback listener to the local machine. Run it from the extracted application directory. The separate profile keeps these choices apart from your testing profile. [Upstream callback options](https://www.zaproxy.org/docs/desktop/addons/oast-support/services/callbacks/options/)

```sh
./zap.sh -dir "$HOME/wirezap-report-review" -silent -host 127.0.0.1 -config oast.callback.localaddr=127.0.0.1
```

## What the desktop tests measured

On Linux, separate launches ran with only the loopback interface available. A resolver probe recorded requested hostnames while a tester opened, redacted, copied, saved and recovered a synthetic report using the desktop. The previous default requested the telemetry, news and update hostnames. A fresh profile using the new template requested the news and update hostnames. The recipient copy contained exactly the reviewed text in both runs.

The tester also enabled telemetry in the desktop options panel and restarted the application. The next launch attempted the telemetry lookup. Separate copies of this opted-in profile went through the report workflow and normal shutdown with each launch flag. With `-notel`, the resolver observed a news lookup and the saved telemetry preference became false. With `-silent`, the resolver observed none of the three calls home and the saved preference remained true.

The Linux socket table confirmed a wildcard callback listener in a silent-mode control. With the dedicated profile settings, it showed the callback listener bound to loopback. The reviewed output was byte-identical. These tests cover startup and the local report workflow. Network behavior of other workflows, browsers and external applications is outside their scope. [Report review guide](assessment-evidence.md#review-a-report-and-redact-text)
