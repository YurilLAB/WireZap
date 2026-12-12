# Changelog
All notable changes to the docker containers will be documented in this file.

### 2026-12-12

- Reports are readable by their owner only (0600) again, whatever the umask: they hold the findings. Set `ZAP_REPORT_MODE` to `0640` or `0644` (`docker run -e ZAP_REPORT_MODE=0644 ...`) to let the group or others read them, for example a host user other than the container's; any other value is refused when the scan starts (`WZ-USAGE`). They are still written privately and moved into place once complete. Automation Framework plans and generated rule configurations stay readable by their owner only.
- The default baseline (its Automation Framework plan) warns `WZ-TIME-LIMIT` and ends with `ASSESSMENT: INCOMPLETE - the Spider stopped at its time limit.` when the plan's Traditional Spider job ran for its whole `-m`, as the legacy baseline did. The exit status is unchanged.
- Scans run as root (`docker run --user root`) start again. The check of the profile in which a daemon can keep its API key looked under `HOME`, which the images set to `/home/zap/` for every user, and refused that profile because another account owns it; Java keeps root's profile under `/root`. The check now uses the account's own home directory, as Java does, and root may use a profile the image created for another account. A profile that others can write to is still refused.
- A `-c` or `-u` rule line with a level (`IGNORE`, `INFO`, `WARN`, `FAIL`) must name one rule by its number. A list (`10010,10011`) or a name matched no rule: the legacy scans ignored the line without a word, and the default baseline ended with `WZ-INTERNAL` and a traceback. Such a line now exits with code 3 (`WZ-CONFIG`) and its line number before a daemon starts. `OUTOFSCOPE` lines still take a list or `*`.
- A `-z` value with a quote that is not closed, and a target without a host (`http:///x`), exit with code 3 (`WZ-USAGE`) before a daemon starts. Both used to end with `WZ-INTERNAL` and a traceback.
- `-D` waits the whole delay for values of a day or more. The legacy scans counted only the seconds within the current day, so a delay of 86400 seconds or more never ended and the job ran into its lifetime.

### 2026-12-09

- Scans that crawl with a browser (`-j` and `--ajax-spider`) answer the browser's own read of a page it loaded less than a second before, such as PTK's extension reading the page's source, with the response the browser received, unless the site forbade storing it. Each of those reads used to reach the site a second time. On the museum test site this cuts the Client Spider's page requests by a third, with the same pages reached (40 paired one-minute runs and 6 three-minute pairs) and the same findings. Pass `-z "-config wirezap.crawl.reuse.browserReads=false"` to send the reads to the site. [The browser's read of a page it has just loaded](../docs/browser-evidence-plan.md#the-browsers-read-of-a-page-it-has-just-loaded)
- The full and API scans check PTK's browser analysis whenever their scan policy runs PTK's active scan rule. Before ZAP starts in the scan's container, they check that PTK's browser is installed, keep a browser that `-z` names with `ptk.activescan.browserId`, and otherwise pick Firefox, or Chrome where Firefox is missing. After the active scan, they warn when PTK analysed no page or only some: no Client Spider run (the full scan suggests `-j`), a browser that did not start, a skipped rule, failed browser tasks or a time limit. Before, PTK's rule ended silently in each case and the scan looked complete. [Warnings](../docs/error-codes.md#warnings-with-category-codes)
- The baseline and full scans warn when the Traditional Spider signed in through a form partway through its crawl. The Spider fetches each page once, so pages that had asked for a sign-in before then stay unfetched while signed in, and their signed-in content goes unscanned. The warning gives their number and recommends a context file with a user (`-n` and `-U`). A Spider that crawls as a user is not checked. The exit status is unchanged. The baseline's Automation Framework plan runs the same check as a warning-level test on the Spider job: `Spider revisited the pages it found before signing in`. [Signing in during a Traditional Spider crawl](../docs/browser-evidence-plan.md#signing-in-during-a-traditional-spider-crawl)

### 2026-12-08

- Console summaries leave out alert URLs that leave the target once a server drops `;parameters` from each path segment. Under `/app`, this covers `/app/..;/admin` and its encoded forms such as `..%3B`, `%2e%2e;` and `..%253b`. Servlet containers such as Tomcat and Jetty resolve these paths outside the target.
- `-m`, `-P`, `-D` and `-T` take a whole number from 0. `-P` goes up to 65535. `-m` and `-T` go up to 71582 minutes and `-D` up to 4294942 seconds, the longest job lifetime. Other values exit with code 3 (`WZ-USAGE`) before a daemon starts. Before, a negative `-T` failed at once as `WZ-START`, a negative `-m` with the Client Spider as `WZ-CRASH`, and a port above 65535 as `WZ-START` after a ten-minute wait.
- Local `-c` rule files are read as UTF-8 on every platform, like `-u` files, and a byte order mark at the start is ignored. Before, the mark became part of the first rule ID, so that rule kept its default level, and Windows read local files in its code page.
- In a `-p` progress file, an in-progress issue may leave out `link` and may give its rule ID as a whole number. Before, an issue without a link made the scan fail while printing its results, and a numeric ID never matched. Other ID or link values exit with code 3 (`WZ-CONFIG`) before a daemon starts. A byte order mark is ignored.

### 2026-12-07

- The three packaged scans require HTTPS with a trusted certificate for remote UTF-8 `-u` rule files, including files on internal hosts. Migrate HTTP-only sources to HTTPS or supply a trusted local copy with `-c`. Downloads have a 1 MiB limit and a 30-second total deadline. Supply the final URL directly. The downloader rejects all redirects. Rule-file errors identify the failing line without logging its contents or the remote URL.
- The legacy wrappers evaluate applicable `OUTOFSCOPE` rules within a per-URL time budget. A timeout keeps findings visible. The Automation Framework checks its supported expression syntax before writing a plan or starting Java. [Rule configuration and exclusions](../docs/assessment-evidence.md#rule-configuration-and-exclusions)
- Packaged report and configuration writers check destination files and directories before publication. The baseline Automation Framework renders reports in private staging. Mount a writable output directory and choose regular filenames. [Report and plan destinations](../docs/assessment-evidence.md#report-and-plan-destinations)
- Packaged API, baseline and full scans authenticate their daemon with a fresh key. Local daemons listen on loopback. Standalone containers publish the selected port on host loopback and permit API access from the Docker bridge gateway. Hooks receive the authenticated client. ZAP can save the key in its profile, so these launches use a private file creation mask and restrict an existing config.xml to its owner. Packaged daemons use error-level Java logging because upstream startup and authentication diagnostics can include credentials.
- The baseline, API and full scan CLIs limit each owned ZAP job to one hour by default. Baseline applies the budget to both the legacy and Automation Framework paths. Help and plan-only generation do not start a scan job. Set `ZAP_JOB_TIMEOUT_SECONDS` on the CLI to a whole number from 1 through 4294942 to change it. Zero and invalid values exit with code 3 before a daemon starts. For baseline the clock starts after parsing options and before normal preflight. For API and full scans it starts immediately before daemon launch. The budget covers any sibling image pull, startup, applicable scan and report stages, and shutdown. The existing `-T` option still governs startup and passive processing. `-T 0` leaves the job lifetime in effect.
- On expiry or cancellation the CLI exits with code 3 and cleans up its process group or sibling container. A Linux supervisor enforces the daemon’s remaining lifetime independently of the CLI. It kills remaining processes in the daemon’s process group on expiry, cancellation or launcher exit. Local process cleanup can take up to ten additional seconds. Docker cleanup allows up to twenty seconds and reports failure when removal cannot be confirmed. A host that loses its Docker connection can be left with an exited container. A standalone host without an available POSIX signal runs the CLI in a dedicated Python worker so a blocked control request can still be interrupted.

- Legacy baseline and full scans preserve the requested start URL when a context is supplied, including authenticated Traditional Spider runs. A failed or ambiguous context import stops the scan.
- The native AJAX wrapper checks that the add-on accepted its duration and reported its terminal state. An invalid reply or expired explicit deadline fails the packaged run. The passive baseline uses one status call per poll.
- Baseline, full and API console summaries keep the same target URL filter on every alert page and when counting session URLs. Console grading compares path segments as bytes so valid percent-encoded paths retain their findings. If the wrapper cannot establish whether an actionable alert belongs to the selected target, it reports an incomplete run (exit 3). The legacy HTML, JSON, Markdown and XML exporters read the session as a whole.
- Executed Automation Framework baselines use a private plan and summary per invocation. A failed process or a missing or invalid current summary yields exit code 3.
- A packaged legacy scan with a positive passive-processing deadline exits with code 3 if its queue fails to drain in time. The summary is generated after a confirmed empty queue.
- Standalone wrappers pin the upstream weekly image index and expose only the selected context file to Docker, using a read-only bind. [Image and context details](../BUILDING.md#standalone-docker-wrapper-image)

### 2026-12-06

- The Webswing launcher reads ZAP arguments from its environment. Previously it printed the arguments and saved them in `webswing.config`. If you reused a configuration volume, stop the container and check the `args` value under `/zap → swingConfig → launcherConfig`. If the old launcher wrote a credential there, replace that value with `"${WEBSWING_LAUNCH_ARGS}"`, set the intended options through `ZAP_WEBSWING_OPTS`, and restart. Keep intentional custom arguments as configured. Rotate credentials that appeared in earlier container logs or configuration backups and restrict or remove the affected copies according to your retention requirements.

#### Webswing desktop access

The standalone launcher now listens on container loopback and requires a login at `/zap/`. Its startup message gives the location of a private, temporary user file inside the container. Read it as the container user to get the generated password for `operator`. Restarting creates a new password and signing key. Use a browser in the same network namespace for this mode. On a Linux host using Docker host networking, the local URL is `http://127.0.0.1:8080/zap/`.

For Docker bridge publishing, mount a user file that the image user (UID 1000) can read. A Webswing user entry takes the form `user.operator=<password-or-Webswing-hash>`. Keep the user file private and mount it read-only. The following Docker options publish the desktop on host loopback using that file:

```sh
-p 127.0.0.1:8080:8080 \
-e ZAP_WEBSWING_BIND_ADDRESS=0.0.0.0 \
-e ZAP_WEBSWING_USERS_FILE=/run/secrets/webswing-users \
--mount type=bind,source="$PWD/webswing-users.properties",target=/run/secrets/webswing-users,readonly
```

Bridge mode requires the packaged desktop authentication, origin settings, and standalone signing configuration. Use a trusted TLS endpoint for access across networks. `ZAP_WEBSWING_OPTS` continues to configure the ZAP proxy separately.

If configuration files persist across image upgrades, migrate the `/zap` security section and root origin list to the packaged values. Replace the former fixed `webswing.connection.secret` with `webswing.connection.secret.random=true` in `webswing.properties` and restart the standalone server. The launcher rejects the old anonymous desktop and the old packaged signing key.

### 2026-10-28
- Updated to use Webswing 26.

### 2026-07-06
- Default to the Client Spider when -j (the modern option) specified.

### 2026-06-23
- Added options to select the modern spider.

### 2026-06-19
- Fetch packaged scan HTTP Sender scripts from [community-scripts](https://github.com/zaproxy/community-scripts/tree/main/httpsender) instead of keeping local copies. NOTE: The names of the script files have changed.

### 2026-05-08
- Fixed bug in baseline scan which could result in a python error when running the packaged scan without a mapped drive.

### 2026-03-10
- Use alert references in "Alert on HTTP Response Code Errors" script to avoid duplicates (Issue 9273).

### 2026-02-26
- Updated weekly image to debian:trixie and JDK 21

### 2026-02-25
- Updated live image to debian:trixie and JDK 21

### 2026-02-09
- Added support for the delay job in the baseline

### 2026-02-04
- Added --plan-only option to the baseline scan.
- Fixed the directory used for the plan.

### 2025-12-11
- Update `Alert_on_HTTP_Response_Code_Errors.js` and `Alert_on_Unexpected_Content_Types.js` to reduce classloading (Issue 9187).

### 2025-11-21
- Updated `Alert_on_HTTP_Response_Code_Errors.js` to work with GraalVM JavaScript engine.

### 2025-11-03
- Set statsId and readonly for scan policies.

### 2025-10-31
- Added config options for recording which packaged scan is being run.

### 2025-03-25
- Update ZAP API scan to support host override for local OpenAPI spec.

### 2025-02-20
- Added jq to all images except bare.

### 2025-01-16
- Stop publishing images under the `softwaresecurityproject` Docker Hub org, superseded by `zaproxy`, which should be used instead.

### 2025-01-10
- Change stable image to use `debian:bookworm-slim` instead of `bullseye-slim`, it will now start using Java 17.
- Change bare image to use `eclipse-temurin:17-jre-alpine` instead of `11-jre-alpine`.

### 2024-12-10
- Updated to use Webswing 24.2.2.

### 2024-09-13
- Update the zap.sh script to use the cgroup memory limit when the IS_CONTAINERIZED environment variable is set to "true".

### 2024-08-30
- Updated the API-Minimal scan policy.

### 2024-08-28
- Change Weekly Docker image to use `debian:bookworm-slim` instead of `bullseye-slim`, it will now start using Java 17.

### 2024-07-16
- Fallback to usage of Graal.js script engine if Nashorn is not available, in the API packaged scan.

### 2024-07-15
- Change Nightly Docker image to use `debian:bookworm-slim` instead of `bullseye-slim`, it will now start using Java 17.

### 2024-06-19
- Alert_on_Unexpected_Content_Types.js > Now handles JSON, YAML, and XML related types more generically (Issue 8522).

### 2024-06-06
- Updated to use Webswing 24.

### 2024-04-30
- Push Docker images to https://hub.docker.com/u/zaproxy

### 2024-03-19
- Alert_on_Unexpected_Content_Types.js > Added Content-Type application/yaml to the list of expected types (Issue 8366).

### 2024-03-05
- ZAP images no longer pushed to the OWASP Docker Hub.

### 2024-01-23
- Allow host_override to be a URL (Issue 8312).

### 2023-12-14
- Updated to use Webswing 23.2.2 (Issue 8244).

### 2023-12-12
- Parsing the config file ignores empty lines that are containing whitespaces only (Issue 8237).

### 2023-12-07
- Give better error on failing to parse the config file.

### 2023-12-06
- Alert_on_Unexpected_Content_Types.js > Added Content-Type text/xml to the list of expected types (Issue 8226).

### 2023-10-30
- Add the ZAP client profile to stable, weekly, and live images.

### 2023-08-23
- Python 3.6 and 3.7 are no longer supported.

### 2023-08-09
- Install the newer Python ZAP API client directly, `python-owasp-zap-v2.4` was renamed to `zaproxy`.

### 2023-08-07
- The default name for ZAP's Root CA certificate and key was changed from `owasp_zap_root_ca` to `zap_root_ca`, in the Webswing script (`zap-webswing.sh`).

### 2023-08-04
- The packaged scans, when executed directly, will now use the image from the GitHub Container Registry.

### 2023-08-02
- Start publishing images under the `softwaresecurityproject` organization on Docker Hub, in addition to the existing images.

### 2023-07-07
- Remove checks for CFU initiator in HTTP Sender scripts, no longer needed.

### 2023-06-08
- Start publishing images to the GitHub Container Registry. Use tags instead of image names for various flavours of the
  images; some examples are:
  - `ghcr.io/zaproxy/zaproxy:20230608-stable` instead of `owasp/zap2docker-stable:s2023-06-08`
  - `ghcr.io/zaproxy/zaproxy:weekly` instead of `owasp/zap2docker-weekly:latest`
  - `ghcr.io/zaproxy/zaproxy:nightly` instead of `owasp/zap2docker-live:latest`

### 2023-05-05
 - Do not install/update add-ons if ZAP '-silent' option specified (Issue 4633).

### 2023-02-03
 - Alert_on_Unexpected_Content_Types.js > Added Content-Type application/hal+json to the list of expected types.

### 2023-01-27
 - Updated to use Webswing 22.2.4 (Issue 7704).

### 2023-01-10
- Rework Docker build files to not leave cached files and to not do unnecessary work.

### 2022-12-16
 - Changed the UID and GID of the `zap` user to 1000 (Issue 7655).

### 2022-12-05
 - Changed all images to use debian:bullseye-slim instead of unstable-slim.

### 2022-11-07
 - Updated packaged scans to use full path to `zap-x.sh`.

### 2022-11-04
  - Fixed `zap-x.sh` to return the exit code from `zap.sh` instead of `rm -f`

### 2022-10-27
 - Updated to use Webswing 22.2

### 2022-10-07
 - Changed stable image to use debian:unstable-slim.
 - Changed bare image to use eclipse-temurin:11-jre-alpine.
 - Removed zap-cli from stable.
 - Updated to use Webswing 22.1.5.
 - Alert_on_Unexpected_Content_Types.js > Added Content-Type application/x-ndjson to the list of expected types.

### 2022-09-28
 - Removed zap-cli from weekly/live.

### 2022-09-27
 - Fixed problem where python-owasp-zap-v2.4 was getting an older version.
 - Use curl for the weekly/live health checks.

### 2022-09-26
 - Changed weekly image to use debian:unstable-slim.

### 2022-09-20
 - Changed live image to use debian:unstable-slim.

### 2022-09-15
 - No longer include depreciated addOns job.

### 2022-08-10
 - The packaged scans will no longer warn if the default hooks file is not found.

### 2022-08-05
 - Alert_on_Unexpected_Content_Types.js > Added Content-Type text/plain to the list of expected types.
 
### 2022-07-30
 - Updated to use Webswing 22.1.3.

### 2022-06-06
 - Updated to use Webswing 22.1.2

### 2022-06-03
 - Add support for absolute file path in all scan options which require a file.

### 2022-04-11
 - Updated to use Webswing 21.2.8

### 2022-03-28
 - Added awscli to all of the docker images except 'bare'.

### 2021-12-27
 - Updated to use Webswing 21.2.5

### 2021-12-16
 - Updated to use Webswing 21.2.4

### 2021-11-03
 - Fixed issue with automation updates by install updates in a separate ZAP inline call.

### 2021-10-08
 - Changed the packaged scans to always update all add-ons on start up to avoid a bug in the automation framework breaking plans

### 2021-10-05
 - Fixed bug which caused the baseline scan to fail if a read-only mapped drive was used.

### 2021-09-21
 - Updated the Baseline scan to use the Automation Framework for the "-c config_file" and "-u config_url" options.

### 2021-09-16
 - Updated to use Webswing 21.1.5

### 2021-09-15
 - Added /zap/container file to make it easier to detect if we are running in a container like docker.

### 2021-08-11
 - Changed to enable integration tests, inc enabling the AF for the baseline `-c` option if the `--auto` flag is used before it.
 - Added Automation Framework support for * OUTOFSCOPE baseline config file option.

### 2021-07-08
 - Changed to use user's home directory for the Automation Framework files so it will work for any user

### 2021-07-05
 - Updated the baseline to use the Automation Framework by default for common options

### 2021-06-11
 - Updated the baseline to optionally use the Automation Framework for common options

### 2021-05-05
 - Updated to use Webswing 21.1

### 2021-04-30
 - Alert_on_Unexpected_Content_Types.js > Added Content-Type text/yaml to the list of expected types.

### 2021-02-10
 - Check if messages being analyzed by API scan scripts are globally excluded or not.

### 2021-02-01
 - Allow more flexibility to specify ZAP command line options when using Webswing:
  - The default options stay as `-host 0.0.0.0 -port 8090` unless
  - You specify an env var `ZAP_WEBSWING_OPTS` in which case that replaces the defaults
  - If not then if a `/zap/wrk/owasp_zap_root_ca.key` file exists then this is loaded as the ZAP root cert
  - If not then if the `/zap/wrk` is writable then ZAP will output the public and private ZAP cert into that directory
  
### 2021-01-19
 - Python 3.5 is no longer supported.

### 2020-12-23
 - Update Webswing to download prod version if valid key supplied.

### 2020-12-16
 - Update Webswing to latest version (20.2.1) to work with newer Java versions.
 - Update Java in stable image to version 11.

### 2020-12-11
 - Add `target` parameter to `ajaxSpider.scan_as_user` call. Without it ajaxSpider crawls first included in a context URL and not a target which is set.

### 2020-12-02
 - Use `ARG` command (for `DEBIAN_FRONTEND`) instead of `ENV` so that the parameter does not persist after the build process has been completed.

### 2020-11-27
 - Move logging level of Params from `info` to `debug`, as it can contain sensitive data when authenticated scans are run.
 
### 2020-11-24
 - Add support for authenticated scans.

### 2020-11-19
 - Add zap_tune function (disable all tags and limit pscan alerts to 10), zap_tuned hook and disable recovery log.

### 2020-11-16
 - Update zap-api-scan.py to add support for GraphQL.

### 2020-10-13
 - Alert_on_Unexpected_Content_Types.js > Added Content-Type application/health+json to the list of expected types.
 
### 2020-09-18
 - Fail immediately if the spider scans were not started to provide better error message.

###  2020-08-28
 - Packaged scans will use the provided context when spidering and active scanning.

###  2020-08-27
 - Updated to use webswing 2.5.12

###  2020-08-03
 - Add `IS_CONTAINERIZED` environment variable to the container image, used in the python script to check for containerized environments (e.g. containerd) without relying on container runtime specific files.

###  2020-07-17
 - Make podman compatible

###  2020-05-20
 - Make docker stable use ubuntu 20.04

###  2020-05-13
 - Make `python` command use Python 3.

### 2020-05-12
 - Removed python 2, only python 3 will be supported going forward.

### 2020-04-27
- Add `application/vnd.api+json` to the list of expected API content types.

### 2020-04-08
- Changed zap-full-scan.py and zap-api-scan.py to include the -I option to ignore only warning used by zap-baseline-scan.py

### 2020-04-06
- Make API scan policy available to the root user, otherwise it would fail to start the active scan.

### 2020-04-01
- Changed live and weekly images to use Java 11.

### 2020-02-21
 - Changed zap-full-scan.py, zap-api-scan.py, and zap-baseline-scan.py to include the missing check for markdown file.

### 2020-02-07
 - Change zap-full-scan.py and zap-api-scan.py to be Python3 compatible

### 2020-01-22
 - Change `live`, `stable`, and `weekly` images to set the locale and lang to `C.UTF-8`,
 to improve interoperability with Python 3 (e.g. `zap-cli`).

### 2019-10-16
 - Added response code after each URL reported on standard out:

```
WARN-NEW: Web Browser XSS Protection Not Enabled [10016] x 4 
	https://www.example.com/ (200 OK)
	https://www.example.com/robots.txt (404 Not Found)
	https://www.example.com (200 OK)
	https://www.example.com/sitemap.xml (404 Not Found)
```

### 2019-10-01
 - Added Python3 and the pip3 version of ZAP in preparation for Python 2 EOL: https://www.python.org/dev/peps/pep-0373/

### 2019-09-05
 - Changed zap-full-scan.py to ignore example ascan rules

### 2019-06-18
 - Changed zap-full-scan.py to always include the active scan beta rules
 - Changed zap-full-scan.py to include the active scan alpha rules when the -a switch is used
 - Fixed ownership of all files in the /zap directory
 - Added this changelog
