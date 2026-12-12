# Error codes

WireZap's packaged scan scripts report every failure with a category code such as `WZ-CRASH` or `WZ-TIME-LIMIT`. This page lists the categories, the exit status each one can produce, and what to check first. It also lists the exit statuses of the offline evidence commands.

The packaged scan scripts are `zap-baseline.py`, `zap-full-scan.py` and `zap-api-scan.py` in the Docker images and in [`docker/`](../docker).

## Exit statuses

By default the scripts keep the exit statuses of ZAP's packaged scans, so existing pipelines keep working:

| Status | Meaning |
| --- | --- |
| 0 | The scan finished and no rule warned or failed. |
| 1 | The scan finished and at least one rule failed. |
| 2 | The scan finished and at least one rule warned, with no failures. `-I` turns this into 0. |
| 3 | The scan did not finish. The log names the category. |

ZAP's baseline GitHub Action fails a job on status 3 and treats any other nonzero status as a finished scan. Keep the default exit statuses with that action.

For a separate exit status per category, set `WIREZAP_EXIT_CODES=detailed`. Statuses 0, 1 and 2 keep their meaning, and each error exits with its category's status from the table below instead of 3. `WIREZAP_EXIT_CODES=compatible`, or leaving the variable unset, keeps status 3. Any other value logs a `WZ-USAGE` warning and keeps status 3.

```sh
docker run --rm -e WIREZAP_EXIT_CODES=detailed -v "$(pwd):/zap/wrk:rw" \
  <wirezap-image> zap-baseline.py -t https://www.example.com -r report.html
```

## Reading the log

The scripts log each categorised error once, as a line that starts with the category code:

```text
2026-12-08 10:15:02,118 ERROR [WZ-TARGET] ZAP failed to access: https://www.example.com
```

A categorised warning has the same shape and does not change the exit status:

```text
2026-12-08 10:16:40,502 WARNING [WZ-TIME-LIMIT] Spider stopped at its time limit before finishing. Crawl coverage is incomplete.
```

An unexpected error in a script also prints its Python traceback. Report it with the log, because `WZ-INTERNAL` points to a fault in WireZap rather than in the target or the setup.

## Categories

| Code | Detailed status | Category | Typical causes | What to check |
| --- | --- | --- | --- | --- |
| `WZ-USAGE` | 10 | An option, argument or environment setting is invalid. | Missing or malformed `-t`, an unknown option, a `-m`, `-P`, `-D` or `-T` value that is not a whole number in range (`-P` up to 65535, `-D` up to 4294942 seconds, `-m` and `-T` up to 71582 minutes, the longest job lifetime), `-U` without `-n`, options that `--plan-only` cannot express, or an invalid `ZAP_JOB_TIMEOUT_SECONDS` or `ZAP_REPORT_MODE`. | Run the script with `-h` and correct the command line or environment. |
| `WZ-CONFIG` | 11 | A rule, progress, context, user or API definition input could not be used. | An unreadable or malformed `-c` rule file, a rejected `-u` URL, a malformed `-p` progress file, a context that does not load or lacks the `-U` user, or a missing API definition or GraphQL schema file. | Open the named file. Check its format and that it is inside the mounted `/zap/wrk` directory. |
| `WZ-ENVIRONMENT` | 12 | The work directory, file system, container or Docker setup is not usable. | A file option without a mounted `/zap/wrk`, a Docker container that does not start, or a file that cannot be copied into the container. | Mount the work directory read-write and check Docker and file permissions. |
| `WZ-START` | 13 | ZAP did not start or did not answer within its startup time. | Too little memory, a busy port given with `-P`, or a damaged installation. | Read the ZAP log printed after the error. Retry with a free port, more memory or a longer `-T`. |
| `WZ-CRASH` | 14 | ZAP stopped, stopped answering, or returned an invalid response. | ZAP ran out of memory or was killed, its local API connection dropped, or a spider returned an invalid status. | Read the ZAP log for an out-of-memory error or a stack trace. Check the container's memory limit. |
| `WZ-TARGET` | 15 | The target could not be reached, a scan did not start, or nothing was checked. | A wrong URL or port, a target unreachable from the container, an API definition with no URLs, or a scan in which no rule passed, warned or failed. | Open the target URL from the same network as the container. Check the scope and any proxy. |
| `WZ-BROWSER` | 16 | The crawl browser did not complete a task. | The browser for the Client Spider, or for its stand-in under `--ajax-spider`, is not installed or cannot start. For example, there is no display or a sandbox setting is missing. | Check that the browser in the image starts. The [run health checks](browser-evidence-plan.md#run-health-and-exported-evidence) describe the evidence. |
| `WZ-TIME-LIMIT` | 17 | The job or a required wait reached its time limit. | The job exceeded `ZAP_JOB_TIMEOUT_SECONDS` (one hour by default), the passive scan queue did not drain within `-T`, or the AJAX Spider did not finish within `-m`. | Raise the limit, or narrow the scope so the work fits. |
| `WZ-PLAN` | 18 | The Automation Framework plan reported an error. | A job in the generated plan failed, so ZAP ended the plan with status 1. | Read the `Automation plan failures` lines that precede the error. Try `--autooff` to compare with the API-driven scan. |
| `WZ-OUTPUT` | 19 | A report, plan or summary could not be written or read back. | No space or permission in `/zap/wrk`, an existing output that is not a regular file, a plan summary that ZAP did not write, or a report whose alert scope could not be determined. | Check free space, permissions and the named output path. |
| `WZ-INTERRUPTED` | 20 | The job was cancelled. | The job received SIGTERM or SIGINT, for example from `docker stop` or Ctrl+C. | Rerun the job. If a scheduler stopped it, check its own time limit. |
| `WZ-INTERNAL` | 21 | The scan script failed unexpectedly. | A fault in WireZap's scripts. | Report it with the full log and the traceback. |

### Warnings with category codes

These warnings keep the exit status that the alerts produce:

| Warning | Meaning |
| --- | --- |
| `WARNING [WZ-TIME-LIMIT] Spider stopped at its time limit…` | The traditional Spider reached `-m` minutes and was stopped. URLs it had not reached are missing from the scan. The default baseline's plan reports this when its Spider job ran for the whole `-m`. |
| `WARNING [WZ-TIME-LIMIT] Client Spider stopped at its time limit…` | The browser crawl reached its budget. Pages it had not reached are missing from the scan. |
| `WARNING [WZ-TIME-LIMIT] Ajax Spider stopped at its time limit…` | Under `--ajax-spider` without the AJAX Spider add-on, the Client Spider stand-in reached its own time limit. Pages it had not reached are missing from the scan. |
| `WARNING [WZ-BROWSER] Client Spider run health is unknown…` | ZAP's statistics were unavailable, so WireZap could not confirm that the browser completed a task. |
| `WARNING [WZ-BROWSER] PTK browser analysis cannot run: no browser for…` | The scan policy runs PTK's active scan rule, and the browser it uses is not installed where ZAP runs. Install it, or name an installed one with `-z "-config ptk.activescan.browserId=..."`. |
| `WARNING [WZ-BROWSER] PTK browser analysis did not run: its browser … did not start…` | PTK's browser failed to launch during the active scan, so PTK analysed no page. |
| `WARNING [WZ-BROWSER] PTK browser analysis did not run: its active scan rule started no browser crawl…` | The active scan skipped PTK's rule; the reason the scan gave follows in brackets. |
| `WARNING [WZ-BROWSER] PTK browser analysis is incomplete…` | Some of PTK's browser tasks failed, or its crawl stopped at its time limit. |
| `WARNING [WZ-BROWSER] PTK browser analysis health is unknown…` | ZAP's statistics were unavailable, so WireZap could not confirm what PTK analysed. |
| `WARNING [WZ-TARGET] The site throttled the active scan…` | The site answered 429, or 503 with `Retry-After`, and some active scan requests got no real answer: refused again after WireZap waited and sent them again, not sent again because their method (POST and the like) may change data, or held back because the site limited their route for longer than a thread waits. Their rules are listed as `INCOMPLETE`, not `PASS`, and the scan ends with an `ASSESSMENT: INCOMPLETE` line. Scan with fewer threads, for example `-z "-config scanner.threadPerHost=2"`, or add a network rate limit rule. When every request got a real answer, the log only notes the throttling. |
| `WARNING [WZ-TARGET] The site asked the active scan to wait longer than…` | The whole site asked for a longer wait than `wirezap.ascan.backoff.maxSeconds` (300 by default) allows, so the scan of that host stopped rather than send before the site allowed. Its unfinished rules are skipped with that reason, and the scan ends with an `ASSESSMENT: INCOMPLETE` line. |
| `WARNING [WZ-TARGET] No URLs found…` | The scan found no URLs under the target. Local services may not be reachable from the container. |
| `WARNING [WZ-USAGE] WIREZAP_EXIT_CODES must be…` | The variable has an unsupported value, so the script uses status 3 for errors. |

When part of the assessment is incomplete, the baseline, full and API scans end with one more line after the summary, for example `ASSESSMENT: INCOMPLETE - the Spider stopped at its time limit; the site gave no real answer to 12 active scan request(s) of 3 rule(s).` It lists every reason: a spider or PTK stopped at its time limit or ran partly, the site gave no real answer to some active scan requests, or the site asked for a longer wait than allowed. An active scan rule with requests that got no real answer and no alert is printed as `INCOMPLETE: <rule> [<id>] x <n> unanswered request(s)` and does not count as passing. The exit status stays as it was, as it does for the spider time limits.

The baseline and full scans also give one warning without a category code, because nothing failed. `WARNING The Spider signed in through a form partway through its crawl…` means that the Traditional Spider posted a sign-in form after it had fetched pages that asked for a sign-in. The Spider fetches each page once, so it did not fetch those pages again while signed in, and the warning gives their number. Their signed-in content was not crawled or scanned. To crawl it, pass a context file with a user (`-n` and `-U`). A Spider that crawls as a user is not checked. [Signing in during a Traditional Spider crawl](browser-evidence-plan.md#signing-in-during-a-traditional-spider-crawl)

The full and API scans also check PTK's browser analysis when their scan policy runs PTK's active scan rule (230000). That rule revisits, in a browser, the pages the Client Spider loaded into its map; with no such page, or no browser that starts, it ends at once and reports nothing. Before ZAP starts in the scan's own container, the script checks that the browser PTK will use is installed. It keeps a browser that `-z` names with `ptk.activescan.browserId`, and otherwise picks Firefox, or Chrome where Firefox is missing. After the active scan it reads the Client Spider and browser launch statistics and gives one of the warnings above, or one of two without a category code when nothing failed: `WARNING PTK browser analysis had no pages to visit…`, when the scan did not run the Client Spider (the full scan suggests `-j`), and `WARNING PTK browser analysis visited no page…`, when the Client Spider loaded no page in scope. For ZAP in a separate standalone container the script cannot see the browsers, so only the checks after the scan apply.

The generated Automation Framework plan reports the same Client Spider time limit as a plan warning, `Client Spider finished before its time limit`, and a failed browser start as a plan error, `Client Spider browser completed a task`. Its `spiderAjax` job runs the same checks as warnings, because a separately installed AJAX Spider add-on leaves the Client Spider counters at zero. The baseline script reads them: when the stand-in started but its browser completed no task, it fails with `WZ-BROWSER` before it publishes any report. It hides the two probe results from the plan output. The plan's `spider` job checks for a sign-in partway through its crawl with a warning-level test, `Spider revisited the pages it found before signing in`. When that test fails, the baseline script prints the sign-in warning above after the plan output.

## Offline evidence commands

The commands under [`tools/wirezap`](../tools/wirezap) do not start ZAP or a browser. Their exit statuses describe the evidence they read:

| Status | Meaning |
| --- | --- |
| 0 | The output was written and the evidence was complete and determinate. |
| 1 | Input, validation or output failed. Discard any partial output from shell redirection. |
| 2 | The arguments were invalid. The review and ticket handoff commands also use 2 for a conflicting revision or ticket. |
| 3 | The output was written, but coverage was incomplete, a finding was inconclusive, or an evidence gap was found. |

Each command's section in the [assessment evidence guide](assessment-evidence.md) gives its exact conditions.
