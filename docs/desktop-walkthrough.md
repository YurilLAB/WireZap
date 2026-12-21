# Get started with WireZap

Open **Help > WireZap Walkthrough...**, or **WireZap > WireZap Walkthrough...**, in the desktop. It starts a guided tour of the real window. At its last stop, **Practice report redaction** opens a practice window that uses a fictional session and a sample report about Rowan. In the practice window you can try every action without changing settings, copying anything to your clipboard, opening a mail app or entering a password.

## Table of contents

- [Take the tour](#take-the-tour)
- [Find WireZap's guides](#find-wirezaps-guides)
- [Use the practice window](#use-the-walkthrough)
- [Find your settings and History](#find-your-settings-and-history)
- [Open and redact a report](#open-and-redact-a-report)
- [Share the reviewed copy and recover the original](#share-the-reviewed-copy-and-recover-the-original)
- [Find the bundled add-ons](#find-the-bundled-add-ons)
- [Work with recorded evidence from the command line](#work-with-recorded-evidence-from-the-command-line)
- [Troubleshoot common problems](#troubleshoot-common-problems)

## Take the tour

The tour dims the window and highlights one part at a time, with a card beside it that says what the part is for. The highlighted part is the real one: click it, and the card says so when you have done the step. **Show me** does the step for you, such as opening the menu or the tab. **Next** and **Back** move between stops, and the arrow keys do the same while the card has focus. **Close tour** or **Escape** ends it. Starting the walkthrough again while the tour runs returns to the stop you were on.

The stops are the **WireZap** menu, the **Mode** box, **Sites**, **Quick Start**, **Request** and **Response**, **History**, **Alerts**, the **Adaptive Spider** tab, the **Report** menu, **Tools > Options**, the status bar and the **Help** menu. A small pointer on the card's edge points at the highlighted part. A stop whose part is not in the window, such as Quick Start after its add-on is removed, is skipped, and the step count leaves it out. If **Show me** cannot do a step, the card says why and the tour carries on. Screen readers read the stop and any outcome as the description of **Next**, which has focus at each stop.

## Find WireZap's guides

**Help > WireZap Help** (also under the **WireZap** menu) opens WireZap's own guides in your browser: getting started, the Adaptive Spider, reviewing and redacting reports, privacy and telemetry, themes, the scanners, scans in CI pipelines, exit codes and the bundled add-ons. It also links to the project page and to reporting a problem. **Help > ZAP User Guide** and **ZAP Getting Started Guide** cover the parts WireZap shares with ZAP. If no browser opens, WireZap shows the address to open yourself.

## Use the walkthrough

The practice window opens at its report redaction steps. Its numbered list also has the settings and History steps. Each step shows the menu location and one control inside the **Try this control** outline. If a long control name cannot fit on the button, the full name appears in the menu location and the button says **Try**. Activate it to change the **Sample preview** into a **Practice result**. Use **Next** or **Back** to move one step, or use the numbered list beside the step counter to jump straight to any of the 19 controls. Returning to a different step starts its sample again. Selecting the current step keeps your practice result visible. Use **Tab** or **Shift+Tab** to move between the controls and **Space** to activate a focused button. The menu location, instructions and samples are read-only text outside the Tab order. Screen readers read the step, menu location, instruction and sample as the description of the practice button, and the result as the description of **Next**. The walkthrough text is in the desktop's translation file with the rest of the interface.

Choose **Close** or press **Escape** to leave at any point. At the last step, **Start over** returns to the beginning and **Finish** closes the practice window. Opening it again from the tour's last stop starts at the report redaction steps.

## Find your settings and History

1. Open **Tools > Options...** to see where WireZap keeps desktop and privacy settings.
2. In **Display**, use the **Look and Feel** list to try **WireZap Dark**. In the real desktop, select **OK** to save your choice. New profiles start in **WireZap Light**. On a narrow window, scroll the main toolbar horizontally or use the keyboard to bring a control into view. [Desktop appearance](desktop-appearance.md)
3. In **Call Home**, clear **Telemetry Enabled** and select **OK** to turn off usage statistics. The example starts with an existing profile that has it enabled. Fresh profiles already have it off. The bundled Call Home add-on supplies this panel. Update and news checks have their own settings. [Desktop privacy](desktop-privacy.md)
4. In the **History** tab, inspect **Filter** when the table says **No requests in this view**. The practice filter shows only POST requests. Clearing that condition reveals a GET that was already recorded.

## Open and redact a report

5. Open **Report** on the main menu bar. Find the commands for exporting alert counts and reviewing text.
6. Choose **Export Redacted Alert Summary...** and a folder to save `wirezap-alert-summary.txt`. It counts retained alert instances by risk and includes a separate count for instances marked false positive. Duplicate suppression and display limits affect these counts. This command is unavailable in low-memory mode.
7. Choose **Review and Redact Report...** to see the current alert-count snapshot. In low-memory mode, this window starts empty.
8. Choose **Open Report...** to review UTF-8 text, JSON or a WireZap recipient ZIP. The example loads three lines that name Rowan as owner, reviewer and backup.
9. If you need a recoverable original, choose **Protect Original...** before editing. Choose a private folder, then enter and confirm a password. Keep the resulting `wirezap-private-recovery.wzr` and its password separate from the material you share.
10. Choose **Find Sensitive Text** to select the next email address, token, key, IP address or other likely secret, one at a time. Nothing changes until you redact. The example has none of these: Rowan is a name, which the search cannot recognize, so you select it yourself in the next step. Read every line of a real report as well.
11. Try **Redact Selection**. The example preselects Rowan on the Owner line. In a real review, select the passage yourself or choose **Find Sensitive Text**, then confirm. The confirmation counts the matching text that stays visible. Only the owner entry changes to `[REDACTED]`. Selecting part of a linked character includes that entire character in the redaction.
12. Try **Redact All Matches** with Rowan selected on the Reviewer line. Both remaining exact, case-sensitive matches change. In a real review, WireZap also counts other forms, such as ROWAN or an escaped form, so you can include them. Read the whole preview before exporting. Spelling variants need their own review.
13. Choose **Undo Redaction** or press **Ctrl+Z**. The text before the latest redaction returns, so Reviewer and Backup show Rowan again, and the restored text is selected. Undo changes only the preview: a protected original and earlier exports keep their contents.
14. Choose **Redo Redaction** or press **Ctrl+Y** to apply the redaction you undid again. A new redaction clears anything left to redo. Until the review window closes, WireZap keeps the earlier versions encrypted in memory.

![Step 11 of the desktop walkthrough with Rowan highlighted on the Owner line and Redact Selection in the outlined practice area](images/wirezap-walkthrough.png)

## Share the reviewed copy and recover the original

15. Choose **Save Shareable Copy...** and a recipient folder to save the edited preview as `wirezap-reviewed-report.txt`. This is the selectable text version.
16. Choose **Save PDF...** to save `wirezap-reviewed-report.pdf`. WireZap reports when it uses page images for complex text. Use the text copy when the recipient needs selectable words or screen-reader access.
17. Choose **Copy PDF...** to save the PDF and put the file on the system clipboard. Paste into an application that accepts files and leave the PDF in its folder until you paste.
18. Choose **Email PDF...** to save `wirezap-report-draft.eml` and ask the desktop to open it. Check the single PDF attachment, choose the recipients and send through your mail app. If the draft opens read-only or there is no mail handler, choose **Save PDF...** in the review window, then attach that file to a new message. [Report sharing guide](assessment-evidence.md#save-copy-or-email-a-reviewed-pdf)
19. After your team's approval, choose **Open Recovery...**, select the separate private recovery file and enter its password. The original opens in a separate read-only view. Close that view to return to the edited copy. The recipient's PDF and text still contain the redactions. [Recovery guide](assessment-evidence.md#recover-a-protected-original)

## Find the bundled add-ons

On the main toolbar, open **Manage Add-ons** and select **Installed** to inspect the add-ons present in your profile. To check a specific component, compare its name and version with the pinned manifest. The manifest contains 54 entries for Linux and Windows, including 22 marked for the minimal core build. A fresh standard Linux package in the recorded test loaded 53 add-ons because packaging selects the platform's WebDriver. A customized profile can show a different set. [Default add-ons](default-addons.md), [Pinned manifest](../zap/src/main/main-add-ons.yml), [Package validation](roadmap-status.md#local-validation)

## Work with recorded evidence from the command line

The following tools read local records from the repository root. Each linked guide explains the inputs and how to read incomplete or inconclusive results.

| Task | Command | Output |
| --- | --- | --- |
| Review evidence for a finding | `python3 -m tools.wirezap assessment.json` | A team summary with findings, recorded verdicts and coverage. Supply the HAR when the assessment declares a capture. [Evidence check](assessment-evidence.md#run-the-evidence-check) |
| Compare runs from the same project | `python3 -m tools.wirezap.compare baseline.json followup.json` | A comparison of finding and coverage changes across two distinct runs. [Compare runs](assessment-evidence.md#compare-two-assessment-runs) |
| Draft one finding for a teammate | `python3 -m tools.wirezap.draft assessment.json --finding "$finding_id"` | A local text draft for the full finding ID in the team summary. Review the draft before sharing. [Finding draft](assessment-evidence.md#draft-a-finding-for-a-teammate) |
| Inspect recorded browser states | `python3 -m tools.wirezap.browser_map inventory.json capture.json --share-to outgoing` | A recipient ZIP with separate counts for references, visits and verified visible states. Open the ZIP with **Open Report...**. [Browser-state map](assessment-evidence.md#read-a-recorded-browser-state-map) |

## Troubleshoot common problems

| Symptom | What to check |
| --- | --- |
| History is empty after browsing | In **History > Filter**, clear conditions that could hide the request. Open **Quick Start > Manual Explore**, launch a browser and reload your application in that window. A new request should appear when the browser sends traffic through this session. [ZAP browser setup](https://www.zaproxy.org/getting-started/) |
| The assessment command writes a summary and exits with code 3 | Read the coverage status and finding verdicts in the summary. Check the expected routes, required login and recorded stop reason. A run can reach every listed route and still have an inconclusive finding. [Exit codes](assessment-evidence.md#run-the-evidence-check) · [Evidence requirements](assessment-evidence.md#coverage-and-finding-prerequisites) |
| A route appears in History twice | In a shared session, check the request method and whether either entry was a browser document request. One spider can fetch a route before another opens it in a browser. [Shared-session example](browser-evidence-plan.md#museum-coverage-and-shared-session-history) |
| The reviewed PDF will not open in an email draft | Choose **Save PDF...**, open a new message in your mail application and attach the reviewed PDF. Keep any private recovery file separate. [PDF sharing](assessment-evidence.md#save-copy-or-email-a-reviewed-pdf) |
