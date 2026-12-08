# Finding review and sharing in ZAP, Burp Suite Professional, and WireZap

An analyst handing a finding to a developer needs to answer three questions. What did we observe, can we identify the same finding on the next build, and what can the recipient safely see? Burp Suite Professional already supports sharing selected evidence. ZAP already supports issue tracking and several reporting formats. WireZap's next opportunity is to carry the limits of the evidence into the handoff and preserve the team's subsequent decision.

## Table of contents

- [What the desktop products offer](#what-the-desktop-products-offer)
- [What WireZap can establish today](#what-wirezap-can-establish-today)
- [Planned improvements and acceptance checks](#planned-improvements-and-acceptance-checks)
- [Run the reviewer study](#run-the-reviewer-study)
- [Basis of comparison](#basis-of-comparison)

## What the desktop products offer

| Analyst task | ZAP | Burp Suite Professional |
| --- | --- | --- |
| Reopen or hand over a project | ZAP stores a session in a local database. Once persisted, changes are saved automatically and the analyst can take snapshots. ZAP locks its open session database. [Session menu](https://www.zaproxy.org/docs/desktop/ui/tlmenu/file/), [database behavior](https://www.zaproxy.org/docs/developer/zap-session-db/) | A disk project saves incrementally. Its owner can save a copy restricted by tool or scope. A recipient can import a project into an existing disk project and pause automated tasks on import. [Project files](https://portswigger.net/burp/documentation/desktop/projects), [project sharing](https://portswigger.net/burp/documentation/desktop/projects/manage-project-files) |
| Review an issue | Each alert is associated with a request. Risk and confidence are separate. An analyst or alert filter can set confidence to false positive or confirmed. History supports request notes and tags. [Alerts](https://www.zaproxy.org/docs/desktop/start/features/alerts/), [History](https://www.zaproxy.org/docs/desktop/ui/tabs/history/) | The project and individual tasks have issue views. Reviewers can comment, inspect highlighted evidence where available, and change severity or confidence. The severity menu also offers a false-positive designation. [Professional issue review](https://portswigger.net/burp/documentation/desktop/running-scans/results/issues) |
| Hand selected material to someone else | The All In One Notes add-on gathers history notes and exports them as CSV. The Bug Tracker add-on can create tickets from alerts on services including GitHub and Bugzilla. [Notes export](https://www.zaproxy.org/docs/desktop/addons/all-in-one-notes/), [Bug Tracker](https://www.zaproxy.org/docs/desktop/addons/bug-tracker/) | Organizer collections group selected HTTP messages. Professional encrypts a shared collection on the sender's device and uploads it to PortSwigger. Other Professional users with the link can import it. Links expire after 90 days. Unsharing stops future imports, and recipients retain copies they previously imported. [Organizer collections](https://portswigger.net/burp/documentation/desktop/tools/organizer/collections) |
| Choose what a report contains | The Reports add-on lists HTML, PDF, Markdown, JSON, XML and SARIF templates, including templates with HTTP messages. The report API can filter by site, context, confidence and risk. [Templates](https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/), [Reports API](https://www.zaproxy.org/docs/desktop/addons/report-generation/api/) | The wizard produces HTML reports or XML issue exports. Authors can omit HTTP messages, select an extract, or include full messages. An XML issue serial number can identify repeat exports of the same issue within one Burp instance. [Report settings](https://portswigger.net/burp/documentation/desktop/running-scans/reporting/report-settings) |

Professional also lets an analyst attach several messages to a manually recorded issue and add more later. A similar WireZap review could link two private observations, such as the affected role's response and a control response, to one decision. A recipient of the shareable draft would see the decision while the analyst could inspect the evidence locally. [Professional manual issue evidence](https://portswigger.net/burp/documentation/desktop/running-scans/reporting/manual-issues)

PortSwigger documents a separate team workflow for **Burp Suite DAST**. It includes comments on an issue timeline, role-based access that can restrict a group to particular sites, and configured Jira integration. The Professional comparison above covers its desktop workflows. [DAST issue timeline](https://portswigger.net/burp/documentation/dast/user-guide/work-with-scan-results/managing-issues), [DAST access control](https://portswigger.net/burp/documentation/dast/user-guide/users-and-permissions/role-based-access-control), [DAST Jira integration](https://portswigger.net/burp/documentation/dast/user-guide/integrate-issue-tracking-platforms/integrating-jira)

## What WireZap can establish today

WireZap’s default manifest pins Reports, Alert Filters and Retest. Notes export and Bug Tracker are upstream add-ons outside that default manifest. The private team summary carries stable finding references. The recipient summary groups findings by rule, severity and verdict and omits those references, request bodies, URLs and notes. A recorder still has to establish the identity, rule execution and response checks behind a finding. [Fork manifest](../zap/src/main/main-add-ons.yml), [assessment evidence](assessment-evidence.md), [verification](../tools/wirezap/verification.py)

Consider the same finding in two builds. If the second run has the same project, target, rule, variant, method, route and affected input identifiers, WireZap can correlate the records even if severity changes. An identity check that failed in the second run gives an inconclusive result. Omitting that finding from the second run gives a missing entry. Neither observation supplies a reason to close the issue. A stable reference identifies the subject of a review. The team still needs to record who made its decision and which evidence supported it. [Reference construction](../tools/wirezap/report.py), [comparison behavior](../tools/wirezap/comparison.py)

## Planned improvements and acceptance checks

| Order and work | Status | Behavior to build and verify |
| --- | --- | --- |
| 1. Local single-finding draft | Completed | A developer can read the plain-text draft without an account. Two-finding fixtures verified the selected ID, recorded verdict, coverage limits and removal of private markers. The separate reviewer study below will test whether people interpret the handoff correctly. [Draft guide](assessment-evidence.md#draft-a-finding-for-a-teammate) |
| 2. Durable review history | Completed | The [local review command](assessment-evidence.md#record-an-analyst-decision) implements revision conflicts, idempotent retries and evidence digests. The [retention check](assessment-evidence.md#check-the-evidence-for-a-saved-decision) reports the status of each original evidence file. A team draft can include a selected revision. Acceptance criteria:  Store each decision against its project, finding and assessment, with an author, revision and reason. Preserve the original evidence. Have two reviewers update the same revision, interrupt a write, then retry. The first accepted edit must survive restart, the stale writer must see a conflict, and the retry must produce at most one entry. A regression must be able to reopen the same history. Separate-process tests meet these criteria: eight writers race for one revision and exactly one wins while the rest see a conflict. A write interrupted before its content is flushed publishes nothing, and one interrupted after publication can be retried to the same revision while a stale edit still conflicts. The history reopens in a new process. A model-checked fuzzer ran 113,764 append, retry and damage sequences without a failure. On Linux the entry's directory name is flushed before success is reported; power loss itself was not simulated. Since December 2026 each entry links to the exact bytes of the one before it, and the evidence check reports whether those links still hold back to revision 1. |
| 3. Repeatable tracker handoff | In progress | Operators can reserve an approved draft and record an observed ticket. A retry with an uncertain outcome returns a pending reservation for manual reconciliation. Testing connected submission, lost responses and revoked tracker permissions remains open. [Manual ticket handoff](assessment-evidence.md#track-a-manual-ticket-handoff) |
| 4. Measure reviewer accuracy | In progress | A reproducible six-case study produces blinded packets for two reviewers and scores their decisions by fixture group. Running it with independent human reviewers and publishing their counts remains open. [Study procedure](#run-the-reviewer-study) |

The offline role-change fixture keeps the same finding ID and changes the recorded role. The draft refuses to attach the earlier dismissal. A second fixture removes the assessment and capture independently and checks that reopening the revision preserves the historical decision. Collecting the authenticated identity directly from a packaged browser remains a separate acceptance check. [Delivery roadmap](roadmap.md)

## Run the reviewer study

From the repository root, generate a new study. Keep the seed and the `coordinator` directory with the person administering it. Give each reviewer only their own `reviewer-a` or `reviewer-b` directory. The packets contain the same six baseline and follow-up cases in opposite orders. They use the output from WireZap’s finding draft and comparison code.

```sh
python3 tests/generate_wirezap_reviewer_study.py review-study --seed 20261207
```

Reviewers work independently and complete their own `decisions.json` before seeing the key or discussing the cases. Choose `confirm`, `hold`, `close` or `abstain` for the baseline finding. Once both sheets are returned, run the following command.

```sh
python3 tests/score_wirezap_reviewer_study.py review-study/coordinator/key.json review-study/reviewer-a/decisions.json review-study/reviewer-b/decisions.json
```

The scorer rejects incomplete sheets and reports counts for a genuine repeat, changed input, missing finding, wrong role, missing response and valid negative. For false closures and confirmations, the denominator is the number of non-abstaining decisions where that action was incorrect. Disagreements use cases where both reviewers made a decision. Abstentions use all offered decisions. Publish denominators alongside counts, including zeros. These six cases exercise the workflow. Estimating performance across teams or comparing products requires a larger study.

## Basis of comparison

The desktop comparison uses vendor documentation reviewed on 5 December 2026. The manual handoff and reviewer-study instructions were checked against WireZap on 7 December 2026. The WireZap checks used the example assessment, report and comparison code. The Burp Suite Professional features above are documented behavior. A licensed side-by-side trial and comparative measurements of reviewer accuracy, completion time and detection rates remain outstanding.
