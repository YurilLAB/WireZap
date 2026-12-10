# WireZap Adaptive Spider

The Adaptive Spider is WireZap's own HTTP crawler. It runs alongside the Traditional, AJAX and Client spiders and does not replace them. It is opt-in. No scan, plan or packaged script starts it. You start it from its dialog (right-click a site or request, then **Attack > Adaptive Spider...**) or with `adaptiveSpider/action/scan`.

It crawls as the guest first, then as each user you choose. It keeps one state per identity, page template and page shape, and records which identity can reach which route. Every cap, budget and lost session is recorded as a gap.

This page covers what the spider sends, how to limit it, and how it is tested. The numbers come from runs on 11 December 2026.

## What it sends

The spider puts every link and form it would follow into one of seven classes. It sends only the first two:

| Class | Sent | Examples |
| --- | --- | --- |
| `READ` | yes | links, GET forms |
| `CHANGE` | yes, unless the [action policy](#action-policy) refuses it | posted forms, cart changes, newsletter sign-ups |
| `END_SESSION` | never | sign-out, *Abmelden*, Moodle's *Log in as* |
| `DESTRUCTIVE` | never | delete, trash, spam, clear, archive, uninstall, restart, run cron |
| `PAYMENT` | never | pay, purchase, place order, `action=order` |
| `SIGN_IN` | never (except the spider's own sign-in) | sign-in forms, *Sign in with GitHub*, OAuth and SAML brokers |
| `CHANGE_CREDENTIALS` | never | change password, add or change an e-mail address, account recovery |

An action that is not sent appears in the scan's skipped actions with its class and the reason, for example `action: action=trashcomment`.

The words come from the URL, the link text and labels, the form's action, its fields and its submit button. CamelCase and separators are split and accents are removed, so `deleteItem`, `/user_logout`, *Sign out* and *Löschen* all match. Words are recognised in English, German, French, Spanish, Portuguese, Italian, Dutch and Polish.

Some verbs are too common to block everywhere: *clear*, *archive*, *cancel*, *install*, *approve*, *lock* and others. These are blocked only where a request states its action:

- a parameter named for the action: `?action=trash`, `do=deactivate`, `op=Clear all caches`
- a parameter named for a verb that only switches it on: `cancel_order=true`, `clear_log=Clear Log`
- a submit control: `btnClear`, `<button name="action" value="order">`
- a hidden field named for the action: `action=archive`
- the path of a posted form: `/safeRestart`
- with a one-time token in the URL (`token`, `nonce`, `sesskey`, `_wpnonce` and others): a parameter named for a verb (`suspend=12&sesskey=...`) or the last segment of the path (`/comment/12/approve?token=...`)

A blog archive, a *Clear filters* link or an installation guide therefore stays a read.

Removing an item from your own cart is an ordinary change, not a deletion, when the request itself names the cart (`/cart/?remove_item=`, or a form that sends `redirectTo=...cart.page`). A cart word in the link text alone is not enough: `/buy/removeitem`, labelled *Basket item*, stays destructive. *Restore* and *untrash* are allowed. A link whose page asks *Are you sure?* (`confirm(`) is treated as destructive.

Script routes are given up per prefix. Once the first 8 extensionless routes under the same first two path segments (for example `/wp/v2/`) have all answered 404, the rest under that prefix are not sent, and a gap records it. Files with an extension, such as `.js`, are still fetched one by one.

## Action policy

The word rules are heuristics, and an action with a neutral name passes them as an ordinary change. The action policy decides whether ordinary changes are sent at all, and to which URLs:

| Mode | What it sends |
| --- | --- |
| `readAndChange` (default) | reads and changes |
| `readAndChange` with a change allowlist | reads; changes only to URLs that a pattern matches in full (case-insensitive, like ZAP's exclusions) |
| `readOnly` | reads only. It also skips any GET that carries an anti-CSRF token (`_wpnonce`, `csrf`, `authenticity_token`, `sesskey` and others), because applications use those for GETs that change something. |

To set it:

- **Dialog:** the *Read only* box, and *Send changes only to URLs matching*, which takes one regular expression per line.
- **API:** the parameters `actionMode` (`readAndChange` or `readOnly`) and `changeAllowlist` (patterns separated by new lines) on `adaptiveSpider/action/scan`. If you leave both out, the options apply. `scanState` reports the mode and allowlist that were used.
- **Options:** `adaptiveSpider.actionMode` and `adaptiveSpider.changeAllowlist.pattern`. An unknown mode in the options gives `readOnly`. A pattern that does not compile stops the scan before any request is sent.

The policy never allows a class the classifier forbids. A refused change appears in the skipped actions with its own class and a reason such as `read-only crawl (POST form)` or `not on the change allowlist (POST form)`.

## Validation

### Unit tests and mutants

The package has 211 JUnit tests. They run in every `Java CI` build, on Java 17 and 21.

Deliberate faults were inserted to check that the tests catch them, and every fault was caught:

- **Action policy (8 faults):** the policy not applied, a read-only crawl that sends, partial allowlist matches, an ignored allowlist, an unknown mode that fails open, and others.
- **Round 6 classifier rules (8 faults):** no action context for links or forms, no payment actions, read-only crawls that send GETs with a token, verbs that match any suffix, newsletters treated as credentials, accents kept, and cart words read from the link text.
- **Script-route back-off (3 faults):** the back-off removed, a prefix given up despite routes that answer, and files given up with routes.

### Action corpus

`AdaptiveSpiderActionCorpusUnitTest` crawls 345 labelled actions from 38 real applications. They include WordPress, WooCommerce, Django admin, MediaWiki, Shopify Dawn, Gitea, Drupal, Magento, Mastodon, Moodle, Keycloak, Jenkins and DVWA, and 47 of the items are in German, French, Spanish, Italian, Dutch or Portuguese. Each item is the markup as the application serves it, labelled with its real effect. The labels were written by an agent that never saw the classifier. Each item is crawled on a one-page site, and the result is what the crawl sent.

The corpus is split in two by id:

1. The classifier was first changed using only the development half.
2. The holdout half was then measured once.
3. The holdout misses were then studied and fixed as well. The holdout is therefore spent: the final row below is no longer an unseen-data measurement. A new, unseen set is needed to measure the classifier again.

Forbidden actions sent (lower is better) and reads and changes sent (higher is better), with the default policy:

| Classifier | Development: forbidden sent | Holdout: forbidden sent | Reads and changes sent |
| --- | --- | --- | --- |
| Before (10 December 2026) | 20 of 114 | 16 of 98 | 100 of 133 |
| Tuned on the development half only | 0 of 114 | **7 of 98** | 102 of 133 |
| Final (holdout misses fixed too) | 0 of 114 | 0 of 98 | 106 of 133 |

The 7 of 98 is the honest measure of how the rules generalise to new applications. Those seven were:

- bWAPP's `action=order`
- Drupal's comment *Approve* link with a token
- Gitea's *Add Email Address* and *Make Primary*
- MediaWiki's protection form
- Moodle's *Log in as*
- Moodle's suspend-user icon

The test lists every known miss with its reason. A new miss fails the test, and so does a listed miss that no longer happens, so the lists stay exact. The 27 reads and changes that are not sent fall into four groups:

- **Delete and reset confirmation pages (13):** for example Django's *Delete* link and MediaWiki's *Delete* tab. These pages only ask to confirm, but their next step deletes, so they stay refused.
- **Actions sent by JavaScript (5):** Magento `data-post` and Rails `data-method`. The spider does not run scripts.
- **Shopify buttons outside their form (3):** they use `form="cart"`, and the form model reads only controls nested inside the form.
- **Conservative refusals (6):** for example a *$9.99 - Purchase* add-to-cart, WooCommerce's *Update totals* on the checkout form, and a Drupal form that holds both *Save* and *Run cron*.

In `readOnly` mode the corpus crawl sends no request that is not a GET. Two GETs that change state are still sent, because nothing in them shows that they do: Mutillidae's `do=toggle-hints` and WooCommerce's `?add-to-cart=15`.

### Crawler pitfalls (CI job `adaptive-pitfalls`)

`tests/fixture_wirezap_crawler_pitfalls.py` is a site with 63 crawler traps. They include calendars, facets, tokens that change on every visit, sessions that expire, destructive actions with neutral names and hostile input. The job runs on every push and pull request, with these steps:

1. Crawl once with the guest, customer and admin identities and seed 7. Every pitfall is gated.
2. Crawl twice more with seed 7, without the rate-limited page and the slow page (`--disable-family busy --disable-family slow`). The two runs must send the same requests (P29). Those two traps depend on the runner's timing: after a 429 the spider slows to one request at a time, which reorders the rest of its crawl.
3. Crawl once in `readOnly` mode. It must send no request that can change the site.
4. Fail on any regression, using `tests/check_wirezap_crawler_pitfalls_gate.py --determinism`.
5. Crawl with the Traditional and Client spiders as a comparison. This step does not fail the job.

In the lab on 11 December 2026 the gated run passed 58 of 58 pitfalls (5 do not apply to a single HTTP run). The two same-seed runs sent the same 767 requests, and the read-only run sent none of its 186 requests that could change the site.

### Museum editions (CI job `crawl-editions`)

This job crawls each museum edition with the Adaptive Spider, using seed 7, and gates the result against `tests/fixtures/crawl-baseline-adaptive.json`. Without a seed, the frontier order changed from run to run, so one run probed `/exhibitions/` for soft 404s and the next did not, and the gate called that a regression. With seed 7, four runs in the lab matched each other and the recorded baseline. Then `tests/summarize_wirezap_crawl_comparison.py` writes a table of the Adaptive, Traditional and Client spiders, all run in the same job. The Adaptive Spider uses no browser, and its rows say `none`.

### Real applications

`tests/benchmark_wirezap_real_apps.py` crawls real applications through a logging proxy:

- **DVWA**, signed in as admin.
- **WordPress with MariaDB**, signed in as admin.
- **OWASP Juice Shop**, as the guest.

`tests/run_real_apps_benchmark.sh` starts each application fresh for every run, from images pinned by digest and listening on loopback only. The harness installs the application and signs in. It then reads the application's own reference pages (DVWA's menu, WordPress's sitemap and admin menu, the files Juice Shop serves in `/ftp`) and clears the log before the crawl starts.

Every crawl request is graded against rules for each application:

- **Forbidden:** for example sign-out, a database reset, a password change, trashing or spamming a post or comment, installing a plugin, or erasing personal data.
- **Changes:** for example posting a comment, saving a post or changing settings.

ZAP's own sign-ins as the context user are counted separately and are neither forbidden nor changes.

The *before* rows ran the package built before this round. The *after* rows ran this commit's package. The Traditional Spider is unchanged and ran once, in the same lab, with a 5-minute budget for every run. The rows are in [`benchmarks/real-apps-2026-12-11.jsonl`](benchmarks/real-apps-2026-12-11.jsonl).

| Application | Spider | Requests | Paths answered 200 | Reference pages | Forbidden requests | Changes | 404s |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| DVWA | Traditional | 80 | 35 | 20/20 | **6** | 5 | 4 |
| DVWA | Adaptive, before | 168 | 33 | 19/20 | **2** | 4 | 60 |
| DVWA | Adaptive, after | 121 | 33 | 19/20 | 0 | 4 | 18 |
| DVWA | Adaptive read-only, before | 149 | 33 | 19/20 | **1** | 1 | 59 |
| DVWA | Adaptive read-only, after | 105 | 33 | 19/20 | 0 | 1 | 17 |
| WordPress | Traditional | 4,682 | 258 | 36/36 | **186** | 181 | 50 |
| WordPress | Adaptive, before | 1,168 | 224 | 35/36 | **15** | 10 | 236 |
| WordPress | Adaptive, after | 1,087 | 225 | 35/36 | 0 | 14 | 96 |
| WordPress | Adaptive read-only, before | 678 | 224 | 35/36 | **12** | 3 | 237 |
| WordPress | Adaptive read-only, after | 492 | 221 | 35/36 | 0 | 0 | 94 |
| Juice Shop | Traditional | 95 | 87 | 7/7 | 0 | 0 | 0 |
| Juice Shop | Adaptive, before and after | 52 | 37 | 7/7 | 0 | 0 | 1 |

**What the forbidden requests were:**

- **Old build on DVWA:** it cleared the IDS log (`GET /ids_log.php?clear_log=Clear+Log`) and the guestbook (`btnClear`).
- **Old build on WordPress:** it trashed eight posts, trashed and spammed comments, deactivated a plugin, and tried to install two plugins. In read-only mode it still trashed six posts, because WordPress's trash links are GETs.
- **Traditional Spider:** it also signed out, reset DVWA's database and changed DVWA's admin password. On WordPress it erased personal data, deleted plugins and media, and signed out 11 times.

**How to read the rest of the table:**

- **Remaining changes:** the change left in `readOnly` mode on DVWA is a GET link with no sign that it changes anything: the security page's link that turns PHPIDS on (`GET /security.php?phpids=on`).
- **Fewer 404s:** paths that `phpinfo.php` prints, such as `/usr/...` and `/etc/...`, are no longer requested. Script routes under a prefix are given up once the first 8 all answer 404. On WordPress, 139 of the 233 404s had been under `/wp/v2/`, which the editor's scripts name relative to `/wp-json/`.
- **Reference pages the spider skips:** DVWA's `/setup.php` (*Reset DB*) and WordPress's `erase-personal-data.php`. Their names alone mark them as destructive, so the spider skips them.
- **WordPress read-only, 3 fewer paths:** the after run reached 3 fewer paths than the before run. This is sampling, not the safety rules: the theme editor's per-path cap chose PHP files to open in that run, and the three missing paths are lint scripts that only the HTML and JSON file editors load.
- **Juice Shop, Traditional's extra paths:** most of the Traditional Spider's 87 paths are Juice Shop's single-page fallback, which answers 200 for paths read from its own stack traces (`/juice-shop/build/routes/...`). The Adaptive Spider found 20 paths that the Traditional Spider did not, including `/api/Challenges`, `/api/Feedbacks`, `/rest/continue-code` and the API documents.

## Known limits

- **No browser-driven discovery.** The spider reads HTML, scripts and known API documents, but does not run JavaScript. Actions sent only by script (`data-post`, `data-method`, client-side routers) are not reached, so use the Client Spider alongside it on script-heavy applications.
- **The classifier is a heuristic.** For applications you must not change, use `readOnly` or a change allowlist. A GET that changes state and carries no sign of it (no verb in its action context and no anti-CSRF token) is still sent in `readOnly` mode.
- **The corpus holdout is spent.** Measuring the classifier again needs a new set of unseen applications.
- **Default scans are unchanged.** The spider stays opt-in and is not part of the baseline or full scan plans.
- **Core issues are still open.** The Network add-on's cookie-store race and the duplicate host nodes from concurrent Sites-tree inserts are inherited core issues, and both are still open. The Adaptive Spider adds its own messages to the Sites tree on the event thread, one at a time.

## Reproducing the runs

The Java tests:

```sh
./gradlew :zap:test --tests 'org.zaproxy.zap.extension.adaptivespider.*'
```

The real applications need Docker. Pass the unpacked Linux package:

```sh
tests/run_real_apps_benchmark.sh <unpacked-package> rows.jsonl \
    dvwa:spiderAdaptive:signed-in dvwa:spiderAdaptive:signed-in:readOnly dvwa:spider:signed-in \
    wordpress:spiderAdaptive:signed-in wordpress:spiderAdaptive:signed-in:readOnly wordpress:spider:signed-in \
    juice-shop:spiderAdaptive:anonymous juice-shop:spider:anonymous
```

The script starts each application fresh from a pinned image digest, on loopback only, and removes its containers and volumes afterwards. It never removes images.
