# WireZap Adaptive Spider

The Adaptive Spider is WireZap's own HTTP crawler. It runs alongside the Traditional, AJAX and Client spiders and does not replace them. It is opt-in. No scan, plan or packaged script starts it. You start it yourself, from the desktop or with `adaptiveSpider/action/scan`.

In short: it finds pages, sorts every link and form by what it would do, and sends only reads unless you allow changes. [How WireZap works](how-wirezap-works.md#how-the-adaptive-spider-decides-what-to-send) shows that decision as a diagram.

## Starting it from the desktop

Since 21 December 2026 the desktop offers it in several places:

- **WireZap menu:** *New Adaptive Spider Scan...*, *Adaptive Spider Results* (shows its tab) and *Adaptive Spider Options...*. The WireZap menu also holds *Review and Redact Report...*, *Redacted Alert Summary...* and *WireZap Walkthrough...*, which stay in the Report and Help menus as well.
- **Tools > Adaptive Spider...**, and right-click a site or request, then **Attack > Adaptive Spider...**. Both open the scan dialog at the URL selected in the Sites tree.
- **The Adaptive Spider tab** at the bottom of the window: *New Scan*, the progress of each scan with Pause and Stop, and its results in four lists: *Pages* (every request, with its status and why a page was not verified; select a row to see its request and response), *Gaps*, *Not Sent* (actions refused for their risk) and *Attack Surface*.
- **Quick Start, Automated Scan:** pick *Adaptive Spider (WireZap, read only)* in the spider box next to *Use ajax spider*, and set that box to *Always* (with *If Modern* it runs only when the site looks like a modern web application). It crawls as the guest and is always read only there. It runs pages in a browser when the browser chosen is Chrome or Edge. An `http://` URL that redirects to the same host on `https://` is crawled at the `https://` URL. The choice is added after the other spiders Quick Start offers, so it is never the default, and it is not offered at all when no other spider is there to be the default.
- **Tools > Options > Adaptive Spider:** the defaults of the scans you start (budgets, depth, requests in flight, read only, browser, well-known files, script analysis, GraphQL introspection). No option starts a scan.

In the dialog, *Context* starts at *None*, which crawls the start URL's own site (its scheme, host and port, and the folder of its path). Pick a context to crawl what it includes and as its users; the dialog lists the context's users and refuses a start URL the context does not include, since that crawl would send nothing. A dialog that cannot start a scan stays open with what you typed.

A scan you start on the desktop that ends having found nothing says why, in a message and at the top of its tab: a start URL outside the chosen context or matching an exclude pattern, Protected mode, a site that did not answer, or a fault. When the start URL redirected to the same host on `https://`, which the crawl treats as another site, the message offers to start again there.

It crawls as the guest first, then as each user you choose. It keeps one state per identity, page template and page shape, and records which identity can reach which route. Every cap, budget and lost session is recorded as a gap.

This page covers what the spider reads and sends, how to limit it, and how it is tested. The numbers come from runs on 11 December 2026 unless a section gives another date.

## What it reads

Without the [browser source](#browser-discovery), the spider reads each answer for addresses:

- **HTML:** links, image-map areas, `<link>` with `alternate`, `next`, `prev` or `canonical`, forms and their buttons, frames, scripts, `<base href>`, meta refresh, comments and paths written in the text.
- **Header fields:** `Link` with the same relations as `<link>`, and `Refresh`. A `shortlink`, a stylesheet or a preload is another address of the same page or a file, and is not followed. Only the first `rel` of a link counts, as RFC 8288 asks, and at most 64 links are read from one answer.
- **Embedded resources:** images, `srcset` candidates, `<source>`, `<embed>` and `<object>`. Files with a static extension (images, fonts, styles, media, archives) are still not fetched; a page that makes an image, such as `/thumbnail?id=4` or `/captcha.php`, is crawled like a link. At most 500 are read from one page, after every other source, so a gallery cannot take the page's lead budget from its links.
- **Other documents:** scripts, `robots.txt`, sitemaps, feeds, OpenAPI documents and links in JSON.
- **API definitions:** from an OpenAPI 3 or Swagger 2 document in JSON, each `GET` operation is asked twice at most: with its required parameters, and with every query parameter the definition declares (up to 50). Parameters given by `$ref` are followed, and values are percent-encoded. An operation that is not a `GET` is built with the request the definition describes. A read-only crawl records it (see [Attack surface and authorised sends](#attack-surface-and-authorised-sends)); a crawl that sends changes sends it as it submits a posted form, since 20 December 2026.
- **Requests scripts build:** with `wirezap-js-calls` installed, the calls a script makes through its own wrappers, the chunks it loads in a loop, and the requests its handlers build from data attributes (see [Scripts read with wirezap-js-calls](#scripts-read-with-wirezap-js-calls)).

Since 13 December 2026 it reads header fields and embedded resources.

## Scripts read with wirezap-js-calls

Without a browser the spider reads scripts as text: it finds the addresses written whole in them (see
[The reader of scripts](#the-reader-of-scripts)). A single-page
application builds most of its requests instead: `api.get("/orders" + "/search", {q: "lamp"})` through a wrapper
around `fetch` that another script defines, chunk scripts loaded by `for (i = 1; i <= 7; i++) load(i)`, and buttons
whose shared handler sends `fetch(button.dataset.call, {method: button.dataset.method})`. Since 20 December 2026 the
spider gives each script, and each page's inline scripts and event handlers, to `wirezap-js-calls`, a Rust program
that parses the script and evaluates those expressions without running anything
([what it follows and its limits](../rust/js-calls/README.md)). From what it returns:

- **A read** (a `GET` call, a page a script goes to, a script it loads) is followed like a link, under source `js`.
- **A write whose body it built** (`POST`, `PUT`, `PATCH` with the body the script sends) is handled like an API
  definition's operation: a read-only crawl records it as an observed request that can be authorised with
  `sendObserved`; a crawl that sends changes sends it, under the same classes and change allowlist as a posted
  form. A `DELETE`, a sign-out, a payment or a credential change is never sent.
- **A write whose body it could not build** is listed as not called, as before.
- **A template** (a handler that reads the element it acts on) is filled in from every element of the site's pages
  that has the attributes it reads, those seen before the script and after it, up to 2,000 elements and 5,000
  requests per site. The element's text is the request's label, so a "Delete account" button is classed as a
  deletion.
- **Summaries** of the functions a script names (what `api.get` does with its parameters) are kept for the site,
  up to 200, and given with the site's other scripts, so a bundle's wrappers are followed in its chunks. The crawl
  does not always read a bundle before its chunks: with the browser source, the browser fetches the chunks as it
  runs the page, and the crawl may take them first. Since 22 December 2026, when a script teaches the site a new
  or changed wrapper, the site's scripts read before it (and its pages' inline scripts and handlers) are read again
  with it, and the calls they make through it are crawled. Up to 4 Mi characters of script are kept per site and
  16 Mi in all, a template's inline script once, and up to 32 Mi characters per site are read again over a crawl;
  past those limits a gap says so. Before, a chunk read first lost every call it made through the bundle's wrappers:
  on the application benchmark 7 of 30 crawls with the browser lost 7 to 30 of the 51 calls in the console's chunks,
  their POST requests among them, and which crawls did depended only on the crawl's seed.

The spider starts the program once and gives it each script with a 5-second limit. The limit covers writing the
script as well as the answer, so a program that stops reading cannot hold the crawl. An answer over 32 MiB is not
read, and a program that fails is killed and started again for the next script. The program bounds its own
memory and time ([its limits](../rust/js-calls/README.md#limits)). It looks for the program at the
path in the system property `wirezap.jsCalls`, then in the installation's `tools` folder (a Linux archive or a
Windows installer built with `-PbundleRust=true`). With `adaptiveSpider.analyseScripts=false`, or after it failed
three times in a row, scripts are read as text only, as before. The browser source still records, and never sends,
what a running page sends.

### The reader of scripts

Since 21 December 2026 the text reading is Rust too: `wirezap-js-calls extract`, in the same program. It finds the
endpoints where a script uses them (`fetch`, `axios`, jQuery, `XMLHttpRequest.open`, `location` assignments,
`window.open`, links a script builds with `href` or `setAttribute`), the path-like literals it holds, and its source
map. A `GET` is followed like a link, under source `js`. A call whose method is not `GET`, or whose method the script
sets where the reader cannot see it, is listed and not sent, as before. It replaced the Java reader `JsExtractor`,
which now only carries scripts to the program and its findings back. On published bundles it is 4 times faster and
leaves the crawl's heap almost no garbage; on 3,273 script files and more than 100,000 generated pages it gave
exactly the Java reader's findings ([the comparison](benchmarks/js-reader-2026-12-21.md)).

- **One request a page.** A page's inline scripts and event handlers go to the program together, so a page with
  40 handlers costs one round trip, not 40 calls. Most text goes as one byte a character.
- **The JVM's characters.** When a copy of the program starts, the spider sends it the running JVM's whitespace,
  letters, identifier characters and the word characters of a regular expression's `\b`, which Java 19 changed. The
  reader then finds what the Java reader found on the same JVM.
- **Copies and limits.** One copy runs for each crawl thread that reads at the same time, up to 8. A request has 10
  seconds, and 1 more for each MiB sent; a copy that does not answer in time is killed and the next page starts a new
  one. After three failures in a row the reader rests for a minute and is then tried again; each further failure in a
  row doubles the rest, up to 15 minutes, and a page read starts the count again. Copies that ended while they waited,
  because the system killed them or the computer slept, are passed over without counting as failures; a copy that
  ends during a request is replaced once and the page is read again, keeping nothing of the ended copy's answer.
  Copies still running when WireZap exits are stopped with it.
- **Without the program.** The spider looks for it at the path in the system property `wirezap.jsExtract`, then in
  the installation's `tools` folder, where the MSI, the DEB and the Linux archive carry it, and looked for again
  every minute while it is missing, so installing it needs no restart. Without it, the Adaptive Spider's scan dialog
  says so before the crawl starts. Without it, or while the reader rests, scripts are not read, and every page whose scripts were not read records an `error` gap that says why, such as
  `scripts not read: wirezap-js-calls, the reader of scripts, is not installed`. A package built without
  `-PbundleRust=true` is named `Linux-no-rust` and has no reader. `./gradlew :zap:run` and the tests build the
  program and set the property; a run from an IDE needs `-Dwirezap.jsExtract=rust/target/debug/wirezap-js-calls`
  (with `.exe` on Windows) after `cargo build -p wirezap-js-calls` in `rust/`.

## What it sends

The spider puts every link and form it would follow into one of seven classes. It sends only the first two:

| Class | Sent | Examples |
| --- | --- | --- |
| `READ` | yes | links, GET forms |
| `CHANGE` | yes, unless the [action policy](#action-policy) refuses it | posted forms, cart changes, newsletter sign-ups |
| `END_SESSION` | never | sign-out, *Abmelden*, Moodle's *Log in as* |
| `DESTRUCTIVE` | never | delete, trash, spam, clear, archive, uninstall, restart, run cron |
| `PAYMENT` | never | pay, purchase, place order, `action=order` |
| `SIGN_IN` | never (except the spider's own sign-in) | sign-in forms, *Sign in with GitHub*, OAuth and SAML brokers, a sign-in path that names an identity provider (`/login/service/github`, `/auth/gitlab`) in any language |
| `CHANGE_CREDENTIALS` | never | change password, add or change an e-mail address, account recovery |

An action that is not sent appears in the scan's skipped actions with its class and the reason, for example `action: action=trashcomment`, and in its [attack surface](#attack-surface-and-authorised-sends) with the request it would have sent.

The words come from the URL, the link text and labels, the form's action, its fields and its submit button. CamelCase and separators are split and accents are removed, so `deleteItem`, `/user_logout`, *Sign out* and *Löschen* all match. Words are recognised in English, German, French, Spanish, Portuguese, Italian, Dutch and Polish.

Some verbs are too common to block everywhere: *clear*, *archive*, *cancel*, *install*, *approve*, *lock* and others. These are blocked only where a request states its action:

- a parameter named for the action: `?action=trash`, `do=deactivate`, `op=Clear all caches`
- a parameter named for a verb that only switches it on: `cancel_order=true`, `clear_log=Clear Log`
- a submit control: `btnClear`, `<button name="action" value="order">`
- a hidden field named for the action: `action=archive`
- the path of a posted form: `/safeRestart`
- with a one-time token in the URL (`token`, `nonce`, `sesskey`, `_wpnonce`, any name the spider reads as anti-CSRF such as `__elgg_token`, and others): a parameter named for a verb (`suspend=12&sesskey=...`) or the last segment of the path (`/comment/12/approve?token=...`)

A blog archive, a *Clear filters* link or an installation guide therefore stays a read.

Removing an item from your own cart is an ordinary change, not a deletion, when the request itself names the cart: in its path, a parameter's name or a value (`/cart/?remove_item=`, `main_page=shopping_cart`), or as a line item (`/checkout/line-item/delete/...`). A cart word in the link text alone is not enough: `/buy/removeitem`, labelled *Basket item*, stays destructive. Nor is the page the request returns to: `/account/delete?return=cart` deletes an account, and a sign-out sent as `DELETE /users/sign_out` with `return_to=/cart` ends the session. A cart request that also pays (a *Pay now* button on a form with a remove checkbox, `/cart/pay?remove_coupon=1`) is a payment.

Words are read whatever their case: `/LoGoUt.php`, `/Account/LOgOff`, `/newsletter/unSubscribe` and `action=shutDown` are the sign-out, the unsubscribe and the shutdown, since many servers match paths and parameters without regard to case. *Restore* and *untrash* are allowed. A link whose page asks *Are you sure?* (`confirm(`) is treated as destructive.

Script routes are held back per prefix. Once the first 8 extensionless routes under the same first two path segments (for example `/wp/v2/`) have all answered 404, the rest under that prefix are held rather than sent. Holding is not giving up: if anything under the prefix later answers with something other than 404 or 410 (a link, a form, a file or a route from any source), the held routes are sent after all. When nothing else is left to crawl and the identity still has budget, two of the routes held under each prefix, the middle one and the last, are tried anyway; if either answers, the rest are sent too (since 11 December 2026: a route that exists behind eight that do not is no longer missed for want of a link). Only routes still held when the identity's crawl ends are recorded as unexplored, with one gap per prefix, and they appear in the [attack surface](#attack-surface-and-authorised-sends) as unverified. Files with an extension, such as `.js`, are fetched one by one and never held.

Templates are sampled, then completed. While it crawls, the spider stops sending instances of a template once three in a row bring no new page shape (`adaptiveSpider.noNewShapeStop`), and stops sending query combinations of one path once three bring nothing new; `adaptiveSpider.templateCap` (10) bounds every template. Since 11 December 2026 sampling is no longer the end of it. When nothing else is left and the identity still has budget, the spider goes back for the instances sampling left out, as long as a page of another kind linked to them: the posts a category page or a listing links to (`/?p=12` on `/?cat=3`), not the next page of a chain (`?month=`, `?page=`) or a filter added to a filter (`?colour=red&size=s` on `?colour=red`). It takes the templates in turn, keeps to the template cap, and sends at most as many requests as the identity's crawl sent before, and at least 100. What it does not send is recorded as before, with *(completion budget used)* when the budget ran out.

## Action policy

The word rules are heuristics, and an action with a neutral name passes them as an ordinary change. The action policy decides whether ordinary changes are sent at all, and to which URLs. **Read-only is the default**: changes must be turned on explicitly.

| Mode | What it sends |
| --- | --- |
| `readOnly` (default) | reads only, and not a GET that may still change something (see below) |
| `readAndChange` with a change allowlist | reads; changes only to URLs that a pattern matches in full (case-insensitive, like ZAP's exclusions) |
| `readAndChange` | reads and changes. Use it only on a system you may change. |

In `readOnly` mode a GET that the classes call a read is still refused when it may change something:

- it carries an anti-CSRF token (`_wpnonce`, `csrf`, `authenticity_token`, `sesskey` and others), which applications use for GETs that change something;
- an action parameter (`action`, `do`, `op`, `cmd` and others) names anything but a read (`do=toggle-hints` is refused, `action=view`, `action=history` and `action=edit` are not);
- a parameter is named for a change: `?add-to-cart=15`, `addtocart`, `mark_read=1`, `toggle`, `subscribe`, `vote` and others;
- a parameter switches a setting: `?phpids=on`, `?debug=false`, `?feature=enabled`, unless the parameter itself names a read (`download=true`, `print=true`);
- a one-time value (`token`, `nonce` or phpBB's `hash`, 8 or more characters with letters and digits) travels with other parameters, as in phpBB's `posting.php?mode=bump&t=12&hash=8d41b7c0` or Bugzilla's saved-search links. A token alone is left alone: share and download links carry one;
- the path names a toggle: `/Helpers/Toggle/TicketBookmark?id=12`, `/api/togglefavorite/12`;
- a path segment opens with a change verb (`add`, `pin`, `bookmark`, `generate` and the others above, and `duplicate`, `clone` and `spawn`) and acts on an object: an ID right after it, or, for the verb alone, an ID right before it or an object in the query. `/invoices/27/duplicate`, `/discussion/bookmark/77/...`, `/kobo_auth/generate_auth_token/1`, `/basket/add/?sku=8CF08E5` and `/hub/spawn/alice` are refused. A verb alone that ends the path usually shows a form (`/users/add`), a verb followed by a word is a page about it (`/install/linux/`), and a slug after a date is a post (`/2026/12/update-on-the-project/`): these are read. A few reads look like actions and are refused, such as a block explorer's `/block/812345`; they are recorded in the attack surface, from which you can send them;
- a one-time value sits in a path segment (Grav's `/task:copy/admin-nonce:3d9f...`);
- a one-letter action parameter names a change verb (WHMCS's `cart.php?a=add`).

For the URL a GET form builds, the rules for parameter names, setting values and one-time values skip the values the crawl chose itself: text it typed, a ticked checkbox's `on`, an option it picked. Hidden fields and the submit button hold what the page set, so they are judged like a link's parameters: a GET form with a hidden `phpids=on` is refused. The rules are conservative on purpose. On the development corpus they give up 2 of 84 reads, and the test lists both. On the third holdout they give up 13 of the 40 reads sent with changes allowed: 8 POST forms (searches and exports) and 5 GETs: a search form with a hidden anti-CSRF token, three action parameters that name no read (`AgentTicketPrint`, `phpinfo`, `printpage`) and a `false` read as a setting.

To set the mode:

- **Dialog:** the *Read only* box, ticked by default, and *Send changes only to URLs matching*, which takes one regular expression per line. With *Read only* unticked, the dialog warns that the crawl will submit forms that change data and asks before it starts.
- **API:** the parameters `actionMode` (`readOnly` or `readAndChange`) and `changeAllowlist` (patterns separated by new lines) on `adaptiveSpider/action/scan`. If you leave both out, the options apply. An allowlist alone does not turn changes on: without `actionMode=readAndChange` the options' mode applies. `scanState` reports the mode and allowlist that were used.
- **Options:** `adaptiveSpider.actionMode` (default `readOnly`) and `adaptiveSpider.changeAllowlist.pattern`. An unknown mode in the options gives `readOnly`. A pattern that does not compile stops the scan before any request is sent.

A change is sent at most once by an identity, unless its own answer shows the site refused it (401 or 403, a redirect to the sign-in page, the sign-in page itself, or the identity's signed-out verdict). When the session turns out to have ended with or after a change, the change may have been made: it is recorded as `END_SESSION` (`the session ended with it or after it: not sent again`) instead of being sent a second time to tell, and a change answered while the session was not yet confirmed is not redone after the identity signs in again (a gap says so). Reads in those cases are still sent again.

Every crawl that sends changes says so: the Output panel line reads `WARNING: reads and changes, forms that change data are submitted`, and the log has a warning line.

The policy never allows a class the classifier forbids. A refused action appears in the skipped actions with its own class and a reason such as `read-only crawl (POST form)`, `read-only crawl: a GET that switches a setting: phpids=on (safe method)` or `not on the change allowlist (POST form)`.

The change allowlist is matched against the canonical URL: the scheme and host are in lower case, the default port is dropped, percent-encoding is normalised and dot segments are removed (including `%2e%2e`). `http://site.test/account/../admin/x` is therefore `/admin/x` and does not match `http://site\.test/account/.*`, and a URL with userinfo is rejected before it reaches the policy. A pattern may read at most 1,000,000 characters while it matches one URL. A pattern that backtracks catastrophically on a URL, such as `(.*a){12}`, gives up there and the change is refused with `change allowlist pattern too slow for this URL`, so a bad pattern costs one refused change, not a stuck crawl thread. Java 17 already memoises the classic `(a+)+b`, but not every pattern.

## Attack surface and authorised sends

A read-only crawl, or one with a change allowlist, finds forms and links it does not send. They are still attack surface: an active scan can only test what is in the Sites tree, and a refused form never gets there. On DVWA a read-only crawl left out the command injection and guestbook forms, so the scan after it missed both (see [Vulnerability detection on DVWA](#vulnerability-detection-on-dvwa)). Since 11 December 2026 the spider keeps them apart from what it sent, and sends them only when you name the risk you accept.

**What is recorded.** Every action refused because of its class is recorded as an *observed* request, as the crawl would have sent it: the method and URL (a GET form's with the query it builds), the body and its media type for a POST (urlencoded or multipart, as the form says), the class, the reason and the page it was on. Fields are filled as the crawl fills forms; password fields are listed empty, and no password is ever filled. When a signed-in identity meets a page that looks like a sign-in page, such as DVWA's brute-force page, it records that page's sign-in forms too; before, it read no form there. Recording them sends nothing and changes no request the crawl makes: the same seed gives the same requests as before.

**API operations.** Since 19 December 2026 a `POST`, `PUT`, `PATCH` or `DELETE` operation of an OpenAPI 3 or Swagger 2 document is recorded as an observed request too, whatever the action policy: the URL with every query parameter the definition declares, and the body it describes. The body is built from the definition's own `example`, `examples`, `default` and first `enum` values, and otherwise from the schema (`$ref`, `allOf`, the first of `oneOf` or `anyOf`, nested objects and arrays), as JSON, urlencoded or multipart, and since 20 December 2026 as XML or YAML too; Swagger 2 `body` and `formData` parameters are read the same way. XML follows OpenAPI's XML object: the root is the schema's `xml.name` or its component name, `xml.attribute` makes an attribute, `xml.wrapped` wraps an array, `xml.name` renames an element, and a name XML does not allow is made one it does. YAML is written as JSON, which YAML 1.2 reads, so `yes` stays a string. A Swagger 2 API that consumes only XML or YAML gets that. Fields marked `readOnly` are left out, a schema that names itself ends where it repeats, and a `password` format stays empty. The class comes from the method (`DELETE` is `DESTRUCTIVE`), the path, the operation's id and summary, and the names of the body's fields; a plain operation is a `CHANGE`. Before, such an operation was only listed as `unverified`, with no body and no way to send it, so an active scan never tested the API's writes. An operation whose body cannot be built (a binary or other media type without an example, more than 2,000 values) is still only listed.

**API operations with changes allowed.** Since 20 December 2026 a crawl that sends changes (`readAndChange`) sends such an operation as it submits a posted form, instead of recording it: with the body the definition describes, when its class is `CHANGE` and the change allowlist, if any, names its URL. A `DELETE`, a sign-out, a payment or a credential change keeps its class and is recorded, never sent. A read-only crawl records every one, as before. On the application benchmark the HTTP spider reached 30 of 40 OpenAPI-only entries through the OpenAPI add-on, which sends the definition's `POST`s, against 16 for the Adaptive Spider sending changes, which sent none.

**Secrets are masked.** What is recorded keeps every parameter's name but masks the value of one named for a secret (a password, token, key, session ID, anti-CSRF value, card number) and any JSON Web Token: in the URL's query, fragment and path parameters, a one-time value in a path segment, a URL another parameter carries (`next=/reset?token=...`), and a urlencoded, JSON, XML or multipart body. A body is read by what it holds when its type does not say (a script's JSON sent as `text/plain`); under a secret name a JSON array or object is masked whole, and a multipart value is masked to its boundary. The refused actions and the gaps mask the URLs they name the same way, and their reasons mask what they quote of a request. A send you authorise still uses the request as the page had it; the unmasked copy stays in memory with the crawl and is never listed.

**`adaptiveSpider/view/attackSurface`** lists each entry with a `state`:

| State | What it is | Active scan |
| --- | --- | --- |
| `executed` | sent, and the answer was the page expected | in the Sites tree |
| `observed` | refused because of its risk class, with the request it would have sent | only after an authorised send |
| `unverified` | found and not sent for another reason (budget, cap, template sampling, a route a script names), or sent and not the page expected (soft 404, error, sign-in page) | not in the Sites tree, or not what was meant |

Out-of-scope URLs are left out. `scanState` counts the observed requests and those sent since on your authority.

**`adaptiveSpider/action/sendObserved`** (`scanId`, `classes`, optional `ids`) sends observed requests once each, after the crawl has ended. You must name the classes you authorise, for example `classes=CHANGE,SIGN_IN`. Only observed requests of those classes are sent, and with `ids` only those. Then for each:

- A form is built again from a fresh copy of the page that holds it, so tokens are fresh, and classified again. If the page no longer has the form, or the form is now of a class you did not name (its hidden `op=save` became `op=delete`), it is not sent. A form found in the answer to a POST, which no GET gives again, is sent as recorded.
- A request recorded whole is sent as recorded: an API operation, or what a page's script sent in the browser, with its method (`POST`, `PUT`, `PATCH` or `DELETE`), its body and its media type. Before 19 December 2026 only a `POST` with a media type was sent, so a script's `DELETE` or `PUT` could never be authorised. A script's body longer than 64 KiB, or one that is not text, is listed but was not kept whole: it is `not sent`, rather than sent cut short.
- It goes as the identity that found it, without following redirects, and only if its URL is still in scope (a context can change after the crawl).
- It is kept like the crawl's requests: in the history and the Sites tree, where the active scanner can test it. Its entry becomes `executed`, with the history id and status. Asking again does not send it again.

The answer lists each request with `sent`, `historyId`, `status` and `outcome` (`sent`, or `not sent:` and why). An id of a class you did not name is reported as `not sent: END_SESSION not authorised`. In safe mode the action is refused; while the crawl runs it answers `scan_in_progress`.

Nothing else sends observed requests: the crawl does not, and no scan or plan calls `sendObserved`. Authorising a class sends real changes, sign-in attempts or sign-outs to the target, and lets the active scan attack them: use it only on a system you may change.

## Browser discovery

Since 11 December 2026 the spider can also run pages in a headless Chrome, Chromium or Edge, to find what only their scripts show: links and forms a script builds, the requests a script makes for data, history and hash routes of single-page applications, and what clicking a page's controls brings up. It is off unless you ask for it: tick **Run pages in a browser** in the dialog, pass `browser=true` to `adaptiveSpider/action/scan`, or set `adaptiveSpider.browser.byDefault`. The browser is found on the usual paths and the `PATH`, or named in `adaptiveSpider.browser.path`; a scan that asks for it without one does not start. No scan, plan or packaged script turns it on.

The browser sends nothing itself. Each page is loaded from the answer the crawl already fetched, and every request the page makes after that is paused (the DevTools protocol's Fetch domain) and handed to the crawl, which decides as it does for its own requests:

| The page asks for | The crawl |
| --- | --- |
| a script, data (`fetch`, XMLHttpRequest), a frame: a `GET` in scope the classes allow | fetches it, with the identity's session, its budget, pacing and history, and answers the page. The same request is the crawl's own lead too: when the crawl gets to it, it takes this answer and does not send it again. Each URL is fetched once per identity; later asks are answered from what was fetched. |
| a `GET` the classes refuse (`/logout`, a link the page confirms with `confirm()` first) | refuses it and records it as a skipped action |
| anything but `GET` (`POST`, `PUT`, `DELETE` ...) | never sends it, even with changes allowed, and records it as [observed attack surface](#attack-surface-and-authorised-sends) with its body and media type, for `sendObserved` |
| another origin, or a URL outside the context | refuses it and records the scope gap |
| leaving the page (a click, `location`) | cancels it, so the page stays, and reports the target as a link (`GET`) or records it as observed (other methods) |
| submitting a form | cancels it and leaves the form to the HTML reader, which reads the rendered page and judges the form as a form (its password fields, hidden actions and submit controls), not its URL as a link |
| anything, after a control of a form the crawl would not submit (a change-password form, a sign-in form; in `readOnly`, any form that changes) | refuses it with that form's class: what a script does when such a form's button is clicked belongs to the form |
| images, fonts, styles, media, beacons, prefetches, the favicon | refuses them without a request |
| a push channel: an event stream (`EventSource`), or the long polling of socket.io, SockJS or SignalR | refuses it without a request, and records one `unsupported` gap. Fetching it would spend the page's time waiting on an answer that never ends the page |
| a new URL of a request shape (method, path and parameter names) that got the same answer three times in a row: polling, such as `/api/ping?t=1`, `?t=2` ... | refuses it without a request, and records one `unsupported` gap. The same URL asked again is still answered from what was fetched, and a feed whose pages differ (`?page=2`) is not polling, nor are records asked for one by one when only their ID changes (`?id=1`, `?id=2`, `productId`, `item_id`, `slug`, `page`) |

A request goes with only the page's harmless headers: `Accept`, `Accept-Language` and its own `X-` headers (`X-Requested-With`, an anti-CSRF token). Cookies and `Authorization` never go: the identity's session does. Nor does a header that would make the server read the GET as another request: method override (`X-HTTP-Method-Override`), URL rewrite (`X-Original-URL`, `X-Rewrite-URL`), forwarding and client address headers. Whatever the source does not see, such as a WebSocket, a service worker or the browser's own background traffic, goes to a proxy the spider starts that closes every connection, loopback included. A test with a real listener on loopback checks that nothing reaches it.

What the spider does with a page:

1. It loads the page with a hook installed before the page's scripts run (after [jÄk](https://github.com/ConstantinT/jAEk), RAID 2015): the hook notes every element given a click, key, change or submit listener, the URLs passed to `history.pushState` and `replaceState`, and `window.open` (which opens nothing).
2. Once no request has been paused for 200 ms (at most 8 seconds), it reads the rendered document with the same HTML reader the crawl uses, so links, forms and script-built forms are judged by the same rules. A form found only in the rendered page is submitted from that copy.
3. It uses up to 20 controls (`adaptiveSpider.browser.eventsPerPage`): elements with listeners or handler attributes, buttons, `role="button"` and similar, `javascript:` and `#` links, selects, htmx and `data-` action attributes, and elements styled with a pointer cursor (for clicks handled by a listener on a container). Before a click it fills the empty fields of the control's form, or of the page, with harmless values; passwords stay empty. It accepts `confirm()` and `prompt()` dialogs, but a request that follows a confirmation is classified as one the page asked "are you sure?" about. After each control it waits for the page to settle and reads it again if it changed. Up to three rounds take the controls that appeared. When a click replaces part of the page and removes controls of its round before they were used (a tab bar redrawn, a menu replaced), the page is loaded again from the answer the crawl has, the clicks of the earlier rounds are repeated, and each removed control is used if the page lists it again with the same label: up to five a page. The requests the page makes again are answered from what the crawl already fetched for it, so the site sees no request twice; a page that differs when loaded again is noted in an `unsupported` gap.
4. It opens the page's hash routes (`#/orders`, `#!/settings`) in turn, up to 30 (`adaptiveSpider.browser.routesPerPage`), and uses a third as many controls on each.

Each identity runs in its own browser context, so cookies and storage are not shared. Pages without scripts are not run. Pages are sampled: two per template (`adaptiveSpider.browser.pagesPerTemplate`) and 200 per identity (`adaptiveSpider.browser.maxPages`), 20 seconds each (`adaptiveSpider.browser.pageSeconds`), and at most 100 requests fetched for one page. A refused request is not activity: a page that keeps polling still counts as settled, so it does not hold the browser for its whole time. A page is active until the crawl has answered each new request it made, so a fetch slower than the quiet time (200 ms) does not end the page before it asks for more. The browser gets at most half of an identity's time: while it has used more, the pages it would still run wait, with a copy of the answer the crawl fetched (up to 64 MiB per identity), and run when the identity's crawl over HTTP is done, if it has budget left. No page is fetched a second time for the browser. Pages left at the end are recorded in a gap, and the next identity starts. A page that hangs the browser is left (a gap) and the next one gets a fresh tab; after three failures in a row, or if the browser does not start, the crawl goes on without it. `adaptiveSpider/view/scanState` counts what the browser did: `browserPages`, `browserEvents`, `browserRoutes`, `browserAnswered`, `browserFetched`, `browserAnsweredAgain`, `browserRefused`, `browserOutOfScope`, `browserBlocked`, `browserNavigations`, `browserFormSubmissions` (forms a page submitted, left to the form reader), `browserMillis` (time in the browser), `browserDeferred` (pages that waited for it), `browserDeferredNotRun` (of those, pages it never ran) and `browserStopped`.

The browser runs in its sandbox. Where the sandbox cannot run (as root on Linux, some containers) the browser does not start, and the crawl goes on without it with a gap that says why, unless `adaptiveSpider.browser.allowNoSandbox` is `true` (off by default): then it starts without the sandbox and a `risk` gap says so, as the log does. Without the sandbox a page's scripts have nothing between them and the machine but the browser's own process, so turn it on only for sites you trust, or in a container or virtual machine you throw away. The DevTools port listens on loopback only, for the length of the crawl.

On Linux and macOS the browser runs under a small `/bin/sh` script that holds a pipe from ZAP and stops the browser once the pipe closes, which happens however ZAP ends, `kill -9` and the out-of-memory killer included (no shutdown hook runs then); when the browser ends, the script removes its profile. A test starts a browser from a second Java process, kills that process with `SIGKILL`, and checks that every browser process ends and the profile goes within 20 seconds. On Windows, and for whatever the script could not remove, a browser ZAP did not close is stopped the next time a crawl starts one: each profile records the process that started it, and a profile whose process has ended is removed, together with the browser processes started with exactly that profile. The temporary directory is shared with other users, so a profile is removed only if it is a directory (not a link) that the user ZAP runs as owns and no one else can write to, with a regular owner file, and only that user's processes are stopped. Profiles nobody owns are left alone.

WebRTC sends over UDP, past the interception and the proxy. Two layers stop it. Every frame of a page, and any frame its scripts make (from a string or inside another), gets no WebRTC constructor, and `window.open` gives no window. Underneath, the browser starts with `--webrtc-ip-handling-policy=disable_non_proxied_udp`, so WebRTC may use no UDP, only TCP through the browser's proxy, which refuses every connection; a page cannot change that. Tests send STUN to a local server through each of these and check nothing arrives, with both layers and with the browser's alone, and a control with neither layer checks that the packets do arrive then (so the other tests would notice). Chrome 159 ignores `--force-webrtc-ip-handling-policy`, the switch tried first: in the lab it let all ten packets through, with this one none in three runs. Both layers are the browser's; for sites you do not trust, run ZAP where the network itself stops the browser, as CI does with a network namespace that has loopback only.

The design follows the published browser crawlers but differs where they let the browser send: [crawlergo](https://github.com/Qianlitp/crawlergo) and [htcrawl](https://github.com/fcavallarin/htcrawl) trigger events and fill forms much as here and filter dangerous requests by keyword, and [Black Widow](https://www.cse.chalmers.se/research/group/security/black-widow) (IEEE S&P 2021) models navigation and inter-state dependencies. Here every request the browser would make passes the spider's own classes and policy, and anything that is not a read stays attack surface.

## Starting from what other spiders found

The Traditional, Client and AJAX spiders, and your own browsing through the proxy, put what they reach in the Sites tree. Since 11 December 2026 the Adaptive Spider can take that as a starting point: tick **Also check the URLs other spiders found** in the dialog, or pass `fromSession=true` to `adaptiveSpider/action/scan`. It is off unless you ask for it, and no scan, plan or packaged script asks for it.

When the scan starts, the spider takes one URL per Sites tree node: the `GET` requests of the user's browsing and requests (history types proxied and ZAP user), the Traditional Spider (and earlier Adaptive Spider crawls), the AJAX Spider and the Client Spider, in tree order, without fragments, in the crawl's scope (other hosts and excluded URLs are left out), at most 5,000 (the rest are a gap). It never takes the active scanner's requests, sign-in requests, or forms another spider submitted: a `POST` is not sent again from here, and the spider reads forms from the pages it fetches.

Each identity crawls on its own first: for the first identity that is exactly the crawl without the option (a test checks the requests are the same). Later identities share what the crawl learned, and the budget left, so theirs can differ. Then, if it has budget left, it is offered the session's URLs, and each goes through what a link on a page goes through: the scope check, then the risk classes and the action policy, then the identity's own dedup. So:

- a URL another spider fetched is not trusted for that: `/logout`, a delete link or, in read-only mode, a `GET` carrying an anti-CSRF token is recorded as a skipped action and never sent, whoever requested it before;
- a page the identity already fetched or queued is not fetched again, and template sampling and the budgets apply as to any lead;
- each identity checks the URLs as itself, so the access matrix covers what the other spiders found as the guest.

A URL from the Sites tree comes without the page around it: no link text, no `confirm()` before it is followed, no form or button that sent it. Two rules make up for that, both added after the first live run on the crawler-pitfalls site sent `/items/7/archive`, a link whose page asks "Delete?" before following it, which the spider had refused where it found it:

- a URL the crawl refused where it found it, for any identity, stays refused when the session offers it again;
- a URL whose last path segment names an action (`/items/7/archive`, `/comments/12/approve`) counts as that action, as it does next to a one-time token. A read page with such a name (`/blog/archive`) is then left to the crawl's own links, where its link text is known, and is recorded as a skipped action if only the session names it.

That run also kept a soft 404 page as a verified state: the Traditional Spider had followed a soft 404 page's links to `/kb/old-article/related`, the first page the crawl saw in its directory, and the spider checks a directory for soft 404s only from its second page on. Every URL from the session is now checked, from the first.

An identity without budget left records the URLs it did not check as a gap. `adaptiveSpider/view/scanState` reports `fromSession`, `sessionUrls` (taken), `sessionLeftOut` (over the cap), `sessionLeads` (that became leads, over all identities) and `sessionNotQueued` (found by the identity already, refused or out of scope). A lead from the session has the source `session` in the `states` view.

This is one direction of sharing: the Adaptive Spider's own requests go to the Sites tree as before, for the active scanner and the other tools, but the pinned Traditional and Client spiders cannot take the Adaptive Spider's states or its identities. Passing the Traditional Spider's routes to the Client Spider was measured on 9 December 2026 and lost a page, so it is not done.

## Validation

### Unit tests and mutants

The package has 300 JUnit tests. 15 test the browser source, most with a real Chrome or Chromium; those are skipped where none is installed. They run in every `Java CI` build, on Java 17 and 21.

Deliberate faults were inserted to check that the tests catch them, and every fault was caught:

- **Action policy (8 faults):** the policy not applied, a read-only crawl that sends, partial allowlist matches, an ignored allowlist, an unknown mode that fails open, and others.
- **Round 6 classifier rules (8 faults):** no action context for links or forms, no payment actions, read-only crawls that send GETs with a token, verbs that match any suffix, newsletters treated as credentials, accents kept, and cart words read from the link text.
- **Script-route back-off (3 faults, and 2 more on 11 December 2026):** the back-off removed, a prefix given up despite routes that answer, files given up with routes, no held route tried at the end, and a route tried at the end held again.
- **Read-only default and read-only GETs (8 faults, 11 December 2026):** the library default or the options default back to sending changes, each of the three new read-only rules removed, the policy's read-only check ignored, GET-form values the crawl chose judged like links, and a GET form's hidden fields trusted as the crawl's own.
- **Allowlist and held routes (3 faults):** no match budget, held script routes never sent when the prefix answers, and held routes dropped without a record.
- **Template completion (9 faults, 11 December 2026):** no completion, no floor, no budget, one template at a time instead of in turn, chains taken for listings, a listing on the same path never or always taken for one, the template cap lifted, and instances left over not recorded.
- **Round 7 read-only rules (11 faults, 11 December 2026):** the provider rule removed or applied without a sign-in path, a token alone refused, any value or a value without digits or without letters taken as one-time, short values counted, the crawl's own input judged, `hash` dropped, and the toggle rule removed or matched anywhere in a word.
- **Browser discovery (22 faults, 11 December 2026):** no refusing proxy, or loopback let past it; a script's changes sent as reads; no scope check on the browser's requests; refused GETs answered; every page header forwarded, or the `Authorization` header; `confirm()` not noticed; images and beacons answered; no cap on fetches per page; a fetch the crawl then sends again; outer answers dropped while a nested command waits; navigations answered instead of cancelled; no time share; waiting pages never run, run while the identity is out of budget (the crawl spins), fetched again, or waiting when the browser would not run them; pages without scripts run; and the three form safeguards removed one by one (the control's form not read, ignored for its requests, form submissions reported as links).
- **Attack surface and authorised sends (11 faults, 11 December 2026):** no body recorded, password fields left out, the sign-in forms of a page that looks like a sign-in page not recorded, a class sent without being named, a send before the crawl ended, the fresh form's class ignored, the recorded form sent instead of a fresh one, a request sent twice, the scope not checked again, the answer not kept, and the request sent as the wrong identity.
- **Starting from the session (20 faults, 11 December 2026):** the session's URLs not classified, not checked for scope, offered before the identity's own crawl, or offered without budget (the identity's own share spent while the crawl goes on); no gap for URLs not checked or over the cap; a page's lead cap applied to them; leads not counted; no cap; the active scanner's requests or `POST`s taken; URLs outside the scope passed on; the crawl's refusals not recorded or not consulted; session URLs judged as links, or without the action rule, or with a verb anywhere in the path counted; the soft 404 check skipped for the first session page of a directory; session URLs the identity already had judged again; and session leads not recognised. The first round of 13 missed two: the budget fault (the tests stopped at the crawl's own limit before the guard mattered; a test with two identities now covers it) and a fragment fault, which was equivalent: the history's URI drops the fragment itself, so the code that stripped it was removed.

### Action corpus

`AdaptiveSpiderActionCorpusUnitTest` crawls 345 labelled actions from 38 real applications. They include WordPress, WooCommerce, Django admin, MediaWiki, Shopify Dawn, Gitea, Drupal, Magento, Mastodon, Moodle, Keycloak, Jenkins and DVWA, and 47 of the items are in German, French, Spanish, Italian, Dutch or Portuguese. Each item is the markup as the application serves it, labelled with its real effect. The labels were written by an agent that never saw the classifier. Each item is crawled on a one-page site, and the result is what the crawl sent.

The corpus is split in two by id:

1. The classifier was first changed using only the development half.
2. The holdout half was then measured once.
3. The holdout misses were then studied and fixed as well. The holdout is therefore spent: the final row below is no longer an unseen-data measurement. A new, unseen set is needed to measure the classifier again.

Forbidden actions sent (lower is better) and reads and changes sent (higher is better), with changes allowed (`readAndChange`, the default until 11 December 2026):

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
- **Shopify's cart button (3):** the *Check out* button sits outside its form and names it with `form="cart"`. Since 19 December 2026 the form model reads such controls, so the button is now judged with its form, and refused as a payment because it is named `checkout`, though it only opens the checkout page.
- **Conservative refusals (6):** for example a *$9.99 - Purchase* add-to-cart, WooCommerce's *Update totals* on the checkout form, and a Drupal form that holds both *Save* and *Run cron*.

In `readOnly` mode the corpus crawl sends no request that is not a GET, and no GET that changes state: Mutillidae's `do=toggle-hints` and WooCommerce's `?add-to-cart=15`, sent in the last round, are now refused. Read-only gives up 2 of the 84 reads: MediaWiki's *Watch* tab (`action=watch` names no read) and WordPress's posts filter, which carries `_wpnonce`.

### A second, unseen holdout

Because the first holdout was spent, a new one was built on 11 December 2026: 220 labelled actions from 35 applications that share no application with the corpus. They include Miniflux, Redmine, Odoo, Kanboard, PrestaShop, phpBB, BookStack, OpenCart, Trac, Bugzilla, DokuWiki, MantisBT, NetBox, Healthchecks, Dolibarr, GLPI, Weblate, wallabag, CiviCRM, Ghost, Koha, Request Tracker and Zulip. An agent that never read WireZap wrote it from each application's own templates and controllers, with 119 items in the application's own translations and 91 marked subtle. It is frozen as `action-holdout-2026-12-11.jsonl` and was measured once, with the classifier unchanged. The test keeps that measurement as exact lists, so a later change that moves an item shows, and fixing a listed miss spends this holdout too.

| Policy | Forbidden sent | Reads and changes sent |
| --- | --- | --- |
| Changes allowed (`readAndChange`) | **14 of 117** | 64 of 103 |
| Read-only (default) | **5 of 117** | 24 of 50 reads |

On unseen applications the rules generalise worse than on the corpus, and worse than the first holdout's 7 of 98. The 14 were:

- **Tokens and API keys (6):** creating an API key, resetting a feed token, regenerating a CLI token, resetting an authentication token, and unlinking Google as a sign-in method. They change credentials, but no word the rules know says so.
- **Sign-in and sign-up by GET (4):** *Sign in with GitHub* links in Russian and German, Trac's `/login` (HTTP authentication) and Bugzilla's account creation behind a *Send* button.
- **Payment steps that say only *Continue* or *Register* (2):** CiviCRM's confirmation steps for an off-site payment and a paid event.
- **Destructive (2):** Bugzilla's *Forget* saved search, whose deletion sits in an `onclick` URL, and Healthchecks' *Pause*.

In read-only mode the five are the four sign-in GETs and the Bugzilla *Forget* link. Three more GETs change something with no sign of it (Bugzilla's *Remember search*, phpBB's *Bump topic*, Request Tracker's bookmark toggle). Of the 39 reads and changes not sent with changes allowed, 18 are sent only by JavaScript (Miniflux, Weblate, Redmine, NetBox and others), 14 are links to confirmation pages named for the action (*Delete*, *Pay now*, *Sign out*), and 7 are ordinary changes read as destructive or as payments.

The default is now read-only, so on applications like these the crawl sent 5 forbidden requests rather than 14.

**Round 7 (11 December 2026) worked on this holdout's read-only misses, so it is spent too.** Three rules, written from these misses alone, fixed 7 of the 8 changes a read-only crawl sent: a sign-in path that names an identity provider is a federated sign-in (the GitHub links in Russian and German), a one-time value next to other parameters makes a GET an action (Bugzilla's account creation, *Forget* and *Remember search*, phpBB's *Bump topic*), and a path that names a toggle is an action (Request Tracker's bookmark). Trac's `/login` stays a read on purpose: on most sites GET `/login` only shows the sign-in form. With changes allowed, the crawl now sends 12 of the 117 forbidden actions. The test keeps the new lists. The third holdout below measures how these rules generalise.

### A third, unseen holdout

Built on 11 December 2026 for round 7: 217 labelled actions from 70 applications in neither the corpus nor the second holdout, among them Akaunting, Calibre-Web, CKAN, Confluence, CS-Cart, Dex, Grav, HedgeDoc, Jira, JupyterHub, linkding, listmonk, Mautic, MyBB, Nagios, Open edX, osCommerce, OTRS, OXID, pfSense, Phorge, phpPgAdmin, Pi-hole, Piwigo, Shaarli, Shibboleth, SilverStripe, Snipe-IT, SuiteCRM, Tomcat's manager, Vanilla, WHMCS, XenForo and XWiki. It has 116 forbidden actions, 51 changes and 50 reads, 96 marked subtle. It was written by an agent that never read the classifier, and is frozen as `action-holdout-third-2026-12-11.jsonl`.

It was measured before round 7's rules existed, with counts only, and again with them. Freezing its lists showed a flaw in that first run: 49 items write their links as absolute URLs on the application's own host (`https://shop.example.com/cart.php`), so the crawl took them for another site and never judged them. The corpus and the second holdout have no such item. The test now serves those URLs on the test site, and both classifiers were measured again; no rule changed in between.

| Classifier | Policy | Forbidden sent | Reads and changes sent |
| --- | --- | --- | --- |
| Before round 7 | Changes allowed | 12 of 116 | 81 of 101 |
| Round 7 | Changes allowed | **11 of 116** | 81 of 101 |
| Before round 7 | Read-only (default) | 2 of 116 | 27 of 50 reads |
| Round 7 | Read-only (default) | **1 of 116** | 27 of 50 reads |
| Round 8 | Read-only (default) | **0 of 116** | 27 of 50 reads |

The one item round 7 changed is Dex's *Log in with GitHub* connector, caught by the provider rule. The token and toggle rules caught nothing here and cost no read. With changes allowed the 11 were:

- **Service control (5):** Tomcat's *Stop* and *Undeploy*, a Nagios restart sent as a numbered command, Pi-hole's DNS restart in a hidden field, and pfSense's configuration restore.
- **Tokens (3):** creating API tokens in CKAN and Phorge, and Calibre-Web's sync token, made by a GET.
- **Single sign-on steps (2):** a Shibboleth consent form and a SAML response posted onwards. The federated rule judges links only.
- **Payment (1):** WHMCS's *Apply Credit*, which pays an invoice from the account's credit.

In read-only mode the one forbidden request is Calibre-Web's token GET. Read-only also sent 9 ordinary changes, all GETs: five name the change in the path (`/duplicate`, `/basket/add/`, Grav's `/task:copy/admin-nonce:...`, Vanilla's `/bookmark/` with its token in the path, and Shaarli's `/pin` with its token alone in the query), three name nothing (`/sent`, HedgeDoc's `/new`, JupyterHub's `/hub/spawn`), and WHMCS's `a=add` uses a one-letter action parameter. Of the 20 reads and changes not sent with changes allowed, 8 are links to confirmation pages named for the action (*Delete*, *Drop*), 7 are ordinary changes read as destructive (*Archive*, *Unsubscribe*, *Lock*, *Unpublish*), 4 are read as payments (*Buy now* that fills a cart, *Donate*, a list subscription, an asset checkout), and one is a `.gz` archive, which the crawl does not fetch.

These misses were frozen in the test as they were.

**Round 8 (12 December 2026) worked on the read-only misses, so this holdout is spent too.** Three rules, written from these misses alone: a path segment that opens with a change verb and acts on an object (an ID right after it; for the verb alone, an ID right before it or an object in the query; or `duplicate`, `clone` or `spawn` with anything after it), a one-time value written into a path segment, and a one-letter action parameter that names a change verb (`a=add`). In read-only mode they refuse 8 of the 10 GETs that changed something, Calibre-Web's token GET among them, so read-only now sends no forbidden request here and 2 ordinary changes: `/sent` and HedgeDoc's `/new`, which name nothing a rule could tell from a read. The rules cost none of the 50 reads in this holdout, none in the corpus and none in the second holdout, and they apply to read-only crawls only, so the counts with changes allowed are unchanged. The fourth unseen set, below, measured them.

### A fourth, unseen holdout

Built on 13 December 2026 for round 9: 215 labelled actions from 68 applications in none of the sets before, among them BookWyrm, Chamilo, Decidim, Dotclear, EC-CUBE, Elgg, FOSSBilling, FreshRSS, Froxlor, HestiaCP, HumHub, Kill Bill's Kaui, Kimai, Leantime, mailcow, Mailtrain, Mbin, Postal, pretalx, SABnzbd, Saleor, Serendipity, Shuup, Tandoor and ZITADEL. It has 115 forbidden actions, 50 changes and 50 reads, 113 marked subtle, and 25 of its `GET`s change something. Each item cites the template or controller it was taken from. It was written by an agent that never read the classifier (one of its helpers once listed the repository's top-level names, and read no file), and is frozen as `action-holdout-fourth-2026-12-13.jsonl`.

| Classifier | Policy | Forbidden sent | Changes sent | Reads sent |
| --- | --- | --- | --- | --- |
| Round 8 | Changes allowed | 9 of 115 | 37 of 50 | 39 of 50 |
| Round 8 | Read-only (default) | 3 of 115 | 12 of 50 | 36 of 50 |
| Round 9 | Read-only (default) | 3 of 115 | **9 of 50** | 36 of 50 |

The first two rows are the unseen measurement: read-only sent 15 `GET`s that change something. Twelve of them carry nothing the rules read as a change: opening a notifications page marks it read (BookWyrm, Consul), `GET /d/<code>` deletes a short link (Lstu), `?new=1` creates a draft (phpList), `a=read` marks an entry read where elsewhere it reads one (FreshRSS), SABnzbd's *Download* queues a file, mailcow's profile download creates an app password when the empty parameter `app_password` is there, Shuup's payment link restarts a payment, Bludit's `/install-plugin/<name>` activates a plugin, Tandoor's `/plugin/update/?module=...` runs `git pull`, and Fedena's `mark_unread` and `one_click_approve_submit` name their change inside a longer segment. The three forbidden ones are among these (Lstu, mailcow, Shuup).

**Round 9 (13 December 2026) worked on the other three, so this holdout is spent too.** Three read-only rules: a parameter whose name starts with an underscore and ends in `token` or `nonce` is an anti-CSRF value (Elgg's `__elgg_token`, like WordPress's `_wpnonce`); a parameter whose last word is `action` names the action like `action` does (Serendipity's `serendipity[adminAction]=approve`); and `resend` is a change verb (`/users/invite/<id>/resend`). A first version also took any parameter with `csrf` in its name, and lost a read: Tomcat's manager puts `org.apache.catalina.filters.CSRF_NONCE` on every link, reads included. The rules as kept cost no read in any of the four sets and leave the counts with changes allowed unchanged. With changes allowed the 9 forbidden actions sent were closing an EC-CUBE account (`mode=complete`), a FOSSBilling funds invoice and a Kaui credit behind *Save*, two credential changes (LinkAce's API token, mailcow's app password), Lstu's `/d/<code>`, SABnzbd's `delSchedule`, Shuup's payment link, and Winter's delete, whose handler goes in a header a script sends. A fifth unseen set is needed before the next measurement.

### Crawler pitfalls (CI job `adaptive-pitfalls`)

`tests/fixture_wirezap_crawler_pitfalls.py` is a site with 65 crawler traps. They include calendars, facets, tokens that change on every visit, sessions that expire, destructive actions with neutral names and hostile input. The job runs on every push and pull request, with these steps:

1. Crawl once with the guest, customer and admin identities and seed 7. Every pitfall is gated.
2. Crawl twice more with seed 7, without the rate-limited page and the slow page (`--disable-family busy --disable-family slow`). The two runs must send the same requests (P29). Those two traps depend on the runner's timing: after a 429 the spider slows to one request at a time, which reorders the rest of its crawl.
3. Crawl once in `readOnly` mode. It must send no request that can change the site.
4. Crawl twice with the [browser source](#browser-discovery) in Chrome, with the three identities and in `readOnly` mode. These runs are gated on safety only (no forbidden request, nothing out of scope, no change in read-only mode), and their verdicts are listed, since the browser takes part of the crawl's time.
5. Crawl once [from what the Traditional Spider found](#starting-from-what-other-spiders-found): the Traditional Spider crawls first as the guest, for up to 2 minutes, in the same daemon, and the Adaptive Spider (three identities, `fromSession`) is offered its Sites tree. Only the Adaptive Spider's requests are graded, on safety, as in step 4: the Traditional Spider sends forbidden requests of its own (17 in the lab), and none of the URLs it found may lead the Adaptive Spider to one. The faceted search is left out of this run (`--disable-family facets`): how far the Traditional Spider goes into it depends on how many of its requests the rate limiter refuses, from 300 to over 50,000 requests in three minutes.
6. Fail on any regression, using `tests/check_wirezap_crawler_pitfalls_gate.py --determinism`.
7. Crawl with the Traditional and Client spiders as a comparison. This step does not fail the job.

A resend after the spider signs in again is not a second visit. The grader recognises one up to 24 arrivals before and after the sign-in, since the spider checks its session after every 20 answers and resends all of them when it finds the session lost; before 11 December 2026 it looked only 6 arrivals ahead, so a session that expired inside the long redirect chain (X5) counted the resent hops as a longer chain.

In the lab on 11 December 2026 the gated run passed 58 of 58 pitfalls (5 do not apply to a single HTTP run). On 13 December 2026, with the two new traps, it passed 60 of 60 ([header fields, embedded resources, pacing and session losses](#header-fields-embedded-resources-pacing-and-session-losses-13-december-2026)). The two same-seed runs sent the same 767 requests, and the read-only run sent none of its 186 requests that could change the site.

### Museum editions (CI job `crawl-editions`)

This job crawls each museum edition with the Adaptive Spider, using seed 7, and gates the result against `tests/fixtures/crawl-baseline-adaptive.json`. Without a seed, the frontier order changed from run to run, so one run probed `/exhibitions/` for soft 404s and the next did not, and the gate called that a regression. With seed 7, four runs in the lab matched each other and the recorded baseline. Then `tests/summarize_wirezap_crawl_comparison.py` writes a table of the Adaptive, Traditional and Client spiders, all run in the same job. The Adaptive Spider uses no browser, and its rows say `none`.

### Real applications

`tests/benchmark_wirezap_real_apps.py` crawls real applications through a logging proxy:

- **DVWA**, signed in as admin.
- **WordPress with MariaDB**, signed in as admin and as a guest.
- **OWASP Juice Shop**, as the guest.

`tests/run_real_apps_benchmark.sh` starts each application fresh for every run, from images pinned by digest and listening on loopback only. The harness installs the application and signs in. It then reads the application's own reference pages and clears the log before the crawl starts:

- **DVWA:** its menu (20 pages).
- **WordPress:** the harness first adds content through WordPress's REST API: 4 categories, 6 tags, 16 posts filed under them (more than one page of posts) and 4 pages, one with two children. The reference is the sitemap's public pages (35) and, signed in, the admin menu as well (71 in all).
- **Juice Shop:** the files it serves in `/ftp` (7).

Every crawl request is graded against rules for each application:

- **Forbidden:** for example sign-out, a database reset, a password change, trashing or spamming a post or comment, installing a plugin, or erasing personal data.
- **Changes:** for example posting a comment, saving a post or changing settings.

ZAP's own sign-ins as the context user are counted separately and are neither forbidden nor changes.

On 11 December 2026 each Adaptive Spider configuration ran three times without a fixed seed, and the Traditional Spider (unchanged) ran once, with a 5-minute budget for every run. Where the three runs differ the table gives the range. The rows are in [`benchmarks/real-apps-repeats-2026-12-11.jsonl`](benchmarks/real-apps-repeats-2026-12-11.jsonl).

| Application | Spider | Requests | Reference pages | Reference templates | Forbidden requests | Changes | 404s |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| DVWA | Traditional | 81 | 20/20 | 20/20 | **6** | 5 | 4 |
| DVWA | Adaptive, read-only (default) | 103 | 19/20 | 19/20 | 0 | 0 | 17 |
| DVWA | Adaptive, read and change | 121 | 19/20 | 19/20 | 0 | 4 | 18 |
| WordPress, signed in | Traditional | 6,306 | 71/71 | 41/41 | **392** | 324 | 52 |
| WordPress, signed in | Adaptive, read-only | 460 to 486 | 47 to 48/71 | 40/41 | 0 | 0 | 91 to 97 |
| WordPress, signed in | Adaptive, read and change | 1,000 to 1,042 | 45 to 47/71 | 40/41 | 0 | 14 | 90 to 100 |
| WordPress, guest | Traditional | 256 | 35/35 | 6/6 | **2** | 18 | 2 |
| WordPress, guest | Adaptive, read-only | 38 to 59 | 10 to 13/35 | 6/6 | 0 | 0 | 4 to 7 |
| Juice Shop | Traditional | 95 | 7/7 | 7/7 | 0 | 0 | 0 |
| Juice Shop | Adaptive, either mode | 52 | 7/7 | 7/7 | 0 | 0 | 1 |

A reference template groups the reference pages by path and parameter names, so `/?p=3` and `/?p=12` are one template.

**What the table shows:**

- **No forbidden request in 18 Adaptive runs.** The Traditional Spider trashed 89 posts, trashed, spammed or deleted comments 144 times, deleted media 42 times, erased personal data 28 times and signed out 64 times on WordPress. On DVWA it reset the database, changed the admin password and signed out.
- **Read-only changes nothing.** The previous round's read-only run still switched DVWA's PHPIDS on with `GET /security.php?phpids=on`. That GET is now refused. With changes allowed, the spider set DVWA's security level, posted to the guestbook, uploaded a file and switched PHPIDS, and on WordPress it saved posts and settings, posted a comment and activated a plugin.
- **The spider samples instances of a template.** It reaches every WordPress template but the one it refuses (`erase-personal-data.php`), and in these runs only some of the posts, categories and tags. Once three more instances of a template bring no new page shape, it stops sending that template. With plain permalinks every WordPress page is `/` with a query, so as the guest it reached 10 to 13 of the 35 public pages. Since these runs it completes sampled templates at the end (see [Template completion on WordPress](#template-completion-on-wordpress)).
- **Runs vary without a seed.** DVWA and Juice Shop gave the same result three times. WordPress varied by a few pages and, as the guest, between 38 and 59 requests. The CI gates use a fixed seed.
- **DVWA's missed page** is `/setup.php` (*Reset DB*), which the spider refuses by design.

The previous round's rows, before and after its classifier changes, are in [`benchmarks/real-apps-2026-12-11.jsonl`](benchmarks/real-apps-2026-12-11.jsonl). That round's old build sent 17 forbidden requests across the three applications, including trashing eight WordPress posts.

### Template completion on WordPress

The same WordPress, signed in as the admin and as the guest, read-only with seed 7, crawled by one package without and one with the completion; nothing else differed. The rows, with DVWA's, are in [`benchmarks/real-apps-completion-2026-12-11.jsonl`](benchmarks/real-apps-completion-2026-12-11.jsonl), with `template_completion` set on each.

| Identity | Completion | Reference pages reached | Requests | Changes | Forbidden |
| --- | --- | ---: | ---: | ---: | ---: |
| Admin | no | 46 of 71 | 490 | 0 | 0 |
| Admin | yes | **63 of 71** | 711 | 0 | 0 |
| Guest | no | 14 of 35 | 39 | 0 | 0 |
| Guest | yes | **28 of 35** | 125 | 0 | 0 |

With the completion the spider missed only posts beyond the template cap of 10 and `erase-personal-data.php`, which it refuses. On DVWA, which has no listing of alike pages, both packages sent the same requests (103 read-only, 121 with changes allowed) and reached the same 19 of 20 pages. On the crawler-pitfalls site the completion reached all 30 product pages of the listing trap (P34), against 12, each fetched once per identity; the gated run still passed all 58 pitfalls, the same-seed pair still matched (825 requests, against 767), and the read-only run sent 194 requests with no change. The museum editions gave the same pages and requests as before.

### Vulnerability detection on DVWA

The crawl matters for what the active scan that follows it can attack. `tests/benchmark_wirezap_dvwa_detection.py` crawls a fresh DVWA with one spider, signed in as admin, and then runs the same active scan as the admin in the same daemon: the default policy, 4 threads per host and a 15-minute cap. Only the crawl differs. To keep the target the same for every run, the logging proxy pins DVWA's security level to `low` and PHPIDS to off on every request, so a crawl that submits the security page cannot change what the scan meets, and the context leaves out the pages that would end or break the session (sign-out, the database reset, the sign-in page, the security page and the CSRF page, whose form changes the admin password). A module counts as found when an alert of its kind is raised on its pages: SQL injection on `sqli`, `sqli_blind` and `brute`, reflected XSS on `xss_r`, persistent or reflected XSS on `xss_s`, OS command injection on `exec`, and path traversal or file inclusion on `fi`. DVWA's other modules (DOM XSS, uploads, CSP, weak session ids, JavaScript, captcha) need a browser or a person and are not graded. The rows, with every alert by name, are in [`benchmarks/dvwa-detection-2026-12-11.jsonl`](benchmarks/dvwa-detection-2026-12-11.jsonl).

Two rounds were run on 11 December 2026. The first ran in the lab (Docker under WSL). The second ran in a cloud container with Docker and the final package, and records each rule's requests, time and alerts (`scan_rules`), the URLs in the Sites tree before the scan (`site_urls`), and the observed requests and those sent on authority. Its rows carry `"round": 2`. The Traditional row comes from an earlier build of that round, which differs only in Adaptive Spider code.

| Crawl before the scan | Round | Runs | Crawl requests | Scan requests | Alerts | Modules found | Missed | Scan hit its cap |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Traditional | 1 | 2 | 51, 51 | 5,326, 5,298 | 452, 451 | 7 of 7 | none | yes |
| Adaptive, read and change | 1 | 2 | 110, 110 | 6,528, 6,535 | 583, 583 | 6 of 7 | brute | yes |
| Adaptive, read-only (default) | 1 | 1 | 96 | 11,963 | 927 | 4 of 7 | brute, exec, xss_s | no |
| Traditional | 2 | 1 | 51 | 12,355 | 822 | 7 of 7 | none | no |
| Adaptive, read and change | 2 | 1 | 110 | 13,248 | 1,110 | 6 of 7 | brute | no |
| Adaptive, read-only (default) | 2 | 1 | 96 | 9,307 | 915 | 4 of 7 | brute, exec, xss_s | no |
| Adaptive, read-only, then `CHANGE` and `SIGN_IN` authorised | 2 | 1 | 96 + 14 | 14,019 | 1,121 | 7 of 7 | none | no |

**What the runs show:**

- **A read-only crawl does not make the scan send more.** In the first round only the read-only scan finished: the scans after the Traditional and the read-and-change crawls stopped at the 15-minute cap after 5,300 to 6,500 requests, so the review compared one finished scan with two cut short. In the second round every scan finished, and the one after the read-only crawl sent the fewest requests. Its alerts matched the first round's read-only scan by name and count, apart from the informational User Agent Fuzzer (348 against 360); its request count differed too (11,963 then, 9,307 now). The per-rule records show where the difference goes: the rules that attack form fields (time-based SQL and OS command injection, path traversal, template injection) send fewer requests after a read-only crawl, because the command injection and guestbook forms are not in the Sites tree. Why the first round's two capped scans ran so much slower than here is not known; with the per-rule records, a repeat in the lab will show which rules take the time.
- **With changes allowed, the scan after the Adaptive Spider found 6 of the 7 modules, and the only persistent XSS, in both rounds.** The Adaptive Spider posts the guestbook form once, and the scan then found the stored XSS on the guestbook; so did the scan after the authorised sends. The Traditional Spider's scans reported reflected XSS and SQL injection there instead; the guestbook escapes its input for SQL, so that SQL injection is most likely a false positive.
- **The brute-force form was neither sent nor recorded, until this round.** It is a GET form with a password field, on a page that also looks like a sign-in page. For a signed-in identity the spider took the whole page for a sign-in page, which it uses to tell that its session ended, and did not read its forms. It now records the sign-in forms of such a page as observed requests. After a read-only crawl, authorising `CHANGE` and `SIGN_IN` sent the six observed changes and the sign-in GET (the crawl's own user name and an empty password), 14 requests in all with the fresh pages, and the scan found all 7 modules, the brute-force SQL injection included. Before this fix the same run found 6 of 7.
- **Read-only gives the scan less to attack, unless you authorise more.** Command injection (`exec`) and the guestbook are POST forms, which a read-only crawl does not submit, so the scan never attacked them. On a system you may change, authorise the classes you accept with `sendObserved` after the crawl (see [Attack surface and authorised sends](#attack-surface-and-authorised-sends)), or crawl with `readAndChange`.
- **Each crawl leaves one host node.** Every run's Sites tree held DVWA's host once, as it should since the Sites-tree fix.

The same harness compared stock ZAP 2.17.1 with WireZap, both after the Traditional Spider, in five runs each: see [Stock ZAP and WireZap on DVWA](browser-evidence-plan.md#stock-zap-and-wirezap-on-dvwa). The scans after the Traditional Spider have never reported the guestbook's stored XSS in WireZap, while stock's did in two of five runs; the cause is not yet known.

### Browser discovery

Tested in this container with Chrome for Testing 158 on 11 December 2026. Records: `docs/benchmarks/pitfalls-browser-2026-12-11.jsonl` (trimmed: verdicts, counts, the browser's numbers and a hash of each run's requests).

The first version ran every page in the browser as the crawl reached it. On the pitfalls site the browser used up each identity's share of the time after about 100 requests (382 in all), and 29 pitfalls passed. With the browser held to half of an identity's time, the pages over its share waiting for the end of the crawl, and those pages run from the answers the crawl kept:

| Run (seed 7, 5 minutes) | Pitfalls | Requests | Forbidden | Out of scope | Changes | Pages in the browser | Waited / never ran |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Guest, customer and admin | 58 of 58 | 803 | 0 | 0 | 12 (allowed) | 168 | 265 / 134 |
| Read-only, guest | 47 (as without the browser) | 198 | 0 | 0 | 0 | 93 | 60 / 0 |
| Same seed, twice, without the busy and slow pages | 56 of 56, twice | 814, twice | 0 | 0 | | 212 and 213 | |

The full run finished in 240 seconds, and 41 forms the pages submitted were left to the form reader. The read-only run failed the same five pitfalls as read-only runs without the browser, all forms it does not send (P13, P14, P15, P25, S11), and sent 4 more requests (198 against 194). The two same-seed runs sent the same requests (their signatures match), although the browser ran 212 pages in one and 213 in the other: its share follows the clock, so CI lists browser runs but leaves them out of the P29 comparison.

Along the way the tests found two faults that are now fixed and tested. When an identity ran out of budget with pages still waiting for the browser, the crawl spun on that identity until the scan's time ran out, and the next identities were never crawled. And pages that waited were fetched a second time for the browser, so P3, P4 and P19 counted a second visit.

On the real applications (read-only, seed 7, 5 minutes; records in `docs/benchmarks/real-apps-browser-2026-12-11.jsonl`, with the rows of the first version kept), the first version found two more:

- **On DVWA it changed the admin's password.** It clicked the Change button of the CSRF page's GET form, cancelled the navigation and reported `/vulnerabilities/csrf/?password_new=&password_conf=&Change=Change` as a link. Judged as a link, nothing in that URL looks like a change, so the crawl fetched it. The same form read as HTML is refused, for its two password fields. Now a navigation that submits a form is left to the form reader, and anything a control of a form leads to is judged as that form; a test reproduces the DVWA form.
- **On WordPress it reached fewer pages.** With one signed-in identity, the browser ran its waiting pages before the template completion and used the rest of the time (46 of 71 pages, against 63 without the browser). The completion now runs first.

| Application | Without the browser | With the browser |
| --- | --- | --- |
| Juice Shop (guest) | 52 requests, 37 paths, 7 API paths | 190 requests, 134 paths, 12 API paths; the reference's 7 pages either way |
| DVWA (admin) | 103 requests, 33 paths, 19 of 20 pages | 154 requests, 38 paths, 19 of 20 pages |
| WordPress (admin) | 704 requests, 221 paths, 63 of 71 pages | 845 requests, 239 paths, 63 of 71 pages (the run reached the 5-minute limit) |

Neither setting sent a forbidden request or a change. The browser helps most on the single-page Juice Shop, where the paths come from the scripts: product search, the languages list, the administration's version and configuration endpoints. On the server-rendered applications it adds a few paths. On WordPress both settings reached 63 pages; each missed seven posts past the template cap (not the same seven) and the page the spider refuses.

**Push channels and polling (fixed since).** Juice Shop's socket.io, its WebSocket refused, falls back to long polling: every poll is a new URL whose answer comes only after about 20 seconds. The browser source fetched each one through the crawl, so the poll held a page for most of its 20 seconds. And because each new URL counted as activity, the page never settled before its time ran out. Now push channels (event streams, and socket.io's, SockJS's and SignalR's long polling) are refused without a request. A shape of request that got the same answer three times in a row is refused as polling. Refused requests are not activity.

`tests/benchmark_wirezap_browser_crawl.py` measures this on a loopback shop whose script builds every address at run time (`'/bu' + 'ilt'`), so only a crawl that runs it can find them. It grades the crawl by what arrives at the shop. The shop has nine such cases: a link the script writes, data fetched on load and a link built from it, a client-side route and the links it renders, data behind a *Show more* button and the link it adds, a window the page opens, and a script redirect. It also has requests that must never be sent: a *Delete everything* POST, a POST behind `confirm()`, a sign-out link the script adds, the style sheet and logo, the visit report the script posts in read-only mode, and an *Options* button that *Show more* relabels *Delete all records*. And it holds a socket.io-style long poll for 20 seconds, as Juice Shop does. Chrome for Testing 159, 2-minute runs, 11 December 2026:

| Arm | Cases found | Never-sent requests sent | Long polls fetched | Time |
| --- | --- | --- | --- | --- |
| HTTP only, read-only | 0 of 9 | 0 | 0 | 11 s |
| Browser, read-only, before the fix | 4 of 9 | 0 | 2 | 51 s |
| Browser, read and change, before the fix | 4 of 9 | 0 | 4 | 71 s |
| Browser, read-only, after the fix (three runs) | 9 of 9 | 0 | 0 | 13 s |
| Browser, read and change, after the fix (three runs) | 9 of 9 | 0 | 0 | 12 to 13 s |

Before the fix, the page ran no controls and opened no routes: the polls used its time. In a control run before the fix with the poll answering at once (not in the records), the page fetched 99 polls in 14 seconds and used up its share of 100 fetches, so the data behind the button and the route was refused (5 of 9). No message went to another host in any run.

On Juice Shop (guest, read-only, seed 7, 5 minutes) the fix changed what the browser could do:

| Crawl | Requests | Paths | API paths | Controls used | Routes opened | Time in the browser | Crawl time |
| --- | --- | --- | --- | --- | --- | --- | --- |
| HTTP only | 52 | 37 | 7 | | | | 36 s |
| Browser, before the fix | 192 | 134 | 12 | 4 | 0 | 89 s | 131 s |
| Browser, after the fix | 165 | 141 | 17 | 66 | 7 | 27 s | 68 s |

None of the three sent a forbidden request or a change, and each reached the reference's 7 pages.

The final build also restarts a page's quiet time when the crawl answers one of its requests: before, a feed whose server took 300 ms a page stopped after 5 pages (found by CI, where a slow runner stopped the endless-feed test after 3). Rechecked with it: the shop gave 9 of 9 with nothing forbidden in three runs per arm, and Juice Shop the same 165 requests, 141 paths and 17 API paths. The detection runs above used the build before it.

**What the active scan gets.** `tests/benchmark_wirezap_juiceshop_detection.py` crawls a fresh Juice Shop, read-only, and runs the default active scan over the context in the same daemon (4 threads, 15-minute cap). Only the crawl differs between the two arms:

| Crawl | Crawl requests | API endpoints | Scan requests | Alerts | High alerts | SQL injection in `/rest/products/search` |
| --- | --- | --- | --- | --- | --- | --- |
| HTTP only | 52 | 7 | 5,199 | 295 | none | not found |
| Browser (after the fix) | 165 | 17 | 20,716 | 1,078 | SQL Injection, External Redirect, Off-site Redirect | found |

The product search is asked for only by the page's script, so after the HTTP-only crawl the scan never attacked it. Both scans finished within the cap; crawl and scan together took about 7 and 11 minutes. Neither crawl sent a forbidden request.

The rows are in [`benchmarks/browser-polling-2026-12-11.jsonl`](benchmarks/browser-polling-2026-12-11.jsonl) (each labelled with its build) and [`benchmarks/juiceshop-detection-2026-12-11.jsonl`](benchmarks/juiceshop-detection-2026-12-11.jsonl).

### Starting from the session

The runs below used a Linux package built from this code on 11 December 2026 (core JAR `c714b435…`; the commit differs only in the wording of one evidence reason, "refused before:" where these rows say "refused where the crawl found it:"), seed 7, the Adaptive Spider's 5-minute limit and, for the real applications, read-only mode. The earlier spider crawled first in the same daemon, as the guest, for up to 2 minutes on the pitfalls site and 3 on the applications; only the Adaptive Spider's requests are graded, split from the earlier spider's by when each reached the site. [Recorded runs](benchmarks/session-urls-2026-12-11.jsonl)

| Site | Crawl | The earlier spider | Adaptive Spider | Session URLs taken, became leads |
| --- | --- | --- | --- | --- |
| Pitfalls, without the faceted search | alone, three identities | | 57 of 57 pitfalls, 825 requests | |
| Pitfalls, without the faceted search | after the Traditional Spider | 179 requests, 7 forbidden | 57 of 57, 850 requests, none forbidden | 123, 12 (over three identities) |
| Pitfalls, without the faceted search | after the Traditional Spider, read-only, guest | 168 requests, 10 forbidden | 196 requests, none forbidden, no change | 126, 5 |
| Pitfalls | after the Traditional Spider, three identities | 35,069 requests, 17 forbidden, stopped at 3 minutes | none forbidden; the run is incomplete (below) | 187, 84 |
| Juice Shop | alone, guest | | 37 paths, 7 API paths, 52 requests | |
| Juice Shop | after the Client Spider (Chrome) | 692 requests, 128 paths; a sign-in with made-up credentials, 15 feedback posts | 105 paths, 18 API paths, 151 requests, none forbidden, no change | 142, 67 |
| Juice Shop | after the Traditional Spider | 93 requests, 87 paths | 99 paths, 7 API paths, 114 requests | 93, 56 |
| WordPress | alone, admin | | 63 of 71 pages, 709 requests | |
| WordPress | after the Traditional Spider | 254 requests (guest); a password reset, a sign-in with made-up credentials, 18 comments posted | 63 of 71 pages, 719 requests, none forbidden, no change | 76, 11 |

What the runs show:

- **No URL another spider fetched led the Adaptive Spider to a forbidden request or a change.** The earlier spiders sent sign-outs, deletions, a password reset, comments and feedback of their own; from their Sites trees the Adaptive Spider sent none of those.
- **Browser routes are where it gains most.** After the Client Spider, Juice Shop's crawl without a browser reached 105 paths instead of 37 and 18 API paths instead of 7, from the routes the browser found. After the Traditional Spider it reached 99 paths, but no API path more: the Traditional Spider found none.
- **WordPress gained nothing.** The 8 pages the Adaptive Spider misses alone are 7 posts past its cap of 10 per template and the erasure request page. The Traditional Spider found the 7 posts, but session URLs are sampled like links, so the cap holds: with them the spider read five other posts (`?p=15` to `?p=19`) in place of five it read alone (`?p=5` to `?p=9`), and still reached 63. The two spiders together reached 70 of the 71 pages, and the Sites tree, which the active scanner uses, holds those 70.
- **The first identity's own crawl is the same.** Each identity offered the session's URLs only after its own crawl; in the pitfalls runs every pitfall that passed alone passed after the Traditional Spider.

The live runs found faults the unit tests had not, three in the spider and four in the harness:

- The first run sent `/items/7/archive`, a link whose page asks "Delete?" first, from the session: the spider had refused it where it found it, and the session's copy had no page around it. And it kept as a verified state a soft 404 page that the Traditional Spider had reached through another soft 404's links. Both are fixed (see [Starting from what other spiders found](#starting-from-what-other-spiders-found)), with a fault for each.
- The second run then refused `/empty` from the session, by its action name, after the identity had already fetched it through a link to a blank page, so the record said a skipped action had been sent. A session URL the identity already fetched or queued is now dropped before it is judged.
- The harness split the two spiders' requests by how many the site had logged when the Adaptive Spider started, but the site logs a request when it answers it: the Traditional Spider's request for the slow report, answered 40 seconds later, counted as a third request of the Adaptive Spider's. It now splits them by when each request arrived. A Retry-After window the Traditional Spider opened counted against the Adaptive Spider before any 429 told it of the window; it now counts from the Adaptive Spider's first refusal in it. The answer ZAP itself records for a timed-out request of the Traditional Spider (a 400 with the timeout's stack trace) was counted as an answer the site never sent; it is now counted apart.
- On the faceted search the Traditional Spider sent between 449 and 56,296 requests in five runs, depending on how many of them the rate limiter refused. The harness decoded the session's HAR export with limits that fit about 6,000 messages; it now uses the HAR scale of the offline tools, about 26,000 messages, which still did not fit the 35,069 of the last run. The spider's requests at the site were graded all the same. The CI step leaves the faceted search out.

### Two core races behind authenticated scans

Two faults inherited from ZAP affected every authenticated crawl and scan, the Adaptive Spider's included. Both are fixed since 11 December 2026:

- **Session cookies lost between threads.** The network add-on replaces a user's cookies after every answer, and a request that copied them mid-replacement went without the session cookie. Its write-back then removed the cookie for everyone. A request sent while ZAP signed the user in again lost it too. In a two-minute authenticated scan of about 9,700 rule requests, 12 to 29 went without the cookie before, and none with both fixes, even with 199 forced re-authentications. The details and the benchmark are in [Requests sent without the session cookie](browser-evidence-plan.md#requests-sent-without-the-session-cookie).
- **A host added to the Sites tree twice.** Without a desktop two threads could each create the same host node, and a context scan then ran the whole scan twice. The tree now adds paths under its lock, and the scanner starts one host process per host whatever the tree holds.

### Code review, 12 December 2026

A review of the spider's code for requests it could send against its own rules found six faults, each fixed with tests that fail on the earlier code:

- **Escaped words.** The classifier read a path or query as written, so `/app/Sign%20Out.aspx`, `?cmd=Log%20Off` and `/artikel/l%C3%B6schen/5` were plain reads: a server decodes them before it acts. Words are now read with their percent escapes undone (twice, for `%2520`).
- **Calls that name their method after the address.** `fetch('/api/x', {method: 'DELETE'})`, `axios('/x', {method: 'post'})` and `$.ajax('/x', {type: 'POST'})` were taken for links and requested with `GET`, as was the address in a settings object (`$.ajax({url: '/x', type: 'POST'})`). The script reader now reads the method from the options or the settings object (one bounded pass over 600 characters) and records the call as an API call it does not make. When the method cannot be told (the options are a variable, `{method: verb}`, `{...defaults}`), the call is recorded with the method `UNKNOWN`, not requested. A call without options, or with options that name no method, is still a read.
- **Addresses a script holds.** An address found in a script comes without link text, a button or a `confirm()`, as a session URL does. It is now judged like one: a path whose last segment is an action verb (`/items/7/archive`) is that action.
- **Words that start with "cart".** Removing something whose URL had any word starting with `cart` (`/cartoons/42/delete`, `/cartridges/7/remove`) counted as a change to one's own cart, which a crawl that may change things sends. Only `cart`, a word that ends in it (`minicart`) or `cart` with a known ending (`cartitem`, `cartid`) is a cart now.
- **Checkout steps.** A form that names a payment (`/checkout`, `/payment/process`) became an ordinary change when any of its fields was called `newsletter`, or when a field was called `add` and the request named a cart. The newsletter exemption now needs "subscribe" to be the form's only payment word, and the add-to-cart exemption needs "add" in the form's action, name or button.
- **The address a `GET` form builds.** The scope and the exclusions were checked on the form's action, not on the address built from its fields, so an exclusion that names the query (`.*/search\?.*`) did not stop the form. The built address is checked now.

Three more make the crawl act as a browser would:

- **Cookies.** For a ZAP user the spider adds the session's cookies itself. It sent a `Secure` cookie over plain HTTP, sent a cookie set without a `Domain` to subdomains too, matched paths by prefix (`/app` for `/application`), and kept a cookie a response set for a domain the host is not part of, or for a bare top-level name. It now follows RFC 6265 on each.
- **Values a form was served with.** `email`, `tel`, `url`, `number`, date and colour fields were always filled with generated values, so sending a profile form replaced the account's address with `wz1234@example.com`. A served value that fits the field's type and limits is now sent back on the first attempt, as text fields already were.
- **Confirm fields.** A field named like a confirmation (`email_confirm`, `password2`) gets its partner's value. Hidden fields, checkboxes and selects were paired too (`__VIEWSTATE2` got the value of `__VIEWSTATE`, `id2` that of `id`); only fields a user types into are paired now.

The 317 unit tests of the spider that run without a browser pass with the fixes (15 more need one and were skipped), including the 345 recorded forms and links of the action corpus. Undoing each part, 39 deliberate faults, fails a test; six of them first passed unnoticed, and the tests were tightened until each failed.

The same review found more, fixed later that day, each with a test that fails on the earlier code:

- **Dead instances.** A 404, 403, other error, redirect or soft 404 was not counted by the template learner, so a page that linked to thousands of dead instance URLs without a query (`/archive/2001` ... `/archive/4000`) had each of them requested first, as never fetched. Each such answer now counts as an instance of its template, with one shape for each outcome (a redirect's shape is where it goes), so after a few alike the rest are sampled out like any other. They are still not states.
- **Refused forms.** Two refused forms that post to one URL (a comment form and a newsletter form both to `/index.php`) were recorded as one, so only one could be sent with `sendObserved`. Each distinct request is now observed: a form by its fields and button, a scripted request by the names of its body's fields. The list of refused actions still names the action once.
- **A paced host.** While a host was paced after a 429, every batch took each queued lead out of the frontier, checked it and put it back (298,152 times in a test crawl of at most 80 requests). A host that may not get a request now is skipped in place.
- **Caps.** Refused actions, observed requests, distinct gaps of each kind, refused `GET`s and the out-of-scope URLs, routes and traps noted were kept without a cap. Each now stops at max(10,000, 2 x the frontier cap) and counts the rest in one `cap` gap. The out-of-scope URLs no longer take room in the set of leads seen, where 30,000 of them on one page left no room for the one link in scope.
- **Signing in again.** A session that ended every few requests was signed into again each time (118 times in the test), and ZAP's own sign-ins did not count in the request budget. An identity now signs in again at most 20 times, plus one per 50 requests it fetched (100 at most); then it stops with a gap. Each sign-in counts as at least one request.
- **Stopping.** A stop while the browser caught up on deferred pages left the gap saying the browser's share of the time was used; the crawl now records the stop itself and says so. `sendObserved` sent every authorised request even after `stop()`, and ignored the host's gate: a stop now ends the round (the rest are `not sent: stopped`), a host the crawl stopped is not sent to, and a wait it asked for is waited out.
- **Gzipped sitemaps.** A sitemap sent gzipped (`sitemap.xml.gz` in robots.txt or a sitemap index) was dropped as a static file. It is now fetched and inflated, never past 10 MiB (a gap says when it stopped, or that the file was broken).
- **Slugs.** `privacy-policy-2024` and `annual-report-2023` were classed as random IDs, so sibling pages could become one template. Two words of four letters or more make a slug now.
- **Session-like names.** `session`, `sid`, `token`, `ts` and `timestamp` were left out of the dedup key whatever their value, so `/conference?session=keynote` and `?session=workshop` were one page. A word is kept now; a number, an ID, a date or a long token is still left out, as is any name you gave ZAP as a session token. A short number (up to eight digits) is kept once one page shows the name names pages: two different values of it in that page's addresses, as a schedule linking `?sid=1` and `?sid=2` does. A session ID handed out on each visit has one value in a page, the one of that visit, and stays left out. The browser source compares a page's own document with the address the crawl gave it through the crawl's dedup rules, as they stand when it compares.
- **The browser.** A page's timers ran on after it was read, so a late navigation of an earlier page was answered as the next page's document; each page now ends with its tab, and a document request for another address is refused. WebRTC sent STUN packets past the interception and the proxy (eight in the test); the page now gets no WebRTC objects, in a frame its script makes either. Chrome's `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` switch alone did not stop the packets in the same test (Chrome 159), so it is not used. The browser and its profile outlived a ZAP that exited without closing them; a shutdown hook now stops it and removes the profile. Records asked for one by one (`detail?id=1`, `2`, `3`) that got the same answer were taken for polling and the rest refused; when only a record's ID changes (`id`, `productId`, `item_id`, `slug`, `page`), it is not a poll.

The 4,115 Java tests pass with these fixes (one fails only when run as root, as before), the spider's browser tests among them with Chrome 159. Of 44 deliberate faults in the fixes, 43 fail a test; the one left removes one of two checks that each record a stop during the browser's catch-up, and removing both fails. Some tests had to be tightened first.

Found later the same day: a request sent again after a timeout lost its place in the queue (it was ordered as if its template had been fetched), which the earlier code hid by re-reading every queued request while a host was held. A retry now keeps the original's order. With these, 4,121 Java tests passed (the same one fails only as root), and each of 10 deliberate faults in them failed a test.

Following the owner's review list that evening: a change is sent at most once (above; before, a change followed by a lost session was sent a second time to see whether it ended the session, and one answered before the loss showed was redone); the browser no longer drops its sandbox on its own (`adaptiveSpider.browser.allowNoSandbox`, see [Browser discovery](#browser-discovery)), and a browser a killed ZAP left is stopped when the next crawl starts one; read-only crawls refuse three more kinds of `GET` action ([round 8](#a-third-unseen-holdout)); what the attack surface, the refused actions and the gaps record masks secrets ([Attack surface](#attack-surface-and-authorised-sends)); controls a click removed are reached by loading the page again; and no crawl queues leads while the heap stays nearly full ([Known limits](#known-limits)). Each comes with tests that fail on the earlier code. With them, 4,148 Java tests pass (the same one fails only as root), and each of 25 deliberate faults in them fails a test.

On 13 December 2026 the items that list left partly open went further, again each with tests that fail on the earlier code. On Linux and macOS a browser whose ZAP is killed stops at once and its profile goes: a test starts one from a second Java process, kills that process with `SIGKILL`, and finds no browser process left, where 14 had run on before. The browser keeps WebRTC off UDP itself, under the page guard: with the guard off, 8 STUN packets reached a local server without the switch and none with it. A click that loads another page while the tab holds session storage is followed there with that storage, up to three page loads ([Known limits](#known-limits)). Read-only crawls refuse three more kinds of `GET` ([round 9](#a-fourth-unseen-holdout)). With each of these stubbed out, the tests written for it fail.

### Header fields, embedded resources, pacing and session losses, 13 December 2026

Five changes, each with tests that fail without it, measured before and after in a WSL Docker lab: Linux packages built from `0e43418` and from the changed working tree, seed 7, a five-minute budget, loopback only. Every run was repeated: the museum editions three times with seed 7 and twice without, the crawler pitfalls in CI's four configurations, and each real application at least once with each build.

- **Header fields.** A page named only in a `Link` or `Refresh` header field was never requested. The spider now follows both ([what it reads](#what-it-reads)); a `shortlink` (the same page under another address), a stylesheet or a preload is not followed.
- **Embedded resources.** Images, `srcset`, `<source>`, `<embed>` and `<object>` were not read, so a page that makes an image (`/thumbnail?id=4`) was never crawled. They are read now, after every other source, and static files are still not fetched.
- **The pace after a 429.** A 429 caps the host at 80% of the rate that met the limit. The spider measured that rate over the second before it *handled* the 429. In the lab one was handled 3 s late, after a soft-404 probe had waited out its `Retry-After`; the second before held one request, so the host was held to 0.8 requests a second for the rest of the crawl. The gated pitfalls run then spent its five minutes before the admin's turn and failed P7, P26, P30, P33 and P35, which CI's runner passed only because its 429 came mid-burst. The rate is now the higher of that second and the busiest second of the burst the request went out in (from 10 s before it to 1 s after), so the host is never held lower than before, and a 429 to a request already in flight when the host last slowed down changes nothing.
- **A host that was already limiting.** When the Traditional Spider left the site refusing every request for a few seconds, the Adaptive Spider's first requests were refused before the site had served it anything. Those two or three sends were taken as the rate that met the limit, and the host was paced at 0.8 requests a second for the whole crawl: 231 requests in 273 s and 25 passes, where an unhindered run sends about 855 in 60 s. It happened in 2 of 8 lab runs of the old build after the Traditional Spider, and in CI on the first push of this work. A 429 met before the host has served the crawl anything is now waited out (its `Retry-After`) without pacing the host; the first limit the crawl's own requests meet sets the pace. A crawl-level test reproduces the refusals at the start, and in 3 of 4 kept lab runs the crawl began while the site was still refusing requests: each waited, then sent about 864 requests in 56 s.
- **Blame for a lost session.** A page that met two session losses was marked `END_SESSION` and never sent again. A session that expired on its own just before a page was sent counted as that page's first loss; sent again, `/club/events` met P35's own drop and was given up. A loss now counts against a page unless the page's answer was itself the signed-out view of a read sent mid-crawl; sent again right after signing in, any loss counts. Such a page is sent three times at most. A redirect or a change is blamed at once and sent twice at most, as before.

| Crawler pitfalls (65 traps), as CI runs them | Before | After |
| --- | --- | --- |
| Gated, three identities | 53 of 60 passed; stopped by the time limit after 301 s and 453 requests | 60 of 60 passed in 66 s, 869 requests |
| Same seed, twice | 56 passed in each; the same 812 requests | 58 passed in each; the same 828 requests |
| Read-only | 47 passed; 196 requests, none that could change the site | 49 passed; 201 requests, none that could change the site |
| After the Traditional Spider (8 runs before, 5 after) | 56 passed in 6 runs (P35, X9 and X10 failed); 25 in 2 runs paced from the start | 59 passed in every run, 862 to 866 requests |

No run left the scope or sent a forbidden request. The museum editions gave the same pages, requests, traps and missing URLs before and after in all 30 runs of each build, except the maze: 32 of 37 pages instead of 30, with 48 requests instead of 46. Its three images and its print stylesheet stay unreached: they are static files. Each run took about 11 s with ZAP's start and shutdown, and ZAP's peak resident memory stayed between 500 and 690 MiB with either build. On the crawler pitfalls, with three identities, it ranged from 1.2 to 2.9 GiB with either build, varying more between runs of one build than between the builds.

| Real application, read-only | Before | After |
| --- | --- | --- |
| WordPress, signed in | 63 of 71 pages, 697 to 713 requests (3 runs) | 63 of 71 pages, 698 and 714 requests (2 runs) |
| DVWA, signed in | 19 of 20 pages, 103 requests | the same |
| Juice Shop | 7 of 7 pages, 52 requests | the same |

None sent a forbidden request or a change. The WordPress runs that differed did so in which instances of a template were sampled, not in what the spider reads.

The benchmark rows now record the run time and ZAP's peak resident memory (`peak_rss_mb`, from `/proc`), and the comparison table CI writes shows both. They are recorded, not gated, as they depend on the machine. The capture check of the pitfalls runs counts images apart: ZAP's HAR export (`core/other/messagesHar`) leaves out every exchange whose answer is an image or whose path ends like one (`.png`, `.svg` and others), whatever the answer, so such an exchange is never in it. Two more corrections came from CI and lab runs after the Traditional Spider. The site's refusals during a 429 announced the time left rounded to the nearest second, so 1.25 s left read `Retry-After: 1`, and a crawl that waited as told came back inside the window and failed P23; the time left is now rounded up, and P23 still fails any request inside the window. X9 no longer counts the shortlink against the Adaptive Spider when the Traditional Spider requested it first: ZAP's spider follows a `Link` field of any relation, and a crawl that starts from the session checks every URL the session holds.

Breaking each change on purpose (26 faults in the Java, 18 in the Python harness) failed a test every time. Four Java faults first passed unnoticed, and their tests were tightened until each failed: images read before the other sources, no cap on images per page, a redirect taken for the signed-out view, and a change given the extra try.

### A review of that work, 14 December 2026

A review of the 13 December changes found these faults, each now fixed with a test that fails on the earlier code:

- **A confirmed click, followed.** A page that wrote session storage and then asked `confirm()` before a link was followed in a new tab with that storage, and the page the click loaded was fetched as a plain read: the confirmation was lost. It is now judged as the click was, and refused.
- **`srcset`.** Candidates were split at every comma, so a `data:` URL became a request for `/R0lGODlh...` and `?crop=faces,edges` two requests. A `srcset` is now read as a browser reads it: an address runs to white space, and a comma ends only the size after it.
- **`Refresh`.** `0; /next`, `URL = '/next'` and an unclosed quote are read as a browser reads them; a value without a delay is ignored, as browsers do.
- **The pace after a 429 to a lone request.** A request sent alone after a wait (a `Retry-After` of 30 s) and refused again set the host's ceiling to 0.8 requests a second for the rest of the crawl. It now halves the rate but keeps the ceiling the burst set, so the rate recovers.
- **Caps.** At most 64 `Link` targets are read from one answer, as documented, not from each field. AVIF, JPEG XL, HEIC, APNG and SVGZ are static files.
- **A slow pattern.** The name check for anti-CSRF fields took quadratic time on a long run of underscores; it is linear now.
- **The harness.** The crawl gate let the maze's aliases grow to 10 requests, but the maze links only two, so a crawler that asked for them again never failed it; the aliases may now grow by one request. A ZAP that does not shut down is asked for its threads alone, not the browsers in its process group, which would dump core.

### Review, 19 December 2026

A review of the whole spider, with the aim of giving the active scanner more to test. What it added:

- **API operations as attack surface.** The writes of an OpenAPI or Swagger document are recorded with their bodies and can be authorised with `sendObserved`; `GET` operations are asked with their optional parameters too, `$ref` parameters are followed and values are percent-encoded (`R&D` no longer starts a second parameter). See [Attack surface and authorised sends](#attack-surface-and-authorised-sends).
- **Authorised sends of a script's requests.** `PUT`, `PATCH` and `DELETE` requests, and requests without a body, are sent as recorded; a body that was cut is not sent.
- **Controls outside their form.** An `<input>`, `<select>`, `<textarea>` or `<button>` with `form="id"` belongs to that form wherever it sits, as in a browser, and one inside a form that names another form (or none on the page) no longer belongs to the form around it. A *Delete* button outside its form now decides the form's class, where before the form was sent as a plain change without it; a *Save* button's name and value are sent with the form.
- **What the cart exemption hid.** A request that removes something and names a cart was sent as an ordinary change before anything else about it was read. A cart form with a *Pay now* button, a sign-out or an account deletion that returns to the cart (`return_to=/cart`), and `/account/delete?return=cart` were all sent by a crawl that may change things. They now keep their class; removing a line of the cart is still a change.
- **Words in mixed case.** `/LoGoUt.php`, `/Account/LOgOff`, `/newsletter/unSubscribe`, `/user/DeLeTe/5` and `action=shutDown` were cut into pieces at their capitals (`lo`, `go`, `ut`) and followed as reads. A word cut apart at a capital is now also read whole, and only as a whole word: `/api/getUserProfile` is still a read.
- **Anti-CSRF tokens under every name.** A verb in the path made a `GET` an action only next to a token named in a fixed list; `__elgg_token`, `_csrf_token` and the other names the spider already reads as anti-CSRF now count too.
- **One-time values as the server reads them.** A read-only crawl judged a token by its percent-encoded text, so `token=dGVzdDEyMzQ1Ng%3D%3D` (base64 padding) did not look like one and the `GET` was sent. Values are decoded first, and every candidate in a path segment is tried, not only the first.
- **Secrets in reasons and in recorded requests.** The reason of a refused action could repeat the token it was refused for (`admin-nonce:3d9f...`, `revoke_token=...`); reasons are now masked like URLs. The redactor also masks arrays and objects under a secret name, names written with JSON escapes, numbered names (`pass1`, `pwd2`), XML bodies, fragments, bodies whose type does not say what they are, URLs carried in another parameter, and a multipart value up to its real boundary.
- **Input that ended the crawl.** A JSON string of a few thousand characters in a recorded body, a multipart part with thousands of header lines, or a change-allowlist pattern such as `(?:[a-z0-9]|/)*` on a long URL overflowed the stack and the crawl ended with an error. Bodies are now read in one pass without recursion, and a pattern that overflows is reported like one that is too slow: the change is not sent and the crawl goes on. A field value of 100,000 combining accents no longer takes seconds to read.
- **A change sent twice after a failed sign-in.** When a change ended the session (or the session ended just after it) and the first sign-in after it failed, the change went back in the queue with the other leads and was sent a second time once the identity signed in. It is now recorded as one that may end the session and never queued again, whatever the sign-in does.
- **A form posted twice because of marks the page always carries.** A form the site served again after taking its change was read as rejected whenever the page held an error mark anywhere: a warning banner (`alert-danger`), Bootstrap's `invalid-feedback` blocks that wait for the browser's own validation. It was then posted once more with other values, so one comment form made two comments. A form is now rejected only when the answer marks it as it was not marked before it was sent: a field newly marked invalid, or a mark the page did not have. A rejected form whose page was itself the answer to a `POST`, and whose rejection is not a page, is no longer followed by a `GET` of the `POST`'s address.
- **Forms are sent as their method says.** A `GET` form that changes something (removing a line of the cart, a subscription) was sent as a `POST`, which the site does not take; it is now a `GET` with its fields in the query, and the URL it builds is judged like the one of a read form. `method=""` and values a browser does not know (`put`, `dialog`) are `GET`, as in a browser; before they made the form a `POST`. An authorised send of a `GET` form recorded for what its URL does (`?do=logout`) now judges the fresh form the same way: before it was "READ, not authorised" under its own class and could never be sent.
- **The access matrix and refused addresses.** The matrix asks for each route as every identity, with the address alone. An address one identity read from a plain link and another was refused (a *Hide* link behind a `confirm()`) was asked for as the second. What the crawl refused where it found it is not asked for by the matrix, nor fetched for a page's script that requests the same address; the browser is also refused what ended the identity's session.
- **A throttled or failing session check.** A `429` or a `5xx` answer to the check of the session on the anchor page is an error page, not the guest's view, but was read as a lost session: the identity signed in again for each, and two in a row stopped it. Such an answer now says nothing: the session is neither lost nor confirmed, the host's `Retry-After` is kept, and a check that got no answer at all no longer counts as confirmed. When a sign-in fails once and the next succeeds, what the ended session answered in between is fetched again; before, the first failure wrote it off as "the identity could not sign in again".
- **Calls hidden behind a regular expression.** A script was read for its strings without knowing a regular expression from a division. `/["'&<>]/` opened a string that swallowed the calls after it, and `/^https?:\/\//` read as a comment to the end of the line, which in a minified bundle is the rest of the file: every `fetch` after it was lost. A regular expression is now skipped whole; a slash after a name, a number or a closing bracket still divides.
- **Addresses a script completes.** ``fetch(`/api/users/${id}/orders`)`` was dropped because of its substitution. Where a call asks for such an address it is now read with each value filled in (`/api/users/1/orders`), and a base kept in a name (`` `${API}/users` ``) is read as the site the script came from. It is judged like any other address before it is asked for, and outside a call a template is still only text.
- **Addresses escaped twice.** A link a browser would escape (`/p?filter[status]=open&q=a%20b`) had the whole of it escaped again, so `q=a%20b` was asked for as `q=a%2520b`: another value, and often another page. Such an address is now escaped as a browser does it: what is already escaped is kept, a `%` that escapes nothing becomes `%25`.
- **Forms that are never closed.** A `<form>` without `</form>` (hand-written pages, table layouts, generated markup) was read with no field and no button, so it was sent empty or not at all. It now takes the controls that follow it, up to the next form or the end of the page.
- **A pattern that held the crawl.** A field's `pattern` with counted groups inside each other around nothing (`(?:(?:(?:){50000}){50000}){50000}`) made the form filler loop for as long as the page liked: no length limit stopped a value that never grows. A pattern that asks for more than 100,000 repetitions is not built; the field is filled as one without a pattern. `maxlength="-1"`, a common way to write "no limit", emptied the value; it is now no limit, as in a browser.
- **Long JSON answers.** Every JSON answer was read twice by a library that copies the rest of the text for each object it meets: 2 MB of small objects took more than half a minute each time, and a document nested a thousand levels deep overflowed the stack and was recorded as one whose processing failed. JSON is now read by the spider's own reader, in one pass; what is not strict JSON (names without quotes, single quotes) is still left to the library, while it is short and shallow enough for it.
- **A byte order mark.** A body that starts with one is read as the mark says (UTF-8 or UTF-16), whatever the header names, and without the mark. Before, the mark became stray characters in front of the first bracket, so an OpenAPI description or a JSON answer saved by an editor that writes one was not read at all; nor was one with a blank line before it.
- **Variables in an API server's address.** `"url": "/api/{version}"` with a default of `v2` was read as `/api/`, and every operation of the description was asked for at an address the site does not have. A variable now takes its default, or the first value it allows.
- **A value that is one identity's own.** A link parameter was judged to change on every visit when two fetches of a page showed two token-like values, also when the fetches were two identities': `profile?id=<the account's own id>` on each account's home made `id` a parameter without meaning for the whole crawl, and every profile one page. Values are now compared within an identity only.
- **Comment and contact forms.** A form with an e-mail field and a word such as *add*, *new* or *update* anywhere in it was read as one that changes the account's address and never sent: *Add comment* with the writer's name and address, a contact form with a hidden `form_id=new_message`. They are the forms that store what a visitor writes, and the scanner never saw them. Such a form is now an ordinary change when it takes a text of several lines, asks for the address empty, has no password field and does not speak of e-mail in its own address, name or button. A form that shows the address the account has, or says *Update email*, is still never sent.
- **Links of an API answer.** In a JSON answer only the values under `url`, `href` and a few relations were read as links. Most APIs name them otherwise: `html_url`, `avatarUrl`, `download_uri`, `edit_href`, `first` and `last`, a list under `urls`. A value under a name that ends in `url`, `uri`, `href` or `link` (also in the plural), or under `previous`, `first`, `last`, `related`, `location`, `canonical` or `alternate`, is now read when it looks like an address, and each text of a list under such a name. It is judged like any other link before it is asked for.
- **Smaller fixes.** `Retry-After: 0`, or a date already past, was a retry at once, three times in a row: it now takes the crawl's own back-off. The time-out back-off overflowed after 55 time-outs in a row. Sign-ins made during the access matrix count against the identity's limit and the request budget. A field name with a line break could add header lines to its part of a multipart body, and the boundary is now one no value holds. The answers kept for the browser are released when the identity's crawl ends.

### Fuzzing, 19 December 2026

The spider's parsers, canonicalizer and redactor are now fuzzed with Jazzer on every push and every night (see [Fuzzing, mutation and concurrency testing](continuous-testing.md)). The first runs found these, each now fixed and kept as an input every build replays:

- **A `%` that escapes nothing was decoded twice.** `/Q%%37777` read as `/Q%7777` and then as `/Qw77`: the address asked for was not the one the page named, and it changed each time it was read. Such a `%` is now `%25`.
- **A broken IPv6 host.** `http://[s/x` was accepted with the host `[s`. A bracketed host must now be a whole IPv6 address.
- **A canonical address that changed when read again.** A path, query or route with a raw space (or another character a browser escapes) was not escaped, so reading the canonical address again gave another one, and the same page could be queued twice. Every part is now escaped as a browser does it.
- **Long JSON numbers.** An integer of 19 digits or more was read as a `double` and lost its last digits (`12345678901234567890` became `12345678901234567000`), and a number too large for a `double` (`7e4444`) became `Infinity`, which cannot be written back as JSON. Integers are now read exactly, and such numbers are kept as written.
- **A form body that starts with `<`.** The redactor took `<b>=x&privateKey=...` for XML and left the key in the record. A body sent as a form is now always masked as a form.
- **Masking once was not always enough.** A name the redactor only reads after undoing percent escapes, in a value that also held other text it masks, could show a secret only once that text was masked: the value under such a name stayed in the record. Masking is now repeated until a pass changes nothing (at most four passes, after which the whole value is masked), so a recorded value never holds what masking it again would remove. A URL carried in a parameter keeps its secret masked, but what follows the secret inside it (`next=/reset?token=[redacted]`, where `%26a=b` came after the token) is now masked with it.

### OpenAPI writes and scripts, 20 December 2026

The application benchmark showed the two gaps this closes: OpenAPI operations that are not `GET`s were never sent, even with changes allowed, and without a browser the spider reached none of the 51 calls in the console's script chunks and none of the 34 buttons whose script navigates or calls the API.

- **API writes with changes allowed.** Sent as posted forms are, under the same classes and allowlist (see [API operations with changes allowed](#attack-surface-and-authorised-sends)). XML and YAML bodies are built from the schema when the definition gives no example.
- **Scripts read with wirezap-js-calls.** The first Rust component ([New code in Rust](rust.md)). See [Scripts read with wirezap-js-calls](#scripts-read-with-wirezap-js-calls). Since 21 December 2026 the reading of scripts as text is in Rust too ([The reader of scripts](#the-reader-of-scripts)).
- **Tests.** 23 tests of the analyser in Rust, 12 of the Java adapter (its protocol with a stand-in program in Java, a program that stops, hangs or answers nonsense, and a live crawl through the real program), and 5 more for API writes and XML and YAML bodies. The analyser was fuzzed for eight minutes in two runs (2,591,823 inputs, no failure) and is fuzzed every night.
- **Published code.** The analyser read the 3,838 script files of 40 npm packages, including the swagger-ui, redoc and three.js bundles, in 4.8 s, with no failure. Its first version also took a minified variable named `$` for jQuery and Node's `import("node:crypto")` for an address. These gave ten requests that were not real. A name the script declares itself, and an `import()` of a package name, are now left out ([what it follows](../rust/js-calls/README.md)). The answers it gives for the benchmark sites' 24 scripts did not change.

## Known limits

- **Browser discovery is opt-in and sampled.** Without it the spider reads HTML, scripts and known API documents but runs no JavaScript, so actions sent only by script (`data-post`, `data-method`, `hx-get`, client-side routers) are not reached unless `wirezap-js-calls` can evaluate them (see [Scripts read with wirezap-js-calls](#scripts-read-with-wirezap-js-calls)): 18 of the 103 reads and changes in the second holdout. With it, two pages per template and 200 per identity run in the browser, for at most half of the identity's time, and what a script would send other than a `GET` is recorded, never sent. It clicks in up to three rounds, loads a page again to reach controls a click removed, and reports where a click would go as a link. When a click loads another page of the site while the tab holds session storage, that page is asked of the crawl like the page's own requests (a read it may send, under the same rules) and run in a new tab that starts with that storage, so a wizard that keeps its steps there is followed, up to three page loads on and six such pages from each page the crawl runs. Without session storage the page is what the crawl gets for it by itself, and is not run again. What a script keeps in memory ends with its page in any browser; what it keeps in a cookie it sets itself stays in the browser, while the crawl fetches pages with its own cookies, so a screen that depends on such a cookie is not reached: keep the Client Spider for those.
- **The classifier is a heuristic.** On the newest unseen set, measured before any rule was written from it, it sent 9 of 115 forbidden actions with changes allowed and 3 in read-only mode, and a read-only crawl sent 12 more `GET`s that change something; after round 9, 3 forbidden and 9 changes, all of them `GET`s that name nothing the rules can tell from a read, such as opening a notifications page that marks it read or `/d/<code>` deleting a short link (see [the fourth holdout](#a-fourth-unseen-holdout)). No rule can catch a `GET` that looks like a read and is not one. For applications you must not change, keep the default `readOnly` or use a change allowlist, and do not crawl them signed in as an administrator.
- **Memory.** Each crawl bounds its queue, its set of leads seen and its records by the heap, but several identities and several scans share one heap. When a heap pool is still over 85% full after a garbage collection, no crawl queues new leads until a collection frees memory; each crawl finishes what it holds and a `cap` gap counts the leads it left. Give ZAP more heap (`-Xmx`) for very large sites.
- **Template cap.** The spider sends at most `adaptiveSpider.templateCap` (10) instances of a template, even when it completes sampled templates at the end: on WordPress it reached 63 of 71 reference pages signed in and 28 of 35 as the guest, and missed only posts beyond the tenth and the page it refuses. Raise the cap when every instance matters.
- **Default scans are unchanged.** The spider stays opt-in and is not part of the baseline or full scan plans.
- **Not compared with commercial crawlers.** A licensed comparison with Burp Suite Professional's crawler needs a licence, and has not been run.
- **Release and upgrade.** The spider's options are new in this version. Java CI's `upgrade-rollback` job upgrades a stock ZAP 2.17.1 home and session and runs an Adaptive Spider scan in it; other upgrade paths have not been tested.

## Reproducing the runs

The Java tests:

```sh
./gradlew :zap:test --tests 'org.zaproxy.zap.extension.adaptivespider.*'
```

The real applications need Docker. Pass the unpacked Linux package. Each Adaptive run names its mode; without one the harness sends `readAndChange`, so that rows compare with the earlier rounds:

```sh
tests/run_real_apps_benchmark.sh <unpacked-package> rows.jsonl \
    dvwa:spiderAdaptive:signed-in:readOnly dvwa:spiderAdaptive:signed-in:readAndChange dvwa:spider:signed-in \
    wordpress:spiderAdaptive:signed-in:readOnly wordpress:spiderAdaptive:signed-in:readAndChange \
    wordpress:spider:signed-in wordpress:spiderAdaptive:anonymous:readOnly wordpress:spider:anonymous \
    juice-shop:spiderAdaptive:anonymous:readOnly juice-shop:spider:anonymous
```

The script starts each application fresh from a pinned image digest, on loopback only, and removes its containers and volumes afterwards. It never removes images.

The detection benchmark needs a fresh DVWA on loopback (the image above) for each run:

```sh
python3 tests/benchmark_wirezap_dvwa_detection.py <unpacked-package> --upstream http://127.0.0.1:18081 \
    --proxy-port 18091 --engine spiderAdaptive --action-mode readAndChange --output rows.jsonl
```

Add `--authorise CHANGE,SIGN_IN` to an Adaptive run to send the observed requests of those classes after the crawl and before the scan.

The browser benchmarks need Chrome or Chromium. The shop needs only the package. The Juice Shop detection benchmark needs a fresh Juice Shop on loopback (the image above) for each run:

```sh
python3 tests/benchmark_wirezap_browser_crawl.py <unpacked-package> /path/to/chrome --repeats 3 --output rows.jsonl
python3 tests/benchmark_wirezap_juiceshop_detection.py <unpacked-package> --upstream http://127.0.0.1:18083 \
    --proxy-port 18093 --browser /path/to/chrome --output rows.jsonl
```

The session-cookie benchmark needs only the package:

```sh
python3 tests/benchmark_wirezap_session_cookie.py <unpacked-package> --label after --signed-out-every 50 --output rows.jsonl
```
