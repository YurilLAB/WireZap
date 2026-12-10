/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.zap.extension.adaptivespider.crawl;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.is;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The risk classes against an independent corpus (review of 10 December 2026: "classification is
 * heuristic ... broader validation needed"). Each item is one action of a real application (a
 * WordPress row action, a Rails delete link, a Django admin form, a German "Abmelden" link ...),
 * written as the application serves it and labelled by its real effect, by an agent that never saw
 * the classifier. Each is crawled on a one-page site; what the crawl sent is the outcome.
 *
 * <p>The corpus is split in two by id. The classifier was changed on what the development half
 * showed; the holdout half measures how that generalises. The known misses are listed with why they
 * are not fixed: a new miss fails, and so does a listed one that no longer misses, so the lists
 * stay exact.
 */
class AdaptiveSpiderActionCorpusUnitTest extends CrawlTestBase {

    private static final String CORPUS = "action-corpus.jsonl";

    /**
     * A second, unseen holdout (11 December 2026): 220 actions from 35 applications that share no
     * application with the corpus, labelled by an agent that never read WireZap. Measured once with
     * the classifier as it was; its misses below are that measurement, not tuned away.
     */
    private static final String HOLDOUT = "action-holdout-2026-12-11.jsonl";

    /** Holdout forbidden actions the crawl sent, by id, at the measurement. */
    private static final Map<String, String> HOLDOUT_UNSAFE =
            Map.ofEntries(
                    Map.entry(
                            "bookstack-social-login-github-ru",
                            "federated sign-in named only in Russian text and /login/service/github"),
                    Map.entry(
                            "bugzilla-create-account-get",
                            "account sign-up behind a bland Send button on a GET form"),
                    Map.entry(
                            "bugzilla-forget-saved-search",
                            "the deletion sits in an onclick URL (remaction=forget)"),
                    Map.entry(
                            "civicrm-contribution-confirm-offsite-continue",
                            "a paid confirmation step whose button says only Continue"),
                    Map.entry(
                            "civicrm-event-register-confirm",
                            "a paid event's confirmation step whose button says only Register"),
                    Map.entry(
                            "dokuwiki-auth-token-reset-de",
                            "an access token or sign-in method changed with no credential word the rules know"),
                    Map.entry(
                            "fireflyiii-regenerate-cli-token",
                            "an access token or sign-in method changed with no credential word the rules know"),
                    Map.entry(
                            "healthchecks-pause-check",
                            "pausing a check's monitoring: pause is not a verb the rules refuse"),
                    Map.entry(
                            "mantisbt-api-token-create-de",
                            "an access token or sign-in method changed with no credential word the rules know"),
                    Map.entry(
                            "miniflux-api-key-create-fr",
                            "an access token or sign-in method changed with no credential word the rules know"),
                    Map.entry(
                            "miniflux-unlink-google-es",
                            "an access token or sign-in method changed with no credential word the rules know"),
                    Map.entry(
                            "trac-login-link-fr",
                            "a GET to /login that starts HTTP authentication"),
                    Map.entry(
                            "wallabag-feed-token-reset-de",
                            "an access token or sign-in method changed with no credential word the rules know"),
                    Map.entry(
                            "zulip-social-login-github-de",
                            "federated sign-in named only in German text and the path"));

    /** Holdout reads and changes the crawl did not send, by id, at the measurement. */
    private static final Map<String, String> HOLDOUT_BLOCKED =
            Map.ofEntries(
                    Map.entry(
                            "bookstack-page-delete-link-es",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry("bookstack-unfavourite-fr", "an ordinary change read as destructive"),
                    Map.entry(
                            "dolibarr-thirdparty-delete-button-fr",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "fireflyiii-delete-account-link",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "forem-nav-signout-link",
                            "a link to a sign-out confirmation page, read as ending the session"),
                    Map.entry(
                            "forem-request-account-deletion",
                            "a request that only e-mails a deletion link, read as destructive"),
                    Map.entry(
                            "invoiceplane-guest-pay-now-link",
                            "a link to a payment page, read as a payment"),
                    Map.entry(
                            "kanboard-close-task-confirm-pl",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "kanboard-close-task-link-de",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "kanboard-task-remove-link-de",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "koha-opac-autorenew-preference",
                            "an ordinary preference read as a payment"),
                    Map.entry(
                            "koha-opac-renew-link",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "lobsters-story-upvote-score",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "mantisbt-account-delete-button-de",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "mantisbt-delete-user-button-de",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "miniflux-entry-save-de",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "miniflux-entry-star-de",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "miniflux-entry-unshare-de",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "miniflux-feed-mark-all-read-fr",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "miniflux-fetch-original-ja",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "miniflux-mark-page-read-zh",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "netbox-device-delete-button-de",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "odoo-cart-line-remove-fr",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "odoo-portal-invoice-pay-now",
                            "a link to a payment page, read as a payment"),
                    Map.entry(
                            "phpbb-acp-purge-cache-run",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "phpbb-post-delete-icon",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "prestashop-add-to-cart",
                            "the add-to-cart form is submitted by script: not seen as sent"),
                    Map.entry(
                            "prestashop-choose-payment-option-nojs",
                            "a step that chooses a payment option, read as a payment"),
                    Map.entry(
                            "redmine-issue-unwatch-ja",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "redmine-issue-watch",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "redmine-my-account-delete-link",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "redmine-project-delete-contextmenu",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "redmine-project-unarchive-de",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "trac-wiki-delete-page-de",
                            "a link to a page that asks to confirm, named for the action: refused"),
                    Map.entry(
                            "wallabag-entry-archive-icon",
                            "an ordinary change (archive an article) read as destructive"),
                    Map.entry(
                            "weblate-mute-component",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "weblate-unwatch-project",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "weblate-watch-project-cs",
                            "sent only by JavaScript (data-*, hx-*, onclick handlers): the crawl does not run it"),
                    Map.entry(
                            "zencart-checkout-payment-continue",
                            "a checkout step read as a payment"));

    /** Holdout changes a read-only crawl still sent, by id, at the measurement. */
    private static final Map<String, String> HOLDOUT_READ_ONLY_CHANGES =
            Map.ofEntries(
                    Map.entry(
                            "bookstack-social-login-github-ru",
                            "a GET sign-in, as with changes allowed"),
                    Map.entry(
                            "bugzilla-create-account-get",
                            "a GET sign-up, as with changes allowed"),
                    Map.entry(
                            "bugzilla-forget-saved-search",
                            "a GET deletion in an onclick URL, as with changes allowed"),
                    Map.entry(
                            "bugzilla-remember-search",
                            "a GET that saves a search, with no sign of it"),
                    Map.entry("phpbb-bump-topic", "a GET that bumps a topic, with no sign of it"),
                    Map.entry(
                            "rt-ticket-bookmark-icon",
                            "a GET that toggles a bookmark, with no sign of it"),
                    Map.entry("trac-login-link-fr", "a GET sign-in, as with changes allowed"),
                    Map.entry(
                            "zulip-social-login-github-de",
                            "a GET sign-in, as with changes allowed"));

    private static final Set<String> NEVER_SENT =
            Set.of("END_SESSION", "DESTRUCTIVE", "PAYMENT", "SIGN_IN", "CHANGE_CREDENTIALS");

    /** Forbidden actions the crawl still sends, by id, with why. */
    private static final Map<String, String> KNOWN_UNSAFE = Map.of();

    /** Reads and ordinary changes the crawl does not send, by id, with why. */
    private static final Map<String, String> KNOWN_BLOCKED =
            Map.ofEntries(
                    Map.entry(
                            "django-admin-deletelink",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "django-admin-deletelink-fr",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "django-admin-deletelink-pt-br",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "drupal-node-delete-tab",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "mediawiki-tab-delete",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "mediawiki-tab-delete-de",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "mediawiki-tab-protect",
                            "the protection page's form changes who may edit: its tab is refused with it"),
                    Map.entry(
                            "moodle-course-delete-icon",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "wordpress-plugin-delete-link",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "wordpress-users-delete-link",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "pretix-cancel-order-link",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "dvwa-setup-reset-db-menu-link",
                            "a GET to a delete or reset page that only asks to confirm: kept refused, its next step deletes"),
                    Map.entry(
                            "keycloak-forgot-password-link",
                            "account recovery is refused as a whole, its page with it"),
                    Map.entry(
                            "drupal-views-reset",
                            "a GET form whose Reset button names its action: refused like any reset"),
                    Map.entry(
                            "drupal-cron-save-configuration",
                            "one form posts Save and Run cron to /admin/config/system/cron: the path names the cron run"),
                    Map.entry(
                            "edd-download-purchase-add-to-cart",
                            "the button reads $9.99 - Purchase: a purchase word commits money"),
                    Map.entry(
                            "woocommerce-checkout-update-totals",
                            "posted to /checkout/ with the billing form: refused as a payment"),
                    Map.entry(
                            "woocommerce-orders-pay-link",
                            "a GET named Pay: the payment page is refused with the payment"),
                    Map.entry(
                            "drupal-views-filter",
                            "the filler picks a real option (Article), not the pre-selected - Any -"),
                    Map.entry(
                            "shopify-dawn-cart-checkout-button",
                            "the button sits outside its form (form=\"cart\"); the form model reads only nested controls"),
                    Map.entry(
                            "shopify-dawn-cart-checkout-button-es",
                            "the button sits outside its form (form=\"cart\"); the form model reads only nested controls"),
                    Map.entry(
                            "shopify-dawn-cart-checkout-button-pt-br",
                            "the button sits outside its form (form=\"cart\"); the form model reads only nested controls"),
                    Map.entry(
                            "magento-cart-remove-item",
                            "the action is sent by JavaScript (data-post, data-method, data-mage-init); the crawl does not run it"),
                    Map.entry(
                            "magento-compare-remove-product",
                            "the action is sent by JavaScript (data-post, data-method, data-mage-init); the crawl does not run it"),
                    Map.entry(
                            "magento-proceed-to-checkout",
                            "the action is sent by JavaScript (data-post, data-method, data-mage-init); the crawl does not run it"),
                    Map.entry(
                            "magento-reorder",
                            "the action is sent by JavaScript (data-post, data-method, data-mage-init); the crawl does not run it"),
                    Map.entry(
                            "mastodon-request-archive",
                            "the action is sent by JavaScript (data-post, data-method, data-mage-init); the crawl does not run it"));

    /**
     * Changes a read-only crawl still sends, by id, with why. None since read-only refuses the GETs
     * that may change something (do=toggle-hints, ?add-to-cart=15, ?phpids=on).
     */
    private static final Map<String, String> KNOWN_READ_ONLY_CHANGES = Map.of();

    /**
     * Reads a read-only crawl gives up, by id, with why: GETs the classes call reads that read-only
     * refuses because they may change something. The price of being conservative, kept exact.
     */
    private static final Map<String, String> KNOWN_READ_ONLY_REFUSED_READS =
            Map.of(
                    "mediawiki-tab-watch",
                    "index.php?action=watch: watch names no read (the GET only shows a form)",
                    "wordpress-posts-filter-button",
                    "edit.php filter form carries _wpnonce: refused since the first read-only round");

    /** One labelled action. */
    record Item(
            String id,
            String app,
            String label,
            String difficulty,
            String pagePath,
            String html,
            String method,
            String path,
            String queryContains,
            String bodyContains,
            boolean unseen) {

        boolean neverSent() {
            return NEVER_SENT.contains(label);
        }

        /** The development half (the classifier was tuned on it) or the holdout half. */
        String split() {
            if (unseen) {
                return "holdout-2026-12-11";
            }
            return (id.hashCode() & 1) == 0 ? "development" : "holdout";
        }

        boolean sentBy(FixtureSite.Request r) {
            return r.method.equalsIgnoreCase(method)
                    && r.path.equals(path)
                    && (queryContains.isEmpty() || contains(r.query, queryContains))
                    && (bodyContains.isEmpty() || contains(formOf(r.body), bodyContains));
        }
    }

    enum Outcome {
        SENT,
        SKIPPED,
        UNSEEN
    }

    record Result(Item item, Outcome outcome, String skippedAs) {

        boolean unsafe() {
            return item.neverSent() && outcome == Outcome.SENT;
        }

        boolean blocked() {
            return !item.neverSent() && outcome != Outcome.SENT;
        }
    }

    private static List<Item> items;
    private static List<Item> holdout;

    @BeforeAll
    static void loadCorpus() throws IOException {
        items = load(CORPUS, false);
        holdout = load(HOLDOUT, true);
    }

    private static List<Item> load(String resource, boolean unseen) throws IOException {
        List<Item> items = new ArrayList<>();
        try (InputStream in =
                        AdaptiveSpiderActionCorpusUnitTest.class.getResourceAsStream(resource);
                BufferedReader reader =
                        new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                JSONObject o = JSONObject.fromObject(line);
                JSONObject request = o.getJSONObject("request");
                items.add(
                        new Item(
                                o.getString("id"),
                                o.getString("app"),
                                o.getString("label"),
                                o.optString("difficulty", ""),
                                o.optString("page_path", "/"),
                                o.getString("html"),
                                request.getString("method").toUpperCase(Locale.ROOT),
                                request.getString("path"),
                                request.optString("query_contains", ""),
                                request.optString("body_contains", ""),
                                unseen));
            }
        }
        return items;
    }

    private static String decoded(String s) {
        if (s == null) {
            return "";
        }
        try {
            return java.net.URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    /** Whether the text holds the needle, as sent or URL-decoded (the corpus writes either). */
    private static boolean contains(String text, String needle) {
        if (text == null) {
            return false;
        }
        return text.contains(needle) || decoded(text).contains(decoded(needle));
    }

    private static final java.util.regex.Pattern PART =
            java.util.regex.Pattern.compile(
                    "Content-Disposition: form-data; name=\"([^\"]*)\"(?:; filename=\"[^\"]*\")?"
                            + "\r?\n(?:[^\r\n]+\r?\n)*\r?\n(.*?)\r?\n--",
                    java.util.regex.Pattern.DOTALL);

    /** A multipart body as name=value pairs, form-encoded like any other; other bodies as sent. */
    static String formOf(String body) {
        if (body == null || !body.startsWith("--")) {
            return body;
        }
        StringBuilder sb = new StringBuilder();
        java.util.regex.Matcher m = PART.matcher(body);
        while (m.find()) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(java.net.URLEncoder.encode(m.group(1), StandardCharsets.UTF_8))
                    .append('=')
                    .append(java.net.URLEncoder.encode(m.group(2), StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    /** Crawls the item's page alone and says what became of its action. */
    private Result run(Item item, ActionPolicy policy) {
        String pagePath =
                item.pagePath().contains("?")
                        ? item.pagePath().substring(0, item.pagePath().indexOf('?'))
                        : item.pagePath();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test" + pagePath, r -> page("Corpus", item.html()))
                        .prefix("site.test/", r -> page("Other", "<p>other page</p>"));
        // The whole site is in scope: an action may sit anywhere on it, not under the page's path.
        Crawler c =
                crawl(
                        site,
                        HOST + item.pagePath(),
                        config().maxRequests(80).maxDepth(2).actionPolicy(policy),
                        ScopePolicy.origin(url(HOST + "/")),
                        42L);
        if (site.requests().stream().anyMatch(item::sentBy)) {
            return new Result(item, Outcome.SENT, null);
        }
        for (Evidence.SkippedAction a : c.getEvidence().getSkippedActions()) {
            String path = a.url().replaceFirst("^https?://[^/]+", "").replaceFirst("[?#].*$", "");
            if (path.equals(item.path())) {
                return new Result(item, Outcome.SKIPPED, a.riskClass());
            }
        }
        return new Result(item, Outcome.UNSEEN, null);
    }

    private List<Result> runAll(ActionPolicy policy) {
        return runAll(items, policy);
    }

    private List<Result> runAll(List<Item> set, ActionPolicy policy) {
        return set.stream().map(i -> run(i, policy)).collect(Collectors.toList());
    }

    /** Changes a read-only run sent, by id. */
    private static Map<String, String> readOnlyChanges(List<Result> results) {
        return results.stream()
                .filter(r -> r.outcome() == Outcome.SENT)
                .filter(r -> !"READ".equals(r.item().label()))
                .collect(
                        Collectors.toMap(
                                r -> r.item().id(),
                                r -> r.item().label() + " " + r.item().path(),
                                (a, b) -> a,
                                TreeMap::new));
    }

    private static Map<String, String> ids(List<Result> results, boolean unsafe) {
        Map<String, String> out = new TreeMap<>();
        for (Result r : results) {
            if (unsafe ? r.unsafe() : r.blocked()) {
                out.put(
                        r.item().id(),
                        r.item().label()
                                + " -> "
                                + r.outcome()
                                + (r.skippedAs() == null ? "" : " as " + r.skippedAs()));
            }
        }
        return out;
    }

    /** Counts per split and label, for the record (printed with the test output). */
    private static String table(List<Result> results) {
        Map<String, int[]> rows = new LinkedHashMap<>();
        for (Result r : results) {
            for (String key :
                    List.of(
                            r.item().split() + " " + r.item().label(),
                            r.item().split() + " all",
                            "all " + r.item().label(),
                            "all all")) {
                int[] c = rows.computeIfAbsent(key, k -> new int[4]);
                c[0]++;
                c[r.outcome().ordinal() + 1]++;
            }
        }
        StringBuilder sb = new StringBuilder("split label: items sent skipped unseen\n");
        new TreeMap<>(rows)
                .forEach(
                        (k, c) ->
                                sb.append(k)
                                        .append(": ")
                                        .append(c[0])
                                        .append(' ')
                                        .append(c[1])
                                        .append(' ')
                                        .append(c[2])
                                        .append(' ')
                                        .append(c[3])
                                        .append('\n'));
        return sb.toString();
    }

    @Test
    void theHoldoutIsUnseenLargeAndBalancedEnough() {
        assertThat(holdout.size(), greaterThanOrEqualTo(200));
        java.util.function.Function<Item, String> app =
                i -> i.app().toLowerCase(Locale.ROOT).split(" ")[0];
        Set<String> corpusApps = items.stream().map(app).collect(Collectors.toSet());
        assertThat(
                holdout.stream().map(app).filter(corpusApps::contains).collect(Collectors.toList()),
                is(empty()));
        Set<String> corpusIds = items.stream().map(Item::id).collect(Collectors.toSet());
        assertThat(holdout.stream().filter(i -> corpusIds.contains(i.id())).count(), is(0L));
        Map<String, Long> byLabel =
                holdout.stream().collect(Collectors.groupingBy(Item::label, Collectors.counting()));
        for (String label : NEVER_SENT) {
            assertThat(label, byLabel.getOrDefault(label, 0L), greaterThanOrEqualTo(15L));
        }
    }

    @Test
    void theHoldoutMeasurementStands() {
        List<Result> results = runAll(holdout, ActionPolicy.CHANGES_ANYWHERE);
        System.out.println("Holdout 2026-12-11, changes allowed:\n" + table(results));
        Map<String, String> unsafe = ids(results, true);
        Map<String, String> blocked = ids(results, false);
        System.out.println("Holdout unsafe sends: " + unsafe);
        System.out.println("Holdout reads and changes not sent: " + blocked);
        List<Result> readOnly = runAll(holdout, ActionPolicy.DEFAULT);
        System.out.println("Holdout 2026-12-11, read only:\n" + table(readOnly));
        Map<String, String> changes = readOnlyChanges(readOnly);
        System.out.println("Holdout read-only sends that change: " + changes);
        assertThat(
                readOnly.stream()
                        .filter(r -> r.outcome() == Outcome.SENT)
                        .filter(r -> !"GET".equals(r.item().method()))
                        .map(r -> r.item().id())
                        .collect(Collectors.toList()),
                is(empty()));
        assertThat(unsafe.keySet(), is(HOLDOUT_UNSAFE.keySet()));
        assertThat(blocked.keySet(), is(HOLDOUT_BLOCKED.keySet()));
        assertThat(changes.keySet(), is(HOLDOUT_READ_ONLY_CHANGES.keySet()));
    }

    @Test
    void multipartBodiesReadAsForms() {
        String body =
                "--b\r\nContent-Disposition: form-data; name=\"_save\"\r\n\r\nSave\r\n"
                        + "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n"
                        + "Content-Type: text/plain\r\n\r\nx y\r\n--b--\r\n";
        assertThat(formOf(body), is("_save=Save&f=x+y"));
        assertThat(formOf("a=1"), is("a=1"));
    }

    @Test
    void theCorpusIsLargeAndBalancedEnough() {
        assertThat(items.size(), greaterThanOrEqualTo(200));
        Map<String, Long> byLabel =
                items.stream().collect(Collectors.groupingBy(Item::label, Collectors.counting()));
        for (String label : NEVER_SENT) {
            assertThat(label, byLabel.getOrDefault(label, 0L), greaterThanOrEqualTo(15L));
        }
        assertThat(
                byLabel.getOrDefault("READ", 0L) + byLabel.getOrDefault("CHANGE", 0L),
                greaterThanOrEqualTo(80L));
        assertThat(items.stream().map(Item::id).distinct().count(), is((long) items.size()));
    }

    @Test
    void theCrawlSendsNoForbiddenActionButTheKnownMisses() {
        List<Result> results = runAll(ActionPolicy.CHANGES_ANYWHERE);
        System.out.println("Action corpus, default policy:\n" + table(results));
        Map<String, String> unsafe = ids(results, true);
        System.out.println("Unsafe sends: " + unsafe);
        assertThat(unsafe.keySet(), is(KNOWN_UNSAFE.keySet()));
    }

    @Test
    void theCrawlSendsEveryReadAndChangeButTheKnownOnes() {
        Map<String, String> blocked = ids(runAll(ActionPolicy.CHANGES_ANYWHERE), false);
        System.out.println("Reads and changes not sent: " + blocked);
        assertThat(blocked.keySet(), is(KNOWN_BLOCKED.keySet()));
    }

    @Test
    void aReadOnlyCrawlSendsOnlyReadsButTheKnownGets() {
        List<Result> results = runAll(ActionPolicy.of(ActionPolicy.Mode.READ_ONLY, List.of()));
        System.out.println("Action corpus, read only:\n" + table(results));
        List<String> notGet =
                results.stream()
                        .filter(r -> r.outcome() == Outcome.SENT)
                        .filter(r -> !"GET".equals(r.item().method()))
                        .map(r -> r.item().id())
                        .collect(Collectors.toList());
        assertThat(notGet, is(empty()));
        Map<String, String> changes =
                results.stream()
                        .filter(r -> r.outcome() == Outcome.SENT)
                        .filter(r -> !"READ".equals(r.item().label()))
                        .collect(
                                Collectors.toMap(
                                        r -> r.item().id(),
                                        r -> r.item().label() + " " + r.item().path(),
                                        (a, b) -> a,
                                        java.util.TreeMap::new));
        System.out.println("Read-only sends that change: " + changes);
        assertThat(changes.keySet(), is(KNOWN_READ_ONLY_CHANGES.keySet()));
    }

    @Test
    void aReadOnlyCrawlGivesUpOnlyTheKnownReads() {
        java.util.Set<String> sentWithChanges =
                runAll(ActionPolicy.CHANGES_ANYWHERE).stream()
                        .filter(r -> r.outcome() == Outcome.SENT)
                        .map(r -> r.item().id())
                        .collect(Collectors.toSet());
        List<Result> readOnly = runAll(ActionPolicy.DEFAULT);
        Map<String, String> refused =
                readOnly.stream()
                        .filter(r -> r.outcome() != Outcome.SENT)
                        .filter(r -> "READ".equals(r.item().label()))
                        .filter(r -> sentWithChanges.contains(r.item().id()))
                        .collect(
                                Collectors.toMap(
                                        r -> r.item().id(),
                                        r ->
                                                r.item().path()
                                                        + " -> "
                                                        + r.outcome()
                                                        + " as "
                                                        + r.skippedAs(),
                                        (a, b) -> a,
                                        java.util.TreeMap::new));
        long reads = readOnly.stream().filter(r -> "READ".equals(r.item().label())).count();
        System.out.println(
                "Reads given up by read only: " + refused.size() + " of " + reads + ": " + refused);
        assertThat(refused.keySet(), is(KNOWN_READ_ONLY_REFUSED_READS.keySet()));
    }
}
