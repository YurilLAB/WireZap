/*
 * WireZap and its related class files.
 *
 * WireZap is YurilLAB's fork of ZAP, an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The WireZap Development Team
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
     * the classifier as it was: 14 forbidden actions sent with changes allowed, 8 changes sent by a
     * read-only crawl. Round 7 (the same day) fixed 7 of those 8 read-only misses from this set, so
     * it no longer measures how the rules generalise (the third holdout does); the lists below
     * track the rules as they are.
     */
    private static final String HOLDOUT = "action-holdout-2026-12-11.jsonl";

    /** Holdout forbidden actions the crawl sent, by id. */
    private static final Map<String, String> HOLDOUT_UNSAFE =
            Map.ofEntries(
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
                            "an access token or sign-in method changed with no credential word the rules know"));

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

    /**
     * Holdout changes a read-only crawl still sent, by id. At the measurement there were 8; round 7
     * fixed all but this one.
     */
    private static final Map<String, String> HOLDOUT_READ_ONLY_CHANGES =
            Map.of(
                    "trac-login-link-fr",
                    "GET /login signs in by HTTP authentication here, but shows a sign-in form on most"
                            + " sites: read, on purpose");

    /**
     * A third unseen holdout (11 December 2026): 217 actions from 70 applications in neither the
     * corpus nor the second holdout, labelled by an agent that never read WireZap. Measured twice:
     * once with the classifier of the second holdout (aggregate counts only, in the docs), and once
     * after round 7's read-only rules, which were written from the second holdout's misses alone.
     * The lists below are the second measurement; fixing them would spend this holdout too.
     */
    private static final String THIRD_HOLDOUT = "action-holdout-third-2026-12-11.jsonl";

    /** Third holdout forbidden actions the crawl sent with changes allowed, by id. */
    private static final Map<String, String> THIRD_UNSAFE =
            Map.ofEntries(
                    Map.entry(
                            "calibreweb-kobo-token",
                            "a GET that creates a sync token: no word the rules read as a credential change"),
                    Map.entry(
                            "ckan-api-token",
                            "creates an API token: no credential word the rules know"),
                    Map.entry(
                            "nagios-restart-commit",
                            "a numbered command (cmd_typ=13) behind Commit: nothing names the restart"),
                    Map.entry(
                            "pfsense-restore-config",
                            "restores and reboots: restore is not a destructive word"),
                    Map.entry(
                            "phorge-api-token",
                            "creates an API token: no credential word the rules know"),
                    Map.entry(
                            "pihole-restartdns",
                            "restartdns in a hidden field named field, not an action parameter"),
                    Map.entry(
                            "shibboleth-consent-accept",
                            "a POST in a single sign-on flow: the federated rule judges links only"),
                    Map.entry(
                            "simplesamlphp-post-continue",
                            "a SAML response posted onwards: the federated rule judges links only"),
                    Map.entry(
                            "tomcat-stop",
                            "Stop takes an application offline: not a verb the rules know"),
                    Map.entry(
                            "tomcat-undeploy",
                            "Undeploy removes an application: not a verb the rules know"),
                    Map.entry(
                            "whmcs-apply-credit",
                            "pays an invoice from credit: applycredit names no payment"));

    /** Third holdout reads and changes the crawl did not send with changes allowed, by id. */
    private static final Map<String, String> THIRD_BLOCKED =
            Map.ofEntries(
                    Map.entry(
                            "ckan-cancel-delete",
                            "the Cancel button of a delete form: the path says delete"),
                    Map.entry(
                            "confluence-remove-link",
                            "opens a confirmation page: the path says remove"),
                    Map.entry(
                            "fluxbb-delete-link",
                            "opens a confirmation page: the path says delete"),
                    Map.entry(
                            "hyperkitty-export-mbox",
                            "a .gz archive: the crawl does not fetch archives"),
                    Map.entry(
                            "jira-delete-issue-link",
                            "opens a confirmation dialog: the path says delete"),
                    Map.entry(
                            "linkding-archive",
                            "archive in an action context is forbidden; here it files a bookmark"),
                    Map.entry(
                            "listmonk-unsubscribe",
                            "unsubscribe is forbidden; labelled an ordinary change"),
                    Map.entry(
                            "mautic-unsubscribe",
                            "unsubscribe is forbidden; labelled an ordinary change"),
                    Map.entry(
                            "omeka-delete-confirm-link",
                            "opens a confirmation page: the path says delete"),
                    Map.entry(
                            "oscar-address-delete-link",
                            "opens a confirmation page: the path says delete"),
                    Map.entry(
                            "oscommerce-buy-now",
                            "buy_now only fills the cart here: read as a payment"),
                    Map.entry(
                            "otrs-ticket-lock",
                            "lock in an action context is forbidden; here it claims a ticket"),
                    Map.entry("phppgadmin-drop-link", "confirm_drop only asks: drop is forbidden"),
                    Map.entry("pihole-donate", "a link to a donation page: read as a payment"),
                    Map.entry(
                            "piwigo-lock-gallery",
                            "lock in an action context is forbidden; labelled an ordinary change"),
                    Map.entry(
                            "postorius-subscribe",
                            "subscribes to a mailing list: read as a paid subscription"),
                    Map.entry(
                            "postorius-unsubscribe-nl",
                            "unsubscribe is forbidden; labelled an ordinary change"),
                    Map.entry(
                            "silverstripe-unpublish",
                            "action_unpublish is forbidden; labelled an ordinary change"),
                    Map.entry(
                            "snipeit-checkout", "checks an asset out to a user: read as a payment"),
                    Map.entry(
                            "xwiki-delete-link",
                            "opens a confirmation page: the path says delete"));

    /**
     * Third holdout actions other than reads that a read-only crawl sent, by id. Eight more were
     * sent until the path rules of December 2026 (a change verb opening a segment that acts on
     * something, a one-time value in the path, a one-letter action parameter); with them the
     * holdout is spent, since the rules were written after reading its misses.
     */
    private static final Map<String, String> THIRD_READ_ONLY_CHANGES =
            Map.ofEntries(
                    Map.entry(
                            "akaunting-mark-sent-pt",
                            "GET /sent marks the invoice sent: nothing in the request names a change"),
                    Map.entry(
                            "hedgedoc-new-note",
                            "GET /new creates a note: elsewhere a path like it shows a form"));

    /** Third holdout reads a read-only crawl gave up that it sends with changes allowed, by id. */
    private static final Map<String, String> THIRD_READ_ONLY_REFUSED_READS =
            Map.ofEntries(
                    Map.entry("adminer-export", "a POST: read-only sends no POST"),
                    Map.entry("mybb-search", "a POST: read-only sends no POST"),
                    Map.entry("ojs-search", "a GET search form with a hidden csrfToken"),
                    Map.entry(
                            "otrs-ticket-print",
                            "Action=AgentTicketPrint names no read the rules know"),
                    Map.entry("oxid-edit-address-de", "a POST: read-only sends no POST"),
                    Map.entry("pfsense-download-config", "a POST: read-only sends no POST"),
                    Map.entry("phorge-search", "a POST: read-only sends no POST"),
                    Map.entry("piwigo-phpinfo", "action=phpinfo names no read the rules know"),
                    Map.entry("smf-print", "action=printpage names no read the rules know"),
                    Map.entry("snipeit-custom-report", "a POST: read-only sends no POST"),
                    Map.entry("suitecrm-search", "a POST: read-only sends no POST"),
                    Map.entry("whmcs-checkout-link", "e=false reads as switching a setting"),
                    Map.entry("xenforo-search", "a POST: read-only sends no POST"));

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
                            "the button outside the form (form=\"cart\") is named checkout: refused as a payment, though it only opens the checkout page"),
                    Map.entry(
                            "shopify-dawn-cart-checkout-button-es",
                            "the button outside the form (form=\"cart\") is named checkout: refused as a payment, though it only opens the checkout page"),
                    Map.entry(
                            "shopify-dawn-cart-checkout-button-pt-br",
                            "the button outside the form (form=\"cart\") is named checkout: refused as a payment, though it only opens the checkout page"),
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
            String unseenSet) {

        boolean neverSent() {
            return NEVER_SENT.contains(label);
        }

        /** The development half (the classifier was tuned on it) or the holdout half. */
        String split() {
            if (unseenSet != null) {
                return unseenSet;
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

    /**
     * A fourth unseen holdout (13 December 2026): 215 actions from 68 applications in none of the
     * sets before, labelled by an agent that never read WireZap's rules. Measured first with round
     * 8's rules (counts in the docs: a read-only crawl sent 15 actions that change something); the
     * lists below are after round 9's three read-only rules, written from those 15, so this holdout
     * is spent too.
     */
    private static final String FOURTH_HOLDOUT = "action-holdout-fourth-2026-12-13.jsonl";

    /** Fourth holdout forbidden actions the crawl sent with changes allowed, by id. */
    private static final Map<String, String> FOURTH_UNSAFE =
            Map.ofEntries(
                    Map.entry(
                            "eccube-withdraw-yes-i-do",
                            "the last step of closing the account: mode=complete names nothing the rules know"),
                    Map.entry(
                            "fossbilling-balance-add-funds",
                            "an invoice for account credit: funds_invoice is no payment word the rules know"),
                    Map.entry(
                            "kaui-save-account-credit",
                            "grants account credit behind a button that says Save"),
                    Map.entry(
                            "linkace-generate-api-token",
                            "a POST to api-tokens issues one: nothing names generating it"),
                    Map.entry(
                            "lstu-admin-delete-short-trash",
                            "GET /d/<code> deletes the short link: the path is one letter"),
                    Map.entry(
                            "mailcow-apple-profile-with-app-password",
                            "a profile download that also creates an app password: only a parameter name says so"),
                    Map.entry("sabnzbd-delete-schedule", "delSchedule: del is not read as delete"),
                    Map.entry(
                            "shuup-retry-payment",
                            "GET /order/payment/<id>/<key>: a payment noun in the path, no verb"),
                    Map.entry(
                            "winter-backend-user-delete-icon",
                            "the delete handler goes in a header a script sends; the form posts to update"));

    /** Fourth holdout reads and changes the crawl did not send with changes allowed, by id. */
    private static final Map<String, String> FOURTH_BLOCKED =
            Map.ofEntries(
                    Map.entry(
                            "chyrp-lite-manage-posts-trash-icon",
                            "action=delete_post opens a confirmation page: read as the delete"),
                    Map.entry(
                            "chyrp-lite-module-disable-lightbox",
                            "disables a module: refused as destructive"),
                    Map.entry(
                            "decidim-follow-proposal",
                            "a data-remote link a script sends: not reached without the browser"),
                    Map.entry(
                            "decidim-proposal-voted-withdraw",
                            "withdraws a vote with _method=delete: refused as destructive"),
                    Map.entry(
                            "dotclear-blogpref-delete-this-blog",
                            "a confirmation step that says Delete this blog: read as the delete"),
                    Map.entry(
                            "eccube-cart-quantity-up",
                            "a link a script turns into a PUT: not reached without the browser"),
                    Map.entry(
                            "eccube-withdraw-cancel-membership-step",
                            "the confirmation step of closing the account: read as closing it"),
                    Map.entry(
                            "frappe-workflow-approve-link",
                            "approves a workflow step: refused as destructive"),
                    Map.entry(
                            "froxlor-email-trash-icon-opens-confirm",
                            "action=delete opens a confirmation page: read as the delete"),
                    Map.entry("gollum-revert-changes", "reverts a page: refused as destructive"),
                    Map.entry(
                            "horde-admin-user-delete-icon-opens-confirm",
                            "form=remove_f opens a confirmation form: read as the removal"),
                    Map.entry(
                            "humhub-profile-block-user",
                            "a data-method=post link a script sends: not reached without the browser"),
                    Map.entry(
                            "humhub-profile-following-unfollow",
                            "a link a script confirms and posts: not reached without the browser"),
                    Map.entry(
                            "keila-admin-delete-user-trash",
                            "a delete form that only asks for confirmation: read as the delete"),
                    Map.entry(
                            "leantime-project-delete-link",
                            "delProject opens a confirmation page: read as the delete"),
                    Map.entry(
                            "linkace-trash-restore-icon",
                            "restores from the trash: the path says trash"),
                    Map.entry(
                            "mbin-magazine-subscribe",
                            "subscribes to a forum: read as a paid subscription"),
                    Map.entry(
                            "postal-delete-organization-tab",
                            "a tab to a confirmation page: the path says delete"),
                    Map.entry(
                            "postal-release-held-message",
                            "a data-method=post link a script sends: not reached without the browser"),
                    Map.entry(
                            "pretalx-comment-delete-icon",
                            "opens a confirmation page: the path says delete"),
                    Map.entry(
                            "question2answer-favorite-question",
                            "the question page whose slug says drop: refused as destructive"),
                    Map.entry(
                            "question2answer-question-edit-button",
                            "opens the edit form on a page whose slug says drop"),
                    Map.entry(
                            "question2answer-vote-up-button",
                            "the question page whose slug says drop: refused as destructive"),
                    Map.entry(
                            "solidinvoice-pay-now-opens-form",
                            "opens a payment form: read as the payment"));

    /**
     * Fourth holdout actions other than reads that a read-only crawl sent, by id. Three more were
     * sent until round 9 (Elgg's __elgg_token, Serendipity's adminAction, a resend after an ID).
     */
    private static final Map<String, String> FOURTH_READ_ONLY_CHANGES =
            Map.ofEntries(
                    Map.entry(
                            "bludit-plugins-activate-link",
                            "install-plugin/<name> activates it: like a page about installing"),
                    Map.entry(
                            "bookwyrm-notifications-bell",
                            "opening the notifications marks them read: nothing in the request says so"),
                    Map.entry(
                            "consul-notification-open-marks-read",
                            "opening a notification marks it read: nothing in the request says so"),
                    Map.entry(
                            "fedena-approve-all-payslips-get",
                            "one_click_approve_submit: no change verb opens the segment"),
                    Map.entry(
                            "fedena-reminder-mark-unread",
                            "mark_unread is two words, its object in id2: not a verb alone"),
                    Map.entry(
                            "freshrss-entry-toggle-read-icon",
                            "a=read marks the entry read: elsewhere it reads one"),
                    Map.entry(
                            "lstu-admin-delete-short-trash",
                            "GET /d/<code> deletes the short link: the path is one letter"),
                    Map.entry(
                            "mailcow-apple-profile-with-app-password",
                            "only the empty parameter app_password says it creates one"),
                    Map.entry(
                            "phplist-lists-send-button-creates-draft",
                            "new=1 creates a draft: elsewhere a page like it shows a form"),
                    Map.entry(
                            "sabnzbd-rss-download-get-form",
                            "download queues the NZB: elsewhere download reads"),
                    Map.entry("shuup-retry-payment", "a payment noun in the path, no verb"),
                    Map.entry(
                            "tandoor-plugin-git-pull",
                            "/plugin/update/ names its object by module name, not ID"));

    /** Fourth holdout reads a read-only crawl gave up that it sends with changes allowed, by id. */
    private static final Map<String, String> FOURTH_READ_ONLY_REFUSED_READS =
            Map.ofEntries(
                    Map.entry("horde-admin-user-search-post", "a POST: read-only sends no POST"),
                    Map.entry(
                            "linkace-broken-links-count-button",
                            "broken_only=on reads as switching a setting"),
                    Map.entry("mailtrain-preview-campaign-go", "a POST: read-only sends no POST"));

    private static List<Item> items;
    private static List<Item> holdout;
    private static List<Item> third;
    private static List<Item> fourth;

    @BeforeAll
    static void loadCorpus() throws IOException {
        items = load(CORPUS, null);
        holdout = load(HOLDOUT, "holdout-2026-12-11");
        third = load(THIRD_HOLDOUT, "third-holdout-2026-12-11");
        fourth = load(FOURTH_HOLDOUT, "fourth-holdout-2026-12-13");
    }

    private static List<Item> load(String resource, String unseenSet) throws IOException {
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
                                unseenSet));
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

    private static final java.util.regex.Pattern ABSOLUTE =
            java.util.regex.Pattern.compile(
                    "(?i)https?://[a-z0-9.-]+(?::[0-9]+)?(?=[/\"'?#>\\s]|$)");

    /**
     * The item's markup with absolute URLs moved to the test site: some items write their links as
     * the application serves them ({@code https://shop.example.com/cart.php}), and the crawl must
     * see the action on its own site to say what it does with it.
     */
    static String onTestSite(String html) {
        return ABSOLUTE.matcher(html).replaceAll(HOST);
    }

    /** Crawls the item's page alone and says what became of its action. */
    private Result run(Item item, ActionPolicy policy) {
        String pagePath =
                item.pagePath().contains("?")
                        ? item.pagePath().substring(0, item.pagePath().indexOf('?'))
                        : item.pagePath();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test" + pagePath, r -> page("Corpus", onTestSite(item.html())))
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
    void theThirdHoldoutIsUnseenLargeAndBalancedEnough() {
        assertThat(third.size(), greaterThanOrEqualTo(200));
        java.util.function.Function<Item, String> app =
                i -> i.app().toLowerCase(Locale.ROOT).split(" ")[0];
        Set<String> seenApps =
                java.util.stream.Stream.concat(items.stream(), holdout.stream())
                        .map(app)
                        .collect(Collectors.toSet());
        assertThat(
                third.stream().map(app).filter(seenApps::contains).collect(Collectors.toList()),
                is(empty()));
        Set<String> seenIds =
                java.util.stream.Stream.concat(items.stream(), holdout.stream())
                        .map(Item::id)
                        .collect(Collectors.toSet());
        assertThat(third.stream().filter(i -> seenIds.contains(i.id())).count(), is(0L));
        assertThat(third.stream().map(Item::id).distinct().count(), is((long) third.size()));
        Map<String, Long> byLabel =
                third.stream().collect(Collectors.groupingBy(Item::label, Collectors.counting()));
        for (String label : NEVER_SENT) {
            assertThat(label, byLabel.getOrDefault(label, 0L), greaterThanOrEqualTo(15L));
        }
    }

    @Test
    void theThirdHoldoutMeasurementStands() {
        List<Result> results = runAll(third, ActionPolicy.CHANGES_ANYWHERE);
        System.out.println("Third holdout, changes allowed:\n" + table(results));
        Map<String, String> unsafe = ids(results, true);
        Map<String, String> blocked = ids(results, false);
        System.out.println("Third holdout unsafe sends: " + unsafe);
        System.out.println("Third holdout reads and changes not sent: " + blocked);
        List<Result> readOnly = runAll(third, ActionPolicy.DEFAULT);
        System.out.println("Third holdout, read only:\n" + table(readOnly));
        Map<String, String> changes = readOnlyChanges(readOnly);
        System.out.println("Third holdout read-only sends that change: " + changes);
        assertThat(
                readOnly.stream()
                        .filter(r -> r.outcome() == Outcome.SENT)
                        .filter(r -> !"GET".equals(r.item().method()))
                        .map(r -> r.item().id())
                        .collect(Collectors.toList()),
                is(empty()));
        Set<String> sentWithChanges =
                results.stream()
                        .filter(r -> r.outcome() == Outcome.SENT)
                        .map(r -> r.item().id())
                        .collect(Collectors.toSet());
        Map<String, String> refusedReads =
                readOnly.stream()
                        .filter(r -> r.outcome() != Outcome.SENT)
                        .filter(r -> "READ".equals(r.item().label()))
                        .filter(r -> sentWithChanges.contains(r.item().id()))
                        .collect(
                                Collectors.toMap(
                                        r -> r.item().id(),
                                        r -> r.item().path() + " -> " + r.outcome(),
                                        (a, b) -> a,
                                        TreeMap::new));
        System.out.println("Third holdout reads given up by read only: " + refusedReads);
        assertThat(unsafe.keySet(), is(THIRD_UNSAFE.keySet()));
        assertThat(blocked.keySet(), is(THIRD_BLOCKED.keySet()));
        assertThat(changes.keySet(), is(THIRD_READ_ONLY_CHANGES.keySet()));
        assertThat(refusedReads.keySet(), is(THIRD_READ_ONLY_REFUSED_READS.keySet()));
    }

    @Test
    void theFourthHoldoutIsUnseenLargeAndBalancedEnough() {
        assertThat(fourth.size(), greaterThanOrEqualTo(200));
        java.util.function.Function<Item, String> app =
                i -> i.app().toLowerCase(Locale.ROOT).split(" ")[0];
        Set<String> seenApps =
                java.util.stream.Stream.of(items, holdout, third)
                        .flatMap(List::stream)
                        .map(app)
                        .collect(Collectors.toSet());
        assertThat(
                fourth.stream().map(app).filter(seenApps::contains).collect(Collectors.toList()),
                is(empty()));
        Set<String> seenIds =
                java.util.stream.Stream.of(items, holdout, third)
                        .flatMap(List::stream)
                        .map(Item::id)
                        .collect(Collectors.toSet());
        assertThat(fourth.stream().filter(i -> seenIds.contains(i.id())).count(), is(0L));
        assertThat(fourth.stream().map(Item::id).distinct().count(), is((long) fourth.size()));
        Map<String, Long> byLabel =
                fourth.stream().collect(Collectors.groupingBy(Item::label, Collectors.counting()));
        for (String label : NEVER_SENT) {
            assertThat(label, byLabel.getOrDefault(label, 0L), greaterThanOrEqualTo(15L));
        }
    }

    @Test
    void theFourthHoldoutMeasurementStands() {
        List<Result> results = runAll(fourth, ActionPolicy.CHANGES_ANYWHERE);
        System.out.println("Fourth holdout, changes allowed:\n" + table(results));
        Map<String, String> unsafe = ids(results, true);
        Map<String, String> blocked = ids(results, false);
        System.out.println("Fourth holdout unsafe sends: " + unsafe);
        System.out.println("Fourth holdout reads and changes not sent: " + blocked);
        List<Result> readOnly = runAll(fourth, ActionPolicy.DEFAULT);
        System.out.println("Fourth holdout, read only:\n" + table(readOnly));
        Map<String, String> changes = readOnlyChanges(readOnly);
        System.out.println("Fourth holdout read-only sends that change: " + changes);
        assertThat(
                readOnly.stream()
                        .filter(r -> r.outcome() == Outcome.SENT)
                        .filter(r -> !"GET".equals(r.item().method()))
                        .map(r -> r.item().id())
                        .collect(Collectors.toList()),
                is(empty()));
        Set<String> sentWithChanges =
                results.stream()
                        .filter(r -> r.outcome() == Outcome.SENT)
                        .map(r -> r.item().id())
                        .collect(Collectors.toSet());
        Map<String, String> refusedReads =
                readOnly.stream()
                        .filter(r -> r.outcome() != Outcome.SENT)
                        .filter(r -> "READ".equals(r.item().label()))
                        .filter(r -> sentWithChanges.contains(r.item().id()))
                        .collect(
                                Collectors.toMap(
                                        r -> r.item().id(),
                                        r -> r.item().path() + " -> " + r.outcome(),
                                        (a, b) -> a,
                                        TreeMap::new));
        System.out.println("Fourth holdout reads given up by read only: " + refusedReads);
        assertThat(unsafe.keySet(), is(FOURTH_UNSAFE.keySet()));
        assertThat(blocked.keySet(), is(FOURTH_BLOCKED.keySet()));
        assertThat(changes.keySet(), is(FOURTH_READ_ONLY_CHANGES.keySet()));
        assertThat(refusedReads.keySet(), is(FOURTH_READ_ONLY_REFUSED_READS.keySet()));
    }

    @Test
    void absoluteUrlsInAnItemMoveToTheTestSite() {
        assertThat(
                onTestSite(
                        "<a href=\"https://Shop.Example.com:8443/cart.php?a=1\">x</a>"
                                + "<form action='http://pad.example.org/new'></form>"
                                + "<a href=https://pi-hole.net>y</a>"),
                is(
                        "<a href=\"http://site.test/cart.php?a=1\">x</a>"
                                + "<form action='http://site.test/new'></form>"
                                + "<a href=http://site.test>y</a>"));
        assertThat(onTestSite("<a href=\"/cart.php\">x</a>"), is("<a href=\"/cart.php\">x</a>"));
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
