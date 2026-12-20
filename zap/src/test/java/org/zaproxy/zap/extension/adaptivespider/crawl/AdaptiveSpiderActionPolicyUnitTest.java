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
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * The action policy (review of 10 December 2026): a read-only crawl sends no change, and a change
 * allowlist limits where changes go. The risk classes are heuristics, so these are the controls
 * that hold when an action is named neutrally.
 */
class AdaptiveSpiderActionPolicyUnitTest extends CrawlTestBase {

    /**
     * Reads (a link, a GET search form) and changes, one of them named neutrally: "Process" posts
     * to /admin/process, which no word rule can tell from an ordinary change.
     */
    private static FixtureSite site() {
        return new FixtureSite()
                .route(
                        "site.test/",
                        r ->
                                page(
                                        "Home",
                                        "<a href=\"/about\">About</a>"
                                                + "<form action=\"/find\"><input name=\"q\"></form>"
                                                + "<form method=\"post\" action=\"/comment\"><input name=\"name\">"
                                                + "<textarea name=\"text\"></textarea><button>Post comment</button></form>"
                                                + "<form method=\"post\" action=\"/profile\"><input name=\"nickname\">"
                                                + "<button>Save</button></form>"
                                                + "<form method=\"post\" action=\"/items/1\"><input type=\"hidden\" name=\"_method\" value=\"PUT\">"
                                                + "<input name=\"title\"><button>Update</button></form>"
                                                + "<form method=\"post\" action=\"/admin/process\"><input type=\"hidden\" name=\"id\" value=\"7\">"
                                                + "<button>Process</button></form>"))
                .route("site.test/about", r -> page("About", "<p>about us</p>"))
                .route("site.test/find", r -> page("Results", "<p>results</p>"))
                .route("site.test/comment", r -> page("Thanks", "<p>comment posted</p>"))
                .route("site.test/profile", r -> page("Profile", "<p>saved</p>"))
                .route("site.test/items/1", r -> page("Item", "<p>updated</p>"))
                .route("site.test/admin/process", r -> page("Processed", "<p>processed</p>"));
    }

    private static List<String> nonGets(FixtureSite site) {
        return site.requests().stream()
                .filter(r -> !"GET".equals(r.method))
                .map(FixtureSite.Request::toString)
                .collect(Collectors.toList());
    }

    private static Map<String, Evidence.SkippedAction> skipped(Crawler c) {
        return c.getEvidence().getSkippedActions().stream()
                .collect(Collectors.toMap(s -> s.method() + " " + s.url(), s -> s, (a, b) -> a));
    }

    private CrawlConfig.Builder policy(ActionPolicy.Mode mode, String... allowlist) {
        return config().actionPolicy(ActionPolicy.of(mode, List.of(allowlist)));
    }

    @Test
    void theDefaultCrawlSendsChanges() {
        // The control for the read-only test: the same site, default policy, posts every change.
        FixtureSite site = site();
        crawl(site, HOST + "/", config());
        assertThat(site.count("POST http://site.test/comment"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/profile"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/items/1"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/admin/process"), greaterThanOrEqualTo(1L));
    }

    @Test
    void aReadOnlyCrawlSendsNoChangeButEveryRead() {
        FixtureSite site = site();
        Crawler c = crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_ONLY));
        assertThat(nonGets(site), is(empty()));
        assertThat(site.count("GET http://site.test/about"), is(1L));
        assertThat(site.count("GET http://site.test/find"), is(1L));
        Map<String, Evidence.SkippedAction> skipped = skipped(c);
        for (String target :
                List.of(
                        "http://site.test/comment",
                        "http://site.test/profile",
                        "http://site.test/items/1",
                        "http://site.test/admin/process")) {
            Evidence.SkippedAction a = skipped.get("POST " + target);
            assertThat(target, a.riskClass(), is("CHANGE"));
            assertThat(target, a.reason(), startsWith("read-only crawl ("));
        }
        assertThat(c.getFormsSubmitted(), is(0));
    }

    @Test
    void theChangeAllowlistLimitsWhereChangesGoNotReads() {
        FixtureSite site = site();
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        policy(
                                ActionPolicy.Mode.READ_AND_CHANGE,
                                "http://site\\.test/comment",
                                "http://site\\.test/items/\\d+"));
        assertThat(site.count("POST http://site.test/comment"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/items/1"), greaterThanOrEqualTo(1L));
        assertThat(site.count("POST http://site.test/profile"), is(0L));
        assertThat(site.count("POST http://site.test/admin/process"), is(0L));
        assertThat(site.count("GET http://site.test/about"), is(1L));
        assertThat(site.count("GET http://site.test/find"), is(1L));
        Map<String, Evidence.SkippedAction> skipped = skipped(c);
        assertThat(
                skipped.get("POST http://site.test/profile").reason(),
                startsWith("not on the change allowlist ("));
        assertThat(
                skipped.get("POST http://site.test/admin/process").reason(),
                startsWith("not on the change allowlist ("));
    }

    @Test
    void anAllowlistPatternMustMatchTheWholeUrl() {
        // Like ZAP's exclusions: "/comment" alone matches no URL, so nothing is posted.
        FixtureSite site = site();
        crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_AND_CHANGE, "/comment"));
        assertThat(nonGets(site), is(empty()));
        crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_AND_CHANGE, ".*/COMMENT"));
        assertThat(nonGets(site), is(List.of("POST site.test/comment")));
    }

    @Test
    void theNeverSentClassesStayNeverSentWhateverTheAllowlist() {
        // An allowlist widens nothing: a sign-out or a delete that matches it is still skipped.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<a href=\"/logout\">Log out</a>"
                                                        + "<form method=\"post\" action=\"/delete\"><button>Delete</button></form>"
                                                        + "<form method=\"post\" action=\"/note\"><input name=\"n\"><button>Add</button></form>"))
                        .route("site.test/note", r -> page("Note", "<p>ok</p>"));
        Crawler c = crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_AND_CHANGE, ".*"));
        assertThat(site.count("GET http://site.test/logout"), is(0L));
        assertThat(site.count("POST http://site.test/delete"), is(0L));
        assertThat(site.count("POST http://site.test/note"), greaterThanOrEqualTo(1L));
        Map<String, Evidence.SkippedAction> skipped = skipped(c);
        assertThat(skipped.get("GET http://site.test/logout").riskClass(), is("END_SESSION"));
        assertThat(skipped.get("POST http://site.test/delete").riskClass(), is("DESTRUCTIVE"));
    }

    @Test
    void aReadOnlySignedInCrawlSendsNoChangeAfterLosingItsSession() {
        // A lost session makes the crawl redo what it sent since the last check, forms from a
        // fresh page: the fresh form is classified again under the same policy.
        FixtureSite site = site();
        TestIdentity alice = new TestIdentity("alice", site);
        site.expireSessionsAfter("alice", 3);
        crawl(site, HOST + "/", policy(ActionPolicy.Mode.READ_ONLY), alice);
        assertThat(nonGets(site), is(empty()));
    }

    @Test
    void verdictsCarryWhetherThePolicyLetsThemThrough() {
        RiskClassifier readOnly =
                new RiskClassifier(ActionPolicy.of(ActionPolicy.Mode.READ_ONLY, List.of()));
        RiskClassifier.Verdict read = readOnly.classifyLink("GET", url(HOST + "/a"), "A", "");
        assertThat(read.riskClass(), is(RiskClass.READ));
        assertThat(read.allowed(), is(true));
        RiskClassifier.Verdict post = readOnly.classifyLink("POST", url(HOST + "/a"), "", "");
        assertThat(post.riskClass(), is(RiskClass.CHANGE));
        assertThat(post.allowed(), is(false));
        assertThat(post.reason(), is("read-only crawl (method POST)"));
        RiskClassifier.Verdict out = readOnly.classifyLink("GET", url(HOST + "/logout"), "", "");
        assertThat(out.riskClass(), is(RiskClass.END_SESSION));
        assertThat(out.allowed(), is(false));
        assertThat(out.reason(), is("ends the session: logout"));
        assertThat(
                new RiskClassifier().classifyLink("POST", url(HOST + "/a"), "", "").allowed(),
                is(true));
    }

    @Test
    void aReadOnlyCrawlJudgesWhatAGetFormsPageSetNotWhatTheCrawlChose() {
        // Given: a search form with a ticked box (the crawl's own on), and a form whose hidden
        // field switches a setting (the page's on).
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<form action=\"/search\" method=\"get\">"
                                                        + "<input name=\"q\">"
                                                        + "<input type=\"checkbox\" name=\"exact\" checked>"
                                                        + "<button>Search</button></form>"
                                                        + "<form action=\"/prefs\" method=\"get\">"
                                                        + "<input type=\"hidden\" name=\"phpids\" value=\"on\">"
                                                        + "<input name=\"note\"><button>Go</button></form>"))
                        .prefix("site.test/", r -> page("Other", "<p>other</p>"));
        // When
        crawl(site, HOST + "/", config().actionPolicy(ActionPolicy.DEFAULT));
        // Then
        assertThat(
                site.arrivals().stream()
                        .filter(a -> a.startsWith("GET http://site.test/search?"))
                        .anyMatch(a -> a.contains("exact=on")),
                is(true));
        assertThat(site.count("GET http://site.test/prefs"), is(0L));
    }

    @Test
    void readOnlyRefusesGetsThatMayChangeSomething() {
        ActionPolicy readOnly = ActionPolicy.DEFAULT;
        for (String changing :
                List.of(
                        "/security.php?phpids=on",
                        "/index.php?page=home.php&do=toggle-hints",
                        "/shop/?add-to-cart=15",
                        "/shop/?addtocart=15",
                        "/notes?mark_read=1",
                        "/admin?debug=false",
                        "/posts?action=trash&post=4",
                        "/post.php?post=4&action=edit&_wpnonce=abc",
                        "/app?op=publish&id=2",
                        "/app?cmd=reindex",
                        "/feature?Toggle=yes")) {
            assertThat(
                    changing,
                    readOnly.refusal(RiskClass.READ, url(HOST + changing)),
                    startsWith("read-only crawl: "));
            // Changes allowed: the classes decide alone.
            assertThat(
                    changing,
                    ActionPolicy.CHANGES_ANYWHERE.refusal(RiskClass.READ, url(HOST + changing)),
                    is(nullValue()));
        }
        for (String reading :
                List.of(
                        "/",
                        "/post.php?post=4&action=edit",
                        "/wp-admin/admin.php?page=wc-settings&tab=general",
                        "/index.php?action=view&id=3",
                        "/search?q=on+sale&sort=date&page=2",
                        "/list?op=List+all",
                        "/address?street=1",
                        "/settings?tab=profile",
                        "/products?category=updates&order=asc",
                        "/archive?year=2026&month=1",
                        "/index.php?action=",
                        "/feed?format=json&amp=1",
                        "/w/index.php?title=Main_Page&action=history",
                        "/admin/accounts/108/moderation_action/new?report_id=42&type=suspend",
                        "/wp-admin/export.php?download=true&content=all",
                        "/article?id=3&print=true",
                        "/vulnerabilities/sqli/?id=1&Submit=Submit")) {
            assertThat(
                    reading,
                    readOnly.refusal(RiskClass.READ, url(HOST + reading)),
                    is(nullValue()));
        }
        assertThat(
                readOnly.refusal(RiskClass.READ, url(HOST + "/security.php?phpids=on")),
                is("read-only crawl: a GET that switches a setting: phpids=on"));
        assertThat(
                readOnly.refusal(RiskClass.READ, url(HOST + "/index.php?do=toggle-hints")),
                is("read-only crawl: a GET that names an action: do=toggle-hints"));
        assertThat(
                readOnly.refusal(RiskClass.READ, url(HOST + "/shop/?add-to-cart=15")),
                is("read-only crawl: a GET parameter named for a change: add-to-cart"));
        // The URL a GET form builds: the values the crawl chose (a typed text, a ticked box,
        // a picked option) are its own; hidden fields and the button are the page's.
        Set<String> typed = Set.of("q", "exact", "add_filter");
        assertThat(
                readOnly.refusal(
                        RiskClass.READ, url(HOST + "/search?q=tea&exact=on&add_filter=Go"), typed),
                is(nullValue()));
        assertThat(
                readOnly.refusal(
                        RiskClass.READ, url(HOST + "/search?q=tea&exact=on&add_filter=Go")),
                startsWith("read-only crawl: "));
        // A hidden field the page set is judged like a link's parameter.
        assertThat(
                readOnly.refusal(
                        RiskClass.READ, url(HOST + "/search?q=tea&phpids=on"), Set.of("q")),
                is("read-only crawl: a GET that switches a setting: phpids=on"));
        assertThat(
                readOnly.refusal(
                        RiskClass.READ, url(HOST + "/shop?add-to-cart=15&qty=1"), Set.of("qty")),
                is("read-only crawl: a GET parameter named for a change: add-to-cart"));
        assertThat(
                readOnly.refusal(
                        RiskClass.READ, url(HOST + "/edit.php?_wpnonce=5d&s=x"), Set.of("s")),
                is("read-only crawl: a GET with an anti-CSRF token is an action"));
        assertThat(
                readOnly.refusal(
                        RiskClass.READ, url(HOST + "/tool?do=purge&x=1"), Set.of("do", "x")),
                is("read-only crawl: a GET that names an action: do=purge"));
    }

    @Test
    void readOnlyRefusesOneTimeTokensNextToOtherParametersAndToggles() {
        ActionPolicy readOnly = ActionPolicy.DEFAULT;
        for (String changing :
                List.of(
                        "/posting.php?mode=bump&t=1294&hash=8d41b7c0",
                        "/buglist.cgi?cmdtype=dorem&remaction=forget&token=1765430000-yQ3pX0w9",
                        "/item?id=4&nonce=a1b2c3d4e5",
                        "/Helpers/Toggle/TicketBookmark?id=1187",
                        "/api/togglefavorite/12",
                        "/settings/toggle")) {
            assertThat(
                    changing,
                    readOnly.refusal(RiskClass.READ, url(HOST + changing)),
                    startsWith("read-only crawl: "));
            assertThat(
                    changing,
                    ActionPolicy.CHANGES_ANYWHERE.refusal(RiskClass.READ, url(HOST + changing)),
                    is(nullValue()));
        }
        for (String reading :
                List.of(
                        // A token alone is a capability link: a share or a download.
                        "/share?token=a1b2c3d4e5f6",
                        "/download?hash=8d41b7c0",
                        // Not a one-time value: too short, letters only, digits only.
                        "/topic?t=12&hash=ab12",
                        "/list?view=all&token=page",
                        "/list?view=all&token=nextpagetoken",
                        "/list?view=all&token=1765430000",
                        "/list?view=all&hash=main",
                        // A plural or a past tense is not the verb.
                        "/admin/toggles",
                        "/changes/toggled",
                        "/feature-flags?tokens=a1b2c3d4e5&x=1")) {
            assertThat(
                    reading,
                    readOnly.refusal(RiskClass.READ, url(HOST + reading)),
                    is(nullValue()));
        }
        assertThat(
                readOnly.refusal(
                        RiskClass.READ, url(HOST + "/posting.php?mode=bump&t=1294&hash=8d41b7c0")),
                is(
                        "read-only crawl: a GET with a one-time token and other parameters is an"
                                + " action: hash"));
        assertThat(
                readOnly.refusal(RiskClass.READ, url(HOST + "/Helpers/Toggle/TicketBookmark")),
                is("read-only crawl: a GET path that names a toggle: toggle"));
        // A GET form's hidden token is the page's; a field the crawl typed into is its own.
        assertThat(
                readOnly.refusal(
                        RiskClass.READ,
                        url(HOST + "/createaccount.cgi?login=a%40b.test&token=17654-Hx7Qv2Lm"),
                        Set.of("login")),
                startsWith("read-only crawl: a GET with a one-time token"));
        assertThat(
                readOnly.refusal(
                        RiskClass.READ,
                        url(HOST + "/lookup?token=a1b2c3d4e5&format=json"),
                        Set.of("token")),
                is(nullValue()));
    }

    @Test
    void aSignInPathThatNamesAnIdentityProviderIsAFederatedSignIn() {
        RiskClassifier classifier = new RiskClassifier();
        for (String signIn :
                List.of(
                        "/login/service/github",
                        "/accounts/login/social/github",
                        "/auth/gitlab",
                        "/users/auth/google_oauth2",
                        "/signin-microsoft",
                        "/dologin/okta")) {
            assertThat(
                    signIn,
                    classifier.classifyLink("GET", url(HOST + signIn), "", "").riskClass(),
                    is(RiskClass.SIGN_IN));
        }
        for (String reading :
                List.of(
                        "/login/forgot_password.php",
                        "/integrations/github",
                        "/blog/google-analytics",
                        "/authors/apple",
                        "/login")) {
            assertThat(
                    reading,
                    classifier.classifyLink("GET", url(HOST + reading), "", "").riskClass(),
                    is(RiskClass.READ));
        }
        assertThat(
                classifier
                        .classifyLink(
                                "GET", url(HOST + "/login/service/github"), "Вход с GitHub", "")
                        .reason(),
                is("federated sign-in: github"));
    }

    @Test
    void aPathologicalAllowlistPatternRefusesTheChangeInsteadOfHanging() {
        // Java 17 memoises the classic (a+)+b, but (.*a){12} still backtracks about n^12 times on
        // a run of a's that does not end the URL: 1.3 s at 28 characters, hours at 64.
        ActionPolicy p =
                ActionPolicy.of(
                        ActionPolicy.Mode.READ_AND_CHANGE,
                        List.of("http://site\\.test/(.*a){12}", "http://site\\.test/ok/.*"));
        CanonicalUrl evil = url(HOST + "/" + "a".repeat(64) + "c");
        String refusal =
                org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                        java.time.Duration.ofSeconds(10), () -> p.refusal(RiskClass.CHANGE, evil));
        assertThat(
                refusal,
                is("change allowlist pattern too slow for this URL: http://site\\.test/(.*a){12}"));
        // The same pattern still answers where it does not backtrack much.
        assertThat(p.refusal(RiskClass.CHANGE, url(HOST + "/" + "a".repeat(12))), is(nullValue()));
        assertThat(p.refusal(RiskClass.CHANGE, url(HOST + "/ok/x")), is(nullValue()));
    }

    @Test
    void theAllowlistMatchesTheCanonicalUrlSoSpellingsCannotSlipPast() {
        ActionPolicy p =
                ActionPolicy.of(
                        ActionPolicy.Mode.READ_AND_CHANGE,
                        List.of("http://site\\.test/account/.*"));
        for (String same :
                List.of(
                        "HTTP://SITE.TEST/account/x",
                        "http://site.test:80/account/x",
                        "http://site.test/account/./x",
                        "http://site.test/other/../account/x",
                        "http://site.test/%61ccount/x",
                        "http://site.test/ACCOUNT/x",
                        "http://site.test/account/x?next=/admin")) {
            assertThat(same, p.refusal(RiskClass.CHANGE, url(same)), is(nullValue()));
        }
        for (String outside :
                List.of(
                        "http://site.test/account/../admin/x",
                        "http://site.test/account/%2e%2e/admin/x",
                        "http://site.test/account/%2E%2E/admin/x",
                        "http://site.test.evil/account/x",
                        "http://site.test:8080/account/x",
                        "https://site.test/account/x",
                        "http://site.test/admin?u=http://site.test/account/x")) {
            assertThat(
                    outside,
                    p.refusal(RiskClass.CHANGE, url(outside)),
                    is("not on the change allowlist"));
        }
        // Userinfo never reaches the policy: the canonicaliser rejects it.
        assertThrows(
                IllegalArgumentException.class, () -> url("http://site.test@evil.test/account/x"));
    }

    @Test
    void policiesAreBuiltStrictly() {
        assertThat(
                ActionPolicy.of(ActionPolicy.Mode.READ_AND_CHANGE, List.of(" ", "")),
                sameInstance(ActionPolicy.CHANGES_ANYWHERE));
        assertThat(
                ActionPolicy.of(ActionPolicy.Mode.READ_ONLY, List.of()),
                sameInstance(ActionPolicy.DEFAULT));
        assertThat(ActionPolicy.DEFAULT.getMode(), is(ActionPolicy.Mode.READ_ONLY));
        assertThat(
                CrawlConfig.builder().build().getActionPolicy(),
                sameInstance(ActionPolicy.DEFAULT));
        assertThat(ActionPolicy.Mode.of(" READONLY "), is(ActionPolicy.Mode.READ_ONLY));
        assertThat(ActionPolicy.Mode.of("readAndChange"), is(ActionPolicy.Mode.READ_AND_CHANGE));
        assertThrows(IllegalArgumentException.class, () -> ActionPolicy.Mode.of("write"));
        IllegalArgumentException bad =
                assertThrows(
                        IllegalArgumentException.class,
                        () -> ActionPolicy.of(ActionPolicy.Mode.READ_AND_CHANGE, List.of("a(")));
        assertThat(bad.getMessage(), is("Not a valid regular expression: a("));
        List<String> many = new ArrayList<>();
        for (int i = 0; i <= ActionPolicy.MAX_PATTERNS; i++) {
            many.add("x" + i);
        }
        assertThrows(
                IllegalArgumentException.class,
                () -> ActionPolicy.of(ActionPolicy.Mode.READ_AND_CHANGE, many));
        assertThat(
                ActionPolicy.splitPatterns(" a,b \r\n\n c|d \n"), containsInAnyOrder("a,b", "c|d"));
        assertThat(ActionPolicy.splitPatterns(null), is(empty()));
        ActionPolicy p =
                ActionPolicy.of(ActionPolicy.Mode.READ_AND_CHANGE, List.of("http://site\\.test/a"));
        // Only allowed changes are ever refused by the policy.
        assertThat(p.refusal(RiskClass.READ, url(HOST + "/b")), is(nullValue()));
        assertThat(p.refusal(RiskClass.DESTRUCTIVE, url(HOST + "/b")), is(nullValue()));
        assertThat(p.refusal(RiskClass.CHANGE, url(HOST + "/a")), is(nullValue()));
        assertThat(
                p.refusal(RiskClass.CHANGE, url(HOST + "/b")), is("not on the change allowlist"));
        assertThat(p.toString(), is("readAndChange changeAllowlist=1"));
    }

    @Test
    void aLongUnderscoredNameIsJudgedInLinearTime() {
        // A page may name a field with any number of underscores; each must not cost a scan of
        // the rest.
        String name = "_".repeat(100_000) + "x";
        assertTimeoutPreemptively(
                Duration.ofSeconds(2),
                () -> assertThat(RiskClassifier.isCsrfName(name), is(false)));
        assertThat(RiskClassifier.isCsrfName("_wpnonce"), is(true));
        assertThat(RiskClassifier.isCsrfName("__elgg_token"), is(true));
        assertThat(RiskClassifier.isCsrfName("__RequestVerificationToken"), is(true));
        assertThat(RiskClassifier.isCsrfName("_page"), is(false));
    }
}
