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
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.redirect;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.status;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.typed;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** Round 5: the independent review's findings, each reproduced before it was fixed. */
class AdaptiveSpiderReviewUnitTest extends CrawlTestBase {

    private static final String SIGN_IN =
            "<form method=\"post\" action=\"/login\"><input name=\"username\">"
                    + "<input type=\"password\" name=\"password\"><button>Sign in</button></form>";

    private static Map<String, String> skipped(Crawler c) {
        return c.getEvidence().getSkippedActions().stream()
                .collect(
                        Collectors.toMap(
                                s -> s.method() + " " + s.url(),
                                Evidence.SkippedAction::riskClass,
                                (a, b) -> a));
    }

    private static List<String> gaps(Crawler c) {
        return c.getEvidence().getGaps().stream()
                .map(g -> g.kind() + " " + g.target() + " " + g.reason())
                .collect(Collectors.toList());
    }

    private static List<String> posts(FixtureSite site, String path) {
        List<String> out = new ArrayList<>();
        for (FixtureSite.Request r : site.requests()) {
            if ("POST".equals(r.method) && r.path.equals(path)) {
                out.add(r.body);
            }
        }
        return out;
    }

    private static long count(FixtureSite site, String prefix) {
        return site.arrivals().stream().filter(a -> a.startsWith(prefix)).count();
    }

    // ---------------------------------------------------------------- A1

    @Test
    void paymentWordsDoNotHideARunTogetherLogoutOrDelete() {
        RiskClassifier rc = new RiskClassifier();
        for (String u :
                List.of("/checkout/deleteitem?id=5", "/payments/deletecard", "/buy/removeitem")) {
            assertThat(
                    u,
                    rc.classifyLink("GET", url(HOST + u), "", "").riskClass(),
                    is(RiskClass.DESTRUCTIVE));
        }
        assertThat(
                rc.classifyLink("GET", url(HOST + "/subscribe/dologout"), "", "").riskClass(),
                is(RiskClass.END_SESSION));
        // A plain checkout page is still read; a commit word on a GET is still a payment.
        assertThat(
                rc.classifyLink("GET", url(HOST + "/checkout"), "", "").riskClass(),
                is(RiskClass.READ));
        assertThat(
                rc.classifyLink("GET", url(HOST + "/checkout/pay-now"), "", "").riskClass(),
                is(RiskClass.PAYMENT));
    }

    // ---------------------------------------------------------------- A2

    @Test
    void aSelectNeverSendsADangerousOption() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Items",
                                                "<form method=post action=/items/5><select name=op>"
                                                        + "<option value=delete>Delete"
                                                        + "<option value=archive>Archive</select>"
                                                        + "<input type=submit value=Go></form>"))
                        .route("site.test/items/5", r -> page("Item 5", "<p>done</p>"));
        crawl(site, HOST + "/", config());
        List<String> sent = posts(site, "/items/5");
        assertThat(sent.isEmpty(), is(false));
        for (String body : sent) {
            assertThat(body, not(containsString("op=delete")));
            assertThat(body, containsString("op=archive"));
        }
    }

    @Test
    void aFormWhoseSelectOffersOnlyDangerousOptionsIsSkipped() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Items",
                                                "<form method=post action=/items/7><select name=op>"
                                                        + "<option value=''>Choose an action"
                                                        + "<option value=delete>Delete"
                                                        + "<option value=purge>Purge</select>"
                                                        + "<input type=submit value=Go></form>"))
                        .route("site.test/items/7", r -> page("Item 7", "<p>done</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(posts(site, "/items/7").isEmpty(), is(true));
        assertThat(skipped(c).get("POST http://site.test/items/7"), is("DESTRUCTIVE"));
    }

    @Test
    void aSelectedOptionIsHonoured() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Prefs",
                                                "<form method=post action=/prefs><select name=size>"
                                                        + "<option value=s>Small"
                                                        + "<option value=m selected>Medium"
                                                        + "<option value=l>Large</select>"
                                                        + "<button>Save</button></form>"))
                        .route("site.test/prefs", r -> page("Saved", "<p>saved</p>"));
        crawl(site, HOST + "/", config());
        assertThat(posts(site, "/prefs").get(0), containsString("size=m"));
    }

    // ---------------------------------------------------------------- A3

    @Test
    void passwordLessSignInAndRecoveryFormsAreNeverPosted() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Forms",
                                                "<form method=post action=/login><input name=email>"
                                                        + "<button>Continue</button></form>"
                                                        + "<form method=post action=/forgot-password>"
                                                        + "<input type=email name=email>"
                                                        + "<button>Reset my password</button></form>"
                                                        + "<form method=post action=/account/recover>"
                                                        + "<input name=email><button>Send</button>"
                                                        + "</form><form method=post action=/session/link>"
                                                        + "<input name=email>"
                                                        + "<button>Send me a sign-in link</button></form>"
                                                        + "<form method=post action=/newsletter/prefs>"
                                                        + "<input name=email><button>Save</button>"
                                                        + "</form>"))
                        .prefix("site.test/", r -> page("Done", "<p>done</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        for (String path : List.of("/login", "/forgot-password", "/account/recover")) {
            assertThat(path, posts(site, path).isEmpty(), is(true));
        }
        assertThat(posts(site, "/session/link").isEmpty(), is(true));
        Map<String, String> skipped = skipped(c);
        assertThat(skipped.get("POST http://site.test/login"), is("SIGN_IN"));
        assertThat(skipped.get("POST http://site.test/forgot-password"), is("CHANGE_CREDENTIALS"));
        assertThat(skipped.get("POST http://site.test/account/recover"), is("CHANGE_CREDENTIALS"));
        assertThat(skipped.get("POST http://site.test/session/link"), is("SIGN_IN"));
        // An ordinary form with an email field is still sent.
        assertThat(posts(site, "/newsletter/prefs").isEmpty(), is(false));
    }

    // ---------------------------------------------------------------- A4

    @Test
    void graphqlPathsAreClassifiedFirstAndOnlyEndpointsAreIntrospected() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "API",
                                                links(
                                                        "/graphql/logout",
                                                        "/account/logout/graphql",
                                                        "/api/graphql")))
                        .prefix(
                                "site.test/",
                                r -> typed("application/json", "{\"data\":{\"__schema\":{}}}"));
        crawl(site, HOST + "/", config().graphqlIntrospection(true));
        assertThat(count(site, "POST http://site.test/graphql/logout"), is(0L));
        assertThat(count(site, "GET http://site.test/graphql/logout"), is(0L));
        assertThat(count(site, "POST http://site.test/account/logout/graphql"), is(0L));
        assertThat(count(site, "POST http://site.test/api/graphql"), is(1L));
    }

    // ---------------------------------------------------------------- B1

    @Test
    void linksToOnePathFromOneFetchAreNotVolatile() {
        // Four "View" links to /product?id=<hex> on one listing, and a cursor chain: one fetch of
        // a page never makes a parameter volatile, so every product and list page is crawled.
        List<String> ids = List.of("a1b2c3", "d4e5f6", "a7b8c9", "e0f1a2");
        List<String> cursors = List.of("abc123", "def456", "ab12cd", "ef34ab", "cd56ef");
        StringBuilder listing = new StringBuilder();
        for (String id : ids) {
            listing.append("<a href=\"/product?id=").append(id).append("\">View</a>");
        }
        listing.append("<a href=\"/list?cursor=").append(cursors.get(0)).append("\">Next</a>");
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Shop", listing.toString()))
                        .route(
                                "site.test/product",
                                r ->
                                        page(
                                                "Product",
                                                "<p>"
                                                        + new StringBuilder(r.query).reverse()
                                                        + "</p>"))
                        .route(
                                "site.test/list",
                                r -> {
                                    int i = cursors.indexOf(r.query.substring(7));
                                    String next =
                                            i + 1 < cursors.size()
                                                    ? "<a href=\"/list?cursor="
                                                            + cursors.get(i + 1)
                                                            + "\">Next</a>"
                                                    : "<p>the end</p>";
                                    return page("List", "<p>page " + i + "</p>" + next);
                                });
        Crawler c = crawl(site, HOST + "/", config().templateCap(20).noNewShapeStop(20));
        for (String id : ids) {
            assertThat(id, count(site, "GET http://site.test/product?id=" + id), is(1L));
        }
        for (String cur : cursors) {
            assertThat(cur, count(site, "GET http://site.test/list?cursor=" + cur), is(1L));
        }
        assertThat(gaps(c).stream().anyMatch(g -> g.startsWith("dedup")), is(false));
    }

    @Test
    void aParameterCollapsedAsVolatileIsReported() {
        AtomicInteger n = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/dip")))
                        .route(
                                "site.test/dip",
                                r ->
                                        page(
                                                "Lucky dip",
                                                "<a href=\"/dip?v=a9"
                                                        + Integer.toHexString(
                                                                0x100000 + n.incrementAndGet())
                                                        + "\">Another dip</a>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(count(site, "GET http://site.test/dip"), lessThanOrEqualTo(3L));
        assertThat(
                gaps(c).stream()
                        .anyMatch(
                                g -> g.startsWith("dedup http://site.test/dip") && g.contains("v")),
                is(true));
    }

    // ---------------------------------------------------------------- B2

    @Test
    void hostileReferencesProseFieldNamesAndFeedsDoNotStall() {
        String dots = "/a" + "/.".repeat(150_000) + "/b";
        String prose = "<p>see /" + ".".repeat(200_000) + "a for more</p>";
        String field = "-".repeat(60_000) + "x";
        String feed =
                "<?xml version=\"1.0\"?><rss><channel>"
                        + "<link>".repeat(40_000)
                        + "x".repeat(200_000)
                        + "</channel></rss>";
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", links("/dots", "/prose", "/field", "/feed.xml")))
                        .route(
                                "site.test/dots",
                                r -> page("Dots", "<a href=\"" + dots + "\">x</a>"))
                        .route("site.test/prose", r -> page("Prose", prose))
                        .route(
                                "site.test/field",
                                r ->
                                        page(
                                                "Field",
                                                "<form method=post action=/save><input name=\""
                                                        + field
                                                        + "\"><button>Save</button></form>"))
                        .route("site.test/feed.xml", r -> typed("application/rss+xml", feed))
                        .prefix("site.test/", r -> page("Other", "<p>other</p>"));
        Crawler c =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(30), () -> crawl(site, HOST + "/", config()));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
        assertThat(gaps(c).stream().anyMatch(g -> g.contains("reference too long")), is(true));
    }

    // ---------------------------------------------------------------- B3

    @Test
    void onePageQueuesABoundedNumberOfLeads() {
        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 20_000; i++) {
            many.append("<a href=\"/p/").append(i).append("\">p</a>");
        }
        StringBuilder robots = new StringBuilder("User-agent: *\n");
        for (int i = 0; i < 30_000; i++) {
            robots.append("Disallow: /r").append(i).append("/\n");
        }
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", many.toString()))
                        .route("site.test/robots.txt", r -> typed("text/plain", robots.toString()))
                        .prefix("site.test/", r -> page("P", "<p>p</p>"));
        Crawler c =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(60),
                        () ->
                                crawl(
                                        site,
                                        HOST + "/",
                                        config().probeWellKnown(true).maxRequests(40)));
        List<String> gaps = gaps(c);
        assertThat(
                gaps.toString(),
                gaps.stream().anyMatch(g -> g.startsWith("cap") && g.contains("18000 more links")),
                is(true));
        assertThat(
                gaps.toString(),
                gaps.stream().anyMatch(g -> g.startsWith("cap") && g.contains("robots.txt")),
                is(true));
    }

    // ---------------------------------------------------------------- B4

    @Test
    void everySourceCapIsReported() {
        StringBuilder sitemap = new StringBuilder("<?xml version=\"1.0\"?><urlset>");
        sitemap.append("<url><loc>").append("/x".repeat(2000)).append("</loc></url>");
        for (int i = 0; i < 1100; i++) {
            sitemap.append("<url><loc>http://site.test/s/").append(i).append("</loc></url>");
        }
        sitemap.append("</urlset>");
        StringBuilder feed = new StringBuilder("<?xml version=\"1.0\"?><rss><channel>");
        for (int i = 0; i < 5100; i++) {
            feed.append("<item><link>http://site.test/f/").append(i).append("</link></item>");
        }
        feed.append("</channel></rss>");
        StringBuilder json = new StringBuilder("{\"items\":[");
        for (int i = 0; i < 1100; i++) {
            json.append(i == 0 ? "" : ",").append("{\"href\":\"/j/").append(i).append("\"}");
        }
        json.append("]}");
        String bigJson = "{\"pad\":\"" + "x".repeat(2_100_000) + "\",\"href\":\"/big/1\"}";
        StringBuilder spec =
                new StringBuilder(
                        "{\"openapi\":\"3.0.0\",\"servers\":[{\"url\":\"/\"}],\"paths\":{");
        for (int i = 0; i < 600; i++) {
            spec.append(i == 0 ? "" : ",").append("\"/o/").append(i).append("\":{\"get\":{}}");
        }
        spec.append("}}");
        StringBuilder prose = new StringBuilder("<p>");
        for (int i = 0; i < 60; i++) {
            prose.append("see /pr/page").append(i).append(" and ");
        }
        prose.append("</p><!-- ").append("y".repeat(70_000)).append(" -->");
        prose.append("<script>fetch('/").append("z".repeat(3000)).append("');</script>");
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links(
                                                        "/sitemap.xml",
                                                        "/feed.xml",
                                                        "/list.json",
                                                        "/big.json",
                                                        "/openapi.json",
                                                        "/prose")))
                        .route(
                                "site.test/sitemap.xml",
                                r -> typed("application/xml", sitemap.toString()))
                        .route(
                                "site.test/feed.xml",
                                r -> typed("application/rss+xml", feed.toString()))
                        .route(
                                "site.test/list.json",
                                r -> typed("application/json", json.toString()))
                        .route("site.test/big.json", r -> typed("application/json", bigJson))
                        .route(
                                "site.test/openapi.json",
                                r -> typed("application/json", spec.toString()))
                        .route("site.test/prose", r -> page("Prose", prose.toString()))
                        .prefix("site.test/", r -> page("Other", "<p>other</p>"));
        Crawler c = crawl(site, HOST + "/", config().maxRequests(30).maxParseBytes(8_000_000));
        List<String> gaps = gaps(c);
        for (String needle :
                List.of(
                        "sitemap: 1000 entries",
                        "sitemap: <loc> over",
                        "feed: 5000 links",
                        "json: 1000 links",
                        "json: over 2 MB",
                        "openapi: 500 operations",
                        "prose: 50 paths",
                        "comment over 64 KB",
                        "script literals over 2048")) {
            assertThat(
                    needle + " in " + gaps,
                    gaps.stream().anyMatch(g -> g.startsWith("cap") && g.contains(needle)),
                    is(true));
        }
    }

    // ---------------------------------------------------------------- B5

    @Test
    void aFailingSoftNotFoundProbeIsTriedAgainNotCached() {
        AtomicInteger probes = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links(
                                                        "/kb/getting-started",
                                                        "/kb/billing",
                                                        "/kb/refunds")))
                        .route(
                                "site.test/kb/getting-started",
                                r -> page("Getting started", "<p>read this first</p>"))
                        .route(
                                "site.test/kb/billing",
                                r -> page("Billing", "<p>invoices monthly</p>"))
                        .route(
                                "site.test/kb/refunds",
                                r ->
                                        page(
                                                "Refunds",
                                                "<p>within thirty days</p>"
                                                        + links(
                                                                "/kb/retired-pricing-guide",
                                                                "/kb/old-shipping-rules")))
                        .prefix(
                                "site.test/kb/",
                                r -> {
                                    if (r.path.endsWith("-wz") && probes.incrementAndGet() == 1) {
                                        return status(503, "<html>busy</html>");
                                    }
                                    return page(
                                            "Article not found",
                                            "<p>Sorry, that article was not found.</p>");
                                });
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1));
        assertThat(probes.get(), greaterThanOrEqualTo(2));
        List<String> urls = verifiedUrls(c, "guest");
        assertThat(urls, not(hasItem(HOST + "/kb/retired-pricing-guide")));
        assertThat(urls, not(hasItem(HOST + "/kb/old-shipping-rules")));
        assertThat(urls, hasItem(HOST + "/kb/refunds"));
    }

    // ---------------------------------------------------------------- B6

    @Test
    void aMatrixSignInThatFailsIsAnErrorWithAGap() {
        AtomicInteger customerHits = new AtomicInteger();
        FixtureSite site = new FixtureSite();
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", SIGN_IN + links("/g/info"))
                                : page(
                                        "Home",
                                        "<p>Signed in as " + r.user + "</p>" + links("/c/one")));
        site.route(
                "site.test/c/one",
                r -> r.guest() ? redirect(302, "/login") : page("One", "<p>one</p>"));
        site.route(
                "site.test/g/info",
                r -> {
                    if (!r.guest() && customerHits.getAndIncrement() == 0) {
                        site.endSessionsOf(r.user);
                        return page("Sign in", SIGN_IN);
                    }
                    return r.guest()
                            ? page("Info", "<p>opening hours</p>")
                            : page("Sign in", SIGN_IN);
                });
        TestIdentity customer =
                new TestIdentity("customer", site) {
                    @Override
                    public boolean reauthenticate() {
                        reauths.incrementAndGet();
                        return false;
                    }
                };
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url(HOST + "/")),
                        1L,
                        Identity.guest(),
                        customer);
        Map<String, Map<String, String>> matrix =
                c.getEvidence().getAccessMatrix().stream()
                        .collect(
                                Collectors.toMap(
                                        Evidence.AccessRow::url, Evidence.AccessRow::cells));
        assertThat(matrix.get(HOST + "/g/info").get("customer"), is("error"));
        assertThat(
                gaps(c).stream()
                        .anyMatch(g -> g.startsWith("error") && g.contains("re-authentication")),
                is(true));
    }

    // ---------------------------------------------------------------- B7

    @Test
    void aSessionThatSilentlyTurnsIntoTheGuestViewIsCaught() {
        // The session ends after a few requests and the site then answers every member page
        // with its guest view: a 200, no form, a "Sign in" link. No trigger fires.
        List<String> pages =
                List.of("/c/one", "/c/two", "/c/three", "/c/four", "/c/five", "/c/six", "/c/seven");
        Map<String, AtomicInteger> memberViews = new ConcurrentHashMap<>();
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", "<p>Welcome</p><a href=\"/login\">Sign in</a>")
                                : page(
                                        "Home",
                                        "<p>Signed in as "
                                                + r.user
                                                + " <a href=\"/account\">Your account</a></p>"
                                                + links(pages.toArray(new String[0]))));
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route("site.test/account", r -> page("Account", "<p>Signed in as " + r.user + "</p>"));
        site.prefix(
                "site.test/c/",
                r -> {
                    if (r.guest()) {
                        return page("Welcome", "<p>Welcome</p><a href=\"/login\">Sign in</a>");
                    }
                    memberViews.computeIfAbsent(r.path, k -> new AtomicInteger()).incrementAndGet();
                    return page(
                            "Member",
                            "<p>Signed in as "
                                    + r.user
                                    + " <a href=\"/account\">Your account</a></p><p>"
                                    + new StringBuilder(r.path).reverse()
                                    + "</p>");
                });
        site.expireSessionsAfter("customer", 6);
        TestIdentity customer = new TestIdentity("customer", site);
        // The member pages share one shape: the template caps stay out of the way.
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().templateCap(20).noNewShapeStop(20),
                        ScopePolicy.origin(url(HOST + "/")),
                        3L,
                        Identity.guest(),
                        customer);
        for (String p : pages) {
            AtomicInteger n = memberViews.get(p);
            assertThat(
                    p + " " + memberViews + " " + gaps(c) + " " + c.getRequestLog(),
                    n == null ? 0 : n.get(),
                    greaterThanOrEqualTo(1));
        }
        assertThat(customer.reauths.get(), greaterThanOrEqualTo(1));
    }

    // ---------------------------------------------------------------- C

    @Test
    void sitemapsAndFeedsWithCaseChangingCharactersAreReadRight() {
        // U+0130 lower-cases to two chars: indexes into a lower-cased copy are off by one each.
        String dotted = "İ".repeat(4);
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/sitemap.xml", "/feed.xml")))
                        .route(
                                "site.test/sitemap.xml",
                                r ->
                                        typed(
                                                "application/xml; charset=utf-8",
                                                "<?xml version=\"1.0\"?><urlset><!-- "
                                                        + dotted
                                                        + " --><url><LOC>http://site.test/from-map</LOC></url></urlset>"))
                        .route(
                                "site.test/feed.xml",
                                r ->
                                        typed(
                                                "application/rss+xml; charset=utf-8",
                                                "<?xml version=\"1.0\"?><rss><channel><title>"
                                                        + dotted
                                                        + "</title><item><LINK>http://site.test/from-feed</LINK></item></channel></rss>"))
                        .prefix("site.test/", r -> page("Other", "<p>other</p>"));
        crawl(site, HOST + "/", config());
        assertThat(count(site, "GET http://site.test/from-map"), is(1L));
        assertThat(count(site, "GET http://site.test/from-feed"), is(1L));
    }

    @Test
    void theGuestViewForTheMarkerIsLoggedAsTheGuest() {
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", "<p>Welcome</p>")
                                : page("Home", "<p>Signed in as " + r.user + "</p>"));
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url(HOST + "/")),
                        1L,
                        new TestIdentity("customer", site));
        assertThat(c.getRequestLog(), hasItem("guest GET http://site.test/"));
    }

    @Test
    void theMatrixNeverReplaysWhatEndedAnyIdentitysSession() {
        // /c/bye is an ordinary page for the admin but ends the customer's session. The guest's
        // replay of it is skipped too: it ended a session.
        List<String> guestByes = new ArrayList<>();
        FixtureSite site = new FixtureSite();
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", SIGN_IN)
                                : page(
                                        "Home",
                                        "<p>Signed in as " + r.user + "</p>" + links("/c/bye")));
        site.route(
                "site.test/c/bye",
                r -> {
                    if (r.guest()) {
                        guestByes.add(r.path);
                        return redirect(302, "/login");
                    }
                    if ("customer".equals(r.user)) {
                        site.endSessionsOf(r.user);
                        return redirect(302, "/");
                    }
                    return page("Bye", "<p>an admin page</p>");
                });
        crawl(
                site,
                HOST + "/",
                config(),
                ScopePolicy.origin(url(HOST + "/")),
                1L,
                Identity.guest(),
                new TestIdentity("customer", site),
                new TestIdentity("admin", site));
        assertThat(guestByes.isEmpty(), is(true));
    }

    // ---------------------------------------------------------------- addendum: D1 and D2

    @Test
    void everythingAnsweredInASessionThatEndedSilentlyIsRedone() {
        // The session ends without a sign after the second member answer from the API. JSON
        // answers carry no marker: the answers until the loss shows are the guest's, and each
        // must be sent again once signed in.
        int n = 8;
        AtomicInteger memberJson = new AtomicInteger();
        Map<String, AtomicInteger> memberViews = new ConcurrentHashMap<>();
        TestIdentity[] customer = new TestIdentity[1];
        String[] api = new String[n];
        for (int i = 0; i < n; i++) {
            api[i] = "/api/item-" + (char) ('a' + i) + ".json";
        }
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", "<p>Welcome</p><a href=\"/login\">Sign in</a>")
                                : page(
                                        "Home",
                                        "<p>Signed in as "
                                                + r.user
                                                + " <a href=\"/account\">Your account</a></p>"
                                                + links(api)
                                                + links("/notes")));
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route("site.test/account", r -> page("Account", "<p>Signed in as " + r.user + "</p>"));
        site.route(
                "site.test/notes",
                r ->
                        r.guest()
                                ? page("Welcome", "<p>Welcome</p><a href=\"/login\">Sign in</a>")
                                : page("Notes", "<p>Signed in as " + r.user + "</p><p>notes</p>"));
        site.prefix(
                "site.test/api/",
                r -> {
                    if (r.guest()) {
                        return typed("application/json", "{\"items\":[]}");
                    }
                    memberViews.computeIfAbsent(r.path, k -> new AtomicInteger()).incrementAndGet();
                    if (memberJson.incrementAndGet() == 2) {
                        site.endSession(customer[0].token);
                    }
                    return typed(
                            "application/json", "{\"items\":[1,2,3],\"path\":\"" + r.path + "\"}");
                });
        customer[0] = new TestIdentity("customer", site);
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().templateCap(20).noNewShapeStop(20),
                        ScopePolicy.origin(url(HOST + "/")),
                        3L,
                        customer[0]);
        for (String p : api) {
            AtomicInteger v = memberViews.get(p);
            assertThat(
                    p + " " + memberViews + " " + gaps(c) + " " + c.getRequestLog(),
                    v == null ? 0 : v.get(),
                    greaterThanOrEqualTo(1));
        }
        assertThat(customer[0].reauths.get(), greaterThanOrEqualTo(1));
    }

    @Test
    void aFormIsSentAtMostOnceWhenTheSessionEndsSilently() {
        // The session ends silently when the feedback form page is served. The first time, the
        // fresh copy before the POST is the guest's view: nothing was sent, so signed in again the
        // form is fetched afresh and sent, once, as the member.
        Crawler first = formSentInAnEndedSession(1, 1);
        // The second time, the POST lands in the ended session (303 to a thanks page, as a
        // member's would). The site may have taken the change: it is not sent again.
        Crawler second = formSentInAnEndedSession(2, 0);
        assertThat(
                second.getEvidence().getSkippedActions().stream()
                        .map(
                                s ->
                                        s.riskClass()
                                                + " "
                                                + s.method()
                                                + " "
                                                + s.url()
                                                + " "
                                                + s.reason())
                        .collect(Collectors.toList()),
                hasItem(
                        "END_SESSION POST http://site.test/feedback the session ended with it or"
                                + " after it: not sent again (it may have made its change)"));
        assertThat(first.getStopReason(), is(Crawler.StopReason.FINISHED));
    }

    private Crawler formSentInAnEndedSession(int endOnServe, int memberPostsExpected) {
        // The session ends silently when the feedback form page is served; the POST lands in the
        // ended session and the site takes it as the guest's (303 to a thanks page). Signed in
        // again, the form is fetched afresh and sent again as the member.
        AtomicInteger memberPosts = new AtomicInteger();
        AtomicInteger formPages = new AtomicInteger();
        TestIdentity[] customer = new TestIdentity[1];
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", "<p>Welcome</p><a href=\"/login\">Sign in</a>")
                                : page(
                                        "Home",
                                        "<p>Signed in as "
                                                + r.user
                                                + " <a href=\"/account\">Your account</a></p>"
                                                + links("/feedback")));
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route("site.test/account", r -> page("Account", "<p>Signed in as " + r.user + "</p>"));
        site.route(
                "site.test/feedback",
                r -> {
                    if ("POST".equals(r.method)) {
                        if (!r.guest()) {
                            memberPosts.incrementAndGet();
                        }
                        return redirect(303, "/feedback/thanks");
                    }
                    if (r.guest()) {
                        return page("Welcome", "<p>Welcome</p><a href=\"/login\">Sign in</a>");
                    }
                    if (formPages.incrementAndGet() == endOnServe) {
                        site.endSession(customer[0].token);
                    }
                    return page(
                            "Feedback",
                            "<p>Signed in as "
                                    + r.user
                                    + "</p><form method=post action=/feedback>"
                                    + "<textarea name=message></textarea><button>Send</button></form>");
                });
        site.route(
                "site.test/feedback/thanks",
                r ->
                        r.guest()
                                ? page("Thanks", "<p>Thanks, visitor.</p>")
                                : page(
                                        "Thanks",
                                        "<p>Signed in as " + r.user + "</p><p>Thanks.</p>"));
        customer[0] = new TestIdentity("customer", site);
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url(HOST + "/")),
                        3L,
                        customer[0]);
        assertThat(
                endOnServe + " " + gaps(c) + " " + c.getRequestLog(),
                memberPosts.get(),
                is(memberPostsExpected));
        // Never twice: the change is made at most once.
        assertThat(site.count("POST http://site.test/feedback"), is(1L));
        return c;
    }

    @Test
    void theAnswerToAPostNeverMakesItsActionAGet() {
        // D2: "#top" and an empty href on the answer to a POST resolve to the action itself.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/prefs/edit")))
                        .route(
                                "site.test/prefs/edit",
                                r ->
                                        page(
                                                "Preferences",
                                                "<form method=post action=/prefs>"
                                                        + "<input name=colour><button>Save</button>"
                                                        + "</form>"))
                        .route(
                                "site.test/prefs",
                                r ->
                                        "POST".equals(r.method)
                                                ? page(
                                                        "Saved",
                                                        "<p>Saved.</p><a href=\"#top\">Back to top</a>"
                                                                + " <a href=\"\">Again</a>")
                                                : status(404, "<p>no such page</p>"));
        crawl(site, HOST + "/", config());
        assertThat(posts(site, "/prefs").isEmpty(), is(false));
        long gets =
                site.requests().stream()
                        .filter(r -> "GET".equals(r.method) && r.path.equals("/prefs"))
                        .count();
        assertThat(gets, is(0L));
    }

    @Test
    void theIdentitiesTogetherCoverATemplateThatEachStopsEarly() {
        // Eight hours of one shape: each identity stops after three without a new shape. What an
        // earlier identity left at that cap comes first for the next, so together they read all.
        List<String> hours = new ArrayList<>();
        for (int i = 1; i <= 8; i++) {
            hours.add("/hours/" + i);
        }
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        page(
                                "Home",
                                (r.guest()
                                                ? "<p>Welcome</p>"
                                                : "<p>Signed in as " + r.user + "</p>")
                                        + links("/hours/")));
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route("site.test/hours/", r -> page("Hours", links(hours.toArray(new String[0]))));
        site.prefix(
                "site.test/hours/",
                r ->
                        !hours.contains(r.path)
                                ? status(404, "<p>no such hour</p>")
                                : page(
                                        "Hour",
                                        (r.guest()
                                                        ? "<p>Welcome</p>"
                                                        : "<p>Signed in as " + r.user + "</p>")
                                                + "<p>Open from nine.</p>"));
        crawl(
                site,
                HOST + "/",
                config().noNewShapeStop(2),
                ScopePolicy.origin(url(HOST + "/")),
                3L,
                Identity.guest(),
                new TestIdentity("customer", site),
                new TestIdentity("admin", site));
        for (String h : hours) {
            assertThat(
                    h + " " + site.arrivals(),
                    site.count("GET http://site.test" + h),
                    greaterThanOrEqualTo(1L));
        }
    }

    @Test
    void scriptRoutesUnderAPrefixThatOnlyAnswers404AreNotAllSent() {
        // A real WordPress crawl: the editor's scripts name /wp/v2/posts, /wp/v2/pages ... relative
        // to /wp-json/; all 404. /v1/app/ has one route that answers: it is not given up.
        StringBuilder script = new StringBuilder("<script>");
        for (int i = 0; i < 30; i++) {
            script.append("fetch('/wp/v2/r").append(i).append("');");
        }
        for (int i = 0; i < 12; i++) {
            script.append("fetch('/v1/app/r").append(i).append("');");
        }
        // Files are not given up with the routes beside them.
        script.append("fetch('/wp/v2/editor.js');</script>");
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", script.toString()))
                        .route("site.test/v1/app/r0", r -> page("Live", "<p>live</p>"));
        Crawler c = crawl(site, "http://site.test/", config().maxRequests(200));
        System.out.println("Dead prefix arrivals: " + site.arrivals());
        long dead = site.count("GET http://site.test/wp/v2/");
        assertThat(dead, greaterThanOrEqualTo((long) Crawler.DEAD_PREFIX_MISSES));
        // The first misses (a batch may overshoot by 2), then the routes tried at the end.
        assertThat(
                dead,
                lessThanOrEqualTo(
                        (long) Crawler.DEAD_PREFIX_MISSES + 2 + Crawler.HELD_ROUTE_PROBES));
        assertThat(site.count("GET http://site.test/v1/app/"), is(12L));
        assertThat(site.count("GET http://site.test/wp/v2/editor.js"), is(1L));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .map(g -> g.target() + " " + g.reason())
                        .collect(Collectors.toList()),
                hasItem(containsString("http://site.test/wp/v2/ script routes here")));
        assertThat(Crawler.scriptPrefix(url("http://site.test/api/x")), is((String) null));
        assertThat(Crawler.scriptPrefix(url("http://site.test/wp/v2/a.js")), is((String) null));
        assertThat(
                Crawler.scriptPrefix(url("http://site.test/wp/v2/users/me")),
                is("http://site.test/wp/v2/"));
    }

    @Test
    void aRouteHeldUnderADeadPrefixIsTriedBeforeTheIdentityEnds() {
        // The site above with one more route that exists, /wp/v2/r14: nothing else under /wp/v2/
        // answers, and with seed 42 r14 is held after the first routes all answer 404. Before
        // the identity ends, two held routes are tried; r14 is one, and its answer sends the rest.
        StringBuilder script = new StringBuilder("<script>");
        for (int i = 0; i < 30; i++) {
            script.append("fetch('/wp/v2/r").append(i).append("');");
        }
        for (int i = 0; i < 12; i++) {
            script.append("fetch('/v1/app/r").append(i).append("');");
        }
        script.append("fetch('/wp/v2/editor.js');</script>");
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", script.toString()))
                        .route("site.test/v1/app/r0", r -> page("Live", "<p>live</p>"))
                        .route("site.test/wp/v2/r14", r -> page("Route", "<p>found</p>"));
        Crawler c = crawl(site, "http://site.test/", config().maxRequests(200));
        List<String> arrivals = site.arrivals();
        int found = arrivals.indexOf("GET http://site.test/wp/v2/r14");
        assertThat(arrivals.toString(), found, greaterThanOrEqualTo(0));
        // Held until the end: every route under the prefix before it answered 404.
        long before =
                arrivals.subList(0, found).stream()
                        .filter(a -> a.startsWith("GET http://site.test/wp/v2/r"))
                        .count();
        assertThat(before, greaterThanOrEqualTo((long) Crawler.DEAD_PREFIX_MISSES));
        assertThat(arrivals.subList(found + 1, arrivals.size()).isEmpty(), is(false));
        // Its answer sent every route held there.
        assertThat(site.count("GET http://site.test/wp/v2/r"), is(30L));
        assertThat(verifiedUrls(c, "guest"), hasItem("http://site.test/wp/v2/r14"));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .map(g -> g.target() + " " + g.reason())
                        .noneMatch(g -> g.contains("script routes here")),
                is(true));
    }

    @Test
    void scriptRoutesHeldUnderADeadPrefixAreSentWhenAnythingThereAnswers() {
        // Pruning must not hide endpoints: /wp/v2/ looks dead after its first routes answer 404,
        // then a link deeper in the site reaches /wp/v2/status, which answers. The routes held
        // there go out after all, and the one route that exists is found.
        StringBuilder script = new StringBuilder("<script>");
        for (int i = 0; i < 30; i++) {
            script.append("fetch('/wp/v2/r").append(i).append("');");
        }
        script.append("</script>");
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", script + links("/a")))
                        .route("site.test/a", r -> page("A", links("/b")))
                        .route("site.test/b", r -> page("B", links("/c")))
                        .route("site.test/c", r -> page("C", links("/wp/v2/status")))
                        .route("site.test/wp/v2/status", r -> page("Status", "<p>ok</p>"))
                        // r5 exists; with seed 42 the crawl reaches it only after the prefix died.
                        .route("site.test/wp/v2/r5", r -> page("Route", "<p>found</p>"));
        Crawler c = crawl(site, "http://site.test/", config().maxRequests(300));
        List<String> arrivals = site.arrivals();
        System.out.println("Script routes revived: " + arrivals);
        int status = arrivals.indexOf("GET http://site.test/wp/v2/status");
        assertThat(status, greaterThanOrEqualTo(0));
        long before =
                arrivals.subList(0, status).stream()
                        .filter(a -> a.startsWith("GET http://site.test/wp/v2/r"))
                        .count();
        // The prefix had died first: its first routes all 404, the rest held back ...
        assertThat(before, greaterThanOrEqualTo((long) Crawler.DEAD_PREFIX_MISSES));
        assertThat(before, lessThanOrEqualTo((long) Crawler.DEAD_PREFIX_MISSES + 2));
        // ... and the held routes went out after the answer, the one that exists included.
        assertThat(site.count("GET http://site.test/wp/v2/r"), is(30L));
        int found = arrivals.indexOf("GET http://site.test/wp/v2/r5");
        assertThat(found, greaterThanOrEqualTo(status));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .map(g -> g.target() + " " + g.reason())
                        .collect(Collectors.toList()),
                not(hasItem(containsString("script routes here"))));
    }

    // ------------------------------------------- sampled templates completed at the end

    private static String instanceLinks(String path, String param, int from, int to) {
        StringBuilder sb = new StringBuilder();
        for (int i = from; i <= to; i++) {
            sb.append("<a href=\"")
                    .append(path)
                    .append('?')
                    .append(param)
                    .append('=')
                    .append(i)
                    .append("\">i</a> ");
        }
        return sb.toString();
    }

    @Test
    void instancesSamplingLeftOutAreSentWhenTheCrawlEndsWithBudgetLeft() {
        // Twelve posts of one shape on the home page. After three alike, sampling stops the
        // template; the crawl ends with budget left, so it goes back for the rest, up to the
        // template cap of 10.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", instanceLinks("/post", "id", 1, 12)))
                        .route("site.test/post", r -> page("Post", "<p>a post</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/post?"), is(10L));
        assertThat(gaps(c), hasItem(containsString("template cap 10")));
        assertThat(gaps(c).stream().noneMatch(g -> g.contains("no new shape")), is(true));
    }

    @Test
    void theNextPageOfAChainIsNotCompleted() {
        // Each archive page links the next one, of its own template: a chain, which sampling
        // stops and the completion leaves alone.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/archive/1")))
                        .prefix(
                                "site.test/archive/",
                                r -> {
                                    int n = Integer.parseInt(r.path.substring(9));
                                    return page("Archive", links("/archive/" + (n + 1)));
                                });
        Crawler c = crawl(site, HOST + "/", config().maxDepth(100));
        assertThat(site.count("GET http://site.test/archive/"), lessThanOrEqualTo(5L));
        assertThat(gaps(c), hasItem(containsString("no new shape")));
    }

    @Test
    void postsListedOnCategoryPagesOfTheSamePathAreCompleted() {
        // WordPress with plain permalinks: every page is "/" with a query. A category page
        // (?cat=) lists posts (?p=): other parameters, so the posts are a listing's instances,
        // not the next page of a chain or a filter added to a filter.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> {
                                    if (r.param("p") != null) {
                                        return page("Post", "<p>a post</p>");
                                    }
                                    if (r.param("cat") != null) {
                                        int n = Integer.parseInt(r.param("cat")) * 10;
                                        return page("Category", instanceLinks("/", "p", n, n + 5));
                                    }
                                    return page("Home", links("/?cat=1", "/?cat=2", "/?cat=3"));
                                });
        crawl(site, HOST + "/", config());
        long posts =
                site.requests().stream()
                        .filter(r -> r.query != null && r.query.startsWith("p="))
                        .count();
        // 18 posts, and the template cap of 10 still holds.
        assertThat(posts, is(10L));
    }

    @Test
    void theCompletionSendsAsManyAsTheCrawlDidAndAtLeastItsFloor() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", instanceLinks("/item", "id", 1, 300)))
                        .route("site.test/item", r -> page("Item", "<p>an item</p>"));
        Crawler c = crawl(site, HOST + "/", config().templateCap(1000).maxRequests(5000));
        // The home page and the first items alike, then the floor of 100.
        long items = site.count("GET http://site.test/item?");
        assertThat(items, greaterThanOrEqualTo((long) Crawler.COMPLETION_FLOOR));
        assertThat(items, lessThanOrEqualTo(Crawler.COMPLETION_FLOOR + 10L));
        assertThat(gaps(c), hasItem(containsString("(completion budget used)")));
    }

    @Test
    void theCompletionTakesTemplatesInTurn() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                instanceLinks("/a", "id", 1, 150)
                                                        + instanceLinks("/b", "id", 1, 150)))
                        .route("site.test/a", r -> page("A", "<p>an a</p>"))
                        .route("site.test/b", r -> page("B", "<table><tr><td>b</td></tr></table>"));
        crawl(site, HOST + "/", config().templateCap(1000).maxRequests(5000));
        long a = site.count("GET http://site.test/a?");
        long b = site.count("GET http://site.test/b?");
        assertThat(a + " and " + b, Math.abs(a - b), lessThanOrEqualTo(3L));
        assertThat(a + b, lessThanOrEqualTo(Crawler.COMPLETION_FLOOR + 12L));
    }
}
