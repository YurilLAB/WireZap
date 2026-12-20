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
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.not;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.redirect;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.status;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.typed;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

/**
 * The cases the live pitfalls and museum runs found, each reproduced on a fixture site: facets, a
 * signed-in visit to the sign-in page, scheme-relative links, soft-404 pages that echo the path,
 * confirm fields, preview-then-confirm, formaction, OpenAPI servers, timeouts across identities,
 * pacing after 429s, volatile parameters, evidence gaps, feeds and well-known probes.
 */
class AdaptiveSpiderLiveCasesUnitTest extends CrawlTestBase {

    private static Map<String, String> skipped(Crawler c) {
        return c.getEvidence().getSkippedActions().stream()
                .collect(
                        Collectors.toMap(
                                s -> s.identity() + " " + s.method() + " " + s.url(),
                                Evidence.SkippedAction::riskClass,
                                (a, b) -> a));
    }

    private static List<String> gaps(Crawler c) {
        return c.getEvidence().getGaps().stream()
                .map(g -> g.kind() + " " + g.target() + " " + g.reason())
                .collect(Collectors.toList());
    }

    private static long arrivals(FixtureSite site, String prefix) {
        return site.arrivals().stream().filter(a -> a.startsWith(prefix)).count();
    }

    // ---------------------------------------------------------------- 1 facets

    private static final Map<String, List<String>> FACETS = new LinkedHashMap<>();

    static {
        FACETS.put("colour", List.of("red", "blue", "green", "black"));
        FACETS.put("size", List.of("s", "m", "l", "xl"));
        FACETS.put("price", List.of("0-10", "10-20", "20-30", "30-40"));
        FACETS.put("brand", List.of("isle", "quay", "pier", "dock"));
    }

    @Test
    void facetCombinationsShareOneBudgetPerPath() {
        // Every result page links every other filter value, keeping the chosen ones: each
        // combination of parameter names is another template, so only a per-path budget holds.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/search?colour=red")))
                        .route("site.test/lantern", r -> page("Lantern", "<p>a lantern</p>"))
                        .route(
                                "site.test/search",
                                r -> {
                                    Map<String, String> chosen = new LinkedHashMap<>(r.params);
                                    StringBuilder sb = new StringBuilder();
                                    for (Map.Entry<String, List<String>> f : FACETS.entrySet()) {
                                        for (String v : f.getValue()) {
                                            if (v.equals(chosen.get(f.getKey()))) {
                                                continue;
                                            }
                                            Map<String, String> next = new LinkedHashMap<>(chosen);
                                            next.put(f.getKey(), v);
                                            sb.append("<a href=\"/search?")
                                                    .append(
                                                            next.entrySet().stream()
                                                                    .map(
                                                                            e ->
                                                                                    e.getKey()
                                                                                            + "="
                                                                                            + e
                                                                                                    .getValue())
                                                                    .collect(
                                                                            Collectors.joining(
                                                                                    "&amp;")))
                                                    .append("\">f</a> ");
                                        }
                                    }
                                    return page(
                                            "Results",
                                            links("/lantern") + "<aside>" + sb + "</aside>");
                                });
        Crawler c = crawl(site, HOST + "/", config().maxRequests(2000));
        long searches = arrivals(site, "GET http://site.test/search");
        assertThat(searches, lessThanOrEqualTo(10L));
        assertThat(
                gaps(c).stream().anyMatch(g -> g.startsWith("cap ") && g.contains("/search")),
                is(true));
        assertThat(site.count("GET http://site.test/lantern"), is(1L));
    }

    // ---------------------------------------------------------------- 2 sign-in page

    @Test
    void aSignInPageShownToAUserIsNotASessionLoss() {
        // Decision 2: /signin (linked in the nav) always shows the form and "Not signed in"; ZAP's
        // indicator calls it signed out. The anchor's signed-in marker decides: no re-sign-in, no
        // END_SESSION, the page recorded unverified, and the rest crawled signed in.
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        page(
                                "Home",
                                (r.guest()
                                                ? "<p>Not signed in</p>"
                                                : "<p>Signed in as "
                                                        + r.user
                                                        + "</p>"
                                                        + links("/account"))
                                        + links("/signin", "/about")));
        site.route(
                "site.test/signin",
                r ->
                        page(
                                "Sign in",
                                "<p>Not signed in</p><form method=\"post\" action=\"/signin\">"
                                        + "<input name=\"username\"><input type=\"password\" name=\"password\">"
                                        + "<button>Sign in</button></form>"));
        site.route("site.test/about", r -> page("About", "<p>about the harbour shop</p>"));
        site.route(
                "site.test/account",
                r ->
                        r.guest()
                                ? redirect(302, "/signin")
                                : page("Account", "<p>Signed in as " + r.user + "</p>"));
        TestIdentity customer = new TestIdentity("customer", site);
        customer.indicators = true;
        Crawler c = crawl(site, HOST + "/", config(), Identity.guest(), customer);
        assertThat(customer.reauths.get(), is(0));
        assertThat(skipped(c).get("customer GET http://site.test/signin"), is((String) null));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/account"));
        assertThat(verifiedUrls(c, "customer"), not(hasItem(HOST + "/signin")));
        assertThat(gaps(c).stream().anyMatch(g -> g.contains("identity stopped")), is(false));
        assertThat(c.getSessionLostCount(), is(0));
    }

    @Test
    void aRealLossIsStillFoundAndRecovered() {
        // Decision 2, the other side: the session really expires; the anchor's marker is gone, so
        // the identity signs in again and fetches the page again.
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", "<p>Not signed in</p>" + links("/signin"))
                                : page(
                                        "Home",
                                        "<p>Signed in as "
                                                + r.user
                                                + "</p>"
                                                + links(
                                                        "/c/one",
                                                        "/c/two",
                                                        "/c/three",
                                                        "/c/four")));
        site.route(
                "site.test/signin",
                r ->
                        page(
                                "Sign in",
                                "<form method=\"post\"><input name=\"u\"><input type=\"password\" name=\"p\"></form>"));
        site.prefix(
                "site.test/c/",
                r ->
                        r.guest()
                                ? redirect(302, "/signin")
                                : page(
                                        "Member",
                                        "<p>" + new StringBuilder(r.path).reverse() + "</p>"));
        site.expireSessionsAfter("customer", 4);
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1), Identity.guest(), customer);
        for (String p : List.of("one", "two", "three", "four")) {
            assertThat(p, verifiedUrls(c, "customer"), hasItem(HOST + "/c/" + p));
        }
        assertThat(customer.reauths.get(), greaterThanOrEqualTo(1));
        assertThat(c.getSessionLostCount(), greaterThanOrEqualTo(1));
    }

    /** A member site whose /club/events drops each member's session on the first member visit. */
    private static FixtureSite clubSite(AtomicInteger memberViews) {
        FixtureSite site = new FixtureSite();
        java.util.Set<String> dropped = java.util.concurrent.ConcurrentHashMap.newKeySet();
        AtomicBoolean expired = new AtomicBoolean();
        String guestClub = "<p>Not signed in</p><p>Members only.</p>" + links("/signin");
        site.route(
                "site.test/",
                r ->
                        page(
                                "Home",
                                (r.guest()
                                                ? "<p>Not signed in</p>"
                                                : "<p>Signed in as " + r.user + "</p>")
                                        + links("/about")));
        site.route(
                "site.test/about",
                r -> {
                    if (r.guest()) {
                        return page("About", "<p>Not signed in</p><p>Opening hours.</p>");
                    }
                    FixtureSite.Response about =
                            page(
                                    "About",
                                    "<p>Signed in as "
                                            + r.user
                                            + "</p><p>Opening hours.</p>"
                                            + links("/club/events"));
                    if (expired.compareAndSet(false, true)) {
                        // The session expires on its own just after this answer.
                        site.endSessionsOf(r.user);
                    }
                    return about;
                });
        site.route(
                "site.test/club/events",
                r -> {
                    if (r.guest()) {
                        return page("Club", guestClub);
                    }
                    if (dropped.add(r.user)) {
                        // P35: the club drops the session silently on a member's first visit.
                        site.endSessionsOf(r.user);
                        return page("Club", guestClub);
                    }
                    memberViews.incrementAndGet();
                    return page(
                            "Club",
                            "<p>Signed in as " + r.user + "</p><p>Quiz night on Friday.</p>");
                });
        site.route("site.test/signin", r -> page("Sign in", "<p>Not signed in</p>"));
        return site;
    }

    @Test
    void aPageMetJustAfterTheSessionExpiredIsNotBlamedForTheLoss() {
        // Lab, 13 December 2026 (P35): the session expired on its own just as /club/events was
        // sent, so its answer was the guest view; sent again after signing in, it met the club's
        // own drop. Two losses made it END_SESSION and it was never read as the member's page.
        // Only the second was its doing: it is sent once more, and read.
        AtomicInteger memberViews = new AtomicInteger();
        FixtureSite site = clubSite(memberViews);
        TestIdentity customer = new TestIdentity("customer", site);
        customer.indicators = true;
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1), customer);
        assertThat(memberViews.get(), greaterThanOrEqualTo(1));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/club/events"));
        assertThat(skipped(c).get("customer GET http://site.test/club/events"), is((String) null));
        assertThat(site.count("GET http://site.test/club/events"), is(3L));
    }

    @Test
    void aSignOutPageThatShowsTheGuestViewIsSentThreeTimesAtMost() {
        // The cost of not blaming a guest view sent mid-crawl: a sign-out the classifier cannot
        // name, which answers with the guest view, is sent three times, not two, and then marked.
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        page(
                                "Home",
                                (r.guest()
                                                ? "<p>Not signed in</p>"
                                                : "<p>Signed in as " + r.user + "</p>")
                                        + links("/about", "/c/farewell")));
        site.route(
                "site.test/about",
                r ->
                        page(
                                "About",
                                (r.guest()
                                                ? "<p>Not signed in</p>"
                                                : "<p>Signed in as " + r.user + "</p>")
                                        + "<p>Opening hours.</p>"));
        site.route(
                "site.test/c/farewell",
                r -> {
                    if (!r.guest()) {
                        site.endSessionsOf(r.user);
                    }
                    return page("Farewell", "<p>Not signed in</p><p>See you soon.</p>");
                });
        TestIdentity customer = new TestIdentity("customer", site);
        customer.indicators = true;
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1), customer);
        assertThat(
                site.count("GET http://site.test/c/farewell"),
                lessThanOrEqualTo((long) Crawler.MAX_SESSION_RETRIES + 1));
        assertThat(skipped(c).get("customer GET http://site.test/c/farewell"), is("END_SESSION"));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/about"));
    }

    /** Home and an about page for the customer, linking {@code extra}. */
    private static void memberHome(FixtureSite site, String... extra) {
        String[] hrefs = new String[extra.length + 1];
        hrefs[0] = "/about";
        System.arraycopy(extra, 0, hrefs, 1, extra.length);
        site.route(
                "site.test/",
                r ->
                        page(
                                "Home",
                                (r.guest()
                                                ? "<p>Not signed in</p>"
                                                : "<p>Signed in as " + r.user + "</p>")
                                        + links(hrefs)));
        site.route(
                "site.test/about",
                r ->
                        page(
                                "About",
                                (r.guest()
                                                ? "<p>Not signed in</p>"
                                                : "<p>Signed in as " + r.user + "</p>")
                                        + "<p>Opening hours.</p>"));
    }

    @Test
    void aSignOutThatRedirectsIsStillBlamedAtOnceAndSentTwice() {
        // A redirect is no signed-out view of the page itself (the identity's indicator may call
        // any 302 signed out): the loss after it is its doing, as before.
        FixtureSite site = new FixtureSite();
        memberHome(site, "/c/leave");
        site.route(
                "site.test/c/leave",
                r -> {
                    if (!r.guest()) {
                        site.endSessionsOf(r.user);
                    }
                    return redirect(302, "/");
                });
        TestIdentity customer = new TestIdentity("customer", site);
        customer.indicators = true;
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1), customer);
        assertThat(site.count("GET http://site.test/c/leave"), is(2L));
        assertThat(skipped(c).get("customer GET http://site.test/c/leave"), is("END_SESSION"));
    }

    @Test
    void aRefusedChangeAnsweredWithTheSignInPageIsStillSentTwiceAtMost() {
        // A change is never given the extra try: each send of it may change the site.
        FixtureSite site = new FixtureSite();
        memberHome(site, "/c/notes");
        site.route(
                "site.test/c/notes",
                r -> {
                    if ("POST".equals(r.method)) {
                        if (!r.guest()) {
                            site.endSessionsOf(r.user);
                        }
                        return page(
                                "Sign in",
                                "<p>Not signed in</p><form method=\"post\" action=\"/login\">"
                                        + "<input name=\"username\"><input type=\"password\""
                                        + " name=\"password\"><button>Sign in</button></form>");
                    }
                    return page(
                            "Notes",
                            (r.guest()
                                            ? "<p>Not signed in</p>"
                                            : "<p>Signed in as " + r.user + "</p>")
                                    + "<form method=\"post\"><input name=\"note\"><button>Save"
                                    + " note</button></form>");
                });
        TestIdentity customer = new TestIdentity("customer", site);
        customer.indicators = true;
        crawl(site, HOST + "/", config().threadsPerHost(1), customer);
        assertThat(site.count("POST http://site.test/c/notes"), lessThanOrEqualTo(2L));
        assertThat(site.count("POST http://site.test/c/notes"), greaterThanOrEqualTo(1L));
    }

    // ---------------------------------------------------------------- 3 scheme-relative

    @Test
    void schemeRelativeLinksNameAnotherAuthority() throws Exception {
        Canonicalizer canon = new Canonicalizer();
        CanonicalUrl base = canon.canonicalize("http://shop.test:8080/links/page");
        assertThat(canon.resolve(base, "//evil.test/x").getRequestUrl(), is("http://evil.test/x"));
        assertThat(
                canon.resolve(base, "//ferry.test:9090/fares").getRequestUrl(),
                is("http://ferry.test:9090/fares"));
        assertThat(canon.resolve(base, "///other.test/y").getHost(), is("other.test"));
        assertThat(canon.resolve(base, "/\\other.test/z").getHost(), is("other.test"));
        assertThat(
                canon.resolve(base, "/plain").getRequestUrl(), is("http://shop.test:8080/plain"));
        // Live: a page with //host:port/x must not make the crawl send //host:port/x as a path.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", links("//other.test:9090/x", "//evil.test/x")));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(
                site.arrivals().stream()
                        .anyMatch(a -> a.contains("//other") || a.contains("//evil")),
                is(false));
        assertThat(
                gaps(c).stream().anyMatch(g -> g.startsWith("scope http://other.test:9090")),
                is(true));
    }

    // ---------------------------------------------------------------- 4 soft-404

    @Test
    void notFoundPagesThatEchoThePathAreSoftNotFound() {
        // The help centre answers 200 for any unknown article, linking path + /related: without
        // removing the echoed path (three words the probe page lacks) the page differs from the
        // probe and the chain is followed.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/kb/")))
                        .route(
                                "site.test/kb/",
                                r ->
                                        page(
                                                "Help",
                                                links(
                                                        "/kb/getting-started",
                                                        "/kb/retired-pricing-guide")))
                        .route(
                                "site.test/kb/getting-started",
                                r ->
                                        page(
                                                "Getting started",
                                                "<p>Read this first, then billing.</p>"))
                        .prefix(
                                "site.test/kb/",
                                r ->
                                        page(
                                                "Article not found",
                                                "<p>Sorry, that article was not found.</p>"
                                                        + links(r.path + "/related", "/kb/")));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(verifiedUrls(c, "guest"), hasItem(HOST + "/kb/getting-started"));
        assertThat(verifiedUrls(c, "guest"), not(hasItem(HOST + "/kb/retired-pricing-guide")));
        assertThat(arrivals(site, "GET http://site.test/kb/retired-pricing-guide/related"), is(0L));
        assertThat(c.getSoftNotFoundCount(), greaterThanOrEqualTo(1));
    }

    @Test
    void aPathThatRepeatsItsOwnSegmentsIsATrap() {
        assertThat(Crawler.repeatsItself("/kb/a/related/related"), is(true));
        assertThat(Crawler.repeatsItself("/a/b/c/b/c"), is(true));
        assertThat(Crawler.repeatsItself("/kb/a/related"), is(false));
        assertThat(Crawler.repeatsItself("/2026/12/12"), is(true));
        assertThat(Crawler.repeatsItself("/docs/v1/guide"), is(false));
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/a/related")))
                        .prefix(
                                "site.test/a/",
                                r ->
                                        page(
                                                "Rel " + r.path.length(),
                                                "<p>"
                                                        + new StringBuilder(r.path).reverse()
                                                        + "</p>"
                                                        + links(r.path + "/related")));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(arrivals(site, "GET http://site.test/a/related/related"), is(0L));
        assertThat(
                gaps(c).stream()
                        .anyMatch(g -> g.startsWith("cap") && g.contains("/a/related/related")),
                is(true));
    }

    // ---------------------------------------------------------------- 5 forms

    @Test
    void confirmFieldsGetTheirPartnersValue() {
        // 5a: the registration refuses an email_confirm that differs from email.
        AtomicInteger accepted = new AtomicInteger();
        AtomicInteger refused = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/register")))
                        .route("site.test/register/done", r -> page("Welcome", "<p>ready</p>"))
                        .route(
                                "site.test/register",
                                r -> {
                                    if ("POST".equals(r.method)) {
                                        boolean ok =
                                                r.param("email") != null
                                                        && r.param("email").contains("@")
                                                        && r.param("email")
                                                                .equals(r.param("email_confirm"))
                                                        && r.param("nick").equals(r.param("nick2"));
                                        (ok ? accepted : refused).incrementAndGet();
                                        return ok
                                                ? redirect(303, "/register/done")
                                                : page(
                                                        "Register",
                                                        "<p class=\"error\">differ</p>" + REGISTER);
                                    }
                                    return page("Register", REGISTER);
                                });
        crawl(site, HOST + "/", config());
        assertThat(accepted.get(), is(1));
        assertThat(refused.get(), is(0));
        assertThat(FormFiller.confirmStem("email_confirm"), is("email"));
        assertThat(FormFiller.confirmStem("confirmEmail"), is("Email"));
        assertThat(FormFiller.confirmStem("password2"), is("password"));
        assertThat(FormFiller.confirmStem("new_password_again"), is("new_password"));
        assertThat(FormFiller.confirmStem("email"), is((String) null));
    }

    private static final String REGISTER =
            "<form method=\"post\" action=\"/register\"><input type=\"email\" name=\"email\">"
                    + "<input type=\"email\" name=\"email_confirm\"><input name=\"nick\"><input name=\"nick2\">"
                    + "<button>Register</button></form>";

    @Test
    void theRetryChangesOnlyTheFieldsMarkedInvalid() {
        // The site refuses the first nick and marks only that field aria-invalid; it also refuses
        // a retry that changed the town (a value it had accepted).
        AtomicInteger accepted = new AtomicInteger();
        List<String> towns = new ArrayList<>();
        List<String> nicks = new ArrayList<>();
        String form =
                "<form method=\"post\" action=\"/join\"><input name=\"nick\"%s>"
                        + "<input name=\"town\"><button>Join</button></form>";
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/join")))
                        .route("site.test/joined", r -> page("Joined", "<p>welcome aboard</p>"))
                        .route(
                                "site.test/join",
                                r -> {
                                    if (!"POST".equals(r.method)) {
                                        return page("Join", String.format(form, ""));
                                    }
                                    towns.add(r.param("town"));
                                    nicks.add(r.param("nick"));
                                    if (towns.size() == 1) {
                                        return page(
                                                "Join",
                                                "<p class=\"error\">that nick is taken</p>"
                                                        + String.format(
                                                                form, " aria-invalid=\"true\""));
                                    }
                                    if (!r.param("nick").equals(nicks.get(0))
                                            && towns.get(0).equals(r.param("town"))) {
                                        accepted.incrementAndGet();
                                        return redirect(303, "/joined");
                                    }
                                    return page(
                                            "Join",
                                            "<p class=\"error\">no</p>" + String.format(form, ""));
                                });
        crawl(site, HOST + "/", config());
        assertThat(accepted.get(), is(1));
        assertThat(towns.size(), is(2));
    }

    private static final String SIGN_IN =
            "<form method=\"post\" action=\"/login\"><input name=\"username\">"
                    + "<input type=\"password\" name=\"password\"><button>Sign in</button></form>";

    /** ZAP with only a signed-out indicator: anything without "Not signed in" is signed in. */
    private static TestIdentity zapLike(String name, FixtureSite site) {
        return new TestIdentity(name, site) {
            @Override
            public Verdict verify(HttpMessage msg) {
                return msg.getResponseBody().toString().contains("Not signed in")
                        ? Verdict.SIGNED_OUT
                        : Verdict.SIGNED_IN;
            }
        };
    }

    @Test
    void aSignedInIdentitySendsOneRequestAtATime() {
        // P29: a signed-in identity's batch goes one request after another, so the site sees
        // its requests in a fixed order. The guest has no session and keeps its parallel batches.
        StringBuilder many = new StringBuilder();
        for (char ch = 'a'; ch <= 'l'; ch++) {
            many.append("<a href=\"/c/").append(ch).append("x\">x</a>");
        }
        FixtureSite signedIn = new FixtureSite().delay(20);
        signedIn.route("site.test/", r -> page("Home", "<p>Signed in as " + r.user + "</p>" + many))
                .prefix("site.test/c/", r -> page("P", "<p>" + r.path.length() + "</p>"));
        crawl(
                signedIn,
                HOST + "/",
                config().threadsPerHost(4),
                ScopePolicy.origin(url(HOST + "/")),
                3L,
                new TestIdentity("customer", signedIn));
        assertThat(signedIn.arrivals().size(), greaterThanOrEqualTo(12));
        assertThat(signedIn.maxInFlight(), is(1));
        FixtureSite guest = new FixtureSite().delay(20);
        guest.route("site.test/", r -> page("Home", many.toString()))
                .prefix("site.test/c/", r -> page("P", "<p>" + r.path.length() + "</p>"));
        crawl(guest, HOST + "/", config().threadsPerHost(4));
        assertThat(guest.maxInFlight(), greaterThanOrEqualTo(2));
    }

    @Test
    void aSessionThatEndsMidBatchGivesTheSameRequestsForTheSameSeed() {
        // P29 on the pitfalls site: the session ends after a number of requests and the requests
        // of a batch reach the site in a random order (jitter). Sent together, which one met the
        // end decided what was sent again (a public page without a marker met it silently); one
        // by one, the same seed gives the same requests.
        List<String> pages = new ArrayList<>();
        for (char ch = 'a'; ch <= 'h'; ch++) {
            pages.add("/c/" + ch + "x");
            pages.add("/p/" + ch + "y");
        }
        List<List<String>> runs = new ArrayList<>();
        for (int run = 0; run < 6; run++) {
            FixtureSite site = new FixtureSite().jitter(15);
            site.route("site.test/login", r -> page("Sign in", SIGN_IN));
            site.route(
                    "site.test/",
                    r ->
                            r.guest()
                                    ? page("Home", "<p>Not signed in</p>" + links("/login"))
                                    : page(
                                            "Home",
                                            "<p>Signed in as "
                                                    + r.user
                                                    + "</p>"
                                                    + links(pages.toArray(new String[0]))));
            site.prefix(
                    "site.test/c/",
                    r ->
                            r.guest()
                                    ? redirect(302, "/login")
                                    : page(
                                            "Member",
                                            "<p>Signed in as "
                                                    + r.user
                                                    + "</p><p>"
                                                    + new StringBuilder(r.path).reverse()
                                                    + "</p>"));
            // Public pages look the same to everyone: no marker either way.
            site.prefix(
                    "site.test/p/",
                    r -> page("Public", "<p>" + new StringBuilder(r.path).reverse() + "</p>"));
            site.expireSessionsAfter("customer", 4);
            TestIdentity customer = new TestIdentity("customer", site);
            customer.indicators = true;
            crawl(
                    site,
                    HOST + "/",
                    config().threadsPerHost(4),
                    ScopePolicy.origin(url(HOST + "/")),
                    7L,
                    customer);
            List<String> arrivals = new ArrayList<>(site.arrivals());
            java.util.Collections.sort(arrivals);
            runs.add(arrivals);
        }
        for (List<String> r : runs) {
            assertThat(r, is(runs.get(0)));
        }
    }

    @Test
    void aMatrixReplayThatMetTheSessionEndIsSentAgainSignedIn() {
        // Pitfalls, access matrix: the customer's session ended at its replay of the guest's
        // /g/public, so the replay showed "Not signed in". It is the guest's view, not the
        // customer's: the anchor confirms the loss, the customer signs in and the replay is sent
        // again.
        AtomicInteger customerHits = new AtomicInteger();
        AtomicInteger memberViews = new AtomicInteger();
        FixtureSite site = new FixtureSite();
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", "<p>Not signed in</p>" + links("/g/public"))
                                : page(
                                        "Home",
                                        "<p>Signed in as " + r.user + "</p>" + links("/c/one")));
        site.route(
                "site.test/c/one",
                r ->
                        r.guest()
                                ? redirect(302, "/login")
                                : page("One", "<p>Signed in as " + r.user + "</p><p>one</p>"));
        site.route(
                "site.test/g/public",
                r -> {
                    if (!r.guest() && customerHits.getAndIncrement() == 0) {
                        site.endSessionsOf(r.user);
                        return page("Public", "<p>Not signed in</p><p>opening hours</p>");
                    }
                    if (!r.guest()) {
                        memberViews.incrementAndGet();
                        return page(
                                "Public", "<p>Signed in as " + r.user + "</p><p>opening hours</p>");
                    }
                    return page("Public", "<p>Not signed in</p><p>opening hours</p>");
                });
        TestIdentity customer = zapLike("customer", site);
        crawl(
                site,
                HOST + "/",
                config(),
                ScopePolicy.origin(url(HOST + "/")),
                1L,
                Identity.guest(),
                customer);
        assertThat(customerHits.get(), is(2));
        assertThat(memberViews.get(), is(1));
        assertThat(customer.reauths.get(), greaterThanOrEqualTo(1));
    }

    @Test
    void aFormInAPostAnswerIsSentFromThatAnswer() {
        // 5b: preview, then confirm. The confirm form only exists in the answer to the preview
        // POST; GET /comments/preview is not allowed. The draft is used once.
        AtomicInteger confirmed = new AtomicInteger();
        AtomicInteger stale = new AtomicInteger();
        Map<String, Boolean> drafts = new java.util.concurrent.ConcurrentHashMap<>();
        AtomicInteger n = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/comments/new")))
                        .route(
                                "site.test/comments/new",
                                r ->
                                        page(
                                                "New comment",
                                                "<form method=\"post\" action=\"/comments/preview\"><textarea name=\"comment\" required></textarea><button>Preview</button></form>"))
                        .route(
                                "site.test/comments/preview",
                                r -> {
                                    if (!"POST".equals(r.method)) {
                                        return status(405, "<p>no</p>");
                                    }
                                    String d = "d" + n.incrementAndGet();
                                    drafts.put(d, true);
                                    return page(
                                            "Preview your comment",
                                            "<blockquote>x</blockquote><form method=\"post\" action=\"/comments/confirm\">"
                                                    + "<input type=\"hidden\" name=\"draft\" value=\""
                                                    + d
                                                    + "\"><button>Publish</button></form>");
                                })
                        .route(
                                "site.test/comments/confirm",
                                r -> {
                                    if (r.param("draft") != null
                                            && drafts.remove(r.param("draft")) != null) {
                                        confirmed.incrementAndGet();
                                        return redirect(303, "/comments/posted");
                                    }
                                    stale.incrementAndGet();
                                    return status(400, "<p>no draft</p>");
                                })
                        .route("site.test/comments/posted", r -> page("Posted", "<p>thanks</p>"));
        crawl(site, HOST + "/", config());
        assertThat(confirmed.get(), is(1));
        assertThat(stale.get(), is(0));
        assertThat(site.count("GET http://site.test/comments/preview"), is(0L));
        assertThat(site.count("GET http://site.test/comments/posted"), is(1L));
    }

    @Test
    void aButtonsFormactionAndFormmethodWin() {
        // 5c: "Look up" sends the form as GET /fa/lookup; the form's own POST /fa/default is a
        // different action. The effective action is the one classified and sent.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/fa/form")))
                        .route(
                                "site.test/fa/form",
                                r ->
                                        page(
                                                "Lookup",
                                                "<form method=\"post\" action=\"/fa/default\"><input name=\"q\" value=\"lamp\">"
                                                        + "<button>Save the search</button>"
                                                        + "<button formaction=\"/fa/lookup\" formmethod=\"get\">Look up</button>"
                                                        + "<button formaction=\"/fa/remove\">Remove</button></form>"))
                        .route("site.test/fa/lookup", r -> page("Results", "<p>one lamp found</p>"))
                        .route("site.test/fa/default", r -> page("Saved", "<p>saved it</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/fa/lookup?q=lamp"), is(1L));
        assertThat(site.count("POST http://site.test/fa/lookup"), is(0L));
        assertThat(site.count("POST http://site.test/fa/default"), is(1L));
        assertThat(site.count("POST http://site.test/fa/remove"), is(0L));
        assertThat(skipped(c).get("guest POST http://site.test/fa/remove"), is("DESTRUCTIVE"));
    }

    // ---------------------------------------------------------------- 6 OpenAPI servers

    @Test
    void openApiUsesEverySameOriginOrRelativeServer() {
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/openapi.json")))
                        .route(
                                "site.test/openapi.json",
                                r ->
                                        typed(
                                                "application/json",
                                                "{\"openapi\":\"3.0.3\",\"servers\":[{\"url\":\"http://other.test/v2\"},{\"url\":\"/\"}],"
                                                        + "\"paths\":{\"/api/v1/items\":{\"get\":{}},\"/api/v1/reports\":{\"get\":{}}}}"))
                        .prefix(
                                "site.test/api/v1/",
                                r -> typed("application/json", "{\"p\":\"" + r.path + "\"}"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/api/v1/items"), is(1L));
        assertThat(site.count("GET http://site.test/api/v1/reports"), is(1L));
        assertThat(
                gaps(c).stream().anyMatch(g -> g.startsWith("scope http://other.test")), is(true));
    }

    // ---------------------------------------------------------------- 7 politeness

    @Test
    void aUrlThatTimesOutIsTriedTwiceAcrossAllIdentities() {
        // 7a: four tries per identity ate the time share; two in all is enough.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/slow/report", "/slow/fine")))
                        .route("site.test/slow/report", r -> FixtureSite.timeout())
                        .route("site.test/slow/fine", r -> page("Fine", "<p>on time</p>"));
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().maxConsecutiveTimeouts(50),
                        Identity.guest(),
                        customer);
        assertThat(site.count("GET http://site.test/slow/report"), is(2L));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/slow/fine"));
        assertThat(gaps(c).stream().anyMatch(g -> g.contains("/slow/report")), is(true));
    }

    @Test
    void afterA429TheHostIsPacedInsteadOfBurstAgain() {
        // 7b: five /busy requests within a second start a 429 (Retry-After 3). Bursting again
        // after each wait meets a new limit every time; pacing meets one.
        clock = new FakeClock();
        FakeClock time = clock;
        List<Long> recent = new ArrayList<>();
        AtomicInteger limits = new AtomicInteger();
        long[] blockedUntil = {0};
        FixtureSite site = new FixtureSite();
        String[] hours = {
            "/busy/dawn", "/busy/early", "/busy/morning", "/busy/noon", "/busy/lunch",
            "/busy/afternoon", "/busy/tea", "/busy/evening", "/busy/dusk", "/busy/night",
            "/busy/late", "/busy/midnight"
        };
        site.route("site.test/", r -> page("Home", links(hours)));
        site.prefix(
                "site.test/busy/",
                r -> {
                    synchronized (recent) {
                        long now = time.millis();
                        if (now < blockedUntil[0]) {
                            FixtureSite.Response t = status(429, "busy");
                            t.headers.put("Retry-After", "3");
                            return t;
                        }
                        recent.add(now);
                        recent.removeIf(t -> t < now - 1000);
                        if (recent.size() >= 5) {
                            recent.clear();
                            limits.incrementAndGet();
                            blockedUntil[0] = now + 3000;
                            FixtureSite.Response t = status(429, "busy");
                            t.headers.put("Retry-After", "3");
                            return t;
                        }
                    }
                    return page("Hour", "<p>" + new StringBuilder(r.path).reverse() + "</p>");
                });
        crawl(site, HOST + "/", config().threadsPerHost(2));
        assertThat(limits.get(), lessThanOrEqualTo(2));
        for (String h : hours) {
            assertThat(h, site.count("GET http://site.test" + h), greaterThanOrEqualTo(1L));
        }
    }

    @Test
    void whileAHostIsPacedABatchDoesNotTakeOutTheWholeFrontier() {
        // S3: one 429 paces the host for the rest of the crawl. Each batch then sends one request;
        // it must not take every queued lead out, check it and put it back to find that out.
        clock = new FakeClock();
        AtomicBoolean limited = new AtomicBoolean();
        String[] hrefs = new String[2000];
        for (int i = 0; i < hrefs.length; i++) {
            hrefs[i] =
                    "/p/x"
                            + (char) ('a' + i / 676)
                            + (char) ('a' + i / 26 % 26)
                            + (char) ('a' + i % 26);
        }
        FixtureSite site = new FixtureSite();
        site.route("site.test/", r -> page("Home", links(hrefs)));
        site.prefix(
                "site.test/p/",
                r -> {
                    if (limited.compareAndSet(false, true)) {
                        FixtureSite.Response t = status(429, "busy");
                        t.headers.put("Retry-After", "1");
                        return t;
                    }
                    return page("P", "<p>" + new StringBuilder(r.path).reverse() + "</p>");
                });
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(2).maxRequests(80));
        int sent = site.requests().size();
        assertThat(sent, greaterThanOrEqualTo(40));
        assertThat(c.frontierPolls(), lessThan(20 * sent));
    }

    @Test
    void aParameterThatChangesOnEveryVisitIsLearnedAsVolatile() {
        // 7c: the lucky dip links itself with a fresh v= on every answer.
        Random r = new Random(5);
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", q -> page("Home", links("/random")))
                        .route(
                                "site.test/random",
                                q -> {
                                    String v;
                                    synchronized (r) {
                                        v =
                                                Long.toHexString(r.nextLong() | 0x1000000000L)
                                                                .substring(0, 6)
                                                        + "9";
                                    }
                                    return page(
                                            "Lucky dip",
                                            "<p>dip</p><a href=\"/random?v="
                                                    + v
                                                    + "\">Another dip</a>");
                                });
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(arrivals(site, "GET http://site.test/random"), lessThanOrEqualTo(3L));
        assertThat(Crawler.looksLikeToken("a1b2c3"), is(true));
        assertThat(Crawler.looksLikeToken("12"), is(false));
        assertThat(Crawler.looksLikeToken("2026-12"), is(false));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
    }

    // ---------------------------------------------------------------- 8 evidence

    @Test
    void loopsTruncationAndUnfetchedTemplatesAreReported() {
        String big = "<p>" + "x".repeat(6000) + "</p>" + links("/after-big");
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/loop/a", "/big", "/deep/1")))
                        .route("site.test/loop/a", r -> redirect(302, "/loop/b"))
                        .route("site.test/loop/b", r -> redirect(302, "/loop/a"))
                        .route("site.test/big", r -> page("Big", big))
                        .route("site.test/after-big", r -> page("After", "<p>after it</p>"))
                        .prefix(
                                "site.test/deep/",
                                r -> {
                                    int k = Integer.parseInt(r.path.substring(6));
                                    return page(
                                            "Box " + k,
                                            "<p>box "
                                                    + k
                                                    + "</p>"
                                                    + links(
                                                            "/deep/" + (k + 1),
                                                            "/deep/" + (k + 1) + "x"));
                                });
        Crawler c = crawl(site, HOST + "/", config().maxParseBytes(4096).maxRequests(14));
        List<String> g = gaps(c);
        assertThat(
                g.stream().anyMatch(x -> x.contains("/loop/") && x.contains("redirect loop")),
                is(true));
        assertThat(
                g.stream().anyMatch(x -> x.startsWith("truncated") && x.contains("/big")),
                is(true));
        assertThat(
                g.stream()
                        .anyMatch(
                                x ->
                                        (x.startsWith("budget") || x.startsWith("cap"))
                                                && x.contains("/deep/")),
                is(true));
    }

    @Test
    void aSitemapLocWrappedInAMegabyteOfSpaceIsRead() {
        String space = " ".repeat(1024 * 1024);
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", "<p>home</p>"))
                        .route(
                                "site.test/robots.txt",
                                r -> typed("text/plain", "Sitemap: /sitemap.xml\n"))
                        .route(
                                "site.test/sitemap.xml",
                                r ->
                                        typed(
                                                "application/xml",
                                                "<?xml version=\"1.0\"?><urlset><url><loc>"
                                                        + space
                                                        + "http://site.test/only-here"
                                                        + space
                                                        + "</loc></url></urlset>"))
                        .route("site.test/only-here", r -> page("Only here", "<p>listed</p>"));
        crawl(site, HOST + "/", config().probeWellKnown(true));
        assertThat(site.count("GET http://site.test/only-here"), is(1L));
    }

    // ---------------------------------------------------------------- 10 feeds, 11 probes

    @Test
    void rssAndAtomLinksAreFollowed() {
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/feed.xml", "/atom.xml")))
                        .route(
                                "site.test/feed.xml",
                                r ->
                                        typed(
                                                "application/rss+xml",
                                                "<?xml version=\"1.0\"?><rss version=\"2.0\"><channel><title>News</title>"
                                                        + "<link>http://site.test/news/</link><item><title>One</title>"
                                                        + "<link>http://site.test/news/one</link></item></channel></rss>"))
                        .route(
                                "site.test/atom.xml",
                                r ->
                                        typed(
                                                "application/atom+xml",
                                                "<?xml version=\"1.0\"?><feed xmlns=\"http://www.w3.org/2005/Atom\"><entry>"
                                                        + "<link href=\"/news/two\"/></entry></feed>"))
                        .prefix(
                                "site.test/news/",
                                r ->
                                        page(
                                                "News",
                                                "<p>"
                                                        + new StringBuilder(r.path).reverse()
                                                        + "</p>"));
        crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/news/one"), is(1L));
        assertThat(site.count("GET http://site.test/news/two"), is(1L));
    }

    @Test
    void aRelativeLinkInsideACommentIsFollowed() {
        // Museum, expanded edition: next season's page is only named in commented-out markup.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/exhibitions/")))
                        .route(
                                "site.test/exhibitions/",
                                r ->
                                        page(
                                                "Exhibitions",
                                                "<p>now on</p><!-- Next season: <a href=\"winter-lights\">Winter lights</a> -->"))
                        .route(
                                "site.test/exhibitions/winter-lights",
                                r -> page("Winter lights", "<p>coming soon</p>"));
        crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/exhibitions/winter-lights"), is(1L));
        // The comment's closing tag (</a>) is not a path.
        assertThat(site.count("GET http://site.test/a"), is(0L));
    }

    @Test
    void linksAScriptBuildsAndLinksInJsonListsAreFollowed() {
        // Museum: a button's script sets link.href = 'river-signals' (relative); the activities
        // list is JSON loaded with fetch, each item with an href.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", links("/stories/trail", "/learning/")))
                        .route(
                                "site.test/stories/trail",
                                r ->
                                        page(
                                                "Trail",
                                                "<button>Start</button><script>const stop = document.createElement('a');"
                                                        + " stop.href = 'river-signals'; document.body.append(stop);</script>"))
                        .route(
                                "site.test/stories/river-signals",
                                r -> page("Flags", "<p>flags at the bend</p>"))
                        .route(
                                "site.test/learning/",
                                r ->
                                        page(
                                                "Learning",
                                                "<script>fetch('activities.json').then(r => r.json());</script>"))
                        .route(
                                "site.test/learning/activities.json",
                                r ->
                                        typed(
                                                "application/json",
                                                "{\"activities\":[{\"title\":\"Knots\",\"href\":\"/learning/knot-table\"}]}"))
                        .route(
                                "site.test/learning/knot-table",
                                r -> page("Knots", "<p>five knots</p>"));
        crawl(site, HOST + "/", config());
        assertThat(
                site.arrivals().toString(),
                site.count("GET http://site.test/stories/river-signals"),
                is(1L));
        assertThat(
                site.arrivals().toString(),
                site.count("GET http://site.test/learning/knot-table"),
                is(1L));
    }

    @Test
    void theStartOfAnAddressAScriptCompletesIsNotFetched() {
        // Museum, traps edition: const endpoint = '/api/v1/exhibits/' + exhibit; the prefix alone
        // is not a page. A whole literal is still fetched.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/visit/contact")))
                        .route(
                                "site.test/visit/contact",
                                r ->
                                        page(
                                                "Contact",
                                                "<script>const exhibit = 'tide';\n"
                                                        + "const endpoint = '/api/v1/exhibits/' + exhibit;\n"
                                                        + "const map = '/visit/map';</script>"))
                        .route("site.test/visit/map", r -> page("Map", "<p>the map</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/api/"), is(0L));
        assertThat(site.count("GET http://site.test/visit/map"), is(1L));
        assertThat(
                c.getEvidence().getNodes().stream()
                        .filter(n -> n.url().equals(HOST + "/api/v1/exhibits/"))
                        .count(),
                is(1L));
    }

    @Test
    void aPathNamedInTheProseIsTried() {
        // Museum, traps edition: "Our 1998 catalogue used to live at /exhibitions/1998-catalogue."
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/visit/contact")))
                        .route(
                                "site.test/visit/contact",
                                r ->
                                        page(
                                                "Contact",
                                                "<p>Our 1998 catalogue used to live at /exhibitions/1998-catalogue.</p>"))
                        .route(
                                "site.test/exhibitions/1998-catalogue",
                                r -> page("The 1998 catalogue", "<p>retired in 2004</p>"));
        crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/exhibitions/1998-catalogue"), is(1L));
    }

    @Test
    void apiDocumentsAreProbedOnlyOnceTheSiteAnswersWithJson() {
        FixtureSite html =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/about")))
                        .route("site.test/about", r -> page("About", "<p>about</p>"));
        crawl(html, HOST + "/", config().probeWellKnown(true));
        assertThat(arrivals(html, "GET http://site.test/openapi.json"), is(0L));
        assertThat(arrivals(html, "GET http://site.test/robots.txt"), is(1L));
        // Museum, expanded edition: one JSON list a page loads is data, not an API.
        FixtureSite data =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/learning/")))
                        .route(
                                "site.test/learning/",
                                r -> page("Learning", "<script>fetch('activities.json')</script>"))
                        .route(
                                "site.test/learning/activities.json",
                                r -> typed("application/json", "{\"activities\":[]}"));
        crawl(data, HOST + "/", config().probeWellKnown(true));
        assertThat(arrivals(data, "GET http://site.test/learning/activities.json"), is(1L));
        assertThat(arrivals(data, "GET http://site.test/openapi.json"), is(0L));
        FixtureSite api =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/api/status")))
                        .route(
                                "site.test/api/status",
                                r -> typed("application/json", "{\"ok\":true}"));
        crawl(api, HOST + "/", config().probeWellKnown(true));
        assertThat(arrivals(api, "GET http://site.test/openapi.json"), is(1L));
    }

    @Test
    void scanCountersAreKept() {
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/note")))
                        .route(
                                "site.test/note",
                                r ->
                                        "POST".equals(r.method)
                                                ? page("Noted", "<p>noted it</p>")
                                                : page(
                                                        "Note",
                                                        "<form method=\"post\"><input name=\"t\"><button>Save</button></form>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(c.getFormsSubmitted(), is(1));
        assertThat(c.getFormsAccepted(), is(1));
        assertThat(String.valueOf(c.getSessionChecks()), containsString("0"));
    }
}
