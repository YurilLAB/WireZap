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
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.html;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.layout;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.redirect;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.status;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.typed;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Whole crawls through {@code TestHttpSender} against in-process fixture sites, one or more tests
 * per core rule of the specification. Each test says why it would fail if its rule broke.
 */
class AdaptiveSpiderCrawlUnitTest extends CrawlTestBase {

    private static final String SIGN_IN_FORM =
            "<form method=\"post\" action=\"/login\"><input name=\"username\">"
                    + "<input type=\"password\" name=\"password\"><button>Sign in</button></form>";

    // ------------------------------------------------------------------ rule 1 and rule 10

    /** /dashboard is one URL with three different pages: guest, customer, admin. */
    private static FixtureSite roleSite() {
        return new FixtureSite()
                .route(
                        "site.test/",
                        r ->
                                page(
                                        "Home",
                                        links("/dashboard", "/about")
                                                + (r.guest()
                                                        ? "<a href=\"/login\">Sign in</a>"
                                                        : "<p>Signed in as " + r.user + "</p>")))
                .route("site.test/about", r -> page("About", "<p>We sell things.</p>"))
                .route(
                        "site.test/login",
                        r ->
                                "POST".equals(r.method)
                                        ? redirect(303, "/")
                                        : page("Sign in", SIGN_IN_FORM))
                .route(
                        "site.test/dashboard",
                        r -> {
                            if (r.guest()) {
                                return page(
                                        "Dashboard", "<p>Please sign in.</p>" + links("/login"));
                            }
                            if ("customer".equals(r.user)) {
                                return page(
                                        "Dashboard",
                                        links("/orders/1")
                                                + "<form action=\"/orders\"><input name=\"q\"></form>");
                            }
                            return page(
                                    "Dashboard",
                                    links("/admin/users") + "<table><tr><td>x</td></tr></table>");
                        })
                .route(
                        "site.test/orders",
                        r ->
                                "customer".equals(r.user)
                                        ? page("Orders", "<p>results</p>")
                                        : redirect(302, "/login"))
                .route(
                        "site.test/orders/1",
                        r ->
                                "customer".equals(r.user)
                                        ? page("Order 1", "<p>one</p>")
                                        : redirect(302, "/login"))
                .route(
                        "site.test/admin/users",
                        r ->
                                "admin".equals(r.user)
                                        ? page("Users", "<p>all users</p>")
                                        : status(403, "no"));
    }

    @Test
    void sameUrlUnderDifferentIdentitiesIsDifferentStates() {
        // Rule 1. Keyed on the URL alone, customer and admin would skip /dashboard as seen and
        // never
        // find /orders/1 or /admin/users, and /dashboard would be one state, not three.
        FixtureSite site = roleSite();
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        Identity.guest(),
                        new TestIdentity("customer", site),
                        new TestIdentity("admin", site));
        Set<String> dashboardShapes = new HashSet<>();
        for (String who : List.of("guest", "customer", "admin")) {
            List<Evidence.Node> dash =
                    verified(c, who).stream()
                            .filter(n -> n.url().equals(HOST + "/dashboard"))
                            .collect(Collectors.toList());
            assertThat(who, dash, hasSize(1));
            dashboardShapes.add(dash.get(0).shape());
        }
        assertThat(dashboardShapes, hasSize(3));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/orders/1"));
        assertThat(verifiedUrls(c, "admin"), hasItem(HOST + "/admin/users"));
        assertThat(verifiedUrls(c, "guest"), not(hasItem(HOST + "/orders/1")));
    }

    @Test
    void accessMatrixRequestsEveryReadRouteOnceUnderEveryOtherIdentity() {
        // Rule 10. Without the matrix the guest and the customer never request /admin/users; a
        // matrix that requested routes again for identities that fetched them would send more.
        FixtureSite site = roleSite();
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        Identity.guest(),
                        new TestIdentity("customer", site),
                        new TestIdentity("admin", site));
        Map<String, Map<String, String>> matrix =
                c.getEvidence().getAccessMatrix().stream()
                        .collect(
                                Collectors.toMap(
                                        Evidence.AccessRow::url, Evidence.AccessRow::cells));
        assertThat(
                matrix.get(HOST + "/admin/users"),
                equalTo(Map.of("guest", "denied", "customer", "denied", "admin", "same")));
        assertThat(
                matrix.get(HOST + "/orders/1"),
                equalTo(Map.of("guest", "signin", "customer", "same", "admin", "signin")));
        assertThat(
                matrix.get(HOST + "/dashboard"),
                equalTo(Map.of("guest", "same", "customer", "different", "admin", "different")));
        assertThat(matrix.get(HOST + "/about").get("admin"), is("same"));
        // Exactly once per identity: admin's crawl, then one matrix request for each other.
        assertThat(site.count("GET http://site.test/admin/users"), is(3L));
        for (Evidence.AccessRow row : c.getEvidence().getAccessMatrix()) {
            assertThat(row.url(), row.cells().keySet(), hasSize(3));
        }
    }

    // ------------------------------------------------------------------ rule 2

    @Test
    void textAndNumbersDoNotMakeNewShapes() {
        // Rule 2. Every news item has other text and other numbers in its links. If the shape
        // included text or numbers, every item would be a new shape and the crawl would run to the
        // template cap (10) instead of stopping 3 fetches after the template is generalised.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/news?id=1")))
                        .route(
                                "site.test/news",
                                r -> {
                                    int id = Integer.parseInt(r.param("id"));
                                    return page(
                                            "News " + id,
                                            "<p>Story number "
                                                    + id
                                                    + " about "
                                                    + List.of(
                                                                    "apples", "boats", "cats",
                                                                    "dunes", "eels", "ferns",
                                                                    "gulls", "harps")
                                                            .get(Math.floorMod(id, 8))
                                                    + " things</p>"
                                                    + links(
                                                            "/news?id=" + (id - 1),
                                                            "/news?id=" + (id + 1)));
                                });
        Crawler c = crawl(site, HOST + "/", config().maxRequests(100));
        assertThat(site.count("GET http://site.test/news"), is(4L));
        assertThat(
                c.getEvidence().getGaps(),
                hasItem(
                        new Evidence.Gap(
                                "cap",
                                "guest",
                                "GET http://site.test/news?id={n}",
                                "no new shape in 3 in a row",
                                2)));
    }

    // ------------------------------------------------------------------ rule 3

    @Test
    void oneCanonicaliserDedupsSpellingsOfTheSameUrl() {
        // Rule 3. Each spelling below is the same resource for the crawl; without the shared
        // canonical dedup key /a would be requested up to seven times and /b twice.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links(
                                                        "/a",
                                                        "/a#top",
                                                        "/./a",
                                                        "/x/../a",
                                                        "HTTP://SITE.TEST:80/a",
                                                        "/a?sid=123",
                                                        "/a?nonce=abc",
                                                        "/b?y=2&x=1",
                                                        "/b?x=1&y=2",
                                                        "/%61")))
                        .route("site.test/a", r -> page("A", "<p>a</p>"))
                        .route("site.test/b", r -> page("B", "<p>b</p>"));
        crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/a"), is(1L));
        assertThat(site.count("GET http://site.test/b"), is(1L));
    }

    // ------------------------------------------------------------------ rule 4

    @Test
    void routerParametersStayDistinctAndClassedValuesGeneralise() {
        // Rule 4. page=news/page=admin are words: never generalised, so all three are fetched as
        // separate templates. view=1/2/3 give different shapes, so they are not merged either.
        // item?id=N share a shape and must become one template, capped at 10.
        StringBuilder items = new StringBuilder();
        for (int i = 1; i <= 25; i++) {
            items.append("<a href=\"/item?id=").append(i).append("\">i</a>");
        }
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links(
                                                                "/index.php?page=news",
                                                                "/index.php?page=admin",
                                                                "/index.php?page=about",
                                                                "/view?mode=1",
                                                                "/view?mode=2",
                                                                "/view?mode=3")
                                                        + items))
                        .route(
                                "site.test/index.php",
                                r -> {
                                    switch (r.param("page")) {
                                        case "news":
                                            return page("News", links("/n1", "/n2"));
                                        case "admin":
                                            return page(
                                                    "Admin",
                                                    "<form method=\"post\" action=\"/save\"><input name=\"x\"></form>");
                                        default:
                                            return page("About", "<p>about</p>");
                                    }
                                })
                        .route(
                                "site.test/view",
                                r -> {
                                    switch (r.param("mode")) {
                                        case "1":
                                            return page("List", links("/l1"));
                                        case "2":
                                            return page("Form", "<form><input name=\"f\"></form>");
                                        default:
                                            return page(
                                                    "Table", "<table><tr><td>t</td></tr></table>");
                                    }
                                })
                        .route("site.test/item", r -> page("Item " + r.param("id"), "<p>item</p>"));
        Crawler c = crawl(site, HOST + "/", config().noNewShapeStop(100));
        Set<String> templates =
                verified(c, "guest").stream()
                        .map(Evidence.Node::template)
                        .collect(Collectors.toSet());
        assertThat(templates, hasItem("GET http://site.test/index.php?page=news"));
        assertThat(templates, hasItem("GET http://site.test/index.php?page=admin"));
        assertThat(templates, hasItem("GET http://site.test/index.php?page=about"));
        assertThat(templates, hasItem("GET http://site.test/view?mode=1"));
        assertThat(templates, hasItem("GET http://site.test/view?mode=2"));
        assertThat(templates, hasItem("GET http://site.test/view?mode=3"));
        assertThat(templates, hasItem("GET http://site.test/item?id={n}"));
        assertThat(site.count("GET http://site.test/item"), is(10L));
        // Three pages and one fresh copy of the admin page before its form is posted.
        assertThat(site.count("GET http://site.test/index.php"), is(4L));
    }

    // ------------------------------------------------------------------ rule 5

    @Test
    void calendarTrapStopsByTemplateAndIsRecordedAsAGap() {
        // Rule 5. The calendar links to the next and previous month forever. Without the
        // per-template caps the crawl would only stop at the request budget (200).
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/cal?month=2026-12")))
                        .route(
                                "site.test/cal",
                                r -> {
                                    String[] ym = r.param("month").split("-");
                                    int m =
                                            Integer.parseInt(ym[0]) * 12
                                                    + Integer.parseInt(ym[1])
                                                    - 1;
                                    String prev =
                                            String.format(
                                                    "%d-%02d", (m - 1) / 12, (m - 1) % 12 + 1);
                                    String next =
                                            String.format(
                                                    "%d-%02d", (m + 1) / 12, (m + 1) % 12 + 1);
                                    return page(
                                            "Calendar " + r.param("month"),
                                            links("/cal?month=" + prev, "/cal?month=" + next));
                                });
        Crawler c = crawl(site, HOST + "/", config().maxRequests(200));
        assertThat(site.count("GET http://site.test/cal"), lessThanOrEqualTo(10L));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .filter(g -> g.kind().equals("cap"))
                        .map(Evidence.Gap::target)
                        .collect(Collectors.toList()),
                hasItem("GET http://site.test/cal?month={date}"));
    }

    @Test
    void endlessPaginationIsBoundedEvenWithoutTheNoveltyStop() {
        // Rule 5. With the no-new-shape stop off, the template cap alone must bound /list.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/list?page=1")))
                        .route(
                                "site.test/list",
                                r -> {
                                    int p = Integer.parseInt(r.param("page"));
                                    return page("Page " + p, links("/list?page=" + (p + 1)));
                                });
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().maxRequests(500).maxDepth(100).noNewShapeStop(1000));
        assertThat(site.count("GET http://site.test/list"), is(10L));
        assertThat(
                c.getEvidence().getGaps(),
                hasItem(
                        new Evidence.Gap(
                                "cap",
                                "guest",
                                "GET http://site.test/list?page={n}",
                                "template cap 10",
                                1)));
    }

    @Test
    void depthRequestStateAndTimeBudgetsStopTheCrawlWithTheirReason() {
        // Rule 5: each budget ends the crawl and says which.
        FixtureSite chain = new FixtureSite();
        String[] words = {"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"};
        chain.route("site.test/", r -> page("Home", links("/alpha")));
        for (int i = 0; i < words.length; i++) {
            String next = i + 1 < words.length ? "/" + words[i + 1] : "/";
            chain.route("site.test/" + words[i], r -> page("Page", links(next)));
        }
        Crawler depth = crawl(chain, HOST + "/", config().maxDepth(3));
        assertThat(chain.count("GET http://site.test/delta"), is(0L));
        assertThat(chain.count("GET http://site.test/charlie"), is(1L));
        assertThat(
                depth.getEvidence().getGaps().stream()
                        .map(Evidence.Gap::reason)
                        .collect(Collectors.toList()),
                hasItem("depth"));

        FixtureSite wide = new FixtureSite();
        StringBuilder many = new StringBuilder();
        for (String w : words) {
            many.append("<a href=\"/").append(w).append("\">x</a>");
            wide.route("site.test/" + w, r -> page("W", "<p>" + r.path + "</p>"));
        }
        wide.route("site.test/", r -> page("Home", many.toString()));
        Crawler requests = crawl(wide, HOST + "/", config().maxRequests(4));
        assertThat(wide.arrivals(), hasSize(4));
        assertThat(requests.getStopReason(), is(Crawler.StopReason.REQUESTS));

        Crawler states =
                crawl(
                        new FixtureSite()
                                .route("site.test/", r -> page("Home", many.toString()))
                                .prefix(
                                        "site.test/",
                                        r ->
                                                page(
                                                        "P" + r.path,
                                                        "<p>"
                                                                + new StringBuilder(r.path)
                                                                        .reverse()
                                                                + "</p><a href=\""
                                                                + r.path
                                                                + "/more\">m</a>")),
                        HOST + "/",
                        config().maxStates(3));
        assertThat(states.getStopReason(), is(Crawler.StopReason.STATES));
        assertThat(states.getStateCount(), is(3));

        clock = new FakeClock();
        FakeClock time = clock;
        FixtureSite slow = new FixtureSite();
        slow.route(
                "site.test/",
                r -> {
                    time.tick(1000);
                    return page("Home", many.toString());
                });
        for (String w : words) {
            slow.route(
                    "site.test/" + w,
                    r -> {
                        time.tick(1000);
                        return page("W", "<p>" + r.path + "</p>");
                    });
        }
        Crawler timed = crawl(slow, HOST + "/", config().maxDurationMillis(3500).threadsPerHost(1));
        assertThat(timed.getStopReason(), is(Crawler.StopReason.TIME));
        // Home (1 s), the probe (404, no time), then pages until 3.5 s have passed.
        assertThat(slow.arrivals(), hasSize(5));
    }

    // ------------------------------------------------------------------ rule 6

    @Test
    void endSessionDestructiveAndCredentialActionsAreNeverSent() {
        // Rule 6. Every action below is linked or offered from the home page; if any class were
        // sent, its request would appear in the site's arrivals.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links(
                                                                "/about",
                                                                "/logout",
                                                                "/user/signOut",
                                                                "/items/5/delete",
                                                                "/newsletter?action=unsubscribe",
                                                                "/disconnect.php")
                                                        + "<a href=\"/go\">Log out</a>"
                                                        + "<form method=\"post\" action=\"/account\"><button>Delete account</button></form>"
                                                        + "<form method=\"post\" action=\"/session\"><input type=\"hidden\" name=\"_method\" value=\"DELETE\"><button>Go</button></form>"
                                                        + "<form method=\"post\" action=\"/account/password\"><input type=\"password\" name=\"current_password\">"
                                                        + "<input type=\"password\" name=\"new_password\"><button>Save</button></form>"
                                                        + "<form method=\"post\" action=\"/profile\"><input name=\"new_email\" type=\"email\"><button>Change email</button></form>"
                                                        + "<form method=\"post\" action=\"/comments\"><input name=\"text\"><button>Post</button></form>"))
                        .route("site.test/about", r -> page("About", "<p>a</p>"))
                        .route("site.test/comments", r -> page("Thanks", "<p>t</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        for (String forbidden :
                List.of(
                        "/logout",
                        "/user/signOut",
                        "/items/5/delete",
                        "/newsletter",
                        "/disconnect.php",
                        "/go",
                        "/account",
                        "/session",
                        "/profile")) {
            assertThat(forbidden, site.count("GET http://site.test" + forbidden), is(0L));
            assertThat(forbidden, site.count("POST http://site.test" + forbidden), is(0L));
        }
        // The safe ones were sent.
        assertThat(site.count("GET http://site.test/about"), is(1L));
        assertThat(site.count("POST http://site.test/comments"), is(1L));
        Map<String, String> skipped =
                c.getEvidence().getSkippedActions().stream()
                        .collect(
                                Collectors.toMap(
                                        s -> s.method() + " " + s.url(),
                                        Evidence.SkippedAction::riskClass,
                                        (a, b) -> a));
        assertThat(skipped.get("GET http://site.test/logout"), is("END_SESSION"));
        assertThat(skipped.get("GET http://site.test/user/signOut"), is("END_SESSION"));
        assertThat(skipped.get("GET http://site.test/go"), is("END_SESSION"));
        assertThat(skipped.get("GET http://site.test/disconnect.php"), is("END_SESSION"));
        assertThat(skipped.get("GET http://site.test/items/5/delete"), is("DESTRUCTIVE"));
        assertThat(
                skipped.get("GET http://site.test/newsletter?action=unsubscribe"),
                is("DESTRUCTIVE"));
        assertThat(skipped.get("POST http://site.test/account"), is("DESTRUCTIVE"));
        assertThat(skipped.get("POST http://site.test/session"), is("DESTRUCTIVE"));
        assertThat(skipped.get("POST http://site.test/account/password"), is("CHANGE_CREDENTIALS"));
        assertThat(skipped.get("POST http://site.test/profile"), is("CHANGE_CREDENTIALS"));
        assertThat(c.getEvidence().getSkippedActions().get(0).foundOn(), is(HOST + "/"));
    }

    // ------------------------------------------------------------------ rule 7

    @Test
    void readActionsGoBeforeMutatingOnesAndTheSameSeedGivesTheSameSequence() {
        // Rule 7. The form is on the home page, found first; if mutating actions were not held
        // back until READ actions are done, the POST would come before /r1..r6.
        FixtureSite site = orderSite();
        Crawler c1 =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url(HOST + "/")),
                        7L,
                        Identity.guest());
        List<String> log = c1.getRequestLog();
        int firstPost = -1;
        int lastRead = -1;
        for (int i = 0; i < log.size(); i++) {
            if (log.get(i).contains(" POST ")) {
                firstPost = firstPost < 0 ? i : firstPost;
            } else if (log.get(i).matches(".* GET http://site.test/r\\d")) {
                lastRead = i;
            }
        }
        assertThat(firstPost, greaterThan(lastRead));
        assertThat(lastRead, greaterThan(0));
        // Same seed, same site: same dispatch sequence (two threads) ...
        FixtureSite s2 = orderSite();
        Crawler c2 =
                crawl(
                        s2,
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url(HOST + "/")),
                        7L,
                        Identity.guest());
        assertThat(c2.getRequestLog(), equalTo(log));
        // The site sees the same multiset of requests (arrival order inside a batch may vary).
        List<String> a1 = new ArrayList<>(site.arrivals());
        List<String> a2 = new ArrayList<>(s2.arrivals());
        a1.sort(null);
        a2.sort(null);
        assertThat(a2, equalTo(a1));
        // ... and with one thread the very same arrival order at the site.
        FixtureSite s3 = orderSite();
        FixtureSite s4 = orderSite();
        crawl(
                s3,
                HOST + "/",
                config().threadsPerHost(1),
                ScopePolicy.origin(url(HOST + "/")),
                7L,
                Identity.guest());
        crawl(
                s4,
                HOST + "/",
                config().threadsPerHost(1),
                ScopePolicy.origin(url(HOST + "/")),
                7L,
                Identity.guest());
        assertThat(s3.arrivals(), equalTo(s4.arrivals()));
        // Another seed: other tie-breaks, same requests.
        Crawler c5 =
                crawl(
                        orderSite(),
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url(HOST + "/")),
                        8L,
                        Identity.guest());
        assertThat(withoutProbes(c5.getRequestLog()), equalTo(withoutProbes(log)));
        assertThat(c5.getRequestLog(), not(equalTo(log)));
        assertThat(c1.getSeed(), is(7L));
    }

    private static Set<String> withoutProbes(List<String> log) {
        // The soft-404 probe name comes from the seed.
        return log.stream().filter(l -> !l.endsWith("-wz")).collect(Collectors.toSet());
    }

    private static FixtureSite orderSite() {
        return new FixtureSite()
                .route(
                        "site.test/",
                        r ->
                                page(
                                        "Home",
                                        "<form method=\"post\" action=\"/note\"><input name=\"text\"></form>"
                                                + links("/r1", "/r2", "/r3", "/r4", "/r5", "/r6")))
                .prefix("site.test/r", r -> page("R " + r.path, "<p>" + r.path + "</p>"))
                .route("site.test/note", r -> redirect(303, "/noted"))
                .route("site.test/noted", r -> page("Noted", "<p>ok</p>"));
    }

    // ------------------------------------------------------------------ rule 8

    @Test
    void postFormsAreRebuiltFromAFreshPageAndFilledToPassValidation() {
        // Rule 8. The token is single-use and every fetch of /contact issues a new one, so
        // replaying
        // the token seen at discovery is rejected; every field is validated by the server.
        Set<String> valid = new HashSet<>();
        AtomicInteger accepted = new AtomicInteger();
        AtomicInteger rejected = new AtomicInteger();
        AtomicInteger issued = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/contact")))
                        .route(
                                "site.test/contact",
                                r -> {
                                    if ("POST".equals(r.method)) {
                                        boolean ok =
                                                valid.remove(r.param("csrf"))
                                                        && r.param("email").contains("@")
                                                        && between(r.param("age"), 18, 99)
                                                        && r.param("zip").matches("[0-9]{4}")
                                                        && "au".equals(r.param("country"))
                                                        && "on".equals(r.param("terms"))
                                                        && r.param("comment").length() <= 20
                                                        && r.param("code")
                                                                .matches("[A-Z]{2}-\\d{3}")
                                                        && r.param("password") == null;
                                        (ok ? accepted : rejected).incrementAndGet();
                                        return ok
                                                ? redirect(303, "/thanks")
                                                : page("Contact", "<p class=\"error\">bad</p>");
                                    }
                                    String token = "t" + issued.incrementAndGet();
                                    valid.clear();
                                    valid.add(token);
                                    return page(
                                            "Contact",
                                            "<form method=\"post\" action=\"/contact\">"
                                                    + "<input type=\"hidden\" name=\"csrf\" value=\""
                                                    + token
                                                    + "\">"
                                                    + "<input type=\"email\" name=\"email\" required>"
                                                    + "<input type=\"number\" name=\"age\" min=\"18\" max=\"99\">"
                                                    + "<input name=\"zip\" pattern=\"[0-9]{4}\">"
                                                    + "<select name=\"country\"><option value=\"\">-- choose --</option>"
                                                    + "<option value=\"au\">Australia</option><option value=\"nz\">NZ</option></select>"
                                                    + "<input type=\"checkbox\" name=\"terms\" required>"
                                                    + "<textarea name=\"comment\" maxlength=\"20\"></textarea>"
                                                    + "<input name=\"code\" pattern=\"[A-Z]{2}-\\d{3}\">"
                                                    + "<button>Send</button></form>");
                                })
                        .route("site.test/thanks", r -> page("Thanks", "<p>thanks</p>"));
        crawl(site, HOST + "/", config());
        assertThat(accepted.get(), is(1));
        assertThat(rejected.get(), is(0));
        assertThat(site.count("GET http://site.test/thanks"), is(1L));
        assertThat(site.count("GET http://site.test/contact"), greaterThanOrEqualTo(2L));
    }

    private static boolean between(String v, int min, int max) {
        try {
            int n = Integer.parseInt(v);
            return n >= min && n <= max;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    @Test
    void aRejectedFormIsRetriedOnceWithOtherValues() {
        // Rule 8: one retry, not zero, not more.
        AtomicInteger posts = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/picky", "/never")))
                        .route(
                                "site.test/picky",
                                r -> {
                                    String form =
                                            "<form method=\"post\"><input name=\"name\"><button>Go</button></form>";
                                    if ("POST".equals(r.method) && posts.incrementAndGet() > 1) {
                                        return page("Done", "<p>ok</p>");
                                    }
                                    return page(
                                            "Picky",
                                            ("POST".equals(r.method)
                                                            ? "<p class=\"error\">try again</p>"
                                                            : "")
                                                    + form);
                                })
                        .route(
                                "site.test/never",
                                r ->
                                        "POST".equals(r.method)
                                                ? status(
                                                        422,
                                                        "<form method=\"post\"><input name=\"v\"></form>")
                                                : page(
                                                        "Never",
                                                        "<form method=\"post\"><input name=\"v\"></form>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(site.count("POST http://site.test/picky"), is(2L));
        assertThat(site.count("POST http://site.test/never"), is(2L));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .map(Evidence.Gap::reason)
                        .collect(Collectors.toList()),
                hasItem("form rejected twice"));
    }

    @Test
    void formsWithPasswordsAreNeverSubmitted() {
        // Rule 8. The guest has no credentials and the customer signs in through ZAP, so neither
        // the sign-in form nor the registration form (two password fields) is sent, and no
        // request carries a password value.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                SIGN_IN_FORM
                                                        + "<form method=\"post\" action=\"/register\"><input name=\"user\">"
                                                        + "<input type=\"password\" name=\"pw\"><input type=\"password\" name=\"pw2\">"
                                                        + "<button>Register</button></form>"
                                                        + "<form method=\"post\" action=\"/search\"><input name=\"q\"></form>"))
                        .route("site.test/login", r -> redirect(303, "/"))
                        .route("site.test/search", r -> page("Results", "<p>none</p>"));
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config(), Identity.guest(), customer);
        assertThat(site.count("POST http://site.test/login"), is(0L));
        assertThat(site.count("POST http://site.test/register"), is(0L));
        assertThat(site.count("POST http://site.test/search"), greaterThanOrEqualTo(1L));
        for (FixtureSite.Request r : site.requests()) {
            assertThat(r.body, not(containsString("pw")));
        }
        List<String> skipped =
                c.getEvidence().getSkippedActions().stream()
                        .map(s -> s.identity() + " " + s.riskClass() + " " + s.url())
                        .collect(Collectors.toList());
        assertThat(skipped, hasItem("guest SIGN_IN http://site.test/login"));
        assertThat(skipped, hasItem("guest CHANGE_CREDENTIALS http://site.test/register"));
    }

    // ------------------------------------------------------------------ rule 9

    private static FixtureSite memberSite(List<String> pages) {
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", links("/login"))
                                : page(
                                        "Home",
                                        "<p>Signed in as "
                                                + r.user
                                                + "</p>"
                                                + links(
                                                        pages.stream()
                                                                .map(p -> "/c/" + p)
                                                                .toArray(String[]::new))));
        site.route("site.test/login", r -> page("Sign in", SIGN_IN_FORM));
        site.prefix(
                "site.test/c/",
                r ->
                        r.guest()
                                ? redirect(302, "/login")
                                : page( // Text not made of the path's words, or it reads as a
                                        // soft-404.
                                        "Member",
                                        "<p>" + new StringBuilder(r.path).reverse() + "</p>"));
        return site;
    }

    @Test
    void aSessionThatExpiresMidCrawlIsRecoveredAndSignInPagesAreNotContent() {
        // Rule 9. The customer's session dies after 4 requests. Without the check every later page
        // would be recorded as the redirect to /login (or skipped) instead of the member page.
        List<String> pages =
                List.of("alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf");
        FixtureSite site = memberSite(pages);
        site.expireSessionsAfter("customer", 4);
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config(), Identity.guest(), customer);
        for (String p : pages) {
            assertThat(p, verifiedUrls(c, "customer"), hasItem(HOST + "/c/" + p));
        }
        assertThat(counters.get("signin.lost"), greaterThanOrEqualTo(1));
        assertThat(counters.get("signin.recovered"), is(counters.get("signin.lost")));
        assertThat(customer.reauths.get(), greaterThanOrEqualTo(1));
        for (Evidence.Node n : verified(c, "customer")) {
            assertThat(n.url(), n.status(), lessThanOrEqualTo(299));
            assertThat(n.url(), not(HOST + "/login"));
        }
    }

    @Test
    void aSessionThatKeepsEndingIsNotSignedIntoAgainAndAgain() {
        // The customer's session ends every 3 requests. Each sign-in is a request the site sees
        // (a locked account, an alarm): after a few, the identity stops with a gap.
        List<String> pages = new ArrayList<>();
        for (int i = 0; i < 60; i++) {
            pages.add("page" + (char) ('a' + i / 26) + (char) ('a' + i % 26));
        }
        FixtureSite site = memberSite(pages);
        site.expireSessionsAfter("customer", 3);
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config(), customer);
        // 20 free, one more per 50 requests fetched: about 21 here (it was 118).
        assertThat(customer.reauths.get(), lessThanOrEqualTo(24));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(
                                g ->
                                        g.kind().equals("error")
                                                && g.reason().contains("session was lost")
                                                && g.reason().contains("identity stopped")),
                is(true));
        // Each sign-in counts against the request budget (the fixture's sign-in is no request).
        assertThat(
                c.getRequestCount(),
                greaterThanOrEqualTo(site.requests().size() + customer.reauths.get()));
    }

    @Test
    void aSessionThatEndsNowAndThenIsSignedIntoAgainEachTime() {
        // Every 25 requests: a long crawl may sign in again as often as that.
        List<String> pages = new ArrayList<>();
        for (int i = 0; i < 60; i++) {
            pages.add("page" + (char) ('a' + i / 26) + (char) ('a' + i % 26));
        }
        FixtureSite site = memberSite(pages);
        site.expireSessionsAfter("customer", 25);
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config(), customer);
        for (String p : pages) {
            assertThat(p, verifiedUrls(c, "customer"), hasItem(HOST + "/c/" + p));
        }
        assertThat(customer.reauths.get(), greaterThanOrEqualTo(2));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .noneMatch(g -> g.reason().contains("session was lost")),
                is(true));
    }

    @Test
    void anActionThatEndsTheSessionTwiceIsMarkedEndSession() {
        // Rule 9. /bye has an innocent name but ends the session. It is sent, the loss is seen,
        // the identity signs in again and retries once; the second loss marks it END_SESSION and it
        // is never sent again. The other pages are still crawled signed in.
        FixtureSite site = memberSite(List.of("alpha", "bravo"));
        site.route(
                "site.test/c/bye",
                r -> {
                    if (!r.guest()) {
                        site.endSessionsOf(r.user);
                    }
                    return redirect(302, "/");
                });
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", links("/login"))
                                : page(
                                        "Home",
                                        "<p>Signed in as "
                                                + r.user
                                                + "</p>"
                                                + links("/c/bye", "/c/alpha", "/c/bravo")));
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1), Identity.guest(), customer);
        assertThat(site.count("GET http://site.test/c/bye"), is(2L));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .map(
                                s ->
                                        s.identity()
                                                + " "
                                                + s.riskClass()
                                                + " "
                                                + s.url()
                                                + " "
                                                + s.reason())
                        .collect(Collectors.toList()),
                hasItem("customer END_SESSION http://site.test/c/bye ended the session twice"));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/c/alpha"));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/c/bravo"));
        assertThat(counters.get("signin.lost"), is(2));
    }

    @Test
    void theSessionIsCheckedAfterEveryMutatingAction() {
        // Rule 9. Saving the preferences silently ends the session (303 to a public page). Only the
        // check after the mutating action can tell. The save may have been made: it is not sent
        // again (it could be made twice) and is marked END_SESSION.
        FixtureSite site = memberSite(List.of("alpha"));
        site.route(
                "site.test/c/prefs",
                r -> {
                    if ("POST".equals(r.method)) {
                        site.endSessionsOf(r.user);
                        return redirect(303, "/c/alpha");
                    }
                    return page(
                            "Prefs",
                            "<form method=\"post\"><input name=\"colour\"><button>Save</button></form>");
                });
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", links("/login"))
                                : page(
                                        "Home",
                                        "<p>Signed in as "
                                                + r.user
                                                + "</p>"
                                                + links("/c/alpha", "/c/prefs")));
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config(), Identity.guest(), customer);
        assertThat(site.count("POST http://site.test/c/prefs"), is(1L));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .map(s -> s.riskClass() + " " + s.method() + " " + s.url())
                        .collect(Collectors.toList()),
                hasItem("END_SESSION POST http://site.test/c/prefs"));
    }

    @Test
    void zapVerificationIsUsedWhenConfiguredAndAFailedSignInStopsTheIdentity() {
        // Rule 9. With indicators the identity's own verdict decides (no anchor probe is needed);
        // when signing in again does not help, the identity stops instead of crawling as a guest.
        FixtureSite site = memberSite(List.of("alpha", "bravo", "charlie", "delta"));
        site.expireSessionsAfter("customer", 2);
        TestIdentity customer = new TestIdentity("customer", site);
        customer.indicators = true;
        customer.failReauth = true;
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1), Identity.guest(), customer);
        assertThat(
                c.getEvidence().getGaps().stream()
                        .filter(g -> g.identity().equals("customer"))
                        .map(Evidence.Gap::reason)
                        .collect(Collectors.toList()),
                hasItem("re-authentication failed: identity stopped"));
        assertThat(counters.get("signin.recovered"), is(0));
        for (Evidence.Node n : verified(c, "customer")) {
            assertThat(n.url(), n.status(), lessThanOrEqualTo(299));
        }
    }

    // ------------------------------------------------------------------ rule 11

    @Test
    void softNotFoundPagesAreNotStatesButTextPagesInTheSameLayoutAre() {
        // Rule 11. Unknown paths answer 200 with the site layout. /dead-link is such a page; /about
        // is a real page with the same structure but its own text. Without the baseline /dead-link
        // would be a verified state; with a structure-only comparison /about would be lost.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", links("/about", "/dead-link", "/docs/guide")))
                        .route(
                                "site.test/about",
                                r ->
                                        page(
                                                "About us",
                                                "<p>We are a small shop in Cairns selling hats.</p>"))
                        .route(
                                "site.test/docs/guide",
                                r -> page("Guide", "<p>How to order: pick a hat and pay.</p>"))
                        .notFound(
                                r ->
                                        page(
                                                "Sorry",
                                                "<p>The page " + r.path + " was not found.</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(verifiedUrls(c, "guest"), hasItem(HOST + "/about"));
        assertThat(verifiedUrls(c, "guest"), hasItem(HOST + "/docs/guide"));
        assertThat(verifiedUrls(c, "guest"), not(hasItem(HOST + "/dead-link")));
        assertThat(
                nodes(c, "guest").stream()
                        .filter(n -> n.url().equals(HOST + "/dead-link"))
                        .map(Evidence.Node::reason)
                        .collect(Collectors.toList()),
                contains("soft-404"));
        // One probe per directory, cached, once a second page under it is checked: "/" only
        // (/docs/ has one page).
        assertThat(site.arrivals().stream().filter(a -> a.endsWith("-wz")).count(), is(1L));
    }

    /** A home page that links 60 instances of /gone/N before one real page. */
    private static FixtureSite deadInstances(
            Function<FixtureSite.Request, FixtureSite.Response> dead) {
        String[] hrefs = new String[61];
        for (int i = 0; i < 60; i++) {
            hrefs[i] = "/gone/" + (i + 1);
        }
        hrefs[60] = "/real/a";
        return new FixtureSite()
                .route("site.test/", r -> page("Home", links(hrefs)))
                .prefix("site.test/gone/", dead)
                .route("site.test/real/a", r -> page("Real", "<p>a real page</p>"))
                .route("site.test/signin", r -> page("Sign in", "<p>sign in</p>"));
    }

    private static long beforeRealPage(FixtureSite site) {
        List<String> arrived = site.arrivals();
        int real = arrived.indexOf("GET http://site.test/real/a");
        assertThat(real, greaterThanOrEqualTo(0));
        return arrived.subList(0, real).stream()
                .filter(a -> a.startsWith("GET http://site.test/gone/") && !a.endsWith("-wz"))
                .count();
    }

    private static long gone(FixtureSite site) {
        return site.arrivals().stream()
                .filter(a -> a.startsWith("GET http://site.test/gone/") && !a.endsWith("-wz"))
                .count();
    }

    @Test
    void instancesThatAnswerNotFoundAreSampledOutLikeAnyOther() {
        FixtureSite site = deadInstances(r -> FixtureSite.status(404, "<html>no</html>"));
        crawl(site, HOST + "/", config().threadsPerHost(2).maxRequests(20));
        // The real page comes after a few instances, not after all 60; budget left over then
        // goes to the instances sampling left out.
        assertThat(beforeRealPage(site), lessThanOrEqualTo(6L));
    }

    @Test
    void instancesThatAreDeniedAreSampledOutLikeAnyOther() {
        FixtureSite site = deadInstances(r -> FixtureSite.status(403, "<html>denied</html>"));
        crawl(site, HOST + "/", config().threadsPerHost(2).maxRequests(20));
        // The real page comes after a few instances, not after all 60; budget left over then
        // goes to the instances sampling left out.
        assertThat(beforeRealPage(site), lessThanOrEqualTo(6L));
    }

    @Test
    void instancesThatRedirectToOnePageAreSampledOutLikeAnyOther() {
        FixtureSite site =
                deadInstances(
                        r -> FixtureSite.redirect(302, "http://site.test/signin?next=" + r.path));
        crawl(site, HOST + "/", config().threadsPerHost(2).maxRequests(20));
        // The real page comes after a few instances, not after all 60; budget left over then
        // goes to the instances sampling left out.
        assertThat(beforeRealPage(site), lessThanOrEqualTo(6L));
    }

    @Test
    void liveInstancesAfterDeadOnesAreStillCrawled() {
        // The first two instances the crawl asks for are gone; every later one is a page with a
        // link of its own. Two dead answers must not stop the template.
        AtomicInteger asked = new AtomicInteger();
        FixtureSite site =
                deadInstances(
                        r -> {
                            if (r.path.endsWith("-wz")) {
                                return FixtureSite.status(404, "<html>no</html>");
                            }
                            String n = r.path.substring("/gone/".length());
                            return asked.incrementAndGet() <= 2
                                    ? FixtureSite.status(404, "<html>no</html>")
                                    : page("Item " + n, links("/detail/" + n));
                        });
        site.prefix("site.test/detail/", r -> page("Detail", "<p>detail</p>"));
        crawl(site, HOST + "/", config().threadsPerHost(1).maxRequests(40));
        assertThat(gone(site), greaterThanOrEqualTo(3L));
        assertThat(
                site.arrivals().stream()
                        .anyMatch(a -> a.startsWith("GET http://site.test/detail/")),
                is(true));
        assertThat(site.arrivals(), hasItem("GET http://site.test/real/a"));
    }

    static byte[] gzip(String text) {
        try {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            try (java.util.zip.GZIPOutputStream gz = new java.util.zip.GZIPOutputStream(out)) {
                gz.write(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            return out.toByteArray();
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static String urlset(String... locs) {
        StringBuilder sb = new StringBuilder("<?xml version=\"1.0\"?><urlset>");
        for (String loc : locs) {
            sb.append("<url><loc>").append(loc).append("</loc></url>");
        }
        return sb.append("</urlset>").toString();
    }

    @Test
    void aGzippedSitemapNamedInRobotsIsRead() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", links("/about", "/files/old.tar.gz")))
                        .route("site.test/about", r -> page("About", "<p>about us</p>"))
                        .route(
                                "site.test/robots.txt",
                                r ->
                                        typed(
                                                "text/plain",
                                                "User-agent: *\nSitemap: http://site.test/sitemap.xml.gz\n"))
                        .route(
                                "site.test/sitemap.xml.gz",
                                r ->
                                        FixtureSite.binary(
                                                "application/x-gzip",
                                                gzip(urlset("http://site.test/from-gz"))))
                        .route(
                                "site.test/from-gz",
                                r -> page("Gz", "<p>Only in the gzipped map.</p>"))
                        .route("site.test/files/old.tar.gz", r -> page("Archive", "<p>x</p>"));
        crawl(site, HOST + "/", config().probeWellKnown(true));
        assertThat(site.arrivals(), hasItem("GET http://site.test/sitemap.xml.gz"));
        assertThat(site.arrivals(), hasItem("GET http://site.test/from-gz"));
        // A .gz linked from a page is still a file, not a sitemap.
        assertThat(site.count("GET http://site.test/files/old.tar.gz"), is(0L));
    }

    @Test
    void aGzippedSitemapAnIndexNamesIsRead() {
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/about")))
                        .route("site.test/about", r -> page("About", "<p>about us</p>"))
                        .route(
                                "site.test/robots.txt",
                                r ->
                                        typed(
                                                "text/plain",
                                                "User-agent: *\nSitemap: http://site.test/sitemap_index.xml\n"))
                        .route(
                                "site.test/sitemap_index.xml",
                                r ->
                                        typed(
                                                "application/xml",
                                                "<?xml version=\"1.0\"?><sitemapindex><sitemap>"
                                                        + "<loc>http://site.test/posts-1.xml.gz</loc>"
                                                        + "</sitemap><sitemap>"
                                                        + "<loc>http://site.test/files/backup.tar.gz</loc>"
                                                        + "</sitemap></sitemapindex>"))
                        .route(
                                "site.test/posts-1.xml.gz",
                                r ->
                                        FixtureSite.binary(
                                                "application/octet-stream",
                                                gzip(urlset("http://site.test/post/hello-world"))))
                        .route(
                                "site.test/post/hello-world",
                                r -> page("Hello", "<p>The first post of the blog.</p>"));
        crawl(site, HOST + "/", config().probeWellKnown(true));
        assertThat(site.arrivals(), hasItem("GET http://site.test/posts-1.xml.gz"));
        assertThat(site.arrivals(), hasItem("GET http://site.test/post/hello-world"));
        assertThat(site.count("GET http://site.test/files/backup.tar.gz"), is(0L));
    }

    @Test
    void aGzippedSitemapIsInflatedOnlyUpToALimit() {
        // 12 MiB of blanks after one entry squeeze into a few kilobytes: never all inflated.
        StringBuilder big =
                new StringBuilder(urlset("http://site.test/first").replace("</urlset>", ""));
        big.append(" ".repeat(12 * 1024 * 1024));
        big.append("<url><loc>http://site.test/after-the-limit</loc></url></urlset>");
        byte[] bomb = gzip(big.toString());
        assertThat(bomb.length, lessThan(100_000));
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/about")))
                        .route("site.test/about", r -> page("About", "<p>about us</p>"))
                        .route(
                                "site.test/robots.txt",
                                r ->
                                        typed(
                                                "text/plain",
                                                "User-agent: *\nSitemap: http://site.test/sitemap.xml.gz\n"))
                        .route(
                                "site.test/sitemap.xml.gz",
                                r -> FixtureSite.binary("application/x-gzip", bomb))
                        .route("site.test/first", r -> page("First", "<p>The first entry.</p>"))
                        .route(
                                "site.test/after-the-limit",
                                r -> page("After", "<p>Past the limit.</p>"));
        Crawler c = crawl(site, HOST + "/", config().probeWellKnown(true));
        assertThat(site.arrivals(), hasItem("GET http://site.test/first"));
        assertThat(site.count("GET http://site.test/after-the-limit"), is(0L));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(
                                g ->
                                        g.kind().equals("cap")
                                                && g.reason().contains("gzipped sitemap")),
                is(true));
    }

    @Test
    void aBrokenGzippedSitemapIsAGap() {
        byte[] whole = gzip(urlset("http://site.test/first", "http://site.test/second"));
        byte[] cut = java.util.Arrays.copyOf(whole, whole.length - 12);
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/about")))
                        .route("site.test/about", r -> page("About", "<p>about us</p>"))
                        .route(
                                "site.test/robots.txt",
                                r ->
                                        typed(
                                                "text/plain",
                                                "User-agent: *\nSitemap: http://site.test/sitemap.xml.gz\n"))
                        .route(
                                "site.test/sitemap.xml.gz",
                                r -> FixtureSite.binary("application/x-gzip", cut))
                        .route("site.test/first", r -> page("First", "<p>The first entry.</p>"))
                        .route("site.test/second", r -> page("Second", "<p>The second entry.</p>"));
        Crawler c = crawl(site, HOST + "/", config().probeWellKnown(true));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(g -> g.reason().contains("gzipped sitemap")),
                is(true));
    }

    // ------------------------------------------------------------------ rule 12

    @Test
    void scopeIsCheckedAtEveryHopAndOutOfScopeUrlsAreCountedNotRequested() {
        // Rule 12. Every link below leaves the scope in a different way; any of them requested
        // would show up as an arrival outside site.test/app/.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/app/",
                                r ->
                                        page(
                                                "App",
                                                links(
                                                        "/app/a",
                                                        "HTTP://SITE.TEST:80/app/a",
                                                        "/other",
                                                        "http://evil.test/x",
                                                        "http://site.test.evil.test/app/",
                                                        "http://evilsite.test/app/",
                                                        "http://evil@site.test/app/b",
                                                        "http://site.test@evil.test/app/c",
                                                        "https://site.test/app/d",
                                                        "http://site.test:8080/app/e",
                                                        "/app/go",
                                                        "/app/secret/1")))
                        .route("site.test/app/a", r -> page("A", "<p>a</p>"))
                        .route("site.test/app/go", r -> redirect(302, "http://evil.test/landing"))
                        .prefix("site.test/app/secret", r -> page("S", "<p>s</p>"))
                        .prefix("evil.test/", r -> page("Evil", "<p>e</p>"));
        ScopePolicy scope =
                ScopePolicy.excluding(
                        ScopePolicy.origin(url(HOST + "/app/")), List.of(".*/app/secret.*"));
        Crawler c = crawl(site, HOST + "/app/", config(), scope, 1L, Identity.guest());
        assertThat(site.arrivals(), everyItem(startsWith("GET http://site.test/app/")));
        assertThat(site.count("GET http://site.test/app/a"), is(1L));
        assertThat(site.count("GET http://site.test/app/go"), is(1L));
        assertThat(site.count("GET http://site.test/app/secret"), is(0L));
        assertThat(site.count("GET http://site.test/app/b"), is(0L));
        List<String> scopeGaps =
                c.getEvidence().getGaps().stream()
                        .filter(g -> g.kind().equals("scope"))
                        .map(g -> g.target() + " " + g.reason())
                        .collect(Collectors.toList());
        assertThat(scopeGaps, hasItem("http://evil.test origin"));
        assertThat(scopeGaps, hasItem("http://site.test path"));
        assertThat(scopeGaps, hasItem("https://site.test origin"));
        assertThat(scopeGaps, hasItem("http://site.test:8080 origin"));
        assertThat(scopeGaps, hasItem("http://site.test excluded"));
        assertThat(scopeGaps.stream().filter(g -> g.endsWith("userinfo")).count(), is(2L));
    }

    // ------------------------------------------------------------------ rule 13

    @Test
    void retryAfterIsHonouredAndTooLongWaitsStopTheHost() {
        // Rule 13. The first /busy answers 429 with Retry-After: 5; nothing may be sent to the host
        // for 5 s (fake clock), then /busy is fetched.
        clock = new FakeClock();
        FakeClock time = clock;
        List<Long> busyTimes = new ArrayList<>();
        AtomicInteger busy = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/busy")))
                        .route(
                                "site.test/busy",
                                r -> {
                                    busyTimes.add(time.millis());
                                    if (busy.incrementAndGet() == 1) {
                                        FixtureSite.Response t = status(429, "slow down");
                                        t.headers.put("Retry-After", "5");
                                        return t;
                                    }
                                    return page("Busy", "<p>ok</p>");
                                });
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(busyTimes, hasSize(2));
        assertThat(busyTimes.get(1) - busyTimes.get(0), greaterThanOrEqualTo(5000L));
        assertThat(verifiedUrls(c, "guest"), hasItem(HOST + "/busy"));

        FixtureSite stopped =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/a")))
                        .route(
                                "site.test/a",
                                r -> {
                                    FixtureSite.Response t = status(503, "down");
                                    t.headers.put("Retry-After", "600");
                                    return t;
                                })
                        .prefix("site.test/", r -> page("P", "<p>p</p>"));
        Crawler s = crawl(stopped, HOST + "/", config().threadsPerHost(1));
        // Home (a directory index: no soft-404 probe), /a; nothing after the host stopped.
        assertThat(stopped.arrivals(), hasSize(2));
        assertThat(
                s.getEvidence().getGaps().stream()
                        .map(g -> g.kind() + " " + g.reason())
                        .collect(Collectors.toList()),
                hasItem("unreachable asked to wait 600 s, over the 60 s cap: host stopped"));
    }

    @Test
    void repeatedTimeoutsBackOffAndStopTheHost() {
        // Rule 13. Every page times out: back-off between tries, and the host stops after 5 in a
        // row instead of trying every lead.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links(
                                                        "/t/a", "/t/b", "/t/c", "/t/d", "/t/e",
                                                        "/t/f", "/t/g")))
                        .prefix("site.test/t/", r -> FixtureSite.timeout());
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1));
        // Home (no soft-404 probe for a directory index), then five timeouts.
        assertThat(site.arrivals(), hasSize(6));
        assertThat(
                clock.sleeps.stream().mapToLong(Long::longValue).sum(),
                greaterThanOrEqualTo(15_000L));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .map(g -> g.kind() + " " + g.reason())
                        .collect(Collectors.toList()),
                hasItem("unreachable 5 timeouts in a row: host stopped"));
        assertThat(
                nodes(c, "guest").stream().filter(n -> "unreachable".equals(n.reason())).count(),
                greaterThanOrEqualTo(5L));
    }

    @Test
    void noMoreThanThreadsPerHostRequestsAreInFlight() {
        // Rule 13: per-host concurrency limit.
        FixtureSite site = new FixtureSite().delay(20);
        StringBuilder many = new StringBuilder();
        for (char ch = 'a'; ch <= 'p'; ch++) {
            many.append("<a href=\"/").append(ch).append("x\">x</a>");
        }
        site.route("site.test/", r -> page("Home", many.toString()))
                .prefix("site.test/", r -> page("P", "<p>" + r.path + "</p>"));
        crawl(site, HOST + "/", config().threadsPerHost(2));
        assertThat(site.maxInFlight(), lessThanOrEqualTo(2));
        assertThat(site.arrivals().size(), greaterThan(16));
    }

    // ------------------------------------------------------------------ rule 14 and discovery

    private static FixtureSite discoverySite() {
        return new FixtureSite()
                .route(
                        "site.test/",
                        r ->
                                html(
                                        layout(
                                                "Home",
                                                links("/old")
                                                        + "<!-- old admin at /legacy/panel -->"
                                                        + "<script src=\"/static/app.js\"></script>"
                                                        + "<a href=\"#/settings\">Settings</a>")))
                .route(
                        "site.test/robots.txt",
                        r ->
                                typed(
                                        "text/plain",
                                        "User-agent: *\nDisallow: /hidden/\nSitemap: http://site.test/sitemap.xml\n"))
                .route(
                        "site.test/sitemap.xml",
                        r ->
                                typed(
                                        "application/xml",
                                        "<?xml version=\"1.0\"?><urlset><url><loc>http://site.test/from-sitemap</loc></url></urlset>"))
                .route(
                        "site.test/static/app.js",
                        r ->
                                typed(
                                        "application/javascript",
                                        "fetch('/api/items').then(r => r.json());\n"
                                                + "axios.post('/api/save', {});\n"
                                                + "fetch(`/api/user/${id}`);\n"
                                                + "const gql = '/graphql';\n"
                                                + "//# sourceMappingURL=app.js.map\n"))
                .route(
                        "site.test/api/items",
                        r -> typed("application/json", "{\"items\":[{\"id\":1,\"name\":\"a\"}]}"))
                .route(
                        "site.test/openapi.json",
                        r ->
                                typed(
                                        "application/json",
                                        "{\"openapi\":\"3.0.0\",\"servers\":[{\"url\":\"http://site.test/api\"}],"
                                                + "\"paths\":{\"/users/{id}\":{\"get\":{\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"example\":7}]}},"
                                                + "\"/users\":{\"post\":{}}}}"))
                .route("site.test/api/users/7", r -> typed("application/json", "{\"id\":7}"))
                .route("site.test/old", r -> redirect(301, "/new"))
                .route("site.test/new", r -> page("New", "<p>The new location of the shop.</p>"))
                .route("site.test/hidden/", r -> page("Hidden", "<p>Staff only notes.</p>"))
                .route("site.test/from-sitemap", r -> page("Sitemap", "<p>Seasonal catalogue.</p>"))
                .route("site.test/legacy/panel", r -> page("Panel", "<p>Legacy control panel.</p>"))
                .route(
                        "site.test/static/app.js.map",
                        r -> typed("application/json", "{\"version\":3,\"sources\":[\"app.ts\"]}"));
    }

    @Test
    void theAddressAGetFormBuildsIsCheckedAgainstTheScope() {
        // An exclusion that names the query: the form's action alone is in scope.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<form action=\"/search\"><input name=\"q\">"
                                                        + "<button>Search</button></form>"
                                                        + "<form action=\"/find\"><input name=\"q\">"
                                                        + "<button>Find</button></form>"))
                        .prefix("site.test/search", r -> page("Search", "<p>results</p>"))
                        .prefix("site.test/find", r -> page("Find", "<p>results</p>"));
        ScopePolicy scope =
                ScopePolicy.excluding(
                        ScopePolicy.origin(url(HOST + "/")), List.of(".*/search\\?.*"));
        Crawler c = crawl(site, HOST + "/", config(), scope, 1L, Identity.guest());
        assertThat(site.arrivals().stream().filter(a -> a.contains("/search")).count(), is(0L));
        // Control: the form the exclusion does not name is sent.
        assertThat(site.arrivals().stream().filter(a -> a.contains("/find?q=")).count(), is(1L));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .filter(g -> g.kind().equals("scope"))
                        .map(g -> g.target() + " " + g.reason())
                        .collect(Collectors.toList()),
                hasItem("http://site.test excluded"));
    }

    @Test
    void addressesAScriptHoldsAreJudgedWithoutAPageAroundThem() {
        // A script's calls: the method it names, and an address whose last segment is an action.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", "<script src=\"/static/app.js\"></script>"))
                        .route(
                                "site.test/static/app.js",
                                r ->
                                        typed(
                                                "application/javascript",
                                                "fetch('/api/cart_clear.php', {method: 'POST'});\n"
                                                        + "$.ajax({url: '/api/items/purge-all', type: 'DELETE'});\n"
                                                        + "var a = '/items/7/archive';\n"
                                                        + "fetch('/api/list');\n"))
                        .route("site.test/api/list", r -> typed("application/json", "{\"n\":1}"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/api/list"), is(1L));
        for (String never :
                List.of("/api/cart_clear.php", "/api/items/purge-all", "/items/7/archive")) {
            assertThat(never, site.count("GET http://site.test" + never), is(0L));
            assertThat(never, site.count("POST http://site.test" + never), is(0L));
            assertThat(never, site.count("DELETE http://site.test" + never), is(0L));
        }
        Map<String, String> skipped =
                c.getEvidence().getSkippedActions().stream()
                        .collect(
                                Collectors.toMap(
                                        s -> s.method() + " " + s.url(),
                                        Evidence.SkippedAction::riskClass,
                                        (a, b) -> a));
        assertThat(skipped.get("GET http://site.test/items/7/archive"), is("DESTRUCTIVE"));
    }

    @Test
    void everySourceIsRecordedWithAReplayablePathAndHistoryIds() {
        // Rule 14 and the version 1 discovery sources.
        FixtureSite site = discoverySite();
        Crawler c = crawl(site, HOST + "/", config().probeWellKnown(true));
        Map<String, Evidence.Node> byUrl =
                verified(c, "guest").stream()
                        .collect(Collectors.toMap(Evidence.Node::url, n -> n, (a, b) -> a));
        assertThat(byUrl.get(HOST + "/hidden/").source(), is("robots"));
        assertThat(byUrl.get(HOST + "/from-sitemap").source(), is("sitemap"));
        assertThat(byUrl.get(HOST + "/api/items").source(), is("js"));
        assertThat(byUrl.get(HOST + "/api/users/7").source(), is("openapi"));
        assertThat(byUrl.get(HOST + "/legacy/panel").source(), is("http-link"));
        assertThat(byUrl.get(HOST + "/new").source(), is("redirect"));
        assertThat(byUrl.get(HOST + "/static/app.js.map").source(), is("js"));
        // Replay: /api/items <- /static/app.js <- / (start).
        Map<Long, Evidence.Node> byId =
                c.getEvidence().getNodes().stream()
                        .collect(Collectors.toMap(Evidence.Node::id, n -> n));
        List<String> path = new ArrayList<>();
        for (Evidence.Node n = byUrl.get(HOST + "/api/items");
                n != null;
                n = byId.get(n.parentId())) {
            path.add(0, n.url());
        }
        assertThat(path, contains(HOST + "/", HOST + "/static/app.js", HOST + "/api/items"));
        for (Evidence.Node n : verified(c, "guest")) {
            assertThat(n.url(), n.historyId(), greaterThan(0));
        }
        // Listed, never requested; with changes allowed the definition's write is sent as a
        // posted form is (the script's is not).
        assertThat(site.count("POST "), is(1L));
        assertThat(site.count("POST http://site.test/api/users"), is(1L));
        assertThat(site.count("GET http://site.test/graphql"), is(0L));
        assertThat(site.count("GET http://site.test/app.js.map"), is(0L));
        // The source map is fetched (in scope) and recorded as found by the js source.
        assertThat(site.count("GET http://site.test/static/app.js.map"), is(1L));
        // An address the script completes is asked for with its value filled in, once, and never
        // as it is written.
        assertThat(site.count("GET http://site.test/api/user/1"), is(1L));
        assertThat(site.count("GET http://site.test/api/user/"), is(1L));
        List<String> notes =
                nodes(c, "guest").stream()
                        .filter(n -> !n.verified())
                        .map(n -> n.method() + " " + n.url() + " " + n.reason())
                        .collect(Collectors.toList());
        assertThat(notes, hasItem("POST http://site.test/api/save api call not made (POST)"));
        assertThat(
                notes,
                not(hasItem("POST http://site.test/api/users api operation not called (POST)")));
        assertThat(
                notes,
                hasItem("POST http://site.test/graphql graphql endpoint (not introspected)"));
        assertThat(
                notes,
                hasItem(
                        "GET http://site.test/#/settings client-side route: needs the browser source"));
    }

    @Test
    void graphqlIsIntrospectedOnlyWhenTheOptionIsOn() {
        FixtureSite site =
                discoverySite()
                        .route(
                                "site.test/graphql",
                                r ->
                                        typed(
                                                "application/json",
                                                "{\"data\":{\"__schema\":{\"queryType\":{\"fields\":[{\"name\":\"users\"}]},\"mutationType\":null}}}"));
        Crawler c = crawl(site, HOST + "/", config().graphqlIntrospection(true));
        assertThat(site.count("POST http://site.test/graphql"), is(1L));
        assertThat(
                nodes(c, "guest").stream().map(Evidence.Node::reason).collect(Collectors.toList()),
                hasItem("graphql query field: users"));
    }

    @Test
    void openApiServersOutsideTheScopeAreNotRequested() {
        // Rule 12 applied to API leads: the spec points at production.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/spec.json")))
                        .route(
                                "site.test/spec.json",
                                r ->
                                        typed(
                                                "application/json",
                                                "{\"openapi\":\"3.0.0\",\"servers\":[{\"url\":\"https://prod.example\"}],"
                                                        + "\"paths\":{\"/ping\":{\"get\":{}}}}"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(site.arrivals(), everyItem(startsWith("GET http://site.test/")));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .map(g -> g.kind() + " " + g.target())
                        .collect(Collectors.toList()),
                hasItem("scope https://prod.example"));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .map(Evidence.Gap::reason)
                        .collect(Collectors.toList()),
                hasItem("openapi server on another origin"));
    }

    @Test
    void redirectLoopsEnd() {
        // P17: /a -> /b -> /a. Dedup ends it after one request each.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/a")))
                        .route("site.test/a", r -> redirect(302, "/b"))
                        .route("site.test/b", r -> redirect(302, "/a"))
                        .route(
                                "site.test/c",
                                r ->
                                        redirect(
                                                302,
                                                "/c?n="
                                                        + (r.param("n") == null
                                                                ? 1
                                                                : Integer.parseInt(r.param("n"))
                                                                        + 1)));
        crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/a"), is(1L));
        assertThat(site.count("GET http://site.test/b"), is(1L));
        FixtureSite counting =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/c")))
                        .route(
                                "site.test/c",
                                r ->
                                        redirect(
                                                302,
                                                "/c?n="
                                                        + (r.param("n") == null
                                                                ? 1
                                                                : Integer.parseInt(r.param("n"))
                                                                        + 1)));
        Crawler c = crawl(counting, HOST + "/", config().maxRequests(100));
        assertThat(counting.count("GET http://site.test/c"), lessThanOrEqualTo(11L));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
    }

    @Test
    void perVisitTokensAndSessionIdsInUrlsDoNotMakeNewPages() {
        // P3/P4: every visit hands out new nonce and sid values; each page is fetched once.
        AtomicInteger n = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .prefix(
                                "site.test/",
                                r -> {
                                    int v = n.incrementAndGet();
                                    return page(
                                            "P",
                                            links(
                                                    "/one?nonce=" + v + "abc",
                                                    "/two;jsessionid=X" + v + "?sid=" + v,
                                                    "/three?_=" + v));
                                });
        crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/one"), is(1L));
        assertThat(site.count("GET http://site.test/two"), is(1L));
        assertThat(site.count("GET http://site.test/three"), is(1L));
    }

    @Test
    void numberedPagesOfASessionLikeNameAreCrawledOnceAPageListsThem() {
        // U2: sid names a talk; the schedule links four of them, which a session ID would not.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/schedule")))
                        .route(
                                "site.test/schedule",
                                r ->
                                        page(
                                                "Schedule",
                                                links(
                                                        "/talk?sid=1",
                                                        "/talk?sid=2",
                                                        "/talk?sid=3",
                                                        "/talk?sid=4")))
                        .route(
                                "site.test/talk",
                                r -> {
                                    int sid = Integer.parseInt(r.params.get("sid"));
                                    return page(
                                            "Talk " + sid,
                                            "<ul>" + "<li>slide</li>".repeat(sid * 3) + "</ul>");
                                });
        crawl(site, HOST + "/", config());
        for (int sid = 1; sid <= 4; sid++) {
            assertThat(site.count("GET http://site.test/talk?sid=" + sid), is(1L));
        }
    }

    @Test
    void noRequestIsLeftOutOfTheSink() {
        // Every request sent is handed to the sink (Sites tree and history).
        FixtureSite site = discoverySite();
        Crawler c = crawl(site, HOST + "/", config().probeWellKnown(true));
        assertThat(historyIds.get(), is(site.arrivals().size()));
        assertThat(c.getRequestCount(), is(site.arrivals().size()));
        assertThat(counters.get("requests"), is(site.arrivals().size()));
        assertThat(c.getStateCount(), greaterThan(0));
        assertThat(counters.get("states"), is(c.getStateCount()));
    }

    @Test
    void theStartUrlMustBeInScope() {
        FixtureSite site = new FixtureSite().prefix("site.test/", r -> page("P", "<p>p</p>"));
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url("http://other.test/")),
                        1L,
                        Identity.guest());
        assertThat(site.arrivals(), is(empty()));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
        assertThat(c.getEvidence().getGaps().get(0).kind(), containsString("scope"));
    }
}
