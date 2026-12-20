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
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.redirect;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.status;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.typed;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * The crawl itself (review of 19 December 2026): a change is sent at most once, a form as its
 * method says, and the access matrix asks for nothing an identity was refused.
 */
class AdaptiveSpiderCrawlerReviewUnitTest extends CrawlTestBase {

    private static final String SIGN_IN =
            "<form method=post action=/login><input name=user>"
                    + "<input type=password name=pass><button>Sign in</button></form>";

    private static List<String> gaps(Crawler c) {
        return c.getEvidence().getGaps().stream()
                .map(g -> g.identity() + " " + g.kind() + " " + g.target() + " " + g.reason())
                .collect(Collectors.toList());
    }

    private static List<String> skipped(Crawler c) {
        return c.getEvidence().getSkippedActions().stream()
                .map(s -> s.identity() + " " + s.riskClass() + " " + s.method() + " " + s.url())
                .collect(Collectors.toList());
    }

    private static String signedIn(FixtureSite.Request r) {
        return "<p>Signed in as " + r.user + " <a href=\"/account\">Your account</a></p>";
    }

    private static FixtureSite.Response welcome() {
        return page("Welcome", "<p>Welcome</p><a href=\"/login\">Sign in</a>");
    }

    @Test
    void aChangeIsNotSentAgainWhenTheFirstSignInAfterItFails() {
        // The site makes the change and ends the session with it. The first sign-in after it
        // fails: before, that put the change back in the queue, and it was sent a second time
        // once the second sign-in succeeded.
        AtomicInteger saved = new AtomicInteger();
        TestIdentity[] alice = new TestIdentity[1];
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r -> r.guest() ? welcome() : page("Home", signedIn(r) + links("/notes", "/about")));
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route("site.test/account", r -> r.guest() ? welcome() : page("Account", signedIn(r)));
        site.route("site.test/about", r -> page("About", "<p>About this site.</p>"));
        site.route(
                "site.test/notes",
                r ->
                        r.guest()
                                ? welcome()
                                : page(
                                        "Notes",
                                        signedIn(r)
                                                + "<form method=post action=/notes/save>"
                                                + "<input name=note><button>Save</button></form>"));
        site.route(
                "site.test/notes/save",
                r -> {
                    if (!"POST".equals(r.method)) {
                        return status(405, "<html>no</html>");
                    }
                    if (!r.guest()) {
                        saved.incrementAndGet();
                        site.endSession(alice[0].token);
                    }
                    return redirect(303, "/notes");
                });
        alice[0] =
                new TestIdentity("alice", site) {
                    @Override
                    public boolean reauthenticate() {
                        if (reauths.incrementAndGet() == 1) {
                            return false;
                        }
                        token = site.login(name);
                        return true;
                    }
                };
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url(HOST + "/")),
                        3L,
                        alice[0]);
        String seen = gaps(c) + " " + c.getRequestLog();
        assertThat(seen, saved.get(), is(1));
        assertThat(seen, site.count("POST http://site.test/notes/save"), is(1L));
        assertThat(seen, skipped(c), hasItem("alice END_SESSION POST http://site.test/notes/save"));
    }

    @Test
    void whatAnEndedSessionAnsweredIsRedoneWhenTheSecondSignInSucceeds() {
        // The session ends without a sign after the second member answer from the API; the JSON
        // answers that follow are the guest's. The first sign-in fails and the second succeeds:
        // before, the first failure wrote those answers off ("the identity could not sign in
        // again") though the identity went on signed in.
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
                                ? welcome()
                                : page("Home", signedIn(r) + links(api) + links("/notes")));
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route("site.test/account", r -> r.guest() ? welcome() : page("Account", signedIn(r)));
        site.route(
                "site.test/notes",
                r -> r.guest() ? welcome() : page("Notes", signedIn(r) + "<p>notes</p>"));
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
        customer[0] =
                new TestIdentity("customer", site) {
                    @Override
                    public boolean reauthenticate() {
                        if (reauths.incrementAndGet() == 1) {
                            return false;
                        }
                        token = site.login(name);
                        return true;
                    }
                };
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().templateCap(20).noNewShapeStop(20),
                        ScopePolicy.origin(url(HOST + "/")),
                        3L,
                        customer[0]);
        String seen = memberViews + " " + gaps(c) + " " + c.getRequestLog();
        for (String p : api) {
            AtomicInteger v = memberViews.get(p);
            assertThat(p + " " + seen, v == null ? 0 : v.get(), greaterThanOrEqualTo(1));
        }
        assertThat(seen, customer[0].reauths.get(), is(2));
        assertThat(
                seen,
                gaps(c).stream().anyMatch(g -> g.contains("could not sign in again")),
                is(false));
    }

    @Test
    void aThrottledSessionCheckIsNotALostSession() {
        // After each redirect the site's limiter answers everything with a 429 for five seconds,
        // the check of the session on the anchor page included. Before, that 429 was read as the
        // guest's view: the identity signed in again each time, and two in a row stopped it.
        clock = new FakeClock();
        long[] limitedUntil = {0};
        AtomicInteger limited = new AtomicInteger();
        FixtureSite site = new FixtureSite();
        java.util.function.Function<
                        java.util.function.Function<FixtureSite.Request, FixtureSite.Response>,
                        java.util.function.Function<FixtureSite.Request, FixtureSite.Response>>
                limiter =
                        handler ->
                                r -> {
                                    if (clock.millis() < limitedUntil[0]) {
                                        limited.incrementAndGet();
                                        FixtureSite.Response slow =
                                                status(429, "<html><body>Slow down.</body></html>");
                                        slow.headers.put("Retry-After", "5");
                                        return slow;
                                    }
                                    return handler.apply(r);
                                };
        site.route(
                "site.test/",
                limiter.apply(
                        r ->
                                r.guest()
                                        ? welcome()
                                        : page(
                                                "Home",
                                                signedIn(r)
                                                        + links(
                                                                "/old-news",
                                                                "/legacy",
                                                                "/about"))));
        site.route("site.test/login", limiter.apply(r -> page("Sign in", SIGN_IN)));
        site.route(
                "site.test/account",
                limiter.apply(r -> r.guest() ? welcome() : page("Account", signedIn(r))));
        site.route(
                "site.test/about",
                limiter.apply(
                        r ->
                                r.guest()
                                        ? welcome()
                                        : page(
                                                "About",
                                                signedIn(r) + "<p>About us and more.</p>")));
        for (String moved : List.of("old-news", "legacy")) {
            site.route(
                    "site.test/" + moved,
                    limiter.apply(
                            r -> {
                                limitedUntil[0] = clock.millis() + 5000;
                                return redirect(302, "/about");
                            }));
        }
        TestIdentity alice = new TestIdentity("alice", site);
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().threadsPerHost(1),
                        ScopePolicy.origin(url(HOST + "/")),
                        3L,
                        alice);
        String seen = limited + " " + gaps(c) + " " + c.getRequestLog();
        assertThat(seen, limited.get(), greaterThanOrEqualTo(1));
        assertThat(seen, alice.reauths.get(), is(0));
        assertThat(seen, c.getSessionLostCount(), is(0));
        assertThat(seen, gaps(c).stream().anyMatch(g -> g.contains("identity stopped")), is(false));
        assertThat(seen, verifiedUrls(c, "alice"), hasItem(HOST + "/about"));
    }

    @Test
    void aRetryAfterThatNamesNoWaitIsNotARetryAtOnce() {
        // "Retry-After: 0", or a date already past, names no wait: before, the request was sent
        // again at once, three times in a row, with no back-off at all.
        for (String retryAfter : List.of("0", "Mon, 01 Jan 2024 00:00:00 GMT")) {
            clock = new FakeClock();
            long started = clock.millis();
            FixtureSite site =
                    new FixtureSite()
                            .route("site.test/", r -> page("Home", links("/busy")))
                            .route(
                                    "site.test/busy",
                                    r -> {
                                        FixtureSite.Response busy = status(503, "busy");
                                        busy.headers.put("Retry-After", retryAfter);
                                        return busy;
                                    });
            Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1));
            long busy = site.count("GET http://site.test/busy");
            assertThat(retryAfter + " " + c.getRequestLog(), busy, greaterThanOrEqualTo(2L));
            // One second, then two: at least a second for each time it was sent again.
            assertThat(
                    retryAfter + " " + c.getRequestLog(),
                    clock.millis() - started,
                    greaterThanOrEqualTo((busy - 1) * 1000L));
        }
    }

    @Test
    void aFieldNameCannotAddHeadersToItsPartOfAMultipartBody() {
        // A name with a line break in it ended the Content-Disposition line and wrote headers
        // of its own into the part.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/upload")))
                        .route(
                                "site.test/upload",
                                r ->
                                        "POST".equals(r.method)
                                                ? redirect(303, "/")
                                                : page(
                                                        "Upload",
                                                        "<form method=post enctype=multipart/form-data"
                                                                + " action=/upload>"
                                                                + "<input type=hidden name=\"a&#13;&#10;"
                                                                + "Content-Type: text/x-injected&#13;&#10;"
                                                                + "X: y\" value=v>"
                                                                + "<input name=title>"
                                                                + "<button>Send</button></form>"));
        Crawler c = crawl(site, HOST + "/", config());
        List<String> bodies =
                site.requests().stream()
                        .filter(r -> "POST".equals(r.method))
                        .map(r -> r.body)
                        .collect(Collectors.toList());
        assertThat(gaps(c) + " " + c.getRequestLog(), bodies.size(), is(1));
        assertThat(bodies.get(0), not(containsString("\nContent-Type: text/x-injected")));
        assertThat(
                bodies.get(0),
                containsString(
                        "name=\"a%0D%0AContent-Type: text/x-injected%0D%0AX: y\"\r\n\r\nv\r\n"));
    }

    @Test
    void aFormSentBackWithTheMarksItAlwaysCarriesIsNotSentTwice() {
        // The page always carries a warning banner and Bootstrap's invalid-feedback blocks. The
        // comment is saved and the form is served again: before, those marks made it "rejected",
        // and it was posted a second time with other values (two comments).
        AtomicInteger comments = new AtomicInteger();
        String form =
                "<div class=\"alert alert-danger\">Please verify your e-mail address.</div>"
                        + "<form method=post action=/comments><input name=author required>"
                        + "<div class=\"invalid-feedback\">A name is required.</div>"
                        + "<textarea name=text></textarea><button>Post</button></form>";
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/comments")))
                        .route(
                                "site.test/comments",
                                r -> {
                                    if ("POST".equals(r.method)) {
                                        comments.incrementAndGet();
                                        return page("Comments", "<p>Comment saved.</p>" + form);
                                    }
                                    return page("Comments", form);
                                });
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(gaps(c) + " " + c.getRequestLog(), comments.get(), is(1));
    }

    @Test
    void aFormSentBackWithANewMarkIsSentOnceMoreWithOtherValues() {
        // What the retry is for: the answer marks the form as it was not marked when it was
        // served, on the page (a) or on a field (b), so its change was not made.
        for (String mark :
                List.of(
                        "<p class=\"error\">The name is not valid.</p>@NAME@",
                        "<input name=name class=\"form-control is-invalid\">")) {
            AtomicInteger posts = new AtomicInteger();
            String field = "<input name=name class=\"form-control\">";
            FixtureSite site =
                    new FixtureSite()
                            .route("site.test/", r -> page("Home", links("/apply")))
                            .route(
                                    "site.test/apply",
                                    r -> {
                                        String served = field;
                                        if ("POST".equals(r.method)) {
                                            if (posts.incrementAndGet() > 1) {
                                                return redirect(303, "/");
                                            }
                                            served = mark.replace("@NAME@", field);
                                        }
                                        return page(
                                                "Apply",
                                                "<form method=post action=/apply>"
                                                        + served
                                                        + "<button>Apply</button></form>");
                                    });
            Crawler c = crawl(site, HOST + "/", config());
            assertThat(mark + " " + gaps(c) + " " + c.getRequestLog(), posts.get(), is(2));
        }
    }

    @Test
    void aGetFormThatChangesSomethingIsSentAsAGet() {
        // Removing a line of the cart with a GET form is a change: before, a form of that class
        // was always sent as a POST, which the site does not take.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/cart")))
                        .route(
                                "site.test/cart",
                                r ->
                                        page(
                                                "Cart",
                                                "<form method=get action=/cart/update>"
                                                        + "<input type=hidden name=remove_item"
                                                        + " value=ab12>"
                                                        + "<input type=submit value=Remove></form>"))
                        .route(
                                "site.test/cart/update",
                                r ->
                                        "GET".equals(r.method)
                                                ? redirect(303, "/cart")
                                                : status(405, "<html>no</html>"));
        Crawler c = crawl(site, HOST + "/", config());
        List<String> sent =
                site.requests().stream()
                        .filter(r -> r.path.equals("/cart/update"))
                        .map(r -> r.method + " " + r.path + "?" + r.query)
                        .collect(Collectors.toList());
        assertThat(
                gaps(c) + " " + c.getRequestLog(),
                sent,
                is(List.of("GET /cart/update?remove_item=ab12")));

        // A read-only crawl sends neither, and records the GET it would send.
        FixtureSite again =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/cart")))
                        .route(
                                "site.test/cart",
                                r ->
                                        page(
                                                "Cart",
                                                "<form method=get action=/cart/update>"
                                                        + "<input type=hidden name=remove_item"
                                                        + " value=ab12>"
                                                        + "<input type=submit value=Remove></form>"));
        Crawler readOnly = crawl(again, HOST + "/", config().actionPolicy(ActionPolicy.DEFAULT));
        assertThat(again.count("GET http://site.test/cart/update"), is(0L));
        assertThat(again.count("POST http://site.test/cart/update"), is(0L));
        assertThat(
                readOnly.getEvidence().getObserved().stream()
                        .map(o -> o.riskClass() + " " + o.method() + " " + o.url())
                        .collect(Collectors.toList()),
                hasItem("CHANGE GET http://site.test/cart/update?remove_item=ab12"));
    }

    @Test
    void aFormWithoutAKnownMethodIsAGetForm() {
        // As a browser reads it: method="" or a value it does not know is get.
        for (String method : List.of("method=\"\"", "method=put", "")) {
            HtmlPage page =
                    HtmlPage.parse(
                            "<form "
                                    + method
                                    + " action=/search><input name=q><button>Go</button></form>");
            assertThat(method, page.getForms().get(0).form().getMethod(), is("GET"));
        }
        assertThat(
                HtmlPage.parse("<form method=\" Post \" action=/a><button>Go</button></form>")
                        .getForms()
                        .get(0)
                        .form()
                        .getMethod(),
                is("POST"));
    }

    @Test
    void aValueThatIsAnIdentitysOwnDoesNotChangeOnEveryVisit() {
        // Each account's home links its own profile by a long id. Compared across identities
        // the two ids were "a value that changes on every visit": the parameter was dropped for
        // the whole crawl, and every profile it names became one page.
        Map<String, String> own = Map.of("alice", "a81f3c9e22d4", "bob", "b7e0d55a91c3");
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? welcome()
                                : page(
                                        "Home",
                                        signedIn(r)
                                                + "<a href=\"/profile?id="
                                                + own.get(r.user)
                                                + "\">My profile</a>"
                                                + links("/people")));
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route("site.test/account", r -> r.guest() ? welcome() : page("Account", signedIn(r)));
        site.route(
                "site.test/people",
                r ->
                        r.guest()
                                ? welcome()
                                : page(
                                        "People",
                                        signedIn(r)
                                                + links(
                                                        "/profile?id=c01d7a3e88f2",
                                                        "/profile?id=d92e6b4f10a7")));
        site.route(
                "site.test/profile",
                r ->
                        r.guest()
                                ? welcome()
                                : page(
                                        "Profile",
                                        signedIn(r)
                                                + "<p>The profile of member "
                                                + r.param("id")
                                                + ".</p>"));
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        new TestIdentity("alice", site),
                        new TestIdentity("bob", site));
        String seen = gaps(c) + " " + c.getRequestLog();
        assertThat(
                seen,
                gaps(c).stream()
                        .filter(g -> g.contains("changes on every visit"))
                        .collect(Collectors.toList()),
                is(List.of()));
        for (String who : List.of("alice", "bob")) {
            List<String> profiles =
                    site.requests().stream()
                            .filter(r -> who.equals(r.user) && r.path.equals("/profile"))
                            .map(r -> r.query)
                            .distinct()
                            .sorted()
                            .collect(Collectors.toList());
            // Its own, and each one the list names (the access matrix adds the other
            // identity's own).
            assertThat(
                    who + " " + seen,
                    profiles,
                    hasItems("id=c01d7a3e88f2", "id=d92e6b4f10a7", "id=" + own.get(who)));
        }
    }

    @Test
    void theAccessMatrixDoesNotAskForWhatAnotherIdentityWasRefused() {
        // Alice's page links the address plainly and she reads it. Bob's page puts a confirm()
        // before it, so his crawl refuses it. Before, the matrix then asked for it as Bob: it
        // judged the address alone, which names nothing.
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/",
                r -> {
                    if (r.guest()) {
                        return welcome();
                    }
                    String link =
                            "alice".equals(r.user)
                                    ? "<a href=\"/posts/5/hide\">Post five</a>"
                                    : "<a href=\"/posts/5/hide\""
                                            + " onclick=\"return confirm('Hide it?')\">Hide</a>";
                    return page("Home", signedIn(r) + link + links("/about"));
                });
        site.route("site.test/login", r -> page("Sign in", SIGN_IN));
        site.route("site.test/account", r -> r.guest() ? welcome() : page("Account", signedIn(r)));
        site.route("site.test/about", r -> page("About", "<p>About this site.</p>"));
        site.route(
                "site.test/posts/5/hide",
                r -> r.guest() ? welcome() : page("Post", signedIn(r) + "<p>Hidden.</p>"));
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config(),
                        new TestIdentity("alice", site),
                        new TestIdentity("bob", site));
        List<String> asked =
                site.requests().stream()
                        .filter(r -> r.path.equals("/posts/5/hide"))
                        .map(r -> String.valueOf(r.user))
                        .collect(Collectors.toList());
        String seen = gaps(c) + " " + c.getRequestLog();
        assertThat(seen, asked, hasItem("alice"));
        assertThat(seen, asked, not(hasItem("bob")));
        assertThat(seen, skipped(c), hasItem("bob DESTRUCTIVE GET http://site.test/posts/5/hide"));
        assertThat(
                seen,
                gaps(c),
                hasItem(
                        "bob risk GET http://site.test/posts/5/hide access matrix: not requested"
                                + " (ends the session or not a read)"));
        // A route nobody was refused is still asked for under each identity.
        assertThat(seen, site.count("GET http://site.test/about"), is(2L));
    }
}
