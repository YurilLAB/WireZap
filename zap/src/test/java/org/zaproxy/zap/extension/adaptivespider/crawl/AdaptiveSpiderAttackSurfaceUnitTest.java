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
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;

import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * The attack surface a read-only crawl leaves (review of 11 December 2026, priority 1): the
 * requests refused because of their risk class are recorded as they would have been sent, and are
 * sent only when someone names the classes they authorise, once the crawl has ended.
 */
class AdaptiveSpiderAttackSurfaceUnitTest extends CrawlTestBase {

    /**
     * A page with a change form that carries a token which differs on every view, a file upload, a
     * GET sign-in form, and a sign-out link.
     */
    private static FixtureSite site(AtomicInteger views) {
        return new FixtureSite()
                .route(
                        "site.test/",
                        r -> {
                            int view = views.incrementAndGet();
                            return page(
                                    "Home",
                                    "<a href=\"/about\">About</a>"
                                            + "<form method=\"post\" action=\"/comment\">"
                                            + "<input type=\"hidden\" name=\"token\" value=\"t"
                                            + view
                                            + "\"><input name=\"name\"><textarea name=\"text\"></textarea>"
                                            + "<button>Post comment</button></form>"
                                            + "<form method=\"post\" action=\"/upload\" enctype=\"multipart/form-data\">"
                                            + "<input type=\"file\" name=\"picture\"><button>Upload</button></form>"
                                            + "<form action=\"/signin\"><input name=\"username\">"
                                            + "<input type=\"password\" name=\"password\"><button>Sign in</button></form>"
                                            + "<a href=\"/logout\">Log out</a>");
                        })
                .route("site.test/about", r -> page("About", "<p>about us</p>"))
                .route("site.test/comment", r -> page("Thanks", "<p>comment posted</p>"))
                .route("site.test/upload", r -> page("Uploaded", "<p>uploaded</p>"))
                .route("site.test/signin", r -> page("Sign in", "<p>wrong password</p>"))
                .route("site.test/logout", r -> page("Bye", "<p>signed out</p>"));
    }

    private CrawlConfig.Builder readOnly() {
        return config().actionPolicy(ActionPolicy.DEFAULT);
    }

    private static List<String> nonGets(FixtureSite site) {
        return site.requests().stream()
                .filter(r -> !"GET".equals(r.method))
                .map(FixtureSite.Request::toString)
                .collect(Collectors.toList());
    }

    private static Map<String, Evidence.Observed> observed(Crawler c) {
        return c.getEvidence().getObserved().stream()
                .collect(Collectors.toMap(o -> o.method() + " " + o.url(), o -> o, (a, b) -> a));
    }

    private static Evidence.Observed observedAt(Crawler c, String methodAndUrlPrefix) {
        return c.getEvidence().getObserved().stream()
                .filter(o -> (o.method() + " " + o.url()).startsWith(methodAndUrlPrefix))
                .findFirst()
                .orElseThrow(() -> new AssertionError("not observed: " + methodAndUrlPrefix));
    }

    @Test
    void aReadOnlyCrawlRecordsTheRequestEachRefusedActionWouldSend() {
        FixtureSite site = site(new AtomicInteger());
        Crawler c = crawl(site, HOST + "/", readOnly());
        // Nothing refused was sent.
        assertThat(nonGets(site), is(empty()));
        assertThat(site.count("GET http://site.test/logout"), is(0L));
        assertThat(site.count("GET http://site.test/signin"), is(0L));
        // The change form, with its body as the crawl fills it (the hidden token's value masked).
        Evidence.Observed comment = observedAt(c, "POST http://site.test/comment");
        assertThat(comment.riskClass(), is("CHANGE"));
        assertThat(comment.contentType(), is("application/x-www-form-urlencoded"));
        assertThat(comment.body(), startsWith("token=[redacted]&name="));
        assertThat(comment.body(), containsString("&text="));
        assertThat(comment.form(), is(true));
        assertThat(comment.foundOn(), is("http://site.test/"));
        // The upload, as multipart with an empty file.
        Evidence.Observed upload = observedAt(c, "POST http://site.test/upload");
        assertThat(upload.contentType(), startsWith("multipart/form-data; boundary="));
        assertThat(upload.body(), containsString("name=\"picture\"; filename=\"\""));
        // The GET sign-in form, with the query it builds and the password left empty.
        Evidence.Observed signIn = observedAt(c, "GET http://site.test/signin?");
        assertThat(signIn.riskClass(), is("SIGN_IN"));
        assertThat(signIn.url(), containsString("password="));
        assertThat(signIn.url(), not(containsString("password=x")));
        assertThat(signIn.body(), is(""));
        // The sign-out link: a URL only.
        Evidence.Observed logout = observed(c).get("GET http://site.test/logout");
        assertThat(logout.riskClass(), is("END_SESSION"));
        assertThat(logout.form(), is(false));
        // One observed request per refused action, numbered from 1.
        assertThat(
                c.getEvidence().getObserved().size(),
                is(c.getEvidence().getSkippedActions().size()));
        assertThat(c.getEvidence().getObserved().get(0).id(), is(1L));
    }

    @Test
    void theAttackSurfaceShowsNoSecretButAnAuthorisedSendUsesIt() {
        // A sign-out link that carries a one-time token: refused, recorded, and sent on authority.
        String token = "Zx81kQ7p02LmA7vB";
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/logout?token=" + token)))
                        .route("site.test/logout", r -> page("Bye", "<p>bye</p>"));
        Crawler c = crawl(site, HOST + "/", readOnly());
        Evidence.Observed logout = c.getEvidence().getObserved().get(0);
        assertThat(logout.url(), is("http://site.test/logout?token=[redacted]"));
        for (Evidence.SkippedAction s : c.getEvidence().getSkippedActions()) {
            assertThat(s.url(), not(containsString(token)));
        }
        for (Evidence.Gap g : c.getEvidence().getGaps()) {
            assertThat(g.target(), not(containsString(token)));
        }
        assertThat(site.arrivals(), not(hasItem(containsString(token))));
        // Sent on the user's authority, the request is the one the page had.
        c.sendObserved(EnumSet.of(RiskClass.END_SESSION), Set.of(logout.id()));
        assertThat(site.arrivals(), hasItem("GET http://site.test/logout?token=" + token));
    }

    @Test
    void aRecordedPostShowsNoSecretButAnAuthorisedSendUsesIt() {
        // A payment form only the answer to a POST holds: recorded as the request it would send.
        String token = "Pq7Lm2Xv9Rk4Tz8B";
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<form method=\"post\" action=\"/cart/add\">"
                                                        + "<input name=\"item\" value=\"5\">"
                                                        + "<button>Add</button></form>"))
                        .route(
                                "site.test/cart/add",
                                r ->
                                        page(
                                                "Cart",
                                                "<form method=\"post\" action=\"/checkout/pay\">"
                                                        + "<input type=\"hidden\" name=\"csrf_token\""
                                                        + " value=\""
                                                        + token
                                                        + "\"><input type=\"hidden\" name=\"amount\""
                                                        + " value=\"5\"><button>Pay now</button></form>"))
                        .route("site.test/checkout/pay", r -> page("Paid", "<p>paid</p>"));
        Crawler c = crawl(site, HOST + "/", config().actionPolicy(ActionPolicy.CHANGES_ANYWHERE));
        Evidence.Observed pay = observedAt(c, "POST http://site.test/checkout/pay");
        assertThat(pay.form(), is(false));
        assertThat(pay.body(), containsString("csrf_token=[redacted]"));
        assertThat(pay.body(), not(containsString(token)));
        assertThat(nonGets(site), not(hasItem(containsString("/checkout/pay"))));
        c.sendObserved(EnumSet.of(RiskClass.PAYMENT), Set.of(pay.id()));
        FixtureSite.Request sent =
                site.requests().stream()
                        .filter(r -> r.path.equals("/checkout/pay"))
                        .findFirst()
                        .orElseThrow();
        assertThat(sent.body, containsString("csrf_token=" + token));
    }

    @Test
    void recordingTheAttackSurfaceChangesNothingTheCrawlSends() {
        // The same seed gives the same requests, whatever is recorded on the side.
        FixtureSite first = site(new AtomicInteger());
        crawl(first, HOST + "/", readOnly());
        FixtureSite second = site(new AtomicInteger());
        crawl(second, HOST + "/", readOnly());
        assertThat(second.arrivals(), is(first.arrivals()));
    }

    @Test
    void nothingObservedIsSentUntilItsClassIsAuthorised() {
        FixtureSite site = site(new AtomicInteger());
        Crawler c = crawl(site, HOST + "/", readOnly());
        int before = site.requests().size();
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.of(RiskClass.PAYMENT), Set.of());
        assertThat(outcomes, is(empty()));
        assertThat(site.requests().size(), is(before));
        assertThat(c.getEvidence().getAuthorised(1L), is(nullValue()));
    }

    @Test
    void anAuthorisedChangeIsBuiltAgainFromAFreshPageAndSentOnce() {
        AtomicInteger views = new AtomicInteger();
        FixtureSite site = site(views);
        Crawler c = crawl(site, HOST + "/", readOnly());
        Evidence.Observed comment = observedAt(c, "POST http://site.test/comment");
        int viewsBefore = views.get();
        int kept = historyIds.get();
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of(comment.id()));
        assertThat(outcomes.size(), is(1));
        Evidence.Authorised sent = outcomes.get(0);
        assertThat(sent.sent(), is(true));
        assertThat(sent.status(), is(200));
        assertThat(sent.historyId(), greaterThan(kept));
        // The page was fetched again and its fresh token went with the form.
        assertThat(views.get(), is(viewsBefore + 1));
        List<FixtureSite.Request> posts =
                site.requests().stream()
                        .filter(r -> "POST".equals(r.method))
                        .collect(Collectors.toList());
        assertThat(posts.size(), is(1));
        assertThat(posts.get(0).path, is("/comment"));
        assertThat(posts.get(0).param("token"), is("t" + (viewsBefore + 1)));
        // Kept like the crawl's requests: the page and the form.
        assertThat(historyIds.get(), is(kept + 2));
        assertThat(c.getEvidence().getAuthorised(comment.id()), is(sent));
        // Asking again sends nothing more.
        assertThat(
                c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of(comment.id())),
                is(List.of(sent)));
        assertThat(nonGets(site).size(), is(1));
    }

    @Test
    void authorisingAClassSendsEveryObservedRequestOfItAndNoOther() {
        FixtureSite site = site(new AtomicInteger());
        Crawler c = crawl(site, HOST + "/", readOnly());
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.of(RiskClass.CHANGE, RiskClass.SIGN_IN), Set.of());
        assertThat(outcomes.stream().allMatch(Evidence.Authorised::sent), is(true));
        assertThat(site.count("POST http://site.test/comment"), is(1L));
        assertThat(site.count("POST http://site.test/upload"), is(1L));
        assertThat(site.count("GET http://site.test/signin?"), is(1L));
        // The sign-out was not authorised.
        assertThat(site.count("GET http://site.test/logout"), is(0L));
    }

    @Test
    void anIdOfAClassNotAuthorisedIsReportedAndNotSent() {
        FixtureSite site = site(new AtomicInteger());
        Crawler c = crawl(site, HOST + "/", readOnly());
        Evidence.Observed logout = observedAt(c, "GET http://site.test/logout");
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of(logout.id()));
        assertThat(outcomes.size(), is(1));
        assertThat(outcomes.get(0).sent(), is(false));
        assertThat(outcomes.get(0).outcome(), is("not sent: END_SESSION not authorised"));
        assertThat(site.count("GET http://site.test/logout"), is(0L));
    }

    @Test
    void anAuthorisedLinkIsSentAsRecorded() {
        FixtureSite site = site(new AtomicInteger());
        Crawler c = crawl(site, HOST + "/", readOnly());
        Evidence.Observed logout = observedAt(c, "GET http://site.test/logout");
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.of(RiskClass.END_SESSION), Set.of(logout.id()));
        assertThat(outcomes.get(0).sent(), is(true));
        assertThat(site.count("GET http://site.test/logout"), is(1L));
    }

    @Test
    void aFormThatIsNowOfAnotherClassIsNotSent() {
        // The fresh page holds the same form (same fields, same button) whose hidden action
        // field now deletes.
        AtomicInteger views = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<form method=\"post\" action=\"/note\"><input name=\"n\">"
                                                        + "<input type=\"hidden\" name=\"op\" value=\""
                                                        + (views.incrementAndGet() == 1
                                                                ? "save"
                                                                : "delete")
                                                        + "\"><button>Save</button></form>"))
                        .route("site.test/note", r -> page("Note", "<p>ok</p>"));
        Crawler c = crawl(site, HOST + "/", readOnly());
        Evidence.Observed note = observedAt(c, "POST http://site.test/note");
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of(note.id()));
        assertThat(outcomes.get(0).sent(), is(false));
        assertThat(
                outcomes.get(0).outcome(),
                is("not sent: the fresh form is DESTRUCTIVE, not authorised"));
        assertThat(nonGets(site), is(empty()));
    }

    @Test
    void aFormGoneFromTheFreshPageIsNotSent() {
        AtomicInteger views = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                views.incrementAndGet() == 1
                                                        ? "<form method=\"post\" action=\"/note\"><input name=\"n\"><button>Save</button></form>"
                                                        : "<p>no form today</p>"))
                        .route("site.test/note", r -> page("Note", "<p>ok</p>"));
        Crawler c = crawl(site, HOST + "/", readOnly());
        List<Evidence.Authorised> outcomes = c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of());
        assertThat(outcomes.size(), is(1));
        assertThat(outcomes.get(0).outcome(), is("not sent: form not on the fresh page"));
        assertThat(nonGets(site), is(empty()));
    }

    @Test
    void aSignedInIdentitySendsItsObservedRequestsAsItself() {
        // No sign-in form on the page: to a signed-in identity that page means a lost session.
        AtomicInteger views = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<p>Signed in as "
                                                        + r.user
                                                        + "</p><form method=\"post\" action=\"/comment\">"
                                                        + "<input type=\"hidden\" name=\"token\" value=\"t"
                                                        + views.incrementAndGet()
                                                        + "\"><input name=\"text\"><button>Post comment</button></form>"))
                        .route("site.test/comment", r -> page("Thanks", "<p>posted</p>"));
        TestIdentity alice = new TestIdentity("alice", site);
        Crawler c = crawl(site, HOST + "/", readOnly(), alice);
        List<Evidence.Authorised> outcomes = c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of());
        assertThat(outcomes.size(), is(1));
        assertThat(outcomes.get(0).sent(), is(true));
        List<FixtureSite.Request> posts =
                site.requests().stream()
                        .filter(r -> "POST".equals(r.method))
                        .collect(Collectors.toList());
        assertThat(posts.size(), is(1));
        assertThat(posts.get(0).user, is("alice"));
        assertThat(posts.get(0).param("token"), is("t" + views.get()));
    }

    @Test
    void aSignInFormOnASignedInPageIsObservedAndSentOnlyWhenAuthorised() {
        // DVWA's brute-force page: a signed-in page that holds a GET sign-in form. The page reads
        // as a sign-in page, but the session holds: its form is recorded, never sent.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<p>Signed in as "
                                                        + r.user
                                                        + "</p><a href=\"/brute/\">Brute force</a>"))
                        .route(
                                "site.test/brute/",
                                r ->
                                        page(
                                                "Brute force",
                                                "<p>Signed in as "
                                                        + r.user
                                                        + "</p><form action=\"#\" method=\"GET\">"
                                                        + "<input type=\"text\" name=\"username\">"
                                                        + "<input type=\"password\" name=\"password\">"
                                                        + "<input type=\"submit\" value=\"Login\" name=\"Login\"></form>"));
        TestIdentity alice = new TestIdentity("alice", site);
        Crawler c = crawl(site, HOST + "/", readOnly(), alice);
        assertThat(site.count("GET http://site.test/brute/"), is(1L));
        assertThat(site.count("GET http://site.test/brute/?"), is(0L));
        Evidence.Observed signIn = observedAt(c, "GET http://site.test/brute/?");
        assertThat(signIn.riskClass(), is("SIGN_IN"));
        assertThat(signIn.url(), containsString("username="));
        assertThat(signIn.url(), containsString("password="));
        assertThat(signIn.url(), containsString("Login=Login"));
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.of(RiskClass.SIGN_IN), Set.of(signIn.id()));
        assertThat(outcomes.get(0).sent(), is(true));
        List<FixtureSite.Request> sent =
                site.requests().stream()
                        .filter(r -> r.path.equals("/brute/") && r.query != null)
                        .collect(Collectors.toList());
        assertThat(sent.size(), is(1));
        assertThat(sent.get(0).user, is("alice"));
        assertThat(sent.get(0).param("password"), is(""));
    }

    @Test
    void aRequestNoLongerInScopeIsNotSent() {
        // A context's scope is read when the request is sent: it may have changed since.
        FixtureSite site = site(new AtomicInteger());
        java.util.concurrent.atomic.AtomicBoolean commentsOut =
                new java.util.concurrent.atomic.AtomicBoolean();
        ScopePolicy origin = ScopePolicy.origin(url(HOST + "/"));
        ScopePolicy scope =
                u ->
                        commentsOut.get() && u.getPath().equals("/comment")
                                ? "excluded"
                                : origin.outOfScopeReason(u);
        Crawler c = crawl(site, HOST + "/", readOnly(), scope, 42L, Identity.guest());
        commentsOut.set(true);
        Evidence.Observed comment = observedAt(c, "POST http://site.test/comment");
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.of(RiskClass.CHANGE), Set.of(comment.id()));
        assertThat(outcomes.get(0).outcome(), is("not sent: out of scope: excluded"));
        assertThat(nonGets(site), is(empty()));
    }

    @Test
    void aStopEndsTheSendingOfAuthorisedRequests() {
        FixtureSite site = site(new AtomicInteger());
        Crawler c = crawl(site, HOST + "/", readOnly());
        // Whatever is sent first asks the crawl to stop while it is answered.
        for (String path : List.of("comment", "upload", "signin", "logout")) {
            site.route(
                    "site.test/" + path,
                    r -> {
                        c.stop();
                        return page("Done", "<p>done</p>");
                    });
        }
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.allOf(RiskClass.class), Set.of());
        assertThat(outcomes.size(), is(4));
        assertThat(outcomes.stream().filter(Evidence.Authorised::sent).count(), is(1L));
        assertThat(outcomes.get(0).sent(), is(true));
        for (Evidence.Authorised later : outcomes.subList(1, 4)) {
            assertThat(later.outcome(), is("not sent: stopped"));
        }
        assertThat(
                nonGets(site).size()
                        + site.count("GET http://site.test/signin?")
                        + site.count("GET http://site.test/logout"),
                is(1L));
        // Asked again, the rest is sent (each one stops the round it is sent in).
        List<Evidence.Authorised> again = c.sendObserved(EnumSet.allOf(RiskClass.class), Set.of());
        assertThat(again.stream().filter(Evidence.Authorised::sent).count(), is(2L));
    }

    @Test
    void anAuthorisedRequestToAHostTheCrawlStoppedIsNotSent() {
        FixtureSite site =
                site(new AtomicInteger())
                        // The host asks for a wait far over the cap: the crawl stops it.
                        .route(
                                "site.test/about",
                                r -> {
                                    FixtureSite.Response busy = FixtureSite.status(429, "busy");
                                    busy.headers.put("Retry-After", "86400");
                                    return busy;
                                });
        Crawler c = crawl(site, HOST + "/", readOnly());
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(g -> g.reason().contains("host stopped")),
                is(true));
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.allOf(RiskClass.class), Set.of());
        assertThat(outcomes.size(), is(4));
        for (Evidence.Authorised o : outcomes) {
            assertThat(o.sent(), is(false));
            assertThat(o.outcome(), startsWith("not sent: the host was stopped during the crawl"));
        }
        assertThat(nonGets(site), is(empty()));
        assertThat(site.count("GET http://site.test/logout"), is(0L));
    }

    @Test
    void twoRefusedFormsThatPostToOneUrlAreBothObservedAndSent() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<form method=\"post\" action=\"/index.php\">"
                                                        + "<input name=\"author\"><textarea name=\"comment\"></textarea>"
                                                        + "<button>Send</button></form>"
                                                        + "<form method=\"post\" action=\"/index.php\">"
                                                        + "<input name=\"newsletter_email\" type=\"email\">"
                                                        + "<button>Send</button></form>"))
                        .route("site.test/index.php", r -> page("Done", "<p>done</p>"));
        Crawler c = crawl(site, HOST + "/", readOnly());
        assertThat(nonGets(site), is(empty()));
        List<Evidence.Observed> posts =
                c.getEvidence().getObserved().stream()
                        .filter(o -> o.url().equals("http://site.test/index.php"))
                        .collect(Collectors.toList());
        assertThat(posts.size(), is(2));
        assertThat(posts.get(0).body(), containsString("author="));
        assertThat(posts.get(1).body(), containsString("newsletter_email="));
        // The list of refused actions names the action once.
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .filter(a -> a.url().equals("http://site.test/index.php"))
                        .count(),
                is(1L));
        List<Evidence.Authorised> outcomes =
                c.sendObserved(EnumSet.allOf(RiskClass.class), Set.of());
        assertThat(outcomes.stream().allMatch(Evidence.Authorised::sent), is(true));
        List<String> bodies =
                site.requests().stream()
                        .filter(r -> "POST".equals(r.method))
                        .map(r -> String.join("&", r.params.keySet()))
                        .collect(Collectors.toList());
        assertThat(bodies.size(), is(2));
        assertThat(bodies.get(0), containsString("author"));
        assertThat(bodies.get(1), containsString("newsletter_email"));
    }

    @Test
    void theSameRefusedFormOnEveryPageIsObservedOnce() {
        String form =
                "<form method=\"post\" action=\"/subscribe\"><input name=\"email\" type=\"email\">"
                        + "<button>Subscribe</button></form>";
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/a", "/b") + form))
                        .route("site.test/a", r -> page("A", "<p>a</p>" + form))
                        .route("site.test/b", r -> page("B", "<p>b</p>" + form));
        Crawler c = crawl(site, HOST + "/", readOnly());
        assertThat(
                c.getEvidence().getObserved().stream()
                        .filter(o -> o.url().equals("http://site.test/subscribe"))
                        .count(),
                is(1L));
    }

    @Test
    void nothingIsSentBeforeTheCrawlHasEnded() {
        FixtureSite site = site(new AtomicInteger());
        Crawler c =
                newCrawler(
                        site,
                        HOST + "/",
                        readOnly(),
                        ScopePolicy.origin(url(HOST + "/")),
                        42L,
                        Identity.guest());
        assertThrows(
                IllegalStateException.class,
                () -> c.sendObserved(EnumSet.allOf(RiskClass.class), Set.of()));
        assertThat(site.requests(), is(empty()));
    }
}
