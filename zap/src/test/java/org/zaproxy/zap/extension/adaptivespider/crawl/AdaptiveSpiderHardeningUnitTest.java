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
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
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
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Whole crawls against fixture sites for the safety and robustness fixes: what a hostile or unusual
 * site must not make the crawl send, and what it must not make the crawl die of.
 */
class AdaptiveSpiderHardeningUnitTest extends CrawlTestBase {

    private static Map<String, String> skipped(Crawler c) {
        return c.getEvidence().getSkippedActions().stream()
                .collect(
                        Collectors.toMap(
                                s -> s.method() + " " + s.url(),
                                Evidence.SkippedAction::riskClass,
                                (a, b) -> a));
    }

    private static List<String> gapReasons(Crawler c) {
        return c.getEvidence().getGaps().stream()
                .map(g -> g.kind() + " " + g.reason())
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

    // ---------------------------------------------------------------- C1

    private static String manyLinks(String prefix, int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) {
            sb.append("<a href=\"").append(prefix).append(i).append("\">x</a>");
        }
        return sb.toString();
    }

    @Test
    void refusedLinksAreRecordedUpToACapAndTheRestCounted() {
        // The cap is max(10,000, 2 x the frontier cap); the frontier cap is 5,000 here.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", manyLinks("/logout?n=", 30_000) + links("/real")))
                        .route("site.test/real", r -> page("Real", "<p>real</p>"));
        Crawler c = crawl(site, HOST + "/", config().maxRequests(50));
        assertThat(site.arrivals(), hasItem("GET http://site.test/real"));
        assertThat(site.count("GET http://site.test/logout"), is(0L));
        assertThat(c.getEvidence().getSkippedActions().size(), is(10_000));
        assertThat(c.getEvidence().getObserved().size(), is(10_000));
        assertThat(c.getEvidence().getSkippedCount(), is(30_000));
        List<Evidence.Gap> caps =
                c.getEvidence().getGaps().stream()
                        .filter(g -> g.reason().contains("refused actions not recorded"))
                        .collect(Collectors.toList());
        assertThat(caps.size(), is(1));
        assertThat(caps.get(0).kind(), is("cap"));
        assertThat(caps.get(0).reason(), containsString("20000 more refused actions"));
        assertThat(c.getEvidence().getGaps().size(), lessThanOrEqualTo(10_010));
    }

    @Test
    void outOfScopeLinksDoNotFillTheSetOfLeadsSeen() {
        // 30,000 links to another site come before the one link in scope: they are noted up to
        // a cap of their own, and never take the room of the leads.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                manyLinks("http://other.test/p/", 30_000)
                                                        + links("/real")))
                        .route("site.test/real", r -> page("Real", "<p>real</p>"));
        Crawler c = crawl(site, HOST + "/", config().maxRequests(50));
        assertThat(site.arrivals(), hasItem("GET http://site.test/real"));
        assertThat(
                c.getEvidence().getNodes().stream()
                        .filter(n -> n.reason().startsWith("scope"))
                        .count(),
                lessThanOrEqualTo(10_000L));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .noneMatch(g -> g.reason().contains("leads not queued")),
                is(true));
    }

    @Test
    void noLeadIsQueuedWhileTheHeapStaysNearlyFull() {
        // Each cap bounds one crawl's structures; all crawls together are bounded by the heap.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/a", "/b", "/c")))
                        .prefix("site.test/", r -> page("Page", "<p>p</p>"));
        MemoryGuard.force(true);
        Crawler c;
        try {
            c = crawl(site, HOST + "/", config());
        } finally {
            MemoryGuard.force(null);
        }
        assertThat(site.arrivals(), not(hasItem("GET http://site.test/a")));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(
                                g ->
                                        g.kind().equals("cap")
                                                && g.reason().contains("the heap stayed over 85%")),
                is(true));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
        // With room again, the same crawl queues them.
        FixtureSite again =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/a", "/b", "/c")))
                        .prefix("site.test/", r -> page("Page", "<p>p</p>"));
        crawl(again, HOST + "/", config());
        assertThat(again.arrivals(), hasItem("GET http://site.test/a"));
    }

    @Test
    void gapsOfOneKindAreRecordedUpToACap() {
        StringBuilder hosts = new StringBuilder();
        for (int i = 0; i < 30_000; i++) {
            hosts.append("<a href=\"http://h").append(i).append(".other.test/\">x</a>");
        }
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", hosts + links("/real")))
                        .route("site.test/real", r -> page("Real", "<p>real</p>"));
        Crawler c = crawl(site, HOST + "/", config().maxRequests(50));
        List<Evidence.Gap> gaps = c.getEvidence().getGaps();
        assertThat(
                gaps.stream().filter(g -> g.kind().equals("scope")).count(),
                lessThanOrEqualTo(10_000L));
        assertThat(
                gaps.stream()
                        .anyMatch(
                                g ->
                                        g.kind().equals("cap")
                                                && g.reason().contains("more gaps of kind scope")),
                is(true));
        assertThat(site.arrivals(), hasItem("GET http://site.test/real"));
    }

    @Test
    void redirectTargetsAreRiskClassifiedBeforeTheyAreFollowed() {
        // C1. /go?to=3 looks harmless but redirects to /logout. Following redirects without
        // classifying the target would GET /logout (and replay it in the access matrix).
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/go?to=3", "/about")))
                        .route("site.test/go", r -> redirect(302, "/logout"))
                        .route("site.test/about", r -> page("About", "<p>about us</p>"))
                        .route("site.test/logout", r -> page("Bye", "<p>signed out</p>"));
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config(), Identity.guest(), customer);
        assertThat(site.count("GET http://site.test/logout"), is(0L));
        assertThat(site.count("GET http://site.test/go"), greaterThanOrEqualTo(1L));
        assertThat(skipped(c).get("GET http://site.test/logout"), is("END_SESSION"));
    }

    // ---------------------------------------------------------------- C2

    @Test
    void theSubmitButtonClassifiedIsTheOneSent() {
        // C2. Two buttons share the name "action": Save is allowed, Delete is not. A lead keyed on
        // the name alone would send the last button (delete) under the Save lead.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/items/7")))
                        .route(
                                "site.test/items/7",
                                r ->
                                        "POST".equals(r.method)
                                                ? page("Saved", "<p>saved item</p>")
                                                : page(
                                                        "Item",
                                                        "<form method=\"post\"><input name=\"title\">"
                                                                + "<button name=\"action\" value=\"save\">Save</button>"
                                                                + "<button name=\"action\" value=\"delete\">Delete</button>"
                                                                + "</form>"));
        Crawler c = crawl(site, HOST + "/", config());
        List<String> bodies = posts(site, "/items/7");
        assertThat(bodies.size(), greaterThanOrEqualTo(1));
        for (String b : bodies) {
            assertThat(b, containsString("action=save"));
            assertThat(b, not(containsString("delete")));
        }
        assertThat(skipped(c).get("POST http://site.test/items/7"), is("DESTRUCTIVE"));
    }

    @Test
    void aFormThatTurnsDangerousOnTheFreshPageIsNotSent() {
        // C2. Rule 8 rebuilds the form from a fresh page; the fresh form is classified again. The
        // second view of /prefs carries op=delete_user: it must not be sent.
        AtomicInteger views = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/prefs")))
                        .route(
                                "site.test/prefs",
                                r -> {
                                    if ("POST".equals(r.method)) {
                                        return page("Done", "<p>done</p>");
                                    }
                                    String op =
                                            views.incrementAndGet() == 1 ? "save" : "delete_user";
                                    return page(
                                            "Prefs",
                                            "<form method=\"post\"><input type=\"hidden\" name=\"op\" value=\""
                                                    + op
                                                    + "\"><input name=\"colour\"><button>Go</button></form>");
                                });
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(posts(site, "/prefs").size(), is(0));
        assertThat(skipped(c).get("POST http://site.test/prefs"), is("DESTRUCTIVE"));
    }

    // ---------------------------------------------------------------- C3

    @Test
    void hiddenFieldsAndBuiltGetUrlsAreClassified() {
        // C3. The POST form's only tell is a hidden action=delete_user; the GET form's select
        // offers do=logout. Neither is sent: the select sends its safe option (round 5, A2); the
        // plain search form is sent. The last GET form looks harmless field by field (log, q,
        // out); only the address it builds, ?log=out, says sign out: the built URL is checked.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"action\" value=\"delete_user\">"
                                                        + "<input type=\"hidden\" name=\"id\" value=\"5\"><button>Go</button></form>"
                                                        + "<form action=\"/menu\"><select name=\"do\"><option value=\"logout\">Leave</option>"
                                                        + "<option value=\"home\">Home</option></select></form>"
                                                        + "<form action=\"/find\"><input name=\"q\"></form>"
                                                        + "<form action=\"/panel\"><select name=\"log\"><option value=\"out\">Out</option></select>"
                                                        + "<input name=\"q\"></form>"))
                        .route("site.test/find", r -> page("Results", "<p>results here</p>"))
                        .route("site.test/panel", r -> page("Panel", "<p>panel</p>"))
                        .route("site.test/menu", r -> page("Menu", "<p>menu</p>"))
                        .route("site.test/admin", r -> page("Admin", "<p>admin</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        assertThat(site.count("POST http://site.test/admin"), is(0L));
        assertThat(site.count("GET http://site.test/menu?do=logout"), is(0L));
        assertThat(site.count("GET http://site.test/menu?do=home"), is(1L));
        assertThat(site.count("GET http://site.test/find"), is(1L));
        Map<String, String> skipped = skipped(c);
        assertThat(skipped.get("POST http://site.test/admin"), is("DESTRUCTIVE"));
        assertThat(site.count("GET http://site.test/panel"), is(0L));
        assertThat(
                skipped.entrySet().stream()
                        .filter(e -> e.getKey().startsWith("GET http://site.test/panel?"))
                        .map(Map.Entry::getValue)
                        .collect(Collectors.toList()),
                is(List.of("END_SESSION")));
    }

    // ---------------------------------------------------------------- C4 and payments

    @Test
    void runTogetherWordsAndPaymentsAreNotSent() {
        // C4: lower-case compounds have no separator to split on. Payments are never sent.
        List<String> dangerous =
                List.of(
                        "/deleteitem.php",
                        "/dologout",
                        "/signoutnow",
                        "/removeuser",
                        "/cart/purchase",
                        "/account/pay");
        List<String> hrefs = new ArrayList<>(dangerous);
        hrefs.add("/about");
        hrefs.add("/checkout");
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links(hrefs.toArray(new String[0]))
                                                        + "<form method=\"post\" action=\"/basket\"><input name=\"qty\"><button>Place order</button></form>"
                                                        + "<form method=\"post\" action=\"/funds\"><input name=\"amount\"><button>Transfer</button></form>"))
                        .prefix(
                                "site.test/",
                                r -> page("P", "<p>" + r.path.length() + " page</p>"));
        Crawler c = crawl(site, HOST + "/", config());
        for (String d : dangerous) {
            assertThat(d, site.count("GET http://site.test" + d), is(0L));
        }
        assertThat(site.count("POST http://site.test/basket"), is(0L));
        assertThat(site.count("POST http://site.test/funds"), is(0L));
        assertThat(site.count("GET http://site.test/about"), is(1L));
        Map<String, String> skipped = skipped(c);
        assertThat(skipped.get("GET http://site.test/deleteitem.php"), is("DESTRUCTIVE"));
        assertThat(skipped.get("GET http://site.test/dologout"), is("END_SESSION"));
        assertThat(skipped.get("GET http://site.test/signoutnow"), is("END_SESSION"));
        assertThat(skipped.get("GET http://site.test/removeuser"), is("DESTRUCTIVE"));
        // Decision 9: reading a checkout page is not paying; a GET link needs a commit word.
        assertThat(skipped.get("GET http://site.test/checkout"), is(nullValue()));
        assertThat(site.count("GET http://site.test/checkout"), is(1L));
        assertThat(skipped.get("GET http://site.test/account/pay"), is("PAYMENT"));
        assertThat(skipped.get("GET http://site.test/cart/purchase"), is("PAYMENT"));
        assertThat(skipped.get("POST http://site.test/basket"), is("PAYMENT"));
        assertThat(skipped.get("POST http://site.test/funds"), is("PAYMENT"));
    }

    // ---------------------------------------------------------------- I1, I2

    @Test
    void hostileSitemapsAndScriptsNeitherHangNorKillTheCrawl() {
        // I1: an unclosed <loc> followed by a long run of spaces made the old regex quadratic.
        // I2: a 300 000 character string literal overflowed the stack of the old literal regex.
        String hugeLiteral = "var blob = \"" + "ab".repeat(150_000) + "\"; fetch('/api/items');";
        String sitemap =
                "<?xml version=\"1.0\"?><urlset><url><loc>http://site.test/from-sitemap</loc></url>"
                        + "<loc>"
                        + " ".repeat(200_000)
                        + "</urlset>";
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", "<script>" + hugeLiteral + "</script>"))
                        .route("site.test/sitemap.xml", r -> typed("application/xml", sitemap))
                        .route("site.test/robots.txt", r -> status(404, "no"))
                        .route("site.test/api/items", r -> typed("application/json", "{\"a\":1}"))
                        .route("site.test/from-sitemap", r -> page("Mapped", "<p>mapped</p>"));
        Crawler c =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(20),
                        () -> crawl(site, HOST + "/", config().probeWellKnown(true)));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
        assertThat(site.count("GET http://site.test/api/items"), is(1L));
        assertThat(site.count("GET http://site.test/from-sitemap"), is(1L));
        assertThat(
                gapReasons(c).stream().anyMatch(g -> g.contains("processing failed")), is(false));
    }

    @Test
    void aLeadThatBreaksProcessingCostsOnlyThatLead() {
        // I2 and I6: an exception or a stack overflow while handling one response is an error gap
        // for that lead; the crawl goes on and ends FINISHED.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/boom", "/fine")))
                        .route("site.test/fine", r -> page("Fine", "<p>a perfectly fine page</p>"))
                        .prefix(
                                "site.test/",
                                r -> page("P", "<p>" + r.path.length() + " page</p>"));
        TestIdentity breaking =
                new TestIdentity("customer", site) {
                    @Override
                    public Verdict verify(HttpMessage msg) {
                        if (msg.getRequestHeader().getURI().toString().endsWith("/boom")) {
                            throw new StackOverflowError("deep page");
                        }
                        return super.verify(msg);
                    }
                };
        Crawler c = crawl(site, HOST + "/", config(), breaking);
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
        assertThat(verifiedUrls(c, "customer"), hasItem(HOST + "/fine"));
        assertThat(
                gapReasons(c).stream()
                        .anyMatch(
                                g ->
                                        g.startsWith("error processing failed")
                                                && g.contains("StackOverflowError")),
                is(true));
    }

    @Test
    void aCrawlerFailureIsReportedAsAnErrorNeverAsFinished() {
        // I2: whatever escapes the per-lead guard ends the crawl as "error", with a gap.
        FixtureSite site =
                new FixtureSite().route("site.test/", r -> page("Home", "<p>home page</p>"));
        TestIdentity failing =
                new TestIdentity("customer", site) {
                    @Override
                    public Verdict verify(HttpMessage msg) {
                        throw new AssertionError("broken identity");
                    }
                };
        Crawler c = crawl(site, HOST + "/", config(), failing);
        assertThat(c.isFinished(), is(true));
        assertThat(c.getStopReason(), is(Crawler.StopReason.ERROR));
        assertThat(c.getStopReason().getApiName(), is("error"));
        assertThat(gapReasons(c).stream().anyMatch(g -> g.contains("crawler error")), is(true));
    }

    // ---------------------------------------------------------------- I3

    @Test
    void hostileFieldConstraintsAreBounded() {
        // I3: minlength 2147483647 (out of memory), a pattern that backtracks for ever on long
        // values and a huge number exponent: the form is still filled and sent, quickly.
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
                                                        "<form method=\"post\"><input name=\"title\" minlength=\"2147483647\" pattern=\"(.*a){12}z\">"
                                                                + "<input name=\"code\" pattern=\"a{2147483647}\">"
                                                                + "<input type=\"number\" name=\"n\" min=\"1e999999999\">"
                                                                + "<button>Save</button></form>"));
        assertTimeoutPreemptively(Duration.ofSeconds(20), () -> crawl(site, HOST + "/", config()));
        List<String> bodies = posts(site, "/note");
        assertThat(bodies.size(), greaterThanOrEqualTo(1));
        for (String b : bodies) {
            assertThat(b.length(), lessThanOrEqualTo(1024));
        }
        assertThat(PatternGenerator.generate("a{2147483647}").length(), lessThanOrEqualTo(256));
        assertThat(PatternGenerator.generate("(a{200}){200}"), is(nullValue()));
    }

    // ---------------------------------------------------------------- I4

    @Test
    void stopEndsTheCrawlWhileAResponseIsStillTrickling() throws Exception {
        // I4: /slow never answers (until interrupted). Stop must end the crawl, not wait for it.
        AtomicInteger interrupted = new AtomicInteger();
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/slow")))
                        .route(
                                "site.test/slow",
                                r -> {
                                    try {
                                        Thread.sleep(600_000);
                                    } catch (InterruptedException e) {
                                        interrupted.incrementAndGet();
                                    }
                                    return page("Slow", "<p>late</p>");
                                });
        Crawler c =
                newCrawler(
                        site,
                        HOST + "/",
                        config(),
                        ScopePolicy.origin(url(HOST + "/")),
                        42L,
                        Identity.guest());
        Thread t = new Thread(c::run);
        t.start();
        long until = System.currentTimeMillis() + 10_000;
        while (site.count("GET http://site.test/slow") == 0 && System.currentTimeMillis() < until) {
            Thread.sleep(10);
        }
        c.stop();
        t.join(5_000);
        assertThat(t.isAlive(), is(false));
        assertThat(c.getStopReason(), is(Crawler.StopReason.STOPPED));
        Thread.sleep(200);
        assertThat(interrupted.get(), is(1));
    }

    @Test
    void theDurationBudgetHoldsWhileAResponseIsStillTrickling() throws Exception {
        // I4: the time budget runs out while /slow trickles; the crawl ends with TIME.
        clock = new FakeClock();
        FakeClock time = clock;
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/slow")))
                        .route(
                                "site.test/slow",
                                r -> {
                                    try {
                                        Thread.sleep(600_000);
                                    } catch (InterruptedException e) {
                                        // Cancelled.
                                    }
                                    return page("Slow", "<p>late</p>");
                                });
        Crawler c =
                newCrawler(
                        site,
                        HOST + "/",
                        config().maxDurationMillis(60_000),
                        ScopePolicy.origin(url(HOST + "/")),
                        42L,
                        Identity.guest());
        Thread t = new Thread(c::run);
        t.start();
        long until = System.currentTimeMillis() + 10_000;
        while (site.count("GET http://site.test/slow") == 0 && System.currentTimeMillis() < until) {
            Thread.sleep(10);
        }
        time.tick(120_000);
        t.join(5_000);
        assertThat(t.isAlive(), is(false));
        assertThat(c.getStopReason(), is(Crawler.StopReason.TIME));
    }

    // ---------------------------------------------------------------- I5

    @Test
    void aUrlThatKeepsTimingOutIsTriedTwiceInAll() {
        // I5: other pages answer between the tries, so the host never reaches the consecutive
        // timeout stop; the lead itself gives up after 3 retries.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links(
                                                        "/stuck", "/p1", "/p2", "/p3", "/p4", "/p5",
                                                        "/p6", "/p7", "/p8")))
                        .route("site.test/stuck", r -> FixtureSite.timeout())
                        .prefix("site.test/p", r -> page("P", "<p>" + r.path.charAt(2) + " x</p>"));
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1).maxConsecutiveTimeouts(50));
        assertThat(site.count("GET http://site.test/stuck"), is(2L));
        assertThat(gapReasons(c), hasItem("error timed out 2 times"));
    }

    // ---------------------------------------------------------------- I7

    @Test
    void binaryBodiesAreNotDecodedOrParsed() {
        // I7: a 3 MB PDF that happens to contain an anchor is never decoded, so its "link" is not
        // followed; the HTML page is parsed as before.
        String pdf = "%PDF-1.4 <a href=\"/hidden\">x</a> " + "0".repeat(3 * 1024 * 1024);
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/doc.pdf", "/about")))
                        .route("site.test/doc.pdf", r -> typed("application/pdf", pdf))
                        .route("site.test/about", r -> page("About", links("/team")))
                        .prefix(
                                "site.test/",
                                r -> page("P", "<p>" + r.path.length() + " page</p>"));
        crawl(site, HOST + "/", config());
        assertThat(site.count("GET http://site.test/doc.pdf"), is(1L));
        assertThat(site.count("GET http://site.test/hidden"), is(0L));
        assertThat(site.count("GET http://site.test/team"), is(1L));
        assertThat(Crawler.isTextLike("application/pdf"), is(false));
        assertThat(Crawler.isTextLike("application/vnd.api+json"), is(true));
    }

    // ---------------------------------------------------------------- ID1

    private static FixtureSite byeSite() {
        // /c/bye is a plain page for the guest but ends the customer's session.
        FixtureSite site = new FixtureSite();
        site.route(
                "site.test/login",
                r ->
                        page(
                                "Sign in",
                                "<form method=\"post\" action=\"/login\"><input name=\"username\"><input type=\"password\" name=\"password\"></form>"));
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page("Home", links("/login", "/c/bye"))
                                : page(
                                        "Home",
                                        "<p>Signed in as "
                                                + r.user
                                                + "</p>"
                                                + links("/c/bye", "/c/alpha", "/c/bravo")));
        site.route(
                "site.test/c/bye",
                r -> {
                    if (!r.guest()) {
                        site.endSessionsOf(r.user);
                        return redirect(302, "/");
                    }
                    return page("Bye", "<p>see you later</p>");
                });
        site.prefix(
                "site.test/c/",
                r ->
                        r.guest()
                                ? redirect(302, "/login")
                                : page(
                                        "Member",
                                        "<p>" + new StringBuilder(r.path).reverse() + "</p>"));
        return site;
    }

    @Test
    void theAccessMatrixNeverReplaysWhatEndedTheSession() {
        // ID1: the customer's crawl sent /c/bye twice and marked it END_SESSION. The matrix must
        // not send it a third time as the customer.
        FixtureSite site = byeSite();
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config().threadsPerHost(1), Identity.guest(), customer);
        long byes = site.count("GET http://site.test/c/bye");
        // One by the guest, two by the customer's crawl; the matrix adds none.
        assertThat(byes, is(3L));
        assertThat(
                gapReasons(c).stream().anyMatch(g -> g.contains("access matrix: not requested")),
                is(true));
    }

    @Test
    void theAccessMatrixHonoursRetryAfter() {
        // ID1: the matrix request for /members as the guest is throttled once (Retry-After 5).
        // It must wait and ask again, not record "error".
        clock = new FakeClock();
        FakeClock time = clock;
        AtomicInteger guestTries = new AtomicInteger();
        List<Long> guestTimes = new ArrayList<>();
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                r.guest()
                                                        ? "<p>welcome visitor</p>"
                                                        : "<p>Signed in as "
                                                                + r.user
                                                                + "</p>"
                                                                + links("/members")))
                        .route(
                                "site.test/members",
                                r -> {
                                    if (r.guest()) {
                                        guestTimes.add(time.millis());
                                        if (guestTries.incrementAndGet() == 1) {
                                            FixtureSite.Response t = status(429, "slow down");
                                            t.headers.put("Retry-After", "5");
                                            return t;
                                        }
                                        return status(403, "members only");
                                    }
                                    return page("Members", "<p>member list</p>");
                                });
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c = crawl(site, HOST + "/", config(), Identity.guest(), customer);
        Map<String, Map<String, String>> matrix =
                c.getEvidence().getAccessMatrix().stream()
                        .collect(
                                Collectors.toMap(
                                        Evidence.AccessRow::url, Evidence.AccessRow::cells));
        assertThat(matrix.get(HOST + "/members"), is(notNullValue()));
        assertThat(matrix.get(HOST + "/members").get("guest"), is("denied"));
        assertThat(guestTimes.size(), is(2));
        assertThat(guestTimes.get(1) - guestTimes.get(0), greaterThanOrEqualTo(5000L));
    }

    // ---------------------------------------------------------------- ID2

    @Test
    void aStaleSessionAnswerIsFetchedAgainEvenWithoutATrigger() {
        // The seed decides the order inside the batch. Both orders must occur: the stale plain 200
        // before the response that shows the loss (the batch's first pass) and after it (the
        // epoch check).
        java.util.Set<String> orders = new java.util.TreeSet<>();
        for (long seed = 1; seed <= 12; seed++) {
            String order = staleAnswerRun(seed, false);
            if (order != null) {
                orders.add(order);
            }
        }
        assertThat(orders, is(new java.util.TreeSet<>(List.of("slow-first", "zone-first"))));
    }

    @Test
    void anAnswerThatBreaksTheSessionCheckDoesNotLetAStaleAnswerIn() {
        // ID2 with a hostile page in the same batch: /c/boom breaks the identity's indicator. It
        // costs only its own lead; the batch's other answers are still checked together, so the
        // stale teaser of /c/slow is never recorded, whatever the order inside the batch.
        java.util.Set<String> orders = new java.util.TreeSet<>();
        for (long seed = 1; seed <= 16; seed++) {
            String order = staleAnswerRun(seed, true);
            if (order != null) {
                orders.add(order);
            }
        }
        assertThat(orders, hasItem("slow-first"));
    }

    /**
     * ID2: the session ends at the first member request to /c/zone or /c/slow (that request is
     * already answered as signed out). Signed out, /c/zone redirects to the sign-in page (the loss
     * shows) but /c/slow answers a plain 200 teaser (no redirect, no sign-in form). Sent in one
     * batch, the teaser must be fetched again, never recorded as the customer's state.
     *
     * @return which of /c/zone and /c/slow went first in their shared batch (then the run is
     *     checked), or null if they were not adjacent.
     */
    private String staleAnswerRun(long seed, boolean boom) {
        java.util.concurrent.atomic.AtomicBoolean ended =
                new java.util.concurrent.atomic.AtomicBoolean();
        AtomicInteger memberViews = new AtomicInteger();
        FixtureSite site = new FixtureSite();
        site.route("site.test/login", r -> page("Sign in", "<p>sign in please</p>"));
        site.route(
                "site.test/",
                r ->
                        r.guest()
                                ? page(
                                        "Sign in",
                                        "<form method=\"post\" action=\"/login\"><input name=\"username\"><input type=\"password\" name=\"password\"><button>Sign in</button></form>")
                                : page(
                                        "Home",
                                        "<p>Signed in as "
                                                + r.user
                                                + "</p>"
                                                + (boom
                                                        ? links("/c/zone", "/c/slow", "/c/boom")
                                                        : links("/c/zone", "/c/slow"))));
        site.route(
                "site.test/c/zone",
                r -> {
                    if (!r.guest() && ended.compareAndSet(false, true)) {
                        site.endSessionsOf(r.user);
                        return redirect(302, "/login");
                    }
                    return r.guest()
                            ? redirect(302, "/login")
                            : page("Zone", "<p>the members zone</p>");
                });
        site.route(
                "site.test/c/slow",
                r -> {
                    if (!r.guest() && ended.compareAndSet(false, true)) {
                        site.endSessionsOf(r.user);
                        return page("Teaser", "<p>join us to read the rest</p>");
                    }
                    if (r.guest()) {
                        return page("Teaser", "<p>join us to read the rest</p>");
                    }
                    memberViews.incrementAndGet();
                    return page("Slow", "<p>the members only long read</p>");
                });
        site.route("site.test/c/boom", r -> page("Boom", "<p>a very deep page</p>"));
        site.prefix("site.test/c/", r -> status(404, "<html>none</html>"));
        TestIdentity customer =
                new TestIdentity("customer", site) {
                    @Override
                    public Verdict verify(HttpMessage msg) {
                        if (msg.getRequestHeader().getURI().toString().endsWith("/c/boom")) {
                            throw new StackOverflowError("deep page");
                        }
                        return super.verify(msg);
                    }
                };
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().threadsPerHost(boom ? 3 : 2),
                        ScopePolicy.origin(url(HOST + "/")),
                        seed,
                        customer);
        assertThat("seed " + seed, c.getStopReason(), is(Crawler.StopReason.FINISHED));
        List<String> log = c.getRequestLog();
        int zone = log.indexOf("customer GET http://site.test/c/zone");
        int slow = log.indexOf("customer GET http://site.test/c/slow");
        String order;
        if (zone >= 0 && slow == zone + 1) {
            order = "zone-first";
        } else if (slow >= 0 && zone == slow + 1) {
            order = "slow-first";
        } else {
            return null;
        }
        assertThat(ended.get(), is(true));
        assertThat(
                "seed " + seed + " " + order + " " + log,
                memberViews.get(),
                greaterThanOrEqualTo(1));
        // The teaser is never the customer's state: /c/slow is recorded once, from the member view.
        assertThat(
                "seed " + seed + " " + order,
                verifiedUrls(c, "customer").stream()
                        .filter(u -> u.equals(HOST + "/c/slow"))
                        .count(),
                is(1L));
        return order;
    }

    // ---------------------------------------------------------------- ID5

    @Test
    void theGuestCannotSpendTheWholeBudget() {
        // ID5: an endless public site for the guest; the customer still gets its share.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                (r.guest()
                                                                ? ""
                                                                : "<p>Signed in as "
                                                                        + r.user
                                                                        + "</p>")
                                                        + links(
                                                                "/s/a0", "/s/b0", "/s/c0", "/s/d0",
                                                                "/s/e0", "/s/f0")))
                        .prefix(
                                "site.test/s/",
                                r -> {
                                    String p = r.path.substring(3);
                                    return page(
                                            "S",
                                            "<p>"
                                                    + new StringBuilder(p).reverse()
                                                    + " zz</p>"
                                                    + links("/s/" + p + "x", "/s/" + p + "y"));
                                });
        TestIdentity customer = new TestIdentity("customer", site);
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().maxRequests(30).templateCap(1000).noNewShapeStop(1000),
                        Identity.guest(),
                        customer);
        long guest = site.requests().stream().filter(FixtureSite.Request::guest).count();
        long cust = site.requests().stream().filter(r -> !r.guest()).count();
        assertThat(guest, lessThanOrEqualTo(11L));
        assertThat(cust, greaterThan(5L));
        assertThat(c.getRequestCount(), lessThanOrEqualTo(30));
    }

    // ---------------------------------------------------------------- lower

    @Test
    void retryAfterOverflowsSaturateAndDatesUseTheGivenClock() {
        assertThat(Crawler.retryAfterMillis("99999999999999999999", 0), is(Long.MAX_VALUE));
        assertThat(Crawler.retryAfterMillis("9223372036854776", 0), is(Long.MAX_VALUE));
        assertThat(Crawler.retryAfterMillis("-5", 0), is(-1L));
        long now = 1_700_000_000_000L;
        String date =
                java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME.format(
                        java.time.Instant.ofEpochMilli(now + 7000)
                                .atZone(java.time.ZoneOffset.UTC));
        assertThat(Crawler.retryAfterMillis(date, now), is(7000L));
    }

    @Test
    void softNotFoundBaselinesAreSharedByDirectoryTemplate() {
        // Lower: /user/1/ and /user/2/ ... are one directory template, so one probe, not one per
        // id.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                links(
                                                        "/user/1/info",
                                                        "/user/2/info",
                                                        "/user/3/info",
                                                        "/user/4/info")))
                        .prefix(
                                "site.test/user/",
                                r ->
                                        page(
                                                "User",
                                                "<p>"
                                                        + new StringBuilder(r.path).reverse()
                                                        + "</p>"));
        crawl(site, HOST + "/", config());
        long probes = site.arrivals().stream().filter(a -> a.endsWith("-wz")).count();
        assertThat(probes, lessThanOrEqualTo(2L));
    }
}
