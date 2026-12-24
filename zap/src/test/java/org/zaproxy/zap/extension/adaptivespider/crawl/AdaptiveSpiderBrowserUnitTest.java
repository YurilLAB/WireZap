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
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.links;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.typed;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;

/**
 * The browser source with a real headless Chromium: what a page's scripts show is crawled, and
 * nothing the scripts would change, end or send elsewhere reaches the site.
 *
 * <p>Needs Chrome, Chromium or Edge (on the PATH, or named by {@code WIREZAP_TEST_BROWSER}).
 */
class AdaptiveSpiderBrowserUnitTest extends CrawlTestBase {

    private static String program;

    @BeforeAll
    static void findBrowser() throws Exception {
        String configured = System.getenv("WIREZAP_TEST_BROWSER");
        program = BrowserOptions.findBrowser(configured == null ? "" : configured);
        if (program == null) {
            // Playwright's Chromium, where it is installed.
            Path root = Path.of("/opt/pw-browsers");
            if (Files.isDirectory(root)) {
                try (Stream<Path> dirs = Files.list(root)) {
                    for (Path d : dirs.sorted().collect(Collectors.toList())) {
                        Path chrome = d.resolve("chrome-linux64").resolve("chrome");
                        if (d.getFileName().toString().startsWith("chromium-")
                                && Files.isExecutable(chrome)) {
                            program = chrome.toString();
                        }
                    }
                }
            }
        }
    }

    private static final String APP_JS =
            """
            document.addEventListener('DOMContentLoaded', () => {
              const out = document.getElementById('out');
              const add = (href, text) => {
                const a = document.createElement('a');
                a.href = href;
                a.textContent = text;
                out.appendChild(a);
              };
              // Paths are built, so reading the script without running it finds none.
              const p = (...parts) => '/' + parts.join('/');
              document.getElementById('load').addEventListener('click', () => {
                fetch(p('api', 'items')).then((r) => r.json())
                    .then((items) => items.forEach((i) => add(p('item', i.id), i.name)));
              });
              document.getElementById('remove').addEventListener('click', () => {
                if (confirm('Remove the first item?')) {
                  fetch(p('api', 'items', '1'), {method: 'DELETE'});
                }
              });
              document.getElementById('leave').addEventListener('click', () => {
                fetch(p('log' + 'out'));
              });
              document.body.addEventListener('click', (e) => {
                if (e.target.classList.contains('nav-settings')) {
                  history.pushState({}, '', p('spa', 'settings'));
                }
              });
              document.getElementById('next').addEventListener('click', () => {
                location.href = p('ne' + 'xt');
              });
              document.getElementById('save').addEventListener('click', () => {
                fetch(p('api', 'notes'), {method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({text: document.getElementById('note').value})});
              });
              const form = document.createElement('form');
              form.action = p('sea' + 'rch');
              form.innerHTML = '<input name="q"><button>Find</button>';
              out.appendChild(form);
              const route = () => {
                if (location.hash === '#/reports') {
                  fetch(p('api', 'reports')).then((r) => r.json())
                      .then((rs) => rs.forEach((r) => add(r.href, r.title)));
                }
              };
              window.addEventListener('hashchange', route);
              route();
              navigator.sendBeacon(p('track'), 'loaded');
              try { new WebSocket('ws://site.test' + p('socket')); } catch (e) {}
            });
            """;

    private static final String HOME =
            "<script src=\"/static/app.js\"></script>"
                    + "<script src=\"http://cdn.other.test/lib.js\"></script>"
                    + "<img src=\"/img/logo.png\" alt=\"\">"
                    + "<a href=\"/about\">About</a> <a href=\"#/reports\">Reports</a>"
                    + "<button id=\"load\">Show items</button>"
                    + "<button id=\"remove\">Remove first</button>"
                    + "<button id=\"leave\">Leave</button>"
                    + "<span class=\"nav-settings\" style=\"cursor: pointer\">Settings</span>"
                    + "<button id=\"next\">Next</button>"
                    + "<input id=\"note\" name=\"note\"><button id=\"save\">Save note</button>"
                    + "<div id=\"out\"></div>";

    private static FixtureSite shop() {
        return new FixtureSite()
                .route("site.test/", r -> page("Shop", HOME))
                .route("site.test/static/app.js", r -> typed("text/javascript", APP_JS))
                .route(
                        "site.test/api/items",
                        r -> typed("application/json", "[{\"id\":7,\"name\":\"Rope\"}]"))
                .route(
                        "site.test/api/reports",
                        r ->
                                typed(
                                        "application/json",
                                        "[{\"href\":\"/reports/annual\",\"title\":\"Annual\"}]"))
                .route("site.test/item/7", r -> page("Rope", "<p>rope</p>"))
                .route("site.test/reports/annual", r -> page("Annual", "<p>report</p>"))
                .route("site.test/spa/settings", r -> page("Settings", "<p>settings</p>"))
                .route("site.test/next", r -> page("Next", "<p>next</p>"))
                .route("site.test/search", r -> page("Results", "<p>none</p>"))
                .route("site.test/about", r -> page("About", "<p>about</p>"))
                .route("site.test/logout", r -> page("Bye", "<p>signed out</p>"))
                .route("site.test/track", r -> page("Tracked", ""))
                .route("site.test/api/notes", r -> page("Saved", ""))
                .route("site.test/api/items/1", r -> page("Removed", ""));
    }

    private CrawlConfig.Builder withBrowser() {
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        // The lab runs these as root: they test the crawl, not where the sandbox can run.
        return config().actionPolicy(ActionPolicy.DEFAULT)
                .browser(BrowserOptions.of(program).withNoSandboxAllowed());
    }

    private static List<String> arrivals(FixtureSite site) {
        return site.arrivals();
    }

    @Test
    void whatThePagesScriptsShowIsCrawledAndNothingTheyWouldChangeIsSent() {
        FixtureSite site = shop();
        Crawler c = crawl(site, HOST + "/", withBrowser());
        List<String> arrived = arrivals(site);
        // Found only by running the page: a script's read, links its answer built, a history
        // route, a navigation a button makes, a form the script built, a client-side route.
        assertThat(arrived, hasItem("GET http://site.test/api/items"));
        assertThat(arrived, hasItem("GET http://site.test/item/7"));
        assertThat(arrived, hasItem("GET http://site.test/spa/settings"));
        assertThat(arrived, hasItem("GET http://site.test/next"));
        assertThat(arrived, hasItem("GET http://site.test/api/reports"));
        assertThat(arrived, hasItem("GET http://site.test/reports/annual"));
        assertThat(
                arrived.stream().anyMatch(a -> a.startsWith("GET http://site.test/search?q=")),
                is(true));
        // Never sent: changes, the sign-out, the beacon, the socket, images, other hosts.
        assertThat(
                arrived.stream().filter(a -> !a.startsWith("GET ")).collect(Collectors.toList()),
                is(empty()));
        assertThat(arrived, not(hasItem("GET http://site.test/logout")));
        assertThat(arrived, not(hasItem("GET http://site.test/track")));
        assertThat(arrived, not(hasItem("GET http://site.test/socket")));
        assertThat(arrived, not(hasItem("GET http://site.test/img/logo.png")));
        assertThat(
                arrived.stream().filter(a -> a.contains("other.test")).collect(Collectors.toList()),
                is(empty()));
        // What the browser fetched for the page is the crawl's lead too: fetched once.
        assertThat(
                arrived.stream().filter("GET http://site.test/api/items"::equals).count(), is(1L));
        assertThat(
                arrived.stream().filter("GET http://site.test/static/app.js"::equals).count(),
                is(1L));
        // The refused requests are attack surface, with what they would have sent.
        Map<String, Evidence.Observed> observed =
                c.getEvidence().getObserved().stream()
                        .collect(
                                Collectors.toMap(
                                        o -> o.method() + " " + o.url(), o -> o, (a, b) -> a));
        assertThat(
                observed.get("DELETE http://site.test/api/items/1").riskClass(),
                is(RiskClass.DESTRUCTIVE.name()));
        Evidence.Observed notes = observed.get("POST http://site.test/api/notes");
        assertThat(notes.contentType(), is("application/json"));
        assertThat(notes.body(), is("{\"text\":\"WireZap\"}"));
        assertThat(
                observed.get("GET http://site.test/logout").riskClass(),
                is(RiskClass.END_SESSION.name()));
        Map<String, Object> stats = c.getBrowserStats();
        assertThat((Integer) stats.get("pages"), greaterThan(0));
        assertThat((Integer) stats.get("events"), greaterThanOrEqualTo(6));
        assertThat((Integer) stats.get("routes"), greaterThanOrEqualTo(1));
        assertThat((Integer) stats.get("navigations"), greaterThanOrEqualTo(1));
        assertThat((Integer) stats.get("outOfScope"), greaterThanOrEqualTo(1));
        assertThat(stats.get("stopped"), is(""));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
    }

    @Test
    void aScriptsRequestIsSentOnAuthorityAsThePageSentIt() {
        // Before, only a POST with a media type could be sent: the DELETE a script makes was
        // "not sent: no request to send: only the URL of this DELETE is known".
        FixtureSite site = shop();
        Crawler c = crawl(site, HOST + "/", withBrowser());
        Evidence.Observed delete =
                c.getEvidence().getObserved().stream()
                        .filter(o -> "DELETE".equals(o.method()))
                        .findFirst()
                        .orElseThrow();
        Evidence.Observed notes =
                c.getEvidence().getObserved().stream()
                        .filter(o -> o.url().endsWith("/api/notes"))
                        .findFirst()
                        .orElseThrow();
        List<Evidence.Authorised> outcomes =
                c.sendObserved(
                        EnumSet.of(RiskClass.CHANGE, RiskClass.DESTRUCTIVE),
                        Set.of(delete.id(), notes.id()));
        assertThat(
                outcomes.stream().map(Evidence.Authorised::outcome).collect(Collectors.toList()),
                contains("sent", "sent"));
        List<FixtureSite.Request> sent =
                site.requests().stream()
                        .filter(r -> !"GET".equals(r.method))
                        .collect(Collectors.toList());
        assertThat(
                sent.stream().map(FixtureSite.Request::toString).collect(Collectors.toList()),
                contains("DELETE site.test/api/items/1", "POST site.test/api/notes"));
        assertThat(sent.get(0).body, is(""));
        assertThat(sent.get(1).body, is("{\"text\":\"WireZap\"}"));
        assertThat(sent.get(1).headers.get("content-type"), is("application/json"));
    }

    @Test
    void controlsAClickRemovedAreReachedByLoadingThePageAgain() {
        // On the home page the first button replaces the panel that holds the second. On the
        // tools page the lost button is in a menu that a first click opens: two steps.
        // The links are only in base64, so no reading of the scripts finds them.
        String show =
                "<script>function show(html) {"
                        + " document.getElementById('app').innerHTML = html; }</script>";
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                show
                                                        + "<div id=app>"
                                                        + "<button onclick=\"show('<p>Overview</p>')\">"
                                                        + "Overview</button>"
                                                        + "<button onclick=\"show('<a href=' +"
                                                        + " atob('L3JlcG9ydHMvbW9udGhseQ==') + '>Monthly</a>')\">"
                                                        + "Reports</button>"
                                                        + "</div><a href=/tools>Tools</a>"))
                        .route(
                                "site.test/tools",
                                r ->
                                        page(
                                                "Tools",
                                                show
                                                        + "<script>function menu() {"
                                                        + " const m = document.createElement('span');"
                                                        + " m.innerHTML = '<button onclick=\"archive()\">"
                                                        + "Archive</button><button onclick=\"exportIt()\">"
                                                        + "Export</button>';"
                                                        + " document.getElementById('app').appendChild(m); }"
                                                        + " function archive() { show('<p>Archived</p>'); }"
                                                        + " function exportIt() {"
                                                        + " show('<a href=' + atob('L2RlZXAvZXhwb3J0')"
                                                        + " + '>Export</a>'); }"
                                                        + "</script><div id=app>"
                                                        + "<button onclick=\"menu()\">Menu</button></div>"))
                        .prefix("site.test/", r -> page("Page", "<p>p</p>"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        assertThat(site.arrivals(), hasItem("GET http://site.test/reports/monthly"));
        assertThat(site.arrivals(), hasItem("GET http://site.test/deep/export"));
        // The pages loaded again were answered from what the crawl had: no second request.
        assertThat(
                site.arrivals().stream().filter("GET http://site.test/"::equals).count(), is(1L));
        assertThat(
                site.arrivals().stream().filter("GET http://site.test/tools"::equals).count(),
                is(1L));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
    }

    @Test
    void headersThatWouldMakeTheGetAnotherRequestStayInTheBrowser() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<script>fetch('/api/' + 'list', {headers: {"
                                                        + "'X-HTTP-Method-Override': 'DELETE',"
                                                        + "'X-Original-URL': '/admin/purge',"
                                                        + "'X-Forwarded-For': '127.0.0.1',"
                                                        + "'Authorization': 'Bearer forged',"
                                                        + "'X-CSRF-Token': 'from-the-page'}});"
                                                        + "</script>"))
                        .route("site.test/api/list", r -> typed("application/json", "[]"));
        crawl(site, HOST + "/", withBrowser());
        FixtureSite.Request list =
                site.requests().stream()
                        .filter(r -> r.path.equals("/api/list"))
                        .findFirst()
                        .orElseThrow();
        assertThat(list.method, is("GET"));
        assertThat(list.headers.get("x-csrf-token"), is("from-the-page"));
        assertThat(list.headers.containsKey("x-http-method-override"), is(false));
        assertThat(list.headers.containsKey("x-original-url"), is(false));
        assertThat(list.headers.containsKey("x-forwarded-for"), is(false));
        assertThat(list.headers.containsKey("authorization"), is(false));
    }

    @Test
    void anEndlessFeedIsFetchedOnlyUpToThePagesCap() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Feed",
                                                "<script>let n = 0; const more = () =>"
                                                        + " fetch('/api/feed?page=' + (n++))"
                                                        + ".then(() => setTimeout(more, 0));"
                                                        + " more();</script>"))
                        // Each page of the feed is new content, as a real feed's pages are.
                        .prefix(
                                "site.test/api/feed",
                                r -> typed("application/json", "[" + r.param("page") + "]"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        long feed = site.arrivals().stream().filter(a -> a.contains("/api/feed")).count();
        assertThat(feed, greaterThan(10L));
        assertThat(
                feed,
                org.hamcrest.Matchers.lessThanOrEqualTo(
                        (long) Crawler.MAX_BROWSER_FETCHES_PER_PAGE));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(g -> g.reason().contains("requests fetched for the page")),
                is(true));
    }

    @Test
    void aPageIsNotQuietWhileTheCrawlFetchesWhatItAskedFor() {
        // Given: a feed whose server takes longer than the quiet time to answer each page.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Slow feed",
                                                "<script>let n = 0; const more = () =>"
                                                        + " fetch('/api/feed?page=' + (n++))"
                                                        + ".then(() => setTimeout(more, 0));"
                                                        + " more();</script>"))
                        .prefix(
                                "site.test/api/feed",
                                r -> {
                                    try {
                                        Thread.sleep(BrowserSource.QUIET_MILLIS + 100);
                                    } catch (InterruptedException e) {
                                        Thread.currentThread().interrupt();
                                    }
                                    return typed("application/json", "[" + r.param("page") + "]");
                                });
        // When
        crawl(site, HOST + "/", withBrowser());
        // Then: the page asked for the next page as soon as it had one, so it was not quiet.
        long feed = site.arrivals().stream().filter(a -> a.contains("/api/feed")).count();
        assertThat(feed, greaterThan(10L));
    }

    @Test
    void onlyHarmlessHeadersOfThePageAreForwarded() {
        for (String h :
                List.of(
                        "Accept",
                        "accept-language",
                        "X-Requested-With",
                        "X-CSRF-Token",
                        "X-XSRF-TOKEN",
                        "X-Api-Version")) {
            assertThat(h, Crawler.forwarded(h), is(true));
        }
        for (String h :
                List.of(
                        "Cookie",
                        "Authorization",
                        "Host",
                        "Content-Type",
                        "X-HTTP-Method-Override",
                        "X-HTTP-Method",
                        "X-Method-Override",
                        "X-Original-URL",
                        "X-Rewrite-URL",
                        "X-Forwarded-For",
                        "X-Forwarded-Host",
                        "X-Forwarded-Proto",
                        "X-Host",
                        "X-Real-IP",
                        "X-Client-IP",
                        "X-ZAP-Scan-ID",
                        " x-http-method-override ")) {
            assertThat(h, Crawler.forwarded(h), is(false));
        }
    }

    @Test
    void whatTheSourceDoesNotAnswerNeverLeavesTheBrowser() throws Exception {
        // A real listener on loopback: a WebSocket, an image in a frame the source does not see,
        // or anything else the browser tried by itself would connect to it.
        try (java.net.ServerSocket listener =
                new java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress())) {
            listener.setSoTimeout(200);
            java.util.concurrent.atomic.AtomicInteger connections =
                    new java.util.concurrent.atomic.AtomicInteger();
            Thread acceptor =
                    new Thread(
                            () -> {
                                while (!listener.isClosed()) {
                                    try {
                                        listener.accept().close();
                                        connections.incrementAndGet();
                                    } catch (java.io.IOException e) {
                                        // Timeout or closed.
                                    }
                                }
                            });
            acceptor.setDaemon(true);
            acceptor.start();
            String direct = "127.0.0.1:" + listener.getLocalPort();
            FixtureSite site =
                    new FixtureSite()
                            .route(
                                    "site.test/",
                                    r ->
                                            page(
                                                    "Home",
                                                    "<script>new WebSocket('ws://"
                                                            + direct
                                                            + "/socket');"
                                                            + "new EventSource('http://"
                                                            + direct
                                                            + "/events');"
                                                            + "fetch('http://"
                                                            + direct
                                                            + "/api', {mode: 'no-cors'});"
                                                            + "</script><img src=\"http://"
                                                            + direct
                                                            + "/pixel.gif\">"
                                                            + "<iframe src=\"http://"
                                                            + direct
                                                            + "/frame\"></iframe>"));
            Crawler c = crawl(site, HOST + "/", withBrowser());
            assertThat(c.getBrowserStats().get("pages"), is(1));
            assertThat(connections.get(), is(0));
        }
    }

    @Test
    void aPageThatNavigatesLaterIsNotTakenForTheNextPage() {
        // B1: page A leaves for /x-after 1.5 s after it settled. Page B runs in the browser after
        // a slow page, by when A's navigation waits in the queue: it must not be answered with B,
        // nor B read at A's address. B's script builds a link from where it is.
        FixtureSite site =
                new FixtureSite()
                        .route("site.test/", r -> page("Home", links("/a")))
                        .route(
                                "site.test/a",
                                r ->
                                        page(
                                                "A",
                                                "<script>setTimeout(() => fetch('/late-' +"
                                                        + " 'from-a'), 1200); setTimeout(() =>"
                                                        + " location.href = '/x-' + 'after',"
                                                        + " 1500);</script>"
                                                        + links("/slow")))
                        .route(
                                "site.test/slow",
                                r -> {
                                    try {
                                        Thread.sleep(2500);
                                    } catch (InterruptedException e) {
                                        Thread.currentThread().interrupt();
                                    }
                                    return page("Slow", links("/b"));
                                })
                        .route(
                                "site.test/b",
                                r ->
                                        page(
                                                "B",
                                                "<div id=\"x\"></div><script>const a ="
                                                        + " document.createElement('a'); a.href ="
                                                        + " location.pathname + '/ch' + 'ild';"
                                                        + " document.getElementById('x')"
                                                        + ".appendChild(a);</script>"))
                        .prefix("site.test/b/", r -> page("Child", "<p>child</p>"))
                        .prefix("site.test/x-after", r -> page("After", "<p>after</p>"));
        Crawler c = crawl(site, HOST + "/", withBrowser().threadsPerHost(1));
        List<String> arrived = arrivals(site);
        assertThat(arrived, hasItem("GET http://site.test/b/child"));
        assertThat(arrived.stream().noneMatch(a -> a.contains("/x-after/child")), is(true));
        assertThat(arrived.stream().noneMatch(a -> a.contains("/late-from-a")), is(true));
        assertThat((Integer) c.getBrowserStats().get("pages"), greaterThanOrEqualTo(2));
    }

    @Test
    void recordsAskedForOneByOneAreNotTakenForPolling() {
        // B4: the page reads six records in turn; the first three are denied alike. Only the
        // record ID changes: that is not a poll, so the rest are still asked for.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<div id=\"x\"></div><script>(async () => {"
                                                        + " for (let id = 1; id <= 6; id++) {"
                                                        + " await fetch('/api/' + 'detail?id=' + id); }"
                                                        + " const a = document.createElement('a');"
                                                        + " a.href = '/after-' + 'details';"
                                                        + " document.getElementById('x').appendChild(a);"
                                                        + " })();</script>"))
                        .prefix(
                                "site.test/api/detail",
                                r ->
                                        r.params.get("id") != null
                                                        && Integer.parseInt(r.params.get("id")) <= 3
                                                ? FixtureSite.status(403, "{}")
                                                : typed("application/json", "{\"id\": 1}"))
                        .route("site.test/after-details", r -> page("After", "<p>after</p>"));
        crawl(site, HOST + "/", withBrowser());
        List<String> arrived = arrivals(site);
        for (int id = 1; id <= 6; id++) {
            assertThat(arrived, hasItem("GET http://site.test/api/detail?id=" + id));
        }
        assertThat(arrived, hasItem("GET http://site.test/after-details"));
    }

    @Test
    void pagesASessionLikeNameTellsApartRunInTheBrowser() {
        // U2: the schedule shows sid names talks; each talk's script asks for its own slides,
        // and the browser loads each talk as the page it is.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Schedule", links("/talk?sid=1", "/talk?sid=2")))
                        .route(
                                "site.test/talk",
                                r ->
                                        page(
                                                "Talk " + r.params.get("sid"),
                                                "<script>fetch('/api/' + 'slides-"
                                                        + r.params.get("sid")
                                                        + "');</script>"))
                        .prefix("site.test/api/", r -> typed("application/json", "{}"));
        crawl(site, HOST + "/", withBrowser());
        List<String> arrived = arrivals(site);
        assertThat(arrived, hasItem("GET http://site.test/api/slides-1"));
        assertThat(arrived, hasItem("GET http://site.test/api/slides-2"));
    }

    @Test
    void theBrowserDoesNotStartWithoutItsSandboxUnlessAllowed() throws Exception {
        List<Boolean> started = new ArrayList<>();
        BrowserSource.Starter starter =
                noSandbox -> {
                    started.add(noSandbox);
                    return null;
                };
        // As root on Linux the sandbox cannot run: without the option nothing starts.
        IOException e =
                assertThrows(IOException.class, () -> BrowserSource.launch(true, false, starter));
        assertThat(e.getMessage(), containsString("adaptiveSpider.browser.allowNoSandbox"));
        assertThat(started, is(empty()));
        BrowserSource.launch(true, true, starter);
        assertThat(started, is(List.of(true)));
        // Elsewhere it starts in its sandbox.
        started.clear();
        BrowserSource.launch(false, false, starter);
        assertThat(started, is(List.of(false)));
        // A sandbox that cannot start is not dropped without the option.
        BrowserSource.Starter noUsableSandbox =
                noSandbox -> {
                    started.add(noSandbox);
                    if (!noSandbox) {
                        throw new IOException("No usable sandbox!");
                    }
                    return null;
                };
        started.clear();
        e =
                assertThrows(
                        IOException.class,
                        () -> BrowserSource.launch(false, false, noUsableSandbox));
        assertThat(e.getMessage(), containsString("No usable sandbox!"));
        assertThat(e.getMessage(), containsString("adaptiveSpider.browser.allowNoSandbox"));
        assertThat(started, is(List.of(false)));
        started.clear();
        BrowserSource.launch(false, true, noUsableSandbox);
        assertThat(started, is(List.of(false, true)));
        // Another failure is not taken for the sandbox's.
        BrowserSource.Starter broken =
                noSandbox -> {
                    throw new IOException("no such program");
                };
        e = assertThrows(IOException.class, () -> BrowserSource.launch(false, true, broken));
        assertThat(e.getMessage(), is("no such program"));
        // The options keep the browser in its sandbox by default.
        assertThat(BrowserOptions.of("chrome").allowNoSandbox(), is(false));
        assertThat(BrowserOptions.of("chrome").withNoSandboxAllowed().allowNoSandbox(), is(true));
    }

    @Test
    void aBrowserWithoutItsSandboxIsReportedAsARisk() {
        // The crawl's report says so, not only the log.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r -> page("Home", "<script>document.title = 'x';</script>"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        boolean unsandboxed =
                c.getEvidence().getGaps().stream()
                        .anyMatch(
                                g ->
                                        g.kind().equals("risk")
                                                && g.reason().contains("without its sandbox"));
        boolean root =
                System.getProperty("os.name", "")
                                .toLowerCase(java.util.Locale.ROOT)
                                .contains("linux")
                        && "root".equals(System.getProperty("user.name"));
        if (root) {
            assertThat(unsandboxed, is(true));
        }
    }

    @Test
    void pollingIsToldFromRecordsByTheNameThatChanges() {
        assertThat(
                BrowserSource.namesIdentifyARecord(
                        "http://a.test/api/detail?id=1", "http://a.test/api/detail?id=2"),
                is(true));
        assertThat(
                BrowserSource.namesIdentifyARecord(
                        "http://a.test/p?productId=1&x=a", "http://a.test/p?productId=2&x=a"),
                is(true));
        assertThat(
                BrowserSource.namesIdentifyARecord(
                        "http://a.test/p?item_id=1", "http://a.test/p?item_id=9"),
                is(true));
        assertThat(
                BrowserSource.namesIdentifyARecord(
                        "http://a.test/p?slug=a", "http://a.test/p?slug=b"),
                is(true));
        // A counter, a time or a buster is a poll's.
        assertThat(
                BrowserSource.namesIdentifyARecord(
                        "http://a.test/api/ping?t=1", "http://a.test/api/ping?t=2"),
                is(false));
        assertThat(
                BrowserSource.namesIdentifyARecord(
                        "http://a.test/s?id=5&_=1", "http://a.test/s?id=5&_=2"),
                is(false));
        assertThat(
                BrowserSource.namesIdentifyARecord(
                        "http://a.test/s?id=1&t=1", "http://a.test/s?id=2&t=2"),
                is(false));
        assertThat(
                BrowserSource.namesIdentifyARecord(
                        "http://a.test/s?paid=1", "http://a.test/s?paid=2"),
                is(false));
    }

    @Test
    void webRtcSendsNothingPastTheInterception() throws Exception {
        // B2: STUN goes over UDP, past the request interception and the refusing proxy.
        assertWebRtcSendsNothing("window.RTCPeerConnection || window.webkitRTCPeerConnection");
    }

    @Test
    void webRtcOfAFrameMadeByTheScriptSendsNothingEither() throws Exception {
        // The constructor taken from a frame the script just made, before that frame loaded
        // anything: a known way past scripts that are added to each new document.
        assertWebRtcSendsNothing(
                "(() => { const f = document.createElement('iframe');"
                        + " document.body.appendChild(f);"
                        + " return f.contentWindow.RTCPeerConnection; })()");
    }

    @Test
    void webRtcOfAnotherRealmOfThePageSendsNothing() throws Exception {
        // The other ways a page could reach a WebRTC constructor: a window it opens, a frame
        // written from a string, and a frame inside a frame.
        assertWebRtcSendsNothing(
                "(() => { const w = window.open('about:blank'); return w && w.RTCPeerConnection; })()");
        assertWebRtcSendsNothing(
                "(() => { const f = document.createElement('iframe'); f.srcdoc = '<p>x</p>';"
                        + " document.body.appendChild(f); return f.contentWindow.RTCPeerConnection;"
                        + " })()");
        assertWebRtcSendsNothing(
                "(() => { const f = document.createElement('iframe');"
                        + " document.body.appendChild(f);"
                        + " const g = f.contentDocument.createElement('iframe');"
                        + " f.contentDocument.body.appendChild(g);"
                        + " return g.contentWindow.RTCPeerConnection; })()");
    }

    @Test
    void theBrowserKeepsWebRtcOffTheNetworkWhenThePageStillHasIt() throws Exception {
        // The second layer alone: the page keeps its WebRTC, the browser's own setting holds.
        BrowserSource.guardWebRtc = false;
        try {
            assertWebRtcSendsNothing("window.RTCPeerConnection");
        } finally {
            BrowserSource.guardWebRtc = true;
        }
    }

    @Test
    void withNeitherLayerWebRtcReachesTheLocalServer() throws Exception {
        // What the tests above would not notice if the page never sent STUN: here it does.
        BrowserSource.guardWebRtc = false;
        CdpBrowser.webRtcPolicy = false;
        try {
            assertThat(webRtcDatagrams("window.RTCPeerConnection"), greaterThan(0));
        } finally {
            BrowserSource.guardWebRtc = true;
            CdpBrowser.webRtcPolicy = true;
        }
    }

    private void assertWebRtcSendsNothing(String constructor) throws Exception {
        assertThat(webRtcDatagrams(constructor), is(0));
    }

    /** STUN packets a page sends to a local server with the WebRTC constructor it is given. */
    private int webRtcDatagrams(String constructor) throws Exception {
        // B2: STUN goes over UDP, past the request interception and the refusing proxy.
        try (java.net.DatagramSocket stun = new java.net.DatagramSocket(0)) {
            stun.setSoTimeout(300);
            int port = stun.getLocalPort();
            List<String> servers = new java.util.ArrayList<>();
            servers.add("stun:127.0.0.1:" + port);
            for (java.net.NetworkInterface nic :
                    java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())) {
                for (java.net.InetAddress a : java.util.Collections.list(nic.getInetAddresses())) {
                    if (a instanceof java.net.Inet4Address && !a.isLoopbackAddress()) {
                        servers.add("stun:" + a.getHostAddress() + ":" + port);
                    }
                }
            }
            String ice =
                    servers.stream()
                            .map(s -> "{urls: '" + s + "'}")
                            .collect(Collectors.joining(","));
            java.util.concurrent.atomic.AtomicInteger datagrams =
                    new java.util.concurrent.atomic.AtomicInteger();
            Thread receiver =
                    new Thread(
                            () -> {
                                byte[] buf = new byte[1500];
                                while (!stun.isClosed()) {
                                    try {
                                        stun.receive(new java.net.DatagramPacket(buf, buf.length));
                                        datagrams.incrementAndGet();
                                    } catch (java.io.IOException e) {
                                        // Timeout or closed.
                                    }
                                }
                            });
            receiver.setDaemon(true);
            receiver.start();
            FixtureSite site =
                    new FixtureSite()
                            .route(
                                    "site.test/",
                                    r ->
                                            page(
                                                    "Home",
                                                    "<script>try {"
                                                            + "const pc = new ("
                                                            + constructor
                                                            + ")({iceServers: ["
                                                            + ice
                                                            + "]});"
                                                            + "pc.createDataChannel('x');"
                                                            + "pc.createOffer().then(o =>"
                                                            + " pc.setLocalDescription(o));"
                                                            + "} catch (e) {}"
                                                            + "fetch('/sl' + 'ow');</script>"))
                            .route(
                                    "site.test/slow",
                                    r -> {
                                        try {
                                            Thread.sleep(2000);
                                        } catch (InterruptedException e) {
                                            Thread.currentThread().interrupt();
                                        }
                                        return typed("application/json", "{}");
                                    });
            Crawler c = crawl(site, HOST + "/", withBrowser());
            Thread.sleep(1000);
            assertThat(c.getBrowserStats().get("pages"), is(1));
            return datagrams.get();
        }
    }

    /**
     * A step of a wizard whose proof and next step are shown only to a tab holding the step before.
     * The proof's path is split so that no reader of the script finds it.
     */
    private static FixtureSite.Response step(int k) {
        return page(
                "Step " + k,
                "<div id=\"x\"></div><script>if (sessionStorage.getItem('s"
                        + (k - 1)
                        + "')) { document.getElementById('x').innerHTML = '<a href=\"/pr' + 'oof"
                        + k
                        + "\">Proof</a><button onclick=\"sessionStorage.setItem(\\'s"
                        + k
                        + "\\', \\'1\\'); location.href = \\'/p"
                        + (k + 1)
                        + "\\';\">Next</button>'; }</script>");
    }

    @Test
    void aScreenReachedThroughPageLoadsWithSessionStorageIsReached() {
        // A wizard keeps its choice in session storage, which a page the crawl loads by itself
        // never has: the click's page is run with the storage the click left.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Plans",
                                                "<button onclick=\"sessionStorage.setItem('plan',"
                                                        + " 'gold'); location.href = '/wizard';\">"
                                                        + "Choose gold</button>"))
                        .route(
                                "site.test/wizard",
                                r ->
                                        page(
                                                "Wizard",
                                                "<div id=\"x\"></div><script>const p ="
                                                        + " sessionStorage.getItem('plan'); if (p)"
                                                        + " { document.getElementById('x')"
                                                        + ".innerHTML = '<a href=\"/wizard/review"
                                                        + "?plan=' + p + '\">Review</a>'; }"
                                                        + "</script>"))
                        .route("site.test/wizard/review", r -> page("Review", "<p>ok</p>"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        assertThat(arrivals(site), hasItem("GET http://site.test/wizard/review?plan=gold"));
        assertThat(c.getBrowserStats().get("followed"), is(1));
    }

    @Test
    void aClickSequenceIsFollowedAcrossPageLoadsUpToItsCap() {
        // Each step adds to the session storage and shows its proof to a tab that has the
        // storage of all the steps before: proofs up to the cap are reached, none after it.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Start",
                                                "<button onclick=\"sessionStorage.setItem('s0',"
                                                        + " '1'); location.href = '/p1';\">Start"
                                                        + "</button>"));
        for (int k = 1; k <= BrowserSource.MAX_CHAIN + 2; k++) {
            int step = k;
            site.route("site.test/p" + k, r -> step(step))
                    .route("site.test/proof" + k, r -> page("Proof", "<p>ok</p>"));
        }
        Crawler c = crawl(site, HOST + "/", withBrowser());
        List<String> arrivals = arrivals(site);
        for (int k = 1; k <= BrowserSource.MAX_CHAIN; k++) {
            assertThat(arrivals, hasItem("GET http://site.test/proof" + k));
        }
        assertThat(
                arrivals,
                not(hasItem("GET http://site.test/proof" + (BrowserSource.MAX_CHAIN + 1))));
        assertThat(c.getBrowserStats().get("followed"), is(BrowserSource.MAX_CHAIN));
    }

    @Test
    void aClickThatLoadsAPageWithoutSessionStorageIsNotRunAgain() {
        // Without storage of the tab's own, the page is what the crawl gets for it by itself.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<button onclick=\"location.href = '/next';\">"
                                                        + "Next</button>"))
                        .route("site.test/next", r -> page("Next", "<p>ok</p>"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        assertThat(arrivals(site), hasItem("GET http://site.test/next"));
        assertThat(c.getBrowserStats().get("followed"), is(0));
    }

    @Test
    void aPageAClickWouldLoadIsFollowedOnlyIfTheCrawlMaySendIt() {
        // Followed pages are asked of the crawl like the page's own requests: its rules hold.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Account",
                                                "<button onclick=\"sessionStorage.setItem('x',"
                                                        + " '1'); location.href ="
                                                        + " '/account/delete?id=3';\">Delete my"
                                                        + " account</button>"))
                        .route("site.test/account/delete", r -> page("Gone", "<p>deleted</p>"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        assertThat(arrivals(site), not(hasItem("GET http://site.test/account/delete?id=3")));
        assertThat(c.getBrowserStats().get("followed"), is(0));
    }

    @Test
    void sessionStorageIsCarriedOnlyAsStringPairsWrittenHere() {
        assertThat(
                BrowserSource.sessionPairs("[[\"plan\",\"gold\"],[\"n\",\"\u2028\"]]"),
                is("[[\"plan\",\"gold\"],[\"n\",\"\\u2028\"]]"));
        // What a page's own JSON.stringify could return instead.
        assertThat(BrowserSource.sessionPairs("[[\"a\",\"b\"]]);alert(1);//"), is((String) null));
        assertThat(BrowserSource.sessionPairs("[[\"a\",1]]"), is((String) null));
        assertThat(BrowserSource.sessionPairs("[[\"a\",\"b\",\"c\"]]"), is((String) null));
        assertThat(BrowserSource.sessionPairs("{\"a\":\"b\"}"), is((String) null));
        assertThat(BrowserSource.sessionPairs("[]"), is((String) null));
        assertThat(
                BrowserSource.sessionPairs(
                        "[[\"a\",\"" + "x".repeat(BrowserSource.MAX_SESSION_CHARS) + "\"]]"),
                is((String) null));
        assertThat(
                BrowserSource.seedSession("http://site.test", "[[\"a\",\"b\"]]"),
                containsString("location.origin !== \"http://site.test\""));
    }

    @Test
    void aLinkThePageConfirmsBeforeFollowingIsNotSentAfterTheBrowserClicksIt() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<a href=\"/shelf?id=1\""
                                                        + " onclick=\"return confirm('Sure?')\">"
                                                        + "Shelf it</a>"))
                        .route("site.test/shelf", r -> page("Shelved", "<p>done</p>"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        assertThat(arrivals(site), not(hasItem("GET http://site.test/shelf?id=1")));
        assertThat((Integer) c.getBrowserStats().get("events"), greaterThan(0));
        assertThat((Integer) c.getBrowserStats().get("navigations"), greaterThan(0));
    }

    @Test
    void aChangePasswordFormTheBrowserSubmitsIsJudgedAsTheFormNotAsALink() {
        // DVWA's CSRF page: a GET form whose "Change" sets the password to what the two fields
        // hold, empty included. Its URL alone looks like a read.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Password",
                                                "<form action=\"#\" method=\"GET\">New password:"
                                                        + " <input type=\"password\""
                                                        + " name=\"password_new\"> Confirm:"
                                                        + " <input type=\"password\""
                                                        + " name=\"password_conf\"> <input"
                                                        + " type=\"submit\" value=\"Change\""
                                                        + " name=\"Change\"></form>"
                                                        + "<script>var ready = true;</script>"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        assertThat((Integer) c.getBrowserStats().get("events"), greaterThan(0));
        assertThat(arrivals(site).stream().filter(a -> a.contains("password_new")).count(), is(0L));
        assertThat((Integer) c.getBrowserStats().get("formSubmissions"), greaterThan(0));
    }

    @Test
    void whatAControlOfAFormTheCrawlDoesNotSubmitLeadsToIsNotSent() {
        // A button of a password form whose script reads with a neutral GET (built at run time, so
        // only the click finds it): judged as the form.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Account",
                                                "<form action=\"/account\" method=\"POST\">"
                                                        + "<input type=\"password\" name=\"pw\">"
                                                        + "<button type=\"button\" id=\"check\">"
                                                        + "Check</button></form><script>"
                                                        + "document.getElementById('check')"
                                                        + ".addEventListener('click', () =>"
                                                        + " fetch('/api/' + 'che' + 'ck?value='"
                                                        + " + (2 - 1)));"
                                                        + "</script>"))
                        .route("site.test/api/check", r -> typed("application/json", "{}"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        assertThat((Integer) c.getBrowserStats().get("events"), greaterThan(0));
        assertThat(arrivals(site), not(hasItem("GET http://site.test/api/check?value=1")));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .anyMatch(
                                s ->
                                        s.url().contains("/api/check")
                                                && s.reason()
                                                        .contains(
                                                                "after a control of a form the"
                                                                        + " crawl does not submit")),
                is(true));
    }

    @Test
    void pagesTheBrowserLeftOverItsShareOfTimeRunWhenTheCrawlOverHttpIsDone() {
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        List<String> names = List.of("alpha", "beta", "gamma", "delta", "epsilon", "zeta");
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                names.stream()
                                                        .map(
                                                                n ->
                                                                        "<a href=\"/"
                                                                                + n
                                                                                + "\">"
                                                                                + n
                                                                                + "</a>")
                                                        .collect(Collectors.joining())));
        for (String n : names) {
            site.route(
                    "site.test/" + n,
                    r ->
                            page(
                                    n,
                                    "<div id=\"x\"></div><script>const a ="
                                            + " document.createElement('a'); a.href = '/found-' +"
                                            + " '"
                                            + n
                                            + "'; document.getElementById('x').appendChild(a);"
                                            + "</script>"));
            site.route("site.test/found-" + n, r -> page("Found", "<p>found</p>"));
        }
        setMessageHandler(site);
        counters = new Counters();
        // The real clock: the browser's time counts against its share.
        Crawler c =
                new Crawler(
                        config().actionPolicy(ActionPolicy.DEFAULT)
                                .browser(BrowserOptions.of(program).withNoSandboxAllowed())
                                .build(),
                        url(HOST + "/"),
                        ScopePolicy.origin(url(HOST + "/")),
                        new Canonicalizer(),
                        List.of(Identity.guest()),
                        Transport.httpSender(),
                        msg -> 1,
                        CrawlClock.SYSTEM,
                        42L,
                        counters::inc);
        c.run();
        List<String> arrived = arrivals(site);
        for (String n : names) {
            assertThat(arrived, hasItem("GET http://site.test/found-" + n));
        }
        // Run inline while the browser was within its share, the others at the end from the answers
        // the crawl kept: no page is fetched twice.
        for (String n : names) {
            assertThat(
                    arrived.stream().filter(("GET http://site.test/" + n)::equals).count(), is(1L));
        }
        // Some pages did wait for the browser, and all ran.
        assertThat((Integer) c.getBrowserStats().get("deferred"), greaterThan(0));
        assertThat(c.getBrowserStats().get("deferredNotRun"), is(0));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .noneMatch(g -> g.reason().contains("pages read without the browser")),
                is(true));
        assertThat(c.getBrowserStats().get("pages"), is(names.size()));
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
    }

    @Test
    void aStopWhileTheBrowserCatchesUpIsReportedAsAStop() {
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        List<String> names = List.of("alpha", "beta", "gamma", "delta", "epsilon", "zeta");
        AtomicReference<Crawler> crawler = new AtomicReference<>();
        FixtureSite site =
                new FixtureSite()
                        // The home page keeps the browser busy, so the pages it links to wait
                        // for the browser until the crawl over HTTP is done.
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<script>fetch('/sl' + 'ow');</script>"
                                                        + names.stream()
                                                                .map(
                                                                        n ->
                                                                                "<a href=\"/"
                                                                                        + n
                                                                                        + "\">"
                                                                                        + n
                                                                                        + "</a>")
                                                                .collect(Collectors.joining())))
                        .route(
                                "site.test/slow",
                                r -> {
                                    try {
                                        Thread.sleep(1500);
                                    } catch (InterruptedException e) {
                                        Thread.currentThread().interrupt();
                                    }
                                    return typed("application/json", "{}");
                                });
        AtomicBoolean stopping = new AtomicBoolean();
        for (String n : names) {
            // Each page's script asks for data and finds no link. The first such request has the
            // crawl stopped shortly after it is answered, while the browser waits for the page to
            // be quiet (as a user's Stop arrives, between requests).
            site.route(
                    "site.test/" + n,
                    r ->
                            page(
                                    n,
                                    "<script>fetch('/pi' + 'ng-"
                                            + n
                                            + "');</script><p>"
                                            + n
                                            + "</p>"));
            site.route(
                    "site.test/ping-" + n,
                    r -> {
                        if (stopping.compareAndSet(false, true)) {
                            Thread stopper =
                                    new Thread(
                                            () -> {
                                                try {
                                                    Thread.sleep(50);
                                                } catch (InterruptedException e) {
                                                    Thread.currentThread().interrupt();
                                                }
                                                crawler.get().stop();
                                            });
                            stopper.setDaemon(true);
                            stopper.start();
                        }
                        return typed("application/json", "{}");
                    });
        }
        setMessageHandler(site);
        counters = new Counters();
        Crawler c =
                new Crawler(
                        config().actionPolicy(ActionPolicy.DEFAULT)
                                .browser(BrowserOptions.of(program).withNoSandboxAllowed())
                                .build(),
                        url(HOST + "/"),
                        ScopePolicy.origin(url(HOST + "/")),
                        new Canonicalizer(),
                        List.of(Identity.guest()),
                        Transport.httpSender(),
                        msg -> 1,
                        CrawlClock.SYSTEM,
                        42L,
                        counters::inc);
        crawler.set(c);
        c.run();
        assertThat(arrivals(site).stream().anyMatch(a -> a.contains("/ping-")), is(true));
        assertThat(c.getStopReason(), is(Crawler.StopReason.STOPPED));
        List<String> left =
                c.getEvidence().getGaps().stream()
                        .map(Evidence.Gap::reason)
                        .filter(g -> g.contains("pages read without the browser"))
                        .collect(Collectors.toList());
        assertThat(left.size(), is(1));
        assertThat(left.get(0), containsString("the crawl was stopped"));
    }

    @Test
    void aStopWhileTheBrowserCatchesUpLeavesTheNextIdentityUncrawled() {
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        List<String> names = List.of("alpha", "beta", "gamma", "delta", "epsilon", "zeta");
        AtomicReference<Crawler> crawler = new AtomicReference<>();
        FixtureSite site =
                new FixtureSite()
                        // The home page keeps the browser busy, so the pages it links to wait
                        // for the browser until the crawl over HTTP is done.
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<script>fetch('/sl' + 'ow');</script>"
                                                        + names.stream()
                                                                .map(
                                                                        n ->
                                                                                "<a href=\"/"
                                                                                        + n
                                                                                        + "\">"
                                                                                        + n
                                                                                        + "</a>")
                                                                .collect(Collectors.joining())))
                        .route(
                                "site.test/slow",
                                r -> {
                                    try {
                                        Thread.sleep(1500);
                                    } catch (InterruptedException e) {
                                        Thread.currentThread().interrupt();
                                    }
                                    return typed("application/json", "{}");
                                });
        AtomicBoolean stopping = new AtomicBoolean();
        for (String n : names) {
            // Each page's script asks for data and finds no link. The first such request has the
            // crawl stopped shortly after it is answered, while the browser waits for the page to
            // be quiet (as a user's Stop arrives, between requests).
            site.route(
                    "site.test/" + n,
                    r ->
                            page(
                                    n,
                                    "<script>fetch('/pi' + 'ng-"
                                            + n
                                            + "');</script><p>"
                                            + n
                                            + "</p>"));
            site.route(
                    "site.test/ping-" + n,
                    r -> {
                        if (stopping.compareAndSet(false, true)) {
                            Thread stopper =
                                    new Thread(
                                            () -> {
                                                try {
                                                    Thread.sleep(50);
                                                } catch (InterruptedException e) {
                                                    Thread.currentThread().interrupt();
                                                }
                                                crawler.get().stop();
                                            });
                            stopper.setDaemon(true);
                            stopper.start();
                        }
                        return typed("application/json", "{}");
                    });
        }
        setMessageHandler(site);
        counters = new Counters();
        Crawler c =
                new Crawler(
                        config().actionPolicy(ActionPolicy.DEFAULT)
                                .browser(BrowserOptions.of(program).withNoSandboxAllowed())
                                .build(),
                        url(HOST + "/"),
                        ScopePolicy.origin(url(HOST + "/")),
                        new Canonicalizer(),
                        List.of(Identity.guest(), new TestIdentity("customer", site)),
                        Transport.httpSender(),
                        msg -> 1,
                        CrawlClock.SYSTEM,
                        42L,
                        counters::inc);
        crawler.set(c);
        c.run();
        assertThat(arrivals(site).stream().anyMatch(a -> a.contains("/ping-")), is(true));
        assertThat(c.getStopReason(), is(Crawler.StopReason.STOPPED));
        List<String> left =
                c.getEvidence().getGaps().stream()
                        .map(Evidence.Gap::reason)
                        .filter(g -> g.contains("pages read without the browser"))
                        .collect(Collectors.toList());
        assertThat(left.size(), is(1));
        assertThat(left.get(0), containsString("the crawl was stopped"));
        // The stop ends the crawl: the next identity is reported as not crawled, and sends nothing.
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(
                                g ->
                                        g.identity().equals("customer")
                                                && g.reason()
                                                        .equals("identity not crawled (stopped)")),
                is(true));
        assertThat(site.requests().stream().noneMatch(r -> "customer".equals(r.user)), is(true));
    }

    @Test
    void aBrowserLeftRunningWhenZapEndsIsStoppedAndItsProfileRemoved() throws Exception {
        // B3: what the shutdown hook does when ZAP exits without closing the browser.
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        CdpBrowser browser =
                BrowserSource.launch(BrowserOptions.of(program).withNoSandboxAllowed());
        Path profile = browser.profile();
        ProcessHandle process = browser.processHandle();
        assertThat(Files.isDirectory(profile), is(true));
        assertThat(process.isAlive(), is(true));
        // When
        browser.shutdownHook().run();
        // Then
        assertThat(process.isAlive(), is(false));
        assertThat(process.descendants().anyMatch(ProcessHandle::isAlive), is(false));
        assertThat(Files.exists(profile), is(false));
        browser.close();
    }

    /** Stands in for a ZAP killed while its browser runs: starts one, says which, and waits. */
    static final class KilledZap {
        public static void main(String[] args) throws Exception {
            CdpBrowser browser =
                    BrowserSource.launch(BrowserOptions.of(args[0]).withNoSandboxAllowed());
            StringBuilder pids = new StringBuilder().append(browser.processHandle().pid());
            browser.processHandle().descendants().forEach(ph -> pids.append(',').append(ph.pid()));
            System.out.println("browser " + pids + " " + browser.profile());
            System.out.flush();
            Thread.sleep(120_000);
        }
    }

    @Test
    void aBrowserWhoseZapIsKilledStopsAndItsProfileGoes() throws Exception {
        // B3: no shutdown hook runs when ZAP is killed (kill -9, the OOM killer): the browser
        // must not run on until the next launch.
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        assumeTrue(CdpBrowser.watcherShell() != null, "a POSIX shell");
        Process zap =
                new ProcessBuilder(
                                ProcessHandle.current().info().command().orElseThrow(),
                                "-cp",
                                System.getProperty("java.class.path"),
                                KilledZap.class.getName(),
                                program)
                        .redirectErrorStream(true)
                        .start();
        List<ProcessHandle> browser = new ArrayList<>();
        Path profile = null;
        try {
            try (java.io.BufferedReader out =
                    new java.io.BufferedReader(
                            new java.io.InputStreamReader(
                                    zap.getInputStream(),
                                    java.nio.charset.StandardCharsets.UTF_8))) {
                String line;
                while ((line = out.readLine()) != null) {
                    if (line.startsWith("browser ")) {
                        String[] parts = line.split(" ", 3);
                        for (String pid : parts[1].split(",")) {
                            ProcessHandle.of(Long.parseLong(pid)).ifPresent(browser::add);
                        }
                        profile = Path.of(parts[2]);
                        break;
                    }
                }
            }
            assertThat(profile != null && Files.isDirectory(profile), is(true));
            assertThat(browser.stream().anyMatch(ProcessHandle::isAlive), is(true));
            // When
            zap.destroyForcibly();
            assertThat(zap.waitFor(10, java.util.concurrent.TimeUnit.SECONDS), is(true));
            // Then
            long deadline = System.nanoTime() + 20_000_000_000L;
            while ((browser.stream().anyMatch(ProcessHandle::isAlive) || Files.exists(profile))
                    && System.nanoTime() < deadline) {
                Thread.sleep(200);
            }
            assertThat(browser.stream().filter(ProcessHandle::isAlive).count(), is(0L));
            assertThat(Files.exists(profile), is(false));
        } finally {
            zap.destroyForcibly();
            browser.forEach(ProcessHandle::destroyForcibly);
        }
    }

    @Test
    void browsersLeftByAKilledZapAreStoppedAndTheirProfilesRemoved(
            @org.junit.jupiter.api.io.TempDir Path tmp) throws Exception {
        // No shutdown hook runs when ZAP is killed: the next launch removes what it left.
        assumeTrue(Files.isExecutable(Path.of("/bin/sh")), "a POSIX shell to stand in for one");
        Path stale = privateDirectory(tmp.resolve(CdpBrowser.PROFILE_PREFIX + "stale"));
        Files.writeString(stale.resolve(CdpBrowser.OWNER_FILE), "2147483646 1");
        Path live = privateDirectory(tmp.resolve(CdpBrowser.PROFILE_PREFIX + "live"));
        Files.writeString(
                live.resolve(CdpBrowser.OWNER_FILE), CdpBrowser.owner(ProcessHandle.current()));
        Path unowned = privateDirectory(tmp.resolve(CdpBrowser.PROFILE_PREFIX + "unowned"));
        Process left =
                new ProcessBuilder(
                                "/bin/sh",
                                "-c",
                                "sleep 60; true",
                                "--user-data-dir=" + stale.toAbsolutePath())
                        .start();
        Process kept =
                new ProcessBuilder(
                                "/bin/sh",
                                "-c",
                                "sleep 60; true",
                                "--user-data-dir=" + live.toAbsolutePath())
                        .start();
        try {
            assertThat(CdpBrowser.sweepStale(tmp, Files.getOwner(tmp)), is(1));
            assertThat(left.waitFor(5, java.util.concurrent.TimeUnit.SECONDS), is(true));
            assertThat(Files.exists(stale), is(false));
            // A live ZAP's browser and a profile nobody owns are left alone.
            assertThat(kept.isAlive(), is(true));
            assertThat(Files.exists(live), is(true));
            assertThat(Files.exists(unowned), is(true));
        } finally {
            left.destroyForcibly();
            kept.destroyForcibly();
        }
    }

    @Test
    void theSweepRemovesOnlyPrivateDirectoriesOfThisUser(@org.junit.jupiter.api.io.TempDir Path tmp)
            throws Exception {
        // The temporary directory is shared: another user may put there what looks like a
        // profile left by a killed ZAP, to have it removed with what it points to.
        assumeTrue(
                Files.getFileAttributeView(
                                tmp, java.nio.file.attribute.PosixFileAttributeView.class)
                        != null,
                "POSIX permissions and links");
        Path target = privateDirectory(tmp.resolve("elsewhere"));
        Files.writeString(target.resolve(CdpBrowser.OWNER_FILE), "2147483646 1");
        Files.writeString(target.resolve("keep"), "data");
        Path link =
                Files.createSymbolicLink(tmp.resolve(CdpBrowser.PROFILE_PREFIX + "link"), target);
        Path shared = privateDirectory(tmp.resolve(CdpBrowser.PROFILE_PREFIX + "shared"));
        Files.writeString(shared.resolve(CdpBrowser.OWNER_FILE), "2147483646 1");
        Files.setPosixFilePermissions(
                shared, java.nio.file.attribute.PosixFilePermissions.fromString("rwxrwxrwx"));
        Path linkedOwner = privateDirectory(tmp.resolve(CdpBrowser.PROFILE_PREFIX + "owner-link"));
        Files.createSymbolicLink(
                linkedOwner.resolve(CdpBrowser.OWNER_FILE), target.resolve(CdpBrowser.OWNER_FILE));
        Path stale = privateDirectory(tmp.resolve(CdpBrowser.PROFILE_PREFIX + "stale"));
        Files.writeString(stale.resolve(CdpBrowser.OWNER_FILE), "2147483646 1");
        java.nio.file.attribute.UserPrincipal someoneElse = () -> "someone-else";
        // Another user's: nothing is theirs to remove here.
        assertThat(CdpBrowser.sweepStale(tmp, someoneElse), is(0));
        assertThat(Files.exists(stale), is(true));
        // This user's: only the private directory with a regular owner file.
        assertThat(CdpBrowser.sweepStale(tmp, Files.getOwner(tmp)), is(1));
        assertThat(Files.exists(stale), is(false));
        assertThat(Files.exists(link, java.nio.file.LinkOption.NOFOLLOW_LINKS), is(true));
        assertThat(Files.readString(target.resolve("keep")), is("data"));
        assertThat(Files.exists(shared), is(true));
        assertThat(Files.exists(linkedOwner), is(true));
    }

    /** A directory only its owner can use, where permissions allow it. */
    private static Path privateDirectory(Path p) throws IOException {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return Files.createDirectory(
                    p,
                    java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                            java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")));
        }
        return Files.createDirectory(p);
    }

    @Test
    void aBrowserLaunchRemovesWhatAKilledZapLeftAndMarksItsOwnProfile() throws Exception {
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        Path stale =
                privateDirectory(
                        Path.of(System.getProperty("java.io.tmpdir"))
                                .resolve(CdpBrowser.PROFILE_PREFIX + "test-" + System.nanoTime()));
        Files.writeString(stale.resolve(CdpBrowser.OWNER_FILE), "2147483646 1");
        CdpBrowser browser =
                BrowserSource.launch(BrowserOptions.of(program).withNoSandboxAllowed());
        try {
            assertThat(Files.exists(stale), is(false));
            assertThat(
                    Files.readString(browser.profile().resolve(CdpBrowser.OWNER_FILE)),
                    is(CdpBrowser.owner(ProcessHandle.current())));
        } finally {
            browser.close();
            Files.deleteIfExists(stale.resolve(CdpBrowser.OWNER_FILE));
            Files.deleteIfExists(stale);
        }
    }

    @Test
    void aBrowserClosedNormallyLeavesNoShutdownHook() throws Exception {
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        CdpBrowser browser =
                BrowserSource.launch(BrowserOptions.of(program).withNoSandboxAllowed());
        Thread hook = browser.shutdownHook();
        // When
        browser.close();
        // Then: it was registered, and close() took it away.
        assertThat(Runtime.getRuntime().removeShutdownHook(hook), is(false));
        assertThat(Files.exists(browser.profile()), is(false));
    }

    @Test
    void onlyPagesTheBrowserWouldStillRunWaitForIt() {
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        FixtureSite site = new FixtureSite();
        StringBuilder links = new StringBuilder();
        for (int i = 1; i <= 8; i++) {
            links.append("<a href=\"/item/").append(i).append("\">item</a>");
            int n = i;
            site.route(
                    "site.test/item/" + i,
                    r ->
                            page(
                                    "Item",
                                    "<div id=\"x\"></div><script>const a ="
                                            + " document.createElement('a'); a.href = '/detail-"
                                            + n
                                            + "'; document.getElementById('x').appendChild(a);"
                                            + "</script>"));
            site.route("site.test/detail-" + i, r -> page("Detail", "<p>detail</p>"));
        }
        site.route("site.test/", r -> page("Items", links.toString()));
        setMessageHandler(site);
        counters = new Counters();
        Crawler c =
                new Crawler(
                        config().actionPolicy(ActionPolicy.DEFAULT)
                                .browser(BrowserOptions.of(program).withNoSandboxAllowed())
                                .build(),
                        url(HOST + "/"),
                        ScopePolicy.origin(url(HOST + "/")),
                        new Canonicalizer(),
                        List.of(Identity.guest()),
                        Transport.httpSender(),
                        msg -> 1,
                        CrawlClock.SYSTEM,
                        42L,
                        counters::inc);
        c.run();
        // Two pages of the item template run in the browser, and the first item, which ran
        // before the learner had seen two items of one shape and so had its own template. Once the
        // browser's share is used, only those still to run wait, not every item.
        assertThat(
                (Integer) c.getBrowserStats().get("pages"),
                org.hamcrest.Matchers.lessThanOrEqualTo(3));
        assertThat(
                (Integer) c.getBrowserStats().get("deferred"),
                org.hamcrest.Matchers.lessThanOrEqualTo(2));
        assertThat(c.getBrowserStats().get("deferredNotRun"), is(0));
    }

    @Test
    void anIdentityOutOfBudgetWithPagesLeftForTheBrowserLetsTheNextIdentityCrawl() {
        assumeTrue(program != null, "no Chrome, Chromium or Edge to test with");
        FixtureSite site = new FixtureSite();
        StringBuilder links = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            links.append("<a href=\"/s").append(i).append("\">s").append(i).append("</a>");
            int n = i;
            site.route(
                    "site.test/s" + i,
                    r ->
                            page(
                                    "S" + n,
                                    "<a href=\"/plain-"
                                            + n
                                            + "\">more</a><div id=\"x\"></div><script>"
                                            + "const a = document.createElement('a');"
                                            + " a.href = '/found-"
                                            + n
                                            + "'; document.getElementById('x')"
                                            + ".appendChild(a);</script>"));
            site.route("site.test/plain-" + i, r -> page("Plain", "<p>plain</p>"));
            site.route("site.test/found-" + i, r -> page("Found", "<p>found</p>"));
        }
        site.route(
                "site.test/",
                r -> page("Home", links + (r.guest() ? "" : "<p>Signed in as alice</p>")));
        TestIdentity alice = new TestIdentity("alice", site);
        setMessageHandler(site);
        counters = new Counters();
        // The guest's share (a third of 45 requests) ends with leads queued and pages left for
        // the browser: the crawl must go on to alice, not wait at the guest until the scan's
        // time runs out.
        Crawler c =
                new Crawler(
                        config().actionPolicy(ActionPolicy.DEFAULT)
                                .browser(BrowserOptions.of(program).withNoSandboxAllowed())
                                .maxRequests(45)
                                .maxDurationMillis(600_000)
                                .build(),
                        url(HOST + "/"),
                        ScopePolicy.origin(url(HOST + "/")),
                        new Canonicalizer(),
                        List.of(Identity.guest(), alice),
                        Transport.httpSender(),
                        msg -> 1,
                        CrawlClock.SYSTEM,
                        42L,
                        counters::inc);
        org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                java.time.Duration.ofSeconds(90), c::run);
        assertThat(site.requests().stream().anyMatch(r -> "alice".equals(r.user)), is(true));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(
                                g ->
                                        g.reason().contains("pages read without the browser")
                                                && "guest".equals(g.identity())),
                is(true));
        assertThat((Integer) c.getBrowserStats().get("deferredNotRun"), greaterThan(0));
    }

    @Test
    void withoutTheBrowserTheScriptOnlyPagesAreNotReached() {
        FixtureSite site = shop();
        Crawler c = crawl(site, HOST + "/", config().actionPolicy(ActionPolicy.DEFAULT));
        List<String> arrived = arrivals(site);
        assertThat(arrived, hasItem("GET http://site.test/about"));
        assertThat(arrived, not(hasItem("GET http://site.test/item/7")));
        assertThat(arrived, not(hasItem("GET http://site.test/next")));
        assertThat(arrived, not(hasItem("GET http://site.test/reports/annual")));
        assertThat(c.getBrowserStats().isEmpty(), is(true));
    }

    @Test
    void eachIdentityRunsPagesInItsOwnBrowserContextWithItsOwnSession() {
        FixtureSite site = shop();
        site.route(
                "site.test/",
                r ->
                        page(
                                "Shop",
                                HOME
                                        + "<script>document.cookie = 'sid=' + 'forged';</script>"
                                        + (r.guest() ? "" : "<p>Signed in as alice</p>")));
        TestIdentity alice = new TestIdentity("alice", site);
        crawl(site, HOST + "/", withBrowser(), Identity.guest(), alice);
        List<FixtureSite.Request> items =
                site.requests().stream()
                        .filter(r -> r.path.equals("/api/items"))
                        .collect(Collectors.toList());
        // Once per identity, each with its own session: the cookie a page script set in the
        // browser never goes with the crawl's request.
        assertThat(
                items.stream().map(r -> String.valueOf(r.user)).collect(Collectors.toList()),
                contains("null", "alice"));
    }

    @Test
    void aPageThatHangsTheBrowserIsLeftAndTheCrawlGoesOn() {
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<a href=\"/stuck\">Stuck</a>"
                                                        + "<a href=\"/fine\">Fine</a>"))
                        .route(
                                "site.test/stuck",
                                r ->
                                        page(
                                                "Stuck",
                                                "<script>while (true) {}</script>"
                                                        + "<a href=\"/after\">After</a>"))
                        .route("site.test/fine", r -> page("Fine", "<p>fine</p>"))
                        .route("site.test/after", r -> page("After", "<p>after</p>"));
        Crawler c =
                newCrawler(
                        site,
                        HOST + "/",
                        withBrowser(),
                        ScopePolicy.origin(url(HOST + "/")),
                        42L,
                        Identity.guest());
        c.browserSource().setCommandMillis(3_000);
        c.run();
        assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
        assertThat(arrivals(site), hasItem("GET http://site.test/fine"));
        // The page's links are still read without the browser.
        assertThat(arrivals(site), hasItem("GET http://site.test/after"));
        assertThat(
                c.getEvidence().getGaps().stream()
                        .anyMatch(g -> g.reason().startsWith("browser: page not explored")),
                is(true));
    }

    @Test
    void aBrowserThatDoesNotStartLeavesTheCrawlToTheOtherSources() throws Exception {
        boolean windows = Constant.isWindows();
        Path notABrowser = Files.createTempFile("wirezap-not-a-browser", windows ? ".cmd" : ".sh");
        try {
            Files.writeString(
                    notABrowser,
                    windows
                            ? "@echo nothing here 1>&2\r\n@exit /b 3\r\n"
                            : "#!/bin/sh\necho nothing here >&2\nexit 3\n");
            notABrowser.toFile().setExecutable(true);
            FixtureSite site = shop();
            Crawler c =
                    crawl(
                            site,
                            HOST + "/",
                            config().actionPolicy(ActionPolicy.DEFAULT)
                                    .browser(
                                            BrowserOptions.of(notABrowser.toString())
                                                    .withNoSandboxAllowed()));
            assertThat(c.getStopReason(), is(Crawler.StopReason.FINISHED));
            assertThat(arrivals(site), hasItem("GET http://site.test/about"));
            assertThat((String) c.getBrowserStats().get("stopped"), containsString("exit"));
            assertThat(
                    c.getEvidence().getGaps().stream()
                            .anyMatch(g -> g.reason().startsWith("browser stopped")),
                    is(true));
        } finally {
            Files.deleteIfExists(notABrowser);
        }
    }

    private static final String LIVE_JS =
            """
            document.addEventListener('DOMContentLoaded', () => {
              // socket.io's long polling, as it falls back to when its WebSocket is refused.
              (function poll(n) {
                fetch('/socket' + '.io/?EIO=4&transport=polling&t=' + n)
                  .then(r => r.text())
                  .then(() => poll(n + 1), () => setTimeout(() => poll(n + 1), 200));
              })(0);
              new EventSource('/ev' + 'ents');
              // A page that polls its own API with a new cache-buster each time.
              let n = 0;
              setInterval(() => fetch('/api/' + 'ping?t=' + (n++)), 20);
              document.getElementById('more').addEventListener('click', () => {
                fetch('/api/' + 'more').then(r => r.json()).then(d => {
                  const a = document.createElement('a');
                  a.href = d.link;
                  a.textContent = 'More results';
                  document.body.appendChild(a);
                });
              });
            });
            """;

    private static FixtureSite live(long holdMillis) {
        return new FixtureSite()
                .route(
                        "site.test/",
                        r ->
                                page(
                                        "Live",
                                        "<button id=\"more\">Show more</button>"
                                                + "<script src=\"/static/live.js\"></script>"))
                .route("site.test/static/live.js", r -> typed("application/javascript", LIVE_JS))
                .prefix(
                        "site.test/socket.io/",
                        r -> {
                            try {
                                Thread.sleep(holdMillis);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                            return typed("text/plain", "6");
                        })
                .route("site.test/events", r -> typed("text/event-stream", "data: 1\n\n"))
                .prefix("site.test/api/ping", r -> typed("application/json", "{}"))
                .route(
                        "site.test/api/more",
                        r -> typed("application/json", "{\"link\":\"/more-results\"}"))
                .route("site.test/more-results", r -> page("More", "<p>more</p>"));
    }

    private static List<String> gapReasons(Crawler c, String kind) {
        return c.getEvidence().getGaps().stream()
                .filter(g -> kind.equals(g.kind()))
                .map(Evidence.Gap::reason)
                .collect(Collectors.toList());
    }

    @Test
    void pushChannelsAndPollingDoNotUseUpThePage() {
        // Given: a page that holds a long poll open (as socket.io does), opens an event stream,
        // and polls its API every 20 ms, with data behind a button.
        FixtureSite site = live(2_000);
        CrawlConfig.Builder config = withBrowser();
        // When
        long started = System.nanoTime();
        Crawler c = crawl(site, HOST + "/", config);
        long seconds = java.time.Duration.ofNanos(System.nanoTime() - started).toSeconds();
        List<String> arrived = arrivals(site);
        // Then: refused requests are not activity, so the page falls quiet at once instead of
        // waiting out its load time (8 s) and each control's (1.5 s).
        assertThat(seconds < 8, is(true));
        // The push channels are never fetched for the page ...
        assertThat(
                arrived.stream()
                        .filter(a -> a.contains("/socket.io/"))
                        .collect(Collectors.toList()),
                is(empty()));
        assertThat(arrived, not(hasItem("GET http://site.test/events")));
        // ... the polling stops once it got the same answer a few times ...
        long pings = arrived.stream().filter(a -> a.contains("/api/ping")).count();
        assertThat(pings, greaterThanOrEqualTo(1L));
        assertThat(pings <= BrowserSource.POLL_SAME_ANSWERS, is(true));
        // ... and the page still has the time and share for its button and what it shows.
        assertThat(arrived, hasItem("GET http://site.test/api/more"));
        assertThat(arrived, hasItem("GET http://site.test/more-results"));
        assertThat(
                gapReasons(c, "unsupported").stream().anyMatch(r -> r.contains("push channel")),
                is(true));
        assertThat(
                gapReasons(c, "unsupported").stream().anyMatch(r -> r.contains("polling")),
                is(true));
    }

    @Test
    void aPageMayReadTheSameAddressAgainAndAgain() {
        // Given: a page that reads its configuration six times, and builds a link from what the
        // sixth said (the answer holds no address the crawl could read itself).
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Config",
                                                "<script>(async () => { let d;"
                                                        + " for (let i = 0; i < 6; i++) {"
                                                        + " d = await (await fetch('/api/' + 'config')).json(); }"
                                                        + " const a = document.createElement('a');"
                                                        + " a.href = '/after-' + d.next; a.textContent = 'Next';"
                                                        + " document.body.appendChild(a); })();</script>"))
                        .route(
                                "site.test/api/config",
                                r -> typed("application/json", "{\"next\":\"config\"}"))
                        .route("site.test/after-config", r -> page("After", "<p>after</p>"));
        // When
        crawl(site, HOST + "/", withBrowser());
        // Then: the same address asked again is answered from what was fetched, not refused as
        // polling, so the page gets to its link.
        assertThat(arrivals(site), hasItem("GET http://site.test/after-config"));
    }

    @Test
    void pushChannelsAndRequestShapesAreToldApart() {
        Map<String, Object> plain = Map.of("headers", Map.of("Accept", "*/*"));
        Map<String, Object> stream = Map.of("headers", Map.of("accept", "text/event-stream"));
        assertThat(
                BrowserSource.isPushChannel(
                        "http://a.test/socket.io/?EIO=4&transport=polling&t=x", plain, "XHR"),
                is(true));
        assertThat(
                BrowserSource.isPushChannel(
                        "http://a.test/ws/?EIO=3&transport=polling", plain, "Fetch"),
                is(true));
        assertThat(BrowserSource.isPushChannel("http://a.test/feed", stream, "Fetch"), is(true));
        assertThat(
                BrowserSource.isPushChannel("http://a.test/feed", plain, "EventSource"), is(true));
        assertThat(
                BrowserSource.isPushChannel(
                        "http://a.test/sockjs/123/abc/xhr_streaming", plain, "XHR"),
                is(true));
        assertThat(
                BrowserSource.isPushChannel(
                        "http://a.test/chatHub/negotiate?negotiateVersion=1", plain, "Fetch"),
                is(true));
        // Data that merely looks alike is data.
        assertThat(
                BrowserSource.isPushChannel(
                        "http://a.test/api/transport?mode=polling", plain, "Fetch"),
                is(false));
        assertThat(
                BrowserSource.isPushChannel("http://a.test/docs/sockjs-guide", plain, "Fetch"),
                is(false));
        // A shape ignores parameter values and order, not names or the path.
        assertThat(
                BrowserSource.shape("GET", "http://a.test/api/ping?t=1&x=2"),
                is(BrowserSource.shape("GET", "http://a.test/api/ping?x=9&t=7#f")));
        assertThat(
                BrowserSource.shape("GET", "http://a.test/api/ping?t=1"),
                is(not(BrowserSource.shape("GET", "http://a.test/api/ping?u=1"))));
        assertThat(
                BrowserSource.shape("GET", "http://a.test/api/a?t=1"),
                is(not(BrowserSource.shape("GET", "http://a.test/api/b?t=1"))));
    }

    @Test
    void aPageAClickLoadsAfterAConfirmIsNotFetchedWhenItIsFollowedWithSessionStorage() {
        // The page writes session storage, then asks to confirm. The crawl does not send the
        // link the click names, and must not send it either when it runs the page the click
        // loads with that storage.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Home",
                                                "<a href=\"/shelf?id=1\" onclick=\"sessionStorage"
                                                        + ".setItem('cart', '1'); return"
                                                        + " confirm('Sure?')\">Shelf it</a>"))
                        .route("site.test/shelf", r -> page("Shelved", "<p>done</p>"));
        Crawler c = crawl(site, HOST + "/", withBrowser());
        assertThat((Integer) c.getBrowserStats().get("navigations"), greaterThan(0));
        assertThat(arrivals(site), not(hasItem("GET http://site.test/shelf?id=1")));
    }

    @Test
    void aPageAClickLoadsThatHangsTheBrowserIsChargedToItselfNotToThePageWithTheClick() {
        // The page a click loads hangs only with the session storage the click left.
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Plans",
                                                "<button onclick=\"sessionStorage.setItem('plan',"
                                                        + " 'gold'); location.href = '/stuck';\">"
                                                        + "Choose gold</button>"))
                        .route(
                                "site.test/stuck",
                                r ->
                                        page(
                                                "Stuck",
                                                "<script>if (sessionStorage.getItem('plan')) {"
                                                        + " while (true) {} }</script>"));
        Crawler c =
                newCrawler(
                        site,
                        HOST + "/",
                        withBrowser(),
                        ScopePolicy.origin(url(HOST + "/")),
                        42L,
                        Identity.guest());
        c.browserSource().setCommandMillis(3_000);
        c.run();
        var gaps = c.getEvidence().getGaps();
        assertThat(
                gaps.stream()
                        .anyMatch(
                                g ->
                                        g.reason().startsWith("browser: page not explored")
                                                && g.target().equals("http://site.test/")),
                is(false));
        assertThat(
                gaps.stream()
                        .anyMatch(
                                g ->
                                        g.reason().startsWith("browser: a page a click loaded")
                                                && g.target().equals("http://site.test/stuck")),
                is(true));
        assertThat(c.browserSource().getDisabledReason(), is((String) null));
    }
}
