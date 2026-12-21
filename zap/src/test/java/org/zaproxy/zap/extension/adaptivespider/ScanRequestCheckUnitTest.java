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
package org.zaproxy.zap.extension.adaptivespider;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.Canonicalizer;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlClock;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlConfig;
import org.zaproxy.zap.extension.adaptivespider.crawl.Crawler;
import org.zaproxy.zap.extension.adaptivespider.crawl.Identity;
import org.zaproxy.zap.extension.adaptivespider.crawl.ScopePolicy;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Requests the extension refuses to start, and limits every caller gets. */
class ScanRequestCheckUnitTest {

    private static I18N saved;

    @BeforeAll
    static void setMessages() {
        saved = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @AfterAll
    static void restoreMessages() {
        Constant.messages = saved;
    }

    private static ScanRequest request(boolean guest, User... users) {
        return new ScanRequest(
                "http://site.test/", null, List.of(users), guest, 0, 0, -1, null, 0, null);
    }

    @Test
    void forcedUserModeRefusesAnyCrawl() {
        // ID3: with Forced User Mode on, ZAP would send the guest's requests as alice, and the
        // users' too (the crawl applies a user's session itself, without a requesting user).
        assertThat(
                ExtensionAdaptiveSpider.check(request(true), "alice"),
                containsString("Forced User Mode"));
        assertThat(
                ExtensionAdaptiveSpider.check(request(false, new User(1, "bob")), "alice"),
                containsString("Forced User Mode"));
        assertThat(ExtensionAdaptiveSpider.check(request(true), null), is(nullValue()));
    }

    @Test
    void duplicateUsersAndAUserNamedGuestAreRefused() {
        // ID4: identities are keyed by name in the evidence.
        assertThat(
                ExtensionAdaptiveSpider.check(
                        request(true, new User(1, "bob"), new User(1, "Bob")), null),
                containsString("listed twice"));
        assertThat(
                ExtensionAdaptiveSpider.check(request(false, new User(1, "guest")), null),
                containsString("guest"));
        assertThat(
                ExtensionAdaptiveSpider.check(
                        request(true, new User(1, "bob"), new User(1, "carol")), null),
                is(nullValue()));
    }

    @Test
    void noIdentityIsRefusedInsteadOfFallingBackToTheGuest() {
        assertThat(
                ExtensionAdaptiveSpider.check(request(false), null),
                containsString("at least one identity"));
    }

    @Test
    void limitsAreClampedWhateverTheCallerPassed() {
        CrawlConfig c =
                CrawlConfig.builder()
                        .threadsPerHost(500)
                        .maxDepth(1_000_000)
                        .maxRequests(Integer.MAX_VALUE)
                        .maxDurationMillis(Long.MAX_VALUE)
                        .build();
        assertThat(c.getThreadsPerHost(), is(CrawlConfig.MAX_THREADS_PER_HOST));
        assertThat(c.getMaxDepth(), is(CrawlConfig.MAX_DEPTH));
        assertThat(c.getMaxRequests(), is(CrawlConfig.MAX_REQUESTS));
        assertThat(c.getMaxDurationMillis(), is(CrawlConfig.MAX_DURATION_MINUTES * 60_000L));
        assertThat(CrawlConfig.builder().threadsPerHost(0).build().getThreadsPerHost(), is(1));
        AdaptiveSpiderParam p = new AdaptiveSpiderParam();
        assertThat(p.toConfig(Integer.MAX_VALUE, 0, -1, 99).getThreadsPerHost(), is(8));
    }

    // ---------------------------------------------------------------- desktop: why a scan found
    // nothing, the dialog's checks and the Quick Start choice

    /** A crawl of http://site.test/ with the scope given, answered by {@code answer}. */
    private static Crawler crawl(ScopePolicy scope, Answer answer, boolean stopFirst)
            throws Exception {
        CrawlClock clock =
                new CrawlClock() {
                    private long now = 1_000_000;

                    @Override
                    public long millis() {
                        return now;
                    }

                    @Override
                    public void sleep(long millis) {
                        now += Math.max(0, millis);
                    }
                };
        Canonicalizer canonicalizer = new Canonicalizer();
        AtomicInteger history = new AtomicInteger();
        Crawler c =
                new Crawler(
                        CrawlConfig.builder().probeWellKnown(false).build(),
                        canonicalizer.canonicalize("http://site.test/"),
                        scope,
                        canonicalizer,
                        List.of(Identity.guest()),
                        (msg, identity) -> answer.answer(msg),
                        msg -> history.incrementAndGet(),
                        clock,
                        7L,
                        key -> {});
        if (stopFirst) {
            c.stop();
        }
        c.run();
        return c;
    }

    private interface Answer {
        void answer(HttpMessage msg) throws IOException;
    }

    private static Answer page(String html) {
        return msg -> respond(msg, "200 OK", "", html);
    }

    private static void respond(HttpMessage msg, String status, String headers, String html)
            throws IOException {
        String body = "<html><head><title>t</title></head><body>" + html + "</body></html>";
        try {
            msg.setResponseHeader(
                    new HttpResponseHeader(
                            "HTTP/1.1 "
                                    + status
                                    + "\r\n"
                                    + headers
                                    + "Content-Type: text/html; charset=UTF-8\r\nContent-Length: "
                                    + body.length()
                                    + "\r\n\r\n"));
        } catch (HttpMalformedHeaderException e) {
            throw new IOException(e);
        }
        msg.setResponseBody(body);
    }

    private static ScopePolicy origin() throws Exception {
        return ScopePolicy.origin(new Canonicalizer().canonicalize("http://site.test/"));
    }

    @Test
    void aStartUrlOutsideThePickedContextIsExplainedNotLeftSilent() throws Exception {
        // The 21 December 2026 run: Default Context picked, 0 requests, 1 gap, no word why.
        Crawler c = crawl(ScopePolicy.context(url -> false), page("<p>x</p>"), false);
        assertThat(c.getRequestCount(), is(0));
        String problem = ExtensionAdaptiveSpider.problemOf(c, "http://site.test/");
        assertThat(problem, containsString("sent no request to http://site.test/"));
        assertThat(problem, containsString("not in the context picked for the scan"));
        assertThat(problem, containsString("Context set to None"));
    }

    @Test
    void anExcludedStartUrlIsExplained() throws Exception {
        Crawler c = crawl(ScopePolicy.excluding(origin(), List.of(".*")), page("<p>x</p>"), false);
        assertThat(
                ExtensionAdaptiveSpider.problemOf(c, "http://site.test/"),
                containsString("matches an exclude pattern"));
    }

    @Test
    void aMoveToHttpsOffersTheHttpsUrlToStartAt() throws Exception {
        // http://yurillab.dev/ answers 301 to https://yurillab.dev/: another origin to the crawl.
        Crawler c =
                crawl(
                        origin(),
                        msg -> respond(msg, "301 Moved", "Location: https://site.test/\r\n", ""),
                        false);
        assertThat(
                ExtensionAdaptiveSpider.httpsSuggestion(c, "http://site.test/"),
                is("https://site.test/"));
        String problem = ExtensionAdaptiveSpider.problemOf(c, "http://site.test/");
        assertThat(problem, containsString("redirected to https://site.test/"));
        assertThat(problem, containsString("Start at https://site.test/ instead"));
    }

    @Test
    void aCrawlThatFoundPagesOrWasStoppedHasNothingToExplain() throws Exception {
        Crawler found = crawl(origin(), page("<a href=\"/a\">a</a>"), false);
        assertThat(found.getStateCount() > 0, is(true));
        assertThat(ExtensionAdaptiveSpider.problemOf(found, "http://site.test/"), is(nullValue()));
        Crawler stopped = crawl(origin(), page("<p>x</p>"), true);
        assertThat(
                ExtensionAdaptiveSpider.problemOf(stopped, "http://site.test/"), is(nullValue()));
    }

    @Test
    void onlyTheSameHostOnHttpsCountsAsTheStartUrlsOwnSite() {
        assertThat(
                ExtensionAdaptiveSpider.httpsTwin("http://Site.test/", "https://site.TEST/home"),
                is("https://site.TEST/home"));
        assertThat(
                ExtensionAdaptiveSpider.httpsTwin("http://site.test:80/", "https://site.test:443/"),
                is("https://site.test:443/"));
        // Another host, another port, a scheme other than http to https, user info: no.
        assertThat(
                ExtensionAdaptiveSpider.httpsTwin("http://site.test/", "https://evil.test/"),
                is(nullValue()));
        assertThat(
                ExtensionAdaptiveSpider.httpsTwin("http://site.test:8080/", "https://site.test/"),
                is(nullValue()));
        assertThat(
                ExtensionAdaptiveSpider.httpsTwin("http://site.test/", "https://site.test:8443/"),
                is(nullValue()));
        assertThat(
                ExtensionAdaptiveSpider.httpsTwin("https://site.test/", "https://site.test/"),
                is(nullValue()));
        assertThat(
                ExtensionAdaptiveSpider.httpsTwin("http://site.test/", "https://u@site.test/"),
                is(nullValue()));
        assertThat(
                ExtensionAdaptiveSpider.httpsTwin("http://site.test/", "/relative"),
                is(nullValue()));
        assertThat(ExtensionAdaptiveSpider.httpsTwin("http://site.test/", null), is(nullValue()));
        assertThat(
                ExtensionAdaptiveSpider.httpsTwin("http://site.test/", "https://site.test/%zz"),
                is(nullValue()));
    }

    @Test
    void theDialogRefusesAStartUrlOutsideThePickedContext() {
        Context shop = new Context(null, 1);
        shop.setName("Shop");
        shop.addIncludeInContextRegex("http://shop\\.test/.*");
        assertThat(
                AdaptiveSpiderDialog.startOutsideContext("http://shop.test/", shop),
                is(nullValue()));
        // Without a path the URL is requested as http://shop.test/, which the context holds.
        assertThat(
                AdaptiveSpiderDialog.startOutsideContext("http://shop.test", shop),
                is(nullValue()));
        assertThat(
                AdaptiveSpiderDialog.startOutsideContext("http://other.test/", shop),
                containsString("is not in the context Shop"));
        // No context: the start URL's own site.
        assertThat(
                AdaptiveSpiderDialog.startOutsideContext("http://other.test/", null),
                is(nullValue()));
    }

    @Test
    void theDialogPicksTheOneContextThatHoldsTheStartUrl() {
        Context shop = new Context(null, 1);
        shop.addIncludeInContextRegex("http://shop\\.test/.*");
        Context empty = new Context(null, 2);
        Context all = new Context(null, 3);
        all.addIncludeInContextRegex(".*");
        assertThat(
                AdaptiveSpiderDialog.onlyContextHolding("http://shop.test/a", List.of(shop, empty)),
                is(shop));
        // An empty context (like Default Context) is never picked; two that hold it: none.
        assertThat(
                AdaptiveSpiderDialog.onlyContextHolding("http://other.test/", List.of(shop, empty)),
                is(nullValue()));
        assertThat(
                AdaptiveSpiderDialog.onlyContextHolding("http://shop.test/a", List.of(shop, all)),
                is(nullValue()));
        assertThat(AdaptiveSpiderDialog.onlyContextHolding("", List.of(shop)), is(nullValue()));
    }

    /** The shape of Quick Start's spider interface (quickstart add-on), for the proxy. */
    public interface ModernSpiderOptionShape {
        String getName();

        void startScan(java.net.URI uri, String browserId);

        void stopScan();

        boolean isRunning();
    }

    private static ModernSpiderOptionShape option(ExtensionAdaptiveSpider ext) {
        return (ModernSpiderOptionShape)
                java.lang.reflect.Proxy.newProxyInstance(
                        ModernSpiderOptionShape.class.getClassLoader(),
                        new Class<?>[] {ModernSpiderOptionShape.class},
                        new ExtensionAdaptiveSpider.QuickStartOption(ext));
    }

    @Test
    void theQuickStartChoiceStartsAScanOnlyWhenQuickStartAsks() throws Exception {
        ExtensionAdaptiveSpider ext = mock(ExtensionAdaptiveSpider.class);
        AdaptiveSpiderController controller = mock(AdaptiveSpiderController.class);
        AdaptiveSpiderScan scan = mock(AdaptiveSpiderScan.class);
        given(ext.getController()).willReturn(controller);
        given(controller.getScan(4)).willReturn(scan);
        given(scan.isRunning()).willReturn(true);
        given(ext.startFromQuickStart("http://site.test/", "chrome-headless")).willReturn(4);
        ModernSpiderOptionShape option = option(ext);
        assertThat(option.getName(), is("Adaptive Spider (WireZap, read only)"));
        assertThat(option.toString(), is(option.getName()));
        assertThat(option.isRunning(), is(false));
        option.stopScan();
        verify(controller, never()).stopScan(anyInt());
        verify(ext, never()).startFromQuickStart(anyString(), anyString());

        option.startScan(new java.net.URI("http://site.test/"), "chrome-headless");
        verify(ext).startFromQuickStart("http://site.test/", "chrome-headless");
        assertThat(option.isRunning(), is(true));
        option.stopScan();
        verify(controller).stopScan(4);
        assertThat(option.equals(option), is(true));
        assertThat(option.equals(option(ext)), is(false));
    }

    @Test
    void aQuickStartScanThatDidNotStartIsNotRunning() throws Exception {
        ExtensionAdaptiveSpider ext = mock(ExtensionAdaptiveSpider.class);
        given(ext.startFromQuickStart(anyString(), any())).willReturn(-1);
        ModernSpiderOptionShape option = option(ext);
        option.startScan(new java.net.URI("http://site.test/"), null);
        assertThat(option.isRunning(), is(false));
        option.stopScan();
        verify(ext, never()).getController();
    }

    @Test
    void quickStartRunsPagesInABrowserOnlyForChromeOrEdge() {
        assertThat(ExtensionAdaptiveSpider.wantsBrowser("chrome-headless", false), is(true));
        assertThat(ExtensionAdaptiveSpider.wantsBrowser("chromium", false), is(true));
        assertThat(ExtensionAdaptiveSpider.wantsBrowser("edge", false), is(true));
        assertThat(ExtensionAdaptiveSpider.wantsBrowser("firefox-headless", true), is(false));
        assertThat(ExtensionAdaptiveSpider.wantsBrowser("htmlunit", true), is(false));
        assertThat(ExtensionAdaptiveSpider.wantsBrowser(null, true), is(true));
        assertThat(ExtensionAdaptiveSpider.wantsBrowser(" ", false), is(false));
    }

    @Test
    void theOptionsPageKeepsWhatItSets() throws Exception {
        ZapXmlConfiguration conf = new ZapXmlConfiguration();
        AdaptiveSpiderParam p = new AdaptiveSpiderParam();
        p.load(conf);
        p.setMaxDurationMinutes(0);
        p.setMaxRequests(-5);
        p.setMaxDepth(-1);
        p.setThreadsPerHost(0);
        p.setActionMode(null);
        assertThat(p.getMaxDurationMinutes(), is(1));
        assertThat(p.getMaxRequests(), is(1));
        assertThat(p.getMaxDepth(), is(0));
        assertThat(p.getThreadsPerHost(), is(1));
        assertThat(p.getActionMode(), is(ActionPolicy.Mode.READ_ONLY));
        p.setMaxDurationMinutes(15);
        p.setMaxRequests(900);
        p.setMaxDepth(4);
        p.setThreadsPerHost(3);
        p.setActionMode(ActionPolicy.Mode.READ_AND_CHANGE);
        p.setBrowserByDefault(true);
        p.setBrowserPath("  /opt/chrome  ");
        p.setProbeWellKnown(false);
        p.setAnalyseScripts(false);
        p.setGraphqlIntrospection(true);
        AdaptiveSpiderParam reloaded = new AdaptiveSpiderParam();
        reloaded.load(conf);
        assertThat(reloaded.getMaxDurationMinutes(), is(15));
        assertThat(reloaded.getMaxRequests(), is(900));
        assertThat(reloaded.getMaxDepth(), is(4));
        assertThat(reloaded.getThreadsPerHost(), is(3));
        assertThat(reloaded.getActionMode(), is(ActionPolicy.Mode.READ_AND_CHANGE));
        assertThat(reloaded.isBrowserByDefault(), is(true));
        assertThat(reloaded.getBrowserPath(), is("/opt/chrome"));
        assertThat(reloaded.isProbeWellKnown(), is(false));
        assertThat(reloaded.isAnalyseScripts(), is(false));
        assertThat(reloaded.isGraphqlIntrospection(), is(true));
    }

    @Test
    void theOptionsPageRefusesABrowserProgramThatIsNotThere() throws Exception {
        assertThat(AdaptiveSpiderParam.browserPathProblem(""), is(nullValue()));
        assertThat(AdaptiveSpiderParam.browserPathProblem(null), is(nullValue()));
        assertThat(
                AdaptiveSpiderParam.browserPathProblem("/no/such/chrome"),
                containsString("No browser program at /no/such/chrome"));
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("wirezap-options");
        try {
            // A folder is not a program.
            assertThat(
                    AdaptiveSpiderParam.browserPathProblem(dir.toString()),
                    containsString("No browser program"));
        } finally {
            java.nio.file.Files.deleteIfExists(dir);
        }
    }

    @Test
    void theTabListsTheCrawlsPagesAndGapsAndKeepsRowsThatDidNotChange() throws Exception {
        Crawler c =
                crawl(
                        origin(),
                        page("<a href=\"/a\">a</a><a href=\"http://x.test/\">x</a>"),
                        false);
        List<Object[]> pages = AdaptiveSpiderController.pageRows(c.getEvidence());
        assertThat(pages.isEmpty(), is(false));
        Object[] first = pages.get(0);
        assertThat(first[0], is("guest"));
        assertThat(first[1], is("GET"));
        assertThat(first[2], is("http://site.test/"));
        assertThat(first[3], is(200));
        List<Object[]> gaps = AdaptiveSpiderController.gapRows(c.getEvidence());
        assertThat(
                gaps.stream().anyMatch(g -> "scope".equals(g[0]) && "origin".equals(g[3])),
                is(true));

        AdaptiveSpiderController.RowsModel model =
                new AdaptiveSpiderController.RowsModel(
                        "adaptiveSpider.panel.col.identity",
                        "adaptiveSpider.panel.col.method",
                        "adaptiveSpider.panel.col.url",
                        "adaptiveSpider.panel.col.status",
                        "adaptiveSpider.panel.col.verified",
                        "adaptiveSpider.panel.col.reason",
                        "adaptiveSpider.panel.col.source",
                        "adaptiveSpider.panel.col.depth",
                        "adaptiveSpider.panel.col.historyId");
        AtomicInteger events = new AtomicInteger();
        model.addTableModelListener(e -> events.incrementAndGet());
        assertThat(model.getColumnName(2), is("URL"));
        model.setRows(pages);
        assertThat(model.getRowCount(), is(pages.size()));
        assertThat(model.getColumnClass(3), is((Object) Integer.class));
        int afterFirst = events.get();
        // The tab refreshes every second: the same rows fire nothing (selection and scroll stay).
        model.setRows(AdaptiveSpiderController.pageRows(c.getEvidence()));
        assertThat(events.get(), is(afterFirst));
        model.setRows(List.of());
        assertThat(model.getRowCount(), is(0));
        assertThat(model.getRow(0), is(nullValue()));
    }

    @Test
    void aSiteThatDoesNotAnswerIsExplainedWithoutJavaClassNames() throws Exception {
        Crawler c =
                crawl(
                        origin(),
                        msg -> {
                            throw new java.net.ConnectException("Connection refused: getsockopt");
                        },
                        false);
        String problem = ExtensionAdaptiveSpider.problemOf(c, "http://site.test/");
        assertThat(problem, containsString("could not be reached: Connection refused."));
        assertThat(problem, containsString("Check the URL"));
        assertThat(problem.contains("java.net"), is(false));
        assertThat(
                ExtensionAdaptiveSpider.plainFailure(
                        "org.apache.hc.client5.http.HttpHostConnectException: Connect to"
                                + " https://127.0.0.1:443 failed: Connection refused: getsockopt"),
                is("Connect to https://127.0.0.1:443 failed: Connection refused"));
        assertThat(
                ExtensionAdaptiveSpider.plainFailure("java.net.UnknownHostException: nosuch.test"),
                is("the host name is not known (nosuch.test)"));
        assertThat(
                ExtensionAdaptiveSpider.plainFailure("java.net.SocketTimeoutException"),
                is("SocketTimeoutException"));
        assertThat(ExtensionAdaptiveSpider.plainFailure("plain words"), is("plain words"));
    }

    @Test
    void theDialogsWarningWrapsAndShowsItsTextNotMarkup() {
        javax.swing.JLabel label = new javax.swing.JLabel();
        // ZAP's look and feel turns HTML off in every label.
        label.putClientProperty("html.disable", Boolean.TRUE);
        AdaptiveSpiderDialog.wrap(label, "Read only <b>is</b> the default & safe");
        assertThat(label.getClientProperty("html.disable"), is(nullValue()));
        assertThat(label.getText(), containsString("<body style='width:"));
        assertThat(
                label.getText(),
                containsString("Read only &lt;b&gt;is&lt;/b&gt; the default &amp; safe"));
        assertThat(
                Constant.messages.getString(AdaptiveSpiderDialog.FIELD_CHANGES_WARNING),
                is(org.hamcrest.Matchers.not(containsString("<html>"))));
    }

    @Test
    void theDialogSaysBeforeTheCrawlWhenTheReaderOfScriptsIsMissing() {
        String property = "wirezap.jsExtract";
        String reader = System.getProperty(property);
        // The tests are given the reader the build made.
        assertThat(reader, is(org.hamcrest.Matchers.notNullValue()));
        assertThat(AdaptiveSpiderDialog.noScriptReader(), is(nullValue()));
        try {
            System.setProperty(property, "no-such-program");
            assertThat(
                    AdaptiveSpiderDialog.noScriptReader(),
                    is(Constant.messages.getString(AdaptiveSpiderDialog.FIELD_NO_SCRIPT_READER)));
            assertThat(
                    AdaptiveSpiderDialog.noScriptReader(),
                    containsString("will miss the links that only scripts hold"));
        } finally {
            System.setProperty(property, reader);
        }
        assertThat(AdaptiveSpiderDialog.noScriptReader(), is(nullValue()));
    }
}
