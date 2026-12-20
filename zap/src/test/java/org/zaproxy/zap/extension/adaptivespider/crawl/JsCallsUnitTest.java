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
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.page;
import static org.zaproxy.zap.extension.adaptivespider.crawl.FixtureSite.typed;

import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The adapter to {@code wirezap-js-calls} (rust/js-calls): its line protocol, what it does when the
 * program fails, and how the crawl uses what the program finds. A stand-in program in Java answers
 * here; the tests named live run the real program when it has been built.
 */
class JsCallsUnitTest extends CrawlTestBase {

    @TempDir Path dir;

    private final List<JsCalls> started = new ArrayList<>();

    @AfterEach
    void stopPrograms() {
        started.forEach(JsCalls::stop);
    }

    private JsCalls fake(String mode, String analysis, long timeoutMillis) throws IOException {
        return fake(mode, analysis, timeoutMillis, JsCalls.MAX_ANSWER);
    }

    private JsCalls fake(String mode, String analysis, long timeoutMillis, int maxAnswer)
            throws IOException {
        Path answer = dir.resolve("answer.json");
        Files.writeString(answer, "{\"id\":%ID%,\"analysis\":" + analysis + "}");
        String java =
                Path.of(System.getProperty("java.home"), "bin", "java").toAbsolutePath().toString();
        JsCalls j =
                new JsCalls(
                        List.of(
                                java,
                                "-cp",
                                System.getProperty("java.class.path"),
                                FakeJsCallsProgram.class.getName(),
                                mode,
                                answer.toString(),
                                dir.resolve("requests.log").toString()),
                        timeoutMillis,
                        maxAnswer);
        started.add(j);
        return j;
    }

    /** The stand-in programs of this test still running: their command names this test's folder. */
    private long running() {
        String mark = dir.toString();
        return ProcessHandle.current()
                .descendants()
                .filter(ProcessHandle::isAlive)
                .filter(p -> p.info().commandLine().orElse("").contains(mark))
                .count();
    }

    private static long millisSince(long t0) {
        return (System.nanoTime() - t0) / 1_000_000;
    }

    private List<String> requestsSent() throws IOException {
        Path log = dir.resolve("requests.log");
        return Files.exists(log) ? Files.readAllLines(log) : List.of();
    }

    private static final String ANALYSIS =
            "{\"requests\":["
                    + "{\"kind\":\"script\",\"method\":\"GET\",\"url\":\"/static/chunk.1.js\",\"contentType\":\"\",\"body\":\"\"},"
                    + "{\"kind\":\"fetch\",\"method\":\"POST\",\"url\":\"/api/notes\",\"contentType\":\"application/json\",\"body\":\"{\\\"text\\\":\\\"null\\\"}\"},"
                    + "{\"kind\":\"fetch\",\"method\":\"PUT\",\"url\":\"/api/unknown-body\",\"contentType\":\"\",\"body\":null}],"
                    + "\"datasets\":[{\"kind\":\"fetch\",\"url\":[{\"text\":\"/api/\"},{\"attr\":\"data-endpoint\"}],"
                    + "\"method\":[{\"attr\":\"data-verb\"}],\"contentType\":[],\"body\":[{\"attr\":\"data-payload\"}]},"
                    + "{\"kind\":\"navigate\",\"url\":[{\"attr\":\"data-go\"}],\"method\":[],\"contentType\":[],\"body\":[]}],"
                    + "\"summaries\":[{\"name\":\"api.get\",\"templates\":[],\"returns\":{\"t\":\"str\",\"v\":\"null\"}}],"
                    + "\"truncated\":false,\"parseErrors\":0}";

    @Test
    void anAnswerIsReadAsTheProgramWroteIt() {
        JsCalls.Result r = JsCalls.parse("{\"id\":7,\"analysis\":" + ANALYSIS + "}", 7);
        assertThat(r, is(notNullValue()));
        assertThat(
                r.calls().stream()
                        .map(c -> c.kind() + " " + c.method() + " " + c.url())
                        .collect(Collectors.toList()),
                contains(
                        "script GET /static/chunk.1.js",
                        "fetch POST /api/notes",
                        "fetch PUT /api/unknown-body"));
        // A body that looks like JSON, with "null" in it, stays the text it was.
        assertThat(r.calls().get(1).body(), is("{\"text\":\"null\"}"));
        assertThat(r.calls().get(2).body(), is(nullValue()));
        assertThat(r.templates(), hasSize(2));
        assertThat(r.templates().get(0).url().get(1), is(new JsCalls.Part(true, "data-endpoint")));
        // A summary is kept as JSON to give back, its "null" string a string.
        assertThat(r.summaries(), hasSize(1));
        assertThat(r.summaries().get(0), containsString("\"v\":\"null\""));
    }

    @Test
    void anAnswerToAnotherRequestOrWithoutAnalysisIsRefused() {
        assertThat(JsCalls.parse("{\"id\":8,\"analysis\":" + ANALYSIS + "}", 7), is(nullValue()));
        assertThat(JsCalls.parse("{\"id\":7,\"error\":\"unreadable\"}", 7), is(nullValue()));
        assertThat(JsCalls.parse("not json", 7), is(nullValue()));
        assertThat(
                JsCalls.parse("{\"id\":7,\"analysis\":{\"requests\":[{\"kind\":\"fetch\"}]}}", 7),
                is(nullValue()));
    }

    @Test
    void aTemplateIsFilledFromTheElementsAttributesOnly() {
        List<JsCalls.Part> parts =
                List.of(new JsCalls.Part(false, "/api/"), new JsCalls.Part(true, "data-id"));
        assertThat(JsCalls.fill(parts, Map.of("data-id", "7")), is("/api/7"));
        assertThat(JsCalls.fill(parts, Map.of("data-other", "7")), is(nullValue()));
    }

    @Test
    void theSummariesOfASiteAreKeptByNameAndBounded() {
        JsCalls.Known known = new JsCalls.Known();
        known.add("http://a.test", List.of("{\"name\":\"api.get\",\"v\":1}"));
        known.add("http://a.test", List.of("{\"name\":\"api.get\",\"v\":2}", "{\"name\":\"x\"}"));
        known.add("http://b.test", List.of("not json", "{\"no\":\"name\"}"));
        assertThat(
                known.get("http://a.test"),
                contains("{\"name\":\"api.get\",\"v\":2}", "{\"name\":\"x\"}"));
        assertThat(known.get("http://b.test"), is(empty()));
        List<String> many = new ArrayList<>();
        for (int i = 0; i < JsCalls.Known.MAX_PER_ORIGIN + 10; i++) {
            many.add("{\"name\":\"f" + i + "\"}");
        }
        known.add("http://c.test", many);
        assertThat(known.get("http://c.test"), hasSize(JsCalls.Known.MAX_PER_ORIGIN));
    }

    @Test
    void theProgramIsAskedOneScriptPerLineWithTheSummariesItGave() throws Exception {
        JsCalls j = fake("answer", ANALYSIS, 30_000);
        JsCalls.Result first = j.analyse("fetch('/a');", List.of());
        JsCalls.Result second = j.analyse("api.get('/b');", first.summaries());
        assertThat(second, is(notNullValue()));
        List<String> sent = requestsSent();
        assertThat(sent, hasSize(2));
        Map<String, Object> one = Json.object(Json.parse(sent.get(0)));
        assertThat(one.get("id"), is(1L));
        assertThat(one.get("source"), is("fetch('/a');"));
        assertThat(Json.array(one.get("known")), is(empty()));
        Map<String, Object> two = Json.object(Json.parse(sent.get(1)));
        assertThat(two.get("id"), is(2L));
        assertThat(
                Json.string(Json.object(Json.array(two.get("known")).get(0)).get("name")),
                is("api.get"));
    }

    @Test
    void aProgramThatStopsIsGivenUpAfterThreeFailuresInARow() throws Exception {
        JsCalls j = fake("exit", ANALYSIS, 30_000);
        for (int i = 0; i < JsCalls.MAX_FAILURES; i++) {
            assertThat(j.analyse("fetch('/a');", List.of()), is(nullValue()));
        }
        assertThat(j.isDisabled(), is(true));
        assertThat(j.analyse("fetch('/a');", List.of()), is(nullValue()));
    }

    @Test
    void aProgramThatDoesNotAnswerInTimeOrAnswersNonsenseFails() throws Exception {
        JsCalls silent = fake("silent", ANALYSIS, 1500);
        long t0 = System.nanoTime();
        assertThat(silent.analyse("fetch('/a');", List.of()), is(nullValue()));
        assertThat((System.nanoTime() - t0) / 1_000_000, lessThan(20_000L));
        assertThat(silent.isDisabled(), is(false));
        JsCalls garbage = fake("garbage", ANALYSIS, 30_000);
        assertThat(garbage.analyse("fetch('/a');", List.of()), is(nullValue()));
    }

    @Test
    void aProgramThatDoesNotReadIsGivenUpWithinTheTimeLimit() throws Exception {
        // A script far larger than a pipe holds: writing it would block on a program that does
        // not read, so the limit has to cover the writing too.
        JsCalls j = fake("deaf", ANALYSIS, 1500);
        String script = "fetch('/a');".repeat(200_000);
        long t0 = System.nanoTime();
        assertThat(j.analyse(script, List.of()), is(nullValue()));
        assertThat(millisSince(t0), lessThan(15_000L));
        assertThat(running(), is(0L));
        assertThat(j.isDisabled(), is(false));
    }

    @Test
    void anAnswerThatNeverEndsIsNotReadPastItsLimit() throws Exception {
        // A minute to answer, a mebibyte to answer in: the length ends it, long before the time.
        JsCalls j = fake("flood", ANALYSIS, 60_000, 1024 * 1024);
        long t0 = System.nanoTime();
        assertThat(j.analyse("fetch('/a');", List.of()), is(nullValue()));
        assertThat(millisSince(t0), lessThan(30_000L));
        assertThat(running(), is(0L));
    }

    @Test
    void anAnswerCutShortFailsAndThreeInARowGiveTheProgramUp() throws Exception {
        JsCalls j = fake("partial", ANALYSIS, 30_000);
        for (int i = 0; i < JsCalls.MAX_FAILURES; i++) {
            assertThat(j.analyse("fetch('/a');", List.of()), is(nullValue()));
        }
        assertThat(j.isDisabled(), is(true));
        assertThat(running(), is(0L));
    }

    @Test
    void aProgramThatStopsIsStartedAgainForTheNextScript() throws Exception {
        // It answers one script, then stops: each time it is started again and answers, so the
        // failures never run three in a row.
        JsCalls j = fake("once", ANALYSIS, 30_000);
        for (int round = 0; round < 4; round++) {
            assertThat(j.analyse("fetch('/a');", List.of()), is(notNullValue()));
            assertThat(j.analyse("fetch('/b');", List.of()), is(nullValue()));
        }
        assertThat(j.isDisabled(), is(false));
        assertThat(j.analyse("fetch('/c');", List.of()), is(notNullValue()));
        j.stop();
        assertThat(running(), is(0L));
    }

    @Test
    void answersAreReadALineEachUpToTheLimit() {
        BlockingQueue<Object> queue = new LinkedBlockingQueue<>();
        JsCalls.readLines(new StringReader("a\nbb\r\n12345\n"), queue, 5);
        assertThat(new ArrayList<>(queue).subList(0, 3), contains("a", "bb", "12345"));
        assertThat(queue.size(), is(4));
        assertThat(new ArrayList<>(queue).get(3) instanceof String, is(false));

        // One character more ends the reading, whether the line ends or not.
        for (String text : List.of("a\n123456\nb\n", "a\n123456")) {
            BlockingQueue<Object> q = new LinkedBlockingQueue<>();
            JsCalls.readLines(new StringReader(text), q, 5);
            List<Object> read = new ArrayList<>(q);
            assertThat(read.size(), is(2));
            assertThat(read.get(0), is("a"));
            assertThat(read.get(1) instanceof String, is(false));
        }
    }

    @Test
    void aScriptOverTheSizeLimitIsNotSent() throws Exception {
        JsCalls j = fake("answer", ANALYSIS, 30_000);
        assertThat(j.analyse("x".repeat(JsCalls.MAX_SOURCE + 1), List.of()), is(nullValue()));
        assertThat(requestsSent(), is(empty()));
    }

    private static FixtureSite scripted() {
        return new FixtureSite()
                .route(
                        "site.test/",
                        r ->
                                page(
                                        "Home",
                                        "<script src=\"/static/app.js\"></script>"
                                                + "<button data-endpoint=\"items\" data-verb=\"GET\">Items</button>"
                                                + "<button data-endpoint=\"comments\" data-verb=\"POST\" data-payload=\"text=hi\">Add</button>"
                                                + "<button data-endpoint=\"account\" data-verb=\"POST\" data-payload=\"x=1\">Delete account</button>"
                                                + "<span data-go=\"/go/next\">Next</span>"
                                                + "<span data-unrelated=\"1\">Other</span>"))
                .route("site.test/static/app.js", r -> typed("application/javascript", "/**/"))
                .prefix("site.test/static/chunk", r -> typed("application/javascript", "/**/"))
                .prefix("site.test/api/", r -> typed("application/json", "{\"ok\":true}"))
                .prefix("site.test/go/", r -> page("Next", "<p>next</p>"));
    }

    @Test
    void whatTheProgramFindsIsCrawledAsTheCrawlSendsEach() throws Exception {
        FixtureSite site = scripted();
        Crawler c = crawl(site, HOST + "/", config().jsCalls(fake("answer", ANALYSIS, 30_000)));
        List<String> arrived = site.arrivals();
        // A script a script loads, a page a handler goes to, a read a handler builds.
        assertThat(arrived, hasItem("GET http://site.test/static/chunk.1.js"));
        assertThat(arrived, hasItem("GET http://site.test/go/next"));
        assertThat(arrived, hasItem("GET http://site.test/api/items"));
        // With changes allowed, a write whose body is known is sent as a form is, with its body;
        // what the element's label names as destructive is not.
        List<FixtureSite.Request> writes =
                site.requests().stream()
                        .filter(r -> !"GET".equals(r.method))
                        .collect(Collectors.toList());
        assertThat(
                writes.stream()
                        .map(r -> r.method + " " + r.host + r.path + " " + r.body)
                        .sorted()
                        .collect(Collectors.toList()),
                contains(
                        "POST site.test/api/comments text=hi",
                        "POST site.test/api/notes {\"text\":\"null\"}"));
        assertThat(
                c.getEvidence().getSkippedActions().stream()
                        .map(s -> s.method() + " " + s.url() + " " + s.riskClass())
                        .collect(Collectors.toList()),
                hasItem("POST http://site.test/api/account DESTRUCTIVE"));
        // A write whose body is not known is listed, not sent.
        assertThat(site.count("PUT "), is(0L));
        assertThat(
                nodes(c, "guest").stream()
                        .filter(n -> !n.verified())
                        .map(n -> n.method() + " " + n.url())
                        .collect(Collectors.toList()),
                hasItem("PUT http://site.test/api/unknown-body"));
    }

    @Test
    void aReadOnlyCrawlRecordsAScriptsWritesForSomeoneToAuthorise() throws Exception {
        FixtureSite site = scripted();
        Crawler c =
                crawl(
                        site,
                        HOST + "/",
                        config().jsCalls(fake("answer", ANALYSIS, 30_000))
                                .actionPolicy(ActionPolicy.DEFAULT));
        assertThat(site.requests().stream().filter(r -> !"GET".equals(r.method)).count(), is(0L));
        assertThat(
                c.getEvidence().getObserved().stream()
                        .map(o -> o.method() + " " + o.url() + " " + o.body())
                        .collect(Collectors.toList()),
                hasItem("POST http://site.test/api/comments text=hi"));
        // The reads are crawled all the same.
        assertThat(site.arrivals(), hasItem("GET http://site.test/api/items"));
    }

    @Test
    void withoutTheProgramTheCrawlReadsScriptsAsText() throws Exception {
        FixtureSite site = scripted();
        crawl(site, HOST + "/", config());
        assertThat(site.arrivals(), not(hasItem("GET http://site.test/static/chunk.1.js")));
        assertThat(site.arrivals(), not(hasItem("GET http://site.test/api/items")));
    }

    private static JsCalls live() {
        String path = System.getProperty("wirezap.test.jsCalls");
        assumeTrue(
                path != null && new File(path).canExecute(),
                "wirezap-js-calls is not built (cargo build in rust/)");
        return new JsCalls(List.of(path, "serve"));
    }

    @Test
    void liveTheConsoleOfASinglePageAppIsCrawledThroughItsChunks() {
        JsCalls program = live();
        started.add(program);
        String console =
                "var api = {\n"
                        + "  get: function (u, p) { return fetch(u + (p ? '?' + new URLSearchParams(p) : '')); },\n"
                        + "  json: function (u, b) { return fetch(u, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(b)}); }\n"
                        + "};\n"
                        + "var BUILD = 'b1';\n"
                        + "function load(n) { var s = document.createElement('script'); s.src = '/static/chunk.' + n + '.' + BUILD + '.js'; document.head.appendChild(s); }\n"
                        + "for (var i = 1; i <= 2; i++) load(i);\n"
                        + "document.querySelectorAll('[data-go]').forEach(function (b) { b.addEventListener('click', function () { location.assign(b.dataset.go); }); });\n";
        FixtureSite site =
                new FixtureSite()
                        .route(
                                "site.test/",
                                r ->
                                        page(
                                                "Console",
                                                "<script src=\"/static/console.js\"></script>"
                                                        + "<button data-go=\"/reports/weekly\">Weekly</button>"))
                        .route(
                                "site.test/static/console.js",
                                r -> typed("application/javascript", console))
                        .route(
                                "site.test/static/chunk.1.b1.js",
                                r ->
                                        typed(
                                                "application/javascript",
                                                "(function () { api.get('/api/orders' + '/search', {q: 'lamp'}); })();"))
                        .route(
                                "site.test/static/chunk.2.b1.js",
                                r ->
                                        typed(
                                                "application/javascript",
                                                "(function () { api.json('/api/projects', {name: 'x', qty: 2}); })();"))
                        .prefix("site.test/api/", r -> typed("application/json", "{\"ok\":true}"))
                        .prefix("site.test/reports/", r -> page("Report", "<p>r</p>"));
        crawl(site, HOST + "/", config().jsCalls(program));
        List<String> arrived = site.arrivals();
        assertThat(arrived, hasItem("GET http://site.test/static/chunk.1.b1.js"));
        assertThat(arrived, hasItem("GET http://site.test/static/chunk.2.b1.js"));
        assertThat(arrived, hasItem("GET http://site.test/api/orders/search?q=lamp"));
        assertThat(arrived, hasItem("GET http://site.test/reports/weekly"));
        FixtureSite.Request post =
                site.requests().stream()
                        .filter(r -> "POST".equals(r.method))
                        .findFirst()
                        .orElseThrow(() -> new AssertionError("no POST in " + arrived));
        assertThat(post.path, is("/api/projects"));
        assertThat(post.body, is("{\"name\":\"x\",\"qty\":2}"));
        assertThat(post.headers.get("content-type"), is("application/json"));
    }
}
