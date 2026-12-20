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
package org.zaproxy.zap.network;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link CrawlResponseReuse}. */
class CrawlResponseReuseUnitTest {

    private static final int CLIENT = HttpSender.CLIENT_SPIDER_INITIATOR;
    private static final int[] CRAWLERS = {
        HttpSender.SPIDER_INITIATOR, HttpSender.AJAX_SPIDER_INITIATOR, CLIENT
    };
    private static final String PAGE = "http://museum.example/visit";
    private static final String OTHER_PAGE = "http://museum.example/plan";
    private static final String OTHER_HOST = "http://collection.example/visit";

    /** How long apart {@link #learn} sends a request. */
    private static final long SPAN = 10_000;

    /** 2025-12-06T05:46:40Z, the start of the clock. */
    private static final String START_DATE = "Sat, 06 Dec 2025 05:46:40 GMT";

    private AtomicLong clock;
    private AtomicInteger maxAge;
    private AtomicBoolean uncacheable;
    private AtomicBoolean browserReads;
    private AtomicReference<Object> session;
    private CrawlResponseReuse reuse;

    @BeforeEach
    void setUp() {
        clock = new AtomicLong(1_765_000_000_000L);
        maxAge = new AtomicInteger(60);
        uncacheable = new AtomicBoolean();
        browserReads = new AtomicBoolean();
        session = new AtomicReference<>(new Object());
        reuse =
                new CrawlResponseReuse(
                        clock::get, maxAge::get, uncacheable::get, browserReads::get, session::get);
    }

    private static HttpMessage request(String method, String url, String... headers) {
        StringBuilder header = new StringBuilder(method + " " + url + " HTTP/1.1\r\n");
        if (url.contains("://")) {
            header.append("Host: ").append(url.split("/")[2]).append("\r\n");
        }
        for (String field : headers) {
            header.append(field).append("\r\n");
        }
        try {
            return new HttpMessage(new HttpRequestHeader(header + "\r\n"));
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static HttpMessage get(String url, String... headers) {
        return request("GET", url, headers);
    }

    private static void respond(HttpMessage msg, int status, String body, String... headers) {
        StringBuilder header = new StringBuilder("HTTP/1.1 " + status + " Reason\r\n");
        if (!List.of(headers).toString().contains("Content-Type")) {
            header.append("Content-Type: text/html\r\n");
        }
        header.append("Content-Length: ")
                .append(body.getBytes(StandardCharsets.UTF_8).length)
                .append("\r\n");
        for (String field : headers) {
            header.append(field).append("\r\n");
        }
        try {
            msg.setResponseHeader(header + "\r\n");
        } catch (Exception e) {
            throw new AssertionError(e);
        }
        msg.setResponseBody(body.getBytes(StandardCharsets.UTF_8));
        msg.setResponseFromTargetHost(true);
    }

    /** Completes a message the target answered, as the sender does. */
    private void complete(CrawlResponseReuse.Request request, HttpMessage msg) {
        reuse.afterSend(request, msg, CrawlResponseReuse.Response.of(msg));
    }

    /** Sends a message through the inventory; returns true if the target was asked. */
    private boolean send(int initiator, HttpMessage msg, String body, String... headers) {
        return send(initiator, msg, 200, body, headers);
    }

    private boolean send(
            int initiator, HttpMessage msg, int status, String body, String... headers) {
        CrawlResponseReuse.Request request = reuse.beforeSend(initiator, msg, () -> true);
        CrawlResponseReuse.Copy copy = reuse.lookup(request);
        if (copy != null && copy.answers(msg) && copy.applyTo(msg)) {
            return false;
        }
        respond(msg, status, body, headers);
        complete(request, msg);
        return true;
    }

    /**
     * Sends the request twice, {@link #SPAN} apart, with the same response, so the inventory may
     * reuse it for as long.
     */
    private void learn(int initiator, String url, String body, String... headers) {
        assertThat(send(initiator, get(url), body, headers), is(true));
        clock.addAndGet(SPAN);
        assertThat(send(initiator, get(url), body, headers), is(true));
    }

    /** Letters chosen with the given seed, one byte each in UTF-8. */
    private static String text(int length, long seed) {
        Random random = new Random(seed);
        StringBuilder text = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            text.append((char) ('a' + random.nextInt(26)));
        }
        return text.toString();
    }

    private boolean served(int initiator, HttpMessage msg) {
        CrawlResponseReuse.Copy copy = reuse.lookup(reuse.beforeSend(initiator, msg, () -> true));
        return copy != null && copy.answers(msg) && copy.applyTo(msg);
    }

    @Test
    void shouldAnswerARepeatedCrawlRequestWithAnAgedMarkedCopy() {
        // Given
        learn(CLIENT, PAGE, "page");
        clock.addAndGet(3_500);
        HttpMessage repeat = get(PAGE, "Accept: */*");
        // As if the message object had been sent before.
        repeat.setResponseFromTargetHost(true);
        // When
        boolean served = served(CLIENT, repeat);
        // Then
        assertThat(served, is(true));
        assertThat(repeat.getResponseHeader().getStatusCode(), is(200));
        assertThat(repeat.getResponseBody().toString(), is("page"));
        assertThat(repeat.getResponseHeader().getHeader("Age"), is("3"));
        // Confirmed 10 s apart, so reused for 10 s at most.
        assertThat(
                repeat.getResponseHeader().getHeaderValues("Cache-Status"),
                contains("WireZap; hit; ttl=6"));
        assertThat(repeat.getResponseHeader().getHeader("Content-Type"), is("text/html"));
        assertThat(repeat.isResponseFromTargetHost(), is(false));
        assertThat(repeat.getNote(), containsString("2025-12-06T05:46:50Z"));
        assertThat(repeat.getTimeElapsedMillis(), is(0));
        assertThat(repeat.getTimeSentMillis(), is(clock.get()));
        assertThat(reuse.size(), is(1));
    }

    @Test
    void shouldAddItselfToTheCacheStatusAfterTheCachesBeforeIt() {
        // Given
        send(
                CLIENT,
                get(PAGE),
                "page",
                "Cache-Control: max-age=60",
                "Cache-Status: ExampleCDN; hit; ttl=30");
        clock.addAndGet(20_500);
        HttpMessage repeat = get(PAGE);
        // When
        boolean served = served(CLIENT, repeat);
        // Then
        assertThat(served, is(true));
        assertThat(
                repeat.getResponseHeader().getHeaderValues("Cache-Status"),
                contains("ExampleCDN; hit; ttl=30", "WireZap; hit; ttl=39"));
    }

    @Test
    void shouldGiveTheRemainingLifetimeTheConfiguredLimitAllows() {
        // Given
        maxAge.set(30);
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=600");
        clock.addAndGet(1_000);
        HttpMessage repeat = get(PAGE);
        // When
        served(CLIENT, repeat);
        // Then
        assertThat(
                repeat.getResponseHeader().getHeader("Cache-Status"), is("WireZap; hit; ttl=29"));
    }

    @Test
    void shouldAskTheTargetUntilItSentTheSameResponseTwice() {
        assertThat(send(CLIENT, get(PAGE), "page"), is(true));
        assertThat(reuse.size(), is(1));
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(send(CLIENT, get(PAGE), "page"), is(true));
        assertThat(served(CLIENT, get(PAGE)), is(true));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "Cache-Control: max-age=600",
                "Cache-Control: public, Max-Age=\"600\"",
                "Expires: Sat, 06 Dec 2025 05:56:40 GMT|Date: " + START_DATE,
                "Cache-Control: max-age=600, must-revalidate|Pragma: x"
            })
    void shouldAnswerAtOnceAResponseTheTargetGaveALifetime(String fields) {
        assertThat(send(CLIENT, get(PAGE), "page", fields.split("\\|")), is(true));
        assertThat(served(CLIENT, get(PAGE)), is(true));
    }

    @Test
    void shouldReuseAResponseOnlyForItsRemainingLifetime() {
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=30", "Age: 20");
        clock.addAndGet(9_999);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        clock.addAndGet(1);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.size(), is(0));
        // Expires counts from Date.
        send(
                CLIENT,
                get(OTHER_PAGE),
                "plan",
                "Expires: Sat, 06 Dec 2025 05:47:10 GMT",
                "Date: Sat, 06 Dec 2025 05:47:00 GMT");
        clock.addAndGet(9_999);
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(true));
        clock.addAndGet(1);
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(false));
        // Without Date it counts from when it was received.
        long now = clock.get();
        String expires =
                java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME.format(
                        java.time.Instant.ofEpochMilli(now + 5_000)
                                .atZone(java.time.ZoneOffset.UTC));
        send(CLIENT, get(OTHER_HOST), "kept", "Expires: " + expires);
        clock.addAndGet(4_999);
        assertThat(served(CLIENT, get(OTHER_HOST)), is(true));
        clock.addAndGet(1);
        assertThat(served(CLIENT, get(OTHER_HOST)), is(false));
    }

    @Test
    void shouldNotReuseALifetimeLongerThanTheConfiguredAge() {
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=600");
        clock.addAndGet(60_000);
        assertThat(served(CLIENT, get(PAGE)), is(false));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "Cache-Control: no-store",
                "Cache-Control: no-cache",
                "Cache-Control: Private, No-Cache",
                "Cache-Control: no-cache=\"Set-Cookie\"",
                "Cache-Control: max-age=600, no-store",
                "Cache-Control: max-age=0",
                "Cache-Control: max-age=soon",
                "Cache-Control: max-age=30|Age: 30",
                "Pragma: no-cache",
                "Pragma: No-Cache|Cache-Control: max-age=600",
                "Expires: 0",
                "Expires: Sat, 06 Dec 2025 05:46:39 GMT|Date: " + START_DATE,
                "Expires: tomorrow|Date: " + START_DATE,
                "Expires: Sat, 06 Dec 2025 05:56:40 GMT|Date: soon"
            })
    void shouldNotReuseAResponseTheTargetDoesNotAllowToBeReused(String fields) {
        // Given
        learn(CLIENT, OTHER_PAGE, "plan");
        // When
        learn(CLIENT, PAGE, "page", fields.split("\\|"));
        // Then
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(true));
        assertThat(reuse.size(), is(1));
    }

    @Test
    void shouldForgetAStoredResponseWhenTheTargetNoLongerAllowsItsReuse() {
        learn(CLIENT, PAGE, "page");
        // A request that asks the target again receives the same page, now marked no-store.
        send(CLIENT, get(PAGE, "Cache-Control: no-cache"), "page", "Cache-Control: no-store");
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldReuseResponsesMarkedNotToBeReusedOnlyWhenAllowedAndSentTwice() {
        uncacheable.set(true);
        assertThat(send(CLIENT, get(PAGE), "page", "Cache-Control: no-store"), is(true));
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(send(CLIENT, get(PAGE), "page", "Cache-Control: no-store"), is(true));
        assertThat(served(CLIENT, get(PAGE)), is(true));
        // An expired lifetime is also confirmed first.
        assertThat(send(CLIENT, get(OTHER_PAGE), "plan", "Cache-Control: max-age=0"), is(true));
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(false));
        // Read on each response.
        uncacheable.set(false);
        assertThat(send(CLIENT, get(OTHER_PAGE), "plan", "Cache-Control: max-age=0"), is(true));
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(false));
    }

    @Test
    void shouldAskTheTargetAgainAfterReusingAResponseThreeTimes() {
        learn(CLIENT, PAGE, "page");
        for (int i = 0; i < CrawlResponseReuse.SERVES_BEFORE_CONFIRMATION; i++) {
            assertThat(served(CLIENT, get(PAGE)), is(true));
        }
        assertThat(send(CLIENT, get(PAGE), "page"), is(true));
        // The target confirmed it, so it is reused again.
        for (int i = 0; i < CrawlResponseReuse.SERVES_BEFORE_CONFIRMATION; i++) {
            assertThat(served(CLIENT, get(PAGE)), is(true));
        }
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.size(), is(1));
    }

    @Test
    void shouldStopReusingARequestWhoseResponseChangedAndForgetItsHost() {
        // Given
        learn(CLIENT, PAGE, "page");
        learn(CLIENT, OTHER_PAGE, "plan");
        learn(HttpSender.SPIDER_INITIATOR, PAGE, "page");
        learn(CLIENT, OTHER_HOST, "kept");
        for (int i = 0; i < CrawlResponseReuse.SERVES_BEFORE_CONFIRMATION; i++) {
            served(CLIENT, get(PAGE));
        }
        // When
        assertThat(send(CLIENT, get(PAGE), "page, 1 visitor"), is(true));
        // Then
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(false));
        assertThat(served(HttpSender.SPIDER_INITIATOR, get(PAGE)), is(false));
        assertThat(served(CLIENT, get(OTHER_HOST)), is(true));
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(nullValue()));
        // Other pages of the host are learnt again; the changing request is not.
        learn(CLIENT, OTHER_PAGE, "plan");
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(true));
        assertThat(send(CLIENT, get(PAGE), "page, 2 visitors"), is(true));
        assertThat(send(CLIENT, get(PAGE), "page, 2 visitors"), is(true));
        assertThat(reuse.size(), is(2));
    }

    @ParameterizedTest
    @CsvSource({
        "200, page, application/json",
        "302, page, text/html",
        "404, page, text/html",
        "200, '', text/html",
        "200, pagE, text/html"
    })
    void shouldTreatAnotherStatusTypeOrBodyAsAChange(int status, String body, String type) {
        learn(CLIENT, PAGE, "page", "Vary: Accept-Encoding");
        send(CLIENT, get(PAGE, "Cache-Control: no-cache"), status, body, "Content-Type: " + type);
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(nullValue()));
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldCompareOnlyWithTheResponseTheRequestWouldReceive() {
        learn(CLIENT, PAGE, "English", "Vary: Accept-Language");
        learn(CLIENT, OTHER_PAGE, "plan");
        // Another variant is not a change.
        send(CLIENT, get(PAGE, "Accept-Language: fr"), "French", "Vary: Accept-Language");
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(true));
        assertThat(served(CLIENT, get(PAGE)), is(true));
        // Nor is a response after the stored one expired.
        clock.addAndGet(60_000);
        learn(CLIENT, OTHER_PAGE, "plan");
        send(CLIENT, get(PAGE), "English, updated", "Vary: Accept-Language");
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(true));
    }

    @Test
    void shouldAnswerADocumentRequestOnlyWithAResponseToOne() {
        // Given
        learn(CLIENT, PAGE, "page");
        // When / Then
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Dest: document")), is(false));
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Dest: Document ")), is(false));
        assertThat(
                served(CLIENT, get(PAGE, "Sec-Fetch-Dest: empty", "Sec-Fetch-Dest: document")),
                is(false));
        // A value a sender listener sets with spaces is read without them.
        HttpMessage padded = get(PAGE);
        padded.getRequestHeader().setHeader("Sec-Fetch-Dest", " document ");
        assertThat(served(CLIENT, padded), is(false));
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Dest: iframe")), is(true));
        // The same response to a document request then answers every kind of request.
        HttpMessage navigation = get(PAGE, "Sec-Fetch-Dest: document", "Sec-Fetch-Mode: navigate");
        assertThat(send(CLIENT, navigation, "page"), is(true));
        for (String dest : new String[] {"document", "empty"}) {
            assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Dest: " + dest)), is(true));
        }
        // And stays a document response when another kind of request confirms it.
        clock.addAndGet(1_000);
        send(CLIENT, get(PAGE, "Sec-Fetch-Dest: empty", "Cache-Control: no-cache"), "page");
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Dest: document")), is(true));
        assertThat(reuse.size(), is(1));
    }

    private static final String[] LOAD = {
        "Sec-Fetch-Site: none", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document"
    };
    private static final String[] READ = {
        "Sec-Fetch-Site: none", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty"
    };

    @Test
    void shouldAnswerTheBrowsersReadsByDefault() {
        assertThat(CrawlResponseReuse.DEFAULT_BROWSER_READS, is(true));
        assertThat(CrawlResponseReuse.browserReads(null), is(true));
        assertThat(CrawlResponseReuse.browserReads(new ZapXmlConfiguration()), is(true));
    }

    @ParameterizedTest
    @CsvSource({
        "true, true",
        "false, false",
        "FALSE, false",
        "off, false",
        "on, true",
        "not a switch, false"
    })
    void shouldReadWhetherTheBrowsersReadsAreAnswered(String value, boolean answered) {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(CrawlResponseReuse.BROWSER_READS_KEY, value);

        assertThat(CrawlResponseReuse.browserReads(config), is(answered));
    }

    @Test
    void shouldLeaveTheBrowsersReadToTheTargetUnlessBrowserReadsAreOn() {
        // Given
        assertThat(send(CLIENT, get(PAGE, LOAD), "page"), is(true));
        clock.addAndGet(150);
        // When / Then
        assertThat(select(CLIENT, get(PAGE, READ)), is(nullValue()));
        assertThat(served(CLIENT, get(PAGE, READ)), is(false));
        // The option is read for each request.
        browserReads.set(true);
        assertThat(served(CLIENT, get(PAGE, READ)), is(true));
        browserReads.set(false);
        assertThat(select(CLIENT, get(PAGE, READ)), is(nullValue()));
        assertThat(served(CLIENT, get(PAGE, READ)), is(false));
    }

    @Test
    void shouldAnswerTheBrowsersOwnReadOfAPageItJustLoadedWithTheResponseItRendered() {
        browserReads.set(true);
        // Given
        assertThat(send(CLIENT, get(PAGE, LOAD), "page"), is(true));
        clock.addAndGet(150);
        HttpMessage read = get(PAGE, READ);
        // When
        boolean served = served(CLIENT, read);
        // Then
        assertThat(served, is(true));
        assertThat(read.getResponseBody().toString(), is("page"));
        assertThat(read.getResponseHeader().getHeader("Age"), is("0"));
        assertThat(
                read.getResponseHeader().getHeaderValues("Cache-Status"),
                contains("WireZap; hit; ttl=0"));
        assertThat(read.isResponseFromTargetHost(), is(false));
        // Up to the last moment of the window, and as often as any other response.
        clock.addAndGet(CrawlResponseReuse.READ_AFTER_DOCUMENT_MILLIS - 150);
        assertThat(served(CLIENT, get(PAGE, READ)), is(true));
        assertThat(served(CLIENT, get(PAGE, READ)), is(true));
        assertThat(select(CLIENT, get(PAGE, READ)), is(nullValue()));
        assertThat(served(CLIENT, get(PAGE, READ)), is(false));
    }

    @Test
    void shouldNotLetTheBrowserReadAPageOnceTheWindowAfterItsLoadHasPassed() {
        browserReads.set(true);
        send(CLIENT, get(PAGE, LOAD), "page");
        clock.addAndGet(CrawlResponseReuse.READ_AFTER_DOCUMENT_MILLIS + 1);
        // Not even chosen, so the sender's listeners are not told of a copy.
        assertThat(select(CLIENT, get(PAGE, READ)), is(nullValue()));
        assertThat(served(CLIENT, get(PAGE, READ)), is(false));
    }

    @Test
    void shouldReadTheFetchMetadataOfTheBrowsersReadInAnyCase() {
        browserReads.set(true);
        send(CLIENT, get(PAGE, LOAD), "page");
        assertThat(
                served(CLIENT, get(PAGE, "Sec-Fetch-Site: None", "Sec-Fetch-Dest: Empty")),
                is(true));
    }

    @Test
    void shouldCheckTheReadWindowAgainWhenTheCopyIsApplied() {
        browserReads.set(true);
        // Given
        send(CLIENT, get(PAGE, LOAD), "page");
        clock.addAndGet(CrawlResponseReuse.READ_AFTER_DOCUMENT_MILLIS);
        HttpMessage read = get(PAGE, READ);
        CrawlResponseReuse.Copy copy = select(CLIENT, read);
        assertThat(copy, is(notNullValue()));
        // When the listeners take the rest of the window
        clock.addAndGet(1);
        // Then
        assertThat(copy.applyTo(read), is(false));
        assertThat(read.getResponseHeader().isEmpty(), is(true));
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(
            delimiter = '|',
            value = {
                // The crawler loads the page again: a document needs two identical responses.
                "load again|Sec-Fetch-Site: none,Sec-Fetch-Mode: navigate,Sec-Fetch-Dest: document",
                // A page's own request, or one without Fetch Metadata, as the Traditional Spider.
                "page fetch|Sec-Fetch-Site: same-origin,Sec-Fetch-Mode: cors,Sec-Fetch-Dest: empty",
                "no metadata|Accept: */*",
                "no site|Sec-Fetch-Mode: cors,Sec-Fetch-Dest: empty",
                "no destination|Sec-Fetch-Site: none,Sec-Fetch-Mode: cors",
                // Something other than a read of the page.
                "script|Sec-Fetch-Site: none,Sec-Fetch-Mode: no-cors,Sec-Fetch-Dest: script",
                "frame|Sec-Fetch-Site: none,Sec-Fetch-Mode: navigate,Sec-Fetch-Dest: iframe",
                "mixed site|Sec-Fetch-Site: none,Sec-Fetch-Site: same-origin,Sec-Fetch-Dest: empty",
                "mixed destination|Sec-Fetch-Site: none,Sec-Fetch-Dest: empty,Sec-Fetch-Dest: image",
            })
    void shouldAnswerOnlyTheBrowsersOwnReadFromAFirstResponse(String name, String fields) {
        browserReads.set(true);
        // Given
        send(CLIENT, get(PAGE, LOAD), "page");
        clock.addAndGet(100);
        // When / Then
        assertThat(served(CLIENT, get(PAGE, fields.split(","))), is(false));
        assertThat(served(CLIENT, get(PAGE, READ)), is(true));
    }

    @Test
    void shouldNotLetTheBrowserReadAResponseThatNoDocumentRequestReceived() {
        browserReads.set(true);
        send(CLIENT, get(PAGE, READ), "page");
        clock.addAndGet(100);
        assertThat(served(CLIENT, get(PAGE, READ)), is(false));
        send(
                CLIENT,
                get(OTHER_PAGE, "Sec-Fetch-Site: same-origin", "Sec-Fetch-Dest: document"),
                "plan");
        assertThat(served(CLIENT, get(OTHER_PAGE, READ)), is(true));
    }

    @ParameterizedTest
    @ValueSource(strings = {"no-store", "no-cache", "max-age=0", "private, no-cache"})
    void shouldNotLetTheBrowserReadAResponseTheTargetForbadeReusing(String directives) {
        browserReads.set(true);
        // Given
        send(CLIENT, get(PAGE, LOAD), "page", "Cache-Control: " + directives);
        clock.addAndGet(100);
        // When / Then
        assertThat(served(CLIENT, get(PAGE, READ)), is(false));
        // Unless asked to.
        uncacheable.set(true);
        send(CLIENT, get(OTHER_PAGE, LOAD), "plan", "Cache-Control: " + directives);
        assertThat(served(CLIENT, get(OTHER_PAGE, READ)), is(true));
    }

    @Test
    void shouldNotLetTheBrowserReadAPageAfterSomethingChangedTheTarget() {
        browserReads.set(true);
        // A form the page posts, or a cookie a response sets, removes the response it loaded.
        send(CLIENT, get(PAGE, LOAD), "page");
        send(CLIENT, request("POST", OTHER_PAGE), "posted");
        assertThat(served(CLIENT, get(PAGE, READ)), is(false));
        send(CLIENT, get(PAGE, LOAD), "page");
        send(CLIENT, get(OTHER_PAGE, LOAD), "plan", "Set-Cookie: sid=1");
        assertThat(served(CLIENT, get(PAGE, READ)), is(false));
    }

    @Test
    void shouldStillAskTheTargetForTheNextLoadAfterTheBrowserReadThePage() {
        browserReads.set(true);
        // Given
        send(CLIENT, get(PAGE, LOAD), "page");
        clock.addAndGet(100);
        assertThat(served(CLIENT, get(PAGE, READ)), is(true));
        clock.addAndGet(5_000);
        // When / Then
        assertThat(send(CLIENT, get(PAGE, LOAD), "page"), is(true));
        // The same response twice: confirmed for the 5.1 seconds the target kept it.
        assertThat(served(CLIENT, get(PAGE, LOAD)), is(true));
        // A changed one marks the request as changing, so neither is reused again.
        assertThat(send(CLIENT, get(OTHER_PAGE, LOAD), "plan"), is(true));
        clock.addAndGet(100);
        assertThat(served(CLIENT, get(OTHER_PAGE, READ)), is(true));
        assertThat(send(CLIENT, get(OTHER_PAGE, LOAD), "plan, updated"), is(true));
        assertThat(served(CLIENT, get(OTHER_PAGE, READ)), is(false));
    }

    @Test
    void shouldLetOnlyTheSpiderThatLoadedThePageReadIt() {
        browserReads.set(true);
        send(CLIENT, get(PAGE, LOAD), "page");
        assertThat(served(HttpSender.AJAX_SPIDER_INITIATOR, get(PAGE, READ)), is(false));
        assertThat(
                served(CLIENT, get(PAGE, READ[0], READ[1], READ[2], "Cookie: sid=2")), is(false));
        assertThat(served(CLIENT, get(PAGE, READ)), is(true));
    }

    @Test
    void shouldAnswerADocumentRequestFromAFirstResponseOnlyWithALifetime() {
        send(CLIENT, get(PAGE, "Sec-Fetch-Dest: document"), "page", "Cache-Control: max-age=60");
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Dest: document")), is(true));
        send(CLIENT, get(OTHER_PAGE, "Sec-Fetch-Dest: empty"), "plan", "Cache-Control: max-age=60");
        assertThat(served(CLIENT, get(OTHER_PAGE, "Sec-Fetch-Dest: document")), is(false));
    }

    @ParameterizedTest
    @ValueSource(
            ints = {
                HttpSender.SPIDER_INITIATOR,
                HttpSender.AJAX_SPIDER_INITIATOR,
                HttpSender.CLIENT_SPIDER_INITIATOR
            })
    void shouldAnswerEachCrawlerOnlyWithTheResponsesItReceived(int initiator) {
        // Given
        learn(initiator, PAGE, "page");
        // When / Then
        for (int other : CRAWLERS) {
            if (other != initiator) {
                assertThat(reuse.beforeSend(other, get(PAGE), () -> true), is(notNullValue()));
                assertThat(served(other, get(PAGE)), is(false));
            }
        }
        assertThat(served(initiator, get(PAGE)), is(true));
        assertThat(reuse.size(), is(1));
    }

    @ParameterizedTest
    @ValueSource(
            ints = {
                HttpSender.PROXY_INITIATOR,
                HttpSender.ACTIVE_SCANNER_INITIATOR,
                HttpSender.FUZZER_INITIATOR,
                HttpSender.AUTHENTICATION_INITIATOR,
                HttpSender.MANUAL_REQUEST_INITIATOR,
                HttpSender.FORCED_BROWSE_INITIATOR,
                HttpSender.AUTHENTICATION_POLL_INITIATOR,
                0,
                99
            })
    void shouldNeitherAnswerNorRecordOtherComponents(int initiator) {
        learn(initiator, PAGE, "page");
        assertThat(reuse.size(), is(0));
        learn(CLIENT, PAGE, "page");
        assertThat(reuse.beforeSend(initiator, get(PAGE), () -> true), is(nullValue()));
        assertThat(served(initiator, get(PAGE)), is(false));
    }

    @Test
    void shouldExpireAtTheConfiguredAgeAndIgnoreAClockGoingBack() {
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=600");
        clock.addAndGet(59_999);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        clock.addAndGet(1);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.size(), is(0));
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=600");
        clock.addAndGet(-1);
        assertThat(served(CLIENT, get(PAGE)), is(false));
    }

    @Test
    void shouldReuseAResponseWithoutALifetimeOnlyAsLongAsItWasSeenUnchanged() {
        long start = clock.get();
        send(CLIENT, get(PAGE), "page");
        // Unchanged for 10 seconds.
        clock.set(start + 10_000);
        send(CLIENT, get(PAGE), "page");
        clock.set(start + 20_000);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        clock.set(start + 20_001);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        // Unchanged for 20.001 seconds.
        assertThat(send(CLIENT, get(PAGE), "page"), is(true));
        clock.set(start + 40_002);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        // Unchanged for 70 seconds, but never reused for longer than the configured age.
        clock.set(start + 70_000);
        assertThat(send(CLIENT, get(PAGE), "page"), is(true));
        clock.set(start + 129_999);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        clock.set(start + 130_000);
        assertThat(served(CLIENT, get(PAGE)), is(false));
    }

    @ParameterizedTest
    @ValueSource(strings = {"same-origin", "same-site", "cross-site", "Same-Origin"})
    void shouldAnswerWhatAPageSendsOnlyWithResponsesTheTargetGaveALifetime(String site) {
        // Given
        learn(CLIENT, PAGE, "page");
        send(CLIENT, get(OTHER_PAGE), "plan", "Cache-Control: max-age=60");
        // When / Then
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Site: " + site)), is(false));
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Site: none")), is(true));
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Site: None")), is(true));
        assertThat(served(CLIENT, get(PAGE)), is(true));
        assertThat(served(CLIENT, get(OTHER_PAGE, "Sec-Fetch-Site: " + site)), is(true));
    }

    @Test
    void shouldGiveAResponseATenthOfTheTimeSinceItLastChanged() {
        // Last changed 1000 seconds before the response: 100 seconds, capped at the configured age.
        send(
                CLIENT,
                get(PAGE),
                "page",
                "Date: " + START_DATE,
                "Last-Modified: Sat, 06 Dec 2025 05:30:00 GMT");
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Site: same-origin")), is(true));
        clock.addAndGet(59_999);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        clock.addAndGet(1);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        // 50 seconds since it changed: 5 seconds.
        send(
                CLIENT,
                get(OTHER_PAGE),
                "plan",
                "Date: Sat, 06 Dec 2025 05:47:40 GMT",
                "Last-Modified: Sat, 06 Dec 2025 05:46:50 GMT");
        clock.addAndGet(4_999);
        assertThat(served(CLIENT, get(OTHER_PAGE, "Sec-Fetch-Site: same-origin")), is(true));
        clock.addAndGet(1);
        assertThat(served(CLIENT, get(OTHER_PAGE, "Sec-Fetch-Site: same-origin")), is(false));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                // Less than 10 seconds since it changed.
                "Last-Modified: Sat, 06 Dec 2025 05:46:31 GMT",
                "Last-Modified: Sat, 06 Dec 2025 05:46:40 GMT",
                "Last-Modified: Sat, 06 Dec 2025 06:00:00 GMT",
                "Last-Modified: yesterday"
            })
    void shouldNeedTwoResponsesWhenTheLastChangeGivesNoLifetime(String lastModified) {
        send(CLIENT, get(PAGE), "page", "Date: " + START_DATE, lastModified);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        send(CLIENT, get(PAGE), "page", "Date: " + START_DATE, lastModified);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Site: same-origin")), is(false));
    }

    @Test
    void shouldDropExpiredEntriesWhenLookingUp() {
        learn(CLIENT, PAGE, "page");
        clock.addAndGet(30_000);
        learn(CLIENT, OTHER_PAGE, "plan");
        clock.addAndGet(30_000);
        assertThat(served(CLIENT, get(OTHER_HOST)), is(false));
        assertThat(reuse.size(), is(1));
        assertThat(reuse.isConsistent(), is(true));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void shouldDoNothingWhenDisabled(int age) {
        maxAge.set(age);
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(nullValue()));
        learn(CLIENT, PAGE, "page");
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldReadTheMaxAgeOnEachRequest() {
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=600");
        clock.addAndGet(10_000);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        maxAge.set(5);
        assertThat(served(CLIENT, get(PAGE)), is(false));
    }

    @Test
    void shouldKeepCookiesCredentialsAndUrlsApart() {
        String[] member = {"Cookie: session=a", "Authorization: Basic YTpi"};
        send(CLIENT, get(PAGE, member), "member page", "Cache-Control: max-age=60");
        assertThat(
                served(CLIENT, get(PAGE, "Cookie: session=b", "Authorization: Basic YTpi")),
                is(false));
        assertThat(
                served(CLIENT, get(PAGE, "Cookie: session=a", "Authorization: Basic YjpjCg==")),
                is(false));
        assertThat(served(CLIENT, get(PAGE, "Cookie: session=a")), is(false));
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(served(CLIENT, get(PAGE + "?a=1", member)), is(false));
        assertThat(served(CLIENT, get("https://museum.example/visit", member)), is(false));
        assertThat(served(CLIENT, get(PAGE, member)), is(true));
    }

    @Test
    void shouldAnswerOnlyARequestTheListenersLeftAsItWasStored() throws Exception {
        // Given
        HttpMessage first = get(PAGE, "Cookie: session=a");
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, first, () -> true);
        // A sender listener adds a token as it sends the request.
        first.getRequestHeader().setHeader("Authorization", "Bearer 1");
        respond(first, 200, "member page", "Cache-Control: max-age=60");
        complete(request, first);
        HttpMessage repeat = get(PAGE, "Cookie: session=a");
        CrawlResponseReuse.Copy copy = reuse.lookup(reuse.beforeSend(CLIENT, repeat, () -> true));
        assertThat(copy, is(notNullValue()));
        // When / Then
        assertThat(copy.answers(repeat), is(false));
        repeat.getRequestHeader().setHeader("Authorization", "Bearer 2");
        assertThat(copy.answers(repeat), is(false));
        repeat.getRequestHeader().setHeader("Authorization", "Bearer 1");
        assertThat(copy.answers(repeat), is(true));
        repeat.getRequestHeader().setHeader("Cookie", "session=b");
        assertThat(copy.answers(repeat), is(false));
        repeat.getRequestHeader().setHeader("Cookie", "session=a");
        repeat.getRequestHeader().setURI(get(PAGE + "?x").getRequestHeader().getURI());
        assertThat(copy.answers(repeat), is(false));
        repeat.getRequestHeader()
                .setURI(get("http://museum.example:80/visit").getRequestHeader().getURI());
        assertThat(copy.answers(repeat), is(true));
        repeat.getRequestHeader().setMethod("POST");
        assertThat(copy.answers(repeat), is(false));
    }

    @ParameterizedTest
    @CsvSource({
        "http://museum.example, http://museum.example/",
        "http://Museum.EXAMPLE/visit, http://museum.example/visit",
        "HTTP://museum.example/visit, http://museum.example/visit",
        "http://museum.example:80/visit, http://museum.example/visit",
        "https://museum.example:443, https://museum.example/",
        "http://museum.example:8080, http://museum.example:8080/",
        "https://museum.example:80/a, https://museum.example:80/a",
        "http://museum.example:443/a, http://museum.example:443/a",
        "http://museum.example/Visit?Q=%7E, http://museum.example/Visit?Q=%7E",
        // The URI drops an empty query, so ZAP sends the same request line.
        "http://museum.example/?, http://museum.example/",
        "http://museum.example/?a, http://museum.example/?a",
        "http://museum.example?a=1, http://museum.example/?a=1"
    })
    void shouldCompareUrlsInTheFormsRfc9110TreatsAsEquivalent(String url, String comparable)
            throws Exception {
        assertThat(CrawlResponseReuse.comparableUri(new URI(url, true)), is(comparable));
    }

    @Test
    void shouldAnswerAnEquivalentFormOfTheUrl() {
        send(CLIENT, get("http://museum.example"), "home");
        send(CLIENT, get("http://MUSEUM.example:80/"), "home");
        HttpMessage slash = get("http://museum.example/");
        assertThat(served(CLIENT, slash), is(true));
        assertThat(slash.getResponseBody().toString(), is("home"));
        assertThat(served(CLIENT, get("http://museum.example/?a")), is(false));
        assertThat(served(CLIENT, get("http://museum.example:8080/")), is(false));
        assertThat(served(CLIENT, get("https://museum.example/")), is(false));
        learn(CLIENT, PAGE, "visit");
        assertThat(served(CLIENT, get("http://museum.example/Visit")), is(false));
        assertThat(served(CLIENT, get("http://museum.example/visit/")), is(false));
    }

    @Test
    void shouldMatchTheRequestHeadersNamedByVary() {
        String[] vary = {"Vary: Accept-Language, Accept-Encoding"};
        send(CLIENT, get(PAGE, "Accept-Language: en"), "English", vary);
        send(CLIENT, get(PAGE, "Accept-Language: en"), "English", vary);
        assertThat(served(CLIENT, get(PAGE, "Accept-Language: fr")), is(false));
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(
                served(CLIENT, get(PAGE, "Accept-Language: en", "Accept-Encoding: gzip")),
                is(false));
        HttpMessage english = get(PAGE, "Accept-Language: en");
        assertThat(served(CLIENT, english), is(true));
        assertThat(english.getResponseBody().toString(), is("English"));
        // A second variant is kept beside the first.
        send(CLIENT, get(PAGE, "Accept-Language: fr"), "French", "Vary: Accept-Language");
        send(CLIENT, get(PAGE, "Accept-Language: fr"), "French", "Vary: Accept-Language");
        HttpMessage french = get(PAGE, "Accept-Language: fr");
        assertThat(served(CLIENT, french), is(true));
        assertThat(french.getResponseBody().toString(), is("French"));
        assertThat(reuse.size(), is(2));
    }

    @Test
    void shouldNotRecordAVaryStarResponse() {
        learn(CLIENT, PAGE, "page", "Vary: *");
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldUseTheRequestAsItWasBeforeTheSenderChangedIt() {
        HttpMessage msg = get(PAGE, "Accept-Language: en");
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
        // A sender listener changes a header while sending.
        msg.getRequestHeader().setHeader("Accept-Language", "de");
        respond(msg, 200, "English", "Vary: Accept-Language", "Cache-Control: max-age=60");
        complete(request, msg);
        assertThat(served(CLIENT, get(PAGE, "Accept-Language: en")), is(true));
    }

    @Test
    void shouldStoreTheResponseAsTheTargetSentIt() {
        // Given
        HttpMessage msg = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
        respond(msg, 200, "page", "Cache-Control: max-age=60");
        CrawlResponseReuse.Response received = CrawlResponseReuse.Response.of(msg);
        // When a sender listener changes it after it was recorded.
        msg.getResponseHeader().setHeader("X-Listener", "1");
        msg.setResponseBody("changed");
        reuse.afterSend(request, msg, received);
        // Then
        HttpMessage repeat = get(PAGE);
        assertThat(served(CLIENT, repeat), is(true));
        assertThat(repeat.getResponseBody().toString(), is("page"));
        assertThat(repeat.getResponseHeader().getHeader("X-Listener"), is(nullValue()));
    }

    @Test
    void shouldForgetTheHostOfACookieTheListenersRemovedFromTheResponse() {
        // Given
        learn(CLIENT, OTHER_PAGE, "plan");
        HttpMessage msg = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
        respond(msg, 200, "page", "Set-Cookie: session=2", "Cache-Control: max-age=60");
        CrawlResponseReuse.Response received = CrawlResponseReuse.Response.of(msg);
        // When a sender listener removes the cookie from the message.
        msg.getResponseHeader().setHeader("Set-Cookie", null);
        reuse.afterSend(request, msg, received);
        // Then
        assertThat(reuse.size(), is(0));
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(false));
    }

    @Test
    void shouldNotStoreAResponseNotRecordedAsTheTargetSentIt() {
        HttpMessage msg = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
        respond(msg, 200, "page", "Cache-Control: max-age=60");
        reuse.afterSend(request, msg, null);
        assertThat(reuse.size(), is(0));
        // Unreadable headers are not recorded.
        HttpMessage unreadable = get(PAGE);
        respond(unreadable, 200, "page");
        unreadable.setResponseHeader(new org.parosproxy.paros.network.HttpResponseHeader());
        assertThat(CrawlResponseReuse.Response.of(unreadable), is(nullValue()));
    }

    @ParameterizedTest
    @ValueSource(ints = {201, 203, 204, 206, 301, 302, 304, 404, 500})
    void shouldOnlyRecordOkResponses(int status) {
        for (int i = 0; i < 2; i++) {
            HttpMessage msg = get(PAGE);
            CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
            respond(msg, status, "body", "Cache-Control: max-age=60");
            complete(request, msg);
        }
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldNotRecordResponsesThatDidNotComeFromTheTargetOrWereCutOff() throws Exception {
        HttpMessage generated = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, generated, () -> true);
        respond(generated, 200, "page", "Cache-Control: max-age=60");
        generated.setResponseFromTargetHost(false);
        complete(request, generated);
        assertThat(reuse.size(), is(0));
        HttpMessage truncated = get(PAGE);
        request = reuse.beforeSend(CLIENT, truncated, () -> true);
        respond(truncated, 200, "page", "Cache-Control: max-age=60");
        truncated.getResponseHeader().setHeader("Content-Length", "40");
        complete(request, truncated);
        assertThat(reuse.size(), is(0));
        HttpMessage overlong = get(PAGE);
        request = reuse.beforeSend(CLIENT, overlong, () -> true);
        respond(overlong, 200, "page", "Cache-Control: max-age=60");
        overlong.getResponseHeader().setHeader("Content-Length", "3");
        complete(request, overlong);
        assertThat(reuse.size(), is(0));
        HttpMessage unreadableLength = get(PAGE);
        request = reuse.beforeSend(CLIENT, unreadableLength, () -> true);
        respond(unreadableLength, 200, "page", "Cache-Control: max-age=60");
        unreadableLength.getResponseHeader().setHeader("Content-Length", "4x");
        complete(request, unreadableLength);
        assertThat(reuse.size(), is(0));
        HttpMessage redirected = get(PAGE);
        request = reuse.beforeSend(CLIENT, redirected, () -> true);
        respond(redirected, 200, "page", "Cache-Control: max-age=60");
        redirected.getRequestHeader().setURI(get(PAGE + "/elsewhere").getRequestHeader().getURI());
        complete(request, redirected);
        assertThat(reuse.size(), is(0));
        HttpMessage unannounced = get(PAGE);
        request = reuse.beforeSend(CLIENT, unannounced, () -> true);
        respond(unannounced, 200, "page", "Cache-Control: max-age=60");
        unannounced.getResponseHeader().setHeader("Content-Length", null);
        complete(request, unannounced);
        assertThat(reuse.size(), is(1));
    }

    @ParameterizedTest
    @ValueSource(
            ints = {
                0,
                1,
                CrawlResponseReuse.CHUNK_BYTES - 1,
                CrawlResponseReuse.CHUNK_BYTES,
                CrawlResponseReuse.CHUNK_BYTES + 1,
                3 * CrawlResponseReuse.CHUNK_BYTES + 7,
                CrawlResponseReuse.MAX_BODY_BYTES
            })
    void shouldKeepABodyInPiecesAndServeItWhole(int length) {
        // Given
        String body = text(length, length);
        HttpMessage msg = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
        respond(msg, 200, body, "Cache-Control: max-age=60");
        // When
        complete(request, msg);
        HttpMessage repeat = get(PAGE);
        boolean served = served(CLIENT, repeat);
        // Then
        String header = msg.getResponseHeader().toString();
        String wire = PAGE + "\n\n";
        String key = CLIENT + "\nGET\n" + wire;
        long pieces =
                (length + CrawlResponseReuse.CHUNK_BYTES - 1) / CrawlResponseReuse.CHUNK_BYTES;
        assertThat(
                reuse.totalBytes(),
                is(
                        2L * (key.length() + wire.length() + header.length())
                                + length
                                + pieces * CrawlResponseReuse.CHUNK_OVERHEAD
                                + CrawlResponseReuse.ENTRY_OVERHEAD));
        assertThat(served, is(true));
        assertThat(repeat.getResponseBody().length(), is(length));
        assertThat(
                repeat.getResponseBody().getBytes(),
                is(equalTo(body.getBytes(StandardCharsets.UTF_8))));
        assertThat(reuse.isConsistent(), is(true));
    }

    @ParameterizedTest
    @ValueSource(
            ints = {
                0,
                CrawlResponseReuse.CHUNK_BYTES - 1,
                CrawlResponseReuse.CHUNK_BYTES,
                2 * CrawlResponseReuse.CHUNK_BYTES + 4
            })
    void shouldTreatADifferenceInAnyPieceOfTheBodyAsAChange(int at) {
        // Given
        String body = text(2 * CrawlResponseReuse.CHUNK_BYTES + 5, at);
        learn(CLIENT, PAGE, body);
        char[] changed = body.toCharArray();
        changed[at] = changed[at] == 'a' ? 'b' : 'a';
        // When
        send(CLIENT, get(PAGE, "Cache-Control: no-cache"), new String(changed));
        // Then
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(nullValue()));
    }

    @Test
    void shouldTreatALongerBodyWhosePiecesStartTheSameAsAChange() {
        // Given
        String body = text(2 * CrawlResponseReuse.CHUNK_BYTES, 5);
        learn(CLIENT, PAGE, body);
        // When
        send(CLIENT, get(PAGE, "Cache-Control: no-cache"), body + "a");
        // Then
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(nullValue()));
    }

    @Test
    void shouldConfirmTheSameBodyInPieces() {
        // Given
        String body = text(2 * CrawlResponseReuse.CHUNK_BYTES + 5, 6);
        learn(CLIENT, PAGE, body);
        // When
        send(CLIENT, get(PAGE, "Cache-Control: no-cache"), body);
        HttpMessage repeat = get(PAGE);
        boolean served = served(CLIENT, repeat);
        // Then
        assertThat(served, is(true));
        assertThat(repeat.getResponseBody().toString(), is(body));
    }

    @Test
    void shouldNotRecordABodyLargerThanTheLimit() {
        String large = "a".repeat(CrawlResponseReuse.MAX_BODY_BYTES + 1);
        send(CLIENT, get(PAGE), large, "Cache-Control: max-age=60");
        assertThat(reuse.size(), is(0));
        send(CLIENT, get(PAGE), large.substring(1), "Cache-Control: max-age=60");
        assertThat(reuse.size(), is(1));
    }

    @Test
    void shouldTreatABodyLargerThanTheLimitAsAChangeWithoutCopyingIt() {
        learn(CLIENT, PAGE, "page");
        HttpMessage large = get(PAGE, "Cache-Control: no-cache");
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, large, () -> true);
        respond(large, 200, "a".repeat(CrawlResponseReuse.MAX_BODY_BYTES + 1));
        complete(request, large);
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(nullValue()));
    }

    @Test
    void shouldNotRecordAResponseThatSetsACookie() {
        learn(CLIENT, PAGE, "page", "Set-Cookie: session=new");
        learn(CLIENT, PAGE + "2", "page", "Set-Cookie2: session=new");
        assertThat(reuse.size(), is(0));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "If-None-Match: \"x\"",
                "If-Modified-Since: Mon, 01 Dec 2026 00:00:00 GMT",
                "If-Match: \"x\"",
                "If-Unmodified-Since: Mon, 01 Dec 2026 00:00:00 GMT",
                "If-Range: \"x\"",
                "Range: bytes=0-1",
                "Cache-Control: no-store",
                "Cache-Control: public, No-Store"
            })
    void shouldPassThroughConditionalRangeAndNoStoreRequests(String header) {
        learn(CLIENT, PAGE, "page");
        assertThat(reuse.beforeSend(CLIENT, get(PAGE, header), () -> true), is(nullValue()));
        assertThat(reuse.size(), is(1));
        assertThat(served(CLIENT, get(PAGE)), is(true));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "Cache-Control: no-cache",
                "Cache-Control: max-age=0",
                "Cache-Control: public, No-Cache",
                "Cache-Control: max-age = 0",
                "Pragma: no-cache"
            })
    void shouldSendRevalidatingRequestsAndConfirmWithTheirResponses(String header) {
        // A browser reload sends max-age=0, a script can fetch with no-cache.
        send(CLIENT, get(PAGE), "page");
        HttpMessage revalidating = get(PAGE, header);
        assertThat(send(CLIENT, revalidating, "page"), is(true));
        assertThat(revalidating.isResponseFromTargetHost(), is(true));
        assertThat(send(CLIENT, get(PAGE, header), "page"), is(true));
        HttpMessage repeat = get(PAGE);
        assertThat(served(CLIENT, repeat), is(true));
        assertThat(repeat.getResponseBody().toString(), is("page"));
    }

    @Test
    void shouldAnswerTheTraditionalSpiderDespiteTheCacheFieldsZapAddsByDefault() throws Exception {
        // Given
        HttpMessage first = new HttpMessage(new URI(PAGE, true));
        assertThat(first.getRequestHeader().getHeader("Pragma"), is("no-cache"));
        assertThat(first.getRequestHeader().getHeader("Cache-Control"), is("no-cache"));
        assertThat(send(HttpSender.SPIDER_INITIATOR, first, "page"), is(true));
        assertThat(
                send(HttpSender.SPIDER_INITIATOR, new HttpMessage(new URI(PAGE, true)), "page"),
                is(true));
        // When
        HttpMessage repeat = new HttpMessage(new URI(PAGE, true));
        boolean served = served(HttpSender.SPIDER_INITIATOR, repeat);
        // Then
        assertThat(served, is(true));
        assertThat(repeat.getResponseBody().toString(), is("page"));
        assertThat(served(HttpSender.SPIDER_INITIATOR, get(PAGE, "Pragma: No-Cache ")), is(true));
        assertThat(
                served(HttpSender.SPIDER_INITIATOR, get(PAGE, "Cache-Control: no-cache")),
                is(true));
        // The browser spiders' own no-cache requests still go to the target.
        learn(CLIENT, PAGE, "page");
        assertThat(served(CLIENT, new HttpMessage(new URI(PAGE, true))), is(false));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "Cache-Control: max-age=0",
                "Cache-Control: no-cache, max-age=0",
                "Cache-Control: no-cache, no-transform",
                "Pragma: no-cache, extension",
            })
    void shouldSendTraditionalSpiderRequestsThatAskForMoreThanTheDefaults(String field)
            throws Exception {
        learn(HttpSender.SPIDER_INITIATOR, PAGE, "page");
        HttpMessage zapMade = new HttpMessage(new URI(PAGE, true));
        String[] nameValue = field.split(": ", 2);
        zapMade.getRequestHeader().setHeader(nameValue[0], nameValue[1]);
        assertThat(served(HttpSender.SPIDER_INITIATOR, zapMade), is(false));
        HttpMessage twice = new HttpMessage(new URI(PAGE, true));
        twice.getRequestHeader().addHeader("Cache-Control", "no-cache");
        assertThat(served(HttpSender.SPIDER_INITIATOR, twice), is(false));
    }

    @Test
    void shouldStillAnswerRequestsWithOtherCacheDirectives() {
        learn(CLIENT, PAGE, "page");
        assertThat(served(CLIENT, get(PAGE, "Cache-Control: max-age=60")), is(true));
    }

    @Test
    void shouldPassThroughRequestsWithABodyOrAnotherSafeMethod() {
        learn(CLIENT, PAGE, "page");
        HttpMessage withBody = get(PAGE);
        withBody.setRequestBody("q=1");
        assertThat(reuse.beforeSend(CLIENT, withBody, () -> true), is(nullValue()));
        for (String method : new String[] {"HEAD", "OPTIONS", "TRACE", "get"}) {
            assertThat(
                    reuse.beforeSend(CLIENT, request(method, PAGE), () -> true), is(nullValue()));
        }
        assertThat(reuse.size(), is(1));
    }

    @Test
    void shouldAskAboutTheSenderStateOnlyForACrawlGet() {
        AtomicBoolean asked = new AtomicBoolean();
        reuse.beforeSend(HttpSender.PROXY_INITIATOR, get(PAGE), () -> asked.getAndSet(true));
        reuse.beforeSend(CLIENT, request("POST", PAGE), () -> asked.getAndSet(true));
        reuse.beforeSend(CLIENT, get(PAGE, "Upgrade: websocket"), () -> asked.getAndSet(true));
        reuse.beforeSend(CLIENT, null, () -> asked.getAndSet(true));
        assertThat(asked.get(), is(false));
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> false), is(nullValue()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"POST", "PUT", "PATCH", "DELETE", "post", "PROPFIND"})
    void shouldForgetAHostWhenAnyComponentMayChangeItsState(String method) {
        learn(CLIENT, PAGE, "page");
        learn(HttpSender.AJAX_SPIDER_INITIATOR, PAGE, "page");
        learn(HttpSender.SPIDER_INITIATOR, PAGE, "page");
        learn(CLIENT, "http://museum.example:8080/other", "other");
        learn(CLIENT, OTHER_HOST, "kept");
        // Even a component the inventory never answers, before the request is sent.
        reuse.beforeSend(
                HttpSender.PROXY_INITIATOR,
                request(method, "http://MUSEUM.example/form"),
                () -> true);
        for (int crawler : CRAWLERS) {
            assertThat(served(crawler, get(PAGE)), is(false));
        }
        assertThat(served(CLIENT, get("http://museum.example:8080/other")), is(false));
        assertThat(served(CLIENT, get(OTHER_HOST)), is(true));
    }

    @Test
    void shouldForgetWhatWasStoredWhileAStateChangeWasInFlight() {
        HttpMessage post = request("POST", "http://museum.example/form");
        reuse.beforeSend(HttpSender.PROXY_INITIATOR, post, () -> true);
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=60");
        respond(post, 200, "done");
        reuse.afterSend(null, post, null);
        assertThat(served(CLIENT, get(PAGE)), is(false));
    }

    @Test
    void shouldDiscardAResponseThatWasInFlightWhenItsHostChanged() {
        // Given
        HttpMessage inFlight = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, inFlight, () -> true);
        HttpMessage unrelated = get(OTHER_HOST);
        CrawlResponseReuse.Request unrelatedRequest =
                reuse.beforeSend(CLIENT, unrelated, () -> true);
        // When another component's request may change the host's state.
        reuse.beforeSend(HttpSender.PROXY_INITIATOR, request("POST", OTHER_PAGE), () -> true);
        respond(inFlight, 200, "page before the change", "Cache-Control: max-age=60");
        complete(request, inFlight);
        respond(unrelated, 200, "kept", "Cache-Control: max-age=60");
        complete(unrelatedRequest, unrelated);
        // Then
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(served(CLIENT, get(OTHER_HOST)), is(true));
        assertThat(reuse.size(), is(1));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "http://museum.example/login|Set-Cookie: session=1",
                "http://shop.museum.example/|Set-Cookie: session=1; Domain=museum.example",
                "http://museum.example/live|Content-Type: text/event-stream"
            })
    void shouldDiscardAResponseThatWasInFlightWhenAnotherResponseChangedTheHost(String change) {
        // Given
        String[] urlAndField = change.split("\\|");
        HttpMessage inFlight = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, inFlight, () -> true);
        // When
        HttpMessage other = get(urlAndField[0]);
        respond(other, 200, "", urlAndField[1]);
        reuse.afterSend(null, other, null);
        respond(inFlight, 200, "page", "Cache-Control: max-age=60");
        complete(request, inFlight);
        // Then
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldDiscardAResponseThatWasInFlightWhenTheSessionChanged() {
        HttpMessage inFlight = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, inFlight, () -> true);
        session.set(new Object());
        respond(inFlight, 200, "old session page", "Cache-Control: max-age=60");
        complete(request, inFlight);
        assertThat(reuse.size(), is(0));
        assertThat(served(CLIENT, get(PAGE)), is(false));
        // A request of the new session is stored.
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=60");
        assertThat(served(CLIENT, get(PAGE)), is(true));
    }

    @Test
    void shouldNotAnswerARequestWhoseSessionEndedBeforeItWasLookedUp() {
        learn(CLIENT, PAGE, "page");
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, get(PAGE), () -> true);
        session.set(new Object());
        assertThat(reuse.lookup(request), is(nullValue()));
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldDiscardInFlightResponsesWhenTooManyHostsWereChanged() {
        HttpMessage inFlight = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, inFlight, () -> true);
        for (int i = 0; i <= CrawlResponseReuse.MAX_TRACKED; i++) {
            reuse.beforeSend(
                    HttpSender.PROXY_INITIATOR,
                    request("POST", "http://h" + i + ".example/"),
                    () -> true);
        }
        respond(inFlight, 200, "page", "Cache-Control: max-age=60");
        complete(request, inFlight);
        assertThat(reuse.size(), is(0));
        assertThat(reuse.trackedCount(), is(lessThanOrEqualTo(CrawlResponseReuse.MAX_TRACKED)));
    }

    @Test
    void shouldForgetTheHostsACookieAppliesTo() {
        learn(CLIENT, PAGE, "page");
        learn(CLIENT, "http://shop.museum.example/", "shop");
        learn(CLIENT, "http://other.example/", "other");
        learn(CLIENT, "http://notmuseum.example/", "unrelated");
        HttpMessage login = get("http://museum.example/login");
        respond(login, 302, "", "Set-Cookie: session=1; Path=/; Domain=.Museum.Example; HttpOnly");
        reuse.afterSend(null, login, null);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(served(CLIENT, get("http://shop.museum.example/")), is(false));
        assertThat(served(CLIENT, get("http://other.example/")), is(true));
        assertThat(served(CLIENT, get("http://notmuseum.example/")), is(true));
        // Without a Domain attribute only the host is affected.
        learn(CLIENT, "http://shop.museum.example/", "shop");
        learn(CLIENT, PAGE, "page");
        HttpMessage host = get(PAGE + "/x");
        respond(host, 200, "", "Set-Cookie: a=1");
        reuse.afterSend(null, host, null);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(served(CLIENT, get("http://shop.museum.example/")), is(true));
    }

    @Test
    void shouldForgetTheHostOfACookieOnARedirectTheSenderFollowed() {
        learn(CLIENT, PAGE, "page");
        learn(CLIENT, OTHER_HOST, "kept");
        HttpMessage redirect = get("http://museum.example/logout");
        respond(redirect, 302, "", "Set-Cookie: session=; Max-Age=0");
        reuse.observe(redirect);
        reuse.observe(null);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(served(CLIENT, get(OTHER_HOST)), is(true));
    }

    @Test
    void shouldStopReusingAHostWithAWebSocketOrEventStream() {
        learn(CLIENT, PAGE, "page");
        learn(CLIENT, OTHER_HOST, "kept");
        assertThat(
                reuse.beforeSend(
                        HttpSender.PROXY_INITIATOR,
                        get("http://museum.example/live", "Upgrade: WebSocket"),
                        () -> true),
                is(nullValue()));
        // Its entries are dropped, not only left unused.
        assertThat(reuse.size(), is(1));
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(nullValue()));
        assertThat(served(CLIENT, get(OTHER_HOST)), is(true));
        // An event stream response does the same.
        HttpMessage stream = get(OTHER_HOST + "/events");
        respond(stream, 200, "data: 1", "Content-Type: Text/Event-Stream; charset=utf-8");
        reuse.observe(stream);
        assertThat(reuse.size(), is(0));
        assertThat(reuse.beforeSend(CLIENT, get(OTHER_HOST), () -> true), is(nullValue()));
        // Another upgrade is not a live connection.
        learn(CLIENT, "http://h2.example/", "page");
        reuse.beforeSend(CLIENT, get("http://h2.example/", "Upgrade: h2c"), () -> true);
        assertThat(served(CLIENT, get("http://h2.example/")), is(true));
        // A new session starts again.
        session.set(new Object());
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(notNullValue()));
    }

    @Test
    void shouldKeepAHostThatOpensAnotherLiveConnectionAmongTheNewest() {
        reuse.beforeSend(CLIENT, get(PAGE, "Upgrade: websocket"), () -> true);
        for (int i = 1; i < CrawlResponseReuse.MAX_TRACKED; i++) {
            reuse.beforeSend(
                    CLIENT, get("http://h" + i + ".example/", "Upgrade: websocket"), () -> true);
        }
        // The museum opens another connection, then one more host does.
        reuse.beforeSend(CLIENT, get(PAGE, "Upgrade: websocket"), () -> true);
        reuse.beforeSend(CLIENT, get("http://late.example/", "Upgrade: websocket"), () -> true);
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(nullValue()));
        assertThat(
                reuse.beforeSend(CLIENT, get("http://h1.example/"), () -> true),
                is(notNullValue()));
    }

    @Test
    void shouldForgetTheOldestRequestsAndHostsMarkedBeyondTheLimit() {
        learn(CLIENT, PAGE + "/0", "page");
        send(CLIENT, get(PAGE + "/0", "Cache-Control: no-cache"), "changed");
        assertThat(reuse.beforeSend(CLIENT, get(PAGE + "/0"), () -> true), is(nullValue()));
        for (int i = 1; i <= CrawlResponseReuse.MAX_TRACKED; i++) {
            String url = "http://h" + i + ".example/";
            learn(CLIENT, url, "page");
            send(CLIENT, get(url, "Cache-Control: no-cache"), "changed");
            reuse.beforeSend(CLIENT, get(url, "Upgrade: websocket"), () -> true);
        }
        assertThat(reuse.beforeSend(CLIENT, get(PAGE + "/0"), () -> true), is(notNullValue()));
        assertThat(reuse.trackedCount(), is(lessThanOrEqualTo(3 * CrawlResponseReuse.MAX_TRACKED)));
    }

    @Test
    void shouldForgetEverythingWhenTheSessionChanges() {
        learn(CLIENT, PAGE, "page");
        send(CLIENT, get(OTHER_HOST), "kept");
        send(CLIENT, get(OTHER_HOST), "kept, changed");
        reuse.beforeSend(CLIENT, get(OTHER_HOST, "Upgrade: websocket"), () -> true);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        session.set(new Object());
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.size(), is(0));
        assertThat(reuse.trackedCount(), is(0));
    }

    @Test
    void shouldKeepEntriesWhileTheSessionStaysEqualAndForgetThemWhenItsIdChanges() {
        // Given
        Object current = new Object();
        AtomicLong id = new AtomicLong(1);
        reuse =
                new CrawlResponseReuse(
                        clock::get,
                        maxAge::get,
                        uncacheable::get,
                        browserReads::get,
                        () -> List.of(current, id.get()));
        learn(CLIENT, PAGE, "page");
        // When / Then
        assertThat(served(CLIENT, get(PAGE)), is(true));
        // Opening a session file keeps the session object and changes its ID.
        id.set(2);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldAddItsOwnTimeToTheOriginAge() {
        learn(CLIENT, PAGE, "page", "Age: 10");
        clock.addAndGet(5_000);
        HttpMessage repeat = get(PAGE);
        served(CLIENT, repeat);
        assertThat(repeat.getResponseHeader().getHeaderValues("Age"), contains("15"));
        learn(CLIENT, PAGE + "2", "page", "Age: soon");
        HttpMessage unreadable = get(PAGE + "2");
        served(CLIENT, unreadable);
        assertThat(unreadable.getResponseHeader().getHeader("Age"), is("0"));
    }

    @Test
    void shouldKeepItsOwnCopyOfTheBody() {
        learn(CLIENT, PAGE, "page");
        HttpMessage repeat = get(PAGE);
        served(CLIENT, repeat);
        repeat.getResponseBody().getBytes()[1] = 'Y';
        HttpMessage again = get(PAGE);
        served(CLIENT, again);
        assertThat(again.getResponseBody().toString(), is("page"));
    }

    @Test
    void shouldEvictTheOldestEntriesBeyondTheCountLimit() {
        for (int i = 0; i <= CrawlResponseReuse.MAX_ENTRIES; i++) {
            send(CLIENT, get(PAGE + "/" + i), "page", "Cache-Control: max-age=60");
        }
        assertThat(reuse.size(), is(CrawlResponseReuse.MAX_ENTRIES));
        assertThat(served(CLIENT, get(PAGE + "/0")), is(false));
        assertThat(served(CLIENT, get(PAGE + "/1")), is(true));
        assertThat(reuse.isConsistent(), is(true));
    }

    @Test
    void shouldEvictTheOldestEntriesBeyondTheSizeLimit() {
        String body = "a".repeat(CrawlResponseReuse.MAX_BODY_BYTES);
        long fits = CrawlResponseReuse.MAX_TOTAL_BYTES / CrawlResponseReuse.MAX_BODY_BYTES;
        for (int i = 0; i < fits; i++) {
            send(CLIENT, get(PAGE + "/" + i), body, "Cache-Control: max-age=60");
        }
        // Each entry also counts its text and overhead, so the last one exceeds the budget.
        assertThat(reuse.size(), is((int) fits - 1));
        assertThat(served(CLIENT, get(PAGE + "/0")), is(false));
        assertThat(served(CLIENT, get(PAGE + "/" + (fits - 1))), is(true));
        assertThat(reuse.isConsistent(), is(true));
    }

    @Test
    void shouldCountTextAsUtf16AndAFixedOverheadPerEntry() {
        HttpMessage msg = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
        respond(msg, 200, "page", "Cache-Control: max-age=60");
        complete(request, msg);
        String header = msg.getResponseHeader().toString();
        String wire = PAGE + "\n\n";
        String key = CLIENT + "\nGET\n" + wire;
        long expected =
                2L * (key.length() + wire.length() + header.length())
                        + "page".length()
                        + CrawlResponseReuse.CHUNK_OVERHEAD
                        + CrawlResponseReuse.ENTRY_OVERHEAD;
        assertThat(reuse.totalBytes(), is(expected));
        // Vary names and values count too.
        HttpMessage variant = get(OTHER_PAGE, "Accept-Language: en");
        request = reuse.beforeSend(CLIENT, variant, () -> true);
        respond(variant, 200, "plan", "Cache-Control: max-age=60", "Vary: Accept-Language");
        complete(request, variant);
        String variantWire = OTHER_PAGE + "\n\n";
        assertThat(
                reuse.totalBytes() - expected,
                is(
                        2L
                                        * (CLIENT
                                                        + "\nGET\n"
                                                        + variantWire
                                                        + variantWire
                                                        + variant.getResponseHeader().toString()
                                                        + "accept-language"
                                                        + "en")
                                                .length()
                                + "plan".length()
                                + CrawlResponseReuse.CHUNK_OVERHEAD
                                + CrawlResponseReuse.ENTRY_OVERHEAD));
        assertThat(reuse.isConsistent(), is(true));
        reuse.clear();
        assertThat(reuse.totalBytes(), is(0L));
    }

    @Test
    void shouldNeverServeAPageOlderThanAStateChangeThatEndedBeforeTheRequest() throws Exception {
        // Given a target whose pages show how many state changes each host had.
        int threads = 8;
        int rounds = 500;
        int hosts = 4;
        AtomicInteger[] versions = new AtomicInteger[hosts];
        AtomicInteger[] completed = new AtomicInteger[hosts];
        for (int h = 0; h < hosts; h++) {
            versions[h] = new AtomicInteger();
            completed[h] = new AtomicInteger();
        }
        CyclicBarrier start = new CyclicBarrier(threads);
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        AtomicInteger stale = new AtomicInteger();
        AtomicInteger servedCount = new AtomicInteger();
        List<Future<?>> tasks = new ArrayList<>();
        try {
            // When crawlers and other components run concurrently.
            for (int t = 0; t < threads; t++) {
                int seed = t;
                tasks.add(
                        executor.submit(
                                () -> {
                                    Random random = new Random(seed);
                                    start.await();
                                    for (int i = 0; i < rounds; i++) {
                                        int h = random.nextInt(hosts);
                                        String host = "http://h" + h + ".example";
                                        String url = host + "/" + random.nextInt(6);
                                        int action = random.nextInt(40);
                                        if (action == 0) {
                                            HttpMessage post = request("POST", host + "/form");
                                            reuse.beforeSend(
                                                    HttpSender.PROXY_INITIATOR, post, () -> true);
                                            versions[h].incrementAndGet();
                                            respond(post, 200, "done");
                                            reuse.afterSend(null, post, null);
                                            completed[h].incrementAndGet();
                                        } else if (action == 1) {
                                            HttpMessage cookie = get(url);
                                            respond(cookie, 200, "", "Set-Cookie: a=" + i);
                                            reuse.afterSend(null, cookie, null);
                                        } else {
                                            int least = completed[h].get();
                                            HttpMessage msg = get(url);
                                            int initiator = CRAWLERS[random.nextInt(3)];
                                            CrawlResponseReuse.Request request =
                                                    reuse.beforeSend(initiator, msg, () -> true);
                                            CrawlResponseReuse.Copy copy = reuse.lookup(request);
                                            if (copy != null && copy.applyTo(msg)) {
                                                servedCount.incrementAndGet();
                                                String body = msg.getResponseBody().toString();
                                                int version =
                                                        Integer.parseInt(
                                                                body.substring(
                                                                        body.lastIndexOf('v') + 1));
                                                if (version < least) {
                                                    stale.incrementAndGet();
                                                }
                                            } else {
                                                respond(
                                                        msg,
                                                        200,
                                                        "page " + url + " v" + versions[h].get());
                                                complete(request, msg);
                                            }
                                        }
                                    }
                                    return null;
                                }));
            }
            for (Future<?> task : tasks) {
                task.get(60, TimeUnit.SECONDS);
            }
        } finally {
            executor.shutdownNow();
        }
        // Then
        assertThat(stale.get(), is(0));
        assertThat(servedCount.get(), is(greaterThan(0)));
        assertThat(reuse.isConsistent(), is(true));
        assertThat(reuse.size(), is(lessThanOrEqualTo(hosts * 6 * 3)));
    }

    /** Selects a copy for the request, as the sender does before it tells its listeners. */
    private CrawlResponseReuse.Copy select(int initiator, HttpMessage msg) {
        return reuse.lookup(reuse.beforeSend(initiator, msg, () -> true));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(
            strings = {
                "unsafe request",
                "cookie",
                "domain cookie",
                "websocket",
                "event stream",
                "session",
                "changed response",
                "same response again",
                "expiry",
                "clear"
            })
    void shouldNotApplyACopyWhoseEntryChangedAfterItWasSelected(String change) {
        // Given
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=60");
        HttpMessage repeat = get(PAGE);
        CrawlResponseReuse.Copy copy = select(CLIENT, repeat);
        assertThat(copy, is(notNullValue()));
        // When, while the request listeners are told
        switch (change) {
            case "unsafe request" -> reuse.beforeSend(
                    HttpSender.PROXY_INITIATOR, request("POST", OTHER_PAGE), () -> true);
            case "cookie" -> {
                HttpMessage other = get(OTHER_PAGE);
                respond(other, 200, "", "Set-Cookie: session=1");
                reuse.afterSend(null, other, null);
            }
            case "domain cookie" -> {
                HttpMessage other = get("http://shop.museum.example/");
                respond(other, 200, "", "Set-Cookie: session=1; Domain=museum.example");
                reuse.afterSend(null, other, null);
            }
            case "websocket" -> reuse.beforeSend(
                    HttpSender.PROXY_INITIATOR, get(OTHER_PAGE, "Upgrade: websocket"), () -> true);
            case "event stream" -> {
                HttpMessage other = get(OTHER_PAGE);
                respond(other, 200, "", "Content-Type: text/event-stream");
                reuse.afterSend(null, other, null);
            }
            case "session" -> session.set(new Object());
            case "changed response" -> send(
                    CLIENT,
                    get(PAGE, "Cache-Control: no-cache"),
                    "changed",
                    "Cache-Control: max-age=60");
            case "same response again" -> send(
                    CLIENT,
                    get(PAGE, "Cache-Control: no-cache"),
                    "page",
                    "Cache-Control: max-age=60");
            case "expiry" -> clock.addAndGet(60_000);
            case "clear" -> reuse.clear();
            default -> throw new IllegalArgumentException(change);
        }
        boolean applied = copy.applyTo(repeat);
        // Then
        assertThat(applied, is(false));
        assertThat(repeat.getResponseHeader().isEmpty(), is(true));
        assertThat(repeat.getResponseBody().length(), is(0));
        assertThat(reuse.isConsistent(), is(true));
    }

    @Test
    void shouldNotApplyACopyThatExpiredBehindALongerLivedEntry() {
        // Given an older entry that lives longer, so removing the oldest expired entries stops
        // before the copy's entry.
        send(CLIENT, get(OTHER_PAGE), "plan", "Cache-Control: max-age=60");
        clock.addAndGet(1_000);
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=10");
        HttpMessage repeat = get(PAGE);
        CrawlResponseReuse.Copy copy = select(CLIENT, repeat);
        // When
        clock.addAndGet(10_000);
        // Then
        assertThat(copy.applyTo(repeat), is(false));
        assertThat(served(CLIENT, get(OTHER_PAGE)), is(true));
    }

    @Test
    void shouldApplyACopyWhenAnotherHostChangedAfterItWasSelected() {
        // Given
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=60");
        HttpMessage repeat = get(PAGE);
        CrawlResponseReuse.Copy copy = select(CLIENT, repeat);
        // When
        reuse.beforeSend(HttpSender.PROXY_INITIATOR, request("POST", OTHER_HOST), () -> true);
        // Then
        assertThat(copy.applyTo(repeat), is(true));
        assertThat(repeat.getResponseBody().toString(), is("page"));
    }

    @Test
    void shouldCountAServeWhenTheCopyIsAppliedNotWhenItIsSelected() {
        // Given
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=60");
        // When copies are selected but the listeners change each request, so none is applied
        for (int i = 0; i < 2 * CrawlResponseReuse.SERVES_BEFORE_CONFIRMATION; i++) {
            assertThat(select(CLIENT, get(PAGE)), is(notNullValue()));
        }
        // Then the entry can still be served as often as before
        for (int i = 0; i < CrawlResponseReuse.SERVES_BEFORE_CONFIRMATION; i++) {
            assertThat(served(CLIENT, get(PAGE)), is(true));
        }
        assertThat(served(CLIENT, get(PAGE)), is(false));
    }

    @Test
    void shouldNotApplyMoreCopiesSelectedTogetherThanTheServeBudget() {
        // Given
        send(CLIENT, get(PAGE), "page", "Cache-Control: max-age=60");
        int selected = 2 * CrawlResponseReuse.SERVES_BEFORE_CONFIRMATION;
        List<HttpMessage> repeats = new ArrayList<>();
        List<CrawlResponseReuse.Copy> copies = new ArrayList<>();
        for (int i = 0; i < selected; i++) {
            repeats.add(get(PAGE));
            copies.add(select(CLIENT, repeats.get(i)));
        }
        // When
        int applied = 0;
        for (int i = 0; i < selected; i++) {
            if (copies.get(i).applyTo(repeats.get(i))) {
                applied++;
            }
        }
        // Then
        assertThat(applied, is(CrawlResponseReuse.SERVES_BEFORE_CONFIRMATION));
    }

    @Test
    void shouldNeverApplyAPageOlderThanAStateChangeThatEndedBeforeItWasApplied() throws Exception {
        // Given a target whose pages show how many state changes each host had, and listeners
        // that take a while, sometimes changing the state themselves.
        int threads = 8;
        int rounds = 400;
        int hosts = 3;
        AtomicInteger[] versions = new AtomicInteger[hosts];
        AtomicInteger[] completed = new AtomicInteger[hosts];
        for (int h = 0; h < hosts; h++) {
            versions[h] = new AtomicInteger();
            completed[h] = new AtomicInteger();
        }
        CyclicBarrier start = new CyclicBarrier(threads);
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        AtomicInteger stale = new AtomicInteger();
        AtomicInteger servedCount = new AtomicInteger();
        AtomicInteger refused = new AtomicInteger();
        List<Future<?>> tasks = new ArrayList<>();
        try {
            // When
            for (int t = 0; t < threads; t++) {
                int seed = 100 + t;
                tasks.add(
                        executor.submit(
                                () -> {
                                    Random random = new Random(seed);
                                    start.await();
                                    for (int i = 0; i < rounds; i++) {
                                        int h = random.nextInt(hosts);
                                        String host = "http://h" + h + ".example";
                                        String url = host + "/" + random.nextInt(3);
                                        if (random.nextInt(30) == 0) {
                                            changeState(host, versions[h], completed[h]);
                                            continue;
                                        }
                                        HttpMessage msg = get(url);
                                        CrawlResponseReuse.Request request =
                                                reuse.beforeSend(CLIENT, msg, () -> true);
                                        CrawlResponseReuse.Copy copy = reuse.lookup(request);
                                        if (copy == null) {
                                            respond(
                                                    msg,
                                                    200,
                                                    "page " + url + " v" + versions[h].get(),
                                                    "Cache-Control: max-age=60");
                                            complete(request, msg);
                                            continue;
                                        }
                                        // The listeners are told of the request.
                                        int pause = random.nextInt(4);
                                        if (pause == 0) {
                                            changeState(host, versions[h], completed[h]);
                                        } else if (pause == 1) {
                                            Thread.sleep(0, 200_000);
                                        } else if (pause == 2) {
                                            Thread.yield();
                                        }
                                        int least = completed[h].get();
                                        if (!copy.applyTo(msg)) {
                                            refused.incrementAndGet();
                                            continue;
                                        }
                                        servedCount.incrementAndGet();
                                        String body = msg.getResponseBody().toString();
                                        int version =
                                                Integer.parseInt(
                                                        body.substring(body.lastIndexOf('v') + 1));
                                        if (version < least) {
                                            stale.incrementAndGet();
                                        }
                                    }
                                    return null;
                                }));
            }
            for (Future<?> task : tasks) {
                task.get(60, TimeUnit.SECONDS);
            }
        } finally {
            executor.shutdownNow();
        }
        // Then
        assertThat(stale.get(), is(0));
        assertThat(servedCount.get(), is(greaterThan(0)));
        assertThat(refused.get(), is(greaterThan(0)));
        assertThat(reuse.isConsistent(), is(true));
    }

    /** Sends a request that changes the host's state, as a form post does. */
    private void changeState(String host, AtomicInteger version, AtomicInteger completed) {
        HttpMessage post = request("POST", host + "/form");
        reuse.beforeSend(HttpSender.PROXY_INITIATOR, post, () -> true);
        version.incrementAndGet();
        respond(post, 200, "done");
        reuse.afterSend(null, post, null);
        completed.incrementAndGet();
    }

    @Test
    void shouldIgnoreMissingMessagesAndRequests() {
        assertThat(reuse.beforeSend(CLIENT, null, () -> true), is(nullValue()));
        reuse.afterSend(null, null, null);
        assertThat(reuse.lookup(null), is(nullValue()));
    }

    @Test
    void shouldReturnARequestForAnEligibleCrawlGet() {
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(notNullValue()));
        assertThat(CrawlResponseReuse.getInstance(), is(equalTo(CrawlResponseReuse.getInstance())));
    }

    @Test
    void shouldParseCacheDirectives() {
        assertThat(
                CrawlResponseReuse.directives(
                        List.of(
                                "Public, MAX-AGE=\"60\"",
                                " , no-cache=\"Set-Cookie\"",
                                "max-age=1")),
                is(
                        equalTo(
                                java.util.Map.of(
                                        "public", "", "max-age", "60", "no-cache", "Set-Cookie"))));
    }
}
