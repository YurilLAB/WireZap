/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;

import java.nio.charset.StandardCharsets;
import java.util.List;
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

/** Unit test for {@link CrawlResponseReuse}. */
class CrawlResponseReuseUnitTest {

    private static final int CLIENT = HttpSender.CLIENT_SPIDER_INITIATOR;
    private static final int[] CRAWLERS = {
        HttpSender.SPIDER_INITIATOR, HttpSender.AJAX_SPIDER_INITIATOR, CLIENT
    };
    private static final String PAGE = "http://museum.example/visit";

    private AtomicLong clock;
    private AtomicInteger maxAge;
    private AtomicReference<Object> session;
    private CrawlResponseReuse reuse;

    @BeforeEach
    void setUp() {
        clock = new AtomicLong(1_765_000_000_000L);
        maxAge = new AtomicInteger(60);
        session = new AtomicReference<>(new Object());
        reuse = new CrawlResponseReuse(clock::get, maxAge::get, session::get);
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
        header.append("Content-Type: text/html\r\n");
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

    /** Sends a message through the inventory; returns true if the target was asked. */
    private boolean send(int initiator, HttpMessage msg, String body, String... headers) {
        CrawlResponseReuse.Request request = reuse.beforeSend(initiator, msg, () -> true);
        if (reuse.serve(request, msg)) {
            return false;
        }
        respond(msg, 200, body, headers);
        reuse.afterSend(request, msg);
        return true;
    }

    private boolean served(int initiator, HttpMessage msg) {
        return reuse.serve(reuse.beforeSend(initiator, msg, () -> true), msg);
    }

    @Test
    void shouldAnswerARepeatedCrawlRequestWithAnAgedMarkedCopy() {
        // Given
        HttpMessage first = get(PAGE, "Accept: text/html");
        assertThat(send(CLIENT, first, "page"), is(true));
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
        assertThat(repeat.getResponseHeader().getHeader("Content-Type"), is("text/html"));
        assertThat(repeat.isResponseFromTargetHost(), is(false));
        assertThat(repeat.getNote(), containsString("2025-12-06T05:46:40Z"));
        assertThat(repeat.getTimeElapsedMillis(), is(0));
        assertThat(repeat.getTimeSentMillis(), is(clock.get()));
        assertThat(reuse.size(), is(1));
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
        send(initiator, get(PAGE), "page");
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
        send(initiator, get(PAGE), "page");
        assertThat(reuse.size(), is(0));
        send(CLIENT, get(PAGE), "page");
        assertThat(reuse.beforeSend(initiator, get(PAGE), () -> true), is(nullValue()));
        assertThat(served(initiator, get(PAGE)), is(false));
    }

    @Test
    void shouldExpireAtTheConfiguredAgeAndIgnoreAClockGoingBack() {
        send(CLIENT, get(PAGE), "page");
        clock.addAndGet(59_999);
        assertThat(served(CLIENT, get(PAGE)), is(true));
        clock.addAndGet(1);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.size(), is(0));
        send(CLIENT, get(PAGE), "page");
        clock.addAndGet(-1);
        assertThat(served(CLIENT, get(PAGE)), is(false));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void shouldDoNothingWhenDisabled(int age) {
        maxAge.set(age);
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(nullValue()));
        send(CLIENT, get(PAGE), "page");
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldReadTheMaxAgeOnEachRequest() {
        send(CLIENT, get(PAGE), "page");
        clock.addAndGet(10_000);
        maxAge.set(5);
        assertThat(served(CLIENT, get(PAGE)), is(false));
    }

    @Test
    void shouldKeepCookiesCredentialsAndUrlsApart() {
        send(CLIENT, get(PAGE, "Cookie: session=a", "Authorization: Basic YTpi"), "member page");
        assertThat(
                served(CLIENT, get(PAGE, "Cookie: session=b", "Authorization: Basic YTpi")),
                is(false));
        assertThat(
                served(CLIENT, get(PAGE, "Cookie: session=a", "Authorization: Basic YjpjCg==")),
                is(false));
        assertThat(served(CLIENT, get(PAGE, "Cookie: session=a")), is(false));
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(
                served(
                        CLIENT,
                        get(PAGE + "?a=1", "Cookie: session=a", "Authorization: Basic YTpi")),
                is(false));
        assertThat(
                served(
                        CLIENT,
                        get(
                                "https://museum.example/visit",
                                "Cookie: session=a",
                                "Authorization: Basic YTpi")),
                is(false));
        assertThat(
                served(CLIENT, get(PAGE, "Cookie: session=a", "Authorization: Basic YTpi")),
                is(true));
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
        HttpMessage slash = get("http://museum.example/");
        assertThat(served(CLIENT, slash), is(true));
        assertThat(slash.getResponseBody().toString(), is("home"));
        assertThat(served(CLIENT, get("http://museum.example:80/")), is(true));
        assertThat(served(CLIENT, get("http://museum.example/?a")), is(false));
        assertThat(served(CLIENT, get("http://museum.example:8080/")), is(false));
        assertThat(served(CLIENT, get("https://museum.example/")), is(false));
        send(CLIENT, get(PAGE), "visit");
        assertThat(served(CLIENT, get("http://museum.example/Visit")), is(false));
        assertThat(served(CLIENT, get("http://museum.example/visit/")), is(false));
    }

    @Test
    void shouldSendTheFirstDocumentRequestForAPageEvenAfterAnotherKindOfRequest() {
        // Given
        send(CLIENT, get(PAGE, "Sec-Fetch-Dest: empty", "Sec-Fetch-Mode: cors"), "page");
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
        assertThat(served(CLIENT, get(PAGE)), is(true));
        // The document request's response then answers every kind of request.
        HttpMessage navigation = get(PAGE, "Sec-Fetch-Dest: document", "Sec-Fetch-Mode: navigate");
        assertThat(send(CLIENT, navigation, "document"), is(true));
        for (String dest : new String[] {"document", "empty", "image"}) {
            HttpMessage repeat = get(PAGE, "Sec-Fetch-Dest: " + dest);
            assertThat(served(CLIENT, repeat), is(true));
            assertThat(repeat.getResponseBody().toString(), is("document"));
        }
        // Another kind of response replaces it and no longer answers a document request.
        send(CLIENT, get(PAGE, "Sec-Fetch-Dest: empty", "Cache-Control: no-cache"), "fetched");
        assertThat(served(CLIENT, get(PAGE, "Sec-Fetch-Dest: document")), is(false));
        assertThat(reuse.size(), is(1));
    }

    @Test
    void shouldMatchTheRequestHeadersNamedByVary() {
        send(
                CLIENT,
                get(PAGE, "Accept-Language: en"),
                "English",
                "Vary: Accept-Language, Accept-Encoding");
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
        HttpMessage french = get(PAGE, "Accept-Language: fr");
        assertThat(served(CLIENT, french), is(true));
        assertThat(french.getResponseBody().toString(), is("French"));
        assertThat(reuse.size(), is(2));
    }

    @Test
    void shouldNotRecordAVaryStarResponse() {
        send(CLIENT, get(PAGE), "page", "Vary: *");
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldUseTheRequestAsItWasBeforeTheSenderChangedIt() {
        HttpMessage msg = get(PAGE, "Accept-Language: en");
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
        // A sender listener adds a header while sending.
        msg.getRequestHeader().setHeader("Accept-Language", "de");
        respond(msg, 200, "English", "Vary: Accept-Language");
        reuse.afterSend(request, msg);
        assertThat(served(CLIENT, get(PAGE, "Accept-Language: en")), is(true));
    }

    @ParameterizedTest
    @ValueSource(ints = {201, 203, 204, 206, 301, 302, 304, 404, 500})
    void shouldOnlyRecordOkResponses(int status) {
        HttpMessage msg = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
        respond(msg, status, "body");
        reuse.afterSend(request, msg);
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldNotRecordResponsesThatDidNotComeFromTheTargetOrWereCutOff() throws Exception {
        HttpMessage generated = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, generated, () -> true);
        respond(generated, 200, "page");
        generated.setResponseFromTargetHost(false);
        reuse.afterSend(request, generated);
        HttpMessage truncated = get(PAGE);
        request = reuse.beforeSend(CLIENT, truncated, () -> true);
        respond(truncated, 200, "page");
        truncated.getResponseHeader().setHeader("Content-Length", "40");
        reuse.afterSend(request, truncated);
        HttpMessage unreadableLength = get(PAGE);
        request = reuse.beforeSend(CLIENT, unreadableLength, () -> true);
        respond(unreadableLength, 200, "page");
        unreadableLength.getResponseHeader().setHeader("Content-Length", "4x");
        reuse.afterSend(request, unreadableLength);
        HttpMessage stream = get(PAGE);
        request = reuse.beforeSend(CLIENT, stream, () -> true);
        respond(stream, 200, "data: 1");
        stream.getResponseHeader().setHeader("Content-Type", "Text/Event-Stream; charset=utf-8");
        reuse.afterSend(request, stream);
        HttpMessage redirected = get(PAGE);
        request = reuse.beforeSend(CLIENT, redirected, () -> true);
        respond(redirected, 200, "page");
        redirected.getRequestHeader().setURI(get(PAGE + "/elsewhere").getRequestHeader().getURI());
        reuse.afterSend(request, redirected);
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldNotRecordABodyLargerThanTheLimit() {
        String large = "a".repeat(CrawlResponseReuse.MAX_BODY_BYTES + 1);
        send(CLIENT, get(PAGE), large);
        assertThat(reuse.size(), is(0));
        send(CLIENT, get(PAGE), large.substring(1));
        assertThat(reuse.size(), is(1));
    }

    @Test
    void shouldNotRecordAResponseThatSetsACookie() {
        send(CLIENT, get(PAGE), "page", "Set-Cookie: session=new");
        send(CLIENT, get(PAGE + "2"), "page", "Set-Cookie2: session=new");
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
                "Upgrade: websocket",
                "Cache-Control: no-store",
                "Cache-Control: public, No-Store"
            })
    void shouldPassThroughConditionalRangeAndNoStoreRequests(String header) {
        send(CLIENT, get(PAGE), "page");
        assertThat(reuse.beforeSend(CLIENT, get(PAGE, header), () -> true), is(nullValue()));
        assertThat(reuse.size(), is(1));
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
    void shouldSendRevalidatingRequestsButKeepTheirResponses(String header) {
        // A browser reload sends max-age=0, a script can fetch with no-cache.
        send(CLIENT, get(PAGE), "old");
        HttpMessage revalidating = get(PAGE, header);
        assertThat(send(CLIENT, revalidating, "fresh"), is(true));
        assertThat(revalidating.isResponseFromTargetHost(), is(true));
        HttpMessage repeat = get(PAGE);
        assertThat(served(CLIENT, repeat), is(true));
        assertThat(repeat.getResponseBody().toString(), is("fresh"));
    }

    @Test
    void shouldAnswerTheTraditionalSpiderDespiteTheCacheFieldsZapAddsByDefault() throws Exception {
        // Given
        HttpMessage first = new HttpMessage(new URI(PAGE, true));
        assertThat(first.getRequestHeader().getHeader("Pragma"), is("no-cache"));
        assertThat(first.getRequestHeader().getHeader("Cache-Control"), is("no-cache"));
        assertThat(send(HttpSender.SPIDER_INITIATOR, first, "page"), is(true));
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
        send(CLIENT, get(PAGE), "page");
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
        send(HttpSender.SPIDER_INITIATOR, get(PAGE), "page");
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
        send(CLIENT, get(PAGE), "page", "Cache-Control: no-store, no-cache");
        assertThat(served(CLIENT, get(PAGE, "Cache-Control: max-age=60")), is(true));
    }

    @Test
    void shouldPassThroughRequestsWithABodyOrAnotherSafeMethod() {
        send(CLIENT, get(PAGE), "page");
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
        reuse.beforeSend(CLIENT, null, () -> asked.getAndSet(true));
        assertThat(asked.get(), is(false));
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> false), is(nullValue()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"POST", "PUT", "PATCH", "DELETE", "post", "PROPFIND"})
    void shouldForgetAHostWhenAnyComponentMayChangeItsState(String method) {
        send(CLIENT, get(PAGE), "page");
        send(HttpSender.AJAX_SPIDER_INITIATOR, get(PAGE), "page");
        send(HttpSender.SPIDER_INITIATOR, get(PAGE), "page");
        send(CLIENT, get("http://museum.example:8080/other"), "other");
        send(CLIENT, get("http://collection.example/visit"), "kept");
        // Even a component the inventory never answers, before the request is sent.
        reuse.beforeSend(
                HttpSender.PROXY_INITIATOR,
                request(method, "http://MUSEUM.example/form"),
                () -> true);
        for (int crawler : CRAWLERS) {
            assertThat(served(crawler, get(PAGE)), is(false));
        }
        assertThat(served(CLIENT, get("http://museum.example:8080/other")), is(false));
        assertThat(served(CLIENT, get("http://collection.example/visit")), is(true));
    }

    @Test
    void shouldForgetWhatWasStoredWhileAStateChangeWasInFlight() {
        HttpMessage post = request("POST", "http://museum.example/form");
        reuse.beforeSend(HttpSender.PROXY_INITIATOR, post, () -> true);
        send(CLIENT, get(PAGE), "page");
        respond(post, 200, "done");
        reuse.afterSend(null, post);
        assertThat(served(CLIENT, get(PAGE)), is(false));
    }

    @Test
    void shouldForgetTheHostsACookieAppliesTo() {
        send(CLIENT, get(PAGE), "page");
        send(CLIENT, get("http://shop.museum.example/"), "shop");
        send(CLIENT, get("http://other.example/"), "other");
        send(CLIENT, get("http://notmuseum.example/"), "unrelated");
        HttpMessage login = get("http://museum.example/login");
        respond(login, 302, "", "Set-Cookie: session=1; Path=/; Domain=.Museum.Example; HttpOnly");
        reuse.afterSend(null, login);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(served(CLIENT, get("http://shop.museum.example/")), is(false));
        assertThat(served(CLIENT, get("http://other.example/")), is(true));
        assertThat(served(CLIENT, get("http://notmuseum.example/")), is(true));
        // Without a Domain attribute only the host is affected.
        send(CLIENT, get("http://shop.museum.example/"), "shop");
        send(CLIENT, get(PAGE), "page");
        HttpMessage host = get(PAGE + "/x");
        respond(host, 200, "", "Set-Cookie: a=1");
        reuse.afterSend(null, host);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(served(CLIENT, get("http://shop.museum.example/")), is(true));
    }

    @Test
    void shouldForgetEverythingWhenTheSessionChanges() {
        send(CLIENT, get(PAGE), "page");
        session.set(new Object());
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldKeepEntriesWhileTheSessionStaysEqualAndForgetThemWhenItsIdChanges() {
        // Given
        Object current = new Object();
        AtomicLong id = new AtomicLong(1);
        reuse = new CrawlResponseReuse(clock::get, maxAge::get, () -> List.of(current, id.get()));
        send(CLIENT, get(PAGE), "page");
        // When / Then
        assertThat(served(CLIENT, get(PAGE)), is(true));
        // Opening a session file keeps the session object and changes its ID.
        id.set(2);
        assertThat(served(CLIENT, get(PAGE)), is(false));
        assertThat(reuse.size(), is(0));
    }

    @Test
    void shouldAddItsOwnTimeToTheOriginAge() {
        send(CLIENT, get(PAGE), "page", "Age: 10");
        clock.addAndGet(5_000);
        HttpMessage repeat = get(PAGE);
        served(CLIENT, repeat);
        assertThat(repeat.getResponseHeader().getHeaderValues("Age"), contains("15"));
        send(CLIENT, get(PAGE + "2"), "page", "Age: soon");
        HttpMessage unreadable = get(PAGE + "2");
        served(CLIENT, unreadable);
        assertThat(unreadable.getResponseHeader().getHeader("Age"), is("0"));
    }

    @Test
    void shouldKeepItsOwnCopyOfTheBody() {
        HttpMessage first = get(PAGE);
        send(CLIENT, first, "page");
        first.getResponseBody().getBytes()[0] = 'X';
        HttpMessage repeat = get(PAGE);
        served(CLIENT, repeat);
        repeat.getResponseBody().getBytes()[1] = 'Y';
        HttpMessage again = get(PAGE);
        served(CLIENT, again);
        assertThat(again.getResponseBody().toString(), is("page"));
    }

    @Test
    void shouldReplaceAnOlderResponseForTheSameRequest() {
        send(CLIENT, get(PAGE), "old");
        HttpMessage msg = get(PAGE);
        CrawlResponseReuse.Request request = reuse.beforeSend(CLIENT, msg, () -> true);
        respond(msg, 200, "new");
        reuse.afterSend(request, msg);
        HttpMessage repeat = get(PAGE);
        served(CLIENT, repeat);
        assertThat(repeat.getResponseBody().toString(), is("new"));
        assertThat(reuse.size(), is(1));
    }

    @Test
    void shouldEvictTheOldestEntriesBeyondTheCountLimit() {
        for (int i = 0; i <= CrawlResponseReuse.MAX_ENTRIES; i++) {
            send(CLIENT, get(PAGE + "/" + i), "page");
        }
        assertThat(reuse.size(), is(CrawlResponseReuse.MAX_ENTRIES));
        assertThat(served(CLIENT, get(PAGE + "/0")), is(false));
        assertThat(served(CLIENT, get(PAGE + "/1")), is(true));
    }

    @Test
    void shouldEvictTheOldestEntriesBeyondTheSizeLimit() {
        String body = "a".repeat(CrawlResponseReuse.MAX_BODY_BYTES);
        long fits = CrawlResponseReuse.MAX_TOTAL_BYTES / CrawlResponseReuse.MAX_BODY_BYTES;
        for (int i = 0; i < fits; i++) {
            send(CLIENT, get(PAGE + "/" + i), body);
        }
        // Each entry also counts its header and key, so the last one exceeds the budget.
        assertThat(reuse.size(), is((int) fits - 1));
        assertThat(served(CLIENT, get(PAGE + "/0")), is(false));
        assertThat(served(CLIENT, get(PAGE + "/" + (fits - 1))), is(true));
    }

    @Test
    void shouldIgnoreMissingMessagesAndRequests() {
        assertThat(reuse.beforeSend(CLIENT, null, () -> true), is(nullValue()));
        reuse.afterSend(null, null);
        HttpMessage msg = get(PAGE);
        assertThat(reuse.serve(null, msg), is(false));
        assertThat(msg.getResponseHeader().isEmpty(), is(true));
    }

    @Test
    void shouldReturnARequestForAnEligibleCrawlGet() {
        assertThat(reuse.beforeSend(CLIENT, get(PAGE), () -> true), is(notNullValue()));
        assertThat(CrawlResponseReuse.getInstance(), is(equalTo(CrawlResponseReuse.getInstance())));
    }
}
