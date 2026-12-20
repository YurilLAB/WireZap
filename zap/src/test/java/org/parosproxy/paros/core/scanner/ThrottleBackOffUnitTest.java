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
package org.parosproxy.paros.core.scanner;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.closeTo;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.io.InterruptedIOException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.function.LongConsumer;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.ThrottleBackOff.Site;
import org.parosproxy.paros.core.scanner.ThrottleBackOff.Sites;
import org.parosproxy.paros.core.scanner.ThrottleBackOff.UnansweredException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.network.HttpRequestConfig;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.Stats;
import org.zaproxy.zap.utils.StatsListener;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link ThrottleBackOff} and how {@link AbstractPlugin} sends with it. */
@Timeout(30)
class ThrottleBackOffUnitTest {

    private static final long WALL = 1_800_000_000_000L;
    private static final int RULE = 40018;

    private long now;
    private List<Long> sleeps;
    private List<Long> stops;
    private StatsListener stats;

    @BeforeEach
    void setUp() {
        now = 0;
        sleeps = new ArrayList<>();
        stops = new ArrayList<>();
        stats = mock(StatsListener.class);
        Stats.addListener(stats);
    }

    @AfterEach
    void cleanUp() {
        Stats.removeListener(stats);
        Thread.interrupted();
    }

    private void sleep(long millis) {
        // A wait that never ends fails here rather than filling the memory.
        if (sleeps.size() >= 100_000) {
            throw new AssertionError("Still waiting after 100,000 naps");
        }
        sleeps.add(millis);
        now += millis;
    }

    private ThrottleBackOff backOff(int maxSeconds) {
        return backOff(maxSeconds, 0);
    }

    /**
     * A back-off whose threads wait up to ten seconds for a route, to test the waits themselves.
     */
    private ThrottleBackOff backOff(int maxSeconds, double startRate) {
        return new ThrottleBackOff(
                "http://example.com:80",
                maxSeconds,
                startRate,
                10_000,
                () -> now,
                () -> WALL,
                this::sleep,
                stops::add);
    }

    private ThrottleBackOff view(Site site, int maxSeconds, LongConsumer onStop) {
        return new ThrottleBackOff(
                site, "http://example.com:80", maxSeconds, () -> WALL, this::sleep, onStop);
    }

    private static HttpMessage request(String method, String path) throws Exception {
        HttpMessage message = new HttpMessage(new URI("http://example.com" + path, true));
        message.getRequestHeader().setMethod(method);
        return message;
    }

    private static HttpMessage request(String path) throws Exception {
        return request(HttpRequestHeader.GET, path);
    }

    private static HttpMessage response(String path, int status, String... headers)
            throws Exception {
        HttpMessage message = request(path);
        StringBuilder head = new StringBuilder("HTTP/1.1 " + status + " Status\r\n");
        for (String header : headers) {
            head.append(header).append("\r\n");
        }
        message.setResponseHeader(head.append("\r\n").toString());
        return message;
    }

    private static HttpMessage response(int status, String retryAfter) throws Exception {
        return retryAfter == null
                ? response("/", status)
                : response("/", status, "Retry-After: " + retryAfter);
    }

    /** Throttles three routes at once, so the site's limit covers the whole site. */
    private static void throttleSite(ThrottleBackOff backOff, String retryAfter) throws Exception {
        for (String path : List.of("/a", "/b", "/c")) {
            backOff.throttled(
                    retryAfter == null
                            ? response(path, 429)
                            : response(path, 429, "Retry-After: " + retryAfter));
        }
        assertThat(backOff.isWholeSite(), is(equalTo(true)));
    }

    private long waited(ThrottleBackOff backOff, String path) throws Exception {
        long before = now;
        backOff.await(request(path), () -> false, RULE);
        return now - before;
    }

    private long waited(ThrottleBackOff backOff) throws Exception {
        return waited(backOff, "/");
    }

    // What the site throttles and for how long.

    @ParameterizedTest
    @ValueSource(ints = {200, 302, 404, 500, 503})
    void shouldNotThrottleOtherResponses(int status) throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        boolean throttled = backOff.throttled(response(status, null));
        // Then
        assertThat(throttled, is(equalTo(false)));
        assertThat(waited(backOff), is(equalTo(0L)));
        assertThat(sleeps, is(empty()));
        assertThat(backOff.getThrottledCount(), is(equalTo(0L)));
    }

    @ParameterizedTest
    @ValueSource(
            longs = {0, 5_000_000_000L, -5_000_000_000L, Long.MAX_VALUE / 2, Long.MIN_VALUE / 2})
    void shouldNotWaitBeforeTheSiteThrottles(long clock) throws Exception {
        now = clock;
        ThrottleBackOff backOff = backOff(30);
        // When
        long waited = waited(backOff);
        // Then
        assertThat(waited, is(equalTo(0L)));
        assertThat(sleeps, is(empty()));
    }

    @Test
    void shouldNotWaitBeforeTheSiteThrottlesWithTheSystemClock() throws Exception {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(ThrottleBackOff.START_RATE_KEY, "0");
        ThrottleBackOff created = ThrottleBackOff.create("http://clock.test:80", config, null);
        long start = System.nanoTime();
        // When
        created.await(request("/"), () -> false, RULE);
        // Then
        assertThat((System.nanoTime() - start) / 1_000_000 < 1000, is(equalTo(true)));
        assertThat(created.getWaitedMillis(), is(equalTo(0L)));
    }

    @Test
    void shouldNotWaitWhenTheClockMovesOnWhileTakingATurn() throws Exception {
        // A clock that moves on a millisecond each time it is read, as the system clock can.
        ThrottleBackOff backOff =
                new ThrottleBackOff(
                        "http://example.com:80",
                        30,
                        0,
                        () -> now++,
                        () -> WALL,
                        this::sleep,
                        stops::add);
        // When
        for (int i = 0; i < 20; i++) {
            backOff.await(request("/"), () -> false, RULE);
        }
        // Then
        assertThat(sleeps, is(empty()));
    }

    @Test
    void shouldHoldBackOnlyTheThrottledRoute() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        backOff.throttled(response("/login", 429, "Retry-After: 5"));
        // Then
        assertThat(backOff.isWholeSite(), is(equalTo(false)));
        assertThat(waited(backOff, "/other"), is(equalTo(0L)));
        assertThat(waited(backOff, "/login"), is(equalTo(5000L)));
    }

    @Test
    void shouldHoldBackAPathWhateverTheMethod() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        backOff.throttled(response("/login", 429, "Retry-After: 5"));
        // When
        backOff.await(request(HttpRequestHeader.POST, "/login"), () -> false, RULE);
        long post = now;
        long withQuery = waited(backOff, "/login?next=/");
        // Then
        assertThat(post, is(equalTo(5000L)));
        assertThat(withQuery, is(equalTo(0L)));
    }

    @Test
    void shouldNotTakeOnePathRefusedForSeveralMethodsForTheWholeSite() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        HttpMessage get = response("/reset-password", 429, "Retry-After: 290");
        HttpMessage head = response("/reset-password", 429, "Retry-After: 290");
        head.getRequestHeader().setMethod(HttpRequestHeader.HEAD);
        HttpMessage post = response("/reset-password", 429, "Retry-After: 296");
        post.getRequestHeader().setMethod(HttpRequestHeader.POST);
        // When
        backOff.throttled(post);
        backOff.throttled(get);
        backOff.throttled(head);
        backOff.throttled(response("/other", 429, "Retry-After: 1"));
        // Then
        assertThat(backOff.isWholeSite(), is(equalTo(false)));
        assertThat(backOff.isHostStopped(), is(equalTo(false)));
        assertThat(waited(backOff, "/elsewhere"), is(equalTo(0L)));
    }

    // With the real longest wait for a route: a second.

    private ThrottleBackOff realRouteWait() {
        return new ThrottleBackOff(
                "http://example.com:80", 300, 0, () -> now, () -> WALL, this::sleep, stops::add);
    }

    @Test
    void shouldWaitASecondForARouteTheSiteGaveNoTimeFor() throws Exception {
        ThrottleBackOff backOff = realRouteWait();
        // When
        backOff.throttled(response("/wp-comments-post.php", 429));
        // Then
        assertThat(waited(backOff, "/wp-comments-post.php"), is(equalTo(1000L)));
    }

    @Test
    void shouldNotHoldAThreadOnARouteHeldBackForLongerThanASecond() throws Exception {
        ThrottleBackOff backOff = realRouteWait();
        backOff.throttled(response("/wp-comments-post.php", 429));
        waited(backOff, "/wp-comments-post.php");
        // When: refused again, so the site's next guess is two seconds
        backOff.throttled(response("/wp-comments-post.php", 429));
        // Then: the thread goes on at once, and the rest of the site is not slowed
        assertThrows(UnansweredException.class, () -> waited(backOff, "/wp-comments-post.php"));
        assertThat(sleeps, is(equalTo(List.of(200L, 200L, 200L, 200L, 200L))));
        assertThat(waited(backOff, "/"), is(equalTo(0L)));
        assertThat(Double.isInfinite(backOff.getRate()), is(equalTo(true)));
    }

    @Test
    void shouldGiveNoAnswerWhileARouteIsHeldBackLongerThanAThreadWaits() throws Exception {
        ThrottleBackOff backOff = backOff(300);
        backOff.throttled(response("/login", 429, "Retry-After: 60"));
        // When / Then
        assertThrows(UnansweredException.class, () -> waited(backOff, "/login"));
        now = 49_999;
        assertThrows(UnansweredException.class, () -> waited(backOff, "/login"));
        assertThat(sleeps, is(empty()));
        assertThat(backOff.getHeldBackCount(), is(equalTo(2L)));
        verify(stats, times(2)).counterInc(ThrottleBackOff.HELD_BACK_STATS);
        verify(stats, times(2)).counterInc(ThrottleBackOff.UNANSWERED_STATS + RULE);
        assertThat(waited(backOff, "/other"), is(equalTo(0L)));
        // Within a thread's wait of the time the site gave, the request waits for it exactly.
        now = 50_000;
        assertThat(waited(backOff, "/login"), is(equalTo(10_000L)));
        assertThat(now, is(equalTo(60_000L)));
    }

    @Test
    void shouldWaitForARouteHeldBackNoLongerThanAThreadWaits() throws Exception {
        ThrottleBackOff backOff = backOff(300);
        // When
        backOff.throttled(response("/login", 429, "Retry-After: 10"));
        // Then
        assertThat(waited(backOff, "/login"), is(equalTo(10_000L)));
        assertThat(backOff.getHeldBackCount(), is(equalTo(0L)));
    }

    @Test
    void shouldHoldBackTheWholeSiteOnceThreeRoutesAreThrottled() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        backOff.throttled(response("/a", 429, "Retry-After: 5"));
        backOff.throttled(response("/a", 429, "Retry-After: 5"));
        backOff.throttled(response("/b", 429, "Retry-After: 5"));
        assertThat(backOff.isWholeSite(), is(equalTo(false)));
        assertThat(waited(backOff, "/d"), is(equalTo(0L)));
        // When
        backOff.throttled(response("/c", 429, "Retry-After: 5"));
        // Then
        assertThat(backOff.isWholeSite(), is(equalTo(true)));
        assertThat(waited(backOff, "/d"), is(equalTo(5000L)));
    }

    @Test
    void shouldNotCountRoutesThrottledMoreThanTenSecondsApart() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        backOff.throttled(response("/a", 429, "Retry-After: 0"));
        now = 5000;
        backOff.throttled(response("/b", 429, "Retry-After: 0"));
        now = 15_001;
        backOff.throttled(response("/c", 429, "Retry-After: 0"));
        // Then
        assertThat(backOff.isWholeSite(), is(equalTo(false)));
    }

    @Test
    void shouldWaitOneSecondAndDoubleWhileThrottledInARow() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        throttleSite(backOff, null);
        // When / Then
        assertThat(waited(backOff), is(equalTo(1000L)));
        assertThat(backOff.throttled(response(429, null)), is(equalTo(true)));
        assertThat(waited(backOff), is(equalTo(2000L)));
        backOff.throttled(response(429, null));
        assertThat(waited(backOff), is(equalTo(4000L)));
        backOff.throttled(response(200, null));
        backOff.throttled(response(429, null));
        assertThat(waited(backOff), is(equalTo(1000L)));
        assertThat(backOff.getThrottledCount(), is(equalTo(6L)));
        assertThat(backOff.getWaitedMillis(), is(equalTo(8000L)));
    }

    @Test
    void shouldDoubleTheWaitOfARouteThrottledInARow() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When / Then
        backOff.throttled(response("/login", 429));
        assertThat(waited(backOff, "/login"), is(equalTo(1000L)));
        backOff.throttled(response("/login", 429));
        assertThat(waited(backOff, "/login"), is(equalTo(2000L)));
        backOff.throttled(response("/login", 200));
        backOff.throttled(response("/login", 429));
        assertThat(waited(backOff, "/login"), is(equalTo(1000L)));
    }

    @Test
    void shouldNotLengthenTheWaitForRefusalsAlreadyOnTheirWay() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        throttleSite(backOff, null);
        // When: five more refusals of the same overload arrive during the wait
        for (int i = 0; i < 5; i++) {
            now += 2;
            backOff.throttled(response(429, null));
        }
        // Then
        assertThat(waited(backOff), is(equalTo(1000L)));
        // A request sent after the wait and refused again doubles it.
        backOff.throttled(response(429, null));
        assertThat(waited(backOff), is(equalTo(2000L)));
    }

    @Test
    void shouldWaitForRetryAfterSeconds() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        throttleSite(backOff, "5");
        // Then
        assertThat(waited(backOff), is(equalTo(5000L)));
    }

    @Test
    void shouldWaitTheWholeTimeTheSiteAsksForUpToTheMaximum() throws Exception {
        ThrottleBackOff backOff = backOff(300);
        // When
        throttleSite(backOff, "120");
        // Then
        assertThat(waited(backOff), is(equalTo(120_000L)));
        assertThat(stops, is(empty()));
    }

    @Test
    void shouldWaitForRetryAfterDateOn503() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        String date =
                DateTimeFormatter.RFC_1123_DATE_TIME.format(
                        Instant.ofEpochMilli(WALL + 7000).atOffset(ZoneOffset.UTC));
        // When
        boolean throttled = backOff.throttled(response("/", 503, "Retry-After: " + date));
        // Then
        assertThat(throttled, is(equalTo(true)));
        assertThat(waited(backOff), is(equalTo(7000L)));
    }

    @Test
    void shouldReadARetryAfterDateAgainstTheServersClock() throws Exception {
        // M1: the local clock is ten minutes ahead of the server's. The server asks for 8 s by
        // its own clock (its Date header): compared with the local clock the wait was 0.
        ThrottleBackOff backOff = backOff(60);
        long server = WALL - 600_000;
        String date = httpDate(server);
        String retry = httpDate(server + 8_000);
        // When
        backOff.throttled(response("/", 429, "Date: " + date, "Retry-After: " + retry));
        // Then
        assertThat(waited(backOff), is(equalTo(8_000L)));
    }

    @Test
    void shouldUseTheLocalClockWithoutAUsableDateHeader() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        String retry = httpDate(WALL + 7000);
        // When
        backOff.throttled(response("/", 429, "Date: yesterday", "Retry-After: " + retry));
        // Then
        assertThat(waited(backOff), is(equalTo(7000L)));
    }

    @Test
    void shouldReadAResetTimeAgainstTheServersClock() throws Exception {
        ThrottleBackOff backOff = backOff(60);
        long server = WALL - 600_000;
        // When
        backOff.throttled(
                response(
                        "/",
                        429,
                        "Date: " + httpDate(server),
                        "X-RateLimit-Reset: " + (server + 9_000) / 1000));
        // Then
        assertThat(waited(backOff), is(equalTo(9_000L)));
    }

    private static String httpDate(long millis) {
        return DateTimeFormatter.RFC_1123_DATE_TIME.format(
                Instant.ofEpochMilli(millis).atOffset(ZoneOffset.UTC));
    }

    @Test
    void shouldNotLetAnotherHostSlowTheScannedHost() throws Exception {
        // M2: a rule's request to another host (an out-of-band server, a redirect elsewhere)
        // that gets a 429 is neither held back nor holds back the host scanned.
        ThrottleBackOff backOff = backOff(30);
        HttpMessage other = new HttpMessage(new URI("http://other.example.org/x", true));
        other.setResponseHeader("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 20\r\n\r\n");
        // When
        boolean throttled = backOff.throttled(other);
        // Then
        assertThat(throttled, is(equalTo(false)));
        assertThat(waited(backOff), is(equalTo(0L)));
        verify(stats, never()).counterInc(ThrottleBackOff.THROTTLED_STATS);
    }

    @Test
    void shouldNotHoldARequestToAnotherHostBackForTheScannedHost() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        throttleSite(backOff, "6");
        long before = now;
        // When
        backOff.await(
                new HttpMessage(new URI("http://other.example.org/x", true)), () -> false, RULE);
        // Then
        assertThat(now - before, is(equalTo(0L)));
        // The scanned host still waits.
        assertThat(waited(backOff), is(equalTo(6_000L)));
    }

    @Test
    void shouldTakeTheDefaultPortAsTheScannedHost() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        HttpMessage explicit = new HttpMessage(new URI("http://EXAMPLE.com:80/y", true));
        explicit.setResponseHeader("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\n\r\n");
        // When
        boolean throttled = backOff.throttled(explicit);
        // Then
        assertThat(throttled, is(equalTo(true)));
        assertThat(waited(backOff, "/y"), is(equalTo(5000L)));
    }

    @Test
    void shouldNotWaitForRetryAfterDateInThePast() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        String date =
                DateTimeFormatter.RFC_1123_DATE_TIME.format(
                        Instant.ofEpochMilli(WALL - 60_000).atOffset(ZoneOffset.UTC));
        // When
        backOff.throttled(response(429, date));
        // Then
        assertThat(waited(backOff), is(equalTo(0L)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"3600", "99999999999999999999999"})
    void shouldStopTheScanOfTheHostRatherThanSendEarly(String retryAfter) throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        throttleSite(backOff, retryAfter);
        // Then
        assertThat(backOff.isHostStopped(), is(equalTo(true)));
        assertThat(stops.size(), is(equalTo(1)));
        assertThat(stops.get(0) > 30_000, is(equalTo(true)));
        assertThrows(InterruptedIOException.class, () -> waited(backOff));
        assertThat(sleeps, is(empty()));
        verify(stats).counterInc(ThrottleBackOff.HOSTS_STOPPED_STATS);
    }

    @Test
    void shouldCapOnlyItsOwnGuessesAtTheMaximum() throws Exception {
        ThrottleBackOff backOff = backOff(2);
        throttleSite(backOff, null);
        // When / Then
        assertThat(waited(backOff), is(equalTo(1000L)));
        backOff.throttled(response(429, null));
        assertThat(waited(backOff), is(equalTo(2000L)));
        backOff.throttled(response(429, null));
        assertThat(waited(backOff), is(equalTo(2000L)));
        assertThat(stops, is(empty()));
    }

    @Test
    void shouldWaitOneSecondForUnreadableRetryAfter() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        backOff.throttled(response(429, "soon"));
        // Then
        assertThat(waited(backOff), is(equalTo(1000L)));
    }

    @ParameterizedTest
    @CsvSource(
            delimiter = '|',
            value = {
                "RateLimit: \"default\";r=0;t=7|7000",
                "RateLimit: limit=10, remaining=0, reset=4|4000",
                "RateLimit: \"a\";r=0;t=3, \"b\";r=5;t=9|9000",
                "RateLimit-Reset: 3|3000",
                "X-RateLimit-Reset: 1800000006|6000",
                "X-RateLimit-Reset: 1800000002000|2000",
                "X-Rate-Limit-Reset: 5|5000",
                "RateLimit-Reset: soon|1000",
            })
    void shouldWaitUntilTheQuotaIsRefilledWithoutRetryAfter(String header, long wait)
            throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        backOff.throttled(response("/api", 429, header));
        // Then
        assertThat(waited(backOff, "/api"), is(equalTo(wait)));
    }

    @Test
    void shouldPreferRetryAfterToTheQuota() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        backOff.throttled(response("/api", 429, "Retry-After: 2", "RateLimit-Reset: 9"));
        // Then
        assertThat(waited(backOff, "/api"), is(equalTo(2000L)));
    }

    @Test
    void shouldKeepTheLaterOfTwoWaits() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        throttleSite(backOff, "10");
        backOff.throttled(response(429, "2"));
        // Then
        assertThat(waited(backOff), is(equalTo(10_000L)));
    }

    @Test
    void shouldCheckForStopWhileWaiting() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        backOff.throttled(response(429, "1"));
        // When
        waited(backOff);
        // Then
        assertThat(sleeps, is(equalTo(List.of(200L, 200L, 200L, 200L, 200L))));
    }

    @Test
    void shouldStopWaitingWhenTheScanStops() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        backOff.throttled(response(429, "10"));
        List<Boolean> scanStops = new ArrayList<>(List.of(false, false, true));
        // When
        assertThrows(
                InterruptedIOException.class,
                () -> backOff.await(request("/"), () -> scanStops.remove(0), RULE));
        // Then
        assertThat(sleeps, is(equalTo(List.of(200L, 200L))));
    }

    @Test
    void shouldKeepTheInterruptWhenInterruptedWhileWaiting() throws Exception {
        ThrottleBackOff backOff =
                new ThrottleBackOff(
                        "http://example.com:80",
                        30,
                        0,
                        10_000,
                        () -> now,
                        () -> WALL,
                        millis -> {
                            throw new InterruptedException();
                        },
                        null);
        backOff.throttled(response(429, "10"));
        // When
        assertThrows(InterruptedIOException.class, () -> waited(backOff));
        // Then
        assertThat(Thread.currentThread().isInterrupted(), is(equalTo(true)));
    }

    // The pace.

    /** Sends {@code count} requests one millisecond apart, starting at the clock. */
    private void send(ThrottleBackOff backOff, int count) throws Exception {
        for (int i = 0; i < count; i++) {
            backOff.await(request("/"), () -> false, RULE);
            now++;
        }
    }

    private List<Long> turns(ThrottleBackOff backOff, int count) throws Exception {
        List<Long> turns = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            backOff.await(request("/"), () -> false, RULE);
            turns.add(now);
        }
        return turns;
    }

    @Test
    void shouldNotPaceBeforeTheSiteThrottles() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        send(backOff, 500);
        // Then
        assertThat(Double.isInfinite(backOff.getRate()), is(equalTo(true)));
        assertThat(sleeps, is(empty()));
    }

    @Test
    void shouldNotPaceWhileOnlyARouteIsThrottled() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        // When
        backOff.throttled(response("/login", 429, "Retry-After: 0"));
        backOff.throttled(response("/reset", 429, "Retry-After: 0"));
        // Then
        assertThat(Double.isInfinite(backOff.getRate()), is(equalTo(true)));
    }

    @Test
    void shouldPaceEvenlyAtHalfTheRateSentOnceTheSiteThrottles() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        // When
        throttleSite(backOff, "0");
        // Then
        assertThat(backOff.getRate(), is(equalTo(500.0)));
        assertThat(turns(backOff, 5), is(equalTo(List.of(100L, 102L, 104L, 106L, 108L))));
    }

    @Test
    void shouldSlowDownOncePerOverload() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        throttleSite(backOff, "0");
        // When
        now += 10;
        backOff.throttled(response(429, "0"));
        backOff.throttled(response(429, "0"));
        // Then
        assertThat(backOff.getRate(), is(equalTo(500.0)));
    }

    @Test
    void shouldHalveThePaceWhenThrottledSoonAfterAWait() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        throttleSite(backOff, "0");
        turns(backOff, 5);
        now = 2500;
        turns(backOff, 1);
        assertThat(backOff.getRate(), is(closeTo(525.0, 1e-9)));
        // When
        now = 2550;
        backOff.throttled(response(429, "1"));
        // Then
        assertThat(backOff.getRate(), is(closeTo(262.5, 1e-9)));
    }

    @Test
    void shouldSlowDownToTheRateActuallySent() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        throttleSite(backOff, "0");
        // When: a request every 20 ms, far below the pace of 500 a second
        for (int i = 0; i < 60; i++) {
            now += 20;
            backOff.await(request("/"), () -> false, RULE);
        }
        backOff.throttled(response(429, "0"));
        // Then
        assertThat(backOff.getRate() < 50, is(equalTo(true)));
    }

    @Test
    void shouldSpeedUpEachSecondWithoutThrottling() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        throttleSite(backOff, "0");
        // When
        now = 1100;
        turns(backOff, 1);
        double first = backOff.getRate();
        now = 2100;
        turns(backOff, 1);
        // Then
        assertThat(first, is(closeTo(525.0, 1e-9)));
        assertThat(backOff.getRate(), is(closeTo(551.25, 1e-9)));
    }

    @Test
    void shouldStopPacingOnceFastEnough() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        throttleSite(backOff, "0");
        // When
        for (int i = 0; i < 100 && !Double.isInfinite(backOff.getRate()); i++) {
            now += 1000;
            backOff.await(request("/"), () -> false, RULE);
        }
        // Then
        assertThat(Double.isInfinite(backOff.getRate()), is(equalTo(true)));
    }

    @Test
    void shouldNotPaceSlowerThanOneRequestASecond() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        throttleSite(backOff, "0");
        // Then
        assertThat(backOff.getRate(), is(equalTo(ThrottleBackOff.MIN_RATE)));
    }

    @Test
    void shouldWaitForAThrottleThatArrivesWhileWaitingForItsTurn() throws Exception {
        boolean[] throttledOnce = {false};
        ThrottleBackOff[] holder = new ThrottleBackOff[1];
        HttpMessage throttle = response(429, "5");
        ThrottleBackOff backOff =
                new ThrottleBackOff(
                        "http://example.com:80",
                        30,
                        0,
                        () -> now,
                        () -> WALL,
                        millis -> {
                            if (!throttledOnce[0]) {
                                throttledOnce[0] = true;
                                holder[0].throttled(throttle);
                            }
                            now += millis;
                        },
                        null);
        holder[0] = backOff;
        send(backOff, 100);
        throttleSite(backOff, "0");
        turns(backOff, 1);
        // When
        waited(backOff);
        // Then
        assertThat(now >= 5100, is(equalTo(true)));
    }

    // Slow start.

    @Test
    void shouldStartAtTheStartRateAndDoubleEveryHalfSecond() throws Exception {
        ThrottleBackOff backOff = backOff(30, 50);
        // When / Then
        assertThat(turns(backOff, 5), is(equalTo(List.of(0L, 20L, 40L, 60L, 80L))));
        now = 600;
        assertThat(turns(backOff, 3), is(equalTo(List.of(600L, 610L, 620L))));
        assertThat(backOff.getRate(), is(equalTo(100.0)));
    }

    @Test
    void shouldStopPacingOnceTheStartReachesFullSpeed() throws Exception {
        ThrottleBackOff backOff = backOff(30, 50);
        // When
        for (int i = 0; i < 20 && !Double.isInfinite(backOff.getRate()); i++) {
            now += 500;
            turns(backOff, 1);
        }
        // Then
        assertThat(Double.isInfinite(backOff.getRate()), is(equalTo(true)));
        assertThat(now <= 5000, is(equalTo(true)));
    }

    @Test
    void shouldEndTheStartAtTheFirstThrottleOfTheSite() throws Exception {
        ThrottleBackOff backOff = backOff(30, 50);
        now = 1600;
        turns(backOff, 1);
        assertThat(backOff.getRate(), is(equalTo(100.0)));
        // When
        throttleSite(backOff, "0");
        now = 2700;
        turns(backOff, 1);
        // Then: halved from the pace, then a twentieth more a second, no longer doubling
        assertThat(backOff.getRate(), is(closeTo(52.5, 1e-9)));
    }

    @Test
    void shouldStartAtFullSpeedWithAStartRateOfZero() {
        assertThat(Double.isInfinite(backOff(30, 0).getRate()), is(equalTo(true)));
    }

    // The sites, shared by the scans.

    @Test
    void shouldShareTheSiteBetweenScans() throws Exception {
        Sites sites = new Sites(() -> now);
        ThrottleBackOff first = view(sites.get("http://example.com:80", 0), 30, null);
        ThrottleBackOff second = view(sites.get("http://example.com:80", 0), 30, null);
        // When
        throttleSite(first, "5");
        // Then
        assertThat(second.isWholeSite(), is(equalTo(true)));
        assertThat(waited(second), is(equalTo(5000L)));
        assertThat(sites.size(), is(equalTo(1)));
    }

    @Test
    void shouldStartAfreshAfterFiveIdleMinutes() {
        Sites sites = new Sites(() -> now);
        Site first = sites.get("http://example.com:80", 0);
        // When / Then
        now = 300_000;
        assertThat(sites.get("http://example.com:80", 0), is(sameInstance(first)));
        now = 600_001;
        assertThat(sites.get("http://example.com:80", 0), is(not(sameInstance(first))));
    }

    @Test
    void shouldKeepAnIdleSiteWhileItHoldsBackTheScan() throws Exception {
        Sites sites = new Sites(() -> now);
        Site site = sites.get("http://example.com:80", 0);
        throttleSite(view(site, 1000, null), "600");
        // When
        now = 300_001;
        // Then
        assertThat(sites.get("http://example.com:80", 0), is(sameInstance(site)));
    }

    @Test
    void shouldForgetSitesIdleForFiveMinutes() {
        Sites sites = new Sites(() -> now);
        for (int i = 0; i < 70; i++) {
            sites.get("http://site" + i + ".test:80", 0);
        }
        // When
        now = 300_001;
        sites.get("http://new.test:80", 0);
        // Then
        assertThat(sites.size(), is(equalTo(1)));
    }

    @Test
    void shouldStopWhenAnotherScanOfTheSiteWaitsLongerThanAllowed() throws Exception {
        Sites sites = new Sites(() -> now);
        ThrottleBackOff patient = view(sites.get("http://example.com:80", 0), 300, null);
        List<Long> shortStops = new ArrayList<>();
        ThrottleBackOff brief = view(sites.get("http://example.com:80", 0), 10, shortStops::add);
        // When
        throttleSite(patient, "60");
        // Then
        assertThrows(InterruptedIOException.class, () -> waited(brief));
        assertThat(shortStops, is(equalTo(List.of(60_000L))));
        assertThat(patient.isHostStopped(), is(equalTo(false)));
    }

    @ParameterizedTest
    @CsvSource({
        "HTTP://Example.COM, http://example.com:80",
        "https://example.com, https://example.com:443",
        "http://example.com:8080, http://example.com:8080",
        "not a url, not a url"
    })
    void shouldKeySitesByOrigin(String host, String origin) {
        assertThat(ThrottleBackOff.origin(host), is(equalTo(origin)));
    }

    // Configuration.

    @Test
    void shouldBeOnByDefault() {
        assertThat(
                ThrottleBackOff.create("http://default.test:80", null, null), is(notNullValue()));
        ThrottleBackOff created =
                ThrottleBackOff.create("http://default2.test:80", new ZapXmlConfiguration(), null);
        assertThat(created, is(notNullValue()));
        assertThat(created.getRate(), is(equalTo((double) ThrottleBackOff.DEFAULT_START_RATE)));
    }

    @Test
    void shouldBeOffWhenConfiguredSo() {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(ThrottleBackOff.ENABLED_KEY, "false");
        // When / Then
        assertThat(ThrottleBackOff.create("http://off.test:80", config, null), is(nullValue()));
    }

    @Test
    void shouldUseDefaultsForUnreadableConfiguration() {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(ThrottleBackOff.ENABLED_KEY, "maybe");
        config.setProperty(ThrottleBackOff.MAX_SECONDS_KEY, "lots");
        config.setProperty(ThrottleBackOff.START_RATE_KEY, "fast");
        // When
        ThrottleBackOff created = ThrottleBackOff.create("http://unreadable.test:80", config, null);
        // Then
        assertThat(created, is(notNullValue()));
        assertThat(created.getRate(), is(equalTo((double) ThrottleBackOff.DEFAULT_START_RATE)));
    }

    @Test
    void shouldReadTheStartRate() {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(ThrottleBackOff.START_RATE_KEY, "0");
        // When
        ThrottleBackOff created = ThrottleBackOff.create("http://start.test:80", config, null);
        // Then
        assertThat(Double.isInfinite(created.getRate()), is(equalTo(true)));
    }

    @Test
    void shouldReadTheMaximumWait() throws Exception {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(ThrottleBackOff.MAX_SECONDS_KEY, "2");
        config.setProperty(ThrottleBackOff.START_RATE_KEY, "0");
        List<Long> hostStops = new ArrayList<>();
        ThrottleBackOff created =
                // The host its requests go to: a back-off ignores another host's requests.
                ThrottleBackOff.create("http://example.com:80", config, hostStops::add);
        throttleSite(created, "1");
        long start = System.nanoTime();
        // When
        created.await(request("/"), () -> false, RULE);
        long millis = (System.nanoTime() - start) / 1_000_000;
        created.throttled(response(429, "3"));
        // Then
        assertThat(millis >= 700 && millis < 10_000, is(equalTo(true)));
        assertThat(hostStops, is(equalTo(List.of(3000L))));
    }

    // How a scan rule sends with the back-off.

    private HostProcess parent;
    private HttpSender sender;
    private Deque<String> answers;

    private AbstractPlugin plugin(ThrottleBackOff backOff) throws Exception {
        Constant.messages = mock(I18N.class);
        parent = mock(HostProcess.class);
        given(parent.getScannerParam()).willReturn(mock(ScannerParam.class));
        given(parent.getThrottleBackOff()).willReturn(backOff);
        sender = mock(HttpSender.class);
        given(parent.getHttpSender()).willReturn(sender);
        answers = new ArrayDeque<>();
        org.mockito.stubbing.Answer<Void> answer =
                invocation -> {
                    HttpMessage message = invocation.getArgument(0);
                    message.setResponseHeader(answers.remove());
                    message.setTimeElapsedMillis(7);
                    return null;
                };
        willAnswer(answer)
                .given(sender)
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        willAnswer(answer).given(sender).sendAndReceive(any(HttpMessage.class), anyBoolean());
        AbstractPlugin plugin = PluginTestUtils.createDefaultPlugin();
        plugin.init(new HttpMessage(new URI("http://example.com/", true)), parent);
        return plugin;
    }

    @Test
    void shouldSendAThrottledRequestAgainAfterWaiting() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        answers.add("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\n\r\n");
        answers.add("HTTP/1.1 200 OK\r\n\r\n");
        HttpMessage message = request("/?q=1");
        // When
        plugin.sendAndReceive(message, true, true);
        // Then
        verify(sender, times(2))
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        assertThat(message.getResponseHeader().getStatusCode(), is(equalTo(200)));
        assertThat(now, is(equalTo(2000L)));
        assertThat(backOff.getRetriedCount(), is(equalTo(1L)));
        assertThat(backOff.getRefusedCount(), is(equalTo(0L)));
        verify(parent).notifyNewMessage(plugin, message);
    }

    @Test
    void shouldNotChangeTheResponseTimeTheRuleMeasures() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        answers.add("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\n\r\n");
        answers.add("HTTP/1.1 200 OK\r\n\r\n");
        HttpMessage message = request("/?q=sleep(5)");
        // When
        plugin.sendAndReceive(message, true, true);
        // Then: the two seconds waited are not part of the time the sender measured
        assertThat(now, is(equalTo(2000L)));
        assertThat(message.getTimeElapsedMillis(), is(equalTo(7)));
    }

    @Test
    void shouldGiveTheRuleNoRefusalToJudge() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        answers.add("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        answers.add("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        HttpMessage message = request("/?q=1");
        // When
        assertThrows(UnansweredException.class, () -> plugin.sendAndReceive(message, false, true));
        // Then
        verify(sender, times(2)).sendAndReceive(any(HttpMessage.class), anyBoolean());
        assertThat(backOff.getRetriedCount(), is(equalTo(1L)));
        assertThat(backOff.getRefusedCount(), is(equalTo(1L)));
        verify(stats).counterInc(ThrottleBackOff.REFUSED_STATS);
        verify(stats).counterInc(ThrottleBackOff.UNANSWERED_STATS + plugin.getId());
        verify(parent, never()).notifyNewMessage(plugin, message);
    }

    @ParameterizedTest
    @ValueSource(strings = {"POST", "PUT", "DELETE", "PATCH", "PROPFIND"})
    void shouldNotSendARequestThatMayChangeDataAgain(String method) throws Exception {
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        answers.add("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\n\r\n");
        HttpMessage message = request(method, "/account");
        // When
        assertThrows(UnansweredException.class, () -> plugin.sendAndReceive(message, true, true));
        // Then
        verify(sender, times(1))
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        assertThat(backOff.getNotResentCount(), is(equalTo(1L)));
        assertThat(backOff.getRetriedCount(), is(equalTo(0L)));
        verify(stats).counterInc(ThrottleBackOff.NOT_RESENT_STATS);
        verify(stats).counterInc(ThrottleBackOff.UNANSWERED_STATS + plugin.getId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"GET", "HEAD", "OPTIONS", "TRACE", "get"})
    void shouldSendSafeMethodsAgain(String method) throws Exception {
        assertThat(ThrottleBackOff.isSafe(request(method, "/")), is(equalTo(true)));
    }

    @Test
    void shouldSendOnceWithoutBackOff() throws Exception {
        AbstractPlugin plugin = plugin(null);
        answers.add("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\n\r\n");
        HttpMessage message = request("/?q=1");
        // When
        plugin.sendAndReceive(message, true, true);
        // Then
        verify(sender, times(1))
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        assertThat(message.getResponseHeader().getStatusCode(), is(equalTo(429)));
    }

    @Test
    void shouldNotSendAgainOnceTheScanStops() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        // Stopped while the request was on its way: not at the start, nor right before the send.
        given(parent.isStop()).willReturn(false, false, true);
        answers.add("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\n\r\n");
        // When
        assertThrows(
                InterruptedIOException.class,
                () -> plugin.sendAndReceive(request("/?q=1"), true, true));
        // Then
        verify(sender, times(1))
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        assertThat(sleeps, is(empty()));
    }

    @Test
    void shouldSendNothingOnceTheScanStopped() throws Exception {
        AbstractPlugin plugin = plugin(null);
        given(parent.isStop()).willReturn(true);
        // When
        assertThrows(
                InterruptedIOException.class,
                () -> plugin.sendAndReceive(request("/?q=1"), true, true));
        // Then
        verify(sender, never())
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
    }

    @Test
    void shouldWaitWhileTheScanIsPausedBeforeSending() throws Exception {
        AbstractPlugin plugin = plugin(null);
        answers.add("HTTP/1.1 200 OK\r\n\r\n");
        // When
        plugin.sendAndReceive(request("/?q=1"), true, true);
        // Then
        org.mockito.InOrder order = org.mockito.Mockito.inOrder(parent, sender);
        order.verify(parent).waitWhilePaused();
        order.verify(sender)
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
    }

    @Test
    void shouldHoldARequestThatWaitedForTheSiteWhenThePauseBeganMeanwhile() throws Exception {
        // Given: the site asks for 3 s; the scan is paused during that wait.
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        throttleSite(backOff, "3");
        answers.add("HTTP/1.1 200 OK\r\n\r\n");
        List<Long> pauseChecks = new ArrayList<>();
        org.mockito.Mockito.doAnswer(
                        invocation -> {
                            pauseChecks.add(now);
                            return null;
                        })
                .when(parent)
                .waitWhilePaused();
        // When
        plugin.sendAndReceive(request("/?q=1"), true, true);
        // Then: the pause is waited out before the wait and again after it, right before the send.
        assertThat(pauseChecks, is(equalTo(List.of(0L, 3000L))));
        org.mockito.InOrder order = org.mockito.Mockito.inOrder(parent, sender);
        order.verify(parent, org.mockito.Mockito.times(2)).waitWhilePaused();
        order.verify(sender)
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
    }

    @Test
    void shouldNotSendARequestThatWaitedOnceTheScanStops() throws Exception {
        // Given: the scan stops while the request waits out a pause that began during its delay.
        AbstractPlugin plugin = plugin(null);
        java.util.concurrent.atomic.AtomicInteger pauseChecks =
                new java.util.concurrent.atomic.AtomicInteger();
        org.mockito.Mockito.doAnswer(
                        invocation -> {
                            if (pauseChecks.incrementAndGet() == 2) {
                                given(parent.isStop()).willReturn(true);
                            }
                            return null;
                        })
                .when(parent)
                .waitWhilePaused();
        // When / Then
        assertThrows(
                java.io.InterruptedIOException.class,
                () -> plugin.sendAndReceive(request("/?q=1"), true, true));
        verify(sender, never())
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
    }

    @Test
    void shouldWaitBeforeSendingWhileTheSiteThrottles() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        throttleSite(backOff, "3");
        answers.add("HTTP/1.1 200 OK\r\n\r\n");
        // When
        plugin.sendAndReceive(request("/?q=1"), true, true);
        // Then
        assertThat(now, is(equalTo(3000L)));
    }

    @Test
    void shouldNotSendToARouteHeldBackLongerThanAThreadWaits() throws Exception {
        ThrottleBackOff backOff = backOff(300);
        AbstractPlugin plugin = plugin(backOff);
        backOff.throttled(response("/login", 429, "Retry-After: 60"));
        // When
        assertThrows(
                UnansweredException.class,
                () -> plugin.sendAndReceive(request("/login"), true, true));
        // Then
        verify(sender, never())
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        verify(stats).counterInc(ThrottleBackOff.UNANSWERED_STATS + plugin.getId());
    }

    @Test
    void shouldStopTheHostWhenTheWholeSiteAsksForTooLong() throws Exception {
        ThrottleBackOff backOff = backOff(10);
        AbstractPlugin plugin = plugin(backOff);
        backOff.throttled(response("/a", 429, "Retry-After: 0"));
        backOff.throttled(response("/b", 429, "Retry-After: 0"));
        answers.add("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\n\r\n");
        // When
        assertThrows(
                InterruptedIOException.class,
                () -> plugin.sendAndReceive(request("/?q=1"), true, true));
        // Then
        verify(sender, times(1))
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        assertThat(stops, is(equalTo(List.of(60_000L))));
        assertThat(sleeps, is(empty()));
    }

    @Test
    @SuppressWarnings({"deprecation", "removal"})
    void shouldNotSendWhenInterruptedDuringTheRequestDelay() throws Exception {
        AbstractPlugin plugin = plugin(null);
        plugin.setDelayInMs(60_000);
        Thread.currentThread().interrupt();
        // When
        assertThrows(
                InterruptedIOException.class,
                () -> plugin.sendAndReceive(request("/?q=1"), true, true));
        // Then
        verify(sender, never())
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        assertThat(Thread.currentThread().isInterrupted(), is(equalTo(true)));
    }
}
