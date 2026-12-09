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
package org.parosproxy.paros.core.scanner;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.closeTo;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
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
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.stubbing.Answer;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.network.HttpRequestConfig;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link ThrottleBackOff} and how {@link AbstractPlugin} sends with it. */
@Timeout(30)
class ThrottleBackOffUnitTest {

    private static final long WALL = 1_800_000_000_000L;

    private long now;
    private List<Long> sleeps;

    @BeforeEach
    void setUp() {
        now = 0;
        sleeps = new ArrayList<>();
    }

    @AfterEach
    void clearInterrupt() {
        Thread.interrupted();
    }

    private ThrottleBackOff backOff(int maxSeconds) {
        return new ThrottleBackOff(
                "example.com:80",
                maxSeconds,
                () -> now,
                () -> WALL,
                millis -> {
                    // A wait that never ends fails here rather than filling the memory.
                    if (sleeps.size() >= 100_000) {
                        throw new AssertionError("Still waiting after 100,000 naps");
                    }
                    sleeps.add(millis);
                    now += millis;
                });
    }

    private static HttpMessage response(int status, String retryAfter) throws Exception {
        HttpMessage message = new HttpMessage(new URI("http://example.com/", true));
        message.setResponseHeader(
                "HTTP/1.1 "
                        + status
                        + " Status\r\n"
                        + (retryAfter == null ? "" : "Retry-After: " + retryAfter + "\r\n")
                        + "\r\n");
        return message;
    }

    private long waited(ThrottleBackOff backOff) throws Exception {
        long before = now;
        backOff.await(() -> false);
        return now - before;
    }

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
        ThrottleBackOff created = ThrottleBackOff.create("example.com:80", null);
        long start = System.nanoTime();
        // When
        created.await(() -> false);
        // Then
        assertThat((System.nanoTime() - start) / 1_000_000 < 1000, is(equalTo(true)));
        assertThat(created.getWaitedMillis(), is(equalTo(0L)));
    }

    @Test
    void shouldWaitOneSecondAndDoubleWhileThrottledInARow() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When / Then
        assertThat(backOff.throttled(response(429, null)), is(equalTo(true)));
        assertThat(waited(backOff), is(equalTo(1000L)));
        backOff.throttled(response(429, null));
        assertThat(waited(backOff), is(equalTo(2000L)));
        backOff.throttled(response(429, null));
        assertThat(waited(backOff), is(equalTo(4000L)));
        backOff.throttled(response(200, null));
        backOff.throttled(response(429, null));
        assertThat(waited(backOff), is(equalTo(1000L)));
        assertThat(backOff.getThrottledCount(), is(equalTo(4L)));
        assertThat(backOff.getWaitedMillis(), is(equalTo(8000L)));
    }

    @Test
    void shouldNotLengthenTheWaitForRefusalsAlreadyOnTheirWay() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        backOff.throttled(response(429, null));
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
        backOff.throttled(response(429, "5"));
        // Then
        assertThat(waited(backOff), is(equalTo(5000L)));
    }

    @Test
    void shouldWaitForRetryAfterDateOn503() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        String date =
                DateTimeFormatter.RFC_1123_DATE_TIME.format(
                        Instant.ofEpochMilli(WALL + 7000).atOffset(ZoneOffset.UTC));
        // When
        boolean throttled = backOff.throttled(response(503, date));
        // Then
        assertThat(throttled, is(equalTo(true)));
        assertThat(waited(backOff), is(equalTo(7000L)));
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
    void shouldWaitNoLongerThanTheMaximum(String retryAfter) throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        backOff.throttled(response(429, retryAfter));
        // Then
        assertThat(waited(backOff), is(equalTo(30_000L)));
    }

    @Test
    void shouldWaitOneSecondForUnreadableRetryAfter() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        backOff.throttled(response(429, "soon"));
        // Then
        assertThat(waited(backOff), is(equalTo(1000L)));
    }

    @Test
    void shouldKeepTheLaterOfTwoWaits() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        backOff.throttled(response(429, "10"));
        backOff.throttled(response(429, "2"));
        // Then
        assertThat(waited(backOff), is(equalTo(10_000L)));
    }

    @Test
    void shouldCheckForStopWhileWaiting() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        backOff.throttled(response(429, "1"));
        // When
        backOff.await(() -> false);
        // Then
        assertThat(sleeps, is(equalTo(List.of(200L, 200L, 200L, 200L, 200L))));
    }

    @Test
    void shouldStopWaitingWhenTheScanStops() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        backOff.throttled(response(429, "10"));
        List<Boolean> stops = new ArrayList<>(List.of(false, false, true));
        // When
        assertThrows(InterruptedIOException.class, () -> backOff.await(() -> stops.remove(0)));
        // Then
        assertThat(sleeps, is(equalTo(List.of(200L, 200L))));
    }

    @Test
    void shouldKeepTheInterruptWhenInterruptedWhileWaiting() throws Exception {
        ThrottleBackOff backOff =
                new ThrottleBackOff(
                        "example.com:80",
                        30,
                        () -> now,
                        () -> WALL,
                        millis -> {
                            throw new InterruptedException();
                        });
        backOff.throttled(response(429, "10"));
        // When
        assertThrows(InterruptedIOException.class, () -> backOff.await(() -> false));
        // Then
        assertThat(Thread.currentThread().isInterrupted(), is(equalTo(true)));
    }

    /** Sends {@code count} requests one millisecond apart, starting at the clock. */
    private void send(ThrottleBackOff backOff, int count) throws Exception {
        for (int i = 0; i < count; i++) {
            backOff.await(() -> false);
            now++;
        }
    }

    private List<Long> turns(ThrottleBackOff backOff, int count) throws Exception {
        List<Long> turns = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            backOff.await(() -> false);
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
    void shouldPaceEvenlyAtHalfTheRateSentOnceThrottled() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        // When
        backOff.throttled(response(429, "0"));
        // Then
        assertThat(backOff.getRate(), is(equalTo(500.0)));
        assertThat(turns(backOff, 5), is(equalTo(List.of(100L, 102L, 104L, 106L, 108L))));
    }

    @Test
    void shouldSlowDownOncePerOverload() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        backOff.throttled(response(429, "0"));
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
        backOff.throttled(response(429, "0"));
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
        backOff.throttled(response(429, "0"));
        // When: a request every 20 ms, far below the pace of 500 a second
        for (int i = 0; i < 60; i++) {
            now += 20;
            backOff.await(() -> false);
        }
        backOff.throttled(response(429, "0"));
        // Then
        assertThat(backOff.getRate() < 50, is(equalTo(true)));
    }

    @Test
    void shouldSpeedUpEachSecondWithoutThrottling() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        send(backOff, 100);
        backOff.throttled(response(429, "0"));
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
        backOff.throttled(response(429, "0"));
        // When
        for (int i = 0; i < 100 && !Double.isInfinite(backOff.getRate()); i++) {
            now += 1000;
            backOff.await(() -> false);
        }
        // Then
        assertThat(Double.isInfinite(backOff.getRate()), is(equalTo(true)));
    }

    @Test
    void shouldNotPaceSlowerThanOneRequestASecond() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        // When
        backOff.throttled(response(429, "0"));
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
                        "example.com:80",
                        30,
                        () -> now,
                        () -> WALL,
                        millis -> {
                            if (!throttledOnce[0]) {
                                throttledOnce[0] = true;
                                holder[0].throttled(throttle);
                            }
                            now += millis;
                        });
        holder[0] = backOff;
        send(backOff, 100);
        backOff.throttled(response(429, "0"));
        turns(backOff, 1);
        // When
        backOff.await(() -> false);
        // Then
        assertThat(now >= 5100, is(equalTo(true)));
    }

    @Test
    void shouldBeOnByDefault() {
        assertThat(ThrottleBackOff.create("example.com:80", null), is(notNullValue()));
        assertThat(
                ThrottleBackOff.create("example.com:80", new ZapXmlConfiguration()),
                is(notNullValue()));
    }

    @Test
    void shouldBeOffWhenConfiguredSo() {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(ThrottleBackOff.ENABLED_KEY, "false");
        // When / Then
        assertThat(ThrottleBackOff.create("example.com:80", config), is(nullValue()));
    }

    @Test
    void shouldUseDefaultsForUnreadableConfiguration() {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(ThrottleBackOff.ENABLED_KEY, "maybe");
        config.setProperty(ThrottleBackOff.MAX_SECONDS_KEY, "lots");
        // When / Then
        assertThat(ThrottleBackOff.create("example.com:80", config), is(notNullValue()));
    }

    @Test
    void shouldReadTheMaximumWait() throws Exception {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(ThrottleBackOff.MAX_SECONDS_KEY, "2");
        ThrottleBackOff created = ThrottleBackOff.create("example.com:80", config);
        // When
        created.throttled(response(429, "60"));
        long start = System.nanoTime();
        created.await(() -> false);
        // Then
        long millis = (System.nanoTime() - start) / 1_000_000;
        assertThat(millis >= 1500 && millis < 10_000, is(equalTo(true)));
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
        Answer<Void> answer =
                invocation -> {
                    HttpMessage message = invocation.getArgument(0);
                    message.setResponseHeader(answers.remove());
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

    private static HttpMessage request() throws Exception {
        return new HttpMessage(new URI("http://example.com/?q=1", true));
    }

    @Test
    void shouldSendAThrottledRequestAgainAfterWaiting() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        answers.add("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\n\r\n");
        answers.add("HTTP/1.1 200 OK\r\n\r\n");
        HttpMessage message = request();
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
    void shouldSendAThrottledRequestOnlyOnceMore() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        answers.add("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        answers.add("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        HttpMessage message = request();
        // When
        plugin.sendAndReceive(message, false, true);
        // Then
        verify(sender, times(2)).sendAndReceive(any(HttpMessage.class), anyBoolean());
        assertThat(message.getResponseHeader().getStatusCode(), is(equalTo(429)));
        assertThat(backOff.getRetriedCount(), is(equalTo(1L)));
        assertThat(backOff.getRefusedCount(), is(equalTo(1L)));
    }

    @Test
    void shouldSendOnceWithoutBackOff() throws Exception {
        AbstractPlugin plugin = plugin(null);
        answers.add("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\n\r\n");
        HttpMessage message = request();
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
        given(parent.isStop()).willReturn(true);
        answers.add("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\n\r\n");
        // When
        plugin.sendAndReceive(request(), true, true);
        // Then
        verify(sender, times(1))
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        assertThat(sleeps, is(empty()));
    }

    @Test
    void shouldWaitBeforeSendingWhileTheSiteThrottles() throws Exception {
        ThrottleBackOff backOff = backOff(30);
        AbstractPlugin plugin = plugin(backOff);
        backOff.throttled(response(429, "3"));
        answers.add("HTTP/1.1 200 OK\r\n\r\n");
        // When
        plugin.sendAndReceive(request(), true, true);
        // Then
        assertThat(now, is(equalTo(3000L)));
    }

    @Test
    @SuppressWarnings({"deprecation", "removal"})
    void shouldNotSendWhenInterruptedDuringTheRequestDelay() throws Exception {
        AbstractPlugin plugin = plugin(null);
        plugin.setDelayInMs(60_000);
        Thread.currentThread().interrupt();
        // When
        assertThrows(
                InterruptedIOException.class, () -> plugin.sendAndReceive(request(), true, true));
        // Then
        verify(sender, never())
                .sendAndReceive(any(HttpMessage.class), nullable(HttpRequestConfig.class));
        assertThat(Thread.currentThread().isInterrupted(), is(equalTo(true)));
    }
}
