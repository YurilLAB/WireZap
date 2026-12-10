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
package org.zaproxy.zap.session;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.apache.commons.httpclient.Cookie;
import org.apache.commons.httpclient.HttpState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Unit test for {@link SessionHttpState}. The helpers do what the network add-on does around each
 * request ({@code LegacyUtils.httpStateToCookieStore} and {@code updateHttpState}): copy the
 * cookies, then clear the state and add back each cookie the copy holds after the answer.
 */
class SessionHttpStateUnitTest {

    private static final String HOST = "clinic.test";

    @AfterEach
    void forgetReads() {
        // Each test starts with no read on its thread.
        SessionHttpState.finishWriteBack();
    }

    private static Cookie cookie(String name, String value) {
        return new Cookie(HOST, name, value, "/", null, false);
    }

    /** The add-on's copy before sending. */
    private static List<Cookie> copy(HttpState state) {
        List<Cookie> copy = new ArrayList<>();
        for (Cookie c : state.getCookies()) {
            copy.add(
                    new Cookie(
                            c.getDomain(),
                            c.getName(),
                            c.getValue(),
                            c.getPath(),
                            c.getExpiryDate(),
                            c.getSecure()));
        }
        return copy;
    }

    /** The add-on's write-back after the answer. */
    private static void writeBack(HttpState state, List<Cookie> cookies) {
        state.clearCookies();
        for (Cookie c : cookies) {
            state.addCookie(c);
        }
    }

    private static String value(HttpState state, String name) {
        for (Cookie c : state.getCookies()) {
            if (c.getName().equals(name)) {
                return c.getValue();
            }
        }
        return null;
    }

    private static List<String> names(Cookie[] cookies) {
        return Arrays.stream(cookies).map(Cookie::getName).collect(Collectors.toList());
    }

    /**
     * Runs one thread's write-back in two halves around another thread's copy: the clear and the
     * first re-add, then the rest. Returns what the other thread copied in between.
     */
    private static List<Cookie> copyDuringWriteBack(HttpState state) throws Exception {
        ExecutorService writer = Executors.newSingleThreadExecutor();
        try {
            List<Cookie> writerCopy = writer.submit(() -> copy(state)).get();
            writer.submit(
                            () -> {
                                state.clearCookies();
                                state.addCookie(writerCopy.get(0));
                            })
                    .get();
            ExecutorService reader = Executors.newSingleThreadExecutor();
            try {
                List<Cookie> seen = reader.submit(() -> copy(state)).get();
                writer.submit(
                                () -> {
                                    for (Cookie c : writerCopy.subList(1, writerCopy.size())) {
                                        state.addCookie(c);
                                    }
                                })
                        .get();
                return seen;
            } finally {
                reader.shutdown();
            }
        } finally {
            writer.shutdown();
        }
    }

    @Test
    void shouldNeverShowAnotherThreadTheCookiesClearedByAWriteBack() throws Exception {
        // Given: the race on a plain HttpState, the session cookie second in the copy.
        HttpState plain = new HttpState();
        plain.addCookie(cookie("theme", "dark"));
        plain.addCookie(cookie("SESSION", "s1"));
        assertThat(names(copyDuringWriteBack(plain).toArray(new Cookie[0])), is(List.of("theme")));
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("theme", "dark"));
        state.addCookie(cookie("SESSION", "s1"));
        // When
        List<Cookie> seen = copyDuringWriteBack(state);
        // Then
        assertThat(names(seen.toArray(new Cookie[0])), containsInAnyOrder("theme", "SESSION"));
        assertThat(names(state.getCookies()), containsInAnyOrder("theme", "SESSION"));
    }

    @Test
    void shouldKeepANewerValueWhenAnOlderCopyIsWrittenBackUnchanged() throws Exception {
        // Given
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        ExecutorService slow = Executors.newSingleThreadExecutor();
        try {
            List<Cookie> slowCopy = slow.submit(() -> copy(state)).get();
            // Another request's answer renews the session cookie.
            List<Cookie> fastCopy = copy(state);
            fastCopy.set(0, cookie("SESSION", "s2"));
            writeBack(state, fastCopy);
            // When: the slow request's answer did not touch the cookie.
            slow.submit(() -> writeBack(state, slowCopy)).get();
        } finally {
            slow.shutdown();
        }
        // Then
        assertThat(value(state, "SESSION"), is("s2"));
    }

    @Test
    void shouldApplyACookieTheAnswerSetOrChanged() {
        // Given
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        List<Cookie> copy = copy(state);
        // When
        copy.set(0, cookie("SESSION", "s2"));
        copy.add(cookie("csrf", "t1"));
        writeBack(state, copy);
        // Then
        assertThat(value(state, "SESSION"), is("s2"));
        assertThat(value(state, "csrf"), is("t1"));
    }

    @Test
    void shouldRemoveACookieTheAnswerDeletedAtTheThreadsNextRead() {
        // Given
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        state.addCookie(cookie("flash", "saved"));
        List<Cookie> copy = copy(state);
        // When: the answer expired the flash cookie.
        copy.removeIf(c -> c.getName().equals("flash"));
        writeBack(state, copy);
        // Then
        assertThat(names(state.getCookies()), containsInAnyOrder("SESSION"));
    }

    @Test
    void shouldNotRemoveACookieAnotherThreadChangedSinceTheRead() throws Exception {
        // Given
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        state.addCookie(cookie("flash", "a"));
        List<Cookie> copy = copy(state);
        ExecutorService other = Executors.newSingleThreadExecutor();
        try {
            other.submit(
                            () -> {
                                List<Cookie> theirs = copy(state);
                                theirs.set(1, cookie("flash", "b"));
                                writeBack(state, theirs);
                            })
                    .get();
        } finally {
            other.shutdown();
        }
        // When: this answer deleted the flash cookie it had read as "a".
        copy.removeIf(c -> c.getName().equals("flash"));
        writeBack(state, copy);
        // Then
        assertThat(value(state, "flash"), is("b"));
    }

    @Test
    void shouldIgnoreTheWriteBackOfARequestSentWithAnotherSession() {
        // Given: the user signed in again while a request sent with the old session was in flight.
        SessionHttpState old = new SessionHttpState();
        old.addCookie(cookie("SESSION", "old"));
        SessionHttpState renewed = new SessionHttpState();
        renewed.addCookie(cookie("SESSION", "new"));
        List<Cookie> copy = copy(old);
        // When: its answer, which renewed the old session and set a token, is written back to the
        // user's current session.
        copy.set(0, cookie("SESSION", "old-renewed"));
        copy.add(cookie("csrf", "t-old"));
        writeBack(renewed, copy);
        // Then
        assertThat(names(renewed.getCookies()), containsInAnyOrder("SESSION"));
        assertThat(value(renewed, "SESSION"), is("new"));
    }

    @Test
    void shouldClearAtOnceWithoutARead() {
        // Given
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        // When
        state.clearCookies();
        // Then
        assertThat(names(state.getCookies()), is(empty()));
    }

    @Test
    void shouldClearEverythingOnClearEvenAfterARead() {
        // Given
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        state.getCookies();
        // When
        state.clear();
        // Then
        assertThat(names(state.getCookies()), is(empty()));
    }

    @Test
    void shouldNotKeepAnExpiredCookieTheAnswerSet() {
        // Given
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        List<Cookie> copy = copy(state);
        // When
        copy.set(0, new Cookie(HOST, "SESSION", "gone", "/", new Date(0), false));
        writeBack(state, copy);
        // Then
        assertThat(names(state.getCookies()), is(empty()));
    }

    @Test
    void shouldGiveEveryConcurrentRequestTheSessionCookie() throws Exception {
        // Given: rule threads sending at once, each copying and writing back five cookies. A
        // plain HttpState loses the session cookie for some of them (how many varies by run).
        System.out.println(
                "Requests without the session cookie, plain HttpState: "
                        + lostSessionCookies(HttpState::new));
        // When
        int lost = lostSessionCookies(SessionHttpState::new);
        // Then
        assertThat(lost, is(0));
    }

    /** How many of 16 threads x 400 requests copied no session cookie. */
    private static int lostSessionCookies(Supplier<HttpState> factory) throws Exception {
        HttpState state = factory.get();
        for (int i = 0; i < 4; i++) {
            state.addCookie(cookie("c" + i, "v"));
        }
        state.addCookie(cookie("SESSION", "s1"));
        int threads = 16;
        CyclicBarrier start = new CyclicBarrier(threads);
        AtomicInteger lost = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                done.add(
                        pool.submit(
                                () -> {
                                    start.await();
                                    for (int i = 0; i < 400; i++) {
                                        List<Cookie> copy = copy(state);
                                        if (copy.stream()
                                                .noneMatch(c -> c.getName().equals("SESSION"))) {
                                            lost.incrementAndGet();
                                        }
                                        writeBack(state, copy);
                                    }
                                    return null;
                                }));
            }
            for (Future<?> f : done) {
                f.get(60, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        return lost.get();
    }
}
