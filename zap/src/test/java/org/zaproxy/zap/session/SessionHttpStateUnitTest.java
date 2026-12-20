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
package org.zaproxy.zap.session;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.concurrent.Callable;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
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
    void shouldRemoveACookieTheAnswerDeletedWhenTheSendEndsOnAThreadThatNeverReadsAgain()
            throws Exception {
        // Given: an active scan task's thread, which ends with its task.
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        state.addCookie(cookie("flash", "saved"));
        Thread task =
                new Thread(
                        () -> {
                            List<Cookie> copy = copy(state);
                            copy.removeIf(c -> c.getName().equals("flash"));
                            writeBack(state, copy);
                            // When: the send ends, as HttpSender ends each one.
                            SessionHttpState.finishWriteBack();
                        });
        task.start();
        task.join();
        // Then
        assertThat(names(state.getCookies()), containsInAnyOrder("SESSION"));
    }

    @Test
    void shouldLeaveADeletedCookieIfTheThreadEndsWithoutFinishingItsSend() throws Exception {
        // Given: what happened before senders finished each send, kept to show why they must.
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        state.addCookie(cookie("flash", "saved"));
        Thread task =
                new Thread(
                        () -> {
                            List<Cookie> copy = copy(state);
                            copy.removeIf(c -> c.getName().equals("flash"));
                            writeBack(state, copy);
                        });
        // When
        task.start();
        task.join();
        // Then
        assertThat(names(state.getCookies()), containsInAnyOrder("SESSION", "flash"));
    }

    @Test
    void shouldNotRemoveWhenTheSendEndsACookieAnotherThreadChangedMeanwhile() throws Exception {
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
                                SessionHttpState.finishWriteBack();
                            })
                    .get();
        } finally {
            other.shutdown();
        }
        copy.removeIf(c -> c.getName().equals("flash"));
        writeBack(state, copy);
        // When
        SessionHttpState.finishWriteBack();
        // Then
        assertThat(value(state, "flash"), is("b"));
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

    /** Two requests on their own threads, each step run to its end before the next. */
    private static final class TwoRequests implements AutoCloseable {
        private final ExecutorService a = Executors.newSingleThreadExecutor();
        private final ExecutorService b = Executors.newSingleThreadExecutor();

        <T> T a(Callable<T> step) throws Exception {
            return a.submit(step).get(10, TimeUnit.SECONDS);
        }

        <T> T b(Callable<T> step) throws Exception {
            return b.submit(step).get(10, TimeUnit.SECONDS);
        }

        @Override
        public void close() {
            a.shutdownNow();
            b.shutdownNow();
        }
    }

    private static List<Cookie> with(List<Cookie> copy, String name, String newValue) {
        List<Cookie> changed = new ArrayList<>();
        for (Cookie c : copy) {
            if (!c.getName().equals(name)) {
                changed.add(c);
            }
        }
        if (newValue != null) {
            changed.add(cookie(name, newValue));
        }
        return changed;
    }

    /** The answer's write-back and the end of its send. */
    private static Void answer(HttpState state, List<Cookie> cookies) {
        writeBack(state, cookies);
        SessionHttpState.finishWriteBack();
        return null;
    }

    private static SessionHttpState sessionState() {
        SessionHttpState state = new SessionHttpState();
        state.addCookie(cookie("SESSION", "s1"));
        state.addCookie(cookie("csrf", "t1"));
        state.addCookie(cookie("flash", "f1"));
        return state;
    }

    @Test
    void shouldKeepTheRotationWrittenBackLastWhenTwoAnswersRotateTheSameCookie() throws Exception {
        for (boolean aFirst : new boolean[] {true, false}) {
            // Given: two requests sent with s1, each answered with a new session cookie.
            SessionHttpState state = sessionState();
            try (TwoRequests r = new TwoRequests()) {
                List<Cookie> a = r.a(() -> copy(state));
                List<Cookie> b = r.b(() -> copy(state));
                // When
                if (aFirst) {
                    r.a(() -> answer(state, with(a, "SESSION", "s2")));
                    r.b(() -> answer(state, with(b, "SESSION", "s3")));
                } else {
                    r.b(() -> answer(state, with(b, "SESSION", "s3")));
                    r.a(() -> answer(state, with(a, "SESSION", "s2")));
                }
            }
            // Then: as a browser, the answer handled last sets the cookie.
            assertThat(value(state, "SESSION"), is(aFirst ? "s3" : "s2"));
        }
    }

    @Test
    void shouldKeepARotationWhicheverOrderAnOlderCopyIsWrittenBackIn() throws Exception {
        for (boolean rotationFirst : new boolean[] {true, false}) {
            // Given: one answer rotates the session cookie, the other leaves it as it was sent.
            SessionHttpState state = sessionState();
            try (TwoRequests r = new TwoRequests()) {
                List<Cookie> rotating = r.a(() -> copy(state));
                List<Cookie> echoing = r.b(() -> copy(state));
                // When
                if (rotationFirst) {
                    r.a(() -> answer(state, with(rotating, "SESSION", "s2")));
                    r.b(() -> answer(state, echoing));
                } else {
                    r.b(() -> answer(state, echoing));
                    r.a(() -> answer(state, with(rotating, "SESSION", "s2")));
                }
            }
            // Then
            assertThat(value(state, "SESSION"), is("s2"));
            assertThat(value(state, "csrf"), is("t1"));
        }
    }

    @Test
    void shouldKeepBothRotationsWhenTwoAnswersRotateDifferentCookies() throws Exception {
        for (boolean aFirst : new boolean[] {true, false}) {
            // Given
            SessionHttpState state = sessionState();
            try (TwoRequests r = new TwoRequests()) {
                List<Cookie> a = r.a(() -> copy(state));
                List<Cookie> b = r.b(() -> copy(state));
                // When
                if (aFirst) {
                    r.a(() -> answer(state, with(a, "SESSION", "s2")));
                    r.b(() -> answer(state, with(b, "csrf", "t2")));
                } else {
                    r.b(() -> answer(state, with(b, "csrf", "t2")));
                    r.a(() -> answer(state, with(a, "SESSION", "s2")));
                }
            }
            // Then
            assertThat(value(state, "SESSION"), is("s2"));
            assertThat(value(state, "csrf"), is("t2"));
        }
    }

    @Test
    void shouldNotBringBackADeletedCookieWithAnOlderCopy() throws Exception {
        for (boolean deletionFirst : new boolean[] {true, false}) {
            // Given: one answer deletes the flash cookie, the other was sent with it.
            SessionHttpState state = sessionState();
            try (TwoRequests r = new TwoRequests()) {
                List<Cookie> deleting = r.a(() -> copy(state));
                List<Cookie> echoing = r.b(() -> copy(state));
                // When
                if (deletionFirst) {
                    r.a(() -> answer(state, with(deleting, "flash", null)));
                    r.b(() -> answer(state, echoing));
                } else {
                    r.b(() -> answer(state, echoing));
                    r.a(() -> answer(state, with(deleting, "flash", null)));
                }
            }
            // Then
            assertThat(names(state.getCookies()), containsInAnyOrder("SESSION", "csrf"));
        }
    }

    @Test
    void shouldKeepARotationOverADeletionFromAnOlderCopy() throws Exception {
        for (boolean deletionFirst : new boolean[] {true, false}) {
            // Given: one answer deletes the session cookie, the other rotates it.
            SessionHttpState state = sessionState();
            try (TwoRequests r = new TwoRequests()) {
                List<Cookie> deleting = r.a(() -> copy(state));
                List<Cookie> rotating = r.b(() -> copy(state));
                // When
                if (deletionFirst) {
                    r.a(() -> answer(state, with(deleting, "SESSION", null)));
                    r.b(() -> answer(state, with(rotating, "SESSION", "s2")));
                } else {
                    r.b(() -> answer(state, with(rotating, "SESSION", "s2")));
                    r.a(() -> answer(state, with(deleting, "SESSION", null)));
                }
            }
            // Then: the deletion was of s1, which the rotation replaced.
            assertThat(value(state, "SESSION"), is("s2"));
        }
    }

    @Test
    void shouldKeepANewExpiryOfTheSameValue() throws Exception {
        // Given: one answer extends the session cookie's lifetime, keeping its value.
        SessionHttpState state = new SessionHttpState();
        state.addCookie(
                new Cookie(HOST, "SESSION", "s1", "/", new Date(4_000_000_000_000L), false));
        Date later = new Date(4_100_000_000_000L);
        try (TwoRequests r = new TwoRequests()) {
            List<Cookie> extending = r.a(() -> copy(state));
            List<Cookie> echoing = r.b(() -> copy(state));
            // When
            r.a(() -> answer(state, List.of(new Cookie(HOST, "SESSION", "s1", "/", later, false))));
            r.b(() -> answer(state, echoing));
            assertThat(extending.size(), is(1));
        }
        // Then
        assertThat(state.getCookies()[0].getExpiryDate(), is(later));
    }

    @Test
    void shouldKeepARotationWhenTwoWriteBacksInterleaveCookieByCookie() throws Exception {
        // Given: the add-on's write-backs are a clear and one add per cookie, not one step.
        SessionHttpState state = sessionState();
        try (TwoRequests r = new TwoRequests()) {
            List<Cookie> rotating = with(r.a(() -> copy(state)), "SESSION", "s2");
            List<Cookie> echoing = r.b(() -> copy(state));
            // When
            r.a(
                    () -> {
                        state.clearCookies();
                        state.addCookie(rotating.get(0));
                        return null;
                    });
            r.b(
                    () -> {
                        state.clearCookies();
                        state.addCookie(echoing.get(0));
                        return null;
                    });
            r.a(
                    () -> {
                        rotating.subList(1, rotating.size()).forEach(state::addCookie);
                        SessionHttpState.finishWriteBack();
                        return null;
                    });
            r.b(
                    () -> {
                        echoing.subList(1, echoing.size()).forEach(state::addCookie);
                        SessionHttpState.finishWriteBack();
                        return null;
                    });
        }
        // Then
        assertThat(value(state, "SESSION"), is("s2"));
        assertThat(names(state.getCookies()), containsInAnyOrder("SESSION", "csrf", "flash"));
    }

    @Test
    void shouldShowEveryReadTheRotationsAndDeletionsAlreadyWrittenBack() throws Exception {
        // Given: threads whose answers rotate the session or anti-CSRF cookie, set or delete a
        // flash cookie, or leave all as sent. A cookie's changes are written back in the order the
        // site makes them (one at a time); every other write-back runs freely in between.
        System.out.println(
                "Reads that missed a written-back change, plain HttpState: "
                        + rotationViolations(HttpState::new).size());
        // When
        List<String> violations = rotationViolations(SessionHttpState::new);
        // Then
        assertThat(violations, is(empty()));
    }

    /** Runs 12 threads x 500 requests and lists what broke the model. */
    private static List<String> rotationViolations(Supplier<HttpState> factory) throws Exception {
        HttpState state = factory.get();
        state.addCookie(cookie("SESSION", "0"));
        state.addCookie(cookie("csrf", "0"));
        state.addCookie(cookie("pref", "x"));
        Map<String, Object> locks = Map.of("SESSION", new Object(), "csrf", new Object());
        Map<String, AtomicLong> written =
                Map.of("SESSION", new AtomicLong(), "csrf", new AtomicLong());
        Object flashLock = new Object();
        String[] flashModel = {null};
        AtomicLong flashVersions = new AtomicLong();
        List<String> violations = new CopyOnWriteArrayList<>();
        int threads = 12;
        CyclicBarrier start = new CyclicBarrier(threads);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                long seed = 20261211L + t;
                done.add(
                        pool.submit(
                                () -> {
                                    Random random = new Random(seed);
                                    start.await();
                                    for (int i = 0; i < 500; i++) {
                                        long sessionBefore = written.get("SESSION").get();
                                        long csrfBefore = written.get("csrf").get();
                                        List<Cookie> sent = copy(state);
                                        check(sent, "SESSION", sessionBefore, violations);
                                        check(sent, "csrf", csrfBefore, violations);
                                        if (random.nextInt(4) == 0) {
                                            Thread.yield();
                                        }
                                        int action = random.nextInt(10);
                                        if (action < 2) {
                                            String name = action == 0 ? "SESSION" : "csrf";
                                            synchronized (locks.get(name)) {
                                                long next = written.get(name).get() + 1;
                                                answer(state, with(sent, name, "" + next));
                                                written.get(name).set(next);
                                            }
                                        } else if (action < 4) {
                                            synchronized (flashLock) {
                                                String sentFlash = valueIn(sent, "flash");
                                                if (action == 2) {
                                                    String next =
                                                            "f" + flashVersions.incrementAndGet();
                                                    answer(state, with(sent, "flash", next));
                                                    flashModel[0] = next;
                                                } else {
                                                    answer(state, with(sent, "flash", null));
                                                    if (sentFlash != null
                                                            && sentFlash.equals(flashModel[0])) {
                                                        flashModel[0] = null;
                                                    }
                                                }
                                                String now = value(state, "flash");
                                                SessionHttpState.finishWriteBack();
                                                if (!Objects.equals(now, flashModel[0])) {
                                                    violations.add(
                                                            "flash "
                                                                    + now
                                                                    + " not "
                                                                    + flashModel[0]);
                                                }
                                            }
                                        } else {
                                            answer(state, sent);
                                        }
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
        for (String name : List.of("SESSION", "csrf")) {
            String last = value(state, name);
            SessionHttpState.finishWriteBack();
            if (!String.valueOf(written.get(name).get()).equals(last)) {
                violations.add("final " + name + " " + last + " not " + written.get(name).get());
            }
        }
        return violations;
    }

    private static String valueIn(List<Cookie> cookies, String name) {
        for (Cookie c : cookies) {
            if (c.getName().equals(name)) {
                return c.getValue();
            }
        }
        return null;
    }

    /** A read must hold the cookie, at least at the version written back before it started. */
    private static void check(List<Cookie> sent, String name, long before, List<String> out) {
        String v = valueIn(sent, name);
        if (v == null) {
            out.add(name + " missing");
        } else if (Long.parseLong(v) < before) {
            out.add(name + " " + v + " read after " + before + " was written back");
        }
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
