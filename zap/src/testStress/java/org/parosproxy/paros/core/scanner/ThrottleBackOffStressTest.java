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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.testutils.Stress;

/**
 * The active scan's back-off with many rule threads: a shared pace hands out distinct turns, a stop
 * or an interrupt reaches every waiting thread at once, and the scan of a host is stopped once
 * however many threads find it must be.
 */
class ThrottleBackOffStressTest {

    private static final String HOST = "http://example.com:80";
    private static final long WALL = 1_800_000_000_000L;

    @AfterEach
    void noDeadlock() {
        Stress.assertNoDeadlock();
    }

    private static HttpMessage request(String path) {
        try {
            return new HttpMessage(new URI("http://example.com" + path, true));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void sixteenThreadsShareOnePaceWithoutSharingATurn() throws Exception {
        for (int round = 0; round < Stress.rounds(20); round++) {
            // 40 requests a second, a turn every 25 ms, on a clock that stands still.
            ThrottleBackOff.Site site = new ThrottleBackOff.Site(() -> 10_000L, 40);
            int threads = 16;
            int each = 250;
            Set<Long> turns = ConcurrentHashMap.newKeySet();
            AtomicInteger duplicates = new AtomicInteger();
            CountDownLatch go = new CountDownLatch(1);
            List<Thread> all = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                Thread thread =
                        new Thread(
                                () -> {
                                    try {
                                        go.await();
                                    } catch (InterruptedException e) {
                                        return;
                                    }
                                    for (int i = 0; i < each; i++) {
                                        if (!turns.add(site.reserve())) {
                                            duplicates.incrementAndGet();
                                        }
                                    }
                                });
                all.add(thread);
                thread.start();
            }
            go.countDown();
            for (Thread thread : all) {
                thread.join(30_000);
                assertFalse(thread.isAlive());
            }
            assertEquals(0, duplicates.get(), "two requests got one turn");
            List<Long> sorted = new ArrayList<>(new TreeSet<>(turns));
            assertEquals(threads * each, sorted.size());
            for (int i = 1; i < sorted.size(); i++) {
                assertEquals(25L, sorted.get(i) - sorted.get(i - 1), "turns not one pace apart");
            }
        }
    }

    /** Holds the whole site back for the given time, as three throttled routes do. */
    private static void holdSite(ThrottleBackOff.Site site, long now, long millis) {
        for (String route : new String[] {"/a", "/b", "/c"}) {
            site.throttle(route, now, millis, 300_000L);
        }
    }

    @Test
    void stoppingTheScanReleasesEveryWaitingThreadAtOnce() throws Exception {
        for (int round = 0; round < Stress.rounds(10); round++) {
            long now = TimeUnit.NANOSECONDS.toMillis(System.nanoTime());
            ThrottleBackOff.Site site =
                    new ThrottleBackOff.Site(
                            () -> TimeUnit.NANOSECONDS.toMillis(System.nanoTime()), 0);
            holdSite(site, now, 120_000L);
            ThrottleBackOff backOff =
                    new ThrottleBackOff(site, HOST, 300, () -> WALL, Thread::sleep, null);
            AtomicBoolean stop = new AtomicBoolean();
            List<Throwable> results = new CopyOnWriteArrayList<>();
            CountDownLatch waiting = new CountDownLatch(8);
            CountDownLatch done = new CountDownLatch(8);
            for (int t = 0; t < 8; t++) {
                String path = "/r" + t;
                Thread thread =
                        new Thread(
                                () -> {
                                    waiting.countDown();
                                    try {
                                        backOff.await(request(path), stop::get, 1);
                                        results.add(new AssertionError("sent while held back"));
                                    } catch (IOException e) {
                                        results.add(e);
                                    } finally {
                                        done.countDown();
                                    }
                                });
                thread.start();
            }
            Stress.await(waiting, 10, "threads waiting");
            Thread.sleep(50);
            long stopAt = System.nanoTime();
            stop.set(true);
            Stress.await(done, 10, "waiting threads seeing the stop");
            long tookMillis = (System.nanoTime() - stopAt) / 1_000_000;
            // A waiting thread looks at the stop at least every 200 ms.
            assertTrue(tookMillis < 2_000, "the stop took " + tookMillis + " ms");
            for (Throwable r : results) {
                assertTrue(r instanceof InterruptedIOException, "not a stop: " + r);
            }
        }
    }

    @Test
    void anInterruptedWaitEndsAndKeepsTheInterrupt() throws Exception {
        long now = TimeUnit.NANOSECONDS.toMillis(System.nanoTime());
        ThrottleBackOff.Site site =
                new ThrottleBackOff.Site(() -> TimeUnit.NANOSECONDS.toMillis(System.nanoTime()), 0);
        holdSite(site, now, 120_000L);
        ThrottleBackOff backOff =
                new ThrottleBackOff(site, HOST, 300, () -> WALL, Thread::sleep, null);
        List<Thread> threads = new ArrayList<>();
        List<String> outcomes = new CopyOnWriteArrayList<>();
        for (int t = 0; t < 8; t++) {
            Thread thread =
                    new Thread(
                            () -> {
                                try {
                                    backOff.await(request("/x"), () -> false, 1);
                                    outcomes.add("sent");
                                } catch (InterruptedIOException e) {
                                    outcomes.add(
                                            Thread.currentThread().isInterrupted()
                                                    ? "interrupted"
                                                    : "interrupt lost");
                                } catch (IOException e) {
                                    outcomes.add(e.toString());
                                }
                            });
            threads.add(thread);
            thread.start();
        }
        Thread.sleep(100);
        threads.forEach(Thread::interrupt);
        for (Thread thread : threads) {
            thread.join(5_000);
            assertFalse(thread.isAlive(), "a thread kept waiting after its interrupt");
        }
        assertEquals(8, outcomes.size());
        assertTrue(outcomes.stream().allMatch("interrupted"::equals), outcomes.toString());
    }

    @Test
    void manyThreadsFindingTheWaitTooLongStopTheHostOnce() throws Exception {
        for (int round = 0; round < Stress.rounds(50); round++) {
            ThrottleBackOff.Site site = new ThrottleBackOff.Site(() -> 0L, 0);
            holdSite(site, 0L, 200_000L);
            AtomicInteger stops = new AtomicInteger();
            ThrottleBackOff backOff =
                    new ThrottleBackOff(
                            site,
                            HOST,
                            100,
                            () -> WALL,
                            millis -> {},
                            a -> stops.incrementAndGet());
            CountDownLatch go = new CountDownLatch(1);
            AtomicInteger sent = new AtomicInteger();
            List<Thread> threads = new ArrayList<>();
            for (int t = 0; t < 12; t++) {
                Thread thread =
                        new Thread(
                                () -> {
                                    try {
                                        go.await();
                                        backOff.await(request("/y"), () -> false, 1);
                                        sent.incrementAndGet();
                                    } catch (InterruptedException | IOException e) {
                                        // Stopped: what the test expects.
                                    }
                                });
                threads.add(thread);
                thread.start();
            }
            go.countDown();
            for (Thread thread : threads) {
                thread.join(10_000);
                assertFalse(thread.isAlive());
            }
            assertEquals(0, sent.get(), "a request was sent before the time the site gave");
            assertEquals(1, stops.get(), "the scan of the host was stopped more than once");
            assertTrue(backOff.isHostStopped());
        }
    }
}
