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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.adaptivespider.AdaptiveSpiderScan.State;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.CanonicalUrl;
import org.zaproxy.zap.extension.adaptivespider.crawl.Canonicalizer;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlClock;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlConfig;
import org.zaproxy.zap.extension.adaptivespider.crawl.Crawler;
import org.zaproxy.zap.extension.adaptivespider.crawl.Identity;
import org.zaproxy.zap.extension.adaptivespider.crawl.MessageSink;
import org.zaproxy.zap.extension.adaptivespider.crawl.ScopePolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.Transport;
import org.zaproxy.zap.testutils.Stress;
import org.zaproxy.zap.utils.I18N;

/**
 * The Adaptive Spider's scans under concurrency: a stop that races the crawl's own end, pause,
 * resume and stop from many threads, a thread pool whose every thread is stuck in a request,
 * requests that fail with exceptions and errors, a session change and an application shutdown while
 * scans run. After each, every scan has ended exactly once, in a state that agrees with itself, and
 * no thread of the spider is left.
 */
class AdaptiveSpiderLifecycleStressTest {

    private static final String START = "http://stress.test/";
    private static final String SENDERS = "ZAP-AdaptiveSpider-sender";
    private static final String SCANS = "ZAP-AdaptiveSpider-";

    private static I18N savedMessages;

    private final List<Throwable> uncaught = new CopyOnWriteArrayList<>();
    private Thread.UncaughtExceptionHandler savedHandler;

    @BeforeAll
    static void messages() {
        savedMessages = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @AfterAll
    static void restore() {
        Constant.messages = savedMessages;
    }

    @org.junit.jupiter.api.BeforeEach
    void catchUncaught() {
        savedHandler = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((t, e) -> uncaught.add(e));
    }

    @AfterEach
    void nothingLeft() {
        Thread.setDefaultUncaughtExceptionHandler(savedHandler);
        Stress.assertNoDeadlock();
        Stress.awaitNoThreads(SCANS, 20);
        assertTrue(uncaught.isEmpty(), "uncaught in a spider thread: " + uncaught);
    }

    // ---------------------------------------------------------------- an in-memory site

    /** How the site answers: slow, stuck, or failing for some pages. */
    private static final class Site implements Transport {
        final int pages;
        final long delayMillis;
        final boolean stuck;
        final int failEvery;
        final AtomicInteger requests = new AtomicInteger();
        final AtomicInteger inFlight = new AtomicInteger();

        Site(int pages, long delayMillis, boolean stuck, int failEvery) {
            this.pages = pages;
            this.delayMillis = delayMillis;
            this.stuck = stuck;
            this.failEvery = failEvery;
        }

        static Site fast(int pages) {
            return new Site(pages, 0, false, 0);
        }

        @Override
        public void send(HttpMessage msg, Identity identity) throws IOException {
            int n = requests.incrementAndGet();
            inFlight.incrementAndGet();
            try {
                String path = msg.getRequestHeader().getURI().getPath();
                int page = page(path);
                if (stuck && page > 0) {
                    // Every sender thread waits here until the crawl gives up on it.
                    try {
                        Thread.sleep(TimeUnit.MINUTES.toMillis(5));
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new InterruptedIOException("stuck request interrupted");
                    }
                }
                if (delayMillis > 0) {
                    try {
                        Thread.sleep(delayMillis);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new InterruptedIOException("interrupted");
                    }
                }
                if (failEvery > 0 && page > 0 && n % failEvery == 0) {
                    switch ((n / failEvery) % 4) {
                        case 0 -> throw new IOException("connection reset");
                        case 1 -> throw new IllegalStateException("a listener failed");
                        case 2 -> throw new StackOverflowError("deep page");
                        default -> throw new NullPointerException("no header");
                    }
                }
                answer(msg, page);
            } finally {
                inFlight.decrementAndGet();
            }
        }

        private int page(String path) {
            if (path == null || path.equals("/")) {
                return 0;
            }
            if (path.startsWith("/p")) {
                try {
                    return Integer.parseInt(path.substring(2));
                } catch (NumberFormatException e) {
                    return -1;
                }
            }
            return -1;
        }

        private void answer(HttpMessage msg, int page) throws IOException {
            String body;
            int status;
            if (page < 0 || page > pages) {
                status = 404;
                body = "<html><body><p>Not here.</p></body></html>";
            } else {
                status = 200;
                StringBuilder links = new StringBuilder();
                for (int i = 1; i <= 3; i++) {
                    int next = (page * 3 + i) % (pages + 1);
                    links.append("<a href=\"/p").append(next).append("\">Page ").append(next);
                    links.append("</a> ");
                }
                body =
                        "<html><head><title>Page "
                                + page
                                + "</title></head><body><p>Text of page "
                                + page
                                + " about item "
                                + (page * 7919 % 101)
                                + ".</p>"
                                + links
                                + "</body></html>";
            }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            msg.setResponseHeader(
                    "HTTP/1.1 "
                            + status
                            + " Status\r\nContent-Type: text/html; charset=UTF-8\r\n"
                            + "Content-Length: "
                            + bytes.length
                            + "\r\n\r\n");
            msg.setResponseBody(bytes);
        }
    }

    private static CanonicalUrl start() {
        try {
            return new Canonicalizer().canonicalize(START);
        } catch (Canonicalizer.RejectedUrlException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Crawler crawler(Site site, int threads) {
        return new Crawler(
                CrawlConfig.builder()
                        .probeWellKnown(false)
                        .actionPolicy(ActionPolicy.CHANGES_ANYWHERE)
                        .threadsPerHost(threads)
                        .maxRequests(400)
                        .maxDurationMillis(TimeUnit.MINUTES.toMillis(2))
                        .build(),
                start(),
                ScopePolicy.origin(start()),
                new Canonicalizer(),
                List.of(Identity.guest()),
                site,
                MessageSink.NONE,
                CrawlClock.SYSTEM,
                42L,
                null);
    }

    /** A scan that counts its ends and opens the latch at the first. */
    private static final class Ends {
        final AtomicInteger count = new AtomicInteger();
        final CountDownLatch first = new CountDownLatch(1);

        void ended(AdaptiveSpiderScan scan) {
            count.incrementAndGet();
            first.countDown();
        }
    }

    private static void assertEndedConsistently(AdaptiveSpiderScan scan, Ends ends, String what) {
        // An end is reported once, and only when the crawl is over.
        assertEquals(1, ends.count.get(), what + ": ends reported");
        assertTrue(scan.getCrawler().isFinished(), what + ": crawler not finished");
        State state = scan.getState();
        assertTrue(
                EnumSet.of(State.STOPPED, State.FINISHED).contains(state),
                what + ": state after the end " + state);
        assertFalse(scan.isRunning(), what + ": still running after its end");
        assertFalse(scan.isPaused(), what + ": paused after its end");
        if (state == State.STOPPED) {
            assertTrue(scan.isStopped(), what + ": stopped state, but not stopped");
        }
        assertTrue(
                scan.getProgress() >= 0 && scan.getProgress() <= 100,
                what + ": progress " + scan.getProgress());
    }

    // ---------------------------------------------------------------- the races

    @Test
    void aStopThatRacesTheEndOfTheCrawlEndsTheScanOnce() {
        Random random = new Random(7);
        Set<State> seen = EnumSet.noneOf(State.class);
        for (int round = 0; round < Stress.rounds(60); round++) {
            Site site = Site.fast(6 + random.nextInt(12));
            Ends ends = new Ends();
            AdaptiveSpiderScan scan = new AdaptiveSpiderScan(crawler(site, 4), START, ends::ended);
            scan.setScanId(round);
            scan.start();
            // From at once to after the crawl's own end.
            LockSupport.parkNanos(TimeUnit.MICROSECONDS.toNanos(random.nextInt(30_000)));
            scan.stopScan();
            if (random.nextBoolean()) {
                scan.stopScan();
            }
            Stress.await(ends.first, 30, "the end of scan " + round);
            Stress.awaitTrue(() -> !scan.isRunning(), 5, "scan " + round + " not running");
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(20));
            assertEndedConsistently(scan, ends, "round " + round);
            seen.add(scan.getState());
        }
        Stress.awaitNoThreads(SENDERS, 10);
        // Both sides of the race were met: the test stopped crawls and let others finish.
        assertTrue(seen.contains(State.STOPPED), "no round stopped the crawl: " + seen);
        assertTrue(seen.contains(State.FINISHED), "no round finished before its stop: " + seen);
    }

    @Test
    void pauseResumeAndStopFromManyThreadsNeverHang() throws Exception {
        for (int round = 0; round < Stress.rounds(10); round++) {
            Site site = new Site(80, 2, false, 0);
            Ends ends = new Ends();
            AdaptiveSpiderScan scan = new AdaptiveSpiderScan(crawler(site, 3), START, ends::ended);
            scan.start();
            List<Thread> controllers = new ArrayList<>();
            CountDownLatch go = new CountDownLatch(1);
            int seed = round;
            for (int t = 0; t < 4; t++) {
                int id = t;
                Thread c =
                        new Thread(
                                () -> {
                                    Random random = new Random(seed * 31L + id);
                                    try {
                                        go.await();
                                    } catch (InterruptedException e) {
                                        return;
                                    }
                                    for (int i = 0; i < 200; i++) {
                                        if (random.nextBoolean()) {
                                            scan.pauseScan();
                                        } else {
                                            scan.resumeScan();
                                        }
                                        scan.getState();
                                        scan.getProgress();
                                        LockSupport.parkNanos(random.nextInt(200_000));
                                    }
                                },
                                "stress-controller-" + t);
                controllers.add(c);
                c.start();
            }
            go.countDown();
            for (Thread c : controllers) {
                c.join(TimeUnit.SECONDS.toMillis(30));
                assertFalse(c.isAlive(), "a controller thread is stuck");
            }
            // Left paused or not, a stop ends it.
            scan.stopScan();
            Stress.await(ends.first, 30, "the end of a paused scan");
            Stress.awaitTrue(() -> !scan.isRunning(), 5, "scan not running");
            assertEndedConsistently(scan, ends, "round " + round);
        }
        Stress.awaitNoThreads(SENDERS, 10);
    }

    @Test
    void aStopEndsACrawlWhoseEveryThreadIsStuckInARequest() {
        for (int round = 0; round < Stress.rounds(3); round++) {
            Site site = new Site(30, 0, true, 0);
            Ends ends = new Ends();
            AdaptiveSpiderScan scan = new AdaptiveSpiderScan(crawler(site, 2), START, ends::ended);
            scan.start();
            Stress.awaitTrue(
                    () -> site.inFlight.get() >= 2, 30, "every sender thread stuck in a request");
            long stopAt = System.nanoTime();
            scan.stopScan();
            Stress.await(ends.first, 30, "the end of a crawl stuck in requests");
            long tookMillis = (System.nanoTime() - stopAt) / 1_000_000;
            // The crawl checks for a stop between waits of 200 ms; a few of them at most.
            assertTrue(tookMillis < 10_000, "the stop took " + tookMillis + " ms");
            assertEquals(State.STOPPED, scan.getState());
            assertEndedConsistently(scan, ends, "round " + round);
            // The stuck requests were interrupted: their threads are gone.
            Stress.awaitTrue(() -> site.inFlight.get() == 0, 10, "the stuck requests ending");
            Stress.awaitNoThreads(SENDERS, 10);
        }
    }

    @Test
    void failingRequestsAreCleanedUp() {
        for (int round = 0; round < Stress.rounds(10); round++) {
            Site site = new Site(40, 0, false, 2 + round % 3);
            Ends ends = new Ends();
            AdaptiveSpiderScan scan = new AdaptiveSpiderScan(crawler(site, 4), START, ends::ended);
            scan.start();
            Stress.await(ends.first, 60, "the end of a crawl whose requests fail");
            Stress.awaitTrue(() -> !scan.isRunning(), 5, "scan not running");
            assertEndedConsistently(scan, ends, "round " + round);
            // A request that failed is a gap the evidence shows, not a crawl that died.
            assertEquals(State.FINISHED, scan.getState(), "round " + round);
            assertFalse(scan.getCrawler().getEvidence().getGaps().isEmpty(), "no gap recorded");
            assertEquals(0, site.inFlight.get());
        }
        Stress.awaitNoThreads(SENDERS, 10);
    }

    // ---------------------------------------------------------------- session and shutdown

    private static ScanRequest request() {
        return new ScanRequest(START, null, List.of(), true, 2, 400, 0, 42L, 3, null);
    }

    @Test
    void aSessionChangeWhileScansStartAndRunEndsThemAllAndTheNextSessionScans() throws Exception {
        List<AdaptiveSpiderScan> created = Collections.synchronizedList(new ArrayList<>());
        Set<AdaptiveSpiderScan> ended = ConcurrentHashMap.newKeySet();
        AtomicInteger endCalls = new AtomicInteger();
        boolean[] slow = {true};
        List<Site> sites = new CopyOnWriteArrayList<>();
        AdaptiveSpiderController controller =
                new AdaptiveSpiderController(
                        r -> {
                            Site site = slow[0] ? new Site(60, 3, false, 0) : Site.fast(8);
                            sites.add(site);
                            AdaptiveSpiderScan scan =
                                    new AdaptiveSpiderScan(
                                            crawler(site, 3),
                                            r.url(),
                                            s -> {
                                                endCalls.incrementAndGet();
                                                ended.add(s);
                                            });
                            created.add(scan);
                            return scan;
                        });
        for (int round = 0; round < Stress.rounds(3); round++) {
            CountDownLatch go = new CountDownLatch(1);
            List<Thread> starters = new ArrayList<>();
            for (int t = 0; t < 4; t++) {
                Thread s =
                        new Thread(
                                () -> {
                                    try {
                                        go.await();
                                    } catch (InterruptedException e) {
                                        return;
                                    }
                                    for (int i = 0; i < 4; i++) {
                                        controller.start("stress", request());
                                    }
                                },
                                "stress-starter-" + t);
                starters.add(s);
                s.start();
            }
            // What ExtensionAdaptiveSpider.sessionAboutToChange does, while scans start.
            Thread changer =
                    new Thread(
                            () -> {
                                try {
                                    go.await();
                                } catch (InterruptedException e) {
                                    return;
                                }
                                for (int i = 0; i < 6; i++) {
                                    controller.removeAllScans();
                                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(3));
                                }
                            },
                            "stress-session-change");
            changer.start();
            go.countDown();
            for (Thread s : starters) {
                s.join(30_000);
                assertFalse(s.isAlive(), "a scan start is stuck");
            }
            changer.join(30_000);
            assertFalse(changer.isAlive(), "the session change is stuck");
            // Some scans of the old session crawl while it changes.
            assertTrue(sites.stream().anyMatch(x -> x.requests.get() > 0), "nothing crawled");
            // The session is gone: whatever started is removed and stopped.
            controller.removeAllScans();
            assertTrue(controller.getAllScans().isEmpty(), "scans of the old session listed");
            Stress.awaitTrue(
                    () -> ended.size() == created.size(), 60, "every scan of the old session");
            for (AdaptiveSpiderScan scan : created) {
                assertFalse(scan.isRunning(), "a scan of the old session runs");
            }
        }
        assertEquals(created.size(), endCalls.get(), "a scan ended more than once");
        Stress.awaitNoThreads(SENDERS, 10);

        // The new session scans as usual.
        slow[0] = false;
        created.clear();
        ended.clear();
        List<Integer> ids = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            ids.add(controller.start("after", request()));
        }
        Stress.awaitTrue(() -> ended.size() == 3, 60, "the new session's scans ending");
        for (int id : ids) {
            AdaptiveSpiderScan scan = controller.getScan(id);
            assertEquals(State.FINISHED, scan.getState(), "scan " + id);
        }
        assertEquals(3, controller.getAllScans().size());
    }

    @Test
    void shuttingDownWhileScansRunEndsEveryScanAndThread() {
        for (int round = 0; round < Stress.rounds(3); round++) {
            Set<AdaptiveSpiderScan> ended = ConcurrentHashMap.newKeySet();
            List<Site> sites = new CopyOnWriteArrayList<>();
            AdaptiveSpiderController controller =
                    new AdaptiveSpiderController(
                            r -> {
                                Site site = new Site(200, 20, false, 0);
                                sites.add(site);
                                return new AdaptiveSpiderScan(
                                        crawler(site, 3), r.url(), ended::add);
                            });
            for (int i = 0; i < 6; i++) {
                controller.start("running", request());
            }
            // Each scan is crawling: it has sent requests and has some in flight.
            Stress.awaitTrue(
                    () -> sites.size() == 6 && sites.stream().allMatch(x -> x.requests.get() >= 4),
                    30,
                    "six scans crawling");
            assertEquals(6, controller.getActiveScans().size());
            // What ExtensionAdaptiveSpider.unload does when ZAP shuts down.
            long stopAt = System.nanoTime();
            controller.stopAllScans();
            Stress.awaitTrue(() -> ended.size() == 6, 30, "every scan ending at shutdown");
            long tookMillis = (System.nanoTime() - stopAt) / 1_000_000;
            assertTrue(tookMillis < 15_000, "shutting down took " + tookMillis + " ms");
            assertTrue(controller.getActiveScans().isEmpty(), "scans still active");
            for (AdaptiveSpiderScan scan : controller.getAllScans()) {
                assertEquals(State.STOPPED, scan.getState());
            }
            Stress.awaitNoThreads(SENDERS, 10);
            Stress.awaitNoThreads(SCANS, 10);
        }
    }
}
