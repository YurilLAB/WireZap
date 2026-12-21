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
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import net.htmlparser.jericho.Source;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Unit test for {@link DeepPages}. */
class DeepPagesUnitTest {

    private final CountDownLatch go = new CountDownLatch(1);
    private final List<Thread> started = new CopyOnWriteArrayList<>();
    private final List<DeepPages.Read> reads = new CopyOnWriteArrayList<>();
    private final AtomicInteger running = new AtomicInteger();
    private final AtomicInteger mostRunning = new AtomicInteger();

    @AfterEach
    void endEveryRead() throws InterruptedException {
        go.countDown();
        for (Thread thread : started) {
            thread.join(TimeUnit.SECONDS.toMillis(30));
        }
        assertThat(DeepPages.freePlaces(), is(equalTo(DeepPages.MAX_RUNNING)));
    }

    private static DeepPages.Estimate estimate(String html) {
        Source source = HtmlPage.source(html);
        source.fullSequentialParse();
        return DeepPages.Estimate.of(source);
    }

    /**
     * Threads that wait, whatever interrupts them, until the test lets them read: a read that takes
     * as long as the test wants.
     */
    private DeepPages.Threads held() {
        return (read, name, stackBytes) -> {
            reads.add((DeepPages.Read) read);
            Thread thread =
                    new Thread(
                            null,
                            () -> {
                                mostRunning.accumulateAndGet(running.incrementAndGet(), Math::max);
                                boolean interrupted = false;
                                while (true) {
                                    try {
                                        go.await();
                                        break;
                                    } catch (InterruptedException e) {
                                        interrupted = true;
                                    }
                                }
                                if (interrupted) {
                                    Thread.currentThread().interrupt();
                                }
                                try {
                                    read.run();
                                } finally {
                                    running.decrementAndGet();
                                }
                            },
                            name,
                            stackBytes);
            thread.setDaemon(true);
            started.add(thread);
            return thread;
        };
    }

    /** Reads on a thread of its own, as a crawl thread would, and keeps what it ends with. */
    private Thread caller(
            String html,
            DeepPages.Threads threads,
            Duration mostTime,
            AtomicReference<Object> outcome,
            AtomicReference<Boolean> interruptedAfter) {
        Thread thread =
                new Thread(
                        () -> {
                            try {
                                outcome.set(
                                        DeepPages.read(
                                                html,
                                                new StackOverflowError("first"),
                                                threads,
                                                mostTime));
                            } catch (Throwable e) {
                                outcome.set(e);
                            }
                            interruptedAfter.set(Thread.currentThread().isInterrupted());
                        },
                        "crawl-thread");
        thread.start();
        return thread;
    }

    private static void waitFor(java.util.function.BooleanSupplier condition)
            throws InterruptedException {
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > until) {
                throw new AssertionError("condition not met in 10 seconds");
            }
            Thread.sleep(5);
        }
    }

    @Test
    void countsTheStepsOfNestedElements() {
        // Given / When
        DeepPages.Estimate estimate = estimate("<div><div><span></span></div></div>");
        // Then: the tags are inside 0, 1, 2, 3, 2 and 1 elements; the inner <div> is inside one
        // of its name; the outer <div> has one of its name inside it; three elements at most.
        assertThat(estimate, is(equalTo(new DeepPages.Estimate(9, 1, 1, 3))));
        assertThat(estimate.cost(), is(equalTo(9 + DeepPages.SAME_NAME_WEIGHT)));
        assertThat(
                estimate.stackBytes(),
                is(equalTo(DeepPages.BASE_STACK_BYTES + 3 * DeepPages.BYTES_PER_LEVEL)));
    }

    @Test
    void doesNotCountElementsWithoutAnEndTagAsOpen() {
        // Given / When: <br> and <img> have no end tag, and a <li> ends at the next one.
        DeepPages.Estimate estimate = estimate("<ul><li>a<li>b<br><img src=x></ul>");
        // Then
        assertThat(estimate, is(equalTo(new DeepPages.Estimate(9, 0, 0, 2))));
    }

    @Test
    void countsAnElementThatIsNeverEndedAsOpenToTheEnd() {
        // Given / When: the parser walks to the end of the page looking for each one's end tag.
        DeepPages.Estimate estimate = estimate("<a href=1><a href=2><a href=3><a href=4>");
        // Then
        assertThat(estimate, is(equalTo(new DeepPages.Estimate(6, 6, 3, 4))));
    }

    @Test
    void leavesAPageThatCostsTooMuch() {
        // Given: 2,000 nested <div>s, 22 KB: four million steps, sixteen for each of the two
        // million times one is inside another.
        String html = "<div>".repeat(2_000) + "x" + "</div>".repeat(2_000);
        assertThat(estimate(html).cost(), is(greaterThanOrEqualTo(DeepPages.WORK_BUDGET / 2)));
        String deeper = "<div>".repeat(3_000) + "x" + "</div>".repeat(3_000);
        // When
        StackOverflowError error =
                assertThrows(
                        StackOverflowError.class,
                        () ->
                                DeepPages.read(
                                        deeper, new StackOverflowError("first"), held(), null));
        // Then: no thread was started.
        assertThat(error.getMessage(), containsString("nested too deeply"));
        assertThat(error.getCause().getMessage(), is(equalTo("first")));
        assertThat(started, hasSize(0));
    }

    @Test
    void leavesAPageTooDeepForACrawlThreadAndTooCostlyBeforeTheParserWalksIt() {
        // Given: 10,000 <div>s and <span>s in turn, too deep for a crawl thread's stack even in
        // compiled code. Once the parser was compiled, its walk down to the overflow took over ten
        // seconds, and then the page was left for its cost.
        String html = "<div><span>".repeat(10_000) + "x" + "</span></div>".repeat(10_000);
        // When
        StackOverflowError error =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(5),
                        () -> assertThrows(StackOverflowError.class, () -> HtmlPage.parse(html)));
        // Then: left for its cost before any walk, so no overflow lies behind it.
        assertThat(error.getMessage(), containsString("nested too deeply"));
        assertThat(error.getCause(), is(nullValue()));
        assertThat(DeepPages.freePlaces(), is(equalTo(DeepPages.MAX_RUNNING)));
    }

    @Test
    void doesNotCountOrLeaveAPageThatMayFitACrawlThreadsStack() {
        // Given: 3,000 nested <div>s, too few tags to be too deep for a crawl thread's stack, and
        // 12,000 list entries, many tags but shallow.
        Source fewTags = parsed("<div>".repeat(3_000) + "x" + "</div>".repeat(3_000));
        StringBuilder index = new StringBuilder("<ul>");
        for (int i = 0; i < 12_000; i++) {
            index.append("<li><a href=\"/").append(i).append("\">").append(i).append("</a></li>");
        }
        Source shallow = parsed(index.append("</ul>").toString());
        // When / Then: both are read on the caller's stack, as before.
        assertThat(DeepPages.reasonToLeaveUnread(fewTags), is(nullValue()));
        assertThat(DeepPages.reasonToLeaveUnread(shallow), is(nullValue()));
    }

    private static Source parsed(String html) {
        Source source = HtmlPage.source(html);
        source.fullSequentialParse();
        return source;
    }

    @Test
    void leavesAPageThatNeedsMoreThanTheMostStack() {
        // Given: one wrapper around more <div>s than the most stack has room for calls for.
        long most =
                (DeepPages.MAX_STACK_BYTES - DeepPages.BASE_STACK_BYTES)
                        / DeepPages.BYTES_PER_LEVEL;
        DeepPages.Estimate estimate = new DeepPages.Estimate(0, 0, most + 4_096, 1);
        DeepPages.Estimate within = new DeepPages.Estimate(0, 0, most, 1);
        // When / Then
        assertThat(
                estimate.reasonToLeave(),
                is(equalTo("it would need a stack of 258 MiB, over the 256 MiB a page may have")));
        assertThat(within.reasonToLeave(), is(nullValue()));
        assertThat(within.stackBytes(), is(equalTo(DeepPages.MAX_STACK_BYTES)));
    }

    @Test
    void readsAPageOnAThreadWithAStackSizedForIt() {
        // Given
        String html = AdaptiveSpiderLargePageUnitTest.index(12_000);
        AtomicLong stack = new AtomicLong();
        AtomicReference<String> name = new AtomicReference<>();
        AtomicReference<Boolean> daemon = new AtomicReference<>();
        AtomicReference<DeepPages.Read> theRead = new AtomicReference<>();
        DeepPages.Threads recording =
                (read, threadName, stackBytes) -> {
                    theRead.set((DeepPages.Read) read);
                    stack.set(stackBytes);
                    name.set(threadName);
                    Thread thread = new Thread(null, read, threadName, stackBytes);
                    thread.setDaemon(true);
                    daemon.set(thread.isDaemon());
                    started.add(thread);
                    return thread;
                };
        // When
        HtmlPage page =
                DeepPages.read(html, new StackOverflowError(), recording, DeepPages.MOST_TIME);
        // Then: under a thirtieth of the 512 MiB the fallback asked for before, and the cost far
        // under the budget.
        assertThat(page.getLinks(), hasSize(24_001));
        assertThat(stack.get(), is(greaterThanOrEqualTo(DeepPages.BASE_STACK_BYTES)));
        assertThat(stack.get(), is(lessThanOrEqualTo(16L << 20)));
        assertThat(estimate(html).cost(), is(lessThan(DeepPages.WORK_BUDGET / 50)));
        assertThat(name.get(), is(equalTo(DeepPages.THREAD_NAME)));
        assertThat(daemon.get(), is(true));
        assertThat(theRead.get().ended(), is(true));
        assertThat(theRead.get().page(), is(sameInstance(page)));
        assertThat(theRead.get().failure(), is(nullValue()));
    }

    @Test
    void returnsAtOnceWhenTheCallerIsInterruptedAndTheReadStopsAtItsNextCheck() throws Exception {
        // Given: a read held before it starts.
        String html = AdaptiveSpiderLargePageUnitTest.index(2_000);
        AtomicReference<Object> outcome = new AtomicReference<>();
        AtomicReference<Boolean> interrupted = new AtomicReference<>();
        Thread caller = caller(html, held(), DeepPages.MOST_TIME, outcome, interrupted);
        waitFor(() -> running.get() == 1);
        // When
        caller.interrupt();
        caller.join(TimeUnit.SECONDS.toMillis(2));
        // Then: the caller left with its interrupt kept, while the read still holds its place.
        assertThat(caller.isAlive(), is(false));
        assertThat(outcome.get(), is(instanceOf(StackOverflowError.class)));
        assertThat(
                ((Throwable) outcome.get()).getMessage(),
                containsString("crawl was stopped while the page was being read"));
        assertThat(interrupted.get(), is(true));
        assertThat(DeepPages.freePlaces(), is(equalTo(DeepPages.MAX_RUNNING - 1)));
        assertThat(reads.get(0).ended(), is(false));
        // When the read goes on
        go.countDown();
        started.get(0).join(TimeUnit.SECONDS.toMillis(10));
        // Then it stopped at its first check, without reading the page, and freed its place.
        DeepPages.Read read = reads.get(0);
        assertThat(read.ended(), is(true));
        assertThat(read.page(), is(nullValue()));
        assertThat(read.failure(), is(instanceOf(CancellationException.class)));
        assertThat(DeepPages.freePlaces(), is(equalTo(DeepPages.MAX_RUNNING)));
    }

    @Test
    void neverHasMoreThreadsThanPlacesHowEverManyCallersAreStopped() throws Exception {
        // Given: ten crawl threads that each overflowed on a page at once.
        String html = AdaptiveSpiderLargePageUnitTest.index(500);
        List<Thread> callers = new ArrayList<>();
        List<AtomicReference<Object>> outcomes = new ArrayList<>();
        List<AtomicReference<Boolean>> interrupted = new ArrayList<>();
        DeepPages.Threads threads = held();
        for (int i = 0; i < 10; i++) {
            AtomicReference<Object> outcome = new AtomicReference<>();
            AtomicReference<Boolean> flag = new AtomicReference<>();
            outcomes.add(outcome);
            interrupted.add(flag);
            callers.add(caller(html, threads, DeepPages.MOST_TIME, outcome, flag));
        }
        waitFor(() -> running.get() == DeepPages.MAX_RUNNING);
        // When: every crawl is stopped, again and again.
        for (int round = 0; round < 3; round++) {
            for (Thread caller : callers) {
                caller.interrupt();
            }
        }
        for (Thread caller : callers) {
            caller.join(TimeUnit.SECONDS.toMillis(2));
            assertThat(caller.isAlive(), is(false));
        }
        // Then: each caller left at once, those that waited for a place without a thread.
        for (int i = 0; i < callers.size(); i++) {
            assertThat(outcomes.get(i).get(), is(instanceOf(StackOverflowError.class)));
            assertThat(interrupted.get(i).get(), is(true));
        }
        assertThat(started, hasSize(DeepPages.MAX_RUNNING));
        assertThat(mostRunning.get(), is(equalTo(DeepPages.MAX_RUNNING)));
        // When the reads go on, they end and free their places (checked after each test).
        go.countDown();
        for (Thread thread : started) {
            thread.join(TimeUnit.SECONDS.toMillis(10));
            assertThat(thread.isAlive(), is(false));
        }
        for (DeepPages.Read read : reads) {
            assertThat(read.failure(), is(instanceOf(CancellationException.class)));
        }
    }

    @Test
    void givesUpAPageNotReadInTime() throws Exception {
        // Given
        String html = AdaptiveSpiderLargePageUnitTest.index(200);
        // When
        StackOverflowError error =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(10),
                        () ->
                                assertThrows(
                                        StackOverflowError.class,
                                        () ->
                                                DeepPages.read(
                                                        html,
                                                        new StackOverflowError(),
                                                        held(),
                                                        Duration.ofMillis(200))));
        // Then: the read was told to stop, and stops at its first check once it goes on.
        assertThat(error.getMessage(), containsString("not read within 200 ms"));
        go.countDown();
        started.get(0).join(TimeUnit.SECONDS.toMillis(10));
        assertThat(reads.get(0).failure(), is(instanceOf(CancellationException.class)));
    }

    @Test
    void leavesThePageWhenNoThreadCanBeStarted() {
        // Given: no room for another thread's stack.
        DeepPages.Threads none =
                (read, name, stackBytes) -> {
                    throw new OutOfMemoryError("unable to create native thread");
                };
        // When
        StackOverflowError error =
                assertThrows(
                        StackOverflowError.class,
                        () ->
                                DeepPages.read(
                                        AdaptiveSpiderLargePageUnitTest.index(100),
                                        new StackOverflowError(),
                                        none,
                                        DeepPages.MOST_TIME));
        // Then: the place is free again (checked after each test).
        assertThat(error.getMessage(), containsString("no thread with a stack of 8 MiB"));
        assertThat(error.getMessage(), containsString("unable to create native thread"));
    }

    @Test
    void leavesAPageThatOverflowsTheStackGivenForItToo() {
        // Given: a thread given far less stack than asked for.
        DeepPages.Threads small =
                (read, name, stackBytes) -> {
                    Thread thread = new Thread(null, read, name, 128L << 10);
                    started.add(thread);
                    return thread;
                };
        // When
        StackOverflowError error =
                assertThrows(
                        StackOverflowError.class,
                        () ->
                                DeepPages.read(
                                        AdaptiveSpiderLargePageUnitTest.index(12_000),
                                        new StackOverflowError(),
                                        small,
                                        DeepPages.MOST_TIME));
        // Then
        assertThat(error.getMessage(), containsString("overflowed a stack sized for it"));
        assertThat(error.getCause(), is(notNullValue()));
    }
}
