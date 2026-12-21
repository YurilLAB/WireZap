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

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import net.htmlparser.jericho.EndTag;
import net.htmlparser.jericho.EndTagType;
import net.htmlparser.jericho.HTMLElements;
import net.htmlparser.jericho.Source;
import net.htmlparser.jericho.StartTag;
import net.htmlparser.jericho.StartTagType;
import net.htmlparser.jericho.Tag;

/**
 * Reads again, on a thread with a deeper stack, a page that did not fit the stack of the thread
 * that asked for it, when what the page would cost is known and bounded.
 *
 * <p>The HTML parser finds an element's end by walking the tags after its start: the walk costs one
 * step for each tag inside the element, and the method calls itself once for each element of the
 * same name inside it. A crawl thread's stack holds a few thousand of those calls; a {@code <div>}
 * around a generated index of ten thousand entries with a {@code <div>} each needs more. But the
 * walks also make a page of deeply nested elements cost the square of its depth: ten thousand
 * nested {@code <div>}s, 110 KB, take the parser 24 seconds, and the page a crawl may read at most,
 * four megabytes, would take hours. On a crawl thread's stack such a page overflows at once, so it
 * cost nothing; on a deep stack it would hold a processor.
 *
 * <p>So a page is read again only after its tags, which the parser reads in one pass without
 * calling itself, have been counted ({@link Estimate}): how many steps the walks would take, and
 * how deep the calls would go. A page over {@link #WORK_BUDGET} steps is left, as every such page
 * was before. A page within it is read on a thread whose stack is sized for it, at most {@link
 * #MAX_STACK_BYTES}, and the thread ends with the read, which gives its memory back.
 *
 * <p>At most {@link #MAX_RUNNING} pages are read this way at once. A thread holds its place until
 * it ends, whatever the caller does: a caller that is interrupted or gives up returns at once and
 * stops the thread at its next check (before each element), but the place is free only when the
 * thread has ended. So no number of stopped crawls leaves more than {@link #MAX_RUNNING} threads
 * reading pages.
 */
final class DeepPages {

    /**
     * The most steps the parser's walks may take for a page read on a deep stack, an element's walk
     * counted as {@link #SAME_NAME_WEIGHT} steps for each element of its name it passes into: about
     * a second of a processor. The index of ten thousand entries above costs under a million.
     */
    static final long WORK_BUDGET = 50_000_000L;

    /**
     * What one element of the same name inside an element costs the parser's walk, against one step
     * over another tag: it calls itself again, and its calls are not remembered.
     */
    static final long SAME_NAME_WEIGHT = 16;

    /**
     * The stack one level of the parser's calls may take. With HotSpot's interpreter a level takes
     * up to about 360 bytes (an element of the same name nested in another takes two calls), with
     * compiled code about 100.
     */
    static final long BYTES_PER_LEVEL = 512;

    /** The stack a thread has besides the parser's calls: more than a crawl thread's own. */
    static final long BASE_STACK_BYTES = 8L << 20;

    /** The most stack a page may be read with. */
    static final long MAX_STACK_BYTES = 256L << 20;

    /** The most pages read on a deep stack at once. */
    static final int MAX_RUNNING = 2;

    /** How long a page waits for one of the {@link #MAX_RUNNING} places before it is left. */
    static final Duration WAIT_FOR_A_PLACE = Duration.ofSeconds(30);

    /** How long a page may take on a deep stack before the caller gives it up. */
    static final Duration MOST_TIME = Duration.ofSeconds(60);

    static final String THREAD_NAME = "ZAP-AdaptiveSpider-deep-page";

    /** The stack a crawl thread has: Java's default for a new thread on x64 Linux and Windows. */
    static final long CRAWL_STACK_BYTES = 1L << 20;

    /** The least stack one level of the parser's calls takes: compiled code, about 100 bytes. */
    static final long LEAST_BYTES_PER_LEVEL = 100;

    private static final Semaphore PLACES = new Semaphore(MAX_RUNNING);

    /** Makes the thread a page is read on. */
    @FunctionalInterface
    interface Threads {
        Thread create(Runnable read, String name, long stackBytes);
    }

    private static final Threads PLATFORM =
            (read, name, stackBytes) -> {
                Thread thread = new Thread(null, read, name, stackBytes);
                thread.setDaemon(true);
                return thread;
            };

    private DeepPages() {}

    /**
     * What the parser would cost for a page, counted from its tags.
     *
     * @param steps the steps over tags the walks for every element's end would take: for each tag,
     *     the elements it is inside of.
     * @param sameNameSteps for each element, the elements of its name it is inside of.
     * @param chain the most elements of one name inside one element: how deep the calls to find
     *     that element's end go.
     * @param depth the most elements one tag is inside of: how deep the calls that walk the
     *     elements' tree go.
     */
    record Estimate(long steps, long sameNameSteps, long chain, long depth) {

        /**
         * Counts a page's tags as the parser matches them: an element is inside another while the
         * other is open; an element whose end tag the parser does not look for ({@code <br>}) is
         * never open; one whose end tag may be left out ({@code <li>}) ends at the next of its
         * name. An element that is never ended stays open to the end of the page, as the parser
         * walks to the end looking for its end tag.
         */
        static Estimate of(Source source) {
            Set<String> neverEnded = HTMLElements.getEndTagForbiddenElementNames();
            Set<String> mayBeLeftOpen = HTMLElements.getEndTagOptionalElementNames();
            // For each name: how many are open, how many have started, and how many had started
            // when the outermost of those open started.
            Map<String, long[]> names = new HashMap<>();
            long open = 0;
            long steps = 0;
            long sameNameSteps = 0;
            long chain = 0;
            long depth = 0;
            for (Tag tag : source.getAllTags()) {
                steps += open;
                if (tag instanceof StartTag start
                        && start.getStartTagType() == StartTagType.NORMAL) {
                    String name = start.getName();
                    if (neverEnded.contains(name)) {
                        continue;
                    }
                    long[] counts = names.computeIfAbsent(name, k -> new long[3]);
                    if (counts[0] > 0 && mayBeLeftOpen.contains(name)) {
                        counts[0]--;
                        open--;
                    }
                    sameNameSteps += counts[0];
                    if (counts[0] == 0) {
                        counts[2] = counts[1];
                    }
                    counts[1]++;
                    counts[0]++;
                    open++;
                    chain = Math.max(chain, counts[1] - counts[2] - 1);
                    depth = Math.max(depth, open);
                } else if (tag instanceof EndTag end && end.getEndTagType() == EndTagType.NORMAL) {
                    long[] counts = names.get(end.getName());
                    if (counts != null && counts[0] > 0) {
                        counts[0]--;
                        open--;
                    }
                }
            }
            return new Estimate(steps, sameNameSteps, chain, depth);
        }

        /** The parser's cost, in steps over tags. */
        long cost() {
            return steps + SAME_NAME_WEIGHT * sameNameSteps;
        }

        /** The stack the page needs, at least {@link #BASE_STACK_BYTES}. */
        long stackBytes() {
            return BASE_STACK_BYTES + BYTES_PER_LEVEL * Math.max(chain, depth);
        }

        /** Why the page is not read on a deep stack, or null if it is. */
        String reasonToLeave() {
            if (cost() > WORK_BUDGET) {
                return "its elements are nested too deeply to read: the parser would take "
                        + cost()
                        + " steps, over the "
                        + WORK_BUDGET
                        + " a page may take";
            }
            if (stackBytes() > MAX_STACK_BYTES) {
                return "it would need a stack of "
                        + (stackBytes() >> 20)
                        + " MiB, over the "
                        + (MAX_STACK_BYTES >> 20)
                        + " MiB a page may have";
            }
            return null;
        }
    }

    /** Reads on a thread of the platform's, waiting for it at most {@link #MOST_TIME}. */
    static HtmlPage read(String html, StackOverflowError first) {
        return read(html, first, PLATFORM, MOST_TIME);
    }

    /**
     * Why a page is left before it is read on the caller's stack, or null to read it there.
     *
     * <p>A page that overflows a crawl thread's stack does so only after the parser has walked as
     * deep as the stack holds. In compiled code that is ten thousand levels, and for a page whose
     * walks cost the square of its depth the walk down to them holds a processor for seconds before
     * the overflow, after which the page is left for its cost anyway. So a page too deep for a
     * crawl thread's stack even in compiled code is counted first, in one pass over its tags, and
     * left at once for the same reasons {@link #read(String, StackOverflowError)} leaves it. A page
     * with fewer tags than that depth cannot be that deep, and is not counted.
     *
     * @param source the page's source, after {@link Source#fullSequentialParse()}.
     */
    static String reasonToLeaveUnread(Source source) {
        if (source.getAllTags().size() * LEAST_BYTES_PER_LEVEL <= CRAWL_STACK_BYTES) {
            return null;
        }
        Estimate estimate = Estimate.of(source);
        if (Math.max(estimate.chain(), estimate.depth()) * LEAST_BYTES_PER_LEVEL
                <= CRAWL_STACK_BYTES) {
            return null;
        }
        return estimate.reasonToLeave();
    }

    /** The error for a page left before it was read, with the reason as its message. */
    static StackOverflowError leftUnread(String reason) {
        return left(null, reason);
    }

    /**
     * Reads the page on a thread with the stack it needs.
     *
     * @param first the overflow on the caller's stack, the cause of the error thrown when the page
     *     is left.
     * @throws StackOverflowError if the page is left, with the reason as its message: it costs too
     *     much, no place or thread is to be had, the caller was interrupted or gave up, or the page
     *     overflowed the deep stack as well.
     */
    static HtmlPage read(
            String html, StackOverflowError first, Threads threads, Duration mostTime) {
        Source source = HtmlPage.source(html);
        Estimate estimate;
        try {
            // One pass over the text, without the parser calling itself: the caller's stack is
            // enough for it.
            source.fullSequentialParse();
            estimate = Estimate.of(source);
        } catch (StackOverflowError e) {
            throw left(first, "its tags could not be read");
        }
        String reason = estimate.reasonToLeave();
        if (reason != null) {
            throw left(first, reason);
        }
        try {
            if (!PLACES.tryAcquire(WAIT_FOR_A_PLACE.toMillis(), TimeUnit.MILLISECONDS)) {
                throw left(
                        first,
                        MAX_RUNNING
                                + " other pages were being read on a deep stack for "
                                + WAIT_FOR_A_PLACE.toSeconds()
                                + " seconds");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw left(first, "the crawl was stopped while the page waited to be read");
        }
        Read read = new Read(source);
        Thread thread;
        try {
            thread = threads.create(read, THREAD_NAME, estimate.stackBytes());
            thread.start();
        } catch (OutOfMemoryError | RuntimeException e) {
            // No thread to be had (no room for its stack, or too many threads): the page is left
            // as it was before, and the place is free again.
            PLACES.release();
            throw left(
                    first,
                    "no thread with a stack of "
                            + (estimate.stackBytes() >> 20)
                            + " MiB could be started: "
                            + e);
        }
        // From here on the thread owns the place, and frees it when it ends.
        try {
            thread.join(mostTime.toMillis());
        } catch (InterruptedException e) {
            thread.interrupt();
            Thread.currentThread().interrupt();
            throw left(first, "the crawl was stopped while the page was being read");
        }
        if (thread.isAlive()) {
            thread.interrupt();
            throw left(first, "it was not read within " + mostTime.toMillis() + " ms");
        }
        return read.result(first);
    }

    /** The places free for a page to be read on a deep stack. */
    static int freePlaces() {
        return PLACES.availablePermits();
    }

    private static StackOverflowError left(StackOverflowError first, String reason) {
        StackOverflowError error =
                new StackOverflowError("page too deep for the HTML parser, left: " + reason);
        if (first != null) {
            error.initCause(first);
        }
        return error;
    }

    /** The read of one page on its thread, which frees its place when it ends. */
    static final class Read implements Runnable {

        private final Source source;
        private volatile HtmlPage page;
        private volatile Throwable failure;
        private volatile boolean ended;

        Read(Source source) {
            this.source = source;
        }

        @Override
        public void run() {
            try {
                page = HtmlPage.read(source, Thread.currentThread()::isInterrupted);
            } catch (Throwable e) {
                failure = e;
            } finally {
                ended = true;
                PLACES.release();
            }
        }

        /** Whether the read ended, read or not. */
        boolean ended() {
            return ended;
        }

        /** The page, or null if the read was stopped or failed. */
        HtmlPage page() {
            return page;
        }

        /** What ended the read, or null if the page was read. */
        Throwable failure() {
            return failure;
        }

        HtmlPage result(StackOverflowError first) {
            if (failure instanceof StackOverflowError) {
                throw left(first, "it overflowed a stack sized for it as well");
            }
            if (failure instanceof RuntimeException e) {
                throw e;
            }
            if (failure instanceof Error e) {
                throw e;
            }
            return page;
        }
    }
}
