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
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A page of very many elements is read like any other. The HTML parser looks for an element's end
 * with a method that calls itself once for each element of the same name inside it, so a {@code
 * <div>} around a long list whose entries hold a {@code <div>} each (a generated index of ten
 * thousand entries) needs a deeper stack than a thread has, and the page was lost with a {@code
 * StackOverflowError}: none of its links was crawled.
 */
class AdaptiveSpiderLargePageUnitTest {

    /** An index as a documentation generator writes it: a definition list of {@code entries}. */
    static String index(int entries) {
        StringBuilder html =
                new StringBuilder("<!DOCTYPE html><html><head><title>Index</title></head><body>")
                        .append("<form action=\"/search\" method=\"get\"><input name=\"q\"></form>")
                        .append("<div class=\"flex-content\"><dl class=\"index\">");
        for (int i = 0; i < entries; i++) {
            html.append("<dt><a href=\"/api/Member")
                    .append(i)
                    .append(".html\" class=\"member-name-link\">member")
                    .append(i)
                    .append("</a> - Method in class <a href=\"/api/Type")
                    .append(i % 97)
                    .append(".html\">Type</a></dt><dd><div class=\"block\">Does thing ")
                    .append(i)
                    .append(".</div></dd>");
        }
        return html.append("</dl></div><p><a href=\"/last\">Last</a></p></body></html>").toString();
    }

    /** Parses on a thread with the stack a crawl thread has, whatever the test's thread has. */
    private static HtmlPage parseOnAnOrdinaryThread(String html) throws Exception {
        AtomicReference<Throwable> failure = new AtomicReference<>();
        HtmlPage page = parseOnAnOrdinaryThread(html, failure);
        if (failure.get() != null) {
            throw new AssertionError("the page was not read: " + failure.get(), failure.get());
        }
        return page;
    }

    private static HtmlPage parseOnAnOrdinaryThread(String html, AtomicReference<Throwable> failure)
            throws Exception {
        return parseOnAThread(html, failure, 1L << 20);
    }

    private static HtmlPage parseOnAThread(
            String html, AtomicReference<Throwable> failure, long stackBytes) throws Exception {
        AtomicReference<HtmlPage> page = new AtomicReference<>();
        Thread thread =
                new Thread(
                        null,
                        () -> {
                            try {
                                page.set(HtmlPage.parse(html));
                            } catch (Throwable e) {
                                failure.set(e);
                            }
                        },
                        "crawl-thread",
                        stackBytes);
        thread.start();
        thread.join();
        return page.get();
    }

    /**
     * Pages whose elements are nested so that the parser would take the square of their depth: each
     * overflows a crawl thread's stack at once, and on a deep stack would take the parser from
     * minutes (twenty thousand levels, about 200 KB) to hours (the four megabytes a crawl reads of
     * a page). They are left as before, within seconds.
     */
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"nested <div>s", "<div>s and <span>s in turn", "nested lists"})
    void leavesAPageNestedSoDeeplyThatItWouldHoldAProcessor(String shape) throws Exception {
        // Given
        int levels = 20_000;
        String html =
                switch (shape) {
                    case "nested <div>s" -> "<div>".repeat(levels) + "x" + "</div>".repeat(levels);
                    case "<div>s and <span>s in turn" -> "<div><span>".repeat(levels / 2)
                            + "x"
                            + "</span></div>".repeat(levels / 2);
                    default -> "<ul><li>".repeat(levels) + "x" + "</li></ul>".repeat(levels);
                };
        AtomicReference<Throwable> failure = new AtomicReference<>();
        // When
        HtmlPage page =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(10),
                        () -> parseOnAnOrdinaryThread("<body>" + html + "</body>", failure));
        // Then
        assertThat(page, is(nullValue()));
        assertThat(failure.get(), is(instanceOf(StackOverflowError.class)));
        assertThat(failure.get().getMessage(), containsString("nested too deeply"));
    }

    @Test
    void readsAPageOfTenThousandListEntries() throws Exception {
        // Given
        String html = index(12_000);
        // When
        HtmlPage page =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(60), () -> parseOnAnOrdinaryThread(html));
        // Then: two links for each entry and the last one, and the form.
        assertThat(page.getLinks(), hasSize(24_001));
        assertThat(page.getLinks().get(0).href(), is(equalTo("/api/Member0.html")));
        assertThat(page.getLinks().get(24_000).href(), is(equalTo("/last")));
        assertThat(page.getForms(), hasSize(1));
        assertThat(page.getForms().get(0).form().getAction(), is(equalTo("/search")));
    }

    @Test
    void readsAPageThatOverflowsTheCallersStackOnAnotherThread() throws Exception {
        // Given: compiled, the parser's calls are small enough for a megabyte to hold the index;
        // a quarter of one never does.
        String html = index(12_000);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        // When
        HtmlPage page =
                assertTimeoutPreemptively(
                        Duration.ofSeconds(60), () -> parseOnAThread(html, failure, 256L << 10));
        // Then
        assertThat(failure.get(), is(nullValue()));
        assertThat(page.getLinks(), hasSize(24_001));
        assertThat(page.getForms(), hasSize(1));
        assertThat(DeepPages.freePlaces(), is(equalTo(DeepPages.MAX_RUNNING)));
    }

    @Test
    void readsASmallPageTheSameOnEitherStack() throws Exception {
        // Given
        String html = index(40);
        // When
        HtmlPage here = HtmlPage.parse(html);
        HtmlPage there = parseOnAnOrdinaryThread(html);
        // Then
        assertThat(here.getLinks(), is(equalTo(there.getLinks())));
        assertThat(here.getLinks(), hasSize(81));
        assertThat(here.getText(), is(equalTo(there.getText())));
    }
}
