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
package org.zaproxy.zap.extension.adaptivespider.crawl;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * A page of very many elements is read like any other. The HTML parser looks for an element's end
 * with a method that calls itself once for each element of the same name inside it, so a {@code
 * <div>} around a long list whose entries hold a {@code <div>} each (a generated index of ten
 * thousand entries) needs a deeper stack than a thread has, and the page was lost with a {@code
 * StackOverflowError}: none of its links was crawled.
 */
class AdaptiveSpiderLargePageUnitTest {

    /** An index as a documentation generator writes it: a definition list of {@code entries}. */
    private static String index(int entries) {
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
        AtomicReference<HtmlPage> page = new AtomicReference<>();
        AtomicReference<Throwable> failure = new AtomicReference<>();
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
                        1L << 20);
        thread.start();
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError("the page was not read: " + failure.get(), failure.get());
        }
        return page.get();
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
