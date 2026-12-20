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

/**
 * How the browser source runs pages: which browser, and how much of each page it explores.
 *
 * @param executable the Chrome, Chromium or Edge program.
 * @param maxPages the most pages run in the browser per identity.
 * @param pagesPerTemplate the most pages of one template run in the browser per identity.
 * @param eventsPerPage the most controls clicked or changed per page (and per route).
 * @param routesPerPage the most client-side routes opened per page.
 * @param pageMillis the time one page may take, routes and events included.
 */
public record BrowserOptions(
        String executable,
        int maxPages,
        int pagesPerTemplate,
        int eventsPerPage,
        int routesPerPage,
        long pageMillis,
        boolean allowNoSandbox) {

    public static final int DEFAULT_MAX_PAGES = 200;
    public static final int DEFAULT_PAGES_PER_TEMPLATE = 2;
    public static final int DEFAULT_EVENTS_PER_PAGE = 20;
    public static final int DEFAULT_ROUTES_PER_PAGE = 30;
    public static final long DEFAULT_PAGE_MILLIS = 20_000;

    public BrowserOptions {
        if (executable == null || executable.isBlank()) {
            throw new IllegalArgumentException("no browser program");
        }
        maxPages = (int) CrawlConfig.clamp(maxPages, 1, 100_000);
        pagesPerTemplate = (int) CrawlConfig.clamp(pagesPerTemplate, 1, 1_000);
        eventsPerPage = (int) CrawlConfig.clamp(eventsPerPage, 0, 1_000);
        routesPerPage = (int) CrawlConfig.clamp(routesPerPage, 0, 1_000);
        pageMillis = CrawlConfig.clamp(pageMillis, 1_000, 600_000);
    }

    /** The settings with the browser kept in its sandbox (it does not start without it). */
    public BrowserOptions(
            String executable,
            int maxPages,
            int pagesPerTemplate,
            int eventsPerPage,
            int routesPerPage,
            long pageMillis) {
        this(
                executable,
                maxPages,
                pagesPerTemplate,
                eventsPerPage,
                routesPerPage,
                pageMillis,
                false);
    }

    /**
     * These settings, letting the browser start without its sandbox where the sandbox cannot run
     * (as root on Linux, some containers). Without it the browser source stops there instead: the
     * pages' scripts would run with nothing between them and this machine but the browser's own
     * process.
     */
    public BrowserOptions withNoSandboxAllowed() {
        return new BrowserOptions(
                executable,
                maxPages,
                pagesPerTemplate,
                eventsPerPage,
                routesPerPage,
                pageMillis,
                true);
    }

    /**
     * Finds Chrome, Chromium or Edge: the configured program if given (it must exist), else the
     * usual places and the PATH.
     *
     * @return the program, or {@code null} if none is found.
     */
    public static String findBrowser(String configured) {
        return CdpBrowser.find(configured);
    }

    /** The default settings with the given program. */
    public static BrowserOptions of(String executable) {
        return new BrowserOptions(
                executable,
                DEFAULT_MAX_PAGES,
                DEFAULT_PAGES_PER_TEMPLATE,
                DEFAULT_EVENTS_PER_PAGE,
                DEFAULT_ROUTES_PER_PAGE,
                DEFAULT_PAGE_MILLIS);
    }
}
