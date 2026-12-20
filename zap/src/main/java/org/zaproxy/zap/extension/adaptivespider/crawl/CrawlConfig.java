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

import java.util.List;

/** The limits and switches of one Adaptive Spider crawl. Immutable. */
public final class CrawlConfig {

    public static final long DEFAULT_MAX_DURATION_MILLIS = 10 * 60_000L;
    public static final int DEFAULT_MAX_REQUESTS = 5000;
    public static final int DEFAULT_MAX_DEPTH = 10;
    public static final int DEFAULT_MAX_STATES = 2000;
    public static final int DEFAULT_TEMPLATE_CAP = 10;
    public static final int DEFAULT_NO_NEW_SHAPE_STOP = 3;
    public static final int DEFAULT_THREADS_PER_HOST = 2;
    public static final int DEFAULT_RETRY_AFTER_CAP_SECONDS = 60;
    public static final int DEFAULT_MAX_CONSECUTIVE_TIMEOUTS = 5;
    public static final int DEFAULT_SIMHASH_THRESHOLD = 3;
    public static final int DEFAULT_MAX_REDIRECT_HOPS = 10;
    public static final int DEFAULT_MAX_PARSE_BYTES = 4 * 1024 * 1024;

    private final long maxDurationMillis;
    private final int maxRequests;
    private final int maxDepth;
    private final int maxStates;
    private final int templateCap;
    private final int noNewShapeStop;
    private final int threadsPerHost;
    private final int retryAfterCapSeconds;
    private final int maxConsecutiveTimeouts;
    private final int simhashThreshold;
    private final int maxRedirectHops;
    private final int maxParseBytes;
    private final boolean probeWellKnown;
    private final boolean graphqlIntrospection;
    private final boolean analyseScripts;
    private final JsCalls jsCalls;
    private final ActionPolicy actionPolicy;
    private final BrowserOptions browser;
    private final List<String> sessionSeeds;
    private final int sessionSeedsLeftOut;

    /** The most session URLs a crawl takes as seeds (the rest are a gap). */
    public static final int MAX_SESSION_SEEDS = 5000;

    /** The most threads per host any caller (API, options, dialog) gets. */
    public static final int MAX_THREADS_PER_HOST = 8;

    public static final int MAX_DEPTH = 100;
    public static final int MAX_REQUESTS = 1_000_000;
    public static final int MAX_DURATION_MINUTES = 7 * 24 * 60;

    // Every value is clamped to a sane range, whatever the caller passed.
    private CrawlConfig(Builder b) {
        this.maxDurationMillis = clamp(b.maxDurationMillis, 1, MAX_DURATION_MINUTES * 60_000L);
        this.maxRequests = (int) clamp(b.maxRequests, 1, MAX_REQUESTS);
        this.maxDepth = (int) clamp(b.maxDepth, 0, MAX_DEPTH);
        this.maxStates = (int) clamp(b.maxStates, 1, MAX_REQUESTS);
        this.templateCap = (int) clamp(b.templateCap, 1, 10_000);
        this.noNewShapeStop = (int) clamp(b.noNewShapeStop, 1, 10_000);
        this.threadsPerHost = (int) clamp(b.threadsPerHost, 1, MAX_THREADS_PER_HOST);
        this.retryAfterCapSeconds = (int) clamp(b.retryAfterCapSeconds, 0, 3600);
        this.maxConsecutiveTimeouts = (int) clamp(b.maxConsecutiveTimeouts, 1, 100);
        this.simhashThreshold = (int) clamp(b.simhashThreshold, 0, 32);
        this.maxRedirectHops = (int) clamp(b.maxRedirectHops, 0, 50);
        this.maxParseBytes = (int) clamp(b.maxParseBytes, 1024, 64 * 1024 * 1024);
        this.probeWellKnown = b.probeWellKnown;
        this.graphqlIntrospection = b.graphqlIntrospection;
        this.analyseScripts = b.analyseScripts;
        this.jsCalls = b.jsCalls;
        this.actionPolicy = b.actionPolicy;
        this.browser = b.browser;
        this.sessionSeeds = List.copyOf(b.sessionSeeds);
        this.sessionSeedsLeftOut = b.sessionSeedsLeftOut;
    }

    public static long clamp(long v, long min, long max) {
        return Math.max(min, Math.min(max, v));
    }

    public static Builder builder() {
        return new Builder();
    }

    public long getMaxDurationMillis() {
        return maxDurationMillis;
    }

    public int getMaxRequests() {
        return maxRequests;
    }

    public int getMaxDepth() {
        return maxDepth;
    }

    public int getMaxStates() {
        return maxStates;
    }

    public int getTemplateCap() {
        return templateCap;
    }

    public int getNoNewShapeStop() {
        return noNewShapeStop;
    }

    public int getThreadsPerHost() {
        return threadsPerHost;
    }

    public int getRetryAfterCapSeconds() {
        return retryAfterCapSeconds;
    }

    public int getMaxConsecutiveTimeouts() {
        return maxConsecutiveTimeouts;
    }

    public int getSimhashThreshold() {
        return simhashThreshold;
    }

    public int getMaxRedirectHops() {
        return maxRedirectHops;
    }

    public int getMaxParseBytes() {
        return maxParseBytes;
    }

    public boolean isProbeWellKnown() {
        return probeWellKnown;
    }

    public boolean isGraphqlIntrospection() {
        return graphqlIntrospection;
    }

    /**
     * Whether the requests scripts build are found with {@code wirezap-js-calls} (rust/js-calls),
     * when it is installed: calls through wrappers, chunks loaded in loops, handlers that read data
     * attributes. Scripts are read as text either way.
     */
    public boolean isAnalyseScripts() {
        return analyseScripts;
    }

    /** The analyser to use in place of the installed one (tests), or {@code null}. */
    JsCalls getJsCalls() {
        return jsCalls;
    }

    /** Whether and where changes are sent (the risk classes decide what is never sent). */
    public ActionPolicy getActionPolicy() {
        return actionPolicy;
    }

    /** The browser source's settings, or {@code null} when pages are not run in a browser. */
    public BrowserOptions getBrowser() {
        return browser;
    }

    /**
     * The URLs, in the order given, that other spiders and the user's own browsing put in the
     * session: each identity is offered them as leads once its own crawl has ended. Empty (the
     * default) when the crawl does not start from the session.
     */
    public List<String> getSessionSeeds() {
        return sessionSeeds;
    }

    /** The session URLs given beyond {@link #MAX_SESSION_SEEDS}, not used. */
    public int getSessionSeedsLeftOut() {
        return sessionSeedsLeftOut;
    }

    @Override
    public String toString() {
        return "maxDurationMillis="
                + maxDurationMillis
                + " maxRequests="
                + maxRequests
                + " maxDepth="
                + maxDepth
                + " maxStates="
                + maxStates
                + " templateCap="
                + templateCap
                + " noNewShapeStop="
                + noNewShapeStop
                + " threadsPerHost="
                + threadsPerHost
                + " retryAfterCapSeconds="
                + retryAfterCapSeconds
                + " maxConsecutiveTimeouts="
                + maxConsecutiveTimeouts
                + " simhashThreshold="
                + simhashThreshold
                + " maxRedirectHops="
                + maxRedirectHops
                + " probeWellKnown="
                + probeWellKnown
                + " graphqlIntrospection="
                + graphqlIntrospection
                + " analyseScripts="
                + analyseScripts
                + " actionPolicy="
                + actionPolicy
                + " browser="
                + (browser == null ? "off" : browser)
                + " sessionSeeds="
                + sessionSeeds.size();
    }

    /** Builds a {@link CrawlConfig}; values below the minimum are raised to it. */
    public static final class Builder {
        private long maxDurationMillis = DEFAULT_MAX_DURATION_MILLIS;
        private int maxRequests = DEFAULT_MAX_REQUESTS;
        private int maxDepth = DEFAULT_MAX_DEPTH;
        private int maxStates = DEFAULT_MAX_STATES;
        private int templateCap = DEFAULT_TEMPLATE_CAP;
        private int noNewShapeStop = DEFAULT_NO_NEW_SHAPE_STOP;
        private int threadsPerHost = DEFAULT_THREADS_PER_HOST;
        private int retryAfterCapSeconds = DEFAULT_RETRY_AFTER_CAP_SECONDS;
        private int maxConsecutiveTimeouts = DEFAULT_MAX_CONSECUTIVE_TIMEOUTS;
        private int simhashThreshold = DEFAULT_SIMHASH_THRESHOLD;
        private int maxRedirectHops = DEFAULT_MAX_REDIRECT_HOPS;
        private int maxParseBytes = DEFAULT_MAX_PARSE_BYTES;
        private boolean probeWellKnown = true;
        private boolean graphqlIntrospection;
        private boolean analyseScripts;
        private JsCalls jsCalls;
        private ActionPolicy actionPolicy = ActionPolicy.DEFAULT;
        private BrowserOptions browser;
        private List<String> sessionSeeds = List.of();
        private int sessionSeedsLeftOut;

        private Builder() {}

        public Builder maxDurationMillis(long value) {
            this.maxDurationMillis = Math.max(1, value);
            return this;
        }

        public Builder maxRequests(int value) {
            this.maxRequests = Math.max(1, value);
            return this;
        }

        public Builder maxDepth(int value) {
            this.maxDepth = Math.max(0, value);
            return this;
        }

        public Builder maxStates(int value) {
            this.maxStates = Math.max(1, value);
            return this;
        }

        public Builder templateCap(int value) {
            this.templateCap = Math.max(1, value);
            return this;
        }

        public Builder noNewShapeStop(int value) {
            this.noNewShapeStop = Math.max(1, value);
            return this;
        }

        public Builder threadsPerHost(int value) {
            this.threadsPerHost = Math.max(1, value);
            return this;
        }

        public Builder retryAfterCapSeconds(int value) {
            this.retryAfterCapSeconds = Math.max(0, value);
            return this;
        }

        public Builder maxConsecutiveTimeouts(int value) {
            this.maxConsecutiveTimeouts = Math.max(1, value);
            return this;
        }

        public Builder simhashThreshold(int value) {
            this.simhashThreshold = Math.max(0, Math.min(32, value));
            return this;
        }

        public Builder maxRedirectHops(int value) {
            this.maxRedirectHops = Math.max(0, value);
            return this;
        }

        public Builder maxParseBytes(int value) {
            this.maxParseBytes = Math.max(1024, value);
            return this;
        }

        public Builder probeWellKnown(boolean value) {
            this.probeWellKnown = value;
            return this;
        }

        public Builder graphqlIntrospection(boolean value) {
            this.graphqlIntrospection = value;
            return this;
        }

        public Builder analyseScripts(boolean value) {
            this.analyseScripts = value;
            return this;
        }

        /** Analyses scripts with this analyser, not the installed program (tests). */
        Builder jsCalls(JsCalls value) {
            this.jsCalls = value;
            this.analyseScripts = value != null;
            return this;
        }

        /** Whether and where changes are sent; {@code null} means the default. */
        public Builder actionPolicy(ActionPolicy value) {
            this.actionPolicy = value == null ? ActionPolicy.DEFAULT : value;
            return this;
        }

        /** Runs pages in a browser with these settings; {@code null} (the default) does not. */
        public Builder browser(BrowserOptions value) {
            this.browser = value;
            return this;
        }

        /**
         * URLs from the session to offer each identity after its own crawl; at most {@link
         * #MAX_SESSION_SEEDS} are kept, in order. {@code null} or empty: none.
         */
        public Builder sessionSeeds(List<String> value) {
            this.sessionSeeds = List.of();
            this.sessionSeedsLeftOut = 0;
            if (value != null) {
                List<String> kept = new java.util.ArrayList<>();
                for (String url : value) {
                    if (url == null || url.isBlank()) {
                        continue;
                    }
                    if (kept.size() < MAX_SESSION_SEEDS) {
                        kept.add(url);
                    } else {
                        sessionSeedsLeftOut++;
                    }
                }
                this.sessionSeeds = kept;
            }
            return this;
        }

        public CrawlConfig build() {
            return new CrawlConfig(this);
        }
    }
}
