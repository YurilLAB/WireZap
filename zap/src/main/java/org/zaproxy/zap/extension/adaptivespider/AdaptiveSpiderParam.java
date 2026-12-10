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
package org.zaproxy.zap.extension.adaptivespider;

import java.util.ArrayList;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.common.AbstractParam;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlConfig;

/**
 * The Adaptive Spider's defaults ({@code adaptiveSpider.*}). There is deliberately no option that
 * enables or starts the spider: it runs only when the user starts a scan.
 */
public class AdaptiveSpiderParam extends AbstractParam {

    private static final Logger LOGGER = LogManager.getLogger(AdaptiveSpiderParam.class);

    static final String PREFIX = "adaptiveSpider.";
    static final String MAX_DURATION_KEY = PREFIX + "maxDuration";
    static final String MAX_REQUESTS_KEY = PREFIX + "maxRequests";
    static final String MAX_DEPTH_KEY = PREFIX + "maxDepth";
    static final String MAX_STATES_KEY = PREFIX + "maxStates";
    static final String TEMPLATE_CAP_KEY = PREFIX + "templateCap";
    static final String NO_NEW_SHAPE_STOP_KEY = PREFIX + "noNewShapeStop";
    static final String THREADS_PER_HOST_KEY = PREFIX + "threadsPerHost";
    static final String RETRY_AFTER_CAP_KEY = PREFIX + "retryAfterCapSeconds";
    static final String MAX_TIMEOUTS_KEY = PREFIX + "maxConsecutiveTimeouts";
    static final String SIMHASH_THRESHOLD_KEY = PREFIX + "simhashThreshold";
    static final String PROBE_WELL_KNOWN_KEY = PREFIX + "probeWellKnown";
    static final String GRAPHQL_INTROSPECTION_KEY = PREFIX + "graphqlIntrospection";
    static final String ACTION_MODE_KEY = PREFIX + "actionMode";
    static final String CHANGE_ALLOWLIST_KEY = PREFIX + "changeAllowlist.pattern";

    private int maxDurationMinutes = 10;
    private int maxRequests = CrawlConfig.DEFAULT_MAX_REQUESTS;
    private int maxDepth = CrawlConfig.DEFAULT_MAX_DEPTH;
    private int maxStates = CrawlConfig.DEFAULT_MAX_STATES;
    private int templateCap = CrawlConfig.DEFAULT_TEMPLATE_CAP;
    private int noNewShapeStop = CrawlConfig.DEFAULT_NO_NEW_SHAPE_STOP;
    private int threadsPerHost = CrawlConfig.DEFAULT_THREADS_PER_HOST;
    private int retryAfterCapSeconds = CrawlConfig.DEFAULT_RETRY_AFTER_CAP_SECONDS;
    private int maxConsecutiveTimeouts = CrawlConfig.DEFAULT_MAX_CONSECUTIVE_TIMEOUTS;
    private int simhashThreshold = CrawlConfig.DEFAULT_SIMHASH_THRESHOLD;
    private boolean probeWellKnown = true;
    private boolean graphqlIntrospection;
    private ActionPolicy.Mode actionMode = ActionPolicy.Mode.READ_AND_CHANGE;
    private List<String> changeAllowlist = List.of();

    @Override
    protected void parse() {
        maxDurationMinutes = getInt(MAX_DURATION_KEY, 10);
        maxRequests = getInt(MAX_REQUESTS_KEY, CrawlConfig.DEFAULT_MAX_REQUESTS);
        maxDepth = getInt(MAX_DEPTH_KEY, CrawlConfig.DEFAULT_MAX_DEPTH);
        maxStates = getInt(MAX_STATES_KEY, CrawlConfig.DEFAULT_MAX_STATES);
        templateCap = getInt(TEMPLATE_CAP_KEY, CrawlConfig.DEFAULT_TEMPLATE_CAP);
        noNewShapeStop = getInt(NO_NEW_SHAPE_STOP_KEY, CrawlConfig.DEFAULT_NO_NEW_SHAPE_STOP);
        threadsPerHost = getInt(THREADS_PER_HOST_KEY, CrawlConfig.DEFAULT_THREADS_PER_HOST);
        retryAfterCapSeconds =
                getInt(RETRY_AFTER_CAP_KEY, CrawlConfig.DEFAULT_RETRY_AFTER_CAP_SECONDS);
        maxConsecutiveTimeouts =
                getInt(MAX_TIMEOUTS_KEY, CrawlConfig.DEFAULT_MAX_CONSECUTIVE_TIMEOUTS);
        simhashThreshold = getInt(SIMHASH_THRESHOLD_KEY, CrawlConfig.DEFAULT_SIMHASH_THRESHOLD);
        probeWellKnown = getBoolean(PROBE_WELL_KNOWN_KEY, true);
        graphqlIntrospection = getBoolean(GRAPHQL_INTROSPECTION_KEY, false);
        String mode = getString(ACTION_MODE_KEY, ActionPolicy.Mode.READ_AND_CHANGE.getId());
        try {
            actionMode = ActionPolicy.Mode.of(mode);
        } catch (IllegalArgumentException e) {
            // A mode nobody knows must not widen what the crawl sends.
            LOGGER.warn("Unknown {} \"{}\": crawling read-only.", ACTION_MODE_KEY, mode);
            actionMode = ActionPolicy.Mode.READ_ONLY;
        }
        List<String> patterns = new ArrayList<>();
        for (Object o : getConfig().getList(CHANGE_ALLOWLIST_KEY)) {
            if (o != null && !o.toString().isBlank()) {
                patterns.add(o.toString().trim());
            }
        }
        changeAllowlist = List.copyOf(patterns);
    }

    /**
     * A crawl configuration from these defaults, with the scan's own budgets.
     *
     * @param minutes the duration budget, or a value below 1 for the default.
     * @param requests the request budget, or a value below 1 for the default.
     * @param depth the maximum depth, or a negative value for the default.
     * @param threads requests in flight per host, or a value below 1 for the default.
     */
    public CrawlConfig toConfig(int minutes, int requests, int depth, int threads) {
        return toConfig(minutes, requests, depth, threads, null);
    }

    /**
     * A crawl configuration from these defaults, with the scan's own budgets and action policy.
     *
     * @param policy the scan's action policy, or {@code null} for these defaults' ({@link
     *     #getActionPolicy()}).
     * @throws IllegalArgumentException if the default change allowlist holds a pattern that does
     *     not compile: the crawl does not start rather than send changes the user meant to limit.
     */
    public CrawlConfig toConfig(
            int minutes, int requests, int depth, int threads, ActionPolicy policy) {
        long m =
                CrawlConfig.clamp(
                        minutes > 0 ? minutes : maxDurationMinutes,
                        1,
                        CrawlConfig.MAX_DURATION_MINUTES);
        return CrawlConfig.builder()
                .maxDurationMillis(m * 60_000L)
                .maxRequests(requests > 0 ? requests : maxRequests)
                .maxDepth(depth >= 0 ? depth : maxDepth)
                .maxStates(maxStates)
                .templateCap(templateCap)
                .noNewShapeStop(noNewShapeStop)
                .threadsPerHost(threads > 0 ? threads : threadsPerHost)
                .retryAfterCapSeconds(retryAfterCapSeconds)
                .maxConsecutiveTimeouts(maxConsecutiveTimeouts)
                .simhashThreshold(simhashThreshold)
                .probeWellKnown(probeWellKnown)
                .graphqlIntrospection(graphqlIntrospection)
                .actionPolicy(policy != null ? policy : getActionPolicy())
                .build();
    }

    public int getMaxDurationMinutes() {
        return maxDurationMinutes;
    }

    public int getMaxRequests() {
        return maxRequests;
    }

    public int getMaxDepth() {
        return maxDepth;
    }

    public int getThreadsPerHost() {
        return threadsPerHost;
    }

    /** Whether scans send changes by default. */
    public ActionPolicy.Mode getActionMode() {
        return actionMode;
    }

    /** The default change allowlist's regexes (empty: changes go anywhere in scope). */
    public List<String> getChangeAllowlist() {
        return changeAllowlist;
    }

    /**
     * The default action policy.
     *
     * @throws IllegalArgumentException if a change allowlist pattern does not compile.
     */
    public ActionPolicy getActionPolicy() {
        return ActionPolicy.of(actionMode, changeAllowlist);
    }
}
