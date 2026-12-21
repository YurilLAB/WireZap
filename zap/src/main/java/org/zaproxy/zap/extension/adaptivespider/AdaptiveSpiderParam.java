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

import java.awt.GridBagLayout;
import java.awt.Insets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.common.AbstractParam;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.view.AbstractParamPanel;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.BrowserOptions;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlConfig;
import org.zaproxy.zap.utils.ZapNumberSpinner;
import org.zaproxy.zap.view.LayoutHelper;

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
    static final String ANALYSE_SCRIPTS_KEY = PREFIX + "analyseScripts";
    static final String ACTION_MODE_KEY = PREFIX + "actionMode";
    static final String CHANGE_ALLOWLIST_KEY = PREFIX + "changeAllowlist.pattern";
    static final String BROWSER_BY_DEFAULT_KEY = PREFIX + "browser.byDefault";
    static final String BROWSER_PATH_KEY = PREFIX + "browser.path";
    static final String BROWSER_ALLOW_NO_SANDBOX_KEY = PREFIX + "browser.allowNoSandbox";
    static final String BROWSER_MAX_PAGES_KEY = PREFIX + "browser.maxPages";
    static final String BROWSER_PAGES_PER_TEMPLATE_KEY = PREFIX + "browser.pagesPerTemplate";
    static final String BROWSER_EVENTS_PER_PAGE_KEY = PREFIX + "browser.eventsPerPage";
    static final String BROWSER_ROUTES_PER_PAGE_KEY = PREFIX + "browser.routesPerPage";
    static final String BROWSER_PAGE_SECONDS_KEY = PREFIX + "browser.pageSeconds";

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
    private boolean analyseScripts = true;
    private ActionPolicy.Mode actionMode = ActionPolicy.Mode.READ_ONLY;
    private List<String> changeAllowlist = List.of();
    private boolean browserByDefault;
    private String browserPath = "";
    private boolean browserAllowNoSandbox;
    private int browserMaxPages = BrowserOptions.DEFAULT_MAX_PAGES;
    private int browserPagesPerTemplate = BrowserOptions.DEFAULT_PAGES_PER_TEMPLATE;
    private int browserEventsPerPage = BrowserOptions.DEFAULT_EVENTS_PER_PAGE;
    private int browserRoutesPerPage = BrowserOptions.DEFAULT_ROUTES_PER_PAGE;
    private int browserPageSeconds = (int) (BrowserOptions.DEFAULT_PAGE_MILLIS / 1000);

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
        analyseScripts = getBoolean(ANALYSE_SCRIPTS_KEY, true);
        String mode = getString(ACTION_MODE_KEY, ActionPolicy.Mode.READ_ONLY.getId());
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
        browserByDefault = getBoolean(BROWSER_BY_DEFAULT_KEY, false);
        browserPath = getString(BROWSER_PATH_KEY, "");
        browserAllowNoSandbox = getBoolean(BROWSER_ALLOW_NO_SANDBOX_KEY, false);
        browserMaxPages = getInt(BROWSER_MAX_PAGES_KEY, BrowserOptions.DEFAULT_MAX_PAGES);
        browserPagesPerTemplate =
                getInt(BROWSER_PAGES_PER_TEMPLATE_KEY, BrowserOptions.DEFAULT_PAGES_PER_TEMPLATE);
        browserEventsPerPage =
                getInt(BROWSER_EVENTS_PER_PAGE_KEY, BrowserOptions.DEFAULT_EVENTS_PER_PAGE);
        browserRoutesPerPage =
                getInt(BROWSER_ROUTES_PER_PAGE_KEY, BrowserOptions.DEFAULT_ROUTES_PER_PAGE);
        browserPageSeconds =
                getInt(BROWSER_PAGE_SECONDS_KEY, (int) (BrowserOptions.DEFAULT_PAGE_MILLIS / 1000));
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
        return toConfig(minutes, requests, depth, threads, policy, null);
    }

    /**
     * As above, and whether pages are run in a browser.
     *
     * @param browser {@code true} or {@code false}, or {@code null} for these defaults' ({@link
     *     #isBrowserByDefault()}).
     * @throws IllegalArgumentException also if pages are to run in a browser and none is found.
     */
    public CrawlConfig toConfig(
            int minutes,
            int requests,
            int depth,
            int threads,
            ActionPolicy policy,
            Boolean browser) {
        return toConfig(minutes, requests, depth, threads, policy, browser, null);
    }

    /**
     * As above, and the URLs from the session each identity is offered after its own crawl.
     *
     * @param sessionUrls the URLs, or {@code null} or empty for a crawl that does not start from
     *     the session.
     */
    public CrawlConfig toConfig(
            int minutes,
            int requests,
            int depth,
            int threads,
            ActionPolicy policy,
            Boolean browser,
            List<String> sessionUrls) {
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
                .analyseScripts(analyseScripts)
                .actionPolicy(policy != null ? policy : getActionPolicy())
                .browser((browser != null ? browser : browserByDefault) ? browserOptions() : null)
                .sessionSeeds(sessionUrls)
                .build();
    }

    /** The browser source's settings with the browser found, or an error saying none is. */
    BrowserOptions browserOptions() {
        String program = BrowserOptions.findBrowser(browserPath);
        if (program == null) {
            throw new IllegalArgumentException(
                    browserPath.isBlank()
                            ? Constant.messages.getString("adaptiveSpider.error.noBrowser")
                            : Constant.messages.getString(
                                    "adaptiveSpider.error.browserPath", browserPath));
        }
        return new BrowserOptions(
                program,
                browserMaxPages,
                browserPagesPerTemplate,
                browserEventsPerPage,
                browserRoutesPerPage,
                browserPageSeconds * 1000L,
                browserAllowNoSandbox);
    }

    /**
     * Whether the browser may start without its sandbox where the sandbox cannot run (as root on
     * Linux, some containers). Off by default: the browser source then stops with a gap.
     */
    public boolean isBrowserAllowNoSandbox() {
        return browserAllowNoSandbox;
    }

    /**
     * Whether a scan that does not say runs pages in a browser (off by default). Only for scans the
     * user starts: no option starts the spider itself.
     */
    public boolean isBrowserByDefault() {
        return browserByDefault;
    }

    public String getBrowserPath() {
        return browserPath;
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

    public boolean isProbeWellKnown() {
        return probeWellKnown;
    }

    public boolean isAnalyseScripts() {
        return analyseScripts;
    }

    public boolean isGraphqlIntrospection() {
        return graphqlIntrospection;
    }

    /** Sets the default time budget, in minutes (clamped to 1 to 1440). */
    public void setMaxDurationMinutes(int minutes) {
        maxDurationMinutes = (int) CrawlConfig.clamp(minutes, 1, CrawlConfig.MAX_DURATION_MINUTES);
        getConfig().setProperty(MAX_DURATION_KEY, maxDurationMinutes);
    }

    /** Sets the default request budget (at least 1). */
    public void setMaxRequests(int requests) {
        maxRequests = Math.max(1, requests);
        getConfig().setProperty(MAX_REQUESTS_KEY, maxRequests);
    }

    /** Sets the default maximum link depth (at least 0). */
    public void setMaxDepth(int depth) {
        maxDepth = Math.max(0, depth);
        getConfig().setProperty(MAX_DEPTH_KEY, maxDepth);
    }

    /** Sets the default number of requests in flight per host (at least 1). */
    public void setThreadsPerHost(int threads) {
        threadsPerHost = Math.max(1, threads);
        getConfig().setProperty(THREADS_PER_HOST_KEY, threadsPerHost);
    }

    /** Sets whether scans send changes by default. Read only is the safe default. */
    public void setActionMode(ActionPolicy.Mode mode) {
        actionMode = mode == null ? ActionPolicy.Mode.READ_ONLY : mode;
        getConfig().setProperty(ACTION_MODE_KEY, actionMode.getId());
    }

    /** Sets whether a scan that does not say runs pages in a browser. */
    public void setBrowserByDefault(boolean byDefault) {
        browserByDefault = byDefault;
        getConfig().setProperty(BROWSER_BY_DEFAULT_KEY, byDefault);
    }

    /** Sets the browser program, or an empty string to look for Chrome, Chromium or Edge. */
    public void setBrowserPath(String path) {
        browserPath = path == null ? "" : path.trim();
        getConfig().setProperty(BROWSER_PATH_KEY, browserPath);
    }

    public void setProbeWellKnown(boolean probe) {
        probeWellKnown = probe;
        getConfig().setProperty(PROBE_WELL_KNOWN_KEY, probe);
    }

    public void setAnalyseScripts(boolean analyse) {
        analyseScripts = analyse;
        getConfig().setProperty(ANALYSE_SCRIPTS_KEY, analyse);
    }

    public void setGraphqlIntrospection(boolean introspect) {
        graphqlIntrospection = introspect;
        getConfig().setProperty(GRAPHQL_INTROSPECTION_KEY, introspect);
    }

    /**
     * Why a browser program typed in the options cannot be used, or {@code null} (an empty path
     * means "look for one").
     */
    static String browserPathProblem(String path) {
        if (path == null || path.isBlank()) {
            return null;
        }
        try {
            Path p = Path.of(path.trim());
            if (Files.isRegularFile(p) && Files.isExecutable(p)) {
                return null;
            }
        } catch (RuntimeException e) {
            // An invalid path is reported below.
        }
        return Constant.messages.getString("adaptiveSpider.error.browserPath", path.trim());
    }

    /**
     * The Adaptive Spider's page in Tools, Options: the defaults of the scans the user starts.
     * Nothing here starts a scan or makes one start by itself.
     */
    @SuppressWarnings("serial")
    static final class OptionsPanel extends AbstractParamPanel {

        private static final long serialVersionUID = 1L;

        private final ZapNumberSpinner minutes =
                new ZapNumberSpinner(1, 10, CrawlConfig.MAX_DURATION_MINUTES);
        private final ZapNumberSpinner requests =
                new ZapNumberSpinner(1, CrawlConfig.DEFAULT_MAX_REQUESTS, 10_000_000);
        private final ZapNumberSpinner depth =
                new ZapNumberSpinner(0, CrawlConfig.DEFAULT_MAX_DEPTH, 1000);
        private final ZapNumberSpinner threads =
                new ZapNumberSpinner(1, CrawlConfig.DEFAULT_THREADS_PER_HOST, 50);
        private final JCheckBox readOnly =
                new JCheckBox(Constant.messages.getString("adaptiveSpider.options.readOnly"));
        private final JCheckBox browser =
                new JCheckBox(Constant.messages.getString("adaptiveSpider.options.browser"));
        private final JTextField browserPath = new JTextField(30);
        private final JCheckBox wellKnown =
                new JCheckBox(Constant.messages.getString("adaptiveSpider.options.wellKnown"));
        private final JCheckBox scripts =
                new JCheckBox(Constant.messages.getString("adaptiveSpider.options.scripts"));
        private final JCheckBox graphql =
                new JCheckBox(Constant.messages.getString("adaptiveSpider.options.graphql"));

        OptionsPanel() {
            setName(Constant.messages.getString("adaptiveSpider.options.title"));
            setLayout(new GridBagLayout());
            JPanel panel = this;
            int y = 0;
            JLabel intro = new JLabel(Constant.messages.getString("adaptiveSpider.options.intro"));
            panel.add(intro, LayoutHelper.getGBC(0, y++, 2, 1.0, new Insets(2, 2, 8, 2)));
            y = row(panel, y, "adaptiveSpider.options.minutes", minutes);
            y = row(panel, y, "adaptiveSpider.options.requests", requests);
            y = row(panel, y, "adaptiveSpider.options.depth", depth);
            y = row(panel, y, "adaptiveSpider.options.threads", threads);
            readOnly.setName("adaptiveSpider.options.readOnly");
            panel.add(readOnly, LayoutHelper.getGBC(0, y++, 2, 1.0, new Insets(6, 2, 0, 2)));
            JLabel readOnlyNote =
                    new JLabel(Constant.messages.getString("adaptiveSpider.options.readOnly.note"));
            panel.add(readOnlyNote, LayoutHelper.getGBC(0, y++, 2, 1.0, new Insets(0, 24, 4, 2)));
            browser.setName("adaptiveSpider.options.browser");
            panel.add(browser, LayoutHelper.getGBC(0, y++, 2, 1.0, new Insets(6, 2, 2, 2)));
            browserPath.setName("adaptiveSpider.options.browserPath");
            browserPath.setToolTipText(
                    Constant.messages.getString("adaptiveSpider.options.browserPath.tooltip"));
            y = row(panel, y, "adaptiveSpider.options.browserPath", browserPath);
            wellKnown.setName("adaptiveSpider.options.wellKnown");
            panel.add(wellKnown, LayoutHelper.getGBC(0, y++, 2, 1.0, new Insets(6, 2, 2, 2)));
            scripts.setName("adaptiveSpider.options.scripts");
            panel.add(scripts, LayoutHelper.getGBC(0, y++, 2, 1.0, new Insets(2, 2, 2, 2)));
            graphql.setName("adaptiveSpider.options.graphql");
            panel.add(graphql, LayoutHelper.getGBC(0, y++, 2, 1.0, new Insets(2, 2, 2, 2)));
            panel.add(new JLabel(), LayoutHelper.getGBC(0, y, 2, 1.0, 1.0));
        }

        private static int row(JPanel panel, int y, String key, java.awt.Component field) {
            JLabel label = new JLabel(Constant.messages.getString(key));
            label.setLabelFor(field);
            field.setName(key);
            panel.add(label, LayoutHelper.getGBC(0, y, 1, 0.0, new Insets(2, 2, 2, 6)));
            panel.add(field, LayoutHelper.getGBC(1, y, 1, 1.0, new Insets(2, 2, 2, 2)));
            return y + 1;
        }

        @Override
        public void initParam(Object obj) {
            AdaptiveSpiderParam p = ((OptionsParam) obj).getParamSet(AdaptiveSpiderParam.class);
            minutes.setValue(p.getMaxDurationMinutes());
            requests.setValue(p.getMaxRequests());
            depth.setValue(p.getMaxDepth());
            threads.setValue(p.getThreadsPerHost());
            readOnly.setSelected(p.getActionMode() == ActionPolicy.Mode.READ_ONLY);
            browser.setSelected(p.isBrowserByDefault());
            browserPath.setText(p.getBrowserPath());
            wellKnown.setSelected(p.isProbeWellKnown());
            scripts.setSelected(p.isAnalyseScripts());
            graphql.setSelected(p.isGraphqlIntrospection());
        }

        @Override
        public void validateParam(Object obj) throws Exception {
            String problem = browserPathProblem(browserPath.getText());
            if (problem != null) {
                throw new IllegalArgumentException(problem);
            }
        }

        @Override
        public void saveParam(Object obj) throws Exception {
            AdaptiveSpiderParam p = ((OptionsParam) obj).getParamSet(AdaptiveSpiderParam.class);
            p.setMaxDurationMinutes(minutes.getValue());
            p.setMaxRequests(requests.getValue());
            p.setMaxDepth(depth.getValue());
            p.setThreadsPerHost(threads.getValue());
            p.setActionMode(
                    readOnly.isSelected()
                            ? ActionPolicy.Mode.READ_ONLY
                            : ActionPolicy.Mode.READ_AND_CHANGE);
            p.setBrowserByDefault(browser.isSelected());
            p.setBrowserPath(browserPath.getText());
            p.setProbeWellKnown(wellKnown.isSelected());
            p.setAnalyseScripts(scripts.isSelected());
            p.setGraphqlIntrospection(graphql.isSelected());
        }

        @Override
        public String getHelpIndex() {
            return null;
        }
    }
}
