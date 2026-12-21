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

import java.awt.EventQueue;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.swing.JOptionPane;
import javax.swing.tree.TreePath;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.model.SiteNode;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.CanonicalUrl;
import org.zaproxy.zap.extension.adaptivespider.crawl.Canonicalizer;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlClock;
import org.zaproxy.zap.extension.adaptivespider.crawl.CrawlConfig;
import org.zaproxy.zap.extension.adaptivespider.crawl.Crawler;
import org.zaproxy.zap.extension.adaptivespider.crawl.Evidence;
import org.zaproxy.zap.extension.adaptivespider.crawl.Identity;
import org.zaproxy.zap.extension.adaptivespider.crawl.MessageSink;
import org.zaproxy.zap.extension.adaptivespider.crawl.ScopePolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.Transport;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.Stats;
import org.zaproxy.zap.view.ZapMenuItem;

/**
 * WireZap's Adaptive Spider: a state-, identity- and risk-aware crawler next to the Traditional,
 * AJAX and Client spiders. Opt-in only: it is started only by the {@code
 * adaptiveSpider/action/scan} API action and by the user on the desktop (its dialog, opened from
 * the Sites tree, the Tools and WireZap menus or its tab, and the Adaptive Spider choice the user
 * picks in Quick Start's Automated Scan); nothing starts it by itself.
 */
public class ExtensionAdaptiveSpider extends ExtensionAdaptor implements SessionChangedListener {

    public static final String NAME = "ExtensionAdaptiveSpider";

    /** Prefix of the statistics: {@code stats.adaptiveSpider.<counter>}. */
    public static final String STATS_PREFIX = "stats.adaptiveSpider.";

    private static final Logger LOGGER = LogManager.getLogger(ExtensionAdaptiveSpider.class);
    private static final SecureRandom SEEDS = new SecureRandom();

    /** Quick Start's interface for the spiders of its Automated Scan (the quickstart add-on). */
    static final String QUICK_START_OPTION =
            "org.zaproxy.zap.extension.quickstart.ModernSpiderOption";

    /** Whether the scan being created was started on the desktop (it then explains a failure). */
    private static final ThreadLocal<Boolean> DESKTOP_START =
            ThreadLocal.withInitial(() -> Boolean.FALSE);

    private AdaptiveSpiderParam param;
    private AdaptiveSpiderController controller;
    private AdaptiveSpiderController.ResultsPanel resultsPanel;
    private AdaptiveSpiderParam.OptionsPanel optionsPanel;
    private Extension quickStart;
    private Object quickStartOption;

    public ExtensionAdaptiveSpider() {
        super(NAME);
        setI18nPrefix("adaptiveSpider");
    }

    @Override
    public void init() {
        param = new AdaptiveSpiderParam();
        controller = new AdaptiveSpiderController(this::createScan);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        extensionHook.addOptionsParamSet(param);
        extensionHook.addSessionListener(this);
        extensionHook.addApiImplementor(new AdaptiveSpiderAPI(this));
        if (hasView()) {
            extensionHook.getHookMenu().addPopupMenuItem(new PopupMenuAdaptiveSpider(this));
            ZapMenuItem tools = new ZapMenuItem("adaptiveSpider.menu.tools");
            tools.addActionListener(e -> showDialog(null));
            extensionHook.getHookMenu().addToolsMenuItem(tools);
            extensionHook
                    .getHookMenu()
                    .addWireZapMenuItem(menuItem("scan", () -> showDialog(null)));
            extensionHook.getHookMenu().addWireZapMenuItem(menuItem("results", this::showResults));
            extensionHook.getHookMenu().addWireZapMenuItem(menuItem("options", this::showOptions));
            extensionHook.getHookView().addStatusPanel(getResultsPanel());
            extensionHook.getHookView().addOptionPanel(getOptionsPanel());
            controller.setStartListener(getResultsPanel()::started);
        }
    }

    private static ZapMenuItem menuItem(String name, Runnable action) {
        String key = "adaptiveSpider.menu.wirezap." + name;
        ZapMenuItem item = new ZapMenuItem(key, Constant.messages.getString(key), null);
        item.addActionListener(e -> action.run());
        return item;
    }

    AdaptiveSpiderController.ResultsPanel getResultsPanel() {
        if (resultsPanel == null) {
            resultsPanel =
                    new AdaptiveSpiderController.ResultsPanel(
                            controller,
                            () -> showDialog(null),
                            scan -> problemOf(scan.getCrawler(), scan.getStartUrl()));
        }
        return resultsPanel;
    }

    private AdaptiveSpiderParam.OptionsPanel getOptionsPanel() {
        if (optionsPanel == null) {
            optionsPanel = new AdaptiveSpiderParam.OptionsPanel();
        }
        return optionsPanel;
    }

    @Override
    public void postInit() {
        super.postInit();
        if (hasView()) {
            offerInQuickStart();
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        controller.setStartListener(null);
        controller.stopAllScans();
        withdrawFromQuickStart();
        super.unload();
    }

    @Override
    public String getUIName() {
        return Constant.messages.getString("adaptiveSpider.name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString("adaptiveSpider.desc");
    }

    public AdaptiveSpiderParam getParam() {
        return param;
    }

    public AdaptiveSpiderController getController() {
        return controller;
    }

    // ---------------------------------------------------------------- desktop

    /**
     * Opens the scan dialog at the URL, or at the URL selected in the Sites tree when {@code null}.
     * Never throws: a fault is shown to the user.
     */
    void showDialog(String url) {
        try {
            if (Control.getSingleton().getMode() == Control.Mode.safe) {
                View.getSingleton()
                        .showWarningDialog(
                                Constant.messages.getString("adaptiveSpider.error.safeMode"));
                return;
            }
            new AdaptiveSpiderDialog(
                            View.getSingleton().getMainFrame(),
                            this,
                            url != null ? url : selectedSitesUrl())
                    .setVisible(true);
        } catch (RuntimeException e) {
            LOGGER.error("Adaptive Spider dialog failed: {}", e.toString(), e);
            View.getSingleton()
                    .showWarningDialog(
                            Constant.messages.getString(
                                    "adaptiveSpider.error.dialogFailed", String.valueOf(e)));
        }
    }

    /** The URL of the node selected in the Sites tree, or an empty string. */
    private static String selectedSitesUrl() {
        try {
            TreePath path = View.getSingleton().getSiteTreePanel().getTreeSite().getSelectionPath();
            if (path != null && path.getLastPathComponent() instanceof SiteNode node) {
                return urlOf(node);
            }
        } catch (RuntimeException e) {
            LOGGER.debug("No Sites tree selection: {}", e.getMessage());
        }
        return "";
    }

    /** The URL a Sites tree node stands for (its message's, or its name for a site node). */
    static String urlOf(SiteNode node) {
        if (node == null || node.isRoot()) {
            return "";
        }
        return node.getHistoryReference() == null
                ? node.getNodeName()
                : node.getHistoryReference().getURI().toString();
    }

    private void showResults() {
        if (resultsPanel != null) {
            EventQueue.invokeLater(() -> resultsPanel.setTabFocus());
        }
    }

    private void showOptions() {
        try {
            Control.getSingleton()
                    .getMenuToolsControl()
                    .options(Constant.messages.getString("adaptiveSpider.options.title"));
        } catch (RuntimeException e) {
            LOGGER.error("Adaptive Spider options not shown: {}", e.toString(), e);
        }
    }

    /**
     * Starts a scan the user asked for on the desktop and shows its tab. A scan that ends having
     * found nothing then says why.
     *
     * @throws IllegalArgumentException with a message for the user if the request is refused.
     */
    int startFromDesktop(ScanRequest request) {
        DESKTOP_START.set(Boolean.TRUE);
        try {
            int id = startScan(request);
            showResults();
            return id;
        } finally {
            DESKTOP_START.set(Boolean.FALSE);
        }
    }

    /**
     * Starts a scan (API action or the popup dialog).
     *
     * @throws IllegalArgumentException with a message for the user if the request is refused.
     */
    public int startScan(ScanRequest request) {
        String problem = check(request, forcedUserOf(request));
        if (problem != null) {
            throw new IllegalArgumentException(problem);
        }
        return controller.start(request.url(), request);
    }

    /**
     * Why a scan request is refused, or {@code null}: no identity, duplicate user names, a user
     * named like the guest, or Forced User Mode (it would sign the guest's requests in).
     *
     * @param forcedUser the name of the user ZAP forces on the start URL's context, or null.
     */
    static String check(ScanRequest request, String forcedUser) {
        if (!request.guest() && request.users().isEmpty()) {
            return Constant.messages.getString("adaptiveSpider.error.noIdentity");
        }
        java.util.Set<String> names = new java.util.HashSet<>();
        for (User u : request.users()) {
            String name = u.getName() == null ? "" : u.getName().trim();
            if ("guest".equalsIgnoreCase(name)) {
                return Constant.messages.getString("adaptiveSpider.error.guestName");
            }
            if (!names.add(name.toLowerCase(java.util.Locale.ROOT))) {
                return Constant.messages.getString("adaptiveSpider.error.duplicateUser", name);
            }
        }
        if (forcedUser != null) {
            // Forced User Mode would put that user on every request of the crawl.
            return Constant.messages.getString("adaptiveSpider.error.forcedUser", forcedUser);
        }
        return null;
    }

    /** The user Forced User Mode would put on the start URL's requests, or null. */
    private static String forcedUserOf(ScanRequest request) {
        try {
            org.zaproxy.zap.extension.forceduser.ExtensionForcedUser efu =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension(
                                    org.zaproxy.zap.extension.forceduser.ExtensionForcedUser.class);
            if (efu == null || !efu.isForcedUserModeEnabled()) {
                return null;
            }
            List<org.zaproxy.zap.model.Context> contexts =
                    new ArrayList<>(Model.getSingleton().getSession().getContexts());
            if (request.context() != null && !contexts.contains(request.context())) {
                contexts.add(request.context());
            }
            for (org.zaproxy.zap.model.Context c : contexts) {
                User forced = efu.getForcedUser(c.getId());
                if (forced != null
                        && forced.isEnabled()
                        && (c == request.context() || c.isInContext(request.url()))) {
                    return forced.getName();
                }
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Forced user not checked: {}", e.getMessage());
        }
        return null;
    }

    AdaptiveSpiderScan createScan(ScanRequest request) {
        boolean desktop = DESKTOP_START.get();
        Canonicalizer canonicalizer = new Canonicalizer(droppedNames());
        CanonicalUrl start;
        try {
            start = canonicalizer.canonicalize(request.url());
        } catch (Canonicalizer.RejectedUrlException e) {
            throw new IllegalArgumentException("Start URL not usable: " + e.getMessage(), e);
        }
        ScopePolicy scope =
                request.context() != null
                        ? ScopePolicy.context(request.context()::isInContext)
                        : ScopePolicy.origin(start);
        Session session = Model.getSingleton().getSession();
        List<String> excludes = new ArrayList<>(session.getExcludeFromSpiderRegexs());
        excludes.addAll(session.getGlobalExcludeURLRegexs());
        scope = ScopePolicy.excluding(scope, excludes);
        // Protected mode: every hop, not only the start URL, must be in the session scope.
        ScopePolicy inner = scope;
        scope =
                url -> {
                    String reason = inner.outOfScopeReason(url);
                    if (reason == null
                            && Control.getSingleton().getMode() == Control.Mode.protect
                            && !Model.getSingleton().getSession().isInScope(url.getRequestUrl())) {
                        return "protected mode: not in the session scope";
                    }
                    return reason;
                };
        List<Identity> identities = new ArrayList<>();
        if (request.guest()) {
            identities.add(Identity.guest());
        }
        for (User user : request.users()) {
            identities.add(new ZapUserIdentity(user));
        }
        if (identities.isEmpty()) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("adaptiveSpider.error.noIdentity"));
        }
        long seed = request.seed() != null ? request.seed() : SEEDS.nextLong() & Long.MAX_VALUE;
        CrawlConfig config =
                param.toConfig(
                        request.minutes(),
                        request.requests(),
                        request.depth(),
                        request.threadsPerHost(),
                        request.actionPolicy(),
                        request.browser(),
                        request.fromSession() ? sessionUrls(session, canonicalizer, scope) : null);
        Crawler crawler =
                new Crawler(
                        config,
                        start,
                        scope,
                        canonicalizer,
                        identities,
                        Transport.httpSender(),
                        historySink(),
                        CrawlClock.SYSTEM,
                        seed,
                        key -> Stats.incCounter(STATS_PREFIX + key));
        output(
                Constant.messages.getString(
                        "adaptiveSpider.output.started",
                        request.url(),
                        Long.toString(seed),
                        describe(config.getActionPolicy())));
        if (config.getBrowser() != null) {
            output(
                    Constant.messages.getString(
                            "adaptiveSpider.output.browser", config.getBrowser().executable()));
        }
        if (request.fromSession()) {
            output(
                    Constant.messages.getString(
                            "adaptiveSpider.output.fromSession",
                            Integer.toString(
                                    config.getSessionSeeds().size()
                                            + config.getSessionSeedsLeftOut())));
        }
        if (config.getActionPolicy().getMode() == ActionPolicy.Mode.READ_AND_CHANGE) {
            LOGGER.warn(
                    "Adaptive Spider at {} sends changes: forms that change data are submitted.",
                    request.url());
        }
        return new AdaptiveSpiderScan(
                crawler, request.url(), scan -> scanEnded(scan, request, desktop));
    }

    /**
     * The GET URLs in the Sites tree that are in the crawl's scope: the session's other hosts and
     * excluded URLs are left out here rather than listed as out of scope for every identity.
     */
    static List<String> sessionUrls(
            Session session, Canonicalizer canonicalizer, ScopePolicy scope) {
        List<String> inScope = new ArrayList<>();
        for (String url : SessionUrls.of(session.getSiteTree())) {
            try {
                if (scope.outOfScopeReason(canonicalizer.canonicalize(url)) == null) {
                    inScope.add(url);
                }
            } catch (Canonicalizer.RejectedUrlException e) {
                // Not a URL the crawl could request.
            }
        }
        return inScope;
    }

    /** What the crawl sends, for the output panel. */
    static String describe(ActionPolicy policy) {
        if (policy.getMode() == ActionPolicy.Mode.READ_ONLY) {
            return Constant.messages.getString("adaptiveSpider.output.mode.readOnly");
        }
        if (!policy.getChangeAllowlist().isEmpty()) {
            return Constant.messages.getString(
                    "adaptiveSpider.output.mode.allowlist", policy.getChangeAllowlist().size());
        }
        return Constant.messages.getString("adaptiveSpider.output.mode.readAndChange");
    }

    private void scanEnded(AdaptiveSpiderScan scan, ScanRequest request, boolean desktop) {
        Crawler c = scan.getCrawler();
        output(
                Constant.messages.getString(
                        "adaptiveSpider.output.ended",
                        scan.getStartUrl(),
                        c.getStopReason().getApiName(),
                        Integer.toString(c.getRequestCount()),
                        Integer.toString(c.getStateCount()),
                        Integer.toString(c.getEvidence().getGapCount()),
                        Integer.toString(c.getEvidence().getSkippedCount())));
        String problem;
        try {
            problem = problemOf(c, scan.getStartUrl());
        } catch (RuntimeException e) {
            LOGGER.warn("Adaptive Spider outcome not explained: {}", e.toString(), e);
            problem = null;
        }
        if (problem != null) {
            output(Constant.messages.getString("adaptiveSpider.output.problem", problem));
        }
        if (resultsPanel != null) {
            resultsPanel.ended(scan);
        }
        if (desktop && problem != null && hasView()) {
            String suggestion = httpsSuggestion(c, scan.getStartUrl());
            String text = problem;
            EventQueue.invokeLater(() -> showProblem(request, text, suggestion));
        }
    }

    /**
     * Tells the user why the scan they started found nothing, and offers to start again where the
     * site sent the crawl when it moved to https.
     */
    private void showProblem(ScanRequest request, String problem, String suggestion) {
        try {
            String title = Constant.messages.getString("adaptiveSpider.problem.title");
            if (suggestion == null) {
                JOptionPane.showMessageDialog(
                        View.getSingleton().getMainFrame(),
                        problem,
                        title,
                        JOptionPane.WARNING_MESSAGE);
                return;
            }
            String again =
                    Constant.messages.getString("adaptiveSpider.problem.restart", suggestion);
            String close = Constant.messages.getString("adaptiveSpider.problem.close");
            int choice =
                    JOptionPane.showOptionDialog(
                            View.getSingleton().getMainFrame(),
                            problem,
                            title,
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE,
                            null,
                            new Object[] {again, close},
                            again);
            if (choice == 0) {
                startFromDesktop(request.withUrl(suggestion));
            }
        } catch (IllegalArgumentException e) {
            View.getSingleton().showWarningDialog(e.getMessage());
        } catch (RuntimeException e) {
            LOGGER.error("Adaptive Spider problem not shown: {}", e.toString(), e);
        }
    }

    /**
     * Why a finished crawl found nothing, in words for the user, or {@code null} when it found
     * pages (or the user stopped it). Read from the crawl's own gaps, so it names the real cause: a
     * start URL outside the chosen context or excluded, Protected mode, a move to https, a site
     * that did not answer, or a fault.
     */
    static String problemOf(Crawler c, String startUrl) {
        if (!c.isFinished() || c.getStopReason() == Crawler.StopReason.STOPPED) {
            return null;
        }
        boolean error = c.getStopReason() == Crawler.StopReason.ERROR;
        if (!error && c.getRequestCount() > 0 && c.getStateCount() > 0) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        if (error) {
            sb.append(Constant.messages.getString("adaptiveSpider.problem.error", startUrl));
        } else if (c.getRequestCount() == 0) {
            sb.append(Constant.messages.getString("adaptiveSpider.problem.nothingSent", startUrl));
        } else {
            sb.append(
                    Constant.messages.getString(
                            "adaptiveSpider.problem.noPages",
                            startUrl,
                            Integer.toString(c.getRequestCount())));
        }
        List<Evidence.Gap> gaps = c.getEvidence().getGaps();
        String cause = cause(gaps, startUrl);
        String https = httpsSuggestion(c, startUrl);
        if (https != null) {
            cause = Constant.messages.getString("adaptiveSpider.problem.https", startUrl, https);
        }
        if (cause != null) {
            sb.append("\n").append(cause);
        } else if (!gaps.isEmpty()) {
            sb.append("\n").append(Constant.messages.getString("adaptiveSpider.problem.reasons"));
            int shown = 0;
            for (Evidence.Gap g : gaps) {
                if (shown++ == 3) {
                    break;
                }
                sb.append("\n - ")
                        .append(g.kind())
                        .append(": ")
                        .append(g.reason())
                        .append(" (")
                        .append(g.target())
                        .append(')');
            }
        }
        sb.append("\n").append(Constant.messages.getString("adaptiveSpider.problem.seeTab"));
        return sb.toString();
    }

    /** The cause the gaps name for a crawl that found nothing, or {@code null}. */
    private static String cause(List<Evidence.Gap> gaps, String startUrl) {
        for (Evidence.Gap g : gaps) {
            if (!"scope".equals(g.kind())) {
                continue;
            }
            String reason = g.reason();
            if ("context".equals(reason)) {
                return Constant.messages.getString("adaptiveSpider.problem.context", startUrl);
            }
            if ("excluded".equals(reason)) {
                return Constant.messages.getString("adaptiveSpider.problem.excluded", startUrl);
            }
            if (reason.startsWith("protected mode")) {
                return Constant.messages.getString("adaptiveSpider.problem.protected", startUrl);
            }
        }
        for (Evidence.Gap g : gaps) {
            if ("unreachable".equals(g.kind())) {
                return Constant.messages.getString(
                        "adaptiveSpider.problem.unreachable", g.target(), g.reason());
            }
        }
        for (Evidence.Gap g : gaps) {
            if ("error".equals(g.kind())) {
                if (g.reason().startsWith(REQUEST_FAILED)) {
                    return Constant.messages.getString(
                            "adaptiveSpider.problem.requestFailed",
                            g.target(),
                            plainFailure(g.reason().substring(REQUEST_FAILED.length())));
                }
                return Constant.messages.getString(
                        "adaptiveSpider.problem.failed", g.target(), g.reason());
            }
        }
        return null;
    }

    /** How the crawl words a request that got no answer at all. */
    private static final String REQUEST_FAILED = "request failed: ";

    private static final java.util.regex.Pattern EXCEPTION_NAME =
            java.util.regex.Pattern.compile(
                    "(?:[a-zA-Z_][\\w$]*\\.)+([A-Z][\\w$]*(?:Exception|Error))(?::\\s*|$)");

    /**
     * A failed request's cause without Java's class names: "Connect to https://h:443 failed:
     * Connection refused", "the host name h is not known", rather than the exception's text.
     */
    static String plainFailure(String cause) {
        String text = cause == null ? "" : cause.trim();
        java.util.regex.Matcher m = EXCEPTION_NAME.matcher(text);
        String first = m.find() ? m.group(1) : null;
        String rest = EXCEPTION_NAME.matcher(text).replaceAll("").trim();
        if (rest.endsWith(": getsockopt")) {
            rest = rest.substring(0, rest.length() - ": getsockopt".length());
        }
        if ("UnknownHostException".equals(first)) {
            return Constant.messages.getString("adaptiveSpider.problem.unknownHost", rest);
        }
        if (rest.isEmpty()) {
            return first != null ? first : text;
        }
        return rest;
    }

    /**
     * The https URL to start again at when the start URL (http, default port) sent the crawl to the
     * same host on https, which is another site to the crawl, or {@code null}.
     */
    static String httpsSuggestion(Crawler c, String startUrl) {
        for (Evidence.Node n : c.getEvidence().getNodes()) {
            if (n.reason() != null && n.reason().startsWith("scope: origin")) {
                String twin = httpsTwin(startUrl, n.url());
                if (twin != null) {
                    return twin;
                }
            }
        }
        return null;
    }

    /**
     * {@code location} when it is the start URL's own site on https (an http start URL on the
     * default port, the same host on the default https port), else {@code null}.
     */
    static String httpsTwin(String startUrl, String location) {
        if (startUrl == null || location == null) {
            return null;
        }
        try {
            URI from = new URI(startUrl.trim());
            URI to = new URI(location.trim());
            if (!"http".equalsIgnoreCase(from.getScheme())
                    || !"https".equalsIgnoreCase(to.getScheme())
                    || from.getHost() == null
                    || to.getHost() == null
                    || to.getRawUserInfo() != null
                    || (from.getPort() != -1 && from.getPort() != 80)
                    || (to.getPort() != -1 && to.getPort() != 443)
                    || !from.getHost()
                            .toLowerCase(Locale.ROOT)
                            .equals(to.getHost().toLowerCase(Locale.ROOT))) {
                return null;
            }
            return to.toString();
        } catch (java.net.URISyntaxException e) {
            return null;
        }
    }

    // ---------------------------------------------------------------- Quick Start

    /**
     * Offers the Adaptive Spider as one of the spiders of Quick Start's Automated Scan, through
     * Quick Start's own interface for them. It runs only when the user picks it there: it is added
     * after the spiders the other add-ons offer, so never the default, and not at all when no other
     * spider is offered (Quick Start would then pick it by itself).
     */
    private void offerInQuickStart() {
        try {
            Extension qs =
                    Control.getSingleton().getExtensionLoader().getExtension("ExtensionQuickStart");
            if (qs == null) {
                return;
            }
            ClassLoader loader = qs.getClass().getClassLoader();
            Class<?> type = Class.forName(QUICK_START_OPTION, false, loader);
            Method add = qs.getClass().getMethod("addModernSpiderOption", type);
            Object option =
                    Proxy.newProxyInstance(
                            loader, new Class<?>[] {type}, new QuickStartOption(this));
            // After the spiders the other add-ons queued while they hooked.
            EventQueue.invokeLater(
                    () -> {
                        try {
                            if (quickStartSpiders(qs) < 1) {
                                LOGGER.info(
                                        "Adaptive Spider not offered in Quick Start: no other spider is offered there to be the default.");
                                return;
                            }
                            add.invoke(qs, option);
                            quickStart = qs;
                            quickStartOption = option;
                        } catch (ReflectiveOperationException | RuntimeException e) {
                            LOGGER.warn(
                                    "Adaptive Spider not offered in Quick Start: {}", e.toString());
                        }
                    });
        } catch (ClassNotFoundException | NoSuchMethodException | RuntimeException e) {
            LOGGER.debug("Quick Start not offered the Adaptive Spider: {}", e.toString());
        }
    }

    /** How many spiders Quick Start offers, or 0 if it cannot be told. */
    private static int quickStartSpiders(Extension qs) {
        try {
            java.lang.reflect.Field f = qs.getClass().getDeclaredField("modernSpiderPanel");
            f.setAccessible(true);
            Object panel = f.get(qs);
            if (panel == null) {
                return 0;
            }
            return (Integer) panel.getClass().getMethod("getOptionCount").invoke(panel);
        } catch (ReflectiveOperationException | RuntimeException e) {
            return 0;
        }
    }

    private void withdrawFromQuickStart() {
        Extension qs = quickStart;
        Object option = quickStartOption;
        quickStart = null;
        quickStartOption = null;
        if (qs == null || option == null) {
            return;
        }
        try {
            Class<?> type =
                    Class.forName(QUICK_START_OPTION, false, qs.getClass().getClassLoader());
            qs.getClass().getMethod("removeModernSpiderOption", type).invoke(qs, option);
        } catch (ReflectiveOperationException | RuntimeException e) {
            LOGGER.debug("Adaptive Spider not withdrawn from Quick Start: {}", e.toString());
        }
    }

    /**
     * Starts the scan Quick Start's Automated Scan asks for: as the guest, read only whatever the
     * options say (Quick Start asks nothing about changes), in a browser when Quick Start's chosen
     * browser is Chrome or Edge.
     *
     * @return the scan id, or -1 if it did not start (the user is told why).
     */
    int startFromQuickStart(String url, String browserId) {
        try {
            String start = url;
            if (!EventQueue.isDispatchThread()) {
                String https = httpsTwin(url, redirectOf(url));
                if (https != null) {
                    output(
                            Constant.messages.getString(
                                    "adaptiveSpider.output.quickstart.https", url, https));
                    start = https;
                }
            }
            boolean browser = wantsBrowser(browserId, param.isBrowserByDefault());
            if (browser) {
                try {
                    param.browserOptions();
                } catch (IllegalArgumentException e) {
                    output(
                            Constant.messages.getString(
                                    "adaptiveSpider.output.quickstart.noBrowser", e.getMessage()));
                    browser = false;
                }
            }
            return startFromDesktop(
                    new ScanRequest(
                            start,
                            null,
                            List.of(),
                            true,
                            0,
                            0,
                            -1,
                            null,
                            0,
                            ActionPolicy.DEFAULT,
                            browser,
                            false));
        } catch (RuntimeException e) {
            LOGGER.warn("Adaptive Spider not started from Quick Start: {}", e.toString(), e);
            String message =
                    Constant.messages.getString(
                            "adaptiveSpider.error.quickStart",
                            e instanceof IllegalArgumentException ? e.getMessage() : e.toString());
            output(message);
            if (hasView()) {
                EventQueue.invokeLater(() -> View.getSingleton().showWarningDialog(message));
            }
            return -1;
        }
    }

    /** Whether Quick Start's browser choice runs pages in a browser the crawl can drive. */
    static boolean wantsBrowser(String browserId, boolean byDefault) {
        if (browserId == null || browserId.isBlank()) {
            return byDefault;
        }
        String id = browserId.toLowerCase(Locale.ROOT);
        return id.contains("chrome") || id.contains("chromium") || id.contains("edge");
    }

    /** The Location of the start URL's redirect, or {@code null} (one request, not followed). */
    private static String redirectOf(String url) {
        try {
            HttpMessage msg = new HttpMessage(new org.apache.commons.httpclient.URI(url, true));
            HttpSender sender = new HttpSender(HttpSender.ADAPTIVE_SPIDER_INITIATOR);
            // One look at where the start URL leads: it keeps no cookie and changes no session.
            sender.setUseGlobalState(false);
            sender.setUseCookies(false);
            sender.setFollowRedirect(false);
            sender.setMaxRetriesOnIOError(0);
            sender.sendAndReceive(msg, false);
            int status = msg.getResponseHeader().getStatusCode();
            if (status >= 300 && status < 400) {
                return msg.getResponseHeader().getHeader("Location");
            }
        } catch (Exception e) {
            LOGGER.debug("No redirect read from {}: {}", url, e.toString());
        }
        return null;
    }

    /**
     * The Adaptive Spider as one of Quick Start's spiders: answers Quick Start's {@code
     * ModernSpiderOption} calls (name, start, stop, running) by name, so this class needs no
     * compile-time link to the add-on.
     */
    static final class QuickStartOption implements InvocationHandler {

        private final ExtensionAdaptiveSpider extension;
        private volatile int scanId = -1;

        QuickStartOption(ExtensionAdaptiveSpider extension) {
            this.extension = extension;
        }

        static String name() {
            return Constant.messages.getString("adaptiveSpider.quickstart.name");
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) {
            switch (method.getName()) {
                case "getName", "toString":
                    return name();
                case "startScan":
                    if (args != null && args.length > 0 && args[0] != null) {
                        String browserId =
                                args.length > 1 && args[1] != null ? args[1].toString() : null;
                        scanId = extension.startFromQuickStart(args[0].toString(), browserId);
                    }
                    return null;
                case "stopScan":
                    int id = scanId;
                    if (id >= 0) {
                        extension.getController().stopScan(id);
                    }
                    return null;
                case "isRunning":
                    return isRunning();
                case "hashCode":
                    return System.identityHashCode(proxy);
                case "equals":
                    return args != null && args.length == 1 && proxy == args[0];
                default:
                    return defaultValue(method.getReturnType());
            }
        }

        boolean isRunning() {
            int id = scanId;
            if (id < 0) {
                return false;
            }
            AdaptiveSpiderScan scan = extension.getController().getScan(id);
            return scan != null && scan.isRunning();
        }

        private static Object defaultValue(Class<?> type) {
            if (type == boolean.class) {
                return Boolean.FALSE;
            }
            if (type == int.class) {
                return 0;
            }
            if (type == long.class) {
                return 0L;
            }
            return null;
        }
    }

    // ---------------------------------------------------------------- helpers

    private void output(String line) {
        LOGGER.info(line);
        if (hasView()) {
            View.getSingleton().getOutputPanel().appendAsync(line + "\n");
        }
    }

    /** The anti-CSRF token names configured in ZAP are dropped from dedup keys too. */
    private static List<String> droppedNames() {
        List<String> names = new ArrayList<>();
        try {
            org.zaproxy.zap.extension.anticsrf.ExtensionAntiCSRF csrf =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension(
                                    org.zaproxy.zap.extension.anticsrf.ExtensionAntiCSRF.class);
            if (csrf != null) {
                names.addAll(csrf.getAntiCsrfTokenNames());
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Token names not available: {}", e.getMessage());
        }
        return names;
    }

    /**
     * Keeps every message as a Spider history entry (in the Sites tree, passive scan and HAR
     * export), adding it to the tree on the EDT as the core API does.
     */
    private static MessageSink historySink() {
        return (HttpMessage msg) -> {
            HistoryReference ref;
            try {
                ref =
                        new HistoryReference(
                                Model.getSingleton().getSession(),
                                HistoryReference.TYPE_SPIDER,
                                msg);
            } catch (Exception e) {
                LOGGER.warn(
                        "Could not keep {}: {}", msg.getRequestHeader().getURI(), e.getMessage());
                return -1;
            }
            ExtensionHistory history =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension(ExtensionHistory.class);
            EventQueue.invokeLater(
                    () -> {
                        try {
                            if (history != null) {
                                history.addHistory(ref);
                            }
                            Model.getSingleton().getSession().getSiteTree().addPath(ref, msg);
                        } catch (RuntimeException e) {
                            // One message the tree could not take must not stop the others.
                            LOGGER.warn(
                                    "Could not show {}: {}",
                                    msg.getRequestHeader().getURI(),
                                    e.toString());
                        }
                    });
            return ref.getHistoryId();
        };
    }

    @Override
    public void sessionChanged(Session session) {
        if (resultsPanel != null) {
            EventQueue.invokeLater(() -> resultsPanel.reset());
        }
    }

    @Override
    public void sessionAboutToChange(Session session) {
        controller.removeAllScans();
    }

    @Override
    public void sessionScopeChanged(Session session) {}

    @Override
    public void sessionModeChanged(Control.Mode mode) {
        if (mode == Control.Mode.safe) {
            controller.stopAllScans();
        }
        if (resultsPanel != null) {
            EventQueue.invokeLater(() -> resultsPanel.sessionModeChanged(mode));
        }
    }
}
