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
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.view.View;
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
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.Stats;

/**
 * WireZap's Adaptive Spider: a state-, identity- and risk-aware crawler next to the Traditional,
 * AJAX and Client spiders. Opt-in only: it is started only by the {@code
 * adaptiveSpider/action/scan} API action and by the "Adaptive Spider..." popup item; nothing else
 * starts it.
 */
public class ExtensionAdaptiveSpider extends ExtensionAdaptor implements SessionChangedListener {

    public static final String NAME = "ExtensionAdaptiveSpider";

    /** Prefix of the statistics: {@code stats.adaptiveSpider.<counter>}. */
    public static final String STATS_PREFIX = "stats.adaptiveSpider.";

    private static final Logger LOGGER = LogManager.getLogger(ExtensionAdaptiveSpider.class);
    private static final SecureRandom SEEDS = new SecureRandom();

    private AdaptiveSpiderParam param;
    private AdaptiveSpiderController controller;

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
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        controller.stopAllScans();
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
        return new AdaptiveSpiderScan(crawler, request.url(), this::scanEnded);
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

    private void scanEnded(AdaptiveSpiderScan scan) {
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
    }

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
                        if (history != null) {
                            history.addHistory(ref);
                        }
                        Model.getSingleton().getSession().getSiteTree().addPath(ref, msg);
                    });
            return ref.getHistoryId();
        };
    }

    @Override
    public void sessionChanged(Session session) {}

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
    }
}
