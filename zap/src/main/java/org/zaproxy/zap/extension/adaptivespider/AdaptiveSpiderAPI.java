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

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import net.sf.json.JSONObject;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.Crawler;
import org.zaproxy.zap.extension.adaptivespider.crawl.Evidence;
import org.zaproxy.zap.extension.adaptivespider.crawl.RiskClass;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;
import org.zaproxy.zap.extension.users.ExtensionUserManagement;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.ApiUtils;

/**
 * The Adaptive Spider API (prefix {@code adaptiveSpider}). Its {@code scan} action is one of only
 * two ways to start the spider (the other is the desktop popup item).
 */
public class AdaptiveSpiderAPI extends ApiImplementor {

    static final String PREFIX = "adaptiveSpider";

    private static final String ACTION_SCAN = "scan";
    private static final String ACTION_STOP = "stop";
    private static final String ACTION_PAUSE = "pause";
    private static final String ACTION_RESUME = "resume";
    private static final String ACTION_REMOVE_SCAN = "removeScan";
    private static final String ACTION_REMOVE_ALL_SCANS = "removeAllScans";
    private static final String ACTION_SEND_OBSERVED = "sendObserved";

    private static final String VIEW_STATUS = "status";
    private static final String VIEW_SCAN_STATE = "scanState";
    private static final String VIEW_SCANS = "scans";
    private static final String VIEW_STATES = "states";
    private static final String VIEW_GAPS = "gaps";
    private static final String VIEW_ACCESS_MATRIX = "accessMatrix";
    private static final String VIEW_SKIPPED_ACTIONS = "skippedActions";
    private static final String VIEW_ATTACK_SURFACE = "attackSurface";

    private static final String PARAM_URL = "url";
    private static final String PARAM_CONTEXT_NAME = "contextName";
    private static final String PARAM_USER_NAMES = "userNames";
    private static final String PARAM_GUEST = "guest";
    private static final String PARAM_MAX_DURATION = "maxDuration";
    private static final String PARAM_MAX_REQUESTS = "maxRequests";
    private static final String PARAM_MAX_DEPTH = "maxDepth";
    private static final String PARAM_SEED = "seed";
    private static final String PARAM_THREADS_PER_HOST = "threadsPerHost";
    private static final String PARAM_ACTION_MODE = "actionMode";
    private static final String PARAM_CHANGE_ALLOWLIST = "changeAllowlist";
    private static final String PARAM_BROWSER = "browser";
    private static final String PARAM_FROM_SESSION = "fromSession";
    private static final String PARAM_SCAN_ID = "scanId";
    private static final String PARAM_CLASSES = "classes";
    private static final String PARAM_IDS = "ids";

    private final ExtensionAdaptiveSpider extension;

    /**
     * @param extension the extension, may be {@code null} (API generation and verification).
     */
    public AdaptiveSpiderAPI(ExtensionAdaptiveSpider extension) {
        this.extension = extension;
        addApiAction(
                new ApiAction(
                        ACTION_SCAN,
                        new String[] {PARAM_URL},
                        new String[] {
                            PARAM_CONTEXT_NAME,
                            PARAM_USER_NAMES,
                            PARAM_GUEST,
                            PARAM_MAX_DURATION,
                            PARAM_MAX_REQUESTS,
                            PARAM_MAX_DEPTH,
                            PARAM_SEED,
                            PARAM_THREADS_PER_HOST,
                            PARAM_ACTION_MODE,
                            PARAM_CHANGE_ALLOWLIST,
                            PARAM_BROWSER,
                            PARAM_FROM_SESSION
                        }));
        for (String action :
                new String[] {ACTION_STOP, ACTION_PAUSE, ACTION_RESUME, ACTION_REMOVE_SCAN}) {
            addApiAction(new ApiAction(action, new String[] {PARAM_SCAN_ID}));
        }
        addApiAction(new ApiAction(ACTION_REMOVE_ALL_SCANS));
        addApiAction(
                new ApiAction(
                        ACTION_SEND_OBSERVED,
                        new String[] {PARAM_SCAN_ID, PARAM_CLASSES},
                        new String[] {PARAM_IDS}));
        addApiView(new ApiView(VIEW_SCANS));
        for (String view :
                new String[] {
                    VIEW_STATUS,
                    VIEW_SCAN_STATE,
                    VIEW_STATES,
                    VIEW_GAPS,
                    VIEW_ACCESS_MATRIX,
                    VIEW_SKIPPED_ACTIONS,
                    VIEW_ATTACK_SURFACE
                }) {
            addApiView(new ApiView(view, new String[] {PARAM_SCAN_ID}));
        }
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        switch (name) {
            case ACTION_SCAN:
                return new ApiResponseElement(ACTION_SCAN, Integer.toString(startScan(params)));
            case ACTION_STOP:
                getScan(params).stopScan();
                return ApiResponseElement.OK;
            case ACTION_PAUSE:
                getScan(params).pauseScan();
                return ApiResponseElement.OK;
            case ACTION_RESUME:
                getScan(params).resumeScan();
                return ApiResponseElement.OK;
            case ACTION_REMOVE_SCAN:
                AdaptiveSpiderScan scan = getScan(params);
                extension.getController().removeScan(scan.getScanId());
                return ApiResponseElement.OK;
            case ACTION_REMOVE_ALL_SCANS:
                extension.getController().removeAllScans();
                return ApiResponseElement.OK;
            case ACTION_SEND_OBSERVED:
                return sendObserved(params);
            default:
                throw new ApiException(ApiException.Type.BAD_ACTION);
        }
    }

    /**
     * Sends observed requests on the caller's authority: the risk classes must be named, and the
     * crawl must have ended.
     */
    private ApiResponse sendObserved(JSONObject params) throws ApiException {
        if (Control.getSingleton().getMode() == Control.Mode.safe) {
            throw new ApiException(ApiException.Type.MODE_VIOLATION);
        }
        AdaptiveSpiderScan scan = getScan(params);
        Set<RiskClass> classes =
                riskClasses(ApiUtils.getNonEmptyStringParam(params, PARAM_CLASSES));
        Crawler crawler = scan.getCrawler();
        Set<Long> ids = observedIds(ApiUtils.getOptionalStringParam(params, PARAM_IDS), crawler);
        if (!crawler.isFinished()) {
            throw new ApiException(ApiException.Type.SCAN_IN_PROGRESS);
        }
        ApiResponseList list = new ApiResponseList(ACTION_SEND_OBSERVED);
        for (Evidence.Authorised a : crawler.sendObserved(classes, ids)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", a.id());
            m.put("sent", a.sent());
            m.put("historyId", a.historyId());
            m.put("status", a.status());
            m.put("outcome", a.outcome());
            list.addItem(new ApiResponseSet<>("request", m));
        }
        return list;
    }

    /** Risk class names, comma-separated, any case; at least one, all known. */
    static Set<RiskClass> riskClasses(String value) throws ApiException {
        Set<RiskClass> classes = EnumSet.noneOf(RiskClass.class);
        for (String part : value.split(",")) {
            String name = part.trim();
            if (name.isEmpty()) {
                continue;
            }
            try {
                classes.add(RiskClass.valueOf(name.toUpperCase(Locale.ROOT)));
            } catch (IllegalArgumentException e) {
                throw new ApiException(
                        ApiException.Type.ILLEGAL_PARAMETER, PARAM_CLASSES + ": " + name);
            }
        }
        if (classes.isEmpty()) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, PARAM_CLASSES);
        }
        return classes;
    }

    /** Observed ids, comma-separated; each must name an observed request of the crawl. */
    private static Set<Long> observedIds(String value, Crawler crawler) throws ApiException {
        Set<Long> ids = new LinkedHashSet<>();
        if (value == null || value.isBlank()) {
            return ids;
        }
        Set<Long> known = new HashSet<>();
        for (Evidence.Observed o : crawler.getEvidence().getObserved()) {
            known.add(o.id());
        }
        for (String part : value.split(",")) {
            String id = part.trim();
            if (id.isEmpty()) {
                continue;
            }
            try {
                long n = Long.parseLong(id);
                if (!known.contains(n)) {
                    throw new ApiException(ApiException.Type.DOES_NOT_EXIST, PARAM_IDS + ": " + id);
                }
                ids.add(n);
            } catch (NumberFormatException e) {
                throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, PARAM_IDS + ": " + id);
            }
        }
        return ids;
    }

    private int startScan(JSONObject params) throws ApiException {
        if (Control.getSingleton().getMode() == Control.Mode.safe) {
            throw new ApiException(ApiException.Type.MODE_VIOLATION);
        }
        String url = ApiUtils.getNonEmptyStringParam(params, PARAM_URL);
        Context context = null;
        String contextName = ApiUtils.getOptionalStringParam(params, PARAM_CONTEXT_NAME);
        if (contextName != null && !contextName.isEmpty()) {
            context = ApiUtils.getContextByName(params, PARAM_CONTEXT_NAME);
        }
        if (Control.getSingleton().getMode() == Control.Mode.protect
                && !Model.getSingleton().getSession().isInScope(url)) {
            throw new ApiException(ApiException.Type.MODE_VIOLATION);
        }
        List<User> users = new ArrayList<>();
        String userNames = ApiUtils.getOptionalStringParam(params, PARAM_USER_NAMES);
        if (userNames != null && !userNames.isBlank()) {
            if (context == null) {
                throw new ApiException(ApiException.Type.MISSING_PARAMETER, PARAM_CONTEXT_NAME);
            }
            ExtensionUserManagement um =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension(ExtensionUserManagement.class);
            if (um == null) {
                throw new ApiException(
                        ApiException.Type.NO_IMPLEMENTOR, ExtensionUserManagement.NAME);
            }
            for (String n : userNames.split(",")) {
                String userName = n.trim();
                if (userName.isEmpty()) {
                    continue;
                }
                User found = null;
                for (User u : um.getContextUserAuthManager(context.getId()).getUsers()) {
                    if (u.getName().equals(userName)) {
                        found = u;
                        break;
                    }
                }
                if (found == null) {
                    throw new ApiException(ApiException.Type.USER_NOT_FOUND, userName);
                }
                users.add(found);
            }
        }
        boolean guest = booleanParam(params, PARAM_GUEST, true);
        if (!guest && users.isEmpty()) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, PARAM_GUEST);
        }
        Long seed = null;
        String seedValue = ApiUtils.getOptionalStringParam(params, PARAM_SEED);
        if (seedValue != null && !seedValue.isBlank()) {
            try {
                seed = Long.parseLong(seedValue.trim());
            } catch (NumberFormatException e) {
                throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, PARAM_SEED);
            }
        }
        try {
            return extension.startScan(
                    new ScanRequest(
                            url,
                            context,
                            users,
                            guest,
                            positive(params, PARAM_MAX_DURATION),
                            positive(params, PARAM_MAX_REQUESTS),
                            depth(params),
                            seed,
                            positive(params, PARAM_THREADS_PER_HOST),
                            actionPolicy(params, extension.getParam()),
                            optionalBoolean(params, PARAM_BROWSER),
                            Boolean.TRUE.equals(optionalBoolean(params, PARAM_FROM_SESSION))));
        } catch (IllegalArgumentException e) {
            // The message says why (bad URL, duplicate user, Forced User Mode...).
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        }
    }

    /** A true/false parameter, or {@code null} when not given. */
    private static Boolean optionalBoolean(JSONObject params, String name) throws ApiException {
        String v = ApiUtils.getOptionalStringParam(params, name);
        if (v == null || v.isBlank()) {
            return null;
        }
        if ("true".equalsIgnoreCase(v.trim())) {
            return Boolean.TRUE;
        }
        if ("false".equalsIgnoreCase(v.trim())) {
            return Boolean.FALSE;
        }
        throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, name);
    }

    /**
     * The scan's action policy from {@code actionMode} and {@code changeAllowlist} (one regex per
     * line), each falling back to the options' default; {@code null} when neither is given.
     */
    static ActionPolicy actionPolicy(JSONObject params, AdaptiveSpiderParam defaults)
            throws ApiException {
        String mode = ApiUtils.getOptionalStringParam(params, PARAM_ACTION_MODE);
        String allowlist = ApiUtils.getOptionalStringParam(params, PARAM_CHANGE_ALLOWLIST);
        boolean hasMode = mode != null && !mode.isBlank();
        boolean hasAllowlist = allowlist != null && !allowlist.isBlank();
        if (!hasMode && !hasAllowlist) {
            return null;
        }
        ActionPolicy.Mode m;
        try {
            m = hasMode ? ActionPolicy.Mode.of(mode) : defaults.getActionMode();
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, PARAM_ACTION_MODE);
        }
        try {
            return ActionPolicy.of(
                    m,
                    hasAllowlist
                            ? ActionPolicy.splitPatterns(allowlist)
                            : defaults.getChangeAllowlist());
        } catch (IllegalArgumentException e) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER,
                    PARAM_CHANGE_ALLOWLIST + ": " + e.getMessage());
        }
    }

    /** Accepts true/false (any case); anything else is an illegal parameter. */
    static boolean booleanParam(JSONObject params, String name, boolean fallback)
            throws ApiException {
        String v = ApiUtils.getOptionalStringParam(params, name);
        if (v == null || v.isBlank()) {
            return fallback;
        }
        switch (v.trim().toLowerCase(Locale.ROOT)) {
            case "true":
                return true;
            case "false":
                return false;
            default:
                throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, name);
        }
    }

    private static int positive(JSONObject params, String name) throws ApiException {
        String v = ApiUtils.getOptionalStringParam(params, name);
        if (v == null || v.isBlank()) {
            return 0;
        }
        try {
            int n = Integer.parseInt(v.trim());
            if (n < 1) {
                throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, name);
            }
            return n;
        } catch (NumberFormatException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, name);
        }
    }

    private static int depth(JSONObject params) throws ApiException {
        String v = ApiUtils.getOptionalStringParam(params, PARAM_MAX_DEPTH);
        if (v == null || v.isBlank()) {
            return -1;
        }
        try {
            int n = Integer.parseInt(v.trim());
            if (n < 0) {
                throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, PARAM_MAX_DEPTH);
            }
            return n;
        } catch (NumberFormatException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, PARAM_MAX_DEPTH);
        }
    }

    private AdaptiveSpiderScan getScan(JSONObject params) throws ApiException {
        int id = ApiUtils.getIntParam(params, PARAM_SCAN_ID);
        AdaptiveSpiderScan scan = extension.getController().getScan(id);
        if (scan == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, PARAM_SCAN_ID);
        }
        return scan;
    }

    /**
     * The crawl's attack surface: what it sent (executed, in the Sites tree for the active
     * scanner), what it found and did not send because of its risk class (observed, with the
     * request; the active scanner can test it only once someone authorises it with {@code
     * sendObserved}), and what it found and did not send for any other reason, or sent without
     * getting the page it expected (unverified). Out-of-scope URLs are left out.
     */
    static ApiResponseList attackSurface(Crawler c) {
        ApiResponseList list = new ApiResponseList(VIEW_ATTACK_SURFACE);
        for (Evidence.Node n : c.getEvidence().getNodes()) {
            if (n.reason() != null && n.reason().startsWith("scope")) {
                continue;
            }
            boolean sent = n.historyId() >= 0 || n.status() > 0;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("state", sent && n.verified() ? "executed" : "unverified");
            m.put("id", n.id());
            m.put("identity", n.identity());
            m.put("method", n.method());
            m.put("url", n.url());
            m.put("sent", sent);
            m.put("status", n.status());
            m.put("historyId", n.historyId());
            m.put("reason", n.reason());
            m.put("activeScan", n.historyId() >= 0 ? "inSitesTree" : "notInSitesTree");
            list.addItem(new ApiResponseSet<>("node", m));
        }
        for (Evidence.Observed o : c.getEvidence().getObserved()) {
            Evidence.Authorised a = c.getEvidence().getAuthorised(o.id());
            boolean sent = a != null && a.sent();
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("state", sent ? "executed" : "observed");
            m.put("observedId", o.id());
            m.put("identity", o.identity());
            m.put("method", o.method());
            m.put("url", o.url());
            m.put("contentType", o.contentType());
            m.put("body", o.body());
            m.put("riskClass", o.riskClass());
            m.put("reason", o.reason());
            m.put("foundOn", o.foundOn());
            m.put("form", o.form());
            m.put("sent", sent);
            m.put("status", sent ? a.status() : 0);
            m.put("historyId", sent ? a.historyId() : -1);
            m.put("authorisation", a == null ? "" : a.outcome());
            m.put("activeScan", sent && a.historyId() >= 0 ? "inSitesTree" : "needsAuthorisation");
            list.addItem(new ApiResponseSet<>("observed", m));
        }
        return list;
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        if (VIEW_SCANS.equals(name)) {
            ApiResponseList list = new ApiResponseList(name);
            for (AdaptiveSpiderScan s : extension.getController().getAllScans()) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("id", s.getScanId());
                m.put("url", s.getStartUrl());
                m.put("state", s.getState().name());
                m.put("progress", s.getProgress());
                m.put("seed", s.getCrawler().getSeed());
                list.addItem(new ApiResponseSet<>("scan", m));
            }
            return list;
        }
        AdaptiveSpiderScan scan = getScan(params);
        Crawler c = scan.getCrawler();
        switch (name) {
            case VIEW_STATUS:
                return new ApiResponseElement(name, Integer.toString(scan.getProgress()));
            case VIEW_SCAN_STATE:
                Map<String, Object> st = new LinkedHashMap<>();
                st.put("state", scan.getState().name());
                st.put("seed", c.getSeed());
                st.put("requests", c.getRequestCount());
                st.put("states", c.getStateCount());
                st.put("elapsedMillis", c.getElapsedMillis());
                st.put(
                        "stopReason",
                        c.getStopReason() == null ? "" : c.getStopReason().getApiName());
                st.put("formsSubmitted", c.getFormsSubmitted());
                st.put("formsAccepted", c.getFormsAccepted());
                st.put("softNotFound", c.getSoftNotFoundCount());
                st.put("sessionChecks", c.getSessionChecks());
                st.put("sessionLost", c.getSessionLostCount());
                st.put("reauthentications", c.getReauthentications());
                st.put("signIns", c.getPreparedSignIns());
                List<Evidence.Observed> observed = c.getEvidence().getObserved();
                int authorised = 0;
                for (Evidence.Observed o : observed) {
                    Evidence.Authorised a = c.getEvidence().getAuthorised(o.id());
                    if (a != null && a.sent()) {
                        authorised++;
                    }
                }
                st.put("observed", observed.size());
                st.put("authorisedSent", authorised);
                ActionPolicy policy = c.getConfig().getActionPolicy();
                st.put("actionMode", policy.getMode().getId());
                st.put("changeAllowlist", String.join("\n", policy.getChangeAllowlist()));
                st.put("browser", c.getConfig().getBrowser() != null);
                for (Map.Entry<String, Object> e : c.getBrowserStats().entrySet()) {
                    st.put(
                            "browser"
                                    + Character.toUpperCase(e.getKey().charAt(0))
                                    + e.getKey().substring(1),
                            e.getValue());
                }
                st.put("fromSession", !c.getSessionStats().isEmpty());
                for (Map.Entry<String, Object> e : c.getSessionStats().entrySet()) {
                    st.put(
                            "session"
                                    + Character.toUpperCase(e.getKey().charAt(0))
                                    + e.getKey().substring(1),
                            e.getValue());
                }
                return new ApiResponseSet<>(name, st);
            case VIEW_STATES:
                ApiResponseList states = new ApiResponseList(name);
                for (Evidence.Node n : c.getEvidence().getNodes()) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", n.id());
                    m.put("identity", n.identity());
                    m.put("method", n.method());
                    m.put("url", n.url());
                    m.put("template", n.template());
                    m.put("status", n.status());
                    m.put("shape", n.shape());
                    m.put("historyId", n.historyId());
                    m.put("source", n.source());
                    m.put("depth", n.depth());
                    m.put("verified", n.verified());
                    m.put("reason", n.reason());
                    m.put("parentId", n.parentId());
                    states.addItem(new ApiResponseSet<>("state", m));
                }
                return states;
            case VIEW_GAPS:
                ApiResponseList gaps = new ApiResponseList(name);
                for (Evidence.Gap g : c.getEvidence().getGaps()) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("kind", g.kind());
                    m.put("identity", g.identity());
                    m.put("target", g.target());
                    m.put("reason", g.reason());
                    m.put("count", g.count());
                    gaps.addItem(new ApiResponseSet<>("gap", m));
                }
                return gaps;
            case VIEW_ACCESS_MATRIX:
                ApiResponseList rows = new ApiResponseList(name);
                for (Evidence.AccessRow r : c.getEvidence().getAccessMatrix()) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("url", r.url());
                    m.put("method", r.method());
                    m.put("cells", new LinkedHashMap<>(r.cells()));
                    rows.addItem(new ApiResponseSet<>("route", m));
                }
                return rows;
            case VIEW_ATTACK_SURFACE:
                return attackSurface(c);
            case VIEW_SKIPPED_ACTIONS:
                ApiResponseList skipped = new ApiResponseList(name);
                for (Evidence.SkippedAction a : c.getEvidence().getSkippedActions()) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("identity", a.identity());
                    m.put("url", a.url());
                    m.put("method", a.method());
                    m.put("riskClass", a.riskClass());
                    m.put("reason", a.reason());
                    m.put("foundOn", a.foundOn());
                    skipped.addItem(new ApiResponseSet<>("action", m));
                }
                return skipped;
            default:
                throw new ApiException(ApiException.Type.BAD_VIEW);
        }
    }
}
