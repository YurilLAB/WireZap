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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import net.sf.json.JSONObject;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.Crawler;
import org.zaproxy.zap.extension.adaptivespider.crawl.Evidence;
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

    private static final String VIEW_STATUS = "status";
    private static final String VIEW_SCAN_STATE = "scanState";
    private static final String VIEW_SCANS = "scans";
    private static final String VIEW_STATES = "states";
    private static final String VIEW_GAPS = "gaps";
    private static final String VIEW_ACCESS_MATRIX = "accessMatrix";
    private static final String VIEW_SKIPPED_ACTIONS = "skippedActions";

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
    private static final String PARAM_SCAN_ID = "scanId";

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
                            PARAM_CHANGE_ALLOWLIST
                        }));
        for (String action :
                new String[] {ACTION_STOP, ACTION_PAUSE, ACTION_RESUME, ACTION_REMOVE_SCAN}) {
            addApiAction(new ApiAction(action, new String[] {PARAM_SCAN_ID}));
        }
        addApiAction(new ApiAction(ACTION_REMOVE_ALL_SCANS));
        addApiView(new ApiView(VIEW_SCANS));
        for (String view :
                new String[] {
                    VIEW_STATUS,
                    VIEW_SCAN_STATE,
                    VIEW_STATES,
                    VIEW_GAPS,
                    VIEW_ACCESS_MATRIX,
                    VIEW_SKIPPED_ACTIONS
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
            default:
                throw new ApiException(ApiException.Type.BAD_ACTION);
        }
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
                            actionPolicy(params, extension.getParam())));
        } catch (IllegalArgumentException e) {
            // The message says why (bad URL, duplicate user, Forced User Mode...).
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        }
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
                ActionPolicy policy = c.getConfig().getActionPolicy();
                st.put("actionMode", policy.getMode().getId());
                st.put("changeAllowlist", String.join("\n", policy.getChangeAllowlist()));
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
