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

import java.awt.Dimension;
import java.awt.Frame;
import java.util.ArrayList;
import java.util.List;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.users.ExtensionUserManagement;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.view.StandardFieldsDialog;

/** Start URL, context, users, budgets and what the crawl may change, for one scan. */
@SuppressWarnings("serial")
class AdaptiveSpiderDialog extends StandardFieldsDialog {

    private static final long serialVersionUID = 1L;

    private static final String FIELD_URL = "adaptiveSpider.dialog.url";
    private static final String FIELD_CONTEXT = "adaptiveSpider.dialog.context";
    private static final String FIELD_USERS = "adaptiveSpider.dialog.users";
    private static final String FIELD_GUEST = "adaptiveSpider.dialog.guest";
    private static final String FIELD_MINUTES = "adaptiveSpider.dialog.minutes";
    private static final String FIELD_REQUESTS = "adaptiveSpider.dialog.requests";
    private static final String FIELD_READ_ONLY = "adaptiveSpider.dialog.readOnly";
    private static final String FIELD_CHANGES_WARNING = "adaptiveSpider.dialog.changesWarning";
    private static final String FIELD_ALLOWLIST = "adaptiveSpider.dialog.allowlist";
    private static final String FIELD_BROWSER = "adaptiveSpider.dialog.browser";
    private static final String FIELD_FROM_SESSION = "adaptiveSpider.dialog.fromSession";

    private final ExtensionAdaptiveSpider extension;

    AdaptiveSpiderDialog(Frame owner, ExtensionAdaptiveSpider extension, String url) {
        super(owner, "adaptiveSpider.dialog.title", new Dimension(560, 420));
        this.extension = extension;
        AdaptiveSpiderParam p = extension.getParam();
        addTextField(FIELD_URL, url);
        addContextSelectField(FIELD_CONTEXT, null);
        addTextField(FIELD_USERS, "");
        addCheckBoxField(FIELD_GUEST, true);
        addNumberField(FIELD_MINUTES, 1, 1440, p.getMaxDurationMinutes());
        addNumberField(FIELD_REQUESTS, 1, 10_000_000, p.getMaxRequests());
        addCheckBoxField(FIELD_READ_ONLY, p.getActionMode() == ActionPolicy.Mode.READ_ONLY);
        addReadOnlyField(
                FIELD_CHANGES_WARNING, Constant.messages.getString(FIELD_CHANGES_WARNING), true);
        addMultilineField(FIELD_ALLOWLIST, String.join("\n", p.getChangeAllowlist()));
        addCheckBoxField(FIELD_BROWSER, p.isBrowserByDefault());
        addCheckBoxField(FIELD_FROM_SESSION, false);
        pack();
    }

    @Override
    public String getSaveButtonText() {
        return Constant.messages.getString("adaptiveSpider.dialog.start");
    }

    /** Changes are opt-in: with Read only off, asks before the crawl submits forms. */
    @Override
    protected boolean validateFieldsCustomMessage() {
        if (getBoolValue(FIELD_READ_ONLY)) {
            return true;
        }
        return View.getSingleton()
                        .showConfirmDialog(
                                this,
                                Constant.messages.getString("adaptiveSpider.dialog.confirmChanges"))
                == javax.swing.JOptionPane.OK_OPTION;
    }

    @Override
    public String validateFields() {
        String url = getStringValue(FIELD_URL).trim();
        if (url.isEmpty()) {
            return Constant.messages.getString("adaptiveSpider.dialog.error.url");
        }
        try {
            new org.zaproxy.zap.extension.adaptivespider.crawl.Canonicalizer(List.of())
                    .canonicalize(url);
        } catch (org.zaproxy.zap.extension.adaptivespider.crawl.Canonicalizer.RejectedUrlException
                | RuntimeException e) {
            return Constant.messages.getString("adaptiveSpider.dialog.error.badUrl", url);
        }
        try {
            policy();
        } catch (IllegalArgumentException e) {
            return Constant.messages.getString(
                    "adaptiveSpider.dialog.error.allowlist",
                    e.getCause() instanceof java.util.regex.PatternSyntaxException pse
                            ? pse.getPattern()
                            : e.getMessage());
        }
        try {
            List<User> users = users();
            if (!getBoolValue(FIELD_GUEST) && users.isEmpty()) {
                return Constant.messages.getString("adaptiveSpider.error.noIdentity");
            }
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
        return null;
    }

    /** The scan's action policy: read only, or changes limited to the allowlist (if any). */
    private ActionPolicy policy() {
        return ActionPolicy.of(
                getBoolValue(FIELD_READ_ONLY)
                        ? ActionPolicy.Mode.READ_ONLY
                        : ActionPolicy.Mode.READ_AND_CHANGE,
                ActionPolicy.splitPatterns(getStringValue(FIELD_ALLOWLIST)));
    }

    private List<User> users() {
        List<User> users = new ArrayList<>();
        String names = getStringValue(FIELD_USERS).trim();
        if (names.isEmpty()) {
            return users;
        }
        Context context = getContextValue(FIELD_CONTEXT);
        if (context == null) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("adaptiveSpider.dialog.error.context"));
        }
        ExtensionUserManagement um =
                Control.getSingleton()
                        .getExtensionLoader()
                        .getExtension(ExtensionUserManagement.class);
        for (String name : names.split(",")) {
            String n = name.trim();
            User found = null;
            if (um != null) {
                for (User u : um.getContextUserAuthManager(context.getId()).getUsers()) {
                    if (u.getName().equals(n)) {
                        found = u;
                    }
                }
            }
            if (found == null) {
                throw new IllegalArgumentException(
                        Constant.messages.getString("adaptiveSpider.dialog.error.user", n));
            }
            users.add(found);
        }
        return users;
    }

    @Override
    public void save() {
        try {
            start();
        } catch (IllegalArgumentException e) {
            View.getSingleton().showWarningDialog(this, e.getMessage());
        }
    }

    private void start() {
        extension.startScan(
                new ScanRequest(
                        getStringValue(FIELD_URL).trim(),
                        getContextValue(FIELD_CONTEXT),
                        users(),
                        getBoolValue(FIELD_GUEST),
                        getIntValue(FIELD_MINUTES),
                        getIntValue(FIELD_REQUESTS),
                        -1,
                        null,
                        0,
                        policy(),
                        getBoolValue(FIELD_BROWSER),
                        getBoolValue(FIELD_FROM_SESSION)));
    }
}
