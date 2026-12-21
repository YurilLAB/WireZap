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
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.Canonicalizer;
import org.zaproxy.zap.extension.adaptivespider.crawl.Crawler;
import org.zaproxy.zap.extension.users.ExtensionUserManagement;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.view.StandardFieldsDialog;

/** Start URL, context, users, budgets and what the crawl may change, for one scan. */
@SuppressWarnings("serial")
class AdaptiveSpiderDialog extends StandardFieldsDialog {

    private static final long serialVersionUID = 1L;

    private static final Logger LOGGER = LogManager.getLogger(AdaptiveSpiderDialog.class);

    static final String FIELD_URL = "adaptiveSpider.dialog.url";
    static final String FIELD_CONTEXT = "adaptiveSpider.dialog.context";
    static final String FIELD_USERS = "adaptiveSpider.dialog.users";
    static final String FIELD_USERS_HINT = "adaptiveSpider.dialog.usersHint";
    static final String FIELD_GUEST = "adaptiveSpider.dialog.guest";
    static final String FIELD_MINUTES = "adaptiveSpider.dialog.minutes";
    static final String FIELD_REQUESTS = "adaptiveSpider.dialog.requests";
    static final String FIELD_READ_ONLY = "adaptiveSpider.dialog.readOnly";
    static final String FIELD_CHANGES_WARNING = "adaptiveSpider.dialog.changesWarning";
    static final String FIELD_ALLOWLIST = "adaptiveSpider.dialog.allowlist";
    static final String FIELD_BROWSER = "adaptiveSpider.dialog.browser";
    static final String FIELD_FROM_SESSION = "adaptiveSpider.dialog.fromSession";
    static final String FIELD_NO_SCRIPT_READER = "adaptiveSpider.dialog.noScriptReader";

    /** The width the read-only warning wraps at, in pixels before display scaling. */
    private static final int WARNING_WIDTH = 520;

    private final ExtensionAdaptiveSpider extension;
    private final transient List<Context> contexts;
    private final String noContext;
    private boolean started;

    AdaptiveSpiderDialog(Frame owner, ExtensionAdaptiveSpider extension, String url) {
        super(owner, "adaptiveSpider.dialog.title", new Dimension(620, 480));
        this.extension = extension;
        this.contexts = new ArrayList<>(Model.getSingleton().getSession().getContexts());
        this.noContext = Constant.messages.getString("adaptiveSpider.dialog.context.none");
        AdaptiveSpiderParam p = extension.getParam();
        addTextField(FIELD_URL, url == null ? "" : url);
        String noReader = noScriptReader();
        if (noReader != null) {
            addReadOnlyField(FIELD_NO_SCRIPT_READER, noReader, true);
            wrap(getField(FIELD_NO_SCRIPT_READER), noReader);
        }
        // "None" is a real choice: once a context is picked the combo box of the standard dialog
        // could not go back, and a context without the start URL crawls nothing.
        List<String> choices = new ArrayList<>();
        choices.add(noContext);
        for (Context c : contexts) {
            choices.add(c.getName());
        }
        Context only = onlyContextHolding(url, contexts);
        addComboField(FIELD_CONTEXT, choices, only == null ? noContext : only.getName());
        addTextField(FIELD_USERS, "");
        addReadOnlyField(FIELD_USERS_HINT, "", false);
        addCheckBoxField(FIELD_GUEST, true);
        addNumberField(FIELD_MINUTES, 1, 1440, p.getMaxDurationMinutes());
        addNumberField(FIELD_REQUESTS, 1, 10_000_000, p.getMaxRequests());
        addCheckBoxField(FIELD_READ_ONLY, p.getActionMode() == ActionPolicy.Mode.READ_ONLY);
        addReadOnlyField(
                FIELD_CHANGES_WARNING, Constant.messages.getString(FIELD_CHANGES_WARNING), true);
        wrap(getField(FIELD_CHANGES_WARNING), Constant.messages.getString(FIELD_CHANGES_WARNING));
        addMultilineField(FIELD_ALLOWLIST, String.join("\n", p.getChangeAllowlist()));
        addCheckBoxField(FIELD_BROWSER, p.isBrowserByDefault());
        addCheckBoxField(FIELD_FROM_SESSION, false);
        addFieldListener(FIELD_CONTEXT, e -> updateUsersHint());
        updateUsersHint();
        pack();
    }

    /**
     * The warning shown when the reader of scripts is not installed, or {@code null} when it is:
     * without it the crawl reads no script, and the user should know before it starts.
     */
    static String noScriptReader() {
        return Crawler.readsScripts() ? null : Constant.messages.getString(FIELD_NO_SCRIPT_READER);
    }

    /**
     * Lets a read-only field's own text wrap: ZAP's look and feel turns HTML off in labels (so text
     * from a page can never render as HTML), which left this warning cut off at the dialog's edge.
     * The text is escaped, so only the wrapping is HTML.
     */
    static void wrap(java.awt.Component field, String text) {
        if (field instanceof javax.swing.JLabel label) {
            label.putClientProperty("html.disable", null);
            label.setText(
                    "<html><body style='width:"
                            + WARNING_WIDTH
                            + "px'>"
                            + org.apache.commons.text.StringEscapeUtils.escapeHtml4(text)
                            + "</body></html>");
        }
    }

    /**
     * The one context that holds the start URL, to pick it for the user, or {@code null} when none
     * or several do.
     */
    static Context onlyContextHolding(String url, List<Context> contexts) {
        if (url == null || url.isBlank()) {
            return null;
        }
        Context found = null;
        for (Context c : contexts) {
            if (c.isInContext(url)) {
                if (found != null) {
                    return null;
                }
                found = c;
            }
        }
        return found;
    }

    /**
     * Why the start URL cannot be crawled in the context, or {@code null}: a context that does not
     * hold the start URL leaves nothing in scope, and the crawl would end without a request.
     */
    static String startOutsideContext(String url, Context context) {
        if (context == null) {
            return null;
        }
        String requested;
        try {
            requested = new Canonicalizer(List.of()).canonicalize(url).getRequestUrl();
        } catch (Canonicalizer.RejectedUrlException | RuntimeException e) {
            return null; // Reported as a bad URL.
        }
        if (context.isInContext(requested) || context.isInContext(url)) {
            return null;
        }
        return Constant.messages.getString(
                "adaptiveSpider.dialog.error.notInContext", url, context.getName());
    }

    /** The names of the context's users, or an empty list. */
    static List<String> userNames(Context context) {
        List<String> names = new ArrayList<>();
        if (context == null) {
            return names;
        }
        ExtensionUserManagement um =
                Control.getSingleton()
                        .getExtensionLoader()
                        .getExtension(ExtensionUserManagement.class);
        if (um == null) {
            return names;
        }
        for (User u : um.getContextUserAuthManager(context.getId()).getUsers()) {
            names.add(u.getName());
        }
        return names;
    }

    private void updateUsersHint() {
        Context context = selectedContext();
        String hint;
        if (context == null) {
            hint = Constant.messages.getString("adaptiveSpider.dialog.usersHint.noContext");
        } else {
            List<String> names = userNames(context);
            hint =
                    names.isEmpty()
                            ? Constant.messages.getString(
                                    "adaptiveSpider.dialog.usersHint.none", context.getName())
                            : Constant.messages.getString(
                                    "adaptiveSpider.dialog.usersHint.some",
                                    String.join(", ", names));
        }
        setFieldValue(FIELD_USERS_HINT, hint);
    }

    private Context selectedContext() {
        String name = getStringValue(FIELD_CONTEXT);
        if (name == null || name.equals(noContext)) {
            return null;
        }
        for (Context c : contexts) {
            if (c.getName().equals(name)) {
                return c;
            }
        }
        return null;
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
            new Canonicalizer(List.of()).canonicalize(url);
        } catch (Canonicalizer.RejectedUrlException | RuntimeException e) {
            return Constant.messages.getString("adaptiveSpider.dialog.error.badUrl", url);
        }
        String outside = startOutsideContext(url, selectedContext());
        if (outside != null) {
            return outside;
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
        Context context = selectedContext();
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
            if (n.isEmpty()) {
                continue;
            }
            User found = null;
            if (um != null) {
                for (User u : um.getContextUserAuthManager(context.getId()).getUsers()) {
                    if (u.getName().equals(n)) {
                        found = u;
                    }
                }
            }
            if (found == null) {
                List<String> known = userNames(context);
                throw new IllegalArgumentException(
                        known.isEmpty()
                                ? Constant.messages.getString(
                                        "adaptiveSpider.dialog.error.userNoneInContext",
                                        n,
                                        context.getName())
                                : Constant.messages.getString(
                                        "adaptiveSpider.dialog.error.userKnown",
                                        n,
                                        context.getName(),
                                        String.join(", ", known)));
            }
            users.add(found);
        }
        return users;
    }

    /** The dialog stays open, with what the user typed, when the scan did not start. */
    @Override
    protected boolean isHideOnSave() {
        return started;
    }

    @Override
    public void save() {
        started = false;
        try {
            start();
            started = true;
        } catch (IllegalArgumentException e) {
            View.getSingleton().showWarningDialog(this, e.getMessage());
        } catch (RuntimeException e) {
            // Whatever went wrong, say so: a scan that silently never starts looks like a hang.
            LOGGER.error("Adaptive Spider could not start: {}", e.toString(), e);
            View.getSingleton()
                    .showWarningDialog(
                            this,
                            Constant.messages.getString(
                                    "adaptiveSpider.error.startFailed", String.valueOf(e)));
        }
    }

    private void start() {
        extension.startFromDesktop(
                new ScanRequest(
                        getStringValue(FIELD_URL).trim(),
                        selectedContext(),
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
