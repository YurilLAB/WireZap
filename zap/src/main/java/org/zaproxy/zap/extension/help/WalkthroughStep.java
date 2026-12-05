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
package org.zaproxy.zap.extension.help;

import java.util.List;
import java.util.ResourceBundle;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.I18N;

/** Static practice material. It is independent of the current session and the report on disk. */
record WalkthroughStep(
        String location,
        String control,
        String instruction,
        String preview,
        String result,
        String selection) {

    static List<WalkthroughStep> steps() {
        I18N messages = Constant.messages;
        ResourceBundle copy =
                ResourceBundle.getBundle(
                        "org.zaproxy.zap.extension.help.Walkthrough", messages.getLocal());
        String tools = messages.getString("menu.tools");
        String options = messages.getString("menu.tools.options");
        String settings = tools + " > " + options;
        String report = messages.getString("menu.report");
        String review = messages.getString("wirezap.reportreview.title");
        // The practice desktop includes the bundled Call Home add-on even if it was uninstalled.
        String privacyPanel = label(messages, copy, "callhome.optionspanel.name");
        String telemetry = label(messages, copy, "callhome.optionspanel.label.telenabled");

        return List.of(
                step(copy, "options", tools, options),
                step(
                        copy,
                        "appearance",
                        settings + " > " + messages.getString("view.options.title"),
                        messages.getString("view.options.label.lookandfeel").strip()),
                step(copy, "privacy", settings + " > " + privacyPanel, telemetry),
                step(
                        copy,
                        "history",
                        messages.getString("history.panel.title"),
                        messages.getString("history.filter.button.filter")),
                step(copy, "report", copy.getString("menubar"), report),
                step(copy, "summary", report, messages.getString("wirezap.alertsummary.menu")),
                step(copy, "review", report, messages.getString("wirezap.reportreview.menu")),
                reviewStep(copy, messages, review, "open"),
                reviewStep(copy, messages, review, "protect"),
                reviewStep(copy, messages, review, "redact"),
                reviewStep(copy, messages, review, "redactall"),
                reviewStep(copy, messages, review, "save"),
                reviewStep(copy, messages, review, "savepdf"),
                reviewStep(copy, messages, review, "copypdf"),
                reviewStep(copy, messages, review, "emailpdf"),
                reviewStep(copy, messages, review, "recover"));
    }

    private static String label(I18N messages, ResourceBundle copy, String key) {
        return messages.containsKey(key) ? messages.getString(key) : copy.getString(key);
    }

    private static WalkthroughStep reviewStep(
            ResourceBundle copy, I18N messages, String location, String id) {
        return step(copy, id, location, messages.getString("wirezap.reportreview." + id));
    }

    private static WalkthroughStep step(
            ResourceBundle copy, String id, String location, String control) {
        return new WalkthroughStep(
                location,
                control,
                copy.getString(id + ".instruction"),
                copy.getString(id + ".preview"),
                copy.getString(id + ".result"),
                copy.containsKey(id + ".selection") ? copy.getString(id + ".selection") : "");
    }
}
