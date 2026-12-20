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
package org.zaproxy.zap.extension.help;

import java.util.List;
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

    private static final String PREFIX = "wirezap.walkthrough.";

    static List<WalkthroughStep> steps() {
        I18N messages = Constant.messages;
        String tools = messages.getString("menu.tools");
        String options = messages.getString("menu.tools.options");
        String settings = path(tools, options);
        String report = messages.getString("menu.report");
        String review = messages.getString("wirezap.reportreview.title");
        // The practice desktop includes the bundled Call Home add-on even if it was uninstalled.
        String privacyPanel = label(messages, "callhome.optionspanel.name", "callhome.name");
        String telemetry =
                label(messages, "callhome.optionspanel.label.telenabled", "callhome.telemetry");

        return List.of(
                step(messages, "options", tools, options),
                step(
                        messages,
                        "appearance",
                        path(settings, messages.getString("view.options.title")),
                        messages.getString("view.options.label.lookandfeel").strip()),
                step(messages, "privacy", path(settings, privacyPanel), telemetry),
                step(
                        messages,
                        "history",
                        messages.getString("history.panel.title"),
                        messages.getString("history.filter.button.filter")),
                step(messages, "report", messages.getString(PREFIX + "menubar"), report),
                step(messages, "summary", report, messages.getString("wirezap.alertsummary.menu")),
                step(messages, "review", report, messages.getString("wirezap.reportreview.menu")),
                reviewStep(messages, review, "open"),
                reviewStep(messages, review, "protect"),
                reviewStep(messages, review, "find"),
                reviewStep(messages, review, "redact"),
                reviewStep(messages, review, "redactall"),
                reviewStep(messages, review, "undo"),
                reviewStep(messages, review, "redo"),
                reviewStep(messages, review, "save"),
                reviewStep(messages, review, "savepdf"),
                reviewStep(messages, review, "copypdf"),
                reviewStep(messages, review, "emailpdf"),
                reviewStep(messages, review, "recover"));
    }

    /** Joins a menu path with the translated separator and order. */
    static String path(String parent, String child) {
        return Constant.messages.getString(PREFIX + "path", parent, child);
    }

    private static String label(I18N messages, String addOnKey, String fallback) {
        return messages.containsKey(addOnKey)
                ? messages.getString(addOnKey)
                : messages.getString(PREFIX + fallback);
    }

    private static WalkthroughStep reviewStep(I18N messages, String location, String id) {
        return step(messages, id, location, messages.getString("wirezap.reportreview." + id));
    }

    private static WalkthroughStep step(I18N messages, String id, String location, String control) {
        String key = PREFIX + "step." + id + ".";
        return new WalkthroughStep(
                location,
                control,
                messages.getString(key + "instruction"),
                messages.getString(key + "preview"),
                messages.getString(key + "result"),
                messages.containsKey(key + "selection")
                        ? messages.getString(key + "selection")
                        : "");
    }
}
