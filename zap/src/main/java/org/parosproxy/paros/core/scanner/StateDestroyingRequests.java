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
package org.parosproxy.paros.core.scanner;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.apache.commons.configuration.Configuration;
import org.zaproxy.zap.extension.adaptivespider.crawl.CanonicalUrl;
import org.zaproxy.zap.extension.adaptivespider.crawl.Canonicalizer;
import org.zaproxy.zap.extension.adaptivespider.crawl.FormModel;
import org.zaproxy.zap.extension.adaptivespider.crawl.RiskClass;
import org.zaproxy.zap.extension.adaptivespider.crawl.RiskClassifier;

/**
 * Tells which recorded requests destroy what the rest of an active scan depends on, so that the
 * scan of a host sends them only after every rule has scanned the other requests (see {@link
 * HostProcess}).
 *
 * <p>A crawl can record requests that delete or clear data, end the session or change the user's
 * credentials: the Traditional Spider submits a form once for each of its submit buttons, so a
 * guestbook's "Clear Guestbook" button is recorded next to "Sign Guestbook". Every rule then
 * replays such a request many times, and each replay undoes what the scan depends on: the stored
 * values the persistent cross-site scripting rules plant and later look for, the pages other rules
 * test, the session, the credentials. Scanned last, those requests are still tested by every rule,
 * once the rest of the host has been.
 *
 * <p>The judgement is the Adaptive Spider's {@link RiskClassifier}, applied to the request alone
 * (its page is not known): a {@code GET} as a URL found without its page ({@link
 * RiskClassifier#classifySessionUrl}), a {@code DELETE} as destructive, and a form-encoded body as
 * a form whose fields are all text, each short value tried as the submit control that sent it (a
 * button's name and label: {@code btnClear=Clear Guestbook}). Longer values are text someone typed
 * and are not read. A request judged wrongly is only scanned later, never left out: a search for
 * "delete" is scanned last too, as the classifier reads its strong words anywhere in a URL.
 *
 * <p>On by default; {@code -config wirezap.ascan.stateDestroyingLast=false} turns it off.
 */
final class StateDestroyingRequests {

    /** The configuration key that turns the ordering off. */
    static final String ENABLED_KEY = "wirezap.ascan.stateDestroyingLast";

    /** The statistic of requests scanned last. */
    static final String STATS_SCANNED_LAST = "stats.wirezap.ascan.stateDestroyingLast";

    /** The statistic of requests scanned last that a stopped scan never reached. */
    static final String STATS_NOT_SCANNED = "stats.wirezap.ascan.stateDestroyingLast.notScanned";

    /**
     * The longest value tried as a submit control's label. Labels are short ("Clear Guestbook",
     * "Delete selected"); a longer value is text someone typed, and its words say nothing about
     * what the request does.
     */
    static final int MAX_LABEL_LENGTH = 40;

    /** The most words a value tried as a submit control's label may have. */
    static final int MAX_LABEL_WORDS = 4;

    private static final RiskClassifier CLASSIFIER = new RiskClassifier();

    private StateDestroyingRequests() {}

    /**
     * Tells whether the ordering is on.
     *
     * @param config the scan's configuration, may be {@code null}.
     */
    static boolean isEnabled(Configuration config) {
        if (config == null) {
            return true;
        }
        try {
            return config.getBoolean(ENABLED_KEY, true);
        } catch (RuntimeException e) {
            return true;
        }
    }

    /** Whether requests of the given class destroy what the rest of the scan depends on. */
    static boolean destroysState(RiskClass riskClass) {
        return riskClass == RiskClass.DESTRUCTIVE
                || riskClass == RiskClass.END_SESSION
                || riskClass == RiskClass.CHANGE_CREDENTIALS;
    }

    /**
     * Judges a recorded request.
     *
     * @param method the request's method.
     * @param url the request's absolute URL.
     * @param contentType the request's content type, may be {@code null}.
     * @param body the request's body, may be {@code null}.
     * @return the verdict, or {@code null} if the request does not destroy state (or cannot be
     *     judged).
     */
    static RiskClassifier.Verdict judge(
            String method, String url, String contentType, String body) {
        if (method == null || url == null) {
            return null;
        }
        CanonicalUrl canonical;
        try {
            canonical = new Canonicalizer().canonicalize(url);
        } catch (Canonicalizer.RejectedUrlException | RuntimeException e) {
            return null;
        }
        String m = method.toUpperCase(Locale.ROOT);
        RiskClassifier.Verdict verdict;
        switch (m) {
            case "DELETE":
                return new RiskClassifier.Verdict(RiskClass.DESTRUCTIVE, "method DELETE");
            case "POST":
                verdict = judgeForm(canonical, contentType, body);
                break;
            default:
                // GET, HEAD and the rest are judged by their URL.
                verdict = CLASSIFIER.classifySessionUrl(canonical);
                break;
        }
        return verdict != null && destroysState(verdict.riskClass()) ? verdict : null;
    }

    private static RiskClassifier.Verdict judgeForm(
            CanonicalUrl action, String contentType, String body) {
        List<FormModel.Field> fields = new ArrayList<>();
        if (isFormEncoded(contentType) && body != null && !body.isEmpty()) {
            for (String pair : body.split("&")) {
                if (pair.isEmpty()) {
                    continue;
                }
                int eq = pair.indexOf('=');
                String name = decode(eq < 0 ? pair : pair.substring(0, eq));
                String value = eq < 0 ? "" : decode(pair.substring(eq + 1));
                if (!looksLikeLabel(value)) {
                    // Text someone typed: its words say nothing about what the request does.
                    value = "";
                }
                fields.add(
                        new FormModel.Field(
                                "input", "text", name, value, false, false, Map.of(), List.of()));
            }
        }
        FormModel form = new FormModel("POST", "", "", "", "", fields, List.of());
        RiskClassifier.Verdict strongest = destroying(CLASSIFIER.classifyForm(form, action, null));
        if (strongest != null) {
            return strongest;
        }
        List<FormModel.Field> buttons = new ArrayList<>();
        for (FormModel.Field f : fields) {
            if (looksLikeLabel(f.value())) {
                buttons.add(f);
            }
        }
        if (buttons.size() > MAX_BUTTONS) {
            // A grid of short values (a recorded bulk edit): each tried as the button against all
            // the fields is quadratic in the body. Try only those that name a state-destroying
            // action by themselves, and a bounded number of them.
            List<FormModel.Field> named = new ArrayList<>();
            for (FormModel.Field f : buttons) {
                FormModel alone = new FormModel("POST", "", "", "", "", List.of(f), List.of());
                if (destroying(CLASSIFIER.classifyForm(alone, action, submit(f))) != null) {
                    named.add(f);
                    if (named.size() == MAX_BUTTONS) {
                        break;
                    }
                }
            }
            buttons = named;
        }
        for (FormModel.Field f : buttons) {
            RiskClassifier.Verdict v = destroying(CLASSIFIER.classifyForm(form, action, submit(f)));
            if (v != null) {
                return v;
            }
        }
        return null;
    }

    /** The most short values of a body tried one by one as the button that sent it. */
    static final int MAX_BUTTONS = 64;

    private static FormModel.Submit submit(FormModel.Field f) {
        return new FormModel.Submit(f.name(), f.value(), f.value(), "");
    }

    private static RiskClassifier.Verdict destroying(RiskClassifier.Verdict v) {
        return v != null && destroysState(v.riskClass()) ? v : null;
    }

    /** Whether a value is short enough to be a submit control's label. */
    static boolean looksLikeLabel(String value) {
        if (value == null || value.isEmpty() || value.length() > MAX_LABEL_LENGTH) {
            return false;
        }
        return value.trim().split("\\s+").length <= MAX_LABEL_WORDS;
    }

    private static boolean isFormEncoded(String contentType) {
        // A body without a content type is read as a form: browsers and the spider send forms as
        // application/x-www-form-urlencoded, and other bodies are rarely sent without one.
        return contentType == null
                || contentType.isEmpty()
                || contentType
                        .toLowerCase(Locale.ROOT)
                        .startsWith("application/x-www-form-urlencoded");
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
    }
}
