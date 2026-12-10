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
package org.zaproxy.zap.extension.adaptivespider.crawl;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * What the crawl may change on the site, on top of the risk classes. The classifier's word rules
 * keep sign-outs, deletions, payments, credential changes and sign-ins out of every crawl, but they
 * are heuristics: an action named neutrally passes them as an ordinary change. The policy decides
 * whether those ordinary changes ({@link RiskClass#CHANGE}: posted forms, method overrides) are
 * sent at all, and where:
 *
 * <ul>
 *   <li>{@link Mode#READ_ONLY}: no change is sent; only reads (GET links and GET forms) are, and
 *       not a GET that carries an anti-CSRF token ({@code _wpnonce}, {@code csrf} ...), which
 *       applications use for GETs that change something.
 *   <li>{@link Mode#READ_AND_CHANGE} with a change allowlist: a change is sent only to a URL a
 *       pattern of the allowlist matches in full (case-insensitive, like ZAP's exclusions).
 *   <li>{@link Mode#READ_AND_CHANGE} without one: every change is sent (the default).
 * </ul>
 *
 * A refused change is listed with the skipped actions, under its own class, with the reason.
 */
public final class ActionPolicy {

    /** Whether the crawl sends changes. */
    public enum Mode {
        READ_AND_CHANGE("readAndChange"),
        READ_ONLY("readOnly");

        private final String id;

        Mode(String id) {
            this.id = id;
        }

        /** The name used in options and the API. */
        public String getId() {
            return id;
        }

        /**
         * The mode with the given name (any case).
         *
         * @throws IllegalArgumentException if no mode has that name.
         */
        public static Mode of(String id) {
            for (Mode m : values()) {
                if (m.id.equalsIgnoreCase(id.trim())) {
                    return m;
                }
            }
            throw new IllegalArgumentException("Unknown action mode: " + id);
        }
    }

    /** Sends reads and changes anywhere in scope: the crawl's default. */
    public static final ActionPolicy DEFAULT = new ActionPolicy(Mode.READ_AND_CHANGE, List.of());

    /** The most patterns an allowlist may hold. */
    public static final int MAX_PATTERNS = 200;

    private final Mode mode;
    private final List<Pattern> changeAllowlist;
    private final List<String> regexes;

    private ActionPolicy(Mode mode, List<Pattern> changeAllowlist) {
        this.mode = mode;
        this.changeAllowlist = List.copyOf(changeAllowlist);
        List<String> r = new ArrayList<>();
        for (Pattern p : changeAllowlist) {
            r.add(p.pattern());
        }
        this.regexes = List.copyOf(r);
    }

    /**
     * A policy.
     *
     * @param mode whether changes are sent.
     * @param changeAllowlist regexes for the URLs changes may go to (empty: anywhere in scope);
     *     blank entries are ignored.
     * @throws IllegalArgumentException if a regex does not compile, or there are more than {@link
     *     #MAX_PATTERNS}.
     */
    public static ActionPolicy of(Mode mode, List<String> changeAllowlist) {
        List<Pattern> patterns = new ArrayList<>();
        for (String regex : changeAllowlist) {
            if (regex == null || regex.isBlank()) {
                continue;
            }
            try {
                patterns.add(Pattern.compile(regex.trim(), Pattern.CASE_INSENSITIVE));
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException(
                        "Not a valid regular expression: " + regex.trim(), e);
            }
        }
        if (patterns.size() > MAX_PATTERNS) {
            throw new IllegalArgumentException(
                    "More than " + MAX_PATTERNS + " change allowlist patterns");
        }
        if (mode == Mode.READ_AND_CHANGE && patterns.isEmpty()) {
            return DEFAULT;
        }
        return new ActionPolicy(mode, patterns);
    }

    /**
     * Splits allowlist text into patterns: one per line (commas belong to regexes, so they do not
     * separate).
     */
    public static List<String> splitPatterns(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) {
            return out;
        }
        for (String line : text.split("\\R")) {
            if (!line.isBlank()) {
                out.add(line.trim());
            }
        }
        return out;
    }

    public Mode getMode() {
        return mode;
    }

    /** The allowlist's regexes, as given. */
    public List<String> getChangeAllowlist() {
        return regexes;
    }

    /**
     * Why an action the risk classes allow is still not sent, or {@code null} if it may be sent.
     * Only changes are ever refused here: reads always pass, and the classes the crawl never sends
     * are refused by the classifier.
     *
     * @param riskClass the action's class.
     * @param target the URL the action is sent to.
     */
    public String refusal(RiskClass riskClass, CanonicalUrl target) {
        if (mode == Mode.READ_ONLY
                && riskClass == RiskClass.READ
                && RiskClassifier.carriesCsrfToken(target)) {
            // WordPress, Drupal and others guard GETs that change something with an anti-CSRF
            // token (post.php?action=...&_wpnonce=...): a read-only crawl does not send them.
            return "read-only crawl: a GET with an anti-CSRF token is an action";
        }
        if (!riskClass.isAllowed() || !riskClass.isMutating()) {
            return null;
        }
        if (mode == Mode.READ_ONLY) {
            return "read-only crawl";
        }
        if (changeAllowlist.isEmpty()) {
            return null;
        }
        String url = target.getRequestUrl();
        for (Pattern p : changeAllowlist) {
            if (p.matcher(url).matches()) {
                return null;
            }
        }
        return "not on the change allowlist";
    }

    @Override
    public String toString() {
        return mode.getId() + (regexes.isEmpty() ? "" : " changeAllowlist=" + regexes.size());
    }
}
