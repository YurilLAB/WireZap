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
package org.zaproxy.zap.extension.adaptivespider.crawl;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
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
 *   <li>{@link Mode#READ_ONLY} (the default): no change is sent; only reads (GET links and GET
 *       forms) are, and not a GET that may still change something: one with an anti-CSRF token
 *       ({@code _wpnonce}, {@code csrf} ...), an action parameter that names no read ({@code
 *       do=toggle-hints}), a parameter named for a change ({@code add-to-cart=15}) or one that
 *       switches a setting ({@code phpids=on}). See {@link RiskClassifier#readOnlyRefusal}.
 *   <li>{@link Mode#READ_AND_CHANGE} with a change allowlist: a change is sent only to a URL a
 *       pattern of the allowlist matches in full (case-insensitive, like ZAP's exclusions).
 *   <li>{@link Mode#READ_AND_CHANGE} without one: every change is sent.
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

    /** Sends reads only: the crawl's default. */
    public static final ActionPolicy DEFAULT = new ActionPolicy(Mode.READ_ONLY, List.of());

    /** Sends reads and changes anywhere in scope, apart from the classes never sent. */
    public static final ActionPolicy CHANGES_ANYWHERE =
            new ActionPolicy(Mode.READ_AND_CHANGE, List.of());

    /** The most patterns an allowlist may hold. */
    public static final int MAX_PATTERNS = 200;

    /**
     * The characters one allowlist pattern may read matching one URL. A pattern that backtracks
     * catastrophically ({@code (a+)+b}) gives up there and the change is refused, so a bad pattern
     * costs one refused change, not a stuck crawl thread.
     */
    static final int MATCH_BUDGET = 1_000_000;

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
        if (patterns.isEmpty()) {
            return mode == Mode.READ_ONLY ? DEFAULT : CHANGES_ANYWHERE;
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
        return refusal(riskClass, target, Set.of());
    }

    /**
     * As {@link #refusal(RiskClass, CanonicalUrl)}, for the URL a GET form builds: read-only does
     * not judge the names and values of {@code crawlInputs}, the fields whose values the crawl
     * chose itself. Hidden fields and the submit control are judged like a link's parameters.
     */
    public String refusal(RiskClass riskClass, CanonicalUrl target, Set<String> crawlInputs) {
        if (mode == Mode.READ_ONLY && riskClass == RiskClass.READ) {
            // WordPress, Drupal and others guard GETs that change something with an anti-CSRF
            // token (post.php?action=...&_wpnonce=...); others switch a setting or fill a cart
            // with a plain GET (?phpids=on, ?add-to-cart=15). A read-only crawl sends none.
            String why = RiskClassifier.readOnlyRefusal(target, crawlInputs);
            if (why != null) {
                return "read-only crawl: " + why;
            }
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
        // The canonical URL: scheme and host in lower case, no default port, no dot segments,
        // percent-encoding normalised. /allowed/../admin is /admin here.
        String url = target.getRequestUrl();
        for (Pattern p : changeAllowlist) {
            try {
                if (p.matcher(new BudgetedText(url, new int[] {MATCH_BUDGET})).matches()) {
                    return null;
                }
            } catch (MatchBudgetExceeded | StackOverflowError e) {
                // A pattern that reads the URL too many times, or nests too deep for it
                // ((?:[a-z0-9]|/)* on a long URL): the change is not sent, and the crawl goes on.
                return "change allowlist pattern too slow for this URL: " + p.pattern();
            }
        }
        return "not on the change allowlist";
    }

    private static final class MatchBudgetExceeded extends RuntimeException {
        private static final long serialVersionUID = 1L;

        MatchBudgetExceeded() {
            super(null, null, false, false);
        }
    }

    /** A URL whose characters a regex may read only so many times. */
    private static final class BudgetedText implements CharSequence {
        private final String text;
        private final int[] budget;

        BudgetedText(String text, int[] budget) {
            this.text = text;
            this.budget = budget;
        }

        @Override
        public char charAt(int index) {
            if (--budget[0] < 0) {
                throw new MatchBudgetExceeded();
            }
            return text.charAt(index);
        }

        @Override
        public int length() {
            return text.length();
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new BudgetedText(text.substring(start, end), budget);
        }

        @Override
        public String toString() {
            return text;
        }
    }

    @Override
    public String toString() {
        return mode.getId() + (regexes.isEmpty() ? "" : " changeAllowlist=" + regexes.size());
    }
}
