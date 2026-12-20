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

import java.util.regex.Pattern;

/** The classes of values that may be generalised in templates and shapes. */
public enum ValueClass {
    NUMERIC("{n}"),
    UUID("{uuid}"),
    HEX("{hex}"),
    DATE("{date}"),
    RANDOM("{r}");

    private static final Pattern NUMBER = Pattern.compile("-?\\d+(?:\\.\\d+)?");
    private static final Pattern UUID_PATTERN =
            Pattern.compile(
                    "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final Pattern HEX_PATTERN = Pattern.compile("[0-9a-fA-F]{8,}");
    private static final Pattern DATE_PATTERN =
            Pattern.compile(
                    "\\d{4}-\\d{1,2}(?:-\\d{1,2})?(?:[T ]\\d{1,2}:\\d{2}(?::\\d{2})?(?:\\.\\d+)?Z?)?");
    private static final Pattern TOKEN_CHARS = Pattern.compile("[A-Za-z0-9_\\-+/=.~%]+");

    private final String placeholder;

    ValueClass(String placeholder) {
        this.placeholder = placeholder;
    }

    public String placeholder() {
        return placeholder;
    }

    /**
     * @return the class of the value, or {@code null} if it is an ordinary word (never
     *     generalised).
     */
    public static ValueClass of(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        if (DATE_PATTERN.matcher(value).matches()) {
            return DATE;
        }
        if (NUMBER.matcher(value).matches()) {
            return NUMERIC;
        }
        if (UUID_PATTERN.matcher(value).matches()) {
            return UUID;
        }
        if (HEX_PATTERN.matcher(value).matches() && hasDigit(value) && hasLetter(value)) {
            return HEX;
        }
        if (isRandom(value)) {
            return RANDOM;
        }
        return null;
    }

    /** Replaces the value by its class placeholder, or returns it as is. */
    public static String generalise(String value) {
        ValueClass c = of(value);
        return c == null ? value : c.placeholder;
    }

    static boolean isRandom(String value) {
        if (value.length() < 16 || !TOKEN_CHARS.matcher(value).matches()) {
            return false;
        }
        if (!hasDigit(value) || !hasLetter(value)) {
            return false;
        }
        int separators = 0;
        int run = 0;
        int longestLetterRun = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '-' || c == '_' || c == '.') {
                separators++;
            }
            if (Character.isLetter(c)) {
                run++;
                longestLetterRun = Math.max(longestLetterRun, run);
            } else {
                run = 0;
            }
        }
        // Slugs like my-first-post-2026 have separators and long words.
        if (separators > 2 || longestLetterRun > 10) {
            return false;
        }
        // privacy-policy-2024, annual-report-2023: two words make a slug, not an ID.
        if (separators > 0 && wordParts(value) >= 2) {
            return false;
        }
        return entropy(value) >= 3.3;
    }

    /**
     * The parts between separators that are a word: 4 letters or more, lower case or Capitalised.
     */
    private static int wordParts(String value) {
        int words = 0;
        int start = 0;
        for (int i = 0; i <= value.length(); i++) {
            if (i == value.length()
                    || value.charAt(i) == '-'
                    || value.charAt(i) == '_'
                    || value.charAt(i) == '.') {
                if (isWord(value, start, i)) {
                    words++;
                }
                start = i + 1;
            }
        }
        return words;
    }

    private static boolean isWord(String value, int from, int to) {
        if (to - from < 4) {
            return false;
        }
        for (int i = from; i < to; i++) {
            char c = value.charAt(i);
            boolean ok =
                    i == from
                            ? (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                            : c >= 'a' && c <= 'z';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    static double entropy(String value) {
        int[] counts = new int[128];
        int n = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 128) {
                counts[c]++;
                n++;
            }
        }
        double h = 0;
        for (int count : counts) {
            if (count > 0) {
                double p = (double) count / n;
                h -= p * (Math.log(p) / Math.log(2));
            }
        }
        return h;
    }

    private static boolean hasDigit(String s) {
        return s.chars().anyMatch(Character::isDigit);
    }

    private static boolean hasLetter(String s) {
        return s.chars().anyMatch(Character::isLetter);
    }
}
