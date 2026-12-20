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

/**
 * Generates one string matching a simple HTML {@code pattern} regex: literals, escapes ({@code \d
 * \w \s}), character classes, groups, alternation (first branch) and quantifiers (minimum count).
 * Returns {@code null} when the pattern is beyond that; the caller checks the result anyway.
 */
final class PatternGenerator {

    /** No generated value is longer, and no quantifier counts higher. */
    static final int MAX_LENGTH = 256;

    private static final int MAX_PATTERN = 1024;

    private final String p;
    private int i;

    private PatternGenerator(String pattern) {
        this.p = pattern;
    }

    static String generate(String pattern) {
        if (pattern == null || pattern.length() > MAX_PATTERN) {
            return null;
        }
        try {
            PatternGenerator g = new PatternGenerator(pattern);
            String s = g.sequence();
            return g.i == g.p.length() ? s : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private String sequence() {
        StringBuilder out = new StringBuilder();
        while (i < p.length()) {
            char c = p.charAt(i);
            if (c == ')') {
                return out.toString();
            }
            if (c == '|') {
                // First alternative only: skip the rest of this group.
                skipAlternatives();
                return out.toString();
            }
            String atom = atom();
            int count = quantifier();
            for (int k = 0; k < count && out.length() <= MAX_LENGTH; k++) {
                out.append(atom);
            }
            if (out.length() > MAX_LENGTH) {
                throw new IllegalArgumentException("too long");
            }
        }
        return out.toString();
    }

    private void skipAlternatives() {
        int depth = 0;
        while (i < p.length()) {
            char c = p.charAt(i);
            if (c == '\\') {
                i += 2;
                continue;
            }
            if (c == '[') {
                while (i < p.length() && p.charAt(i) != ']') {
                    i++;
                }
            } else if (c == '(') {
                depth++;
            } else if (c == ')') {
                if (depth == 0) {
                    return;
                }
                depth--;
            }
            i++;
        }
    }

    private String atom() {
        char c = p.charAt(i++);
        switch (c) {
            case '^':
            case '$':
                return "";
            case '.':
                return "a";
            case '(':
                if (p.startsWith("?:", i)) {
                    i += 2;
                }
                String inner = sequence();
                if (i >= p.length() || p.charAt(i) != ')') {
                    throw new IllegalArgumentException();
                }
                i++;
                return inner;
            case '[':
                return charClass();
            case '\\':
                char e = p.charAt(i++);
                switch (e) {
                    case 'd':
                        return "1";
                    case 'w':
                        return "a";
                    case 's':
                        return " ";
                    case 'D':
                    case 'W':
                    case 'S':
                        return "-";
                    default:
                        return String.valueOf(e);
                }
            default:
                return String.valueOf(c);
        }
    }

    private String charClass() {
        boolean negated = false;
        if (p.charAt(i) == '^') {
            negated = true;
            i++;
        }
        StringBuilder members = new StringBuilder();
        boolean first = true;
        while (first || p.charAt(i) != ']') {
            first = false;
            char c = p.charAt(i++);
            if (c == '\\') {
                char e = p.charAt(i++);
                members.append(e == 'd' ? '1' : e == 'w' ? 'a' : e == 's' ? ' ' : e);
            } else if (p.charAt(i) == '-' && p.charAt(i + 1) != ']') {
                i++;
                p.charAt(i++);
                members.append(c);
            } else {
                members.append(c);
            }
        }
        i++;
        if (negated) {
            for (char candidate : new char[] {'a', 'x', '1', 'Z'}) {
                if (members.indexOf(String.valueOf(candidate)) < 0) {
                    return String.valueOf(candidate);
                }
            }
            return "~";
        }
        return members.length() == 0 ? "a" : String.valueOf(members.charAt(0));
    }

    private int quantifier() {
        if (i >= p.length()) {
            return 1;
        }
        char c = p.charAt(i);
        int count;
        switch (c) {
            case '+':
                i++;
                count = 1;
                break;
            case '*':
            case '?':
                i++;
                count = 0;
                break;
            case '{':
                int close = p.indexOf('}', i);
                String body = p.substring(i + 1, close);
                i = close + 1;
                int comma = body.indexOf(',');
                String digits = (comma < 0 ? body : body.substring(0, comma)).trim();
                if (digits.isEmpty() || !digits.chars().allMatch(Character::isDigit)) {
                    throw new IllegalArgumentException("quantifier");
                }
                // {2147483647} counts as the cap, it is not parsed into a huge loop.
                count =
                        digits.length() > 4
                                ? MAX_LENGTH
                                : Math.min(MAX_LENGTH, Integer.parseInt(digits));
                break;
            default:
                return 1;
        }
        if (i < p.length() && (p.charAt(i) == '?' || p.charAt(i) == '+')) {
            i++;
        }
        return count;
    }
}
