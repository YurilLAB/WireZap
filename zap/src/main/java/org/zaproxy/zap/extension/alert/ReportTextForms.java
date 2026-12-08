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
package org.zaproxy.zap.extension.alert;

import java.util.Arrays;

/**
 * Finds other spellings of a passage that an exact search misses: a different letter case, JSON
 * string escapes, URL percent-encoding, HTML character references, and whitespace or a line break
 * inside the value. Each form is reported as a range of the original text.
 */
final class ReportTextForms {

    // Whitespace runs fold to one space, or disappear where they contain a line break, so a value
    // that wraps onto the next line is also found.
    private final View spaced;
    private final View joined;

    private ReportTextForms(String source) {
        spaced = View.of(source, false);
        joined = View.of(source, true);
    }

    /** Prepares {@code source} for searches of several passages. */
    static ReportTextForms in(String source) {
        return new ReportTextForms(source);
    }

    /** True if the passage has a letter or digit, so its other forms are worth reporting. */
    static boolean searchable(String passage) {
        return passage.codePoints().anyMatch(Character::isLetterOrDigit);
    }

    /**
     * Returns the ranges of {@code source} whose decoded, case-folded text equals that of {@code
     * passage}, as {@code [start0, end0, start1, end1, ...]} sorted by start. Exact occurrences are
     * included. Ranges can overlap.
     */
    static int[] find(String source, String passage) {
        return in(source).find(passage);
    }

    int[] find(String passage) {
        var found = new long[16];
        int count = 0;
        for (View text : new View[] {spaced, joined}) {
            View pattern = View.of(passage, text == joined);
            if (pattern.length == 0) {
                continue;
            }
            int[] prefix = prefix(pattern);
            int matched = 0;
            for (int i = 0; i < text.length; i++) {
                int point = text.points[i];
                while (matched > 0 && point != pattern.points[matched]) {
                    matched = prefix[matched - 1];
                }
                if (point == pattern.points[matched]) {
                    matched++;
                }
                if (matched == pattern.length) {
                    if (count == found.length) {
                        found = Arrays.copyOf(found, count * 2);
                    }
                    found[count++] = (long) text.from[i + 1 - matched] << 32 | text.to[i];
                    matched = prefix[matched - 1];
                }
            }
        }
        Arrays.sort(found, 0, count);
        var ranges = new int[count * 2];
        int unique = 0;
        for (int i = 0; i < count; i++) {
            if (i > 0 && found[i] == found[i - 1]) {
                continue;
            }
            ranges[unique++] = (int) (found[i] >>> 32);
            ranges[unique++] = (int) found[i];
        }
        return Arrays.copyOf(ranges, unique);
    }

    private static int[] prefix(View pattern) {
        int[] prefix = new int[pattern.length];
        for (int i = 1, matched = 0; i < pattern.length; i++) {
            while (matched > 0 && pattern.points[i] != pattern.points[matched]) {
                matched = prefix[matched - 1];
            }
            if (pattern.points[i] == pattern.points[matched]) {
                matched++;
            }
            prefix[i] = matched;
        }
        return prefix;
    }

    /** Decoded, case-folded code points, each mapped to the source range it came from. */
    private static final class View {
        private final int[] points;
        private final int[] from;
        private final int[] to;
        private int length;

        private View(int capacity) {
            points = new int[capacity];
            from = new int[capacity];
            to = new int[capacity];
        }

        private void add(int point, int start, int end) {
            points[length] = point;
            from[length] = start;
            to[length] = end;
            length++;
        }

        static View of(String source, boolean joinLines) {
            var view = new View(source.length());
            int spaceStart = -1;
            int spaceEnd = -1;
            boolean lineBreak = false;
            for (int i = 0; i < source.length(); ) {
                int start = i;
                long decoded = decode(source, i);
                int point = (int) decoded;
                i = (int) (decoded >>> 32);
                if (isSpace(point)) {
                    if (spaceStart < 0) {
                        spaceStart = start;
                        lineBreak = false;
                    }
                    spaceEnd = i;
                    lineBreak |= isLineBreak(point);
                    continue;
                }
                if (spaceStart >= 0 && !(joinLines && lineBreak)) {
                    view.add(' ', spaceStart, spaceEnd);
                }
                spaceStart = -1;
                view.add(Character.toLowerCase(Character.toUpperCase(point)), start, i);
            }
            if (spaceStart >= 0 && !(joinLines && lineBreak)) {
                view.add(' ', spaceStart, spaceEnd);
            }
            return view;
        }
    }

    private static boolean isSpace(int point) {
        return Character.isWhitespace(point) || Character.isSpaceChar(point);
    }

    private static boolean isLineBreak(int point) {
        return point == '\n'
                || point == '\r'
                || point == 0x0B
                || point == 0x0C
                || point == 0x85
                || point == 0x2028
                || point == 0x2029;
    }

    /** Decodes one character or escape at {@code i}: the end offset in the high bits. */
    private static long decode(String source, int i) {
        char c = source.charAt(i);
        int decoded = -1;
        int end = i;
        if (c == '\\' && i + 1 < source.length()) {
            char escaped = source.charAt(i + 1);
            if (escaped == 'u') {
                int unit = hex(source, i + 2, 4);
                if (unit >= 0) {
                    decoded = unit;
                    end = i + 6;
                    int low =
                            Character.isHighSurrogate((char) unit) && source.startsWith("\\u", end)
                                    ? hex(source, end + 2, 4)
                                    : -1;
                    if (low >= 0 && Character.isLowSurrogate((char) low)) {
                        decoded = Character.toCodePoint((char) unit, (char) low);
                        end += 6;
                    }
                }
            } else {
                decoded =
                        switch (escaped) {
                            case '"', '\\', '/', '\'' -> escaped;
                            case 'n' -> '\n';
                            case 'r' -> '\r';
                            case 't' -> '\t';
                            case 'b' -> '\b';
                            case 'f' -> '\f';
                            default -> -1;
                        };
                end = i + 2;
            }
        } else if (c == '%') {
            long percent = percentDecode(source, i);
            if (percent >= 0) {
                return percent;
            }
        } else if (c == '&') {
            long reference = characterReference(source, i);
            if (reference >= 0) {
                return reference;
            }
        } else if (c == '+') {
            // A space in a URL query.
            decoded = ' ';
            end = i + 1;
        }
        if (decoded < 0) {
            decoded = source.codePointAt(i);
            end = i + Character.charCount(decoded);
        }
        return (long) end << 32 | decoded;
    }

    private static long percentDecode(String source, int i) {
        int first = hex(source, i + 1, 2);
        int count =
                first < 0
                        ? 0
                        : first < 0x80
                                ? 1
                                : first < 0xE0 ? 2 : first < 0xF0 ? 3 : first < 0xF5 ? 4 : 0;
        if (count == 0 || (count > 1 && first < 0xC2)) {
            return -1;
        }
        int point = count == 1 ? first : first & (0x7F >> count);
        int end = i + 3;
        for (int k = 1; k < count; k++) {
            int next = source.startsWith("%", end) ? hex(source, end + 1, 2) : -1;
            if (next < 0x80 || next > 0xBF) {
                return -1;
            }
            point = point << 6 | (next & 0x3F);
            end += 3;
        }
        boolean valid =
                switch (count) {
                    case 3 -> point >= 0x800
                            && (point < Character.MIN_SURROGATE || point > Character.MAX_SURROGATE);
                    case 4 -> point >= 0x10000 && point <= Character.MAX_CODE_POINT;
                    default -> true;
                };
        return valid ? (long) end << 32 | point : -1;
    }

    private static long characterReference(String source, int i) {
        // Look only as far as the longest supported reference, so the search stays linear.
        int semicolon = i + 1;
        while (semicolon < source.length()
                && semicolon - i <= 10
                && source.charAt(semicolon) != ';') {
            semicolon++;
        }
        if (semicolon == source.length() || semicolon - i > 10) {
            return -1;
        }
        String name = source.substring(i + 1, semicolon);
        int point;
        if (name.startsWith("#x") || name.startsWith("#X")) {
            point = name.length() > 2 ? hex(name, 2, name.length() - 2) : -1;
        } else if (name.startsWith("#")) {
            point = name.length() > 1 && name.length() <= 8 ? digits(name.substring(1)) : -1;
        } else {
            point =
                    switch (name) {
                        case "amp" -> '&';
                        case "lt" -> '<';
                        case "gt" -> '>';
                        case "quot" -> '"';
                        case "apos" -> '\'';
                        case "nbsp" -> 0xA0;
                        default -> -1;
                    };
        }
        if (point <= 0
                || point > Character.MAX_CODE_POINT
                || (point >= Character.MIN_SURROGATE && point <= Character.MAX_SURROGATE)) {
            return -1;
        }
        return (long) (semicolon + 1) << 32 | point;
    }

    private static int digits(String value) {
        int result = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
            result = result * 10 + (c - '0');
        }
        return result;
    }

    private static int hex(String source, int start, int count) {
        if (count < 1 || count > 6 || start + count > source.length()) {
            return -1;
        }
        int result = 0;
        for (int i = start; i < start + count; i++) {
            int digit = Character.digit(source.charAt(i), 16);
            if (digit < 0 || source.charAt(i) > 'f') {
                return -1;
            }
            result = result << 4 | digit;
        }
        return result;
    }
}
