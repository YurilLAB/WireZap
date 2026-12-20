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
package org.zaproxy.zap.extension.alert;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Finds other spellings of a passage that an exact search misses: a different letter case, accents,
 * full-width and other compatibility characters, JSON string escapes, URL percent-encoding and HTML
 * character references (also applied twice or three times), whitespace or a line break inside the
 * value, and Base64 text that encodes it. Each form is reported as a range of the original text.
 * The text is searched as written and after each decoding pass.
 *
 * <p>Every step runs in time linear in the text length: escapes are decoded in a fixed number of
 * passes that each look ahead a bounded distance, each code point folds on its own, Base64 runs are
 * decoded at each of their four alignments, and the comparison is a Knuth-Morris-Pratt search.
 */
final class ReportTextForms {

    // Three passes find a value encoded twice, such as %2540 or &amp;#64;, or three times.
    private static final int DECODE_PASSES = 3;

    // Decoded Base64 noise often contains a short passage by chance, so only longer passages are
    // looked for there. Fewer than six Base64 characters cannot encode four bytes.
    private static final int MIN_BASE64_POINTS = 4;
    private static final int MIN_BASE64_RUN = 6;

    // Symbols: a folded code point (0 or more), an index into the folded expansions (-2 or less),
    // a dropped accent, or the end of a decoded Base64 stretch. UNKNOWN marks a code point that is
    // not folded yet.
    private static final int DROPPED = -1;
    private static final int SEPARATOR = Integer.MIN_VALUE;
    private static final int UNKNOWN = Integer.MIN_VALUE + 1;

    private static final int[] ASCII = new int[0x80];

    static {
        for (int c = 0; c < ASCII.length; c++) {
            // A plus sign is a space in a URL query.
            ASCII[c] = c == '+' || isSpace(c) ? ' ' : Character.toLowerCase(c);
        }
    }

    private final Folding folding = new Folding();
    private final Points decoded;
    // The text before decoding and after each decoding pass that changed it. Whitespace runs fold
    // to one space, or disappear where they contain a line break, so a value that wraps onto the
    // next line is also found. A later pass can join a value with the escape before it, as in
    // %2&#50; that becomes %22 and then a quotation mark, so every pass is searched.
    private final List<Points> spaced = new ArrayList<>();
    private final List<Points> joined = new ArrayList<>();
    private List<Points> base64;

    private ReportTextForms(String source) {
        decoded = levels(Points.of(source), spaced, joined);
    }

    /** Folds the text and each decoding of it, and returns the last decoding. */
    private Points levels(Points text, List<Points> spaced, List<Points> joined) {
        for (int pass = 0; ; pass++) {
            spaced.add(fold(text, false));
            if (joined != null) {
                joined.add(fold(text, true));
            }
            Points next = pass < DECODE_PASSES ? decodeOnce(text) : text;
            if (next == text) {
                return text;
            }
            text = next;
        }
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
     * Returns the ranges of {@code source} whose decoded, folded text equals that of {@code
     * passage}, as {@code [start0, end0, start1, end1, ...]} sorted by start. Exact occurrences are
     * included. Ranges can overlap. A range never splits a code point, and an accent that follows a
     * form belongs to it. A form found after decoding covers whole escapes. One found in the text
     * as written can lie inside an escape, as an exact occurrence can. For text inside Base64, the
     * range covers the Base64 characters that hold any bit of the passage.
     */
    static int[] find(String source, String passage) {
        return in(source).find(passage);
    }

    int[] find(String passage) {
        Points text = decode(Points.of(passage));
        int[] pattern = pattern(text, false);
        int[] joinedPattern = pattern(text, true);
        var found = new Ranges();
        for (Points level : spaced) {
            search(level, pattern, found);
        }
        for (Points level : joined) {
            search(level, joinedPattern, found);
        }
        if (pattern.length >= MIN_BASE64_POINTS) {
            for (Points level : base64()) {
                search(level, pattern, found);
            }
        }
        return found.sorted();
    }

    private int[] pattern(Points text, boolean joinLines) {
        Points symbols = fold(text, joinLines);
        int length = 0;
        for (int i = 0; i < symbols.length; i++) {
            int symbol = symbols.points[i];
            length += symbol >= 0 ? 1 : folding.expansion(symbol).length;
        }
        var pattern = new int[length];
        int next = 0;
        for (int i = 0; i < symbols.length; i++) {
            int symbol = symbols.points[i];
            if (symbol >= 0) {
                pattern[next++] = symbol;
            } else {
                for (int point : folding.expansion(symbol)) {
                    pattern[next++] = point;
                }
            }
        }
        return pattern;
    }

    private void search(Points text, int[] pattern, Ranges found) {
        if (pattern.length == 0) {
            return;
        }
        var matcher = new Matcher(pattern, found);
        for (int i = 0; i < text.length; i++) {
            int symbol = text.points[i];
            if (symbol >= 0) {
                matcher.next(symbol, text.from[i], text.to[i]);
            } else if (symbol == SEPARATOR) {
                matcher.reset();
            } else {
                for (int point : folding.expansion(symbol)) {
                    matcher.next(point, text.from[i], text.to[i]);
                }
            }
        }
    }

    /** Knuth-Morris-Pratt matching that remembers where the last pattern-length points began. */
    private static final class Matcher {
        private final int[] pattern;
        private final int[] prefix;
        private final int[] starts;
        private final Ranges found;
        private int matched;
        private int oldest;

        Matcher(int[] pattern, Ranges found) {
            this.pattern = pattern;
            this.found = found;
            prefix = new int[pattern.length];
            for (int i = 1, length = 0; i < pattern.length; i++) {
                while (length > 0 && pattern[i] != pattern[length]) {
                    length = prefix[length - 1];
                }
                if (pattern[i] == pattern[length]) {
                    length++;
                }
                prefix[i] = length;
            }
            starts = new int[pattern.length];
        }

        void reset() {
            matched = 0;
        }

        void next(int point, int from, int to) {
            starts[oldest] = from;
            oldest = oldest + 1 == starts.length ? 0 : oldest + 1;
            while (matched > 0 && point != pattern[matched]) {
                matched = prefix[matched - 1];
            }
            if (point == pattern[matched]) {
                matched++;
            }
            if (matched == pattern.length) {
                // A match spans exactly the last pattern-length points.
                found.add(starts[oldest], to);
                matched = prefix[matched - 1];
            }
        }
    }

    private static final class Ranges {
        private long[] ranges = new long[16];
        private int count;

        void add(int start, int end) {
            if (count == ranges.length) {
                ranges = Arrays.copyOf(ranges, count * 2);
            }
            ranges[count++] = (long) start << 32 | end;
        }

        int[] sorted() {
            Arrays.sort(ranges, 0, count);
            var result = new int[count * 2];
            int unique = 0;
            for (int i = 0; i < count; i++) {
                if (i > 0 && ranges[i] == ranges[i - 1]) {
                    continue;
                }
                result[unique++] = (int) (ranges[i] >>> 32);
                result[unique++] = (int) ranges[i];
            }
            return Arrays.copyOf(result, unique);
        }
    }

    /** Code points or symbols, each mapped to the source range it came from. */
    private static final class Points {
        private int[] points;
        private int[] from;
        private int[] to;
        private int length;

        Points(int capacity) {
            capacity = Math.max(capacity, 16);
            points = new int[capacity];
            from = new int[capacity];
            to = new int[capacity];
        }

        static Points of(String source) {
            var result = new Points(source.length());
            for (int i = 0; i < source.length(); ) {
                int point = source.codePointAt(i);
                int end = i + Character.charCount(point);
                result.add(point, i, end);
                i = end;
            }
            return result;
        }

        void add(int point, int start, int end) {
            if (length == points.length) {
                int capacity = length * 2;
                points = Arrays.copyOf(points, capacity);
                from = Arrays.copyOf(from, capacity);
                to = Arrays.copyOf(to, capacity);
            }
            points[length] = point;
            from[length] = start;
            to[length] = end;
            length++;
        }
    }

    private Points fold(Points text, boolean joinLines) {
        var folder = new Folder(joinLines, new Points(text.length));
        for (int i = 0; i < text.length; i++) {
            folder.add(text.points[i], text.from[i], text.to[i]);
        }
        return folder.finish();
    }

    /**
     * Replaces each code point with its folded symbol, joins a dropped accent to the symbol before
     * it, and folds whitespace runs.
     */
    private final class Folder {
        private final boolean joinLines;
        private final Points out;
        private boolean pending;
        private int symbol;
        private int symbolStart;
        private int symbolEnd;
        private int spaceStart = -1;
        private int spaceEnd;
        private boolean lineBreak;

        Folder(boolean joinLines, Points out) {
            this.joinLines = joinLines;
            this.out = out;
        }

        void add(int point, int start, int end) {
            if (point == SEPARATOR) {
                flush();
                out.add(SEPARATOR, start, end);
                return;
            }
            int folded = folding.symbol(point);
            if (folded == DROPPED) {
                // An accent stays with the character it follows, so no range splits them.
                if (spaceStart >= 0) {
                    spaceEnd = end;
                } else if (pending) {
                    symbolEnd = end;
                }
                return;
            }
            if (folded == ' ') {
                flushSymbol();
                if (spaceStart < 0) {
                    spaceStart = start;
                    lineBreak = false;
                }
                spaceEnd = end;
                lineBreak |= isLineBreak(point);
                return;
            }
            flush();
            pending = true;
            symbol = folded;
            symbolStart = start;
            symbolEnd = end;
        }

        private void flushSymbol() {
            if (pending) {
                out.add(symbol, symbolStart, symbolEnd);
                pending = false;
            }
        }

        private void flush() {
            flushSymbol();
            if (spaceStart >= 0 && !(joinLines && lineBreak)) {
                out.add(' ', spaceStart, spaceEnd);
            }
            spaceStart = -1;
        }

        Points finish() {
            flush();
            return out;
        }
    }

    /** The folded symbol of each code point the text uses, computed once. */
    private static final class Folding {
        private final int[][] pages = new int[(Character.MAX_CODE_POINT >>> 8) + 1][];
        private final List<int[]> expansions = new ArrayList<>();

        int symbol(int point) {
            if (point < 0x80) {
                return ASCII[point];
            }
            int[] page = pages[point >>> 8];
            if (page == null) {
                page = new int[256];
                Arrays.fill(page, UNKNOWN);
                pages[point >>> 8] = page;
            }
            int symbol = page[point & 0xFF];
            if (symbol == UNKNOWN) {
                int[] folded = foldCodePoint(point);
                if (folded.length == 0) {
                    symbol = DROPPED;
                } else if (folded.length == 1) {
                    symbol = folded[0];
                } else {
                    expansions.add(folded);
                    symbol = -expansions.size() - 1;
                }
                page[point & 0xFF] = symbol;
            }
            return symbol;
        }

        int[] expansion(int symbol) {
            return expansions.get(-symbol - 2);
        }
    }

    /**
     * The compatibility decomposition (NFKD) of a code point without accents, in one letter case.
     * Comparing these per code point equals comparing NFKC forms without accents, apart from the
     * order of several combining marks that are not accents.
     */
    static int[] foldCodePoint(int point) {
        if (isSpace(point)) {
            return new int[] {' '};
        }
        if (isAccent(point) || isDefaultIgnorable(point)) {
            return new int[0];
        }
        String decomposed =
                point <= Character.MAX_VALUE && Character.isSurrogate((char) point)
                        ? Character.toString(point)
                        : Normalizer.normalize(Character.toString(point), Normalizer.Form.NFKD);
        if (decomposed.startsWith(" ")) {
            // A spacing accent, such as ´, decomposes to a space and an accent. It is no space.
            decomposed = Character.toString(point);
        }
        var result = new int[decomposed.length() * 2];
        int count = 0;
        for (int i = 0; i < decomposed.length(); ) {
            int part = decomposed.codePointAt(i);
            i += Character.charCount(part);
            if (isAccent(part)) {
                continue;
            }
            int folded =
                    part < 0x80 ? ASCII[part] : Character.toLowerCase(Character.toUpperCase(part));
            // Full case folding turns ß into ss, as in STRASSE. The letters with a stroke ø, ł, đ
            // and ħ have no decomposition, but read as accented letters.
            switch (folded) {
                case 0xDF -> {
                    result[count++] = 's';
                    result[count++] = 's';
                }
                case 0xF8 -> result[count++] = 'o';
                case 0x142 -> result[count++] = 'l';
                case 0x111 -> result[count++] = 'd';
                case 0x127 -> result[count++] = 'h';
                default -> result[count++] = folded;
            }
        }
        return Arrays.copyOf(result, count);
    }

    /** Combining diacritical marks, which the comparison ignores. */
    private static boolean isAccent(int point) {
        return (point >= 0x0300 && point <= 0x036F)
                || (point >= 0x1AB0 && point <= 0x1AFF)
                || (point >= 0x1DC0 && point <= 0x1DFF)
                || (point >= 0x20D0 && point <= 0x20FF)
                || (point >= 0xFE20 && point <= 0xFE2F);
    }

    /**
     * Characters that Unicode lets a renderer show as nothing, such as a zero-width space, soft
     * hyphen, word joiner or variation selector (the Default_Ignorable_Code_Point property, UAX
     * #44). Like accents they are left out of the comparison, so a value they break up is still
     * found, and they stay with the character before them.
     */
    static boolean isDefaultIgnorable(int point) {
        return point == 0x00AD
                || point == 0x034F
                || point == 0x061C
                || point == 0x115F
                || point == 0x1160
                || point == 0x17B4
                || point == 0x17B5
                || (point >= 0x180B && point <= 0x180F)
                || (point >= 0x200B && point <= 0x200F)
                || (point >= 0x202A && point <= 0x202E)
                || (point >= 0x2060 && point <= 0x206F)
                || point == 0x3164
                || (point >= 0xFE00 && point <= 0xFE0F)
                || point == 0xFEFF
                || point == 0xFFA0
                || (point >= 0xFFF0 && point <= 0xFFF8)
                || (point >= 0x1BCA0 && point <= 0x1BCA3)
                || (point >= 0x1D173 && point <= 0x1D17A)
                || (point >= 0xE0000 && point <= 0xE0FFF);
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

    /** Decodes escapes, then the escapes that decoding revealed, up to {@link #DECODE_PASSES}. */
    private static Points decode(Points text) {
        for (int pass = 0; pass < DECODE_PASSES; pass++) {
            Points next = decodeOnce(text);
            if (next == text) {
                break;
            }
            text = next;
        }
        return text;
    }

    private static Points decodeOnce(Points text) {
        Points result = null;
        for (int i = 0; i < text.length; ) {
            long escape = escape(text.points, text.length, i);
            if (escape < 0) {
                if (result != null) {
                    addDecoded(result, text.points[i], text.from[i], text.to[i]);
                }
                i++;
                continue;
            }
            if (result == null) {
                result = new Points(text.length);
                for (int k = 0; k < i; k++) {
                    addDecoded(result, text.points[k], text.from[k], text.to[k]);
                }
            }
            int end = (int) (escape >>> 32);
            addDecoded(result, (int) escape, text.from[i], text.to[end - 1]);
            i = end;
        }
        return result == null ? text : result;
    }

    /**
     * Adds a decoded code point. The halves of a surrogate pair, each written as a JSON escape, are
     * decoded in different passes when another escape hides one of them, so a low surrogate after a
     * high one completes the pair.
     */
    private static void addDecoded(Points result, int point, int start, int end) {
        int last = result.length - 1;
        if (last >= 0
                && point >= Character.MIN_LOW_SURROGATE
                && point <= Character.MAX_LOW_SURROGATE
                && result.points[last] >= Character.MIN_HIGH_SURROGATE
                && result.points[last] <= Character.MAX_HIGH_SURROGATE) {
            result.points[last] = Character.toCodePoint((char) result.points[last], (char) point);
            result.to[last] = end;
            return;
        }
        result.add(point, start, end);
    }

    /** Decodes the escape at {@code i}, with its end index in the high bits, or returns -1. */
    private static long escape(int[] points, int length, int i) {
        int c = points[i];
        if (c == '\\' && i + 1 < length) {
            int escaped = points[i + 1];
            if (escaped == 'u') {
                int unit = hex(points, length, i + 2, 4);
                if (unit < 0) {
                    return -1;
                }
                int end = i + 6;
                if (Character.isHighSurrogate((char) unit)
                        && end + 1 < length
                        && points[end] == '\\'
                        && points[end + 1] == 'u') {
                    int low = hex(points, length, end + 2, 4);
                    if (low >= 0 && Character.isLowSurrogate((char) low)) {
                        return (long) (end + 6) << 32
                                | Character.toCodePoint((char) unit, (char) low);
                    }
                }
                return (long) end << 32 | unit;
            }
            int decoded =
                    switch (escaped) {
                        case '"', '\\', '/', '\'' -> escaped;
                        case 'n' -> '\n';
                        case 'r' -> '\r';
                        case 't' -> '\t';
                        case 'b' -> '\b';
                        case 'f' -> '\f';
                        default -> -1;
                    };
            return decoded < 0 ? -1 : (long) (i + 2) << 32 | decoded;
        }
        if (c == '%') {
            return percentDecode(points, length, i);
        }
        if (c == '&') {
            return characterReference(points, length, i);
        }
        return -1;
    }

    private static long percentDecode(int[] points, int length, int i) {
        int first = hex(points, length, i + 1, 2);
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
            int next = end < length && points[end] == '%' ? hex(points, length, end + 1, 2) : -1;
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

    private static long characterReference(int[] points, int length, int i) {
        // Look only as far as the longest supported reference, so the search stays linear.
        var name = new StringBuilder();
        int semicolon = i + 1;
        while (semicolon < length && semicolon - i <= 10 && points[semicolon] != ';') {
            if (points[semicolon] < 0 || points[semicolon] >= 0x80) {
                return -1;
            }
            name.append((char) points[semicolon]);
            semicolon++;
        }
        if (semicolon == length || semicolon - i > 10) {
            return -1;
        }
        int point;
        if (name.length() > 2 && name.charAt(0) == '#' && (name.charAt(1) | 0x20) == 'x') {
            point = hex(name, 2);
        } else if (name.length() > 1 && name.length() <= 8 && name.charAt(0) == '#') {
            point = digits(name);
        } else {
            point =
                    switch (name.toString()) {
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

    private static int digits(CharSequence name) {
        int result = 0;
        for (int i = 1; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
            result = result * 10 + (c - '0');
        }
        return result;
    }

    private static int hex(CharSequence name, int start) {
        if (name.length() - start > 6) {
            return -1;
        }
        int result = 0;
        for (int i = start; i < name.length(); i++) {
            int digit = hexDigit(name.charAt(i));
            if (digit < 0) {
                return -1;
            }
            result = result << 4 | digit;
        }
        return result;
    }

    private static int hex(int[] points, int length, int start, int count) {
        if (start + count > length) {
            return -1;
        }
        int result = 0;
        for (int i = start; i < start + count; i++) {
            int digit = hexDigit(points[i]);
            if (digit < 0) {
                return -1;
            }
            result = result << 4 | digit;
        }
        return result;
    }

    private static int hexDigit(int c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        return c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    }

    /**
     * Text decoded from each Base64 run, at each of its four alignments, so the passage is found
     * whatever the run starts with. Both the standard and the URL-safe alphabet are read, line
     * breaks inside a run are skipped, and escapes were decoded first, so {@code \/} or {@code %2B}
     * count as Base64 characters. Only stretches of valid, printable UTF-8 long enough to hold a
     * passage are kept, which leaves out most of the noise that the other alignments decode to.
     * Escapes in the decoded text, as in a JSON Web Token, are then decoded too. The text before
     * each decoding pass is searched as well: bytes decoded from Base64 characters that precede the
     * value can end in a backslash, which would otherwise join the value's first letter.
     */
    private List<Points> base64() {
        if (base64 != null) {
            return base64;
        }
        var stretches = new Utf8();
        int[] points = decoded.points;
        for (int i = 0; i < decoded.length; ) {
            if (base64Value(points[i]) < 0) {
                i++;
                continue;
            }
            int start = i;
            int characters = 0;
            for (; i < decoded.length; i++) {
                if (base64Value(points[i]) >= 0) {
                    characters++;
                } else if (points[i] != '\n' && points[i] != '\r') {
                    break;
                }
            }
            if (characters >= MIN_BASE64_RUN) {
                for (int alignment = 0; alignment < 4; alignment++) {
                    decodeBase64(start, i, alignment, stretches);
                    stretches.end();
                }
            }
        }
        base64 = new ArrayList<>();
        levels(stretches.out, base64, null);
        return base64;
    }

    private void decodeBase64(int start, int end, int skip, Utf8 out) {
        int bits = 0;
        int count = 0;
        int byteStart = 0;
        for (int i = start; i < end; i++) {
            int value = base64Value(decoded.points[i]);
            if (value < 0) {
                continue;
            }
            if (skip > 0) {
                skip--;
                continue;
            }
            if (count == 0) {
                byteStart = decoded.from[i];
            }
            bits = (bits << 6 | value) & 0xFFF;
            count += 6;
            if (count >= 8) {
                count -= 8;
                out.add((bits >>> count) & 0xFF, byteStart, decoded.to[i]);
                // Any bits left over belong to the next byte.
                byteStart = decoded.from[i];
            }
        }
    }

    private static int base64Value(int c) {
        if (c >= 'A' && c <= 'Z') {
            return c - 'A';
        }
        if (c >= 'a' && c <= 'z') {
            return c - 'a' + 26;
        }
        if (c >= '0' && c <= '9') {
            return c - '0' + 52;
        }
        return c == '+' || c == '-' ? 62 : c == '/' || c == '_' ? 63 : -1;
    }

    /** Decodes UTF-8 bytes into stretches of printable text, each followed by a separator. */
    private static final class Utf8 {
        private final Points out = new Points(16);
        private int stretch;
        private int point;
        private int needed;
        private int minimum;
        private int pointStart;

        void add(int value, int start, int end) {
            if (needed > 0) {
                if ((value & 0xC0) == 0x80) {
                    point = point << 6 | (value & 0x3F);
                    if (--needed == 0) {
                        if (point >= minimum
                                && point <= Character.MAX_CODE_POINT
                                && (point < Character.MIN_SURROGATE
                                        || point > Character.MAX_SURROGATE)) {
                            text(point, pointStart, end);
                        } else {
                            end();
                        }
                    }
                    return;
                }
                end();
            }
            if (value < 0x80) {
                text(value, start, end);
            } else if (value >= 0xC2 && value <= 0xDF) {
                begin(value & 0x1F, 1, 0x80, start);
            } else if (value >= 0xE0 && value <= 0xEF) {
                begin(value & 0x0F, 2, 0x800, start);
            } else if (value >= 0xF0 && value <= 0xF4) {
                begin(value & 0x07, 3, 0x10000, start);
            } else {
                end();
            }
        }

        private void begin(int bits, int continuation, int lowest, int start) {
            point = bits;
            needed = continuation;
            minimum = lowest;
            pointStart = start;
        }

        private void text(int value, int start, int end) {
            boolean printable =
                    value == '\t'
                            || value == '\n'
                            || value == '\r'
                            || (value >= 0x20 && value != 0x7F && (value < 0x80 || value >= 0xA0));
            if (printable) {
                out.add(value, start, end);
            } else {
                end();
            }
        }

        /** Ends the stretch, keeping it only if it can hold a passage. */
        void end() {
            needed = 0;
            if (out.length - stretch >= MIN_BASE64_POINTS) {
                out.add(SEPARATOR, 0, 0);
            } else {
                out.length = stretch;
            }
            stretch = out.length;
        }
    }
}
