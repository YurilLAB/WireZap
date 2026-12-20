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

import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

/**
 * Seeded property tests of {@link ReportTextForms}: other forms of a random passage are found
 * wherever they are, the ranges are well formed, a simple reference agrees on short text, and
 * adversarial input stays linear. See {@link ReportFuzz} for a longer campaign.
 */
class ReportTextFormsFuzzUnitTest {

    /** Units whose letter case, accents and compatibility forms the reference also folds. */
    private static final String[] REFERENCE_UNITS = {
        "a", "A", "b", "B", "é", "É", "e\u0301", "E\u0301", "e", "ß", "ẞ", "ss", "SS", "ﬁ", "fi",
        "Ｂ", "ｂ", "𝐚", "1", "１", "-", " ", "  ", "\n", "\t", "+", "\u00A0", "x", "ø", "o", "İ",
        "i", "ı", "I", "ς", "σ", "Σ", "\u0301", "Ω", "ω", "\u2126", "K", "\u212A", "k", "\u3000"
    };

    private static final String[] PASSAGE_UNITS = {
        "a", "b", "r", "o", "w", "n", "Q", "Z", "1", "2", "9", "é", "ß", "ø", "王", "𝐚", "🔒", " ",
        "-", ".", "@", "_", "/", ":", "\""
    };

    // Separators that cannot join an escape or form with the encoded value next to them.
    private static final String[] NOISE = {" | ", " ", ", ", "\n", "x", "Q9", ":", "(", ")", "z"};

    @Test
    void findAgreesWithASimpleReferenceOnShortText() {
        long seed = ReportFuzz.seed(20261208);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(1500);
        for (int run = 0; run < iterations; run++) {
            String text = units(random, REFERENCE_UNITS, 1 + random.nextInt(9));
            String passage =
                    random.nextBoolean()
                            ? substring(random, text)
                            : units(random, REFERENCE_UNITS, 1 + random.nextInt(3));
            if (!ReportTextForms.searchable(passage)) {
                continue;
            }
            String context =
                    "seed " + seed + " run " + run + ": " + show(text) + " / " + show(passage);
            int[] ranges = ReportTextForms.find(text, passage);
            checkWellFormed(text, ranges, context);
            String spaced = referenceFold(passage, false);
            String joined = referenceFold(passage, true);
            // Every reported range holds the passage in one of the two foldings.
            for (int i = 0; i < ranges.length; i += 2) {
                String found = text.substring(ranges[i], ranges[i + 1]);
                assertTrue(
                        (!spaced.isEmpty() && referenceFold(found, false).contains(spaced))
                                || (!joined.isEmpty()
                                        && referenceFold(found, true).contains(joined)),
                        context + " reported " + show(found));
            }
            // Every shortest substring that folds to the passage lies inside a reported range.
            for (int[] match : referenceMatches(text, spaced, joined)) {
                boolean covered = false;
                for (int i = 0; i < ranges.length && !covered; i += 2) {
                    covered = ranges[i] <= match[0] && match[1] <= ranges[i + 1];
                }
                assertTrue(
                        covered, context + " missed " + show(text.substring(match[0], match[1])));
            }
        }
    }

    /**
     * The reference folds a whole substring at once: compatibility decomposition of the string,
     * accents removed, one letter case per code point, and whitespace runs folded with a regular
     * expression. It shares only the choice of which marks are accents with the implementation.
     */
    private static String referenceFold(String text, boolean joinLines) {
        String decomposed = Normalizer.normalize(text, Normalizer.Form.NFKD);
        var folded = new StringBuilder();
        decomposed
                .codePoints()
                .forEach(
                        point -> {
                            if (isAccent(point)) {
                                return;
                            }
                            if (point == '+') {
                                folded.append(' ');
                                return;
                            }
                            int lower = Character.toLowerCase(Character.toUpperCase(point));
                            switch (lower) {
                                case 0xDF -> folded.append("ss");
                                case 0xF8 -> folded.append('o');
                                default -> folded.appendCodePoint(lower);
                            }
                        });
        String result = folded.toString();
        if (joinLines) {
            result =
                    result.replaceAll(
                            "[\\s\\p{Zs}]*[\\n\\r\\u000B\\u000C\\u0085\\u2028\\u2029][\\s\\p{Zs}]*",
                            "");
        }
        return result.replaceAll("[\\s\\p{Zs}]+", " ");
    }

    private static boolean isAccent(int point) {
        return (point >= 0x0300 && point <= 0x036F)
                || (point >= 0x1AB0 && point <= 0x1AFF)
                || (point >= 0x1DC0 && point <= 0x1DFF)
                || (point >= 0x20D0 && point <= 0x20FF)
                || (point >= 0xFE20 && point <= 0xFE2F);
    }

    /**
     * Substrings on code point boundaries that fold to the passage and contain no shorter one. The
     * search folds a whitespace run as one unit, and a run that holds a line break is dropped when
     * lines are joined, so a substring may not start or end inside a run.
     */
    private static List<int[]> referenceMatches(String text, String spaced, String joined) {
        var starts = new ArrayList<Integer>();
        for (int i = 0; i < text.length(); i += Character.charCount(text.codePointAt(i))) {
            if (!splitsWhitespaceRun(text, i)) {
                starts.add(i);
            }
        }
        starts.add(text.length());
        var matches = new ArrayList<int[]>();
        for (int a = 0; a < starts.size(); a++) {
            for (int b = a + 1; b < starts.size(); b++) {
                String sub = text.substring(starts.get(a), starts.get(b));
                if ((!spaced.isEmpty() && referenceFold(sub, false).equals(spaced))
                        || (!joined.isEmpty() && referenceFold(sub, true).equals(joined))) {
                    matches.add(new int[] {starts.get(a), starts.get(b)});
                }
            }
        }
        // Keep only matches with no other match strictly inside them.
        var shortest = new ArrayList<int[]>();
        for (int[] match : matches) {
            boolean inner = false;
            for (int[] other : matches) {
                inner |=
                        other != match
                                && match[0] <= other[0]
                                && other[1] <= match[1]
                                && (other[0] != match[0] || other[1] != match[1]);
            }
            if (!inner) {
                shortest.add(match);
            }
        }
        return shortest;
    }

    private static boolean splitsWhitespaceRun(String text, int index) {
        return index > 0
                && index < text.length()
                && isRunSpace(text.codePointBefore(index))
                && isRunSpace(text.codePointAt(index));
    }

    private static boolean isRunSpace(int point) {
        return point == '+' || Character.isWhitespace(point) || Character.isSpaceChar(point);
    }

    @Test
    void findsEveryEncodedCaseFoldedOrWrappedFormOfARandomPassage() {
        long seed = ReportFuzz.seed(4_000_001);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(3000);
        for (int run = 0; run < iterations; run++) {
            String passage = passage(random);
            var text = new StringBuilder();
            var segments = new ArrayList<int[]>();
            int count = 1 + random.nextInt(4);
            for (int k = 0; k < count; k++) {
                text.append(NOISE[random.nextInt(NOISE.length)]);
                int start = text.length();
                text.append(encode(passage, random, 1 + random.nextInt(3)));
                segments.add(new int[] {start, text.length()});
            }
            text.append(NOISE[random.nextInt(NOISE.length)]);
            String source = text.toString();
            int[] ranges = ReportTextForms.find(source, passage);
            String context =
                    "seed " + seed + " run " + run + ": " + show(source) + " / " + show(passage);
            checkWellFormed(source, ranges, context);
            for (int[] segment : segments) {
                if (!covered(ranges, segment[0], segment[1])) {
                    fail(context + " missed " + show(source.substring(segment[0], segment[1])));
                }
            }
        }
    }

    @Test
    void findsTheBase64CharactersThatHoldAPassageAtEveryAlignment() {
        long seed = ReportFuzz.seed(64_646_464);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(3000);
        for (int run = 0; run < iterations; run++) {
            String passage = passage(random);
            // Shorter passages are not searched in Base64. Spaces fold together.
            if (passage.codePoints().filter(point -> point != ' ').count() < 4) {
                passage += "Row";
            }
            byte[] value = passage.getBytes(StandardCharsets.UTF_8);
            // Random bytes before and after the value shift its alignment and add noise.
            byte[] before = randomBytes(random, random.nextInt(7));
            byte[] after = randomBytes(random, random.nextInt(4));
            byte[] all = new byte[before.length + value.length + after.length];
            System.arraycopy(before, 0, all, 0, before.length);
            System.arraycopy(value, 0, all, before.length, value.length);
            System.arraycopy(after, 0, all, before.length + value.length, after.length);
            String encoded =
                    (random.nextBoolean() ? Base64.getEncoder() : Base64.getUrlEncoder())
                            .encodeToString(all);
            if (random.nextBoolean()) {
                encoded = encoded.replace("=", "");
            }
            // Characters holding any bit of the value, before line breaks are added.
            int first = before.length * 8 / 6;
            int last = ((before.length + value.length) * 8 - 1) / 6;
            int wrap = random.nextInt(3) == 0 ? 4 + random.nextInt(60) : Integer.MAX_VALUE;
            var text = new StringBuilder(random.nextBoolean() ? "Basic " : "token=");
            // Letters or digits glued to the front shift the run's alignment.
            for (int n = random.nextInt(4); n > 0; n--) {
                text.append("Qz9+_".charAt(random.nextInt(5)));
            }
            int start = -1;
            int end = -1;
            for (int i = 0; i < encoded.length(); i++) {
                if (i > 0 && i % wrap == 0) {
                    text.append(random.nextBoolean() ? "\n" : "\r\n");
                }
                if (i == first) {
                    start = text.length();
                }
                text.append(encoded.charAt(i));
                if (i == last) {
                    end = text.length();
                }
            }
            text.append(random.nextBoolean() ? "\n" : " end");
            String source = text.toString();
            int[] ranges = ReportTextForms.find(source, passage);
            String context =
                    "seed " + seed + " run " + run + ": " + show(source) + " / " + show(passage);
            checkWellFormed(source, ranges, context);
            assertTrue(covered(ranges, start, end), context);
        }
    }

    @Test
    void rangesAreSortedInBoundsAndKeepSurrogatePairsWhole() {
        long seed = ReportFuzz.seed(777);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(3000);
        for (int run = 0; run < iterations; run++) {
            String text = randomUnicode(random, random.nextInt(60));
            String passage =
                    random.nextInt(4) == 0
                            ? randomUnicode(random, 1 + random.nextInt(6))
                            : substring(random, text.isEmpty() ? "a" : text);
            String context = "seed " + seed + " run " + run;
            try {
                checkWellFormed(text, ReportTextForms.find(text, passage), context);
            } catch (RuntimeException e) {
                throw new AssertionError(context + ": " + show(text) + " / " + show(passage), e);
            }
        }
    }

    @Test
    void searchesAdversarialMixedEscapesInLinearTime() {
        // Each unit decodes differently in every pass, so every pass is folded and searched.
        for (String unit :
                new String[] {
                    "%2&#50;",
                    "&#x25;3&#50;",
                    "\\u0025&#x32;5",
                    "%25%32%35",
                    "&amp;#x25;32",
                    "%5Cu00%32%35",
                    "Y%2B%2F\\/a",
                    "\\\\\\u005C"
                }) {
            String source = unit.repeat((1 << 20) / unit.length());
            assertTimeoutPreemptively(
                    Duration.ofSeconds(10),
                    () -> {
                        var forms = ReportTextForms.in(source);
                        forms.find("%22" + unit);
                        forms.find("\"\"\"\"x");
                        forms.find(unit.repeat(3));
                    },
                    unit);
        }
    }

    static void checkWellFormed(String text, int[] ranges, String context) {
        assertTrue(ranges.length % 2 == 0, context);
        for (int i = 0; i < ranges.length; i += 2) {
            int start = ranges[i];
            int end = ranges[i + 1];
            assertTrue(0 <= start && start < end && end <= text.length(), context);
            if (i > 0) {
                assertTrue(
                        ranges[i - 2] < start || (ranges[i - 2] == start && ranges[i - 1] < end),
                        context + " unsorted or repeated range");
            }
            assertTrue(!splitsPair(text, start) && !splitsPair(text, end), context);
        }
    }

    private static boolean splitsPair(String text, int index) {
        return index > 0
                && index < text.length()
                && Character.isHighSurrogate(text.charAt(index - 1))
                && Character.isLowSurrogate(text.charAt(index));
    }

    private static boolean covered(int[] ranges, int start, int end) {
        for (int i = 0; i < ranges.length; i += 2) {
            if (ranges[i] <= start && end <= ranges[i + 1]) {
                return true;
            }
        }
        return false;
    }

    static String passage(Random random) {
        var result = new StringBuilder();
        result.append(PASSAGE_UNITS[random.nextInt(9)]);
        int length = 1 + random.nextInt(8);
        for (int i = 0; i < length; i++) {
            result.append(PASSAGE_UNITS[random.nextInt(PASSAGE_UNITS.length)]);
        }
        result.append(PASSAGE_UNITS[random.nextInt(9)]);
        return result.toString();
    }

    /** Applies up to three layers of encoding, after an optional change of case or spacing. */
    static String encode(String passage, Random random, int layers) {
        String result = random.nextBoolean() ? respell(passage, random) : passage;
        for (int layer = 0; layer < layers; layer++) {
            result =
                    switch (random.nextInt(4)) {
                        case 0 -> percent(result, random, false);
                        case 1 -> percent(result, random, true);
                        case 2 -> json(result, random);
                        default -> html(result, random);
                    };
        }
        return result;
    }

    /**
     * Another letter case, full-width letters, a decomposed accent, or other spacing. A value can
     * wrap inside words or at its spaces, but not both: the search folds a line break either to a
     * space or to nothing for the whole value.
     */
    static String respell(String passage, Random random) {
        boolean wrapWords = random.nextBoolean();
        var result = new StringBuilder();
        int previous = -1;
        for (int i = 0; i < passage.length(); ) {
            int point = passage.codePointAt(i);
            i += Character.charCount(point);
            if (wrapWords && previous > ' ' && point > ' ' && random.nextInt(8) == 0) {
                result.append(random.nextBoolean() ? "\n" : "\r\n");
            }
            switch (random.nextInt(5)) {
                case 0 -> result.appendCodePoint(Character.toUpperCase(point));
                case 1 -> {
                    if (point >= 'a' && point <= 'z') {
                        result.appendCodePoint(0xFF41 + point - 'a');
                    } else if (point == 'é') {
                        result.append("e\u0301");
                    } else if (point == ' ') {
                        result.append(wrapWords || random.nextBoolean() ? "\t" : "\n  ");
                    } else {
                        result.appendCodePoint(point);
                    }
                }
                default -> result.appendCodePoint(point);
            }
            previous = point;
        }
        return result.toString();
    }

    /**
     * URL encoding. Like a real encoder it always encodes the characters that start an escape, so
     * an escape from an earlier layer is never decoded early. Partly encoded escapes, as a
     * hand-made attack string can contain, are outside what the search promises.
     */
    static String percent(String value, Random random, boolean everyByte) {
        var result = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            int unit = b & 0xFF;
            if (everyByte
                    || unit >= 0x80
                    || unit <= ' '
                    || "%\\&#;\"".indexOf(unit) >= 0
                    || random.nextInt(3) == 0) {
                result.append(String.format(random.nextBoolean() ? "%%%02X" : "%%%02x", unit));
            } else {
                result.append((char) unit);
            }
        }
        return result.toString();
    }

    /** A JSON string body: backslashes, quotes and controls are always escaped. */
    static String json(String value, Random random) {
        var result = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c > 0x7E || random.nextInt(3) == 0) {
                result.append(String.format(random.nextBoolean() ? "\\u%04x" : "\\u%04X", (int) c));
            } else if (c == '"' || c == '\\' || (c == '/' && random.nextBoolean())) {
                result.append('\\').append(c);
            } else if (c == '\n') {
                result.append("\\n");
            } else if (c == '\r') {
                result.append("\\r");
            } else if (c == '\t') {
                result.append("\\t");
            } else {
                result.append(c);
            }
        }
        return result.toString();
    }

    /**
     * HTML character references, in the style of one of two common encoders: one escapes only
     * markup characters and perhaps letters outside ASCII, the other escapes every character that
     * is not a letter or digit, and some letters too.
     */
    static String html(String value, Random random) {
        boolean everySymbol = random.nextBoolean();
        var result = new StringBuilder();
        value.codePoints()
                .forEach(
                        point -> {
                            int choice = random.nextInt(4);
                            boolean symbol = !Character.isLetterOrDigit(point) || point > 0x7E;
                            if (point == '&') {
                                result.append("&amp;");
                            } else if (point == '"' && choice < 2) {
                                result.append("&quot;");
                            } else if (everySymbol && symbol && choice > 1) {
                                result.append("&#").append(point).append(';');
                            } else if (!everySymbol && (point < 0x80 || choice > 1)) {
                                result.appendCodePoint(point);
                            } else if (choice == 0) {
                                result.append("&#").append(point).append(';');
                            } else if (choice == 1) {
                                result.append(random.nextBoolean() ? "&#x" : "&#X")
                                        .append(Integer.toHexString(point))
                                        .append(';');
                            } else {
                                result.appendCodePoint(point);
                            }
                        });
        return result.toString();
    }

    private static byte[] randomBytes(Random random, int length) {
        var bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    private static String units(Random random, String[] units, int count) {
        var result = new StringBuilder();
        for (int i = 0; i < count; i++) {
            result.append(units[random.nextInt(units.length)]);
        }
        return result.toString();
    }

    /** A non-empty substring that starts and ends on code point boundaries. */
    static String substring(Random random, String text) {
        int start = random.nextInt(text.length());
        int end = start + 1 + random.nextInt(Math.min(8, text.length() - start));
        if (start > 0 && Character.isLowSurrogate(text.charAt(start))) {
            start--;
        }
        if (end < text.length() && Character.isLowSurrogate(text.charAt(end))) {
            end++;
        }
        return text.substring(start, end);
    }

    /** Text from many scripts and escapes, with marks, joiners and unpaired surrogates. */
    static String randomUnicode(Random random, int length) {
        String[] pool = {
            "a",
            "Z",
            "0",
            " ",
            "\n",
            "\r\n",
            "\t",
            "%",
            "%4",
            "%40",
            "%C3%A9",
            "%ED%A0%80",
            "\\u",
            "\\u00",
            "\\u0040",
            "\\uD83D\\uDD12",
            "\\",
            "&",
            "&#",
            "&#64;",
            "&#x1F512;",
            "&amp;",
            "&nbsp;",
            "=",
            "+",
            "/",
            "_",
            "-",
            "é",
            "e\u0301",
            "\u0301",
            "ß",
            "ẞ",
            "İ",
            "ı",
            "ς",
            "ﬁ",
            "ﷺ",
            "Ⅻ",
            "㎏",
            "Ｊ",
            "𝐉",
            "👩🏽\u200D💻",
            "🇺🇳",
            "\u200D",
            "\u200B",
            "\uD800",
            "\uDC00",
            "क\u094Dष",
            "ক\u09CDষ",
            "\u0600",
            "\u093C",
            "한",
            "\u1100\u1161",
            "王",
            "שלום",
            "مرحبا",
            "\uFE0F",
            "\uD83C\uDDFA",
            "\u2702",
            "\u200D\u2702",
            "cm93YW4",
            "QUFB",
            "Ym9i",
            "\u00AD",
            "\u3000",
            "\u2028"
        };
        var result = new StringBuilder();
        for (int i = 0; i < length; i++) {
            if (random.nextInt(8) == 0) {
                result.appendCodePoint(random.nextInt(Character.MAX_CODE_POINT + 1));
            } else {
                result.append(pool[random.nextInt(pool.length)]);
            }
        }
        return result.toString();
    }

    static String show(String text) {
        var result = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 0x20 && c < 0x7F) {
                result.append(c);
            } else {
                result.append(String.format("\\u%04X", (int) c));
            }
        }
        return result.toString();
    }
}
