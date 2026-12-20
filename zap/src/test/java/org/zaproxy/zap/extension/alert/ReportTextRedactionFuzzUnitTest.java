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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.zaproxy.zap.extension.alert.ReportTextFormsFuzzUnitTest.show;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.BitSet;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Seeded property tests of {@link ReportTextRedaction} and {@link ReportGraphemes}: redacting a
 * passage with all its forms leaves none of them, redaction agrees with a reference that removes
 * whole graphemes, and grapheme boundaries keep their invariants. See {@link ReportFuzz}.
 */
class ReportTextRedactionFuzzUnitTest {

    private static final String MARKER = "[REDACTED]";

    // Text around the forms: partial escapes, Base64 letters, accents and line breaks.
    private static final String[] NOISE = {
        " ", "\n", "x", "y", "Q", "=", "&", "?", "%", "\\", ";", "#", "1", "é", "\u0301", "[", "]",
        ":", "/", "+", "\"", "ab", "%2", "\\u00", "&#", "&#x", "&amp", "%25", "Zm9v", "\r\n", "\t"
    };

    @Test
    void redactingAPassageWithAllItsFormsLeavesNoneOfThem() {
        long seed = ReportFuzz.seed(31_337);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(4000);
        int checked = 0;
        for (int run = 0; run < iterations; run++) {
            // Short hexadecimal passages also occur inside escapes, where an exact match can cut
            // through an escape that encodes another form.
            String passage =
                    random.nextInt(3) == 0
                            ? hexadecimal(random, 1 + random.nextInt(3))
                            : ReportTextFormsFuzzUnitTest.passage(random);
            if (ReportTextForms.find(MARKER, passage).length > 0) {
                continue;
            }
            var text = new StringBuilder();
            int selection = -1;
            int pieces = 1 + random.nextInt(6);
            for (int k = 0; k < pieces; k++) {
                for (int n = random.nextInt(4); n > 0; n--) {
                    text.append(NOISE[random.nextInt(NOISE.length)]);
                }
                if (selection < 0 && (k == 0 || random.nextInt(3) == 0)) {
                    selection = text.length();
                    text.append(passage);
                } else if (random.nextInt(5) == 0) {
                    text.append(base64(passage, random));
                } else {
                    text.append(
                            ReportTextFormsFuzzUnitTest.encode(passage, random, random.nextInt(4)));
                }
            }
            for (int n = random.nextInt(3); n > 0; n--) {
                text.append(NOISE[random.nextInt(NOISE.length)]);
            }
            String source = text.toString();
            String context =
                    "seed " + seed + " run " + run + ": " + show(source) + " / " + show(passage);
            var found =
                    ReportTextRedaction.occurrences(
                            source, selection, selection + passage.length());
            String redacted = ReportTextRedaction.redact(source, found.allForms());
            assertFalse(redacted.contains(found.passage()), context + " -> " + show(redacted));
            int[] left = ReportTextForms.find(redacted, found.passage());
            assertEquals(
                    0,
                    left.length,
                    () -> context + " -> " + show(redacted) + " keeps " + Arrays.toString(left));
            checked++;
        }
        assertTrue(checked > iterations / 2, "Too few passages were checked: " + checked);
    }

    private static String hexadecimal(Random random, int length) {
        var result = new StringBuilder();
        for (int i = 0; i < length; i++) {
            result.append("0123456789abcdefABCDEF".charAt(random.nextInt(22)));
        }
        return result.toString();
    }

    private static String base64(String passage, Random random) {
        byte[] value =
                ReportTextFormsFuzzUnitTest.respell(passage, random)
                        .replace("\n", "")
                        .replace("\r", "")
                        .getBytes(StandardCharsets.UTF_8);
        byte[] all = new byte[random.nextInt(3) + value.length + random.nextInt(3)];
        random.nextBytes(all);
        int offset = random.nextInt(all.length - value.length + 1);
        System.arraycopy(value, 0, all, offset, value.length);
        return (random.nextBoolean() ? Base64.getEncoder() : Base64.getUrlEncoder())
                .encodeToString(all);
    }

    @Test
    void redactionMatchesAReferenceThatRemovesWholeGraphemes() {
        long seed = ReportFuzz.seed(2_029);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(5000);
        for (int run = 0; run < iterations; run++) {
            String source =
                    ReportTextFormsFuzzUnitTest.randomUnicode(random, 1 + random.nextInt(30));
            int[] ranges = randomRanges(random, source.length());
            String context = "seed " + seed + " run " + run + ": " + show(source);
            BitSet boundaries = ReportGraphemes.boundaries(source);
            // Reference: mark each range widened to whole graphemes, then replace every run of
            // marked characters with one marker.
            var removed = new BitSet(source.length());
            for (int i = 0; i < ranges.length; i += 2) {
                removed.set(
                        boundaries.previousSetBit(ranges[i]), boundaries.nextSetBit(ranges[i + 1]));
            }
            var expected = new StringBuilder();
            for (int i = 0; i < source.length(); i++) {
                if (!removed.get(i)) {
                    expected.append(source.charAt(i));
                } else if (i == 0 || !removed.get(i - 1)) {
                    expected.append(MARKER);
                }
            }
            String actual = ReportTextRedaction.redact(source, ranges);
            assertEquals(expected.toString(), actual, context + " " + Arrays.toString(ranges));
            // Every kept stretch starts and ends on a grapheme boundary of the source.
            for (int i = removed.nextSetBit(0); i >= 0; i = removed.nextSetBit(i)) {
                int end = removed.nextClearBit(i);
                assertTrue(boundaries.get(i) && boundaries.get(end), context);
                i = end;
            }
            if (!hasUnpairedSurrogate(source)) {
                assertFalse(hasUnpairedSurrogate(actual), context);
            }
        }
    }

    /** Sorted ranges that may start or end inside a grapheme or a surrogate pair. */
    private static int[] randomRanges(Random random, int length) {
        int count = random.nextInt(4);
        int[] ranges = new int[count * 2];
        for (int i = 0; i < count; i++) {
            int start = random.nextInt(length);
            ranges[i * 2] = start;
            ranges[i * 2 + 1] = start + 1 + random.nextInt(Math.min(6, length - start));
        }
        // Sort the pairs by start.
        long[] packed = new long[count];
        for (int i = 0; i < count; i++) {
            packed[i] = (long) ranges[i * 2] << 32 | ranges[i * 2 + 1];
        }
        Arrays.sort(packed);
        for (int i = 0; i < count; i++) {
            ranges[i * 2] = (int) (packed[i] >>> 32);
            ranges[i * 2 + 1] = (int) packed[i];
        }
        return ranges;
    }

    private static boolean hasUnpairedSurrogate(String text) {
        return text.codePoints().anyMatch(c -> c >= 0xD800 && c <= 0xDFFF);
    }

    @Test
    void occurrencesAreConsistentWithTheSelectionAndTheText() {
        long seed = ReportFuzz.seed(8_675_309);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(4000);
        for (int run = 0; run < iterations; run++) {
            String source =
                    ReportTextFormsFuzzUnitTest.randomUnicode(random, 1 + random.nextInt(40));
            int start = random.nextInt(source.length());
            int end = start + 1 + random.nextInt(Math.min(10, source.length() - start));
            String context =
                    "seed " + seed + " run " + run + ": " + show(source) + " " + start + "-" + end;
            var found = ReportTextRedaction.occurrences(source, start, end);
            BitSet boundaries = ReportGraphemes.boundaries(source);
            int[] selection = found.selection();
            // The selection widens to whole graphemes and is the passage.
            assertTrue(selection[0] <= start && end <= selection[1], context);
            assertTrue(boundaries.get(selection[0]) && boundaries.get(selection[1]), context);
            assertEquals(source.substring(selection[0], selection[1]), found.passage(), context);
            // Exact occurrences are every literal match, the selection among them.
            var expected = new StringBuilder();
            for (int i = source.indexOf(found.passage());
                    i >= 0;
                    i = source.indexOf(found.passage(), i + 1)) {
                expected.append(i).append(',').append(i + found.passage().length()).append(' ');
            }
            var actual = new StringBuilder();
            for (int i = 0; i < found.exact().length; i += 2) {
                actual.append(found.exact()[i])
                        .append(',')
                        .append(found.exact()[i + 1])
                        .append(' ');
            }
            assertEquals(expected.toString(), actual.toString(), context);
            assertTrue(actual.indexOf(selection[0] + "," + selection[1] + " ") >= 0, context);
            // Counted forms are a subset of all forms, and nothing is counted twice.
            int[] forms = found.forms();
            for (int i = 0; i < found.similar().length; i += 2) {
                boolean listed = false;
                for (int j = 0; j < forms.length && !listed; j += 2) {
                    listed =
                            forms[j] == found.similar()[i]
                                    && forms[j + 1] == found.similar()[i + 1];
                }
                assertTrue(listed, context);
            }
            assertTrue(
                    found.remainingAfterSelection() < found.exactCount() + found.similarCount(),
                    context);
            // A form is counted when some character of it lies outside every exact occurrence,
            // widened to whole graphemes, because redacting the exact occurrences leaves it
            // visible.
            int counted = 0;
            for (int j = 0; j < forms.length; j += 2) {
                boolean visible = false;
                for (int k = forms[j]; k < forms[j + 1] && !visible; k++) {
                    boolean inside = false;
                    for (int e = 0; e < found.exact().length && !inside; e += 2) {
                        inside =
                                boundaries.previousSetBit(found.exact()[e]) <= k
                                        && k < boundaries.nextSetBit(found.exact()[e + 1]);
                    }
                    visible = !inside;
                }
                counted += visible ? 1 : 0;
            }
            assertEquals(counted, found.similarCount(), context);
            // Redacting the selection removes only what lies wholly inside it.
            int remaining = 0;
            for (int[] ranges : new int[][] {found.exact(), found.similar()}) {
                for (int j = 0; j < ranges.length; j += 2) {
                    remaining += ranges[j] < selection[0] || ranges[j + 1] > selection[1] ? 1 : 0;
                }
            }
            assertEquals(remaining, found.remainingAfterSelection(), context);
            int[] all = found.allForms();
            assertEquals(found.exact().length + forms.length, all.length, context);
            for (int i = 2; i < all.length; i += 2) {
                assertTrue(all[i - 2] <= all[i], context);
            }
            String redacted = ReportTextRedaction.redact(source, all);
            if (found.passage().chars().noneMatch(c -> MARKER.indexOf(c) >= 0)) {
                assertFalse(redacted.contains(found.passage()), context);
            }
        }
    }

    @Test
    void graphemeBoundariesKeepPairsTogetherAndRestartAfterAControl() {
        long seed = ReportFuzz.seed(29);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(5000);
        for (int run = 0; run < iterations; run++) {
            String left = ReportTextFormsFuzzUnitTest.randomUnicode(random, random.nextInt(12));
            String right = ReportTextFormsFuzzUnitTest.randomUnicode(random, random.nextInt(12));
            String context = "seed " + seed + " run " + run + ": " + show(left + "|" + right);
            BitSet whole = ReportGraphemes.boundaries(left);
            assertTrue(whole.get(0) && whole.get(left.length()), context);
            assertEquals(left.length(), whole.length() - 1, context);
            for (int i = 1; i < left.length(); i++) {
                if (Character.isHighSurrogate(left.charAt(i - 1))
                        && Character.isLowSurrogate(left.charAt(i))) {
                    assertFalse(whole.get(i), context);
                }
            }
            // A control character other than CR or LF always breaks on both sides (GB4, GB5), so
            // no state from the left part, such as an odd regional indicator count, a pending
            // emoji joiner or an Indic linker, reaches the right part.
            char control = random.nextBoolean() ? '\u0001' : '\u001F';
            BitSet joined = ReportGraphemes.boundaries(left + control + right);
            var expected = (BitSet) whole.clone();
            expected.set(left.length() + 1);
            BitSet tail = ReportGraphemes.boundaries(right);
            for (int i = tail.nextSetBit(0); i >= 0; i = tail.nextSetBit(i + 1)) {
                expected.set(left.length() + 1 + i);
            }
            assertEquals(expected, joined, context);
        }
    }

    @Test
    void graphemeBoundariesAgreeWithARuleByRuleReferenceOnLongSequences() throws Exception {
        var reference = new GraphemeReference();
        // The reference must first reproduce every published test vector.
        var points = new java.util.TreeSet<Integer>();
        var stream = getClass().getResourceAsStream("GraphemeBreakTest-18.0.0.txt");
        try (var reader =
                new java.io.BufferedReader(
                        new java.io.InputStreamReader(stream, StandardCharsets.UTF_8))) {
            for (String line; (line = reader.readLine()) != null; ) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var source = new StringBuilder();
                for (String token : line.split(" ")) {
                    if (!token.equals("÷") && !token.equals("×")) {
                        int point = Integer.parseInt(token, 16);
                        points.add(point);
                        source.appendCodePoint(point);
                    }
                }
                assertEquals(
                        ReportGraphemes.boundaries(source.toString()),
                        reference.boundaries(source.toString()),
                        line);
            }
        }
        // Longer sequences of the same characters, and a few more, exercise the state that the
        // implementation carries from one character to the next.
        for (int extra : new int[] {0x2702, 0x1F469, 0x1F3FD, 0xFE0F, 0xD800, 0x1F1FA}) {
            points.add(extra);
        }
        Integer[] pool = points.toArray(new Integer[0]);
        long seed = ReportFuzz.seed(1_337);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(20_000);
        for (int run = 0; run < iterations; run++) {
            var source = new StringBuilder();
            for (int n = 1 + random.nextInt(14); n > 0; n--) {
                source.appendCodePoint(pool[random.nextInt(pool.length)]);
            }
            String text = source.toString();
            assertEquals(
                    reference.boundaries(text),
                    ReportGraphemes.boundaries(text),
                    "seed " + seed + " run " + run + ": " + show(text));
        }
    }

    /**
     * UAX #29 extended grapheme cluster rules, each checked on its own by looking back from the
     * candidate boundary. It reads the character properties from {@link ReportGraphemes}, whose
     * data the published vectors check, but none of its state.
     */
    private static final class GraphemeReference {
        private final java.lang.reflect.Method classify;
        private final BitSet pictographs;
        private final BitSet linkers;
        private final BitSet extenders;
        private final BitSet consonants;

        GraphemeReference() throws ReflectiveOperationException {
            classify = ReportGraphemes.class.getDeclaredMethod("classify", int.class);
            classify.setAccessible(true);
            pictographs = bits("PICTOGRAPHS");
            linkers = bits("LINKERS");
            extenders = bits("INDIC_EXTENDERS");
            consonants = bits("CONSONANTS");
        }

        private static BitSet bits(String name) throws ReflectiveOperationException {
            var field = ReportGraphemes.class.getDeclaredField(name);
            field.setAccessible(true);
            return (BitSet) field.get(null);
        }

        private String gcb(int point) {
            try {
                return ((Enum<?>) classify.invoke(null, point)).name();
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(e);
            }
        }

        BitSet boundaries(String text) {
            int[] points = text.codePoints().toArray();
            String[] gcb = new String[points.length];
            for (int i = 0; i < points.length; i++) {
                gcb[i] = gcb(points[i]);
            }
            var result = new BitSet();
            result.set(0);
            int offset = 0;
            for (int i = 0; i < points.length; i++) {
                if (i > 0 && breaks(points, gcb, i)) {
                    result.set(offset);
                }
                offset += Character.charCount(points[i]);
            }
            result.set(offset);
            return result;
        }

        private boolean breaks(int[] p, String[] g, int i) {
            String left = g[i - 1];
            String right = g[i];
            if (left.equals("CR") && right.equals("LF")) { // GB3
                return false;
            }
            if (Set.of("CR", "LF", "CONTROL").contains(left)) { // GB4
                return true;
            }
            if (Set.of("CR", "LF", "CONTROL").contains(right)) { // GB5
                return true;
            }
            if (left.equals("L") && Set.of("L", "V", "LV", "LVT").contains(right)) { // GB6
                return false;
            }
            if (Set.of("LV", "V").contains(left) && Set.of("V", "T").contains(right)) { // GB7
                return false;
            }
            if (Set.of("LVT", "T").contains(left) && right.equals("T")) { // GB8
                return false;
            }
            if (Set.of("EXTEND", "ZWJ", "SPACINGMARK").contains(right)) { // GB9, GB9a
                return false;
            }
            if (left.equals("PREPEND")) { // GB9b
                return false;
            }
            if (consonants.get(p[i])) { // GB9c, as the Unicode 18 vectors define it
                boolean linker = false;
                for (int k = i - 1; k >= 0 && (linkers.get(p[k]) || extenders.get(p[k])); k--) {
                    linker |= linkers.get(p[k]);
                }
                if (linker) {
                    return false;
                }
            }
            if (pictographs.get(p[i]) && left.equals("ZWJ")) { // GB11
                int k = i - 2;
                while (k >= 0 && g[k].equals("EXTEND")) {
                    k--;
                }
                if (k >= 0 && pictographs.get(p[k])) {
                    return false;
                }
            }
            if (right.equals("REGIONAL_INDICATOR")) { // GB12, GB13
                int count = 0;
                for (int k = i - 1; k >= 0 && g[k].equals("REGIONAL_INDICATOR"); k--) {
                    count++;
                }
                if (count % 2 == 1) {
                    return false;
                }
            }
            return true; // GB999
        }
    }

    @Test
    void regionalIndicatorsPairFromTheStartOfEachRun() {
        String flag = "🇺";
        for (int count = 1; count <= 9; count++) {
            String run = flag.repeat(count);
            for (String prefix : new String[] {"", "a", "\u0301", "\n"}) {
                BitSet boundaries = ReportGraphemes.boundaries(prefix + run + "b");
                for (int i = 0; i < count; i++) {
                    int offset = prefix.length() + i * 2;
                    assertEquals(i % 2 == 0, boundaries.get(offset), prefix + count + " " + i);
                }
            }
        }
        assertArrayEquals(
                new int[] {0, 4, 8, 10},
                ReportGraphemes.boundaries(flag.repeat(5)).stream().toArray());
    }
}
