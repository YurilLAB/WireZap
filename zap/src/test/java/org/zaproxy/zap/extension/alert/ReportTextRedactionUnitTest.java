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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.BitSet;
import java.util.Random;
import org.junit.jupiter.api.Test;

class ReportTextRedactionUnitTest {

    @Test
    void removesOneSelectionOrAllExactOccurrences() {
        String source = "Name.*X Name.*X NAME.*X";
        assertEquals("[REDACTED] Name.*X NAME.*X", ReportTextRedaction.apply(source, 0, 7, false));
        assertEquals(
                "[REDACTED] [REDACTED] NAME.*X", ReportTextRedaction.apply(source, 0, 7, true));
    }

    @Test
    void countsExactMatchesAndOtherFormsBeforeRedacting() {
        String source = "Owner: Rowan\nReviewer: ROWAN\nBackup: Rowan\nLink: ?u=rowan%40x.test";
        var found = ReportTextRedaction.occurrences(source, 7, 12);
        assertEquals("Rowan", found.passage());
        assertArrayEquals(new int[] {7, 12}, found.selection());
        assertEquals(2, found.exactCount());
        assertEquals(2, found.similarCount());
        assertEquals(3, found.remainingAfterSelection());
        assertEquals(
                "Owner: [REDACTED]\nReviewer: ROWAN\nBackup: [REDACTED]\nLink: ?u=rowan%40x.test",
                ReportTextRedaction.redact(source, found.exact()));
        assertEquals(
                "Owner: [REDACTED]\nReviewer: [REDACTED]\nBackup: [REDACTED]\n"
                        + "Link: ?u=[REDACTED]%40x.test",
                ReportTextRedaction.redact(source, found.allForms()));
        assertEquals(
                ReportTextRedaction.apply(source, 7, 12, false),
                ReportTextRedaction.redact(source, found.selection()));
    }

    @Test
    void redactsEncodedFormsOfAValueAsWholeEscapes() {
        String json = "{\"a\":\"alice@example.com\",\"b\":\"alice\\u0040example.com\"}";
        int start = json.indexOf("alice");
        var found = ReportTextRedaction.occurrences(json, start, start + 17);
        assertEquals(1, found.exactCount());
        assertEquals(1, found.similarCount());
        assertEquals(1, found.remainingAfterSelection());
        assertEquals(
                "{\"a\":\"[REDACTED]\",\"b\":\"[REDACTED]\"}",
                ReportTextRedaction.redact(json, found.allForms()));
    }

    @Test
    void redactsAccentedWideAndBase64FormsAsWholeGraphemes() {
        String source = "Jose, JOSÉ, JOSE\u0301, Ｊｏｓｅ, JOSE\u093C, Jos%C3%A9, Basic Sm9zZTpwdw==";
        var found = ReportTextRedaction.occurrences(source, 0, 4);
        assertEquals(1, found.exactCount());
        assertEquals(6, found.similarCount());
        // The combining accent belongs to the form it follows.
        int decomposed = source.indexOf("JOSE\u0301");
        assertArrayEquals(new int[] {decomposed, decomposed + 5}, slice(found.similar(), 1));
        // The Devanagari nukta is not an accent, so the form ends before it, and the redaction
        // takes the whole grapheme.
        assertEquals(
                "[REDACTED], [REDACTED], [REDACTED], [REDACTED], [REDACTED], [REDACTED],"
                        + " Basic [REDACTED]pwdw==",
                ReportTextRedaction.redact(source, found.allForms()));
    }

    private static int[] slice(int[] ranges, int index) {
        return new int[] {ranges[index * 2], ranges[index * 2 + 1]};
    }

    @Test
    void countsAndRemovesAValueBrokenUpByInvisibleCharacters() {
        String source = "token secret, again s\u200Bec\u00ADret.";
        var found = ReportTextRedaction.occurrences(source, 6, 12);
        assertEquals(1, found.exactCount());
        assertEquals(1, found.similarCount());
        assertEquals(
                "token [REDACTED], again [REDACTED].",
                ReportTextRedaction.redact(source, found.allForms()));
    }

    @Test
    void ignoresFormsThatAnExactMatchAlreadyCovers() {
        // The form "aa" at the selection is the exact match itself. "Aa" shares only one character
        // with it, so its "A" would stay visible and it counts as another form.
        var found = ReportTextRedaction.occurrences("Aaa", 1, 3);
        assertEquals(1, found.exactCount());
        assertEquals(1, found.similarCount());
        // A form wholly inside the exact match disappears with it.
        found = ReportTextRedaction.occurrences("xAbcx Abc", 1, 4);
        assertEquals(2, found.exactCount());
        assertEquals(0, found.similarCount());
        // Punctuation alone would match every space, so it has no other forms.
        found = ReportTextRedaction.occurrences("a+b a b", 1, 2);
        assertEquals(1, found.exactCount());
        assertEquals(0, found.similarCount());
        assertEquals(0, found.remainingAfterSelection());
    }

    @Test
    void includingOtherFormsAlsoRemovesFormsThatAnExactMatchOnlyPartlyCovers() {
        // The upper-case form shares its last character with the exact match.
        String source = "A1B2C3D4a1b2c3d4a";
        var found = ReportTextRedaction.occurrences(source, 8, 17);
        assertEquals(1, found.exactCount());
        // It is counted, so the confirmation offers to include it rather than leave A1B2C3D4.
        assertEquals(1, found.similarCount());
        assertEquals(1, found.remainingAfterSelection());
        assertEquals("[REDACTED]", ReportTextRedaction.redact(source, found.allForms()));
        // The literal 1 inside &#51; cuts through %&#51;&#49;, which decodes to %31 and then 1.
        source = "1 %&#51;&#49;";
        found = ReportTextRedaction.occurrences(source, 0, 1);
        assertArrayEquals(new int[] {0, 1, 6, 7}, found.exact());
        assertEquals("[REDACTED] [REDACTED]", ReportTextRedaction.redact(source, found.allForms()));
    }

    @Test
    void redactsSortedRangesAndMergesTouchingOnes() {
        assertEquals(
                "[REDACTED] c [REDACTED]",
                ReportTextRedaction.redact("ab c de", new int[] {0, 1, 1, 2, 5, 7}));
        assertEquals("abc", ReportTextRedaction.redact("abc", new int[0]));
        assertThrows(
                IllegalArgumentException.class,
                () -> ReportTextRedaction.redact("abcd", new int[] {2, 3, 0, 1}));
        assertThrows(
                IllegalArgumentException.class,
                () -> ReportTextRedaction.redact("abcd", new int[] {2, 5}));
    }

    @Test
    void expandsPartialUnicodeSelectionsAndOverlappingMatches() {
        String cluster = "👩🏽‍💻";
        assertEquals(
                "X[REDACTED]Y[REDACTED]",
                ReportTextRedaction.apply("X" + cluster + "Y" + cluster, 2, 3, true));
        assertEquals("A[REDACTED]B", ReportTextRedaction.apply("Ae\u0301B", 2, 3, false));
        assertEquals("[REDACTED]-[REDACTED]", ReportTextRedaction.apply("aaaaa-aaa", 1, 4, true));
        assertEquals("[REDACTED] [REDACTED]", ReportTextRedaction.apply("a a\u0301", 0, 1, true));
        // Matches starting inside adjacent graphemes still form a single removed span.
        assertEquals(
                "[REDACTED]\n[REDACTED]",
                ReportTextRedaction.apply("a\u0301e\u0301\n\u0301", 5, 6, true));
    }

    @Test
    void preservesNeighborsWhenAJoinerDoesNotConnectTwoPictographs() {
        // U+2701 is not Extended_Pictographic in Unicode 18. U+2702 is.
        for (String pair : new String[] {"✁‍✁", "✁‍✂", "✂‍✁"}) {
            assertEquals(
                    "[REDACTED]" + pair.charAt(2), ReportTextRedaction.apply(pair, 0, 1, false));
            assertEquals(
                    pair.substring(0, 2) + "[REDACTED]",
                    ReportTextRedaction.apply(pair, 2, 3, false));
        }
        for (String cluster : new String[] {"✂‍✂", "✂️‍✂", "👩‍👩‍💻"}) {
            assertEquals("[REDACTED]", ReportTextRedaction.apply(cluster, 0, 1, false));
        }
        assertEquals("✁‍[REDACTED] ✁‍[REDACTED]", ReportTextRedaction.apply("✁‍✂ ✁‍✂", 2, 3, true));
    }

    @Test
    void expandsSelectionsForCharactersNewerThanTheJdk() {
        // U+113D1 Tulu-Tigalari Repha precedes the next letter in the same cluster.
        String repha = Character.toString(0x113D1);
        assertEquals("A[REDACTED]C", ReportTextRedaction.apply("A" + repha + "BC", 3, 4, false));
    }

    @Test
    void isolatesUnpairedSurrogatesAndKeepsValidPairsTogether() {
        assertEquals("\uD800[REDACTED]", ReportTextRedaction.apply("\uD800\u0301", 1, 2, false));
        assertEquals("[REDACTED]\uDC00", ReportTextRedaction.apply("\u0600\uDC00", 0, 1, false));
        assertEquals("[REDACTED]", ReportTextRedaction.apply("\uD800\uDC00\u0301", 1, 2, false));
    }

    @Test
    void matchesEveryUnicode18GraphemeBreakVector() throws IOException {
        var stream = getClass().getResourceAsStream("GraphemeBreakTest-18.0.0.txt");
        assertNotNull(stream);
        int count = 0;
        try (var reader =
                new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            for (String line; (line = reader.readLine()) != null; ) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var source = new StringBuilder();
                var expected = new BitSet();
                for (String token : line.split(" ")) {
                    if (token.equals("÷")) {
                        expected.set(source.length());
                    } else if (!token.equals("×")) {
                        source.appendCodePoint(Integer.parseInt(token, 16));
                    }
                }
                assertEquals(
                        expected, ReportTextRedaction.graphemeBoundaries(source.toString()), line);
                count++;
            }
        }
        assertEquals(853, count);
    }

    @Test
    void rejectsEmptyOrStaleSelections() {
        assertThrows(
                IllegalArgumentException.class,
                () -> ReportTextRedaction.apply("abc", 2, 2, false));
        assertThrows(
                IllegalArgumentException.class,
                () -> ReportTextRedaction.apply("abc", -1, 3, true));
        assertThrows(
                IllegalArgumentException.class, () -> ReportTextRedaction.apply("abc", 2, 4, true));
    }

    @Test
    void removesEveryPartOfLinkedIndicConsonantsAsOneSelection() {
        for (String cluster : new String[] {"क्ष", "ক্ষ", "ત્ક", "क्‍ष", "क़‍्त", "क्त्य", "က္က"}) {
            String text = "a" + cluster + "-" + cluster + "z";
            for (int i = 1; i <= cluster.length(); i++) {
                assertEquals(
                        "a[REDACTED]-" + cluster + "z",
                        ReportTextRedaction.apply(text, i, i + 1, false));
                assertEquals(
                        "a[REDACTED]-[REDACTED]z", ReportTextRedaction.apply(text, i, i + 1, true));
            }
        }
    }

    @Test
    void aLinkerMayStartAClusterOrFollowPunctuation() {
        assertEquals("[REDACTED]", ReportTextRedaction.apply("्त", 1, 2, false));
        assertEquals("[REDACTED]", ReportTextRedaction.apply("?्त", 2, 3, false));
        assertEquals("[REDACTED]", ReportTextRedaction.apply("ᳵক", 1, 2, false));
    }

    @Test
    void leavesIndependentLettersIntactAcrossNonJoiningBoundaries() {
        for (String prefix : new String[] {"क", "अ", "क् ", "क्‌", "क्a"}) {
            assertEquals(
                    prefix + "[REDACTED]",
                    ReportTextRedaction.apply(
                            prefix + "ष", prefix.length(), prefix.length() + 1, false));
        }
    }

    @Test
    void agreesWithAllOverlappingLiteralRanges() {
        var random = new Random(39517);
        for (int run = 0; run < 3000; run++) {
            var source = new StringBuilder();
            int length = 1 + random.nextInt(96);
            for (int i = 0; i < length; i++) {
                source.append("ab.*[".charAt(random.nextInt(5)));
            }
            String original = source.toString();
            int left = random.nextInt(length);
            int right = left + 1 + random.nextInt(length - left);
            String needle = original.substring(left, right);
            var removed = new BitSet(length);
            for (int pos = 0; pos + needle.length() <= length; pos++) {
                if (original.startsWith(needle, pos)) {
                    removed.set(pos, pos + needle.length());
                }
            }
            var expected = new StringBuilder();
            for (int pos = 0; pos < length; pos++) {
                if (!removed.get(pos)) {
                    expected.append(original.charAt(pos));
                } else if (pos == 0 || !removed.get(pos - 1)) {
                    expected.append("[REDACTED]");
                }
            }
            assertEquals(
                    expected.toString(), ReportTextRedaction.apply(original, left, right, true));
        }
    }
}
