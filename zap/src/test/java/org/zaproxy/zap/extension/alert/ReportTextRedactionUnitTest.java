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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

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
