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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;
import java.util.BitSet;
import java.util.List;
import org.zaproxy.zap.testutils.FuzzBudget;

/**
 * The report review redacts what the analyst selects and points out what looks sensitive. The text
 * is a scan's evidence: a site wrote most of it.
 */
class ReportTextFuzzTest {

    private static final int MAX_CHARS = 4096;
    private static final String MARKER = ReportTextRedaction.MARKER;

    /** A text that mixes what graphemes are made of with whatever the fuzzer finds. */
    private static String text(FuzzedDataProvider data, int max) {
        StringBuilder sb = new StringBuilder();
        String pieces =
                "e\u0301\ud83d\udc69\u200d\ud83d\udcbb\ud83c\uddeb\ud83c\uddf7\r\n\u0915\u094d\u0937"
                        + "\ud83d\udc4d\ud83c\udffd\ud800\udc00";
        while (sb.length() < max && data.remainingBytes() > 0) {
            if (data.consumeInt(0, 3) == 0) {
                int at = data.consumeInt(0, pieces.length() - 1);
                sb.append(pieces, at, Math.min(pieces.length(), at + data.consumeInt(1, 4)));
            } else {
                sb.append(data.consumeString(16));
            }
        }
        return sb.length() > max ? sb.substring(0, max) : sb.toString();
    }

    /** Grapheme boundaries start and end the text and never split a surrogate pair. */
    @FuzzTest(maxDuration = "30s")
    void graphemeBoundaries(FuzzedDataProvider data) {
        String source = text(data, MAX_CHARS);
        BitSet boundaries =
                FuzzBudget.within(
                        "finding graphemes", () -> ReportTextRedaction.graphemeBoundaries(source));
        assertTrue(boundaries.get(0));
        assertTrue(boundaries.get(source.length()));
        assertTrue(boundaries.length() <= source.length() + 1);
        for (int i = 1; i < source.length(); i++) {
            if (Character.isHighSurrogate(source.charAt(i - 1))
                    && Character.isLowSurrogate(source.charAt(i))) {
                assertFalse(boundaries.get(i), "a boundary inside a surrogate pair at " + i);
            }
        }
    }

    /**
     * Redacting a selection replaces whole graphemes around it, and redacting all matches leaves no
     * occurrence of the passage.
     */
    @FuzzTest(maxDuration = "30s")
    void redaction(FuzzedDataProvider data) {
        boolean all = data.consumeBoolean();
        int a = data.consumeInt(0, MAX_CHARS);
        int b = data.consumeInt(0, MAX_CHARS);
        String source = text(data, MAX_CHARS);
        if (source.isEmpty()) {
            return;
        }
        int start = Math.min(a, b) % source.length();
        int end = Math.min(source.length(), start + 1 + Math.abs(a - b) % 64);
        String result =
                FuzzBudget.within(
                        "redacting", () -> ReportTextRedaction.apply(source, start, end, all));
        BitSet boundaries = ReportTextRedaction.graphemeBoundaries(source);
        int left = boundaries.previousSetBit(start);
        int right = boundaries.nextSetBit(end);
        assertTrue(left <= start && right >= end && right <= source.length());
        if (!all) {
            assertEquals(
                    source.substring(0, left) + MARKER + source.substring(right),
                    result,
                    "redacting [" + start + ", " + end + ")");
            return;
        }
        String passage = source.substring(left, right);
        String neutral = "\uffff".repeat(MARKER.length());
        if (passage.contains("\uffff")) {
            return;
        }
        String shown = result.replace(MARKER, neutral);
        assertFalse(
                shown.contains(passage),
                "the passage survived redacting every match: " + passage + " in " + result);
        assertTrue(result.contains(MARKER));
    }

    /**
     * Suggestions are sorted, never overlap, lie inside the text, and an e-mail address in the text
     * is pointed out whatever surrounds it.
     */
    @FuzzTest(maxDuration = "30s")
    void sensitiveText(FuzzedDataProvider data) {
        boolean plant = data.consumeBoolean();
        String user = "q" + Integer.toString(data.consumeInt(0, Integer.MAX_VALUE), 36);
        String before = text(data, MAX_CHARS / 2);
        String after = text(data, MAX_CHARS / 2);
        String email = user + ".reviewer@mail-" + user + ".example";
        String text = plant ? before + " " + email + " " + after : before + after;
        List<ReportSensitiveText.Finding> found =
                FuzzBudget.within(
                        "finding sensitive text", () -> ReportSensitiveText.find(text, List.of()));
        int previousEnd = 0;
        for (ReportSensitiveText.Finding f : found) {
            assertTrue(f.start() >= previousEnd, "overlapping or unsorted: " + found);
            assertTrue(f.start() < f.end() && f.end() <= text.length(), "out of the text: " + f);
            previousEnd = f.end();
        }
        if (!plant || before.contains(MARKER) || after.contains(MARKER)) {
            return;
        }
        int at = before.length() + 1;
        int end = at + email.length();
        for (int i = at; i < end; i++) {
            int position = i;
            assertTrue(
                    found.stream().anyMatch(f -> f.start() <= position && position < f.end()),
                    "the e-mail address " + email + " is not pointed out at " + i + ": " + found);
        }
    }
}
