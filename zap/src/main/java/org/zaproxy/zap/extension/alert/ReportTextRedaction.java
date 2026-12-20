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

import java.util.Arrays;
import java.util.BitSet;

/** Removes selected UTF-16 ranges without leaving partial graphemes in the resulting text. */
final class ReportTextRedaction {

    static final String MARKER = "[REDACTED]";

    private ReportTextRedaction() {}

    static BitSet graphemeBoundaries(String source) {
        return ReportGraphemes.boundaries(source);
    }

    static String apply(String source, int start, int end, boolean allMatches) {
        checkSelection(source, start, end);
        var boundaries = graphemeBoundaries(source);
        start = boundaries.previousSetBit(start);
        end = boundaries.nextSetBit(end);
        if (!allMatches) {
            return source.substring(0, start) + MARKER + source.substring(end);
        }
        return redact(source, boundaries, exactMatches(source, source.substring(start, end)));
    }

    private static void checkSelection(String source, int start, int end) {
        if (start < 0 || start >= end || end > source.length()) {
            throw new IllegalArgumentException("Invalid text selection");
        }
    }

    /**
     * What a redaction of the selected passage affects, counted before the user confirms it.
     *
     * @param passage the selection, expanded to whole graphemes.
     * @param selection the expanded selection, as {@code [start, end]}.
     * @param exact every exact, case-sensitive occurrence of the passage, the selection included.
     * @param similar other forms of the passage that exact occurrences do not cover completely,
     *     such as another letter case or an escaped form.
     * @param forms every other form of the passage, also those that an exact occurrence only partly
     *     overlaps, such as an escape that a literal match cuts through.
     */
    record Occurrences(String passage, int[] selection, int[] exact, int[] similar, int[] forms) {

        int exactCount() {
            return exact.length / 2;
        }

        int similarCount() {
            return similar.length / 2;
        }

        /**
         * Exact occurrences and other forms that remain visible, wholly or in part, after redacting
         * the selection.
         */
        int remainingAfterSelection() {
            return countOutside(exact, selection) + countOutside(similar, selection);
        }

        /**
         * Exact occurrences and every other form, sorted by start. A form that an exact occurrence
         * only partly overlaps is included too, so no part of it stays visible.
         */
        int[] allForms() {
            var merged = new int[exact.length + forms.length];
            int e = 0;
            int s = 0;
            for (int i = 0; i < merged.length; i += 2) {
                int[] next =
                        s == forms.length || (e < exact.length && exact[e] <= forms[s])
                                ? exact
                                : forms;
                int offset = next == exact ? e : s;
                merged[i] = next[offset];
                merged[i + 1] = next[offset + 1];
                if (next == exact) {
                    e += 2;
                } else {
                    s += 2;
                }
            }
            return merged;
        }

        private static int countOutside(int[] ranges, int[] selection) {
            int count = 0;
            for (int i = 0; i < ranges.length; i += 2) {
                // Redacting the selection removes a range only if the selection covers all of it.
                if (ranges[i] < selection[0] || ranges[i + 1] > selection[1]) {
                    count++;
                }
            }
            return count;
        }
    }

    static Occurrences occurrences(String source, int start, int end) {
        checkSelection(source, start, end);
        var boundaries = graphemeBoundaries(source);
        start = boundaries.previousSetBit(start);
        end = boundaries.nextSetBit(end);
        String passage = source.substring(start, end);
        int[] exact = exactMatches(source, passage);
        int[] similar = new int[0];
        int[] forms = new int[0];
        if (ReportTextForms.searchable(passage)) {
            // A form that exact occurrences cover completely disappears with them and is not
            // counted
            // again. One they only partly cover would leave the rest visible, so it is counted.
            var covered = new BitSet(source.length());
            for (int i = 0; i < exact.length; i += 2) {
                covered.set(
                        boundaries.previousSetBit(exact[i]), boundaries.nextSetBit(exact[i + 1]));
            }
            forms = ReportTextForms.find(source, passage);
            similar = new int[forms.length];
            int count = 0;
            for (int i = 0; i < forms.length; i += 2) {
                if (covered.nextClearBit(forms[i]) < forms[i + 1]) {
                    similar[count++] = forms[i];
                    similar[count++] = forms[i + 1];
                }
            }
            similar = Arrays.copyOf(similar, count);
        }
        return new Occurrences(passage, new int[] {start, end}, exact, similar, forms);
    }

    /** Replaces each range, sorted by start, and any grapheme it splits. Touching ranges merge. */
    static String redact(String source, int[] ranges) {
        return redact(source, graphemeBoundaries(source), ranges);
    }

    private static String redact(String source, BitSet boundaries, int[] ranges) {
        var result = new StringBuilder(source.length());
        int coveredEnd = -1;
        for (int i = 0; i < ranges.length; i += 2) {
            if (i > 0 && ranges[i] < ranges[i - 2]) {
                throw new IllegalArgumentException("Ranges must be sorted by start");
            }
            checkSelection(source, ranges[i], ranges[i + 1]);
            int left = boundaries.previousSetBit(ranges[i]);
            int right = boundaries.nextSetBit(ranges[i + 1]);
            if (left > coveredEnd) {
                result.append(source, Math.max(0, coveredEnd), left).append(MARKER);
            }
            coveredEnd = Math.max(coveredEnd, right);
        }
        if (coveredEnd < 0) {
            return source;
        }
        return result.append(source, coveredEnd, source.length()).toString();
    }

    /** Every exact occurrence of {@code needle}, overlapping ones included, sorted by start. */
    private static int[] exactMatches(String source, String needle) {
        // KMP finds overlapping literal occurrences in linear time, including repetitive secrets.
        int[] prefix = new int[needle.length()];
        int matched = 0;
        for (int i = 1; i < needle.length(); i++) {
            matched = advance(needle, prefix, matched, needle.charAt(i));
            prefix[i] = matched;
        }
        var ranges = new int[16];
        int count = 0;
        matched = 0;
        for (int i = 0; i < source.length(); i++) {
            matched = advance(needle, prefix, matched, source.charAt(i));
            if (matched == needle.length()) {
                if (count == ranges.length) {
                    ranges = Arrays.copyOf(ranges, count * 2);
                }
                ranges[count++] = i + 1 - matched;
                ranges[count++] = i + 1;
                matched = prefix[matched - 1];
            }
        }
        return Arrays.copyOf(ranges, count);
    }

    private static int advance(String needle, int[] prefix, int matched, char next) {
        while (matched > 0 && next != needle.charAt(matched)) {
            matched = prefix[matched - 1];
        }
        return next == needle.charAt(matched) ? matched + 1 : matched;
    }
}
