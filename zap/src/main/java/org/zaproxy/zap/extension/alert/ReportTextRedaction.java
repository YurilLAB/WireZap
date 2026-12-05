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

import java.util.BitSet;
import java.util.regex.Pattern;

/** Removes selected UTF-16 ranges without leaving partial graphemes in the resulting text. */
final class ReportTextRedaction {

    private static final String MARKER = "[REDACTED]";
    private static final Pattern GRAPHEME = Pattern.compile("\\X");

    private ReportTextRedaction() {}

    static String apply(String source, int start, int end, boolean allMatches) {
        if (start < 0 || start >= end || end > source.length()) {
            throw new IllegalArgumentException("Invalid text selection");
        }
        var boundaries = new BitSet(source.length() + 1);
        boundaries.set(0);
        var graphemes = GRAPHEME.matcher(source);
        while (graphemes.find()) {
            boundaries.set(graphemes.end());
        }
        start = boundaries.previousSetBit(start);
        end = boundaries.nextSetBit(end);
        if (!allMatches) {
            return source.substring(0, start) + MARKER + source.substring(end);
        }

        // KMP finds overlapping literal occurrences in linear time, including repetitive secrets.
        String needle = source.substring(start, end);
        int[] prefix = new int[needle.length()];
        int matched = 0;
        for (int i = 1; i < needle.length(); i++) {
            matched = advance(needle, prefix, matched, needle.charAt(i));
            prefix[i] = matched;
        }
        var result = new StringBuilder(source.length());
        matched = 0;
        int coveredEnd = -1;
        for (int i = 0; i < source.length(); i++) {
            matched = advance(needle, prefix, matched, source.charAt(i));
            if (matched == needle.length()) {
                int left = i + 1 - matched;
                if (left > coveredEnd) {
                    int boundary = boundaries.previousSetBit(left);
                    if (boundary > coveredEnd) {
                        result.append(source, Math.max(0, coveredEnd), boundary).append(MARKER);
                    }
                }
                if (i + 1 > coveredEnd) {
                    coveredEnd = boundaries.nextSetBit(i + 1);
                }
                matched = prefix[matched - 1];
            }
        }
        return result.append(source, coveredEnd, source.length()).toString();
    }

    private static int advance(String needle, int[] prefix, int matched, char next) {
        while (matched > 0 && next != needle.charAt(matched)) {
            matched = prefix[matched - 1];
        }
        return next == needle.charAt(matched) ? matched + 1 : matched;
    }
}
