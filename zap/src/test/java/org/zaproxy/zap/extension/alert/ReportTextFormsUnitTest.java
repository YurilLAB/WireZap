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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class ReportTextFormsUnitTest {

    private static List<String> forms(String source, String passage) {
        int[] ranges = ReportTextForms.find(source, passage);
        var result = new ArrayList<String>();
        for (int i = 0; i < ranges.length; i += 2) {
            result.add(source.substring(ranges[i], ranges[i + 1]));
        }
        return result;
    }

    @Test
    void findsTheExactTextAndOtherLetterCases() {
        assertEquals(
                List.of("Rowan", "ROWAN", "rowan"),
                forms("Owner: Rowan, ROWAN, rowan, Rowena", "Rowan"));
        // Simple case folding also matches letters outside ASCII.
        assertEquals(List.of("ÉLODIE", "élodie"), forms("ÉLODIE élodie", "Élodie"));
    }

    @Test
    void decodesJsonStringEscapes() {
        String json = "{\"a\":\"alice\\u0040example.com\",\"b\":\"https:\\/\\/x.test\\/a\"}";
        assertEquals(List.of("alice\\u0040example.com"), forms(json, "alice@example.com"));
        assertEquals(List.of("https:\\/\\/x.test\\/a"), forms(json, "https://x.test/a"));
        assertEquals(List.of("\\uD83D\\uDD12 key"), forms("\\uD83D\\uDD12 key", "🔒 key"));
        assertEquals(List.of("say \\\"hi\\\""), forms("say \\\"hi\\\"", "say \"hi\""));
    }

    @Test
    void decodesUrlEncodingAsUtf8() {
        assertEquals(
                List.of("alice%40example.com", "ALICE%40EXAMPLE.COM"),
                forms("?u=alice%40example.com&v=ALICE%40EXAMPLE.COM", "alice@example.com"));
        assertEquals(
                List.of("Rowan+Smith", "Rowan%20Smith"),
                forms("q=Rowan+Smith&r=Rowan%20Smith", "Rowan Smith"));
        assertEquals(List.of("Jos%C3%A9"), forms("name=Jos%C3%A9", "José"));
        // A form that a decoder would reject stays literal.
        assertEquals(List.of(), forms("x%C0%80y x%ED%A0%80y", "x\u0000y"));
        assertEquals(List.of("100%"), forms("100%", "100%"));
    }

    @Test
    void decodesHtmlCharacterReferences() {
        assertEquals(
                List.of("alice&#64;example.com", "alice&#x40;example.com"),
                forms("alice&#64;example.com alice&#x40;example.com", "alice@example.com"));
        assertEquals(
                List.of("&lt;b&gt;R&amp;D&lt;/b&gt;"),
                forms("&lt;b&gt;R&amp;D&lt;/b&gt;", "<b>R&D</b>"));
        assertEquals(List.of(), forms("&#xD800; &bogus; &#;", "\uD800"));
    }

    @Test
    void findsValuesWithOtherSpacingOrALineBreak() {
        assertEquals(
                List.of("Rowan\n  Smith", "Rowan\tSmith", "Rowan Smith"),
                forms("Rowan\n  Smith; Rowan\tSmith; Rowan Smith", "Rowan Smith"));
        // A token that wraps onto the next line.
        assertEquals(List.of("abc123\ndef456"), forms("key: abc123\ndef456", "abc123def456"));
        assertEquals(List.of("a\\nb"), forms("\"a\\nb\"", "a b"));
    }

    @Test
    void reportsSortedOverlappingRangesOnce() {
        assertArrayEquals(new int[] {0, 2, 1, 3}, ReportTextForms.find("aAa", "aa"));
        assertArrayEquals(new int[] {0, 1}, ReportTextForms.find("a", "a"));
    }

    @Test
    void searchesOnlyPassagesWithALetterOrDigit() {
        assertTrue(ReportTextForms.searchable("a-"));
        assertTrue(ReportTextForms.searchable("٣"));
        assertFalse(ReportTextForms.searchable(" -+%"));
    }

    @Test
    void decodesLargeOrRepetitiveInputInLinearTime() {
        for (String unit : new String[] {"%", "%C3", "\\u", "&#", "&amp", "a", " \n"}) {
            String source = unit.repeat((1 << 20) / unit.length());
            assertTimeoutPreemptively(
                    Duration.ofSeconds(10),
                    () -> ReportTextForms.find(source, unit.repeat(8) + "z"),
                    unit);
        }
    }
}
