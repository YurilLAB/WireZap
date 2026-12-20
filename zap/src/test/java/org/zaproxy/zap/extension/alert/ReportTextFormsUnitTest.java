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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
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
    void decodesValuesEncodedTwiceOrThrice() {
        String passage = "alice@example.com";
        assertEquals(List.of("alice%2540example.com"), forms("u=alice%2540example.com", passage));
        assertEquals(
                List.of("alice&amp;#64;example.com"), forms("alice&amp;#64;example.com", passage));
        // A URL escape inside a JSON string, and a JSON escape inside a URL.
        assertEquals(
                List.of("alice\\u002540example.com"),
                forms("\"alice\\u002540example.com\"", passage));
        assertEquals(
                List.of("alice%5Cu0040example.com"), forms("alice%5Cu0040example.com", passage));
        assertEquals(List.of("alice%252540example.com"), forms("alice%252540example.com", passage));
        // Decoding stops after three passes, so the search stays linear.
        assertEquals(List.of(), forms("alice%25252540example.com", passage));
        assertEquals(List.of("R&amp;amp;D"), forms("R&amp;amp;D", "R&D"));
    }

    @Test
    void matchesAccentsAndCompatibilityForms() {
        assertEquals(
                List.of("José", "JOSÉ", "Jose\u0301", "jose", "Jóse", "Jos%C3%A9"),
                forms("José JOSÉ Jose\u0301 jose Jóse Jos%C3%A9", "Jose"));
        assertEquals(List.of("Jose", "Jose\u0301"), forms("Jose Jose\u0301", "José"));
        // Full-width and other compatibility characters, mapped back to UTF-16 offsets.
        assertEquals(
                List.of("ＪＯＳＥ＠ｅｘａｍｐｌｅ．ｃｏｍ"), forms("to: ＪＯＳＥ＠ｅｘａｍｐｌｅ．ｃｏｍ", "jose@example.com"));
        assertEquals(List.of("𝐉𝐨𝐬𝐞"), forms("𝐉𝐨𝐬𝐞", "Jose"));
        assertArrayEquals(new int[] {1, 9}, ReportTextForms.find("x𝐉𝐨𝐬𝐞", "jose"));
        assertEquals(List.of("ﬁle"), forms("ﬁle", "FILE"));
        assertEquals(List.of("ｶﾞｲﾄﾞ"), forms("ｶﾞｲﾄﾞ", "ガイド"));
        // Letters with a stroke count as accented, and ß matches ss.
        assertEquals(List.of("Søren"), forms("Søren", "Soren"));
        assertEquals(List.of("Łukasz"), forms("Łukasz", "Lukasz"));
        assertEquals(List.of("STRASSE"), forms("STRASSE", "Straße"));
        // A spacing accent is not a space.
        assertEquals(List.of(), forms("a´b", "a b"));
    }

    @Test
    void neverSplitsACharacterWhenAMatchStartsInsideAnExpansion() {
        assertEquals(List.of("ﬁ"), forms("ﬁ", "i"));
        assertEquals(List.of("ß"), forms("ß", "s"));
    }

    @Test
    void findsPassagesInsideBase64() {
        String basic = "Authorization: Basic cm93YW46aHVudGVyMg==";
        assertEquals(List.of("cm93YW4"), forms(basic, "rowan"));
        assertEquals(List.of("cm93YW4"), forms(basic, "ROWAN"));
        assertEquals(List.of("aHVudGVyMg"), forms(basic, "hunter2"));
        assertEquals(
                List.of("HJvd2FuQGV4YW1wbGUub3Jn"),
                forms("Um93YW4gU21pdGggPHJvd2FuQGV4YW1wbGUub3JnPg==", "rowan@example.org"));
        // Base64url, as in a JSON Web Token, and JSON escapes inside the decoded text.
        String jwt =
                "eyJhbGciOiJub25lIn0.eyJzdWIiOiJyb3dhbkBleGFtcGxlLm9yZyIsIm4iOiJKb3NcdTAwZTkifQ.";
        assertEquals(List.of("Jyb3dhbkBleGFtcGxlLm9yZy"), forms(jwt, "rowan@example.org"));
        assertEquals(List.of("JKb3NcdTAwZTk"), forms(jwt, "José"));
        // Both alphabets, with escaped slashes and plus signs.
        for (String encoded :
                new String[] {
                    "ePv/cm93YW5AZXhhbXBsZS5vcmc/",
                    "ePv_cm93YW5AZXhhbXBsZS5vcmc_",
                    "ePv\\/cm93YW5AZXhhbXBsZS5vcmc\\/",
                    "ePv%2Fcm93YW5AZXhhbXBsZS5vcmc%2F"
                }) {
            assertEquals(
                    List.of("cm93YW5AZXhhbXBsZS5vcmc"),
                    forms(encoded, "rowan@example.org"),
                    encoded);
        }
        assertEquals(
                List.of("8%2Bcm93YW5AZXhhbXBsZS5vcmc"),
                forms("Pz8%2Bcm93YW5AZXhhbXBsZS5vcmc%3D", ">rowan@example.org"));
        // Short passages would match decoded noise, so they are not searched in Base64.
        assertEquals(List.of(), forms("Ym9iOng=", "bob"));
        assertEquals(List.of("Ym9iOng"), forms("Ym9iOng=", "bob:x"));
        assertEquals(List.of(), forms("The quick brown fox jumps over the lazy dog", "rowan"));
    }

    @Test
    void findsValuesBrokenUpByInvisibleCharacters() {
        // A zero-width space, soft hyphen and word joiner are invisible on screen.
        assertEquals(
                List.of("s\u200Bec\u00ADre\u2060t"),
                forms("key s\u200Bec\u00ADre\u2060t end", "secret"));
        // A variation selector or joiner inside an emoji sequence does not change the value.
        assertEquals(List.of("🔒\uFE0F key"), forms("x 🔒\uFE0F key", "🔒 key"));
        assertEquals(List.of("ab"), forms("ab", "a\u200Bb"));
    }

    @Test
    void findsFormsThatALaterDecodingPassWouldHide() {
        // %4&#49;bc decodes to %41bc and then to Abc. The value 1bc is visible in between.
        assertEquals(List.of("&#49;bc"), forms("id=%4&#49;bc", "1bc"));
        assertEquals(List.of("2", "&#50;"), forms("%2&#50;", "2"));
        // The halves of an escaped surrogate pair that are decoded in different passes.
        assertEquals(List.of("\\uD83D%5CuDD12 key"), forms("x \\uD83D%5CuDD12 key", "🔒 key"));
    }

    @Test
    void findsBase64TextAfterNoiseThatEndsInABackslash() {
        // The byte before the value decodes to a backslash, which would read \n as a line break.
        String encoded = Base64.getEncoder().encodeToString("\\nina@example.org".getBytes(UTF_8));
        assertEquals(List.of(encoded.substring(1, 23)), forms(encoded, "nina@example.org"));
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
        for (String unit :
                new String[] {
                    "%",
                    "%C3",
                    "\\u",
                    "&#",
                    "&amp",
                    "a",
                    " \n",
                    "%25",
                    "%2525",
                    "&amp;amp;",
                    "\\u0025",
                    "\u0301",
                    "e\u0301",
                    "ﷺ",
                    "ß",
                    "QUFB",
                    "a+/\n",
                    "8J+Ygg"
                }) {
            String source = unit.repeat((1 << 20) / unit.length());
            assertTimeoutPreemptively(
                    Duration.ofSeconds(10),
                    () -> ReportTextForms.find(source, unit.repeat(8) + "z"),
                    unit);
        }
    }

    @Test
    void findsManyEncodedFoldedOrBase64FormsInLinearTime() {
        String[][] cases = {
            {"%2540", "@@@@"},
            {"Ｊ", "jjjj"},
            {"ﷺ", "صلى الله عليه وسلم"},
            {"QUFB", "AAAA"},
            {"\\u0025\\u0034\\u0030", "@@@@"}
        };
        for (String[] each : cases) {
            String source = each[0].repeat((1 << 20) / each[0].length());
            int[] ranges =
                    assertTimeoutPreemptively(
                            Duration.ofSeconds(10),
                            () -> ReportTextForms.find(source, each[1]),
                            each[0]);
            assertTrue(ranges.length > 100_000, each[0]);
        }
    }
}
