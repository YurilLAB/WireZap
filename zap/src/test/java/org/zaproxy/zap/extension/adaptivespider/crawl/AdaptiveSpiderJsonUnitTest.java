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
package org.zaproxy.zap.extension.adaptivespider.crawl;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The DevTools protocol's JSON: strings stay strings, whatever they look like. */
class AdaptiveSpiderJsonUnitTest {

    @Test
    void stringsThatLookLikeJsonStayStrings() {
        // json-lib turns these into an array, an object and its own null.
        Map<String, Object> m =
                Json.object(Json.parse("{\"a\":\"[1,2]\",\"b\":\"{}\",\"c\":\"null\"}"));
        assertThat(m.get("a"), is("[1,2]"));
        assertThat(m.get("b"), is("{}"));
        assertThat(m.get("c"), is("null"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("expression", "[...document.links].length");
        out.put("x", "null");
        assertThat(
                Json.write(out),
                is("{\"expression\":\"[...document.links].length\",\"x\":\"null\"}"));
    }

    @Test
    void valuesRoundTrip() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("s", "line\nbreak \"quoted\" back\\slash tab\t \u0001 \u2028 é 😀");
        m.put("n", 42L);
        m.put("d", 1.5);
        m.put("t", true);
        m.put("z", null);
        m.put("l", Arrays.asList(1L, "two", null, List.of()));
        m.put("o", Map.of());
        assertThat(Json.parse(Json.write(m)), is(m));
    }

    @Test
    void readsEscapesAndNumbers() {
        assertThat(Json.parse("\"\\u00e9\\/\\b\\f\\n\\r\\t\""), is("é/\b\f\n\r\t"));
        assertThat(Json.parse("-12"), is(-12L));
        assertThat(Json.parse("1e3"), is(1000.0));
        assertThat(Json.parse(" null "), is(nullValue()));
        // Integers are read exactly, also beyond a long: they are identifiers more often than
        // quantities.
        assertThat(Json.parse("12345678901234567890"), is(new BigInteger("12345678901234567890")));
        assertThat(Json.parse("-6121453601900786631"), is(-6121453601900786631L));
        assertThat(Json.write(Json.parse("[12345678901234567890]")), is("[12345678901234567890]"));
    }

    @Test
    void scriptStringLiteralsAreJsonStrings() {
        // Route fragments are put into scripts as JSON strings: no way out of the literal.
        String literal = Json.write("#/a';alert(1);//\u2028\"</script>");
        assertThat(literal.contains("\u2028"), is(false));
        assertThat(Json.parse(literal), is("#/a';alert(1);//\u2028\"</script>"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "",
                "{",
                "[1,",
                "{\"a\" 1}",
                "{a:1}",
                "\"unterminated",
                "\"bad \\x escape\"",
                "\"short \\u12\"",
                "tru",
                "1 2",
                "\"control \u0001\"",
                "[1]]"
            })
    void refusesWhatIsNotOneJsonValue(String text) {
        assertThrows(IllegalArgumentException.class, () -> Json.parse(text));
    }

    @Test
    void refusesDeepNesting() {
        String deep = "[".repeat(Json.MAX_DEPTH + 2) + "]".repeat(Json.MAX_DEPTH + 2);
        assertThrows(IllegalArgumentException.class, () -> Json.parse(deep));
        String ok = "[".repeat(Json.MAX_DEPTH) + "]".repeat(Json.MAX_DEPTH);
        Json.parse(ok);
    }

    @Test
    void refusesNumbersJsonCannotHold() {
        assertThrows(IllegalArgumentException.class, () -> Json.write(Double.NaN));
        assertThrows(IllegalArgumentException.class, () -> Json.write(new Object()));
    }

    @Test
    void accessorsToleratOtherTypes() {
        assertThat(Json.object("x"), is(Map.of()));
        assertThat(Json.array(null), is(List.of()));
        assertThat(Json.string(1L), is(nullValue()));
        assertThat(Json.number("1", -1), is(-1L));
    }
}
