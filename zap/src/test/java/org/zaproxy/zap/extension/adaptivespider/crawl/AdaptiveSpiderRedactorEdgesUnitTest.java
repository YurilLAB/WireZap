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

import org.junit.jupiter.api.Test;

/**
 * The edges of the redactor that mutation testing found no test for: where an escape, a value or a
 * part ends exactly at the end of what holds it.
 */
class AdaptiveSpiderRedactorEdgesUnitTest {

    private static final String MASKED = "\"" + Redactor.MASK + "\"";

    @Test
    void aJsonNameIsReadWithItsEscapesWhereverTheyAre() {
        // At the start, inside, and as the last character before the closing quote.
        assertThat(
                Redactor.body("application/json", "{\"\\u0070assword\":\"hunter2\"}"),
                is("{\"\\u0070assword\":" + MASKED + "}"));
        assertThat(
                Redactor.body("application/json", "{\"pass\\u0077ord\":\"hunter2\"}"),
                is("{\"pass\\u0077ord\":" + MASKED + "}"));
        assertThat(
                Redactor.body("application/json", "{\"passwor\\u0064\":\"hunter2\"}"),
                is("{\"passwor\\u0064\":" + MASKED + "}"));
        assertThat(
                Redactor.body("application/json", "{\"api_ke\\u0079\": \"hunter2\", \"a\": 1}"),
                is("{\"api_ke\\u0079\": " + MASKED + ", \"a\": 1}"));
    }

    @Test
    void aJsonNameWithOtherEscapesIsReadAsWritten() {
        // An escape that is not \\u is read too, and one cut short is kept as written.
        assertThat(
                Redactor.body("application/json", "{\"pass\\/word\":\"x\",\"path\\/to\":\"y\"}"),
                is("{\"pass\\/word\":" + MASKED + ",\"path\\/to\":\"y\"}"));
        assertThat(
                Redactor.body("application/json", "{\"note\\\"\":\"x\",\"token\":7}"),
                is("{\"note\\\"\":\"x\",\"token\":" + MASKED + "}"));
        assertThat(
                Redactor.body("application/json", "{\"passwor\\u00\":\"x\"}"),
                is("{\"passwor\\u00\":\"x\"}"));
    }

    @Test
    void aSecretJsonValueIsMaskedWholeWhateverItsKind() {
        assertThat(
                Redactor.body("application/json", "{\"secret\":-12,\"b\":0}"),
                is("{\"secret\":" + MASKED + ",\"b\":0}"));
        assertThat(
                Redactor.body("application/json", "{\"secret\":[1,[2],\"]\"],\"b\":0}"),
                is("{\"secret\":" + MASKED + ",\"b\":0}"));
        assertThat(
                Redactor.body("application/json", "{\"secret\":{\"a\":\"}\"},\"b\":0}"),
                is("{\"secret\":" + MASKED + ",\"b\":0}"));
        // Nothing to hide: empty values, null and booleans are kept.
        assertThat(
                Redactor.body(
                        "application/json",
                        "{\"secret\":\"\",\"token\":[],\"key\":{},\"pin\":null,\"otp\":true}"),
                is("{\"secret\":\"\",\"token\":[],\"key\":{},\"pin\":null,\"otp\":true}"));
    }

    @Test
    void aSecretValueThatEndsTheBodyIsMaskedToItsEnd() {
        assertThat(
                Redactor.body("application/json", "{\"password\":\"hunter2"),
                is("{\"password\":" + MASKED));
        assertThat(
                Redactor.body("application/json", "{\"password\": 12345"),
                is("{\"password\": " + MASKED));
    }

    @Test
    void anEmptyXmlSecretAttributeIsKept() {
        assertThat(
                Redactor.body("application/xml", "<login password=\"\" user=\"a\"/>"),
                is("<login password=\"\" user=\"a\"/>"));
        assertThat(
                Redactor.body("application/xml", "<login password=\"x\" user=\"a\"/>"),
                is("<login password=\"" + Redactor.MASK + "\" user=\"a\"/>"));
    }

    @Test
    void aSecretPartIsMaskedUpToItsBoundaryWhetherOrNotTheLineEndsInACarriageReturn() {
        String type = "multipart/form-data; boundary=XyZ";
        assertThat(
                Redactor.body(
                        type,
                        "--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"
                                + "hunter2\r\n--XyZ--\r\n"),
                is(
                        "--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"
                                + Redactor.MASK
                                + "\r\n--XyZ--\r\n"));
        assertThat(
                Redactor.body(
                        type,
                        "--XyZ\nContent-Disposition: form-data; name=\"password\"\n\n"
                                + "hunter2\n--XyZ--\n"),
                is(
                        "--XyZ\nContent-Disposition: form-data; name=\"password\"\n\n"
                                + Redactor.MASK
                                + "\n--XyZ--\n"));
        // An empty secret part has nothing to mask; a part the body ends in is masked to its end.
        assertThat(
                Redactor.body(
                        type,
                        "--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"
                                + "\r\n--XyZ\r\nContent-Disposition: form-data; name=\"token\""
                                + "\r\n\r\nabc"),
                is(
                        "--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n"
                                + "\r\n--XyZ\r\nContent-Disposition: form-data; name=\"token\""
                                + "\r\n\r\n"
                                + Redactor.MASK));
    }
}
