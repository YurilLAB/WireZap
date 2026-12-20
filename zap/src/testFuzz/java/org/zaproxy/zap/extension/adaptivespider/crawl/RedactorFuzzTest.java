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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;
import java.util.List;
import org.zaproxy.zap.testutils.FuzzBudget;

/**
 * The redactor keeps secrets out of what the spider records (evidence, reasons, authorised sends).
 * A secret placed under a secret name anywhere in a URL, a reason or a body must not survive, and
 * masking what is already masked must change nothing: reasons quote URLs that were masked before.
 */
class RedactorFuzzTest {

    private static final int MAX_CHARS = 2048;

    private static final List<String> SECRET_NAMES =
            List.of(
                    "password",
                    "passwd",
                    "pwd",
                    "pass1",
                    "token",
                    "access_token",
                    "csrf_token",
                    "_csrf",
                    "api_key",
                    "apiKey",
                    "sessionid",
                    "PHPSESSID",
                    "client_secret",
                    "otp",
                    "X-Auth-Token",
                    "privateKey");

    private static final List<String> TYPES =
            List.of(
                    "application/x-www-form-urlencoded",
                    "application/json",
                    "text/plain",
                    "application/xml",
                    "",
                    "application/json; charset=utf-8");

    /**
     * A value made from the input that the rest of it is unlikely to hold; if it does, the input is
     * skipped.
     */
    private static String canary(FuzzedDataProvider data) {
        return "Zq7" + Long.toString(Math.abs(data.consumeLong() % 1_000_000_000_000L) + 1, 36);
    }

    private static String fuzzText(FuzzedDataProvider data, int max) {
        return data.consumeString(max);
    }

    /** Masking is idempotent, and takes bounded time. */
    @FuzzTest(maxDuration = "30s")
    void maskingTwiceChangesNothing(FuzzedDataProvider data) {
        int which = data.consumeInt(0, 2);
        String type = data.pickValue(TYPES);
        String input = data.consumeRemainingAsString();
        String in = input.length() > MAX_CHARS ? input.substring(0, MAX_CHARS) : input;
        switch (which) {
            case 0:
                String url = FuzzBudget.within("masking a URL", () -> Redactor.url(in));
                assertEquals(url, Redactor.url(url), "URL masked twice: " + in);
                break;
            case 1:
                String text = FuzzBudget.within("masking a reason", () -> Redactor.text(in));
                assertEquals(text, Redactor.text(text), "reason masked twice: " + in);
                break;
            default:
                String body = FuzzBudget.within("masking a body", () -> Redactor.body(type, in));
                assertEquals(body, Redactor.body(type, body), "body masked twice: " + in);
        }
    }

    /** A secret parameter of a URL is masked wherever it sits, also when quoted in a reason. */
    @FuzzTest(maxDuration = "30s")
    void secretParametersAreMasked(FuzzedDataProvider data) {
        String name = data.pickValue(SECRET_NAMES);
        assertTrue(Redactor.isSecretName(name), name);
        String canary = canary(data);
        String path = fuzzText(data, 64);
        String before = fuzzText(data, 128);
        String after = fuzzText(data, 128);
        String prefix = data.consumeRemainingAsString();
        if ((path + before + after + prefix).contains(canary)) {
            return;
        }
        String url =
                "http://site.test/"
                        + path
                        + (path.contains("?") ? "&" : "?")
                        + before
                        + "&"
                        + name
                        + "="
                        + canary
                        + "&"
                        + after;
        String masked = FuzzBudget.within("masking a URL", () -> Redactor.url(url));
        assertFalse(masked.contains(canary), "secret kept: " + url + " -> " + masked);
        String reason = prefix + " " + url + " (not sent)";
        String maskedReason = FuzzBudget.within("masking a reason", () -> Redactor.text(reason));
        assertFalse(
                maskedReason.contains(canary), "secret kept: " + reason + " -> " + maskedReason);
    }

    /** A secret field of a body is masked, whatever the other fields hold. */
    @FuzzTest(maxDuration = "30s")
    void secretFieldsAreMasked(FuzzedDataProvider data) {
        String name = data.pickValue(SECRET_NAMES);
        String canary = canary(data);
        int shape = data.consumeInt(0, 3);
        String other = fuzzText(data, 256);
        String otherName = fuzzText(data, 32);
        if ((other + otherName).contains(canary)) {
            return;
        }
        String type;
        String body;
        switch (shape) {
            case 0:
                type = data.pickValue(List.of("application/json", "text/plain", ""));
                body =
                        "{"
                                + json(otherName)
                                + ":"
                                + json(other)
                                + ","
                                + json(name)
                                + ":"
                                + (data.consumeBoolean()
                                        ? json(canary)
                                        : "[" + json(other) + "," + json(canary) + "]")
                                + "}";
                break;
            case 1:
                type = "application/x-www-form-urlencoded";
                body = other + "&" + name + "=" + canary + "&" + otherName;
                break;
            case 2:
                type = "multipart/form-data; boundary=XyZ123";
                String plain = other;
                while (plain.contains("--XyZ123")) {
                    plain = plain.replace("--XyZ123", "");
                }
                body =
                        "--XyZ123\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n"
                                + plain
                                + "\r\n--XyZ123\r\nContent-Disposition: form-data; name=\""
                                + name
                                + "\"\r\n\r\n"
                                + canary
                                + "\r\n--XyZ123--\r\n";
                break;
            default:
                type = "application/xml";
                String safe = other.replace("<", "").replace("&", "");
                body =
                        "<r><note>"
                                + safe
                                + "</note><"
                                + name
                                + ">"
                                + canary
                                + "</"
                                + name
                                + "></r>";
        }
        if (body.indexOf(canary) != body.lastIndexOf(canary)) {
            // The other text, once fitted to its place (an XML note without "<"), holds the canary
            // too: a canary left there would be no secret kept.
            return;
        }
        String masked = FuzzBudget.within("masking a body", () -> Redactor.body(type, body));
        assertFalse(
                masked.contains(canary), "secret kept (" + type + "): " + body + " -> " + masked);
    }

    private static String json(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c < 0x20) {
                sb.append(String.format("\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
}
