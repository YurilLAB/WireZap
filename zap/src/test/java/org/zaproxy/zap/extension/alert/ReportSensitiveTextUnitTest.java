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
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.extension.alert.ReportSensitiveText.Kind;

class ReportSensitiveTextUnitTest {

    /** Test-only bridge to rust/report-benchmark. No report text is returned. */
    public static void main(String[] args) throws IOException {
        var input = new DataInputStream(new BufferedInputStream(System.in));
        for (int size = input.readInt(); size != -1; size = input.readInt()) {
            String text = readText(input, size);
            String prior = readText(input, input.readInt());
            List<String> history = prior.isEmpty() ? List.of() : List.of(prior);
            int expectedSize = input.readInt();
            long start = System.nanoTime();
            var findings = ReportSensitiveText.find(text, history);
            var reply = new StringBuilder().append(System.nanoTime() - start);
            if (expectedSize != -1) {
                String expected = readText(input, expectedSize);
                int[] ranges = new int[findings.size() * 2];
                for (int i = 0; i < findings.size(); i++) {
                    ranges[2 * i] = findings.get(i).start();
                    ranges[2 * i + 1] = findings.get(i).end();
                }
                reply.append(' ').append(ReportTextRedaction.redact(text, ranges).equals(expected));
            }
            for (var finding : findings) {
                reply.append(' ')
                        .append(finding.kind())
                        .append(':')
                        .append(finding.start())
                        .append(':')
                        .append(finding.end());
            }
            System.out.println(reply);
        }
    }

    private static String readText(DataInputStream input, int size) throws IOException {
        if (size < 0 || size > 2 * 1024 * 1024) {
            throw new IOException("Invalid benchmark input length");
        }
        byte[] bytes = new byte[size];
        input.readFully(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static List<String> found(String text) {
        return found(text, List.of());
    }

    /** Each finding as "KIND: text". */
    private static List<String> found(String text, List<String> redacted) {
        return ReportSensitiveText.find(text, redacted).stream()
                .map(f -> f.kind() + ": " + text.substring(f.start(), f.end()))
                .collect(Collectors.toList());
    }

    @Test
    void findsHttpCredentialsInRawAndJsonEscapedMessages() {
        assertEquals(
                List.of("AUTHORIZATION: Bearer abc.def-123", "COOKIE: sid=abc123; theme=dark"),
                found("Authorization: Bearer abc.def-123\r\nCookie: sid=abc123; theme=dark\r\n"));
        String json =
                "{\"requestHeader\":\"GET / HTTP/1.1\\r\\nProxy-Authorization: Basic dXNlcjpw\\r\\n"
                        + "Host: x.test\\r\\n\",\"responseHeader\":\"Set-Cookie: id=7f3a; Secure\"}";
        assertEquals(
                List.of("AUTHORIZATION: Basic dXNlcjpw", "COOKIE: id=7f3a; Secure"), found(json));
        assertEquals(
                List.of("AUTHORIZATION: Bearer t0k3n"),
                found("{\"Authorization\": \"Bearer t0k3n\"}"));
    }

    @Test
    void findsCredentialsAndNamedSecretValues() {
        assertEquals(List.of("CREDENTIAL: dXNlcjpwYXNz"), found("Sent Basic dXNlcjpwYXNz twice"));
        // Prose that names a scheme is not a credential.
        assertEquals(List.of(), found("Basic authentication and Bearer tokens are weak."));
        assertEquals(
                List.of("SECRET: hunter22", "SECRET: s3cr3t-value", "SECRET: AbC9"),
                found(
                        "/login?password=hunter22&user=x {\"client_secret\": \"s3cr3t-value\"}"
                                + " x_api_key=AbC9"));
        // A field that merely names a secret, such as an alert parameter, has no value.
        assertEquals(List.of(), found("{\"param\":\"password\",\"name\":\"Session ID in URL\"}"));
    }

    @Test
    void findsSecretsInJsonEscapedBodies() {
        // A JSON report holds request and response bodies as strings, with their quotes escaped.
        assertEquals(
                List.of("SECRET: hunter22"),
                found("{\"requestBody\":\"{\\\"password\\\":\\\"hunter22\\\"}\"}"));
        assertEquals(
                List.of("SECRET: s3cr3t value"),
                found("{\"requestBody\":\"{\\\"client_secret\\\": \\\"s3cr3t value\\\"}\"}"));
        assertEquals(
                List.of("AUTHORIZATION: Bearer t0k3n", "COOKIE: sid=abc123"),
                found(
                        "{\"body\":\"{\\\"Authorization\\\":\\\"Bearer t0k3n\\\","
                                + "\\\"Cookie\\\":\\\"sid=abc123\\\"}\"}"));
    }

    @Test
    void leavesJsonLiteralsAloneButRetainsQuotedAndFormValues() {
        assertEquals(
                List.of("SECRET: false", "SECRET: null", "SECRET: true"),
                found(
                        "{\"token\":false, \"Cookie\":null, \"password\":\"false\","
                                + "\"client_assertion\":\"null\"}\n?code_verifier=true"));
        assertEquals(
                List.of("SECRET: example-123"),
                found(
                        "{\"body\":\"{\\\"Authorization\\\":null,\\\"device_code\\\":"
                                + "\\\"example-123\\\"}\"}"));
    }

    @Test
    void keepsEscapedQuotesInsideTheValueAndLeavesTheNextFieldAlone() {
        assertEquals(
                List.of("COOKIE: sid=one\\\"two", "SECRET: abc\\nxyz", "SECRET: one\\\\"),
                found(
                        "{\"Cookie\":\"sid=one\\\"two\",\"password\":\"abc\\nxyz\","
                                + "\"token\":\"one\\\\\",\"public\":true}"));
        assertEquals(
                List.of("SECRET: one\\\\\\\"two words"),
                found("{\\\"password\\\":\\\"one\\\\\\\"two words\\\",\\\"public\\\":true}"));
    }

    @Test
    void quotesInsideAHeaderKeepTheNextCookieButNotTheNextField() {
        assertEquals(
                List.of("COOKIE: sid=\"sample\"; theme=dark", "COOKIE: 'pref'=demo; Secure"),
                found(
                        "    Cookie: sid=\"sample\"; theme=dark\r\n"
                                + "Set-Cookie: 'pref'=demo; Secure\r\nOther: public"));
        assertEquals(
                List.of("COOKIE: sid=example"),
                found("{\"header\":\"Cookie: sid=example\",\"public\":true}"));
    }

    @Test
    void keepsTheAddressInAPathButSkipsVersionsAndRedactedMappedAddresses() {
        assertEquals(
                List.of("IP_ADDRESS: ::42", "IP_ADDRESS: 1::", "IP_ADDRESS: 192.0.2.1"),
                found(
                        "[::42] 1:: [::0001] 0:0:0:0:0:0:0:1 [::ffff:[REDACTED]]"
                                + "\nChrome/120.0.0.0\r\nhosts/192.0.2.1/status"));
    }

    @Test
    void findsSecretsUnderCamelCaseAndKeyNames() {
        assertEquals(
                List.of("SECRET: Sup3rSecret", "SECRET: Db-Pass-1", "SECRET: c0nf1rm"),
                found(
                        "{\"newPassword\":\"Sup3rSecret\",\"dbPassword\":\"Db-Pass-1\","
                                + "\"confirmPassword\":\"c0nf1rm\"}"));
        assertEquals(
                List.of("SECRET: abc123xyz", "SECRET: 0f9e8d7c", "SECRET: k3y-b4se"),
                found("SECRET_KEY=abc123xyz\nsecretKey: 0f9e8d7c\nsecret_key_base=k3y-b4se"));
        // A lower-case word that only contains a name is not one: no camelCase boundary.
        assertEquals(List.of(), found("broken=abc123 mistoken=abc123 compassword=abc123"));
    }

    @Test
    void findsAllOfAQuotedSecretWithSpaces() {
        assertEquals(
                List.of("SECRET: correct horse battery staple"),
                found("password=\"correct horse battery staple\" user=\"x\""));
        assertEquals(
                List.of("SECRET: my pass phrase"), found("{\"passphrase\": \"my pass phrase\"}"));
        assertEquals(List.of("SECRET: it is me"), found("pwd='it is me' next"));
        // An unquoted value still ends at the first blank, and a quote that never closes on the
        // line does not take the rest of it.
        assertEquals(List.of("SECRET: hunter22"), found("password=hunter22 and more text"));
        assertEquals(List.of("SECRET: half"), found("password=\"half open\nnext line\""));
        assertEquals(List.of(), found("password=\"[REDACTED]\" user=x"));
    }

    @Test
    void findsTheCookiesNextToARedactedOne() {
        assertEquals(
                List.of("COOKIE: csrf=xyz789; theme=dark"),
                found("Cookie: sid=[REDACTED]; csrf=xyz789; theme=dark"));
        assertEquals(
                List.of("COOKIE: sid=abc123", "COOKIE: theme=dark"),
                found("Cookie: sid=abc123; csrf=[REDACTED]; theme=dark"));
        assertEquals(
                List.of("COOKIE: session=t0ken"), found("Set-Cookie: a=[REDACTED]; session=t0ken"));
        // Nothing but markers, names and separators is left.
        assertEquals(List.of(), found("Cookie: sid=[REDACTED]; csrf=[REDACTED]"));
        assertEquals(List.of(), found("Cookie: [REDACTED]"));
    }

    @Test
    void findsOpenPgpAndCutOffPrivateKeys() {
        String pgp =
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\nlQOYBGJxAbCdEfGh\n=aBcD\n"
                        + "-----END PGP PRIVATE KEY BLOCK-----";
        assertEquals(List.of("PRIVATE_KEY: " + pgp), found("x\n" + pgp + "\ny"));
        // Evidence cut short: the header and the key material that follows it.
        String cut =
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n"
                        + "AgEAAoIBAQC7VJTUt9Us8cKj";
        assertEquals(List.of("PRIVATE_KEY: " + cut), found("key: " + cut + "... (truncated)"));
        String encrypted =
                "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\n"
                        + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj";
        assertEquals(
                List.of("PRIVATE_KEY: " + encrypted),
                found(encrypted + "\nThe key above was found in the backup."));
        // JSON-escaped line breaks.
        String escaped =
                "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\\nAgEAAoIBAQC7";
        assertEquals(List.of("PRIVATE_KEY: " + escaped), found("{\"k\":\"" + escaped + "\"}"));
        // A header with nothing like a key after it, and other blocks, are not keys.
        assertEquals(
                List.of(), found("-----BEGIN RSA PRIVATE KEY-----\nsee the file on the server"));
        assertEquals(List.of(), found("-----BEGIN RSA PRIVATE KEY----- MIIB"));
        assertEquals(
                List.of(), found("-----BEGIN RSA PRIVATE KEY-----\nMIIB\nthe rest was removed"));
        assertEquals(
                List.of(),
                found("-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQENBGJxAbCdEfGhIjKl\n=aBcD\n"));
    }

    @Test
    void findsKnownTokenFormatsAsWholeWords() {
        String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
        assertEquals(
                List.of(
                        "TOKEN: AKIAIOSFODNN7EXAMPLE",
                        "TOKEN: " + jwt,
                        "TOKEN: ghp_" + "a".repeat(36),
                        "TOKEN: sk_live_" + "0".repeat(24)),
                found(
                        "key AKIAIOSFODNN7EXAMPLE. jwt "
                                + jwt
                                + " gh ghp_"
                                + "a".repeat(36)
                                + " stripe sk_live_"
                                + "0".repeat(24)));
        assertEquals(List.of(), found("xAKIAIOSFODNN7EXAMPLE eyJhbGciOiJIUzI1NiJ9 ghp_short"));
    }

    @Test
    void findsEmailAddressesIncludingUrlEncodedOnes() {
        assertEquals(
                List.of("EMAIL: alice.smith@example.com", "EMAIL: bob%40example.org"),
                found("Contact alice.smith@example.com. Link ?u=bob%40example.org&x=1"));
        assertEquals(List.of(), found("{\"@version\":\"2.18.0\"} user@localhost a@b.c"));
    }

    @Test
    void startsAnEmailAddressAfterAnEncodedDelimiter() {
        assertEquals(
                List.of(
                        "EMAIL: bob%40example.org",
                        "EMAIL: ann@example.org", "EMAIL: u%2Bbob%40example.org"),
                found("?u%3Dbob%40example.org&a%2fann@example.org&v=u%2Bbob%40example.org"));
        assertEquals(List.of(), found("x%3D%40example.org"));
    }

    @Test
    void findsIpAddressesButNotVersionsTimesOrLoopback() {
        assertEquals(
                List.of(
                        "IP_ADDRESS: 10.0.0.5",
                        "IP_ADDRESS: 2001:db8::1",
                        "IP_ADDRESS: 192.0.2.7",
                        "IP_ADDRESS: fe80::"),
                found(
                        "from http://10.0.0.5:8080/ and [2001:db8::1] via ::ffff:192.0.2.7,"
                                + " link fe80::."));
        assertEquals(
                List.of(),
                found(
                        "2.18.0 1.2.3.4.5 12:30:45 00:1a:2b:3c:4d:5e 127.0.0.1 ::1 0.0.0.0"
                                + " v1.2.3.4 256.1.1.1"));
    }

    @Test
    void reportsFourPartVersionsAsVersionsButKeepsNearbyAddresses() {
        assertEquals(
                List.of(),
                found(
                        "version 1.2.3.4, Version: 2.18.0.1, {\"@version\":\"2.18.0.1\"},"
                                + " appVersion=10.0.0.1, <version>1.0.0.0</version>, v10.0.0.1,"
                                + " v. 1.2.3.4, build 1.0.0.1, X-AspNet-Version: 4.0.0.0,"
                                + " {\\\"version\\\": \\\"1.2.3.4\\\"}, WireZap 2.18.0.1, WireZap: 2.18.0.2,"
                                + " ZAP/2.18.0.1, Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36"));
        assertEquals(
                List.of(
                        "IP_ADDRESS: 10.20.30.40",
                        "IP_ADDRESS: 10.20.30.41",
                        "IP_ADDRESS: 10.1.2.3",
                        "IP_ADDRESS: 10.0.0.5",
                        "IP_ADDRESS: 10.0.0.6",
                        "IP_ADDRESS: 10.0.0.7",
                        "IP_ADDRESS: 10.0.0.8",
                        "IP_ADDRESS: 10.0.0.9",
                        "IP_ADDRESS: 2.18.0.1"),
                found(
                        "Server: 10.20.30.40\nGET http://10.20.30.41:8080/ HTTP/1.1\nHost 10.1.2.3"
                                + "\n/api/hosts/10.0.0.5 {\"remoteAddr\":\"10.0.0.6\"}"
                                + " build_host=10.0.0.7 version 2 from 10.0.0.8"
                                + " X-Forwarded-For: 10.0.0.9 WireZap proxy 2.18.0.1"));
    }

    @Test
    void findsBase64AndAccentedFormsOfRedactedPassages() {
        assertEquals(
                List.of("REDACTED_FORM: cm93YW4", "REDACTED_FORM: JOSE"),
                found("[REDACTED] data cm93YW46aHVudGVyMg y JOSE", List.of("rowan", "José")));
    }

    @Test
    void findsWholePrivateKeyBlocks() {
        String key =
                "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----";
        assertEquals(List.of("PRIVATE_KEY: " + key), found("before\n" + key + "\nafter"));
        assertEquals(
                List.of(), found("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"));
    }

    @Test
    void keepsTheRestOfAFindingThatStartsInsideAnEarlierOne() {
        // The Cookie value runs to the end of its line, which is the key's first line.
        assertEquals(
                List.of(
                        "COOKIE: sid=abc123 | -----BEGIN PRIVATE KEY-----",
                        "PRIVATE_KEY: MIIBOgIBAAJBAK\n-----END PRIVATE KEY-----"),
                found(
                        "Set-Cookie: sid=abc123 | -----BEGIN PRIVATE KEY-----\nMIIBOgIBAAJBAK\n"
                                + "-----END PRIVATE KEY-----"));
        // What remains must hold a letter or digit, and no redaction.
        assertEquals(
                List.of("COOKIE: a=1 -----BEGIN PRIVATE KEY-----"),
                found(
                        "Cookie: a=1 -----BEGIN PRIVATE KEY-----\n[REDACTED]\n-----END PRIVATE KEY-----"));
    }

    @Test
    void skipsRedactedValuesAndKeepsFindingsApart() {
        assertEquals(
                List.of(),
                found(
                        "Authorization: [REDACTED]\npassword=[REDACTED]&x\nBearer [REDACTED]\n"
                                + "[REDACTED]@example.com"));
        // A token inside a header value is reported once, as the header value.
        assertEquals(
                List.of("AUTHORIZATION: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."),
                found("Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0."));
    }

    @Test
    void findsOtherFormsOfRedactedPassages() {
        assertEquals(
                List.of("REDACTED_FORM: ROWAN", "REDACTED_FORM: rowan%40example.org"),
                found(
                        "Owner: [REDACTED]\nReviewer: ROWAN\nu=rowan%40example.org",
                        List.of("Rowan", "rowan@example.org")));
        // A passage without letters or digits would match ordinary punctuation.
        assertEquals(List.of(), found("a - b", List.of("-")));
    }

    @Test
    void eachKindHasAnEnglishLabel() {
        var messages = new org.zaproxy.zap.utils.I18N(Locale.ENGLISH);
        for (Kind kind : Kind.values()) {
            String label = messages.getString("wirezap.reportreview.kind." + kind.key());
            assertFalse(label.isBlank(), kind.name());
        }
    }

    @Test
    void searchesLargeOrRepetitiveInputInLinearTime() {
        for (String unit :
                new String[] {
                    "%40",
                    "a@",
                    "a.",
                    "-----BEGIN A PRIVATE KEY-----",
                    "-----BEGIN ",
                    "token=",
                    "Cookie: ",
                    "Bearer ",
                    "eyJ",
                    "1.",
                    "f:",
                    "AKIA",
                    "%2540",
                    "1.1.1.1 ",
                    "\"",
                    "a",
                    "Um93YW4g"
                }) {
            String text = unit.repeat((1 << 20) / unit.length());
            var result =
                    assertTimeoutPreemptively(
                            Duration.ofSeconds(10),
                            () -> ReportSensitiveText.find(text, List.of("Rowan")),
                            unit);
            assertTrue(result.size() <= text.length(), unit);
        }
    }

    @Test
    void checksVersionContextInBoundedTime() {
        for (String unit :
                new String[] {
                    "version 1.2.3.4 ",
                    "Chrome/1.2.3.4 ",
                    "WireZap 1.2.3.4 ",
                    "\"version\":\"1.2.3.4\""
                }) {
            String text = unit.repeat((1 << 20) / unit.length());
            var result =
                    assertTimeoutPreemptively(
                            Duration.ofSeconds(10),
                            () -> ReportSensitiveText.find(text, List.of()),
                            unit);
            assertEquals(List.of(), result, unit);
        }
        // A long word or separator run before an address is read only up to a bound.
        for (String prefix : new String[] {"a".repeat(1 << 20) + "/", "\"".repeat(1 << 20)}) {
            String text = (prefix + "10.0.0.1 ").repeat(2);
            var result =
                    assertTimeoutPreemptively(
                            Duration.ofSeconds(10),
                            () -> ReportSensitiveText.find(text, List.of()));
            assertEquals(2, result.size());
        }
    }

    @Test
    void findsKeysAndTokensAsAReportQuotesThem() {
        // A report indents evidence by four spaces.
        String indented =
                "-----BEGIN RSA PRIVATE KEY-----\n    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n"
                        + "    AgEAAoIBAQC7VJTUt9Us8cKj";
        assertEquals(
                List.of("PRIVATE_KEY: " + indented),
                found("#### Evidence\n    " + indented + "\n\n#### References\n"));
        assertEquals(
                List.of(),
                found("    -----BEGIN RSA PRIVATE KEY-----\n    see the file on the server\n"));
        // A token cut short before its signature, as evidence cut to length.
        String cut = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0";
        assertEquals(List.of("TOKEN: " + cut), found("    sent " + cut + " \u2026"));
        assertEquals(List.of(), found("eyJhbGciOiJIUzI1NiJ9 alone is a header, not a token"));
    }
}
