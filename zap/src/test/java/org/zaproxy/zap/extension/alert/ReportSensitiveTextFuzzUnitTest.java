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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.zaproxy.zap.extension.alert.ReportTextFormsFuzzUnitTest.show;

import java.time.Duration;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.extension.alert.ReportSensitiveText.Finding;
import org.zaproxy.zap.extension.alert.ReportSensitiveText.Kind;

/**
 * Seeded property tests of {@link ReportSensitiveText}: findings are always sorted, separate and in
 * bounds, secrets planted in random text are found, and adversarial input stays linear. See {@link
 * ReportFuzz} for a longer campaign.
 */
class ReportSensitiveTextFuzzUnitTest {

    private static final String MARKER = "[REDACTED]";

    // Pieces of HTTP messages and reports, including near misses and redacted values.
    private static final String[] FRAGMENTS = {
        "Authorization: ",
        "Cookie: ",
        "Set-Cookie: ",
        "Proxy-Authorization: ",
        "Bearer ",
        "Basic ",
        "password=",
        "\"client_secret\": \"",
        "token=",
        "api_key: ",
        "code_verifier=",
        "device_code=",
        "\"client_assertion\":null,",
        "\"Cookie\":false}",
        "\\\"",
        "\\\\\\\"",
        "\\r\\n",
        "\\n",
        "\r\n",
        "\n",
        " ",
        "\t",
        "\"",
        "'",
        "=",
        ":",
        ";",
        "&",
        "?",
        "/",
        ".",
        "-",
        "_",
        "@",
        "%40",
        "%3D",
        "%2B",
        "%25",
        "a",
        "Z",
        "x9",
        "abc.def",
        "example.org",
        "10.",
        "0.",
        "255",
        "1.2",
        "::",
        "fe80",
        "2001:db8",
        "ffff:",
        "::0001",
        "::ffff:[REDACTED]",
        "version ",
        "Chrome/",
        "v",
        "[REDACTED]",
        "eyJ",
        "eyJhbGciOiJub25lIn0",
        "AKIA",
        "ghp_",
        "sk_live_",
        "-----BEGIN ",
        "-----END ",
        "RSA PRIVATE KEY-----",
        "CERTIFICATE-----",
        "é",
        "王",
        "🔒",
        "\u0301",
        "\uD800",
        "\u202E",
        "\\u0040",
        "&#64;"
    };

    @Test
    void findingsAreSortedSeparateInBoundsAndNeverInsideARedaction() {
        long seed = ReportFuzz.seed(1_234_567);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(3000);
        for (int run = 0; run < iterations; run++) {
            var text = new StringBuilder();
            for (int n = random.nextInt(40); n > 0; n--) {
                text.append(FRAGMENTS[random.nextInt(FRAGMENTS.length)]);
                if (random.nextInt(4) == 0) {
                    text.append(ReportTextFormsFuzzUnitTest.randomUnicode(random, 1));
                }
            }
            String source = text.toString();
            var passages = new ArrayList<String>();
            for (int n = random.nextInt(3); n > 0 && !source.isEmpty(); n--) {
                passages.add(ReportTextFormsFuzzUnitTest.substring(random, source));
            }
            String context = "seed " + seed + " run " + run + ": " + show(source);
            List<Finding> findings;
            try {
                findings = ReportSensitiveText.find(source, passages);
            } catch (RuntimeException e) {
                throw new AssertionError(context + " / " + passages, e);
            }
            checkFindings(source, findings, context);
        }
    }

    static void checkFindings(String source, List<Finding> findings, String context) {
        int previousEnd = 0;
        for (var finding : findings) {
            assertTrue(finding.start() >= previousEnd, context + " overlap " + finding);
            assertTrue(finding.start() < finding.end(), context + " empty " + finding);
            assertTrue(finding.end() <= source.length(), context + " out of bounds " + finding);
            String value = source.substring(finding.start(), finding.end());
            assertFalse(value.contains(MARKER), context + " redacted " + finding);
            assertFalse(splitsPair(source, finding.start()), context + " " + finding);
            assertFalse(splitsPair(source, finding.end()), context + " " + finding);
            previousEnd = finding.end();
        }
    }

    private static boolean splitsPair(String text, int index) {
        return index > 0
                && index < text.length()
                && Character.isHighSurrogate(text.charAt(index - 1))
                && Character.isLowSurrogate(text.charAt(index));
    }

    @Test
    void findsSecretsPlantedInRandomText() {
        long seed = ReportFuzz.seed(9_999);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(3000);
        String[] noise = {"lorem", "ipsum", "GET", "/index.html", "200", "OK", "王子", "été"};
        String[] separators = {" ", "\n", "\r\n", " | ", ", "};
        for (int run = 0; run < iterations; run++) {
            var text = new StringBuilder();
            var planted = new ArrayList<int[]>();
            var kinds = new ArrayList<Kind>();
            for (int n = 1 + random.nextInt(6); n > 0; n--) {
                text.append(noise[random.nextInt(noise.length)])
                        .append(separators[random.nextInt(separators.length)]);
                Kind kind = Kind.values()[random.nextInt(Kind.REDACTED_FORM.ordinal())];
                String[] secret = secret(kind, random);
                text.append(secret[0]);
                planted.add(new int[] {text.length(), text.length() + secret[1].length()});
                kinds.add(kind);
                text.append(secret[1]).append(separators[random.nextInt(separators.length)]);
            }
            String source = text.toString();
            String context = "seed " + seed + " run " + run + ": " + show(source);
            List<Finding> findings = ReportSensitiveText.find(source, List.of());
            checkFindings(source, findings, context);
            // Every character of a planted secret, apart from line breaks, lies in a finding.
            var covered = new BitSet(source.length());
            for (var finding : findings) {
                covered.set(finding.start(), finding.end());
            }
            for (int i = 0; i < planted.size(); i++) {
                int[] range = planted.get(i);
                boolean found = true;
                for (int at = range[0]; at < range[1]; at++) {
                    found &= covered.get(at) || Character.isWhitespace(source.charAt(at));
                }
                if (!found) {
                    fail(
                            context
                                    + " missed "
                                    + kinds.get(i)
                                    + " "
                                    + show(source.substring(range[0], range[1]))
                                    + " in "
                                    + findings);
                }
            }
        }
    }

    /** A context and a random secret of the kind. The finding must cover the secret. */
    private static String[] secret(Kind kind, Random random) {
        return switch (kind) {
            case PRIVATE_KEY -> {
                String label = random.nextBoolean() ? "RSA PRIVATE KEY" : "PRIVATE KEY";
                yield new String[] {
                    "",
                    "-----BEGIN "
                            + label
                            + "-----\n"
                            + alphanumeric(random, 20 + random.nextInt(60), "+/")
                            + "\n-----END "
                            + label
                            + "-----"
                };
            }
            case AUTHORIZATION -> new String[] {
                random.nextBoolean() ? "Authorization: " : "Proxy-Authorization: ",
                "Bearer " + alphanumeric(random, 8 + random.nextInt(30), "._-")
            };
            case COOKIE -> new String[] {
                random.nextBoolean() ? "Cookie: " : "Set-Cookie: ",
                "sid=" + alphanumeric(random, 4 + random.nextInt(20), "")
            };
            case CREDENTIAL -> new String[] {
                random.nextBoolean() ? "Basic " : "bearer ",
                alphanumeric(random, 7 + random.nextInt(30), "") + "9="
            };
            case TOKEN -> new String[] {
                "",
                switch (random.nextInt(4)) {
                    case 0 -> "AKIA" + upper(random, 16);
                    case 1 -> "ghp_" + alphanumeric(random, 36 + random.nextInt(4), "");
                    case 2 -> "sk_live_" + alphanumeric(random, 16 + random.nextInt(8), "");
                    default -> "eyJ"
                            + alphanumeric(random, 6, "")
                            + ".eyJ"
                            + alphanumeric(random, 6, "")
                            + "."
                            + alphanumeric(random, random.nextInt(9), "_-");
                }
            };
            case SECRET -> new String[] {
                random.nextBoolean() ? "password=" : "\"api_key\": \"",
                alphanumeric(random, 3 + random.nextInt(20), "!$*")
            };
            case EMAIL -> new String[] {
                random.nextBoolean() ? "mailto:" : "u=",
                alphanumeric(random, 1 + random.nextInt(10), ".+_").replaceAll("^\\.+|\\.+$", "x")
                        + (random.nextBoolean() ? "@" : "%40")
                        + alphanumeric(random, 1 + random.nextInt(8), "").toLowerCase()
                        + ".example.org"
            };
            case IP_ADDRESS -> new String[] {
                random.nextBoolean() ? "from " : "Host: ",
                (1 + random.nextInt(126))
                        + "."
                        + random.nextInt(256)
                        + "."
                        + random.nextInt(256)
                        + "."
                        + random.nextInt(256)
            };
            case REDACTED_FORM -> throw new IllegalArgumentException();
        };
    }

    private static String alphanumeric(Random random, int length, String symbols) {
        String alphabet =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" + symbols;
        var result = new StringBuilder();
        for (int i = 0; i < length; i++) {
            result.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        // At least one digit, so a credential is not mistaken for prose.
        return result.append(random.nextInt(10)).toString();
    }

    private static String upper(Random random, int length) {
        var result = new StringBuilder();
        for (int i = 0; i < length; i++) {
            result.append("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".charAt(random.nextInt(32)));
        }
        return result.toString();
    }

    @Test
    void longValuesEndOnACodePointBoundary() {
        // A value is cut at 8,192 characters. The cut must not split a surrogate pair.
        for (String name : new String[] {"Cookie: ", "password=", "Authorization: "}) {
            for (int shift = 0; shift < 2; shift++) {
                String text = name + "x".repeat(shift) + "🔒".repeat(5000) + "\n";
                checkFindings(text, ReportSensitiveText.find(text, List.of()), name + shift);
            }
        }
    }

    @Test
    void searchesAdversarialAddressesAndOverlapsInLinearTime() {
        String[][] cases = {
            // Encoded delimiters before many address separators.
            {"%3D%40", "a=b"},
            {"a%3Da%40b.cd ", "a=b"},
            // Overlapping forms of a redacted passage, each leaving a short remainder.
            {"ab", "abab"},
            // Header values that each end inside a private key.
            {"Cookie: -----BEGIN PRIVATE KEY-----\nA1\n-----END PRIVATE KEY-----\n", "A1"}
        };
        for (String[] each : cases) {
            String text = each[0].repeat((1 << 20) / each[0].length());
            var findings =
                    assertTimeoutPreemptively(
                            Duration.ofSeconds(10),
                            () -> ReportSensitiveText.find(text, List.of(each[1])),
                            each[0]);
            checkFindings(text, findings, each[0]);
        }
    }
}
