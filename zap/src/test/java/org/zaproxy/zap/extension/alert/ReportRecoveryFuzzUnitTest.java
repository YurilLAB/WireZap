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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

/**
 * Seeded tests of {@link ReportRecovery} with malformed, tampered, crafted and random input. Every
 * failure is the same exception with the same message and no cause, so a file cannot tell a wrong
 * password from damage. Most cases derive a key with 600,000 PBKDF2 rounds, so the default counts
 * are small. See {@link ReportFuzz} for a longer campaign.
 */
class ReportRecoveryFuzzUnitTest {

    private static final String FAILURE = "Could not unlock the recovery file.";
    private static final char[] PASSWORD = "Violet 🌙 at dawn 12".toCharArray();
    private static final int HEADER = 5 + 16 + 12;
    private static final int BLOCK = 4096;
    private static final int TAG = 16;

    @Test
    void malformedEnvelopesAreRejectedBeforeAnyKeyIsDerived() {
        long seed = ReportFuzz.seed(5_150);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(2000);
        // Deriving a key takes a quarter of a second, so these cases would take far longer if any
        // of them reached the key derivation.
        assertTimeoutPreemptively(
                Duration.ofMillis(10_000 + iterations * 5L),
                () -> {
                    for (int run = 0; run < iterations; run++) {
                        byte[] envelope = malformed(random);
                        char[] password =
                                random.nextInt(4) == 0 ? invalidPassword(random) : PASSWORD;
                        if (envelope != null && password == PASSWORD && wellFramed(envelope)) {
                            continue;
                        }
                        assertRejected(envelope, password, "seed " + seed + " run " + run);
                    }
                });
    }

    /** An envelope with a bad length, a bad format marker, or nothing at all. */
    private static byte[] malformed(Random random) {
        int choice = random.nextInt(5);
        if (choice == 0) {
            return null;
        }
        int length =
                switch (choice) {
                    case 1 -> random.nextInt(HEADER + BLOCK + TAG);
                    case 2 -> HEADER
                            + TAG
                            + BLOCK * (1 + random.nextInt(4))
                            + 1
                            + random.nextInt(BLOCK - 1);
                    case 3 -> ReportRecovery.MAX_FILE_BYTES + BLOCK * (1 + random.nextInt(2));
                    default -> HEADER + TAG + BLOCK * (1 + random.nextInt(4));
                };
        byte[] envelope = new byte[length];
        if (choice != 3) {
            random.nextBytes(envelope);
        }
        if (choice == 4) {
            // Well framed, but with another format marker or version.
            byte[] marker = {'W', 'Z', 'R', 'V', 1};
            System.arraycopy(marker, 0, envelope, 0, 5);
            envelope[random.nextInt(5)] ^= (byte) (1 + random.nextInt(255));
        }
        return envelope;
    }

    private static boolean wellFramed(byte[] envelope) {
        return envelope.length >= HEADER + BLOCK + TAG
                && envelope.length <= ReportRecovery.MAX_FILE_BYTES
                && (envelope.length - HEADER - TAG) % BLOCK == 0
                && Arrays.equals(envelope, 0, 5, new byte[] {'W', 'Z', 'R', 'V', 1}, 0, 5);
    }

    private static char[] invalidPassword(Random random) {
        return switch (random.nextInt(5)) {
            case 0 -> null;
            case 1 -> "short pass".toCharArray();
            case 2 -> ("valid length" + '\0').toCharArray();
            case 3 -> ("valid length" + '\uDC00' + "x").toCharArray();
            default -> "x".repeat(1025).toCharArray();
        };
    }

    @Test
    void passwordRulesCountCodePointsAndRejectAmbiguousEncodings() {
        long seed = ReportFuzz.seed(12);
        Random random = new Random(seed);
        int iterations = ReportFuzz.iterations(5_000);
        char[] pool = {'a', 'Z', '7', ' ', '\0', '\uD83C', '\uDF19', 'é', '王', '￿'};
        for (int run = 0; run < iterations; run++) {
            int length = random.nextInt(3) == 0 ? 2040 + random.nextInt(16) : random.nextInt(30);
            char[] password = new char[length];
            for (int i = 0; i < length; i++) {
                password[i] = pool[random.nextInt(pool.length)];
            }
            String value = new String(password);
            boolean expected =
                    length <= 2048
                            && value.indexOf('\0') < 0
                            && value.codePoints().noneMatch(c -> c >= 0xD800 && c <= 0xDFFF)
                            && value.codePointCount(0, length) >= 12
                            && value.codePointCount(0, length) <= 1024;
            assertEquals(
                    expected,
                    ReportRecovery.validPassword(password),
                    "seed "
                            + seed
                            + " run "
                            + run
                            + ": "
                            + ReportTextFormsFuzzUnitTest.show(value));
        }
    }

    @Test
    void tamperedTruncatedOrExtendedFilesFailLikeAWrongPassword() throws Exception {
        long seed = ReportFuzz.seed(66);
        Random random = new Random(seed);
        byte[] sealed = ReportRecovery.seal("Private reviewer notes 🔒", PASSWORD);
        int iterations = ReportFuzz.slowIterations(6);
        for (int run = 0; run < iterations; run++) {
            byte[] changed;
            switch (run % 3) {
                case 0 -> {
                    changed = sealed.clone();
                    int bit = random.nextInt(changed.length * 8);
                    changed[bit / 8] ^= (byte) (1 << (bit % 8));
                }
                case 1 -> {
                    changed = sealed.clone();
                    // Replace the tag, the salt or the nonce with random bytes.
                    int[] starts = {5, 21, changed.length - TAG};
                    int[] lengths = {16, 12, TAG};
                    int region = random.nextInt(3);
                    var replacement = new byte[lengths[region]];
                    random.nextBytes(replacement);
                    System.arraycopy(replacement, 0, changed, starts[region], replacement.length);
                }
                default -> {
                    // Another whole block keeps the framing valid, so authentication decides.
                    changed = Arrays.copyOf(sealed, sealed.length + BLOCK);
                    random.nextBytes(changed);
                    System.arraycopy(sealed, 0, changed, 0, HEADER);
                }
            }
            assertRejected(changed, PASSWORD, "seed " + seed + " run " + run);
        }
    }

    @Test
    void authenticatedPlaintextWithABadLengthPaddingOrEncodingIsRejected() throws Exception {
        byte[] salt = new byte[16];
        byte[] iv = new byte[12];
        Arrays.fill(salt, (byte) 7);
        byte[] key =
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                        .generateSecret(new PBEKeySpec(PASSWORD, salt, 600_000, 256))
                        .getEncoded();
        byte[][] invalid = {
            {(byte) 0xC0, (byte) 0xAF}, // overlong encoding of /
            {(byte) 0xED, (byte) 0xA0, (byte) 0x80}, // encoded surrogate
            {'a', (byte) 0xE2, (byte) 0x82}, // truncated sequence
            {(byte) 0xFF}
        };
        for (byte[] text : invalid) {
            assertRejected(craft(key, salt, iv, text.length, text, 0), PASSWORD, "UTF-8");
        }
        byte[] text = "ok".getBytes(StandardCharsets.UTF_8);
        for (int length :
                new int[] {-1, Integer.MIN_VALUE, BLOCK - 3, ReportRecovery.MAX_TEXT_BYTES + 1}) {
            assertRejected(craft(key, salt, iv, length, text, 0), PASSWORD, "length " + length);
        }
        assertRejected(craft(key, salt, iv, text.length, text, 1), PASSWORD, "padding");
        // The same construction with valid content opens, so the rejections above are real.
        assertEquals("ok", ReportRecovery.open(craft(key, salt, iv, 2, text, 0), PASSWORD));
    }

    /** Encrypts a padded block with the given length field, text and padding byte. */
    private static byte[] craft(
            byte[] key, byte[] salt, byte[] iv, int length, byte[] text, int padding)
            throws GeneralSecurityException {
        var padded = new byte[BLOCK];
        Arrays.fill(padded, (byte) padding);
        ByteBuffer.wrap(padded).putInt(length).put(text);
        var header = ByteBuffer.allocate(HEADER).put(new byte[] {'W', 'Z', 'R', 'V', 1}).put(salt);
        header.put(iv);
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        cipher.updateAAD(header.array());
        byte[] body = cipher.doFinal(padded);
        return ByteBuffer.allocate(HEADER + body.length).put(header.array()).put(body).array();
    }

    @Test
    void randomReportsAndPasswordsRoundTripExactly() throws Exception {
        long seed = ReportFuzz.seed(1_000_003);
        Random random = new Random(seed);
        int iterations = ReportFuzz.slowIterations(3);
        for (int run = 0; run < iterations; run++) {
            String report =
                    ReportTextFormsFuzzUnitTest.randomUnicode(random, random.nextInt(2000))
                                    .replaceAll("[\\x{D800}-\\x{DFFF}]", "�")
                            + "\r\n\0\uFEFF end";
            var password = new StringBuilder();
            for (int length = 12 + random.nextInt(40);
                    password.codePointCount(0, password.length()) < length; ) {
                password.append(
                        ReportTextFormsFuzzUnitTest.randomUnicode(random, 1)
                                .replaceAll("[\\x{D800}-\\x{DFFF}\\x{0}]", "p"));
            }
            char[] secret = password.toString().toCharArray();
            String context = "seed " + seed + " run " + run;
            byte[] sealed = ReportRecovery.seal(report, secret);
            int bytes = report.getBytes(StandardCharsets.UTF_8).length;
            assertEquals(
                    HEADER + ((4 + bytes + BLOCK - 1) / BLOCK) * BLOCK + TAG,
                    sealed.length,
                    context);
            byte[] tail =
                    Arrays.copyOfRange(
                            report.getBytes(StandardCharsets.UTF_8), 0, Math.min(bytes, 32));
            assertFalse(indexOf(sealed, tail) >= 0 && tail.length >= 8, context);
            assertEquals(report, ReportRecovery.open(sealed, secret), context);
            assertEquals(password.toString(), new String(secret), context);
        }
    }

    private static int indexOf(byte[] data, byte[] part) {
        outer:
        for (int i = 0; i + part.length <= data.length; i++) {
            for (int j = 0; j < part.length; j++) {
                if (data[i + j] != part[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static void assertRejected(byte[] envelope, char[] password, String context) {
        var failure =
                assertThrows(
                        GeneralSecurityException.class,
                        () -> ReportRecovery.open(envelope, password),
                        context);
        assertEquals(FAILURE, failure.getMessage(), context);
        assertNull(failure.getCause(), context);
    }
}
