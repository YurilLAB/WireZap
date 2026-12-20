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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

class ReportRecoveryUnitTest {
    private static final String PASSPHRASE = "Violet 🌙 at dawn 12";

    @Test
    void opensAnIndependentVersionOneFixture() throws Exception {
        // Python hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600000, 32).
        var hex = HexFormat.of();
        byte[] key =
                hex.parseHex("e03a6b3c77b128d0bddd0a93c016e7d30b40aae66e4c0a02bdf945976eb2a93d");
        byte[] iv = hex.parseHex("101112131415161718191a1b");
        byte[] header =
                hex.parseHex("575a525601000102030405060708090a0b0c0d0e0f101112131415161718191a1b");
        String expected = "private reference";
        byte[] utf8 = expected.getBytes(StandardCharsets.UTF_8);
        byte[] padded = ByteBuffer.allocate(4096).putInt(utf8.length).put(utf8).array();
        Cipher independent = Cipher.getInstance("AES/GCM/NoPadding");
        independent.init(
                Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        independent.updateAAD(header);
        byte[] body = independent.doFinal(padded);
        byte[] file =
                ByteBuffer.allocate(header.length + body.length).put(header).put(body).array();
        assertEquals(expected, ReportRecovery.open(file, "Offline 雪🌙 reference".toCharArray()));
    }

    @Test
    void opensWithEitherUnicodeNormalizationOfThePassword() throws Exception {
        // The same letters, precomposed (NFC) or as base letters with combining marks (NFD).
        String composed = "Crème brûlée à Montréal 12";
        String decomposed = Normalizer.normalize(composed, Normalizer.Form.NFD);
        assertFalse(composed.equals(decomposed));
        String original = "Private recovery text";
        for (String sealedWith : new String[] {composed, decomposed}) {
            char[] password = sealedWith.toCharArray();
            byte[] file = ReportRecovery.seal(original, password);
            assertArrayEquals(sealedWith.toCharArray(), password);
            for (String typed : new String[] {composed, decomposed}) {
                char[] attempt = typed.toCharArray();
                assertEquals(original, ReportRecovery.open(file, attempt));
                assertArrayEquals(typed.toCharArray(), attempt);
            }
            assertEquals(
                    "Could not unlock the recovery file.",
                    rejection(file, PASSPHRASE.toCharArray()));
        }
    }

    @Test
    void opensAnEarlierFileWhoseKeyCameFromThePasswordAsTyped() throws Exception {
        // Earlier versions derived the key from the typed characters without normalizing them.
        String typed = Normalizer.normalize("Crème brûlée à Montréal 12", Normalizer.Form.NFD);
        byte[] salt = new byte[16];
        Arrays.fill(salt, (byte) 7);
        byte[] iv = new byte[12];
        Arrays.fill(iv, (byte) 9);
        byte[] key =
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                        .generateSecret(new PBEKeySpec(typed.toCharArray(), salt, 600_000, 256))
                        .getEncoded();
        byte[] header =
                ByteBuffer.allocate(33)
                        .put(new byte[] {'W', 'Z', 'R', 'V', 1})
                        .put(salt)
                        .put(iv)
                        .array();
        String expected = "earlier private reference";
        byte[] utf8 = expected.getBytes(StandardCharsets.UTF_8);
        byte[] padded = ByteBuffer.allocate(4096).putInt(utf8.length).put(utf8).array();
        Cipher earlier = Cipher.getInstance("AES/GCM/NoPadding");
        earlier.init(
                Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        earlier.updateAAD(header);
        byte[] body = earlier.doFinal(padded);
        byte[] file =
                ByteBuffer.allocate(header.length + body.length).put(header).put(body).array();
        assertEquals(expected, ReportRecovery.open(file, typed.toCharArray()));
    }

    @Test
    void repeatedEncryptionUsesFreshSaltAndIvAndDoesNotChangeThePassword() throws Exception {
        String original = "Private analyst and location\nمرحبا, 🐚\r\nEnd";
        char[] password = PASSPHRASE.toCharArray();
        byte[] first = ReportRecovery.seal(original, password);
        byte[] second = ReportRecovery.seal(original, password);
        assertFalse(Arrays.equals(first, 5, 21, second, 5, 21));
        assertFalse(Arrays.equals(first, 21, 33, second, 21, 33));
        assertFalse(new String(first, StandardCharsets.ISO_8859_1).contains("Private analyst"));
        assertEquals(original, ReportRecovery.open(first, password));
        assertEquals(original, ReportRecovery.open(second, password));
        assertArrayEquals(PASSPHRASE.toCharArray(), password);
    }

    @Test
    void tamperingAcrossEveryRegionAndWrongPasswordsGetTheSameFailure() throws Exception {
        char[] password = PASSPHRASE.toCharArray();
        byte[] file = ReportRecovery.seal("Private material", password);
        String failure = rejection(file, "Another private phrase".toCharArray());
        for (int position : new int[] {0, 4, 5, 21, 33, 34, file.length - 1}) {
            byte[] corrupted = file.clone();
            corrupted[position] ^= 1;
            assertEquals(failure, rejection(corrupted, password));
        }
        assertEquals(failure, rejection(null, password));
        assertEquals(failure, rejection(Arrays.copyOf(file, file.length - 1), password));
        assertEquals(failure, rejection(Arrays.copyOf(file, file.length + 4096), password));
        assertEquals(failure, rejection(new byte[ReportRecovery.MAX_FILE_BYTES + 1], password));
        assertEquals(failure, rejection(file, new char[0]));
    }

    @Test
    void authenticatedFileSizeIsBoundedAndRoundsUpInBlocks() throws Exception {
        char[] password = PASSPHRASE.toCharArray();
        byte[] empty = ReportRecovery.seal("", password);
        byte[] small = ReportRecovery.seal("x".repeat(4092), password);
        byte[] next = ReportRecovery.seal("x".repeat(4093), password);
        assertEquals("", ReportRecovery.open(empty, password));
        assertEquals(empty.length, small.length);
        assertEquals(small.length + 4096, next.length);
        String limit = "🐚".repeat(ReportRecovery.MAX_TEXT_BYTES / 4);
        byte[] large = ReportRecovery.seal(limit, password);
        assertEquals(ReportRecovery.MAX_FILE_BYTES, large.length);
        assertEquals(limit, ReportRecovery.open(large, password));
        assertThrows(
                GeneralSecurityException.class, () -> ReportRecovery.seal(limit + "x", password));
        assertThrows(
                GeneralSecurityException.class, () -> ReportRecovery.seal("bad\udfff", password));
    }

    @Test
    void rejectsAmbiguousEncodingsAndCountsPasswordCodePoints() {
        assertFalse(ReportRecovery.validPassword(null));
        assertFalse(ReportRecovery.validPassword("🐚".repeat(11).toCharArray()));
        assertTrue(ReportRecovery.validPassword("🐚".repeat(12).toCharArray()));
        assertTrue(ReportRecovery.validPassword("🐚".repeat(1024).toCharArray()));
        assertFalse(ReportRecovery.validPassword("a".repeat(1025).toCharArray()));
        for (String text :
                new String[] {
                    "short",
                    PASSPHRASE + "\0",
                    PASSPHRASE + "\ud800",
                    PASSPHRASE + "\udfff",
                    PASSPHRASE + "\ud800z"
                }) {
            assertFalse(ReportRecovery.validPassword(text.toCharArray()));
            assertThrows(
                    GeneralSecurityException.class,
                    () -> ReportRecovery.seal("valid report", text.toCharArray()));
        }
    }

    private static String rejection(byte[] file, char[] password) {
        var failure =
                assertThrows(
                        GeneralSecurityException.class, () -> ReportRecovery.open(file, password));
        assertNull(failure.getCause());
        return failure.getMessage();
    }
}
