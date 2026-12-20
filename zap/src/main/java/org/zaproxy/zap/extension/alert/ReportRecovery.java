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

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** A password-protected copy of the private report, stored separately from recipient text. */
final class ReportRecovery {
    static final int MAX_TEXT_BYTES = 1 << 20;
    private static final int BLOCK_BYTES = 4096;
    private static final byte[] FORMAT = {'W', 'Z', 'R', 'V', 1};
    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final int HEADER_BYTES = FORMAT.length + SALT_BYTES + IV_BYTES;
    static final int MAX_FILE_BYTES = HEADER_BYTES + paddedLength(MAX_TEXT_BYTES) + TAG_BYTES;
    private static final SecureRandom RANDOM = new SecureRandom();

    private ReportRecovery() {}

    static boolean validPassword(char[] password) {
        if (password == null || password.length > 2048) {
            return false;
        }
        int points = 0;
        for (int i = 0; i < password.length; i++) {
            char c = password[i];
            if (c == 0 || Character.isLowSurrogate(c)) {
                return false;
            }
            if (Character.isHighSurrogate(c)
                    && (++i == password.length || !Character.isLowSurrogate(password[i]))) {
                return false;
            }
            points++;
        }
        return points >= 12 && points <= 1024;
    }

    private static int paddedLength(int textBytes) {
        return ((Integer.BYTES + textBytes + BLOCK_BYTES - 1) / BLOCK_BYTES) * BLOCK_BYTES;
    }

    static byte[] seal(String original, char[] password) throws GeneralSecurityException {
        if (!validPassword(password) || original == null || original.length() > MAX_TEXT_BYTES) {
            throw new GeneralSecurityException("Invalid report or recovery password.");
        }
        // Java's convenience encoder silently replaces unpaired surrogates. Reject them so the
        // original can always be recovered exactly.
        if (original.codePoints()
                .anyMatch(c -> c >= Character.MIN_SURROGATE && c <= Character.MAX_SURROGATE)) {
            throw new GeneralSecurityException("Invalid report text.");
        }
        byte[] text = original.getBytes(StandardCharsets.UTF_8);
        try {
            if (text.length > MAX_TEXT_BYTES) {
                throw new GeneralSecurityException("Report exceeds the recovery size limit.");
            }
            byte[] padded = new byte[paddedLength(text.length)];
            try {
                ByteBuffer.wrap(padded).putInt(text.length).put(text);
                byte[] salt = new byte[SALT_BYTES];
                byte[] iv = new byte[IV_BYTES];
                RANDOM.nextBytes(salt);
                RANDOM.nextBytes(iv);
                byte[] envelope = new byte[HEADER_BYTES + padded.length + TAG_BYTES];
                ByteBuffer.wrap(envelope).put(FORMAT).put(salt).put(iv);
                char[] normalized = nfc(password);
                try {
                    Cipher cipher = cipher(Cipher.ENCRYPT_MODE, normalized, salt, iv);
                    cipher.updateAAD(envelope, 0, HEADER_BYTES);
                    cipher.doFinal(padded, 0, padded.length, envelope, HEADER_BYTES);
                } finally {
                    if (normalized != password) {
                        Arrays.fill(normalized, (char) 0);
                    }
                }
                return envelope;
            } finally {
                Arrays.fill(padded, (byte) 0);
            }
        } finally {
            Arrays.fill(text, (byte) 0);
        }
    }

    static String open(byte[] envelope, char[] password) throws GeneralSecurityException {
        if (!validPassword(password)
                || envelope == null
                || envelope.length < HEADER_BYTES + BLOCK_BYTES + TAG_BYTES
                || envelope.length > MAX_FILE_BYTES
                || (envelope.length - HEADER_BYTES - TAG_BYTES) % BLOCK_BYTES != 0
                || !Arrays.equals(envelope, 0, FORMAT.length, FORMAT, 0, FORMAT.length)) {
            throw unlockFailure();
        }
        byte[] salt = Arrays.copyOfRange(envelope, FORMAT.length, FORMAT.length + SALT_BYTES);
        byte[] iv = Arrays.copyOfRange(envelope, FORMAT.length + SALT_BYTES, HEADER_BYTES);
        // New files use the password's NFC form. Earlier files used the characters as typed, so
        // try those first; a password already in NFC needs only one attempt.
        byte[] padded = decrypt(envelope, password, salt, iv);
        if (padded == null) {
            char[] normalized = nfc(password);
            if (normalized != password) {
                try {
                    padded = decrypt(envelope, normalized, salt, iv);
                } finally {
                    Arrays.fill(normalized, (char) 0);
                }
            }
        }
        if (padded == null) {
            throw unlockFailure();
        }
        try {
            int length = ByteBuffer.wrap(padded).getInt();
            if (length < 0 || length > MAX_TEXT_BYTES || paddedLength(length) != padded.length) {
                throw unlockFailure();
            }
            for (int i = Integer.BYTES + length; i < padded.length; i++) {
                if (padded[i] != 0) {
                    throw unlockFailure();
                }
            }
            CharBuffer decoded =
                    StandardCharsets.UTF_8
                            .newDecoder()
                            .decode(ByteBuffer.wrap(padded, Integer.BYTES, length));
            try {
                return decoded.toString();
            } finally {
                if (decoded.hasArray()) {
                    Arrays.fill(decoded.array(), (char) 0);
                }
            }
        } catch (CharacterCodingException e) {
            throw unlockFailure();
        } finally {
            Arrays.fill(padded, (byte) 0);
        }
    }

    private static byte[] decrypt(byte[] envelope, char[] password, byte[] salt, byte[] iv) {
        try {
            Cipher cipher = cipher(Cipher.DECRYPT_MODE, password, salt, iv);
            cipher.updateAAD(envelope, 0, HEADER_BYTES);
            return cipher.doFinal(envelope, HEADER_BYTES, envelope.length - HEADER_BYTES);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    /**
     * Returns the password in Unicode Normalization Form C, as RFC 8265 compares passwords, so that
     * accented letters typed precomposed or with combining marks unlock the same file. A password
     * already in NFC is returned itself. Java's normalizer returns a String, which cannot be
     * erased, so only a password that NFC changes is copied.
     */
    private static char[] nfc(char[] password) {
        CharBuffer typed = CharBuffer.wrap(password);
        if (Normalizer.isNormalized(typed, Normalizer.Form.NFC)) {
            return password;
        }
        return Normalizer.normalize(typed, Normalizer.Form.NFC).toCharArray();
    }

    private static GeneralSecurityException unlockFailure() {
        return new GeneralSecurityException("Could not unlock the recovery file.");
    }

    private static Cipher cipher(int mode, char[] password, byte[] salt, byte[] iv)
            throws GeneralSecurityException {
        // The version fixes the KDF cost. Input files cannot request additional iterations.
        PBEKeySpec spec = new PBEKeySpec(password, salt, 600_000, 256);
        try {
            byte[] key =
                    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                            .generateSecret(spec)
                            .getEncoded();
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
                return cipher;
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        } finally {
            spec.clearPassword();
        }
    }
}
