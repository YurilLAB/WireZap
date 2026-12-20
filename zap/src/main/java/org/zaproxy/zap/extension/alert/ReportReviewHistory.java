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

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The earlier versions of a report under review, encrypted in memory.
 *
 * <p>Undo and Redo need the text before and after each redaction, and Find Sensitive Text needs the
 * redacted passages. This keeps them only as AES-GCM ciphertext, under random keys that exist for
 * one review window and are overwritten when it closes. The loaded and saved versions are kept as
 * keyed fingerprints, which can only be compared.
 *
 * <p>Java cannot erase the strings the window displays or decrypts. This keeps earlier versions
 * from staying readable in memory for the life of the window; it cannot guarantee that no copy
 * remains.
 */
final class ReportReviewHistory {

    /** A version of the text, the selection that a redaction started from, and its passage. */
    record Step(String text, int start, int end, String passage) {}

    /** Ciphertext and its nonce. */
    record Sealed(byte[] iv, byte[] data, int chars) {}

    private record Entry(Sealed text, int start, int end, Sealed passage) {}

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String CIPHER = "AES/GCM/NoPadding";
    private static final String MAC = "HmacSHA256";

    private final long limit;
    private final byte[] key = new byte[32];
    private final byte[] macKey = new byte[32];
    private final Deque<Entry> undo = new ArrayDeque<>();
    private final Deque<Entry> redo = new ArrayDeque<>();
    private final Deque<Sealed> passages = new ArrayDeque<>();
    private long chars;
    private boolean closed;

    /**
     * @param limit the most characters of text to keep across Undo and Redo. The latest Undo step
     *     is always kept.
     */
    ReportReviewHistory(long limit) {
        this.limit = limit;
        RANDOM.nextBytes(key);
        RANDOM.nextBytes(macKey);
    }

    /** Records a redaction: the text before it, the selection and the redacted passage. */
    void record(String before, int start, int end, String passage) {
        checkOpen();
        dropAll(redo);
        undo.push(entry(before, start, end, passage));
        passages.addLast(seal(passage));
        trim();
    }

    boolean canUndo() {
        return !undo.isEmpty();
    }

    boolean canRedo() {
        return !redo.isEmpty();
    }

    /**
     * Returns the text before the latest redaction, and keeps {@code current} so it can be redone.
     */
    Step undo(String current) {
        checkOpen();
        Entry entry = undo.pop();
        chars -= entry.text().chars();
        wipe(passages.pollLast());
        Step step = open(entry);
        wipe(entry);
        redo.push(entry(current, entry.start(), entry.end(), step.passage()));
        return step;
    }

    /**
     * Returns the text after the latest undone redaction, and keeps {@code current} so it can be
     * undone again.
     */
    Step redo(String current) {
        checkOpen();
        Entry entry = redo.pop();
        chars -= entry.text().chars();
        Step step = open(entry);
        wipe(entry);
        undo.push(entry(current, entry.start(), entry.end(), step.passage()));
        passages.addLast(seal(step.passage()));
        trim();
        return step;
    }

    /** The passages of the redactions currently applied, oldest first. */
    List<String> passages() {
        checkOpen();
        var result = new ArrayList<String>(passages.size());
        for (Sealed passage : passages) {
            for (String part : open(passage).split(String.valueOf(SEPARATOR), -1)) {
                if (!part.isEmpty()) {
                    result.add(part);
                }
            }
        }
        return result;
    }

    /** Separates the passages of one step that redacted several, which report text never holds. */
    static final char SEPARATOR = '\0';

    /** The passage to record for one step that redacts {@code passages} together. */
    static String join(List<String> passages) {
        return String.join(String.valueOf(SEPARATOR), passages);
    }

    /** A keyed fingerprint of {@code text}, to compare versions without keeping them. */
    byte[] fingerprint(String text) {
        checkOpen();
        byte[] plain = text.getBytes(StandardCharsets.UTF_8);
        try {
            var mac = Mac.getInstance(MAC);
            mac.init(new SecretKeySpec(macKey, MAC));
            return mac.doFinal(plain);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not fingerprint the review text", e);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** Forgets every version and passage, for a new report. */
    void clear() {
        dropAll(undo);
        dropAll(redo);
        for (Sealed passage : passages) {
            wipe(passage);
        }
        passages.clear();
        chars = 0;
    }

    /** Forgets everything and overwrites the keys. Later calls fail. */
    void close() {
        clear();
        Arrays.fill(key, (byte) 0);
        Arrays.fill(macKey, (byte) 0);
        closed = true;
    }

    boolean isClosed() {
        return closed;
    }

    /** The ciphertext held, for tests that check no plain text is kept. */
    List<byte[]> ciphertexts() {
        var result = new ArrayList<byte[]>();
        for (var stack : List.of(undo, redo)) {
            for (Entry entry : stack) {
                result.add(entry.text().data());
                result.add(entry.passage().data());
            }
        }
        for (Sealed passage : passages) {
            result.add(passage.data());
        }
        return result;
    }

    private Entry entry(String text, int start, int end, String passage) {
        var sealed = seal(text);
        chars += sealed.chars();
        return new Entry(sealed, start, end, seal(passage));
    }

    private Step open(Entry entry) {
        return new Step(open(entry.text()), entry.start(), entry.end(), open(entry.passage()));
    }

    private void trim() {
        while (undo.size() > 1 && chars > limit) {
            Entry oldest = undo.removeLast();
            chars -= oldest.text().chars();
            wipe(oldest);
        }
    }

    private void dropAll(Deque<Entry> stack) {
        for (Entry entry : stack) {
            chars -= entry.text().chars();
            wipe(entry);
        }
        stack.clear();
    }

    private static void wipe(Entry entry) {
        wipe(entry.text());
        wipe(entry.passage());
    }

    private static void wipe(Sealed sealed) {
        Arrays.fill(sealed.data(), (byte) 0);
    }

    private void checkOpen() {
        if (closed) {
            throw new IllegalStateException("The review history is closed");
        }
    }

    private Sealed seal(String value) {
        byte[] plain = value.getBytes(StandardCharsets.UTF_8);
        try {
            byte[] iv = new byte[12];
            RANDOM.nextBytes(iv);
            var cipher = Cipher.getInstance(CIPHER);
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, iv));
            return new Sealed(iv, cipher.doFinal(plain), value.length());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not protect the review history", e);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private String open(Sealed sealed) {
        byte[] plain = null;
        try {
            var cipher = Cipher.getInstance(CIPHER);
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, sealed.iv()));
            plain = cipher.doFinal(sealed.data());
            return new String(plain, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not read the review history", e);
        } finally {
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }
}
