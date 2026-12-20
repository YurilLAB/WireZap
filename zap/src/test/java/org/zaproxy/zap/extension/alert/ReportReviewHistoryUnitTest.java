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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Unit tests for {@link ReportReviewHistory}. */
class ReportReviewHistoryUnitTest {

    @Test
    void oneStepCanRedactSeveralPassagesThatUndoAndRedoTogether() {
        var history = new ReportReviewHistory(1 << 20);
        history.record("alpha and beta", 0, 5, ReportReviewHistory.join(List.of("alpha", "beta")));
        assertEquals(List.of("alpha", "beta"), history.passages());
        history.undo("[REDACTED] and [REDACTED]");
        assertEquals(List.of(), history.passages());
        history.redo("alpha and beta");
        assertEquals(List.of("alpha", "beta"), history.passages());
        history.close();
    }

    private static final String SECRET = "Private-🔒-王-token";
    private static final String ORIGINAL = "Owner: " + SECRET + "\nBackup: " + SECRET + "\n";
    private static final String FIRST = "Owner: [REDACTED]\nBackup: " + SECRET + "\n";
    private static final String BOTH = "Owner: [REDACTED]\nBackup: [REDACTED]\n";

    @Test
    void shouldUndoAndRedoRedactionsInOrder() {
        var history = new ReportReviewHistory(1 << 20);
        history.record(ORIGINAL, 7, 7 + SECRET.length(), SECRET);
        history.record(FIRST, 26, 26 + SECRET.length(), SECRET);
        assertTrue(history.canUndo());
        assertFalse(history.canRedo());

        var step = history.undo(BOTH);
        assertEquals(FIRST, step.text());
        assertEquals(26, step.start());
        assertEquals(26 + SECRET.length(), step.end());
        assertEquals(SECRET, step.passage());
        assertEquals(ORIGINAL, history.undo(FIRST).text());
        assertFalse(history.canUndo());
        assertEquals(List.of(), history.passages());

        assertEquals(FIRST, history.redo(ORIGINAL).text());
        assertEquals(List.of(SECRET), history.passages());
        assertEquals(BOTH, history.redo(FIRST).text());
        assertFalse(history.canRedo());
        assertEquals(List.of(SECRET, SECRET), history.passages());
    }

    @Test
    void shouldDropRedoStepsWhenANewRedactionIsRecorded() {
        var history = new ReportReviewHistory(1 << 20);
        history.record(ORIGINAL, 7, 7 + SECRET.length(), SECRET);
        history.undo(FIRST);
        assertTrue(history.canRedo());

        history.record(ORIGINAL, 0, 5, "Owner");

        assertFalse(history.canRedo());
        assertEquals(List.of("Owner"), history.passages());
    }

    @Test
    void shouldKeepOnlyCiphertext() {
        var history = new ReportReviewHistory(1 << 20);
        history.record(ORIGINAL, 7, 7 + SECRET.length(), SECRET);
        history.record(FIRST, 26, 26 + SECRET.length(), SECRET);
        history.undo(BOTH);

        byte[] secret = SECRET.getBytes(StandardCharsets.UTF_8);
        byte[] owner = "Owner: ".getBytes(StandardCharsets.UTF_8);
        List<byte[]> held = history.ciphertexts();
        // One undo step and one redo step, each a text and a passage, and one applied passage.
        assertEquals(5, held.size());
        for (byte[] data : held) {
            assertFalse(contains(data, secret));
            assertFalse(contains(data, owner));
        }
    }

    @Test
    void shouldCompareVersionsByKeyedFingerprint() {
        var history = new ReportReviewHistory(1 << 20);
        var other = new ReportReviewHistory(1 << 20);

        assertArrayEquals(history.fingerprint(ORIGINAL), history.fingerprint(ORIGINAL));
        assertFalse(
                java.util.Arrays.equals(history.fingerprint(ORIGINAL), history.fingerprint(FIRST)));
        assertFalse(
                java.util.Arrays.equals(
                        history.fingerprint(ORIGINAL), other.fingerprint(ORIGINAL)));
    }

    @Test
    void shouldKeepTheLatestStepAndEveryPassageWithinTheLimit() {
        var history = new ReportReviewHistory(ORIGINAL.length());
        history.record(ORIGINAL, 7, 7 + SECRET.length(), SECRET);
        history.record(FIRST, 0, 5, "Owner");

        // Only the latest step fits, but Find Sensitive Text still knows both passages.
        assertEquals(List.of(SECRET, "Owner"), history.passages());
        assertEquals(FIRST, history.undo("[REDACTED]: [REDACTED]").text());
        assertFalse(history.canUndo());
        assertEquals(List.of(SECRET), history.passages());
    }

    @Test
    void shouldOverwriteCiphertextAndRefuseUseAfterClosing() {
        var history = new ReportReviewHistory(1 << 20);
        history.record(ORIGINAL, 7, 7 + SECRET.length(), SECRET);
        List<byte[]> held = history.ciphertexts();

        history.close();

        assertTrue(history.isClosed());
        for (byte[] data : held) {
            for (byte value : data) {
                assertEquals(0, value);
            }
        }
        assertFalse(history.canUndo());
        assertThrows(IllegalStateException.class, () -> history.fingerprint(ORIGINAL));
        assertThrows(IllegalStateException.class, history::passages);
        assertThrows(IllegalStateException.class, () -> history.record(ORIGINAL, 0, 1, "O"));
    }

    @Test
    void shouldForgetEverythingWhenClearedForANewReport() {
        var history = new ReportReviewHistory(1 << 20);
        history.record(ORIGINAL, 7, 7 + SECRET.length(), SECRET);
        history.undo(FIRST);

        history.clear();

        assertFalse(history.canUndo());
        assertFalse(history.canRedo());
        assertEquals(List.of(), history.passages());
        assertEquals(List.of(), history.ciphertexts());
    }

    private static boolean contains(byte[] data, byte[] part) {
        outer:
        for (int i = 0; i + part.length <= data.length; i++) {
            for (int j = 0; j < part.length; j++) {
                if (data[i + j] != part[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}
