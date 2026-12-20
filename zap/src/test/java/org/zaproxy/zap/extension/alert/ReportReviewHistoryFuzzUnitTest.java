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
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Seeded model test of {@link ReportReviewHistory}: random sequences of redactions, Undo, Redo,
 * clearing and closing behave like a plain in-memory history, the held ciphertext never contains
 * the text, dropped ciphertext is overwritten, and nothing readable remains after closing. See
 * {@link ReportFuzz} for a longer campaign.
 */
class ReportReviewHistoryFuzzUnitTest {

    private static final long[] LIMITS = {0, 16, 200, 4_000, 1 << 20};

    /** The plain history the encrypted one must behave like. */
    private static final class Model {
        final long limit;
        final Deque<ReportReviewHistory.Step> undo = new ArrayDeque<>();
        final Deque<ReportReviewHistory.Step> redo = new ArrayDeque<>();
        final List<String> passages = new ArrayList<>();

        Model(long limit) {
            this.limit = limit;
        }

        void record(String before, int start, int end, String passage) {
            redo.clear();
            undo.push(new ReportReviewHistory.Step(before, start, end, passage));
            passages.add(passage);
            trim();
        }

        ReportReviewHistory.Step undo(String current) {
            var step = undo.pop();
            passages.remove(passages.size() - 1);
            redo.push(
                    new ReportReviewHistory.Step(
                            current, step.start(), step.end(), step.passage()));
            return step;
        }

        ReportReviewHistory.Step redo(String current) {
            var step = redo.pop();
            undo.push(
                    new ReportReviewHistory.Step(
                            current, step.start(), step.end(), step.passage()));
            passages.add(step.passage());
            trim();
            return step;
        }

        void clear() {
            undo.clear();
            redo.clear();
            passages.clear();
        }

        private void trim() {
            while (undo.size() > 1 && chars() > limit) {
                undo.removeLast();
            }
        }

        private long chars() {
            long total = 0;
            for (var step : undo) {
                total += step.text().length();
            }
            for (var step : redo) {
                total += step.text().length();
            }
            return total;
        }
    }

    @Test
    void randomSessionsBehaveLikeAPlainHistoryAndKeepOnlyCiphertext() throws Exception {
        long seed = ReportFuzz.seed(424_242);
        Random random = new Random(seed);
        int sessions = Math.max(1, ReportFuzz.iterations(300) / 10);
        for (int session = 0; session < sessions; session++) {
            long limit = LIMITS[random.nextInt(LIMITS.length)];
            var history = new ReportReviewHistory(limit);
            var model = new Model(limit);
            String current = text(random);
            var seen = Collections.newSetFromMap(new IdentityHashMap<byte[], Boolean>());
            for (int op = 0; op < 40; op++) {
                String context = "seed " + seed + " session " + session + " op " + op;
                int choice = random.nextInt(20);
                if (choice < 9) {
                    String passage = passage(random, current);
                    int start = random.nextInt(current.length() + 1);
                    int end = Math.min(current.length(), start + passage.length());
                    history.record(current, start, end, passage);
                    model.record(current, start, end, passage);
                    current = current.replace(passage, "[REDACTED]") + random.nextInt(10);
                } else if (choice < 14) {
                    assertEquals(!model.undo.isEmpty(), history.canUndo(), context);
                    if (history.canUndo()) {
                        var step = history.undo(current);
                        assertEquals(model.undo(current), step, context);
                        current = step.text();
                    }
                } else if (choice < 18) {
                    assertEquals(!model.redo.isEmpty(), history.canRedo(), context);
                    if (history.canRedo()) {
                        var step = history.redo(current);
                        assertEquals(model.redo(current), step, context);
                        current = step.text();
                    }
                } else if (choice == 18) {
                    history.clear();
                    model.clear();
                    current = text(random);
                } else {
                    assertArrayEquals(history.fingerprint(current), history.fingerprint(current));
                    assertFalse(
                            Arrays.equals(
                                    history.fingerprint(current),
                                    history.fingerprint(current + "x")),
                            context);
                }
                assertEquals(model.passages, history.passages(), context);
                assertEquals(!model.undo.isEmpty(), history.canUndo(), context);
                assertEquals(!model.redo.isEmpty(), history.canRedo(), context);
                checkCiphertext(history, model, seen, context);
            }
            List<byte[]> held = history.ciphertexts();
            history.close();
            assertClosed(history, held, seed + " session " + session);
        }
    }

    /**
     * No held ciphertext contains a text or passage it protects, and every ciphertext the history
     * held earlier but no longer holds has been overwritten with zeros.
     */
    private static void checkCiphertext(
            ReportReviewHistory history, Model model, Set<byte[]> seen, String context) {
        List<byte[]> held = history.ciphertexts();
        var live = Collections.newSetFromMap(new IdentityHashMap<byte[], Boolean>());
        live.addAll(held);
        for (byte[] data : seen) {
            if (!live.contains(data)) {
                for (byte value : data) {
                    assertEquals(0, value, context + " dropped ciphertext was not overwritten");
                }
            }
        }
        seen.addAll(held);
        var plain = new ArrayList<String>();
        for (var step : model.undo) {
            plain.add(step.text());
            plain.add(step.passage());
        }
        for (var step : model.redo) {
            plain.add(step.text());
            plain.add(step.passage());
        }
        for (String value : plain) {
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            // A short value can occur in random bytes by chance.
            if (bytes.length < 8) {
                continue;
            }
            for (byte[] data : held) {
                assertFalse(contains(data, bytes), context + " ciphertext holds plain text");
            }
        }
    }

    private static void assertClosed(ReportReviewHistory history, List<byte[]> held, String context)
            throws Exception {
        assertTrue(history.isClosed(), context);
        for (byte[] data : held) {
            for (byte value : data) {
                assertEquals(0, value, context);
            }
        }
        for (String name : new String[] {"key", "macKey"}) {
            var field = ReportReviewHistory.class.getDeclaredField(name);
            field.setAccessible(true);
            for (byte value : (byte[]) field.get(history)) {
                assertEquals(0, value, context + " " + name);
            }
        }
        assertFalse(history.canUndo(), context);
        assertFalse(history.canRedo(), context);
        assertEquals(List.of(), history.ciphertexts(), context);
        assertThrows(IllegalStateException.class, history::passages, context);
        assertThrows(IllegalStateException.class, () -> history.fingerprint("x"), context);
        assertThrows(IllegalStateException.class, () -> history.record("a", 0, 1, "a"), context);
        assertThrows(IllegalStateException.class, () -> history.undo("a"), context);
        assertThrows(IllegalStateException.class, () -> history.redo("a"), context);
    }

    /**
     * Review text decoded from UTF-8, so it never holds an unpaired surrogate. The history stores
     * UTF-8, which could not keep one.
     */
    private static String text(Random random) {
        String text =
                ReportTextFormsFuzzUnitTest.randomUnicode(random, 1 + random.nextInt(30))
                        .replaceAll("[\\x{D800}-\\x{DFFF}]", "?");
        return "Owner: " + text + " token-" + random.nextLong();
    }

    private static String passage(Random random, String text) {
        String passage =
                random.nextBoolean()
                        ? ReportTextFormsFuzzUnitTest.substring(random, text)
                        : "secret-" + Long.toHexString(random.nextLong()) + "-🔒";
        return passage.replaceAll("[\\x{D800}-\\x{DFFF}]", "?");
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
