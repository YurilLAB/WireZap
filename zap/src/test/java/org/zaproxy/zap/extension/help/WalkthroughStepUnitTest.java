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
package org.zaproxy.zap.extension.help;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.spy;

import java.text.MessageFormat;
import java.util.List;
import java.util.ListResourceBundle;
import java.util.Locale;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.I18N;

class WalkthroughStepUnitTest {
    private I18N previousMessages;

    @BeforeEach
    void setUp() {
        previousMessages = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @AfterEach
    void tearDown() {
        Constant.messages = previousMessages;
    }

    @Test
    void followsTheDesktopControlsInOrderWithAnInstructionAndDistinctResult() {
        var steps = WalkthroughStep.steps();
        assertEquals(
                List.of(
                        "Options...",
                        "Look and Feel:",
                        "Telemetry Enabled",
                        "Filter",
                        "Report",
                        "Export Redacted Alert Summary...",
                        "Review and Redact Report...",
                        "Open Report...",
                        "Protect Original...",
                        "Find Sensitive Text",
                        "Redact Selection",
                        "Redact All Matches",
                        "Undo Redaction",
                        "Redo Redaction",
                        "Save Shareable Copy...",
                        "Save PDF...",
                        "Copy PDF...",
                        "Email PDF...",
                        "Open Recovery..."),
                steps.stream().map(WalkthroughStep::control).toList());
        for (var step : steps) {
            for (String field :
                    List.of(step.location(), step.instruction(), step.preview(), step.result())) {
                assertFalse(field.isBlank(), step.control());
            }
            assertFalse(step.preview().equals(step.result()), step.control());
        }
    }

    @Test
    void demonstratesExactSelectionAndPreservesTheRedactedRecipientPreview() {
        var examples = WalkthroughStep.steps();
        var open = examples.get(7);
        var find = examples.get(9);
        var one = examples.get(10);
        var all = examples.get(11);
        var undo = examples.get(12);
        var redo = examples.get(13);
        var save = examples.get(14);
        // Names are not likely secrets, so the practice search leaves Rowan for the user to select.
        assertEquals(open.result(), find.preview());
        assertTrue(find.result().contains("Rowan is a name"), find.result());
        assertEquals(open.result(), one.preview());
        assertEquals("Rowan", one.selection());
        assertEquals(one.preview().replaceFirst("Rowan", "[REDACTED]"), one.result());
        assertEquals(one.result(), all.preview());
        assertEquals("Rowan", all.selection());
        assertEquals(all.preview().replace("Rowan", "[REDACTED]"), all.result());
        // Undo returns to the text before Redact All Matches, and Redo applies it again.
        assertEquals(all.result(), undo.preview());
        assertEquals(all.preview(), undo.result());
        assertEquals(undo.result(), redo.preview());
        assertEquals(all.result(), redo.result());
        assertEquals(
                List.of("Owner: [REDACTED]", "Reviewer: [REDACTED]", "Backup: [REDACTED]"),
                save.preview().lines().toList());
        assertEquals(all.result(), save.preview());
        assertEquals(
                List.of(one, all),
                examples.stream().filter(s -> !s.selection().isEmpty()).toList());
        for (var sharing : examples.subList(14, 18)) {
            assertFalse(sharing.result().contains("Rowan"), sharing.control());
        }
    }

    @Test
    void readsEveryStepFromTheTranslatedMessageFile() {
        var messages = Constant.messages;
        for (String id :
                List.of(
                        "options",
                        "appearance",
                        "privacy",
                        "history",
                        "report",
                        "summary",
                        "review",
                        "open",
                        "protect",
                        "find",
                        "redact",
                        "redactall",
                        "undo",
                        "redo",
                        "save",
                        "savepdf",
                        "copypdf",
                        "emailpdf",
                        "recover")) {
            for (String part : List.of("instruction", "preview", "result")) {
                assertTrue(
                        messages.containsKey("wirezap.walkthrough.step." + id + "." + part),
                        id + "." + part);
            }
        }
        assertTrue(messages.containsKey("wirezap.walkthrough.menubar"));
        assertEquals("Menu bar", WalkthroughStep.steps().get(4).location());
        assertEquals(
                "Owner: Rowan\nReviewer: Rowan\nBackup: Rowan",
                WalkthroughStep.steps().get(9).preview());
    }

    @Test
    void joinsMenuPathsWithTheTranslatedSeparatorAndOrder() {
        Constant.messages = spy(Constant.messages);
        doAnswer(
                        call ->
                                MessageFormat.format(
                                        "{1} \u2190 {0}",
                                        call.<Object>getArgument(1), call.<Object>getArgument(2)))
                .when(Constant.messages)
                .getString(eq("wirezap.walkthrough.path"), any(), any());
        var appearance = WalkthroughStep.steps().get(1);
        assertEquals("Display \u2190 Options... \u2190 Tools", appearance.location());
        assertEquals("b \u2190 a", WalkthroughStep.path("a", "b"));
    }

    @Test
    void followsTheInstalledAddOnLabelsAndFallsBackAfterRemoval() {
        Constant.messages.addMessageBundle(
                "callhome",
                new ListResourceBundle() {
                    @Override
                    protected Object[][] getContents() {
                        return new Object[][] {
                            {"callhome.optionspanel.name", "Privacy section"},
                            {"callhome.optionspanel.label.telenabled", "Usage statistics"}
                        };
                    }
                });
        var privacy = WalkthroughStep.steps().get(2);
        assertTrue(privacy.location().endsWith(" > Privacy section"));
        assertEquals("Usage statistics", privacy.control());
        Constant.messages.removeMessageBundle("callhome");
        var bundledExample = WalkthroughStep.steps().get(2);
        assertTrue(bundledExample.location().endsWith(" > Call Home"));
        assertEquals("Telemetry Enabled", bundledExample.control());
    }
}
