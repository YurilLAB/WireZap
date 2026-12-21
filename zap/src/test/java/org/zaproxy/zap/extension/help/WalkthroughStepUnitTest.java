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

    @Test
    void theTourPutsItsCalloutBesideThePartWithoutCoveringIt() {
        var area = new java.awt.Rectangle(0, 0, 1000, 700);
        var size = new java.awt.Dimension(300, 150);
        int gap = 12;
        // Below the part when there is room.
        assertEquals(
                new java.awt.Point(100, 162),
                WireZapWalkthroughDialog.Tour.place(
                        new java.awt.Rectangle(100, 100, 200, 50), size, area, gap));
        // Above a part at the bottom.
        assertEquals(
                new java.awt.Point(100, 438),
                WireZapWalkthroughDialog.Tour.place(
                        new java.awt.Rectangle(100, 600, 200, 50), size, area, gap));
        // Kept inside the window when the part is at its right edge.
        assertEquals(
                new java.awt.Point(688, 162),
                WireZapWalkthroughDialog.Tour.place(
                        new java.awt.Rectangle(900, 100, 100, 50), size, area, gap));
        // Beside a part as tall as the window: right, else left.
        assertEquals(
                new java.awt.Point(212, 12),
                WireZapWalkthroughDialog.Tour.place(
                        new java.awt.Rectangle(0, 0, 200, 700), size, area, gap));
        assertEquals(
                new java.awt.Point(488, 12),
                WireZapWalkthroughDialog.Tour.place(
                        new java.awt.Rectangle(800, 0, 200, 700), size, area, gap));
        // Inside the lower corner of a part that fills the window.
        assertEquals(
                new java.awt.Point(688, 538),
                WireZapWalkthroughDialog.Tour.place(
                        new java.awt.Rectangle(0, 0, 1000, 700), size, area, gap));
        // Centred with nothing highlighted, and at the corner of a window too small for it.
        assertEquals(
                new java.awt.Point(350, 275),
                WireZapWalkthroughDialog.Tour.place(null, size, area, gap));
        assertEquals(
                new java.awt.Point(12, 12),
                WireZapWalkthroughDialog.Tour.place(
                        null, size, new java.awt.Rectangle(0, 0, 200, 100), gap));
    }

    @Test
    void everyTourStopHasItsTextAndThePracticeStartsAtTheReviewWindow() {
        for (String id :
                List.of(
                        "welcome",
                        "wirezap",
                        "mode",
                        "sites",
                        "quickstart",
                        "request",
                        "history",
                        "alerts",
                        "adaptive",
                        "report",
                        "options",
                        "status",
                        "finish")) {
            assertTrue(Constant.messages.containsKey("wirezap.tour." + id + ".title"), id);
            assertTrue(Constant.messages.containsKey("wirezap.tour." + id + ".text"), id);
        }
        var steps = WalkthroughStep.steps();
        int first = WireZapWalkthroughDialog.firstReviewStep(steps);
        assertEquals(
                Constant.messages.getString("wirezap.reportreview.title"),
                steps.get(first).location());
        assertFalse(
                Constant.messages
                        .getString("wirezap.reportreview.title")
                        .equals(steps.get(first - 1).location()));
    }

    @Test
    void theTourPointerJoinsTheCardToThePartFromWhicheverSideTheCardIsOn() {
        var part = new java.awt.Rectangle(400, 300, 200, 100);
        // Card below: pointer on its top edge, tip towards the part, under its middle.
        var below =
                WireZapWalkthroughDialog.Tour.Pointer.between(
                        part, new java.awt.Rectangle(380, 412, 300, 150));
        assertEquals(javax.swing.SwingUtilities.TOP, below.side());
        assertEquals(new java.awt.Point(500, 403), below.tip());
        assertEquals(120, below.at());
        // Card above, beside on the right and on the left.
        var above =
                WireZapWalkthroughDialog.Tour.Pointer.between(
                        part, new java.awt.Rectangle(380, 138, 300, 150));
        assertEquals(javax.swing.SwingUtilities.BOTTOM, above.side());
        assertTrue(above.tip().y > 288 && above.tip().y < 300, above.tip().toString());
        var right =
                WireZapWalkthroughDialog.Tour.Pointer.between(
                        part, new java.awt.Rectangle(612, 280, 300, 150));
        assertEquals(javax.swing.SwingUtilities.LEFT, right.side());
        assertTrue(right.tip().x < 612 && right.tip().x > 600, right.tip().toString());
        var left =
                WireZapWalkthroughDialog.Tour.Pointer.between(
                        part, new java.awt.Rectangle(88, 280, 300, 150));
        assertEquals(javax.swing.SwingUtilities.RIGHT, left.side());
        assertTrue(left.tip().x > 388 && left.tip().x < 400, left.tip().toString());
        // Kept clear of the card's rounded corners when the part's middle is beyond them.
        var far =
                WireZapWalkthroughDialog.Tour.Pointer.between(
                        new java.awt.Rectangle(0, 0, 40, 40),
                        new java.awt.Rectangle(300, 52, 300, 150));
        assertEquals(318, far.tip().x);
        // Nothing to point at, or the card inside the part.
        assertEquals(
                null,
                WireZapWalkthroughDialog.Tour.Pointer.between(
                        null, new java.awt.Rectangle(0, 0, 10, 10)));
        assertEquals(
                null,
                WireZapWalkthroughDialog.Tour.Pointer.between(
                        new java.awt.Rectangle(0, 0, 900, 700),
                        new java.awt.Rectangle(500, 400, 300, 150)));
    }

    @Test
    void wireZapHelpListsEachGuideThenTheProjectAndOpensWhatWasChosen() throws Exception {
        var opened = new java.util.ArrayList<String>();
        var menu = ExtensionHelp.wireZapHelpMenu(opened::add);
        assertEquals("WireZap Help", menu.getText());
        var guides = ExtensionHelp.WireZapGuide.values();
        assertEquals(guides.length + 3, menu.getMenuComponentCount());
        for (int i = 0; i < guides.length; i++) {
            var item = (javax.swing.JMenuItem) menu.getMenuComponent(i);
            assertEquals(Constant.messages.getString(guides[i].key()), item.getText());
            assertTrue(item.getToolTipText().contains(guides[i].url()), item.getToolTipText());
            item.doClick(0);
        }
        assertEquals(
                "Getting Started with WireZap",
                ((javax.swing.JMenuItem) menu.getMenuComponent(0)).getText());
        ((javax.swing.JMenuItem) menu.getMenuComponent(guides.length + 2)).doClick(0);
        assertEquals(guides.length + 1, opened.size());
        assertEquals(ExtensionHelp.WireZapGuide.SPIDER.url(), opened.get(1));
        assertEquals("https://github.com/YurilLAB/WireZap/issues/new", opened.get(guides.length));
        // Every guide, and every section a link names, is in the repository's docs.
        for (var guide : guides) {
            String[] page = guide.page().split("#", 2);
            var file = java.nio.file.Path.of("..", "docs", page[0]);
            assertTrue(java.nio.file.Files.isRegularFile(file), file.toString());
            if (page.length > 1) {
                boolean found = false;
                for (String line : java.nio.file.Files.readAllLines(file)) {
                    if (line.startsWith("#")) {
                        String anchor =
                                line.replaceFirst("^#+\\s*", "")
                                        .toLowerCase(Locale.ROOT)
                                        .replaceAll("[^a-z0-9 -]", "")
                                        .replace(' ', '-');
                        found |= anchor.equals(page[1]);
                    }
                }
                assertTrue(found, guide.page());
            }
        }
    }
}
