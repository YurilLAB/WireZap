/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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

import static org.assertj.swing.core.matcher.JButtonMatcher.withText;
import static org.assertj.swing.finder.JOptionPaneFinder.findOptionPane;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.util.Locale;
import javax.swing.JTextArea;
import org.assertj.swing.fixture.DialogFixture;
import org.assertj.swing.fixture.JTextComponentFixture;
import org.assertj.swing.timing.Condition;
import org.assertj.swing.timing.Pause;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.testutils.AbstractGuiTest;
import org.zaproxy.zap.utils.I18N;

class ReportReviewDialogGuiTest extends AbstractGuiTest {

    private static final String MARKER = "Private-🔒-王";
    private static final String SOURCE = "First " + MARKER + "\nSecond " + MARKER + "\n";
    private I18N previousMessages;
    private DialogFixture review;
    private JTextComponentFixture text;

    @BeforeEach
    void openReview() {
        previousMessages = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
        showReport(SOURCE);
    }

    private void showReport(String source) {
        review =
                new DialogFixture(
                        robot(),
                        executeInEdt(
                                () -> {
                                    var dialog = new ReportReviewDialog(null, source);
                                    dialog.setModal(false);
                                    dialog.setVisible(true);
                                    return dialog;
                                }));
        text = review.textBox("wirezap.reportreview.text");
    }

    @AfterEach
    void closeReview() {
        try {
            if (review != null) {
                executeInEdt(() -> review.target().dispose());
            }
        } finally {
            Constant.messages = previousMessages;
        }
    }

    private void awaitReviewedText(String expected) {
        Pause.pause(
                new Condition("review displays the completed redaction") {
                    @Override
                    public boolean test() {
                        return executeInEdt(() -> expected.equals(text.target().getText()));
                    }
                },
                5000);
    }

    @Test
    void cancelLeavesBothOccurrencesAndConfirmationRemovesOnlyTheSelectedOccurrence() {
        text.requireNotEditable();
        var redact = review.button(withText("Redact Selection"));
        redact.requireDisabled();
        int start = SOURCE.lastIndexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        redact.click();
        findOptionPane().using(robot()).noButton().click();
        text.requireText(SOURCE);

        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        redact.click();
        findOptionPane().using(robot()).yesButton().click();
        awaitReviewedText("First " + MARKER + "\nSecond [REDACTED]\n");
        review.button(withText("Protect Original...")).requireDisabled();
    }

    @Test
    void allMatchesRemovesBothInstancesFromVisibleTextAndExplicitCopy() throws Exception {
        int start = SOURCE.indexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        review.button(withText("Redact All Matches")).click();
        findOptionPane().using(robot()).yesButton().click();
        String expected = "First [REDACTED]\nSecond [REDACTED]\n";
        awaitReviewedText(expected);
        executeInEdt(
                () -> {
                    text.target().selectAll();
                    text.target().copy();
                });
        var clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
        assertEquals(expected, clipboard.getData(DataFlavor.stringFlavor));
    }

    @Test
    void longSingleLineReportUsesHorizontalScrollingAndRetainsAllText() {
        assertTrue(executeInEdt(() -> ((JTextArea) text.target()).getLineWrap()));
        executeInEdt(() -> review.target().dispose());
        String longLine = "x".repeat(32_768);
        showReport(longLine);
        assertFalse(executeInEdt(() -> ((JTextArea) text.target()).getLineWrap()));
        text.requireText(longLine);
    }

    @Test
    void selectingPrivateTextDoesNotCopyItToTheDesktopPrimarySelection() throws Exception {
        var selection = Toolkit.getDefaultToolkit().getSystemSelection();
        assumeTrue(selection != null, "The platform has no primary selection");
        selection.setContents(new StringSelection("test selection"), null);
        text.focus().requireFocused();
        int start = SOURCE.indexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        robot().waitForIdle();
        if (selection.isDataFlavorAvailable(DataFlavor.stringFlavor)) {
            String value = (String) selection.getData(DataFlavor.stringFlavor);
            assertFalse(value.contains(MARKER));
        }
    }
}
