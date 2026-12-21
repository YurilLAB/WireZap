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

import static org.assertj.swing.core.matcher.JButtonMatcher.withText;
import static org.assertj.swing.finder.JFileChooserFinder.findFileChooser;
import static org.assertj.swing.finder.JOptionPaneFinder.findOptionPane;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.awt.Component;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;
import javax.accessibility.AccessibleContext;
import javax.accessibility.AccessibleRole;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.text.PDFTextStripper;
import org.assertj.swing.core.GenericTypeMatcher;
import org.assertj.swing.exception.WaitTimedOutError;
import org.assertj.swing.finder.WindowFinder;
import org.assertj.swing.fixture.DialogFixture;
import org.assertj.swing.fixture.JButtonFixture;
import org.assertj.swing.fixture.JTextComponentFixture;
import org.assertj.swing.timing.Condition;
import org.assertj.swing.timing.Pause;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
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
        showReport(source, path -> false);
    }

    private void showReport(String source, Predicate<Path> openDraft) {
        review =
                new DialogFixture(
                        robot(),
                        executeInEdt(
                                () -> {
                                    var dialog = new ReportReviewDialog(null, source, openDraft);
                                    dialog.setModal(false);
                                    dialog.setVisible(true);
                                    return dialog;
                                }));
        text = review.textBox("wirezap.reportreview.text");
        robot().waitForIdle();
    }

    private void showFindings(String findings, String counts) {
        review =
                new DialogFixture(
                        robot(),
                        executeInEdt(
                                () -> {
                                    var dialog =
                                            new ReportReviewDialog(
                                                    null, counts, findings, path -> false);
                                    dialog.setModal(false);
                                    dialog.setVisible(true);
                                    return dialog;
                                }));
        text = review.textBox("wirezap.reportreview.text");
        robot().waitForIdle();
    }

    @SuppressWarnings("unchecked")
    private JList<ReportReviewDialog.Listed> listed() {
        return (JList<ReportReviewDialog.Listed>)
                review.list("wirezap.reportreview.listed").target();
    }

    private void awaitListed(int count) {
        Pause.pause(
                new Condition("the review lists " + count + " likely sensitive items") {
                    @Override
                    public boolean test() {
                        return executeInEdt(
                                () ->
                                        listed().getModel().getSize() == count
                                                && review.target().isDisplayable());
                    }
                },
                10000);
    }

    @Test
    void likelySecretsAreListedAndRedactedTogetherInOneUndoableStep() {
        executeInEdt(() -> review.target().dispose());
        String source =
                "Report\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789\n"
                        + "Contact bob@example.org for access.\n";
        showReport(source);
        awaitListed(2);
        review.label("wirezap.reportreview.listedtitle").requireText("Likely sensitive text: 2");
        executeInEdt(() -> listed().setSelectedIndex(1));
        int email = source.indexOf("bob@example.org");
        assertEquals(email, executeInEdt(() -> text.target().getSelectionStart()));
        review.button(withText("Redact This Item")).requireEnabled();

        activate(review.button(withText("Redact All Listed")));
        answerYes();
        Pause.pause(
                new Condition("both items are redacted") {
                    @Override
                    public boolean test() {
                        String shown = executeInEdt(() -> text.target().getText());
                        return !shown.contains("bob@example.org")
                                && !shown.contains("abcdefghijklmnopqrstuvwxyz0123456789");
                    }
                },
                10000);
        // The list is empty while the redacted text is checked again: wait for the check's result.
        Pause.pause(
                new Condition("the check finds nothing more") {
                    @Override
                    public boolean test() {
                        return executeInEdt(
                                () ->
                                        listed().getModel().getSize() == 0
                                                && "No likely sensitive text found"
                                                        .equals(
                                                                review.label(
                                                                                "wirezap.reportreview.listedtitle")
                                                                        .target()
                                                                        .getText()));
                    }
                },
                10000);

        activate(review.button(withText("Undo Redaction")));
        awaitReviewedText(source);
        awaitListed(2);
    }

    @Test
    void aFindingsReviewStartsFromTheFindingsAndCanStartAgainFromTheCounts() {
        executeInEdt(() -> review.target().dispose());
        String findings = "# Security findings\n\nNothing that needs fixing was found.\n";
        String counts = "WireZap alert summary\n\nHigh: 0\n";
        showFindings(findings, counts);
        text.requireText(findings);
        review.radioButton("wirezap.reportreview.startfindings").requireSelected();

        review.radioButton("wirezap.reportreview.startcounts").click();
        awaitReviewedText(counts);
        review.radioButton("wirezap.reportreview.startfindings").click();
        awaitReviewedText(findings);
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
        activate(redact);
        var cancelled = findOptionPane().using(robot());
        cancelled.noButton().click();
        awaitClosed(cancelled.target());
        text.requireText(SOURCE);

        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        activate(redact);
        findOptionPane().using(robot()).yesButton().click();
        awaitReviewedText("First " + MARKER + "\nSecond [REDACTED]\n");
        review.button(withText("Protect Original...")).requireDisabled();
    }

    /**
     * Answers Yes to the confirmation that is open, as its button does, without sampling the
     * button's screen coordinates (the review is a dialog shown for this test alone).
     */
    private void answerYes() {
        var pane = findOptionPane().using(robot()).target();
        executeInEdt(() -> pane.setValue(JOptionPane.YES_OPTION));
        awaitClosed(pane);
    }

    /**
     * Waits until an answered confirmation has closed: one opened before it has would be a second
     * showing option pane, and finding "the" option pane would fail.
     */
    private static void awaitClosed(JOptionPane pane) {
        Pause.pause(
                new Condition("the confirmation closes") {
                    @Override
                    public boolean test() {
                        return executeInEdt(() -> !pane.isShowing());
                    }
                },
                5000);
    }

    private void activate(JButtonFixture button) {
        button.requireEnabled().requireVisible();
        // Activate the displayed Swing control without sampling its changing screen coordinates.
        // Queue the action so the test can operate the modal it opens.
        SwingUtilities.invokeLater(() -> button.target().doClick(0));
    }

    private void confirmRedactAllMatches() {
        activate(review.button(withText("Redact All Matches")));
        findOptionPane().using(robot()).yesButton().click();
    }

    @Test
    void allMatchesRemovesBothInstancesFromVisibleTextAndExplicitCopy() throws Exception {
        int start = SOURCE.indexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        confirmRedactAllMatches();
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
    void pdfActionsRequireAnOpenReport() {
        executeInEdt(() -> review.target().dispose());
        showReport(null);
        for (String action : List.of("Save PDF...", "Copy PDF...", "Email PDF...")) {
            review.button(withText(action)).requireDisabled();
        }
        review.button(withText("Open Report...")).requireEnabled();
    }

    @Test
    void saveAndCopyDeliverTheSameReviewedPdfFile(@TempDir Path directory) throws Exception {
        int start = SOURCE.indexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        confirmRedactAllMatches();
        awaitReviewedText("First [REDACTED]\nSecond [REDACTED]\n");
        var clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
        clipboard.setContents(new StringSelection("existing clipboard"), null);

        Path saved = Files.createDirectory(directory.resolve("save"));
        exportTo("Save PDF...", saved);
        var pdf = saved.resolve("wirezap-reviewed-report.pdf");
        awaitFile(pdf);
        awaitStatus("Saved wirezap-reviewed-report.pdf.");
        assertEquals("existing clipboard", clipboard.getData(DataFlavor.stringFlavor));

        Path copied = Files.createDirectory(directory.resolve("copy with spaces"));
        exportTo("Copy PDF...", copied);
        var copy = copied.resolve("wirezap-reviewed-report.pdf");
        Pause.pause(
                new Condition("the clipboard contains a file the recipient can paste") {
                    @Override
                    public boolean test() {
                        return clipboard.isDataFlavorAvailable(DataFlavor.javaFileListFlavor);
                    }
                },
                10000);
        assertEquals(List.of(copy.toFile()), clipboard.getData(DataFlavor.javaFileListFlavor));
        assertArrayEquals(Files.readAllBytes(pdf), Files.readAllBytes(copy));
    }

    @Test
    void imageOnlyFeedbackFollowsTheSavedCopiedAndAttachedPdf(@TempDir Path directory)
            throws Exception {
        executeInEdt(() -> review.target().dispose());
        showReport("Cafe\u0301");
        exportTo("Save PDF...", directory);
        String prefix = "Image-only PDF. ";
        String suffix = " Use the text export for selectable text.";
        awaitStatus(prefix + "Saved wirezap-reviewed-report.pdf." + suffix);
        Path pdf = directory.resolve("wirezap-reviewed-report.pdf");
        try (var document = Loader.loadPDF(Files.readAllBytes(pdf))) {
            assertTrue(new PDFTextStripper().getText(document).isBlank());
            assertTrue(document.getPage(0).getResources().getXObjectNames().iterator().hasNext());
        }
        exportTo("Copy PDF...", directory);
        awaitStatus(
                prefix
                        + "PDF file copied. Paste it into an application that accepts files."
                        + suffix);
        exportTo("Email PDF...", directory);
        awaitStatus(
                prefix + "Draft saved. Open wirezap-report-draft.eml in your mail app." + suffix);
        assertTrue(
                Files.readString(directory.resolve("wirezap-report-draft.eml"))
                        .contains(Base64.getMimeEncoder().encodeToString(Files.readAllBytes(pdf))));
    }

    @Test
    void distinguishesPendingExportsFromPreviousRecoveryFiles(@TempDir Path directory)
            throws Exception {
        executeInEdt(() -> review.target().dispose());
        showReport("Public summary");
        Path pending = Files.writeString(directory.resolve(".wirezap-review.pending"), "in use");
        exportTo("Save PDF...", directory);
        awaitStatus(
                "Another export may be in progress or may have been interrupted."
                        + " Try again later or choose a different folder.");
        assertEquals("in use", Files.readString(pending));
        assertFalse(Files.exists(directory.resolve(ReportReviewFiles.PDF_NAME)));

        Files.delete(pending);
        Path privateFile =
                Files.writeString(directory.resolve(ReportReviewFiles.RECOVERY_NAME), "private");
        exportTo("Save PDF...", directory);
        awaitStatus("Choose separate folders for recovery and sharing.");
        assertEquals("private", Files.readString(privateFile));
        assertFalse(Files.exists(directory.resolve(ReportReviewFiles.PDF_NAME)));
    }

    private void awaitStatus(String expected) {
        var status = review.textBox("wirezap.reportreview.status").target();
        try {
            Pause.pause(
                    new Condition("the review displays the expected export status") {
                        @Override
                        public boolean test() {
                            return executeInEdt(() -> expected.equals(status.getText()));
                        }
                    },
                    10000);
        } catch (WaitTimedOutError e) {
            // Report the status the review settled on instead of only the timeout.
            assertEquals(expected, executeInEdt(() -> status.getText()), e.getMessage());
        }
    }

    private void exportTo(String action, Path directory) {
        var export = review.button(withText(action));
        Pause.pause(
                new Condition("the review accepts the next export") {
                    @Override
                    public boolean test() {
                        return executeInEdt(() -> export.target().isEnabled());
                    }
                },
                10000);
        activate(export);
        var chooser = findFileChooser().using(robot()).target();
        executeInEdt(
                () -> {
                    chooser.setSelectedFile(directory.toFile());
                    chooser.approveSelection();
                });
    }

    private static void awaitFile(Path file) {
        Pause.pause(
                new Condition("the published PDF is readable") {
                    @Override
                    public boolean test() {
                        return Files.isRegularFile(file);
                    }
                },
                10000);
    }

    @Test
    void emailPresentsTheReviewedAttachmentAndKeepsTheDraftWhenNoAppOpens(@TempDir Path directory)
            throws Exception {
        executeInEdt(() -> review.target().dispose());
        var opened = new AtomicReference<Path>();
        showReport(
                SOURCE,
                draft -> {
                    opened.set(draft);
                    return false;
                });
        int start = SOURCE.indexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        confirmRedactAllMatches();
        awaitReviewedText("First [REDACTED]\nSecond [REDACTED]\n");

        exportTo("Save PDF...", directory);
        Path pdf = directory.resolve("wirezap-reviewed-report.pdf");
        awaitFile(pdf);
        exportTo("Email PDF...", directory);
        var status = review.textBox("wirezap.reportreview.status").target();
        Pause.pause(
                new Condition("the operator sees the saved draft after the mail handoff fails") {
                    @Override
                    public boolean test() {
                        return executeInEdt(() -> status.getText().contains("Draft saved."));
                    }
                },
                10000);
        var draft = directory.resolve("wirezap-report-draft.eml");
        assertEquals(draft, opened.get());
        String message = Files.readString(draft);
        assertTrue(message.contains("X-Unsent: 1\r\n"));
        assertTrue(message.contains("Content-Type: application/pdf\r\n"));
        assertTrue(
                message.contains(Base64.getMimeEncoder().encodeToString(Files.readAllBytes(pdf))));
        assertFalse(message.contains(MARKER));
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

    @Test
    void escapeClosesACleanReviewAndAsksBeforeDiscardingRedactions() {
        review.pressAndReleaseKeys(KeyEvent.VK_ESCAPE);
        robot().waitForIdle();
        assertFalse(executeInEdt(() -> review.target().isDisplayable()));

        showReport(SOURCE);
        int start = SOURCE.indexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        confirmRedactAllMatches();
        String redacted = "First [REDACTED]\nSecond [REDACTED]\n";
        awaitReviewedText(redacted);
        // Xvfb has no window manager to return focus after the confirmation closes.
        pressEscapeBinding();
        var kept =
                findOptionPane()
                        .using(robot())
                        .requireMessage("Discard the unsaved redactions in this review?");
        kept.noButton().click();
        awaitClosed(kept.target());
        assertTrue(executeInEdt(() -> review.target().isDisplayable()));
        text.requireText(redacted);

        pressEscapeBinding();
        findOptionPane().using(robot()).yesButton().click();
        robot().waitForIdle();
        assertFalse(executeInEdt(() -> review.target().isDisplayable()));
    }

    private void pressEscapeBinding() {
        var escape = KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0);
        var dialog = review.target();
        // Queue the action so the test can operate the confirmation it opens.
        SwingUtilities.invokeLater(
                () ->
                        ((JDialog) dialog)
                                .getRootPane()
                                .getActionForKeyStroke(escape)
                                .actionPerformed(
                                        new ActionEvent(dialog, ActionEvent.ACTION_PERFORMED, "")));
    }

    @Test
    void escapeClosesTheRecoveredOriginalAndReturnsToTheReviewedCopy(@TempDir Path directory)
            throws Exception {
        String original = "Owner: " + MARKER + "\n";
        ReportReviewFiles.writeRecovery(directory, original, "recovery-passphrase".toCharArray());
        activate(review.button(withText("Open Recovery...")));
        var chooser = findFileChooser().using(robot()).target();
        executeInEdt(
                () -> {
                    chooser.setSelectedFile(
                            directory.resolve(ReportReviewFiles.RECOVERY_NAME).toFile());
                    chooser.approveSelection();
                });
        var prompt = findOptionPane().using(robot());
        var secret = (JPasswordField) prompt.textBox().target();
        executeInEdt(() -> secret.setText("recovery-passphrase"));
        prompt.okButton().click();

        var recovered =
                WindowFinder.findDialog(
                                new GenericTypeMatcher<JDialog>(JDialog.class) {
                                    @Override
                                    protected boolean isMatching(JDialog dialog) {
                                        return "Recovered Original".equals(dialog.getTitle())
                                                && dialog.isShowing();
                                    }
                                })
                        .withTimeout(30000)
                        .using(robot());
        recovered.textBox("wirezap.reportreview.recovered").requireText(original);
        recovered.pressAndReleaseKeys(KeyEvent.VK_ESCAPE);
        robot().waitForIdle();
        assertFalse(executeInEdt(() -> recovered.target().isDisplayable()));
        assertTrue(executeInEdt(() -> review.target().isDisplayable()));
        text.requireText(SOURCE);
    }

    @Test
    void passwordPromptStartsInTheFieldAndAsksAgainAfterAMismatch(@TempDir Path directory)
            throws Exception {
        activate(review.button(withText("Protect Original...")));
        var chooser = findFileChooser().using(robot()).target();
        executeInEdt(
                () -> {
                    chooser.setSelectedFile(directory.toFile());
                    chooser.approveSelection();
                });
        var prompt = findOptionPane().using(robot());
        assertEquals("Protect Original", titleOf(prompt.target()));
        awaitFocus(prompt.textBox("wirezap.reportreview.password"), "the password field");
        prompt.textBox("wirezap.reportreview.password").requireFocused();
        robot().enterText("recovery-passphrase");
        prompt.textBox("wirezap.reportreview.confirm").focus();
        robot().enterText("recovery-passphrasf");
        robot().pressAndReleaseKeys(KeyEvent.VK_ENTER);

        prompt = findOptionPane().using(robot());
        prompt.label("wirezap.reportreview.passwordfailed")
                .requireText("Enter matching passwords of the required length.");
        awaitFocus(prompt.textBox("wirezap.reportreview.password"), "the password field");
        prompt.textBox("wirezap.reportreview.password").requireFocused().requireText("");
        prompt.textBox("wirezap.reportreview.confirm").requireText("");
        robot().enterText("recovery-passphrase");
        prompt.textBox("wirezap.reportreview.confirm").focus();
        robot().enterText("recovery-passphrase");
        robot().pressAndReleaseKeys(KeyEvent.VK_ENTER);

        awaitStatus(
                "Encrypted original saved. Keep the recovery file and password separate from"
                        + " the shareable copy.");
        assertEquals(
                SOURCE,
                ReportReviewFiles.readRecovery(
                        directory.resolve(ReportReviewFiles.RECOVERY_NAME),
                        "recovery-passphrase".toCharArray()));
        review.button(withText("Protect Original...")).requireDisabled();
        // Protect Original is no longer available, so the review text takes focus and the outcome.
        awaitFocusAndAnnouncement(
                text.target(),
                "Encrypted original saved. Keep the recovery file and password separate from"
                        + " the shareable copy.");
    }

    private static String titleOf(Component component) {
        return executeInEdt(
                () -> ((JDialog) SwingUtilities.getWindowAncestor(component)).getTitle());
    }

    // A new dialog gets focus from the window system a moment after it shows, so wait for it
    // before typing; the caller still requires the focus to be there.
    private static void awaitFocus(JTextComponentFixture field, String description) {
        Pause.pause(
                new Condition(description + " has keyboard focus") {
                    @Override
                    public boolean test() {
                        return executeInEdt(() -> field.target().isFocusOwner());
                    }
                },
                10000);
    }

    private void awaitFocusAndAnnouncement(JComponent target, String message) {
        var dialog = review.target();
        // Xvfb has no window manager to reactivate the review after a modal closes, so check the
        // control that receives focus whenever the review window is active.
        Pause.pause(
                new Condition("the control that keeps focus describes the outcome") {
                    @Override
                    public boolean test() {
                        return executeInEdt(
                                () ->
                                        dialog.getMostRecentFocusOwner() == target
                                                && message.equals(
                                                        target.getAccessibleContext()
                                                                .getAccessibleDescription()));
                    }
                },
                10000);
    }

    @Test
    void exportReturnsFocusToItsButtonAndAnnouncesTheOutcomeUntilFocusMoves(@TempDir Path directory)
            throws Exception {
        executeInEdt(() -> review.target().dispose());
        // Plain text keeps the export independent of the platform's fonts.
        showReport("Public summary");
        var savePdf = review.button(withText("Save PDF..."));
        String tooltip =
                "Complex scripts may be saved as page images. Save a text copy when selectable"
                        + " text is required.";
        var spoken = new CopyOnWriteArrayList<Object>();
        executeInEdt(
                () ->
                        savePdf.target()
                                .getAccessibleContext()
                                .addPropertyChangeListener(
                                        event -> {
                                            if (AccessibleContext.ACCESSIBLE_DESCRIPTION_PROPERTY
                                                    .equals(event.getPropertyName())) {
                                                spoken.add(event.getNewValue());
                                            }
                                        }));
        savePdf.focus();
        exportTo("Save PDF...", directory);
        awaitStatus("Saved wirezap-reviewed-report.pdf.");
        awaitFocusAndAnnouncement(savePdf.target(), "Saved wirezap-reviewed-report.pdf.");
        assertTrue(spoken.contains("Saved wirezap-reviewed-report.pdf."), spoken.toString());

        executeInEdt(
                () -> {
                    var button = savePdf.target();
                    for (var listener : button.getFocusListeners()) {
                        // A temporary loss, such as switching windows, keeps the outcome.
                        listener.focusLost(new FocusEvent(button, FocusEvent.FOCUS_LOST, true));
                    }
                    assertEquals(
                            "Saved wirezap-reviewed-report.pdf.",
                            button.getAccessibleContext().getAccessibleDescription());
                });
        // The control's own description returns after the focus change is delivered, so a screen
        // reader does not read the tooltip on the control it leaves.
        assertEquals(
                "Saved wirezap-reviewed-report.pdf.",
                moveFocusAway(savePdf.target(), text.target()));
        Pause.pause(
                new Condition("the Save PDF button to describe itself again") {
                    @Override
                    public boolean test() {
                        return tooltip.equals(
                                executeInEdt(
                                        () ->
                                                savePdf.target()
                                                        .getAccessibleContext()
                                                        .getAccessibleDescription()));
                    }
                },
                10000);
        assertNull(
                executeInEdt(
                        () -> text.target().getAccessibleContext().getAccessibleDescription()));
        assertEquals(
                "Status",
                executeInEdt(
                        () ->
                                review.textBox("wirezap.reportreview.status")
                                        .target()
                                        .getAccessibleContext()
                                        .getAccessibleName()));
    }

    @Test
    void discardConfirmationBeforeOpeningAnotherReportIsTitledWithoutAnEllipsis(
            @TempDir Path directory) throws Exception {
        int start = SOURCE.indexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        confirmRedactAllMatches();
        awaitReviewedText("First [REDACTED]\nSecond [REDACTED]\n");
        Path other = Files.writeString(directory.resolve("other.txt"), "Other report");
        activate(review.button(withText("Open Report...")));
        var chooser = findFileChooser().using(robot()).target();
        executeInEdt(
                () -> {
                    chooser.setSelectedFile(other.toFile());
                    chooser.approveSelection();
                });
        var confirmation = findOptionPane().using(robot());
        assertEquals("Open Report", titleOf(confirmation.target()));
        confirmation.noButton().click();
        awaitReviewedText("First [REDACTED]\nSecond [REDACTED]\n");
    }

    @Test
    void longStatusWrapsInsteadOfHidingItsAdviceInANarrowWindow(@TempDir Path directory)
            throws Exception {
        executeInEdt(() -> review.target().dispose());
        // Plain text keeps the export independent of the platform's fonts.
        showReport("Public summary");
        executeInEdt(
                () -> {
                    review.target().setSize(420, 460);
                    review.target().validate();
                });
        robot().waitForIdle();
        Files.writeString(directory.resolve(".wirezap-review.pending"), "in use");
        exportTo("Save PDF...", directory);
        String pending =
                "Another export may be in progress or may have been interrupted."
                        + " Try again later or choose a different folder.";
        awaitStatus(pending);
        var status = (JTextArea) review.textBox("wirezap.reportreview.status").target();
        Pause.pause(
                new Condition("the whole status is visible on several lines") {
                    @Override
                    public boolean test() {
                        return executeInEdt(
                                () -> {
                                    var first = status.modelToView2D(0);
                                    var last =
                                            status.modelToView2D(status.getDocument().getLength());
                                    return last.getMinY() > first.getMinY()
                                            && last.getMaxY() <= status.getHeight() + 1
                                            && status.getWidth() <= status.getParent().getWidth();
                                });
                    }
                },
                5000);
    }

    private String selectedText() {
        return executeInEdt(
                () -> {
                    var area = text.target();
                    return area.getText()
                            .substring(area.getSelectionStart(), area.getSelectionEnd());
                });
    }

    /** True if the user can see exactly this range highlighted in the review text. */
    private boolean showsSelection(int start, int end) {
        return executeInEdt(
                () -> {
                    var area = text.target();
                    if (!area.getCaret().isSelectionVisible()) {
                        return false;
                    }
                    for (var highlight : area.getHighlighter().getHighlights()) {
                        if (highlight.getStartOffset() == start
                                && highlight.getEndOffset() == end) {
                            return true;
                        }
                    }
                    return false;
                });
    }

    @Test
    void selectionStaysVisibleWhileTheUserMovesToRedactAndConfirms() {
        int start = SOURCE.lastIndexOf(MARKER);
        int end = start + MARKER.length();
        text.focus().requireFocused();
        executeInEdt(() -> text.target().select(start, end));
        assertTrue(showsSelection(start, end));
        // Tab, or a click on the button, moves focus there before the confirmation opens.
        var redact = review.button(withText("Redact Selection"));
        redact.focus();
        Pause.pause(
                new Condition("Redact Selection has keyboard focus") {
                    @Override
                    public boolean test() {
                        return executeInEdt(() -> redact.target().isFocusOwner());
                    }
                },
                10000);
        assertTrue(showsSelection(start, end), "The passage to redact is still highlighted");
        activate(redact);
        var confirmation = findOptionPane().using(robot());
        assertTrue(showsSelection(start, end), "The highlight stays while the user confirms");
        confirmation.noButton().click();
        text.requireText(SOURCE);
    }

    @Test
    void redactAllMatchesCountsOtherFormsAndLetsTheUserIncludeThem() {
        executeInEdt(() -> review.target().dispose());
        String source = "Owner: Rowan\nReviewer: ROWAN\nBackup: Rowan\n";
        showReport(source);
        executeInEdt(() -> text.target().select(7, 12));
        var redactAll = review.button(withText("Redact All Matches"));
        activate(redactAll);
        var choice = findOptionPane().using(robot());
        choice.requireMessage(
                "The selection also appears in other forms.\nExact matches: 2\nOther forms: 1\n"
                        + "Other forms differ in letter case, accents or character width, use JSON,"
                        + " URL, HTML or Base64 encoding, or continue on the next line. Replace"
                        + " only the exact matches, or include the other forms?");
        choice.button(withText("Exact Matches Only")).click();
        awaitReviewedText("Owner: [REDACTED]\nReviewer: ROWAN\nBackup: [REDACTED]\n");
        awaitStatus(
                "Redaction applied. Matching text still visible: 1. Choose Find Sensitive Text to"
                        + " review it.");

        // Find Sensitive Text stops at the form that is still visible.
        activate(review.button(withText("Find Sensitive Text")));
        awaitStatus(
                "Possible secret 1 of 1, line 2: Text that matches an earlier redaction. Redact"
                        + " it, or choose Find Sensitive Text for the next one.");
        assertEquals("ROWAN", selectedText());

        // Undo restores the earlier text and selection, so the user can choose again.
        activate(review.button(withText("Undo Redaction")));
        awaitReviewedText(source);
        assertEquals("Rowan", selectedText());
        assertEquals(7, (int) executeInEdt(() -> text.target().getSelectionStart()));
        activate(redactAll);
        findOptionPane().using(robot()).button(withText("Include Other Forms")).click();
        awaitReviewedText("Owner: [REDACTED]\nReviewer: [REDACTED]\nBackup: [REDACTED]\n");
        awaitStatus("Redaction applied. Review the visible text before saving.");
    }

    @Test
    void confirmationsCountTheMatchesThatStayOrGo() {
        int start = SOURCE.indexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        activate(review.button(withText("Redact Selection")));
        var selection =
                findOptionPane()
                        .using(robot())
                        .requireMessage(
                                "Replace the selected passage with [REDACTED]?\n"
                                        + "Matching text that stays visible: 1");
        selection.noButton().click();
        awaitClosed(selection.target());
        activate(review.button(withText("Redact All Matches")));
        findOptionPane()
                .using(robot())
                .requireMessage(
                        "Replace every exact, case-sensitive match of the selection with"
                                + " [REDACTED]?\nExact matches: 2\nNo other letter case or"
                                + " encoded form was found. The shareable copy will contain only"
                                + " the edited text.")
                .noButton()
                .click();
        text.requireText(SOURCE);
    }

    @Test
    void undoRestoresTheOriginalSoNothingIsLeftToDiscard() {
        var undo = review.button(withText("Undo Redaction"));
        undo.requireDisabled();
        int start = SOURCE.lastIndexOf(MARKER);
        int end = start + MARKER.length();
        executeInEdt(() -> text.target().select(start, end));
        activate(review.button(withText("Redact Selection")));
        findOptionPane().using(robot()).yesButton().click();
        awaitReviewedText("First " + MARKER + "\nSecond [REDACTED]\n");
        awaitStatus(
                "Redaction applied. Matching text still visible: 1. Choose Find Sensitive Text to"
                        + " review it.");
        review.button(withText("Protect Original...")).requireDisabled();
        undo.requireEnabled();

        // Xvfb has no window manager to return focus after the confirmation closes.
        var shortcut =
                KeyStroke.getKeyStroke(
                        KeyEvent.VK_Z, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx());
        executeInEdt(
                () ->
                        ((JDialog) review.target())
                                .getRootPane()
                                .getActionForKeyStroke(shortcut)
                                .actionPerformed(
                                        new ActionEvent(
                                                review.target(),
                                                ActionEvent.ACTION_PERFORMED,
                                                "")));
        awaitReviewedText(SOURCE);
        assertEquals(MARKER, selectedText());
        assertTrue(showsSelection(start, end));
        undo.requireDisabled();
        // The text is the original again, so it can still be protected.
        review.button(withText("Protect Original...")).requireEnabled();
        awaitFocusAndAnnouncement(
                text.target(), "Redaction undone. The restored text is selected.");

        // Nothing is left to discard, so the review closes without asking.
        pressEscapeBinding();
        Pause.pause(
                new Condition("the review closes") {
                    @Override
                    public boolean test() {
                        return executeInEdt(() -> !review.target().isDisplayable());
                    }
                },
                5000);
    }

    @Test
    void redoAppliesTheUndoneRedactionAgainFromEitherShortcut() {
        var undo = review.button(withText("Undo Redaction"));
        var redo = review.button(withText("Redo Redaction"));
        redo.requireDisabled();
        int start = SOURCE.lastIndexOf(MARKER);
        int end = start + MARKER.length();
        String redacted = "First " + MARKER + "\nSecond [REDACTED]\n";
        executeInEdt(() -> text.target().select(start, end));
        activate(review.button(withText("Redact Selection")));
        findOptionPane().using(robot()).yesButton().click();
        awaitReviewedText(redacted);
        int shortcut = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        for (var redoKeys :
                new KeyStroke[] {
                    KeyStroke.getKeyStroke(KeyEvent.VK_Y, shortcut),
                    KeyStroke.getKeyStroke(KeyEvent.VK_Z, shortcut | InputEvent.SHIFT_DOWN_MASK)
                }) {
            pressBinding(KeyStroke.getKeyStroke(KeyEvent.VK_Z, shortcut));
            awaitReviewedText(SOURCE);
            redo.requireEnabled();
            undo.requireDisabled();

            pressBinding(redoKeys);
            awaitReviewedText(redacted);
            awaitStatus("Redaction applied again. Review the visible text before saving.");
            redo.requireDisabled();
            undo.requireEnabled();
            review.button(withText("Protect Original...")).requireDisabled();
            // Redo is no longer available, so the report text carries the outcome.
            awaitFocusAndAnnouncement(
                    text.target(),
                    "Redaction applied again. Review the visible text before saving.");
        }
        // A new redaction starts a new branch, so nothing is left to redo.
        pressBinding(KeyStroke.getKeyStroke(KeyEvent.VK_Z, shortcut));
        awaitReviewedText(SOURCE);
        redo.requireEnabled();
        int first = SOURCE.indexOf(MARKER);
        executeInEdt(() -> text.target().select(first, first + MARKER.length()));
        activate(review.button(withText("Redact Selection")));
        findOptionPane().using(robot()).yesButton().click();
        awaitReviewedText("First [REDACTED]\nSecond " + MARKER + "\n");
        redo.requireDisabled();
    }

    @Test
    void outcomeForAControlThatJustGainedFocusWaitsUntilItsFocusHasBeenRead() {
        int start = SOURCE.lastIndexOf(MARKER);
        executeInEdt(() -> text.target().select(start, start + MARKER.length()));
        activate(review.button(withText("Redact Selection")));
        findOptionPane().using(robot()).yesButton().click();
        awaitReviewedText("First " + MARKER + "\nSecond [REDACTED]\n");
        awaitFocusAndAnnouncement(
                text.target(),
                "Redaction applied. Matching text still visible: 1. Choose Find Sensitive Text to"
                        + " review it.");
        var area = text.target();
        moveFocusAway(area, review.button(withText("Find Sensitive Text")).target());
        Pause.pause(
                new Condition("the outcome leaves the report text with focus") {
                    @Override
                    public boolean test() {
                        return executeInEdt(
                                        () ->
                                                area.getAccessibleContext()
                                                        .getAccessibleDescription())
                                == null;
                    }
                },
                10000);
        var spoken = new CopyOnWriteArrayList<Object>();
        int shortcut = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        String described =
                executeInEdt(
                        () -> {
                            area.getAccessibleContext()
                                    .addPropertyChangeListener(
                                            event -> {
                                                if (AccessibleContext
                                                        .ACCESSIBLE_DESCRIPTION_PROPERTY
                                                        .equals(event.getPropertyName())) {
                                                    spoken.add(event.getNewValue());
                                                }
                                            });
                            // Focus arrives on the report text just before the outcome, as when
                            // a confirmation closes while its task runs.
                            for (var listener : area.getFocusListeners()) {
                                listener.focusGained(new FocusEvent(area, FocusEvent.FOCUS_GAINED));
                            }
                            runBinding(KeyStroke.getKeyStroke(KeyEvent.VK_Z, shortcut));
                            return area.getAccessibleContext().getAccessibleDescription();
                        });
        assertNull(described);
        awaitStatus("Redaction undone. The restored text is selected.");
        awaitFocusAndAnnouncement(area, "Redaction undone. The restored text is selected.");

        // Once the focus has been read, an outcome is described at once. Where focus really moved
        // to the report text, as on Windows, give it the half second a screen reader needs.
        Pause.pause(600);
        assertEquals(
                "Redaction applied again. Review the visible text before saving.",
                executeInEdt(
                        () -> {
                            runBinding(KeyStroke.getKeyStroke(KeyEvent.VK_Y, shortcut));
                            return area.getAccessibleContext().getAccessibleDescription();
                        }));
        assertEquals(
                List.of(
                        "Redaction undone. The restored text is selected.",
                        "Redaction applied again. Review the visible text before saving."),
                spoken);
    }

    @Test
    void layeredPaneIsReportedAsAPlainPanel() {
        assertEquals(
                AccessibleRole.PANEL,
                executeInEdt(
                        () ->
                                ((JDialog) review.target())
                                        .getRootPane()
                                        .getLayeredPane()
                                        .getAccessibleContext()
                                        .getAccessibleRole()));
    }

    /**
     * Moves focus away from {@code control} for good and returns the control's description as the
     * focus change is delivered. Where the control really has focus, as on Windows, focus moves to
     * {@code next}. Xvfb has no window manager, so no window regains focus after a modal closes and
     * the focus manager drops focus events for the control: the event goes to its listeners.
     */
    private String moveFocusAway(JComponent control, JComponent next) {
        var seen = new AtomicReference<String>();
        var probe =
                new FocusAdapter() {
                    @Override
                    public void focusLost(FocusEvent event) {
                        if (!event.isTemporary()) {
                            seen.compareAndSet(
                                    null,
                                    control.getAccessibleContext().getAccessibleDescription());
                        }
                    }
                };
        boolean focused =
                executeInEdt(
                        () -> {
                            control.addFocusListener(probe);
                            if (control.isFocusOwner()) {
                                next.requestFocusInWindow();
                                return true;
                            }
                            for (var listener : control.getFocusListeners()) {
                                listener.focusLost(
                                        new FocusEvent(control, FocusEvent.FOCUS_LOST, false));
                            }
                            return false;
                        });
        if (focused) {
            Pause.pause(
                    new Condition("focus to leave the control") {
                        @Override
                        public boolean test() {
                            return seen.get() != null;
                        }
                    },
                    10000);
        }
        executeInEdt(() -> control.removeFocusListener(probe));
        return seen.get();
    }

    private void pressBinding(KeyStroke keys) {
        // Xvfb has no window manager to return focus after a confirmation closes.
        executeInEdt(() -> runBinding(keys));
    }

    private void runBinding(KeyStroke keys) {
        ((JDialog) review.target())
                .getRootPane()
                .getActionForKeyStroke(keys)
                .actionPerformed(
                        new ActionEvent(review.target(), ActionEvent.ACTION_PERFORMED, ""));
    }

    @Test
    void findSensitiveTextSelectsEachLikelySecretInTurnWithoutChangingTheText() {
        executeInEdt(() -> review.target().dispose());
        String source =
                "Owner: rowan@example.org\nAuthorization: Bearer abc123def456\nHost 10.1.2.3\n";
        showReport(source);
        var find = review.button(withText("Find Sensitive Text"));
        String[] passages = {"rowan@example.org", "Bearer abc123def456", "10.1.2.3"};
        String[] kinds = {"Email address", "Authorization header value", "IP address"};
        // The fourth search continues from the start of the report.
        for (int i = 0; i < 4; i++) {
            int expected = i % 3;
            activate(find);
            String outcome =
                    "Possible secret "
                            + (expected + 1)
                            + " of 3, line "
                            + (expected + 1)
                            + ": "
                            + kinds[expected]
                            + ". Redact it, or choose Find Sensitive Text for the next one.";
            awaitStatus(outcome);
            assertEquals(passages[expected], selectedText());
            awaitFocusAndAnnouncement(find.target(), outcome);
        }
        text.requireText(source);

        executeInEdt(() -> review.target().dispose());
        showReport("Public summary");
        activate(review.button(withText("Find Sensitive Text")));
        awaitStatus(
                "No common secrets found, such as email addresses, tokens, keys or IP addresses."
                        + " Read the whole report for names and other details.");
        assertEquals("", selectedText());
    }

    @Test
    void assistiveTechnologyReadsTheSelectionWithoutPublishingIt() {
        var events = new java.util.ArrayList<Object>();
        int start = SOURCE.lastIndexOf(MARKER);
        executeInEdt(
                () -> {
                    var context = text.target().getAccessibleContext();
                    context.addPropertyChangeListener(
                            event -> {
                                if (AccessibleContext.ACCESSIBLE_SELECTION_PROPERTY.equals(
                                        event.getPropertyName())) {
                                    events.add(event.getNewValue());
                                }
                            });
                    text.target().select(start, start + MARKER.length());
                });
        assertEquals(
                MARKER,
                executeInEdt(
                        () ->
                                text.target()
                                        .getAccessibleContext()
                                        .getAccessibleText()
                                        .getSelectedText()));
        assertTrue(executeInEdt(() -> events.contains(MARKER)));
        assertEquals("", executeInEdt(() -> text.target().getSelectedText()));
        executeInEdt(() -> text.target().select(start, start));
        assertNull(
                executeInEdt(
                        () ->
                                text.target()
                                        .getAccessibleContext()
                                        .getAccessibleText()
                                        .getSelectedText()));
    }

    @Test
    void aLongReportOfShortLinesStillWraps() {
        executeInEdt(() -> review.target().dispose());
        // A findings report of many findings: longer than a screenful, but no line is long.
        String report =
                ("A finding's description, long enough to need wrapping in the review. ".repeat(20)
                                + "\n")
                        .repeat(30);
        showReport(report);
        assertTrue(executeInEdt(() -> ((JTextArea) text.target()).getLineWrap()));
        text.requireText(report);
    }

    @Test
    void whereTheReportCameFromWrapsInANarrowWindow() {
        executeInEdt(() -> review.target().dispose());
        String findings = "# Security findings\n\nNothing that needs fixing was found.\n";
        showFindings(findings, "WireZap alert summary\n\nHigh: 0\n");
        executeInEdt(
                () -> {
                    review.target().setSize(720, 520);
                    review.target().validate();
                });
        robot().waitForIdle();
        var source = (JTextArea) review.textBox("wirezap.reportreview.source").target();
        String advice = "Check the highlighted text before sharing.";
        Pause.pause(
                new Condition("the source line wraps to show all of it") {
                    @Override
                    public boolean test() {
                        return executeInEdt(
                                () ->
                                        source.getText().endsWith(advice)
                                                && source.getHeight()
                                                        >= 2
                                                                * source.getFontMetrics(
                                                                                source.getFont())
                                                                        .getHeight()
                                                && source.getWidth() <= review.target().getWidth());
                    }
                },
                5000);
        assertEquals(
                source.getText(),
                executeInEdt(() -> text.target().getAccessibleContext().getAccessibleName()));
    }

    @Test
    void oneListedItemIsNamedAsOneAndItsRowCanBeReadInFull() {
        executeInEdt(() -> review.target().dispose());
        String source = "Report\nContact bob@example.org for access.\n";
        showReport(source);
        awaitListed(1);
        String row =
                executeInEdt(
                        () -> {
                            var list = listed();
                            var cell =
                                    (JComponent)
                                            list.getCellRenderer()
                                                    .getListCellRendererComponent(
                                                            list,
                                                            list.getModel().getElementAt(0),
                                                            0,
                                                            false,
                                                            false);
                            return cell.getToolTipText();
                        });
        assertEquals("Email address, line 2: bob@example.org", row);
        assertEquals(
                JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED,
                (int)
                        executeInEdt(
                                () ->
                                        ((JScrollPane)
                                                        SwingUtilities.getAncestorOfClass(
                                                                JScrollPane.class, listed()))
                                                .getHorizontalScrollBarPolicy()));

        activate(review.button(withText("Redact All Listed")));
        var pane = findOptionPane().using(robot()).target();
        String asked = executeInEdt(() -> String.valueOf(pane.getMessage()));
        assertTrue(
                asked.startsWith("Redact the listed item? It is replaced with [REDACTED]."), asked);
        answerYes();
        awaitStatus("Redacted 1 item. Review the visible text before saving.");
        awaitReviewedText("Report\nContact [REDACTED] for access.\n");
    }

    @Test
    void redactingEveryListedItemPastTheSizeLimitSaysHowToRedactThemInstead() {
        executeInEdt(() -> review.target().dispose());
        // 400 short addresses (u0@ex.io to ub3@ex.io) that grow by 436 bytes in all as
        // [REDACTED], in a report 300 bytes short of the size limit.
        var report = new StringBuilder();
        for (int i = 0; i < 400; i++) {
            report.append('u').append(Integer.toString(i, 36)).append("@ex.io\n");
        }
        String line = "Filler line of the report, long enough to be read as text and wrapped.\n";
        while (report.length() + line.length() <= ReportReviewFiles.MAX_TEXT_BYTES - 300) {
            report.append(line);
        }
        String source = report.toString();
        showReport(source);
        awaitListed(400);
        activate(review.button(withText("Redact All Listed")));
        answerYes();
        awaitStatus(
                "Replacing every listed item with [REDACTED] would exceed the review size limit."
                        + " Select longer passages that hold the listed items and redact those"
                        + " instead.");
        assertEquals(source, executeInEdt(() -> text.target().getText()));
    }
}
