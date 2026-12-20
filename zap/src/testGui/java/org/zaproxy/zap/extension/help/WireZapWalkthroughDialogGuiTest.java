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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Component;
import java.awt.Container;
import java.awt.event.KeyEvent;
import java.util.Locale;
import javax.accessibility.AccessibleRole;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import org.assertj.swing.fixture.DialogFixture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.testutils.AbstractGuiTest;
import org.zaproxy.zap.utils.I18N;

class WireZapWalkthroughDialogGuiTest extends AbstractGuiTest {

    private static final String ID = "wirezap.walkthrough.";
    private DialogFixture guide;
    private I18N previous;

    @BeforeEach
    void setUpGuide() {
        previous = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
        openGuide();
    }

    private void openGuide() {
        guide =
                new DialogFixture(
                        robot(),
                        executeInEdt(
                                () -> {
                                    var dialog = new WireZapWalkthroughDialog(null);
                                    dialog.setModal(false);
                                    dialog.setVisible(true);
                                    return dialog;
                                }));
        robot().waitForIdle();
    }

    @AfterEach
    void closeGuide() {
        try {
            if (guide != null) {
                executeInEdt(() -> guide.target().dispose());
            }
        } finally {
            Constant.messages = previous;
        }
    }

    @Test
    void layeredPaneIsReportedAsAPlainPanel() {
        assertEquals(
                AccessibleRole.PANEL,
                executeInEdt(
                        () ->
                                ((JDialog) guide.target())
                                        .getRootPane()
                                        .getLayeredPane()
                                        .getAccessibleContext()
                                        .getAccessibleRole()));
    }

    private JButton button(String key) {
        return guide.button(ID + key).target();
    }

    private String nextDescription() {
        return executeInEdt(() -> button("next").getAccessibleContext().getAccessibleDescription());
    }

    private void click(String key) {
        var control = button(key);
        executeInEdt(() -> control.doClick(0));
        robot().waitForIdle();
    }

    @Test
    void practiceShowsOnlyTheCurrentResultAndNextBackAndRestartChangeTheStep() {
        var steps = WalkthroughStep.steps();
        guide.button(ID + "back").requireDisabled();
        for (int i = 0; i < steps.size(); i++) {
            var step = steps.get(i);
            guide.label(ID + "progress").requireText("Step " + (i + 1) + " of " + steps.size());
            guide.textBox(ID + "location").requireText(step.location());
            guide.textBox(ID + "instruction").requireText(step.instruction());
            guide.textBox(ID + "preview").requireText(step.preview()).requireNotEditable();
            var sample = (JTextArea) guide.textBox(ID + "preview").target();
            executeInEdt(
                    () -> {
                        var highlights = sample.getHighlighter().getHighlights();
                        assertEquals(step.selection().isEmpty() ? 0 : 1, highlights.length);
                        assertEquals(sample.getSelectionStart(), sample.getSelectionEnd());
                        if (highlights.length > 0) {
                            assertEquals(
                                    step.preview().indexOf(step.selection()),
                                    highlights[0].getStartOffset());
                            assertEquals(
                                    step.selection(),
                                    sample.getText()
                                            .substring(
                                                    highlights[0].getStartOffset(),
                                                    highlights[0].getEndOffset()));
                        }
                    });
            guide.button(ID + "action").requireText(step.control()).requireEnabled();
            assertNull(nextDescription());
            assertTrue(
                    executeInEdt(
                            () ->
                                    button("action")
                                            .getAccessibleContext()
                                            .getAccessibleDescription()
                                            .contains(step.instruction())));
            click("action");
            guide.textBox(ID + "preview").requireText(step.result());
            assertEquals(step.result(), nextDescription());
            guide.button(ID + "action").requireDisabled();
            if (i < steps.size() - 1) {
                click("next");
            }
        }
        guide.button(ID + "next").requireText("Finish");
        click("back");
        guide.textBox(ID + "preview").requireText(steps.get(steps.size() - 2).preview());
        click("next");
        click("restart");
        guide.button(ID + "back").requireDisabled();
        guide.textBox(ID + "preview").requireText(steps.get(0).preview());
        for (int i = 0; i < steps.size(); i++) {
            click("next");
        }
        assertFalse(executeInEdt(() -> guide.target().isDisplayable()));
    }

    @Test
    void keyboardPracticeAndNextRevealOneStepAtATime() {
        var steps = WalkthroughStep.steps();
        guide.button(ID + "action").focus().pressAndReleaseKeys(KeyEvent.VK_SPACE);
        robot().waitForIdle();
        guide.textBox(ID + "preview").requireText(steps.get(0).result());
        guide.button(ID + "next").requireFocused().pressAndReleaseKeys(KeyEvent.VK_ENTER);
        robot().waitForIdle();
        guide.button(ID + "action").requireFocused().requireText(steps.get(1).control());
        guide.textBox(ID + "preview").requireText(steps.get(1).preview());
        click("close");
        assertFalse(executeInEdt(() -> guide.target().isDisplayable()));
    }

    @Test
    void tabMovesBetweenControlsWhileTheFocusedButtonDescribesTheReadOnlyText() {
        for (String key : new String[] {"location", "instruction", "preview", "hint"}) {
            var area = guide.textBox(ID + key).target();
            assertFalse(executeInEdt(area::isFocusable), key);
        }
        var step = WalkthroughStep.steps().get(0);
        assertEquals(
                "Step 1 of 19. "
                        + step.location()
                        + ". "
                        + step.instruction()
                        + " Sample preview: "
                        + step.preview(),
                executeInEdt(
                        () -> button("action").getAccessibleContext().getAccessibleDescription()));
        assertEquals(
                "Practice with the sample controls, or choose Next to continue.",
                executeInEdt(
                        () -> guide.target().getAccessibleContext().getAccessibleDescription()));

        guide.button(ID + "action").focus().pressAndReleaseKeys(KeyEvent.VK_TAB);
        robot().waitForIdle();
        guide.button(ID + "close").requireFocused();
        guide.button(ID + "action").focus();
        robot().pressKey(KeyEvent.VK_SHIFT);
        try {
            robot().pressAndReleaseKeys(KeyEvent.VK_TAB);
        } finally {
            robot().releaseKey(KeyEvent.VK_SHIFT);
        }
        robot().waitForIdle();
        guide.comboBox(ID + "picker").requireFocused();
    }

    @Test
    void reopeningStartsAtStepOneWithFreshPracticeAndAccessibilityState() {
        var steps = WalkthroughStep.steps();
        click("next");
        click("action");
        assertEquals(steps.get(1).result(), nextDescription());
        click("close");
        assertFalse(executeInEdt(() -> guide.target().isDisplayable()));

        openGuide();
        guide.requireVisible();
        guide.label(ID + "progress").requireText("Step 1 of " + steps.size());
        guide.button(ID + "back").requireDisabled();
        guide.button(ID + "action").requireEnabled();
        guide.textBox(ID + "preview").requireText(steps.get(0).preview());
        assertNull(nextDescription());
        click("action");
        assertEquals(steps.get(0).result(), nextDescription());
    }

    @Test
    void pickerCanRevisitStepsWithoutDiscardingTheCurrentResultOnReselection() {
        var steps = WalkthroughStep.steps();
        var picker = guide.comboBox(ID + "picker");
        picker.focus().pressAndReleaseKeys(KeyEvent.VK_2);
        robot().waitForIdle();
        picker.requireFocused();
        guide.label(ID + "progress").requireText("Step 2 of 19");
        picker.selectItem(9);
        guide.label(ID + "progress").requireText("Step 10 of 19");
        guide.textBox(ID + "preview").requireText(steps.get(9).preview());
        click("action");
        executeInEdt(() -> picker.target().setSelectedIndex(9));
        guide.textBox(ID + "preview").requireText(steps.get(9).result());
        picker.selectItem(steps.size() - 1);
        guide.button(ID + "next").requireText("Finish");
        assertNull(nextDescription());
        click("back");
        assertEquals(steps.size() - 2, executeInEdt(() -> picker.target().getSelectedIndex()));
        picker.selectItem(0);
        guide.button(ID + "back").requireDisabled();
        guide.textBox(ID + "preview").requireText(steps.get(0).preview());
    }

    @Test
    void longControlNameMovesToTheMenuPathWhenTheButtonCannotFit() {
        var step = WalkthroughStep.steps().get(5);
        for (int i = 0; i < 5; i++) {
            click("next");
        }
        var control = button("action");
        var font = executeInEdt(control::getFont);
        executeInEdt(
                () -> {
                    guide.target().setSize(380, 340);
                    control.setFont(font.deriveFont(36f));
                    guide.target().validate();
                });
        robot().waitForIdle();
        guide.button(ID + "action").requireText("Try");
        guide.textBox(ID + "location").requireText(step.location() + " > " + step.control());
        assertEquals(
                "Try (" + step.control() + ")",
                executeInEdt(() -> control.getAccessibleContext().getAccessibleName()));
        click("action");
        guide.textBox(ID + "preview").requireText(step.result());
        executeInEdt(
                () -> {
                    control.setFont(font);
                    guide.target().setSize(700, 500);
                    guide.target().validate();
                });
        robot().waitForIdle();
        guide.button(ID + "action").requireText(step.control());
        guide.textBox(ID + "location").requireText(step.location());
        assertEquals(
                step.control(),
                executeInEdt(() -> control.getAccessibleContext().getAccessibleName()));
    }

    @Test
    void compactWindowWrapsLargePrintAndKeepsNavigationReachable() {
        executeInEdt(
                () -> {
                    enlarge(((WireZapWalkthroughDialog) guide.target()).getContentPane());
                    guide.target().setSize(400, 340);
                    guide.target().validate();
                });
        robot().waitForIdle();
        var steps = WalkthroughStep.steps();
        var area = (JTextArea) guide.textBox(ID + "instruction").target();
        var preview = (JTextArea) guide.textBox(ID + "preview").target();
        var scroll = (JScrollPane) SwingUtilities.getAncestorOfClass(JScrollPane.class, area);
        for (int i = 0; i < steps.size(); i++) {
            assertTrue(
                    executeInEdt(
                            () ->
                                    scroll.getViewport().getViewSize().width
                                            <= scroll.getViewport().getExtentSize().width));
            for (var box : new JTextArea[] {area, preview}) {
                assertTrue(
                        executeInEdt(
                                () ->
                                        box.modelToView2D(box.getDocument().getLength()).getMaxY()
                                                <= box.getHeight() + 1),
                        steps.get(i).control());
            }
            for (String key : new String[] {"action", "close", "back", "next", "restart"}) {
                if (key.equals("restart") && i != steps.size() - 1) {
                    continue;
                }
                var control = button(key);
                assertTrue(
                        executeInEdt(
                                () ->
                                        !control.isVisible()
                                                || control.getParent()
                                                        .contains(
                                                                control.getX()
                                                                        + control.getWidth()
                                                                        - 1,
                                                                control.getY()
                                                                        + control.getHeight()
                                                                        - 1)),
                        steps.get(i).control() + " (" + key + ")");
            }
            click("action");
            assertTrue(
                    executeInEdt(
                            () -> {
                                var first = preview.modelToView2D(0);
                                var last = preview.modelToView2D(preview.getDocument().getLength());
                                var visible = preview.getVisibleRect();
                                return visible.getMinY() <= first.getMinY()
                                        && visible.getMaxY()
                                                >= Math.min(
                                                        last.getMaxY(),
                                                        first.getMinY()
                                                                + scroll.getViewport()
                                                                        .getExtentSize()
                                                                        .height);
                            }),
                    steps.get(i).control());
            assertTrue(
                    executeInEdt(
                            () ->
                                    preview.modelToView2D(preview.getDocument().getLength())
                                                    .getMaxY()
                                            <= preview.getHeight() + 1),
                    steps.get(i).control());
            if (i < steps.size() - 1) {
                click("next");
            }
        }
        guide.requireVisible();
        guide.pressAndReleaseKeys(KeyEvent.VK_ESCAPE);
        robot().waitForIdle();
        assertFalse(executeInEdt(() -> guide.target().isDisplayable()));
    }

    private static void enlarge(Component component) {
        if (component.getFont() != null) {
            component.setFont(
                    component.getFont().deriveFont(component.getFont().getSize2D() * 1.5f));
        }
        if (component instanceof Container parent) {
            for (Component child : parent.getComponents()) {
                enlarge(child);
            }
        }
    }
}
