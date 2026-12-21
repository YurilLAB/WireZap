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

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Rectangle;
import java.awt.Window;
import java.awt.event.KeyEvent;
import java.util.List;
import java.util.Locale;
import javax.accessibility.AccessibleRole;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLayeredPane;
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import org.assertj.swing.fixture.DialogFixture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.testutils.AbstractGuiTest;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.view.ZapMenuItem;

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

    // The guided tour over the main window.

    private JFrame window;
    private JTabbedPane statusTabs;
    private WireZapWalkthroughDialog.Tour tour;

    @AfterEach
    void closeTour() {
        executeInEdt(
                () -> {
                    if (tour != null) {
                        tour.close();
                    }
                    for (Window open : Window.getWindows()) {
                        if (open != guide.target()) {
                            open.dispose();
                        }
                    }
                    return null;
                });
    }

    /** A window laid out like WireZap's: menus, the mode box and three tab panes. */
    private void openWindow() {
        executeInEdt(
                () -> {
                    window = new JFrame("Tour test");
                    var bar = new JMenuBar();
                    var wirezap = new JMenu("WireZap");
                    wirezap.setName("menu.wirezap");
                    var results =
                            new ZapMenuItem(
                                    "adaptiveSpider.menu.wirezap.results",
                                    "Adaptive Spider Results",
                                    null);
                    wirezap.add(results);
                    bar.add(wirezap);
                    var report = new JMenu(Constant.messages.getString("menu.report"));
                    report.add(new JMenuItem("Review and Redact Report..."));
                    bar.add(report);
                    bar.add(new JMenu(Constant.messages.getString("menu.tools")));
                    var help = new JMenu(Constant.messages.getString("menu.help"));
                    help.add(new JMenuItem("WireZap Walkthrough..."));
                    bar.add(help);
                    window.setJMenuBar(bar);

                    var mode = new JComboBox<>(new String[] {"Standard Mode"});
                    mode.getAccessibleContext()
                            .setAccessibleName(
                                    Constant.messages.getString("wirezap.toolbar.mode.name"));
                    var sites = new JTabbedPane();
                    sites.addTab(Constant.messages.getString("sites.panel.title"), new JPanel());
                    sites.setPreferredSize(new Dimension(220, 300));
                    var work = new JTabbedPane();
                    work.addTab(
                            Constant.messages.getString("http.panel.request.title"), new JPanel());
                    statusTabs = new JTabbedPane();
                    statusTabs.addTab(
                            Constant.messages.getString("alerts.panel.title"), new JPanel());
                    statusTabs.addTab(
                            Constant.messages.getString("history.panel.title"), new JPanel());
                    statusTabs.setPreferredSize(new Dimension(600, 220));
                    results.addActionListener(
                            event -> {
                                statusTabs.addTab(
                                        Constant.messages.getString("adaptiveSpider.panel.title"),
                                        new JPanel());
                                statusTabs.setSelectedIndex(statusTabs.getTabCount() - 1);
                            });

                    var content = new JPanel(new BorderLayout());
                    content.add(mode, BorderLayout.PAGE_START);
                    content.add(sites, BorderLayout.LINE_START);
                    content.add(work, BorderLayout.CENTER);
                    content.add(statusTabs, BorderLayout.PAGE_END);
                    window.setContentPane(content);
                    window.setBounds(40, 40, 1000, 700);
                    window.setVisible(true);
                    return null;
                });
        robot().waitForIdle();
    }

    private void startTour() {
        openWindow();
        tour = executeInEdt(() -> WireZapWalkthroughDialog.Tour.start(window));
        robot().waitForIdle();
    }

    private String stopId() {
        return executeInEdt(() -> tour.stop().id());
    }

    private void goTo(String id) {
        for (int i = 0; i < 20 && !id.equals(stopId()); i++) {
            clickTour("next");
        }
        assertEquals(id, stopId());
    }

    private JButton tourButton(String key) {
        return executeInEdt(
                () ->
                        WireZapWalkthroughDialog.Tour.find(
                                tour.callout(),
                                JButton.class,
                                b -> ("wirezap.tour." + key).equals(b.getName())));
    }

    private void clickTour(String key) {
        var button = tourButton(key);
        executeInEdt(
                () -> {
                    button.doClick(0);
                    return null;
                });
        robot().waitForIdle();
    }

    private <T extends Component> T inTour(Class<T> type, String name) {
        return executeInEdt(
                () ->
                        WireZapWalkthroughDialog.Tour.find(
                                tour.callout(),
                                type,
                                c -> ("wirezap.tour." + name).equals(c.getName())));
    }

    private void tick() {
        executeInEdt(
                () -> {
                    tour.tick();
                    return null;
                });
    }

    /** Where a part of {@code owner} is highlighted, in the window's coordinates. */
    private Rectangle highlight(Component owner, Rectangle area) {
        return executeInEdt(
                () -> {
                    var root = window.getRootPane();
                    var expected =
                            SwingUtilities.convertRectangle(
                                    owner,
                                    area == null
                                            ? new Rectangle(owner.getSize())
                                            : new Rectangle(area),
                                    root);
                    expected.grow(
                            WireZapWalkthroughDialog.Tour.PAD, WireZapWalkthroughDialog.Tour.PAD);
                    return expected.intersection(new Rectangle(root.getSize()));
                });
    }

    @Test
    void tourDimsTheWindowAndHighlightsEachPartInTurn() {
        openWindow();
        var glass = executeInEdt(() -> window.getRootPane().getGlassPane());
        tour = executeInEdt(() -> WireZapWalkthroughDialog.Tour.start(window));
        robot().waitForIdle();
        var overlay = executeInEdt(tour::overlay);
        var layers = executeInEdt(() -> window.getRootPane().getLayeredPane());
        assertEquals("wirezap.tour.overlay", executeInEdt(overlay::getName));
        // Over the whole window, menu bar included, and under its popup menus.
        assertTrue(executeInEdt(() -> overlay.getParent() == layers));
        assertTrue(
                executeInEdt(
                        () ->
                                JLayeredPane.getLayer(overlay)
                                        == JLayeredPane.MODAL_LAYER.intValue()));
        assertEquals(
                executeInEdt(() -> layers.getBounds()), executeInEdt(() -> overlay.getBounds()));
        assertTrue(executeInEdt(overlay::isShowing));
        assertTrue(executeInEdt(() -> window.getRootPane().getGlassPane() == glass));
        // The dim has no mouse listeners, so clicks reach the window beneath it.
        assertEquals(0, executeInEdt(() -> overlay.getMouseListeners().length));
        assertTrue(executeInEdt(() -> tour.callout().getMouseListeners().length > 0));

        var visited = new java.util.ArrayList<String>();
        for (int i = 0; i < 20 && executeInEdt(tour::isOpen); i++) {
            String id = stopId();
            visited.add(id);
            var progress = inTour(javax.swing.JLabel.class, "progress");
            assertEquals(
                    (visited.size()) + " of 12", executeInEdt(progress::getText), "progress " + id);
            assertEquals(
                    Constant.messages.getString("wirezap.tour." + id + ".text"),
                    executeInEdt(() -> inTour(JTextArea.class, "text").getText()));
            var hole = executeInEdt(tour::hole);
            var callout = executeInEdt(() -> tour.callout().getBounds());
            assertTrue(
                    new Rectangle(executeInEdt(() -> window.getRootPane().getSize()))
                            .contains(callout),
                    "the callout is inside the window at " + id);
            if (hole == null) {
                assertTrue(List.of("welcome", "finish").contains(id), id);
            } else {
                assertFalse(hole.intersects(callout), "the callout covers the part at " + id);
            }
            assertEquals(
                    !id.equals("welcome"), executeInEdt(() -> tourButton("back").isEnabled()), id);
            assertEquals(
                    id.equals("finish") ? "Finish" : "Next",
                    executeInEdt(() -> tourButton("next").getText()));
            String description =
                    executeInEdt(
                            () ->
                                    tourButton("next")
                                            .getAccessibleContext()
                                            .getAccessibleDescription());
            assertTrue(
                    description.contains(
                            Constant.messages.getString("wirezap.tour." + id + ".title")),
                    description);
            clickTour("next");
        }
        // Quick Start is an add-on and this window has no status bar, so those stops are skipped.
        assertEquals(
                List.of(
                        "welcome",
                        "wirezap",
                        "mode",
                        "sites",
                        "request",
                        "history",
                        "alerts",
                        "adaptive",
                        "report",
                        "options",
                        "help",
                        "finish"),
                visited);
        assertFalse(executeInEdt(tour::isOpen));
        assertNull(executeInEdt(overlay::getParent));
        assertTrue(executeInEdt(() -> window.getRootPane().getGlassPane() == glass));
        assertNull(executeInEdt(WireZapWalkthroughDialog.Tour::current));
    }

    @Test
    void theDimFollowsTheWindowWhenItIsResized() {
        startTour();
        goTo("history");
        executeInEdt(
                () -> {
                    window.setSize(800, 560);
                    window.validate();
                    return null;
                });
        robot().waitForIdle();
        tick();
        assertEquals(
                executeInEdt(() -> window.getRootPane().getLayeredPane().getBounds()),
                executeInEdt(() -> tour.overlay().getBounds()));
        assertEquals(
                highlight(statusTabs, executeInEdt(() -> statusTabs.getBoundsAt(1))),
                executeInEdt(tour::hole));
    }

    @Test
    void eachStopHighlightsItsOwnPart() {
        startTour();
        assertNull(executeInEdt(tour::pointer), "nothing to point at on the welcome");
        goTo("mode");
        var mode =
                executeInEdt(
                        () ->
                                WireZapWalkthroughDialog.Tour.find(
                                        window.getRootPane(), JComboBox.class, box -> true));
        assertEquals(highlight(mode, null), executeInEdt(tour::hole));
        goTo("history");
        // History is not the open tab, so its tab title is what to click.
        assertEquals(
                highlight(statusTabs, executeInEdt(() -> statusTabs.getBoundsAt(1))),
                executeInEdt(tour::hole));
        // The card sits below History's tab title, and its pointer reaches up to it.
        var pointer = executeInEdt(tour::pointer);
        var card = executeInEdt(() -> tour.callout().getBounds());
        var hole = executeInEdt(tour::hole);
        assertEquals(SwingUtilities.TOP, pointer.side());
        assertTrue(
                pointer.tip().y < card.y && pointer.tip().y >= hole.y + hole.height,
                pointer.tip() + " " + card + " " + hole);
        assertTrue(pointer.tip().x >= hole.x && pointer.tip().x <= hole.x + hole.width);
        goTo("report");
        var report = executeInEdt(() -> window.getJMenuBar().getMenu(1));
        assertEquals(highlight(report, null), executeInEdt(tour::hole));
    }

    @Test
    void showMeDoesTheStepAndTheTourSaysItIsDone() {
        startTour();
        goTo("history");
        var status = inTour(JTextArea.class, "status");
        assertFalse(executeInEdt(status::isVisible));
        clickTour("showme");
        assertEquals(1, executeInEdt(statusTabs::getSelectedIndex));
        assertTrue(executeInEdt(status::isVisible));
        assertEquals("History is open.", executeInEdt(() -> status.getText()));
        // With History open, the whole tab pane is highlighted.
        assertEquals(highlight(statusTabs, null), executeInEdt(tour::hole));
        assertTrue(
                executeInEdt(
                                () ->
                                        tourButton("next")
                                                .getAccessibleContext()
                                                .getAccessibleDescription())
                        .startsWith("History is open."));
    }

    @Test
    void aTabAlreadyOpenIsNotCountedAsDoneUntilTheUserDoesIt() {
        startTour();
        // Alerts is the open tab when the tour reaches it.
        goTo("alerts");
        var status = inTour(JTextArea.class, "status");
        tick();
        assertFalse(executeInEdt(status::isVisible));
        // Leaving it and coming back is doing the step.
        executeInEdt(
                () -> {
                    statusTabs.setSelectedIndex(1);
                    return null;
                });
        tick();
        assertFalse(executeInEdt(status::isVisible));
        executeInEdt(
                () -> {
                    statusTabs.setSelectedIndex(0);
                    return null;
                });
        tick();
        assertEquals("Alerts is open.", executeInEdt(() -> status.getText()));
        // Show me on a tab that is already open still says it is open.
        clickTour("back");
        clickTour("next");
        tick();
        assertFalse(executeInEdt(status::isVisible));
        clickTour("showme");
        assertEquals("Alerts is open.", executeInEdt(() -> status.getText()));
    }

    @Test
    void aClickOnTheDimReachesTheWindowAndTheTourNotices() {
        startTour();
        goTo("history");
        var tab = executeInEdt(() -> statusTabs.getBoundsAt(1));
        executeInEdt(
                () -> {
                    // A real press at the History tab, delivered to the window as the system would.
                    var at =
                            SwingUtilities.convertPoint(
                                    statusTabs,
                                    new java.awt.Point(
                                            tab.x + tab.width / 2, tab.y + tab.height / 2),
                                    window);
                    long now = System.currentTimeMillis();
                    for (int id :
                            new int[] {
                                java.awt.event.MouseEvent.MOUSE_PRESSED,
                                java.awt.event.MouseEvent.MOUSE_RELEASED,
                                java.awt.event.MouseEvent.MOUSE_CLICKED
                            }) {
                        window.dispatchEvent(
                                new java.awt.event.MouseEvent(
                                        window,
                                        id,
                                        now,
                                        java.awt.event.InputEvent.BUTTON1_DOWN_MASK,
                                        at.x,
                                        at.y,
                                        1,
                                        false,
                                        java.awt.event.MouseEvent.BUTTON1));
                    }
                    return null;
                });
        robot().waitForIdle();
        assertEquals(1, executeInEdt(statusTabs::getSelectedIndex));
        tick();
        assertEquals(
                "History is open.",
                executeInEdt(() -> inTour(JTextArea.class, "status").getText()));
    }

    @Test
    void showMeOpensTheMenuAndTheHighlightTakesInItsItems() {
        startTour();
        goTo("wirezap");
        clickTour("showme");
        var menu = executeInEdt(() -> window.getJMenuBar().getMenu(0));
        assertTrue(executeInEdt(menu::isPopupMenuVisible));
        var items = highlight(executeInEdt(menu::getPopupMenu), null);
        assertTrue(executeInEdt(tour::hole).contains(items), "the open menu is highlighted");
        assertEquals(
                Constant.messages.getString("wirezap.tour.wirezap.done"),
                executeInEdt(() -> inTour(JTextArea.class, "status").getText()));
        clickTour("next");
        assertFalse(executeInEdt(menu::isPopupMenuVisible), "moving on closes the menu");
    }

    @Test
    void theAdaptiveSpiderStopOpensItsTabFromTheWireZapMenu() {
        startTour();
        goTo("adaptive");
        // Its tab is hidden until a scan or the menu shows it, so the menu is highlighted.
        var menu = executeInEdt(() -> window.getJMenuBar().getMenu(0));
        assertEquals(highlight(menu, null), executeInEdt(tour::hole));
        clickTour("showme");
        assertEquals(3, executeInEdt(statusTabs::getTabCount));
        assertEquals(2, executeInEdt(statusTabs::getSelectedIndex));
        assertEquals(
                "The Adaptive Spider tab is open.",
                executeInEdt(() -> inTour(JTextArea.class, "status").getText()));
        assertEquals(highlight(statusTabs, null), executeInEdt(tour::hole));
    }

    @Test
    void aStepThatCannotRunSaysWhyAndTheTourCarriesOn() {
        openWindow();
        tour =
                executeInEdt(
                        () -> {
                            var root = window.getRootPane();
                            var stop =
                                    new WireZapWalkthroughDialog.Tour.Stop(
                                            "options",
                                            () ->
                                                    WireZapWalkthroughDialog.Tour.menuArea(
                                                            root, "menu.tools"),
                                            () -> {
                                                throw new IllegalStateException("no options here");
                                            },
                                            null);
                            var only = new WireZapWalkthroughDialog.Tour(root, List.of(stop));
                            only.open();
                            return only;
                        });
        clickTour("showme");
        assertEquals(
                "That did not work here: no options here",
                executeInEdt(() -> inTour(JTextArea.class, "status").getText()));
        assertTrue(executeInEdt(tour::isOpen));
        assertEquals("Finish", executeInEdt(() -> tourButton("next").getText()));
    }

    @Test
    void escapeEndsTheTourAndRemovesItsKey() {
        startTour();
        var escape = KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0);
        var root = executeInEdt(window::getRootPane);
        Object name =
                executeInEdt(() -> root.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW).get(escape));
        assertEquals("wirezap.tour.close", name);
        executeInEdt(
                () -> {
                    root.getActionMap().get(name).actionPerformed(null);
                    return null;
                });
        assertFalse(executeInEdt(tour::isOpen));
        assertNull(
                executeInEdt(
                        () -> root.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW).get(escape)));
        assertNull(executeInEdt(() -> root.getActionMap().get(name)));
    }

    @Test
    void startingAgainReturnsToTheTourAlreadyRunning() {
        startTour();
        goTo("sites");
        var again = executeInEdt(() -> WireZapWalkthroughDialog.Tour.start(window));
        assertTrue(again == tour);
        assertEquals("sites", stopId());
    }

    @Test
    void finishOffersRedactionPracticeAtTheReviewSteps() {
        startTour();
        goTo("finish");
        assertEquals(
                "Practice report redaction", executeInEdt(() -> tourButton("showme").getText()));
        clickTour("showme");
        assertFalse(executeInEdt(tour::isOpen));
        var practice =
                executeInEdt(
                        () -> {
                            for (Window open : Window.getWindows()) {
                                if (open instanceof WireZapWalkthroughDialog dialog
                                        && open != guide.target()
                                        && open.isShowing()) {
                                    return dialog;
                                }
                            }
                            return null;
                        });
        assertTrue(practice != null, "the practice window opened");
        var steps = WalkthroughStep.steps();
        int first = WireZapWalkthroughDialog.firstReviewStep(steps);
        assertEquals(
                Constant.messages.getString("wirezap.reportreview.title"),
                steps.get(first).location());
        assertEquals(
                "Step " + (first + 1) + " of " + steps.size(),
                executeInEdt(
                        () ->
                                WireZapWalkthroughDialog.Tour.find(
                                                practice,
                                                javax.swing.JLabel.class,
                                                l -> (ID + "progress").equals(l.getName()))
                                        .getText()));
    }
}
