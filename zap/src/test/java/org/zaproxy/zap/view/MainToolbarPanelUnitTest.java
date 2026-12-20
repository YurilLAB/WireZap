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
package org.zaproxy.zap.view;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.BorderLayout;
import java.util.Locale;
import java.util.Random;
import java.util.stream.IntStream;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JToolBar;
import javax.swing.SwingUtilities;
import javax.swing.ToolTipManager;
import javax.swing.UIManager;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.utils.I18N;

class MainToolbarPanelUnitTest extends WithConfigsTest {

    @Test
    void overflowReservesSpaceOnlyWhenNeededAndAddedButtonsCanTakeFocus() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var previous = UIManager.getLookAndFeel();
                    var tooltips = ToolTipManager.sharedInstance();
                    int delay = tooltips.getDismissDelay();
                    try {
                        UIManager.setLookAndFeel(new WireZapLightLaf());
                        var panel = new MainToolbarPanel();
                        var parent = new JPanel(new BorderLayout());
                        parent.add(panel, BorderLayout.PAGE_START);
                        var scroll = (JScrollPane) panel.getComponent(0);
                        var toolbar = (JToolBar) scroll.getViewport().getView();
                        var extensionButton = new JButton("Extension");
                        panel.addButton(extensionButton);
                        assertTrue(extensionButton.isFocusable());
                        int threshold = toolbar.getPreferredSize().width;
                        var boundaries = IntStream.of(threshold - 1, threshold, threshold + 1);
                        var randomWidths = new Random(31219).ints(512, 1, threshold * 2);
                        for (int width : IntStream.concat(boundaries, randomWidths).toArray()) {
                            parent.setSize(width, 300);
                            parent.doLayout();
                            panel.doLayout();
                            scroll.doLayout();
                            assertEquals(
                                    width < threshold, scroll.getHorizontalScrollBar().isVisible());
                            assertTrue(
                                    scroll.getViewport().getExtentSize().height
                                            >= toolbar.getPreferredSize().height);
                        }
                        parent.setSize(threshold - 1, 300);
                        panel.removeButton(extensionButton);
                        parent.doLayout();
                        panel.doLayout();
                        scroll.doLayout();
                        assertFalse(scroll.getHorizontalScrollBar().isVisible());
                    } catch (javax.swing.UnsupportedLookAndFeelException e) {
                        throw new AssertionError(e);
                    } finally {
                        tooltips.setDismissDelay(delay);
                        try {
                            UIManager.setLookAndFeel(previous);
                        } catch (javax.swing.UnsupportedLookAndFeelException e) {
                            throw new AssertionError(e);
                        }
                    }
                });
    }

    @Test
    void modeSelectGivesScreenReadersAShortNameAndPlainDescription() throws Exception {
        // The base class restores the mocked messages after each test.
        Constant.messages = new I18N(Locale.ENGLISH);
        SwingUtilities.invokeAndWait(
                () -> {
                    var tooltips = ToolTipManager.sharedInstance();
                    int delay = tooltips.getDismissDelay();
                    try {
                        var panel = new MainToolbarPanel();
                        var scroll = (JScrollPane) panel.getComponent(0);
                        var toolbar = (JToolBar) scroll.getViewport().getView();
                        JComboBox<?> mode = null;
                        for (var component : toolbar.getComponents()) {
                            if (component instanceof JComboBox<?> combo) {
                                mode = combo;
                            }
                        }
                        assertNotNull(mode);
                        String tooltip = Constant.messages.getString("view.toolbar.mode.tooltip");
                        assertEquals(tooltip, mode.getToolTipText());
                        var accessible = mode.getAccessibleContext();
                        assertEquals("Mode", accessible.getAccessibleName());
                        assertEquals(
                                "Safe mode: Will not allow you to do anything potentially"
                                        + " dangerous. Protected mode: Will only allow you to do"
                                        + " potentially dangerous things on items in scope."
                                        + " Standard mode: Will allow you to do potentially"
                                        + " dangerous things on anything. ATTACK mode: Will"
                                        + " active scan new nodes that are in scope as they are"
                                        + " discovered.",
                                accessible.getAccessibleDescription());
                    } finally {
                        tooltips.setDismissDelay(delay);
                    }
                });
    }

    @Test
    void plainTextDecodesSwingHtmlAndKeepsOtherText() {
        assertEquals("A < b & c", MainToolbarPanel.plainText("A < b & c"));
        assertEquals(
                "First line. Second & last.",
                MainToolbarPanel.plainText(
                        "<html>First line.<br>Second &amp; <b>last</b>.</html>"));
    }
}
