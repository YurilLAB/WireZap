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
package org.zaproxy.zap.view;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.BorderLayout;
import java.util.Random;
import java.util.stream.IntStream;
import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JToolBar;
import javax.swing.SwingUtilities;
import javax.swing.ToolTipManager;
import javax.swing.UIManager;
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.WithConfigsTest;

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
}
