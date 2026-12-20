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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import javax.accessibility.AccessibleRole;
import javax.swing.JMenuBar;
import javax.swing.JRootPane;
import org.junit.jupiter.api.Test;

/** Unit tests for {@link QuietRootPane}. */
class QuietRootPaneUnitTest {

    @Test
    void shouldReportTheLayeredPaneAsAPanelInsteadOfALayeredPane() {
        // Given
        var plain = new JRootPane();
        // When
        var quiet = new QuietRootPane();
        // Then
        assertEquals(
                AccessibleRole.LAYERED_PANE,
                plain.getLayeredPane().getAccessibleContext().getAccessibleRole());
        assertEquals(
                AccessibleRole.PANEL,
                quiet.getLayeredPane().getAccessibleContext().getAccessibleRole());
    }

    @Test
    void shouldKeepTheContentAndMenuBarInTheLayeredPaneAndBeOpaque() {
        // Given
        var rootPane = new QuietRootPane();
        var menuBar = new JMenuBar();
        // When
        rootPane.setJMenuBar(menuBar);
        // Then
        assertTrue(rootPane.isOpaque());
        assertSame(rootPane, rootPane.getLayeredPane().getParent());
        assertSame(rootPane.getLayeredPane(), rootPane.getContentPane().getParent());
        assertSame(rootPane.getLayeredPane(), menuBar.getParent());
        assertSame(
                rootPane.getLayeredPane().getAccessibleContext(),
                rootPane.getLayeredPane().getAccessibleContext());
    }
}
