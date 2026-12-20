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

import java.awt.Window;
import java.util.List;
import java.util.Locale;
import javax.accessibility.AccessibleRole;
import javax.swing.JPanel;
import javax.swing.RootPaneContainer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.AbstractDialog;
import org.parosproxy.paros.view.AbstractFrame;
import org.zaproxy.testutils.AbstractGuiTest;
import org.zaproxy.zap.utils.I18N;

/** WireZap's windows keep screen readers from announcing their layered pane. */
class QuietRootPaneGuiTest extends AbstractGuiTest {

    private I18N previous;

    @BeforeEach
    void useEnglishMessages() {
        previous = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @AfterEach
    void restoreMessages() {
        Constant.messages = previous;
    }

    @Test
    void dialogsAndFramesReportTheirLayeredPaneAsAPanel() {
        var windows =
                executeInEdt(
                        () ->
                                List.<Window>of(
                                        new AbstractDialog() {},
                                        new AbstractFrame(),
                                        new FormDialog(),
                                        new SplashScreen()));
        try {
            windows.forEach(this::assertQuiet);
        } finally {
            executeInEdt(() -> windows.forEach(Window::dispose));
        }
    }

    private static final class FormDialog extends AbstractFormDialog {

        private static final long serialVersionUID = 1L;

        FormDialog() {
            super((Window) null, "Form");
        }

        @Override
        protected JPanel getFieldsPanel() {
            return new JPanel();
        }

        @Override
        protected String getConfirmButtonLabel() {
            return "OK";
        }
    }

    private void assertQuiet(Window window) {
        executeInEdt(
                () -> {
                    var rootPane = ((RootPaneContainer) window).getRootPane();
                    assertEquals(QuietRootPane.class, rootPane.getClass());
                    var content = new JPanel();
                    ((RootPaneContainer) window).setContentPane(content);
                    assertSame(rootPane.getLayeredPane(), content.getParent());
                    assertEquals(
                            AccessibleRole.PANEL,
                            rootPane.getLayeredPane().getAccessibleContext().getAccessibleRole());
                });
    }
}
