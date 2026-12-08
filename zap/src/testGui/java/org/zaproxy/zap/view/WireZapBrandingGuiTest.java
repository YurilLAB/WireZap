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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Component;
import java.awt.Container;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.swing.JLabel;
import javax.swing.text.JTextComponent;
import org.assertj.swing.fixture.DialogFixture;
import org.assertj.swing.fixture.FrameFixture;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.zaproxy.testutils.AbstractGuiTest;
import org.zaproxy.zap.utils.I18N;

/** The startup and About windows name WireZap and credit ZAP. */
class WireZapBrandingGuiTest extends AbstractGuiTest {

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
    void splashScreenNamesWireZapAndCreditsZap() {
        var splash = executeInEdt(SplashScreen::new);
        try {
            var frame = new FrameFixture(robot(), splash);
            assertEquals("WireZap", executeInEdt(splash::getTitle));
            frame.label("lblProgramName").requireText("WireZap");
            frame.label("lblProgramSubHead").requireText("Based on ZAP");
            frame.label("lblVersion").requireText(Constant.PROGRAM_VERSION);
            String shown = executeInEdt(() -> text(splash));
            assertTrue(shown.contains("Starting WireZap..."), shown);
            assertFalse(shown.contains("Checkmarx"), shown);
        } finally {
            executeInEdt(splash::close);
        }
    }

    @Test
    void aboutDialogNamesWireZapAndKeepsTheUpstreamCredits() {
        var about = executeInEdt(() -> new AboutDialog(null, false));
        try {
            executeInEdt(() -> about.setVisible(true));
            var dialog = new DialogFixture(robot(), about);
            assertEquals("WireZap", executeInEdt(about::getTitle));
            var wordmark = dialog.label("lblBrandLogo");
            wordmark.requireText("WireZap");
            assertNull(executeInEdt(() -> wordmark.target().getIcon()));
            dialog.label("lblBasedOn").requireText("Based on ZAP");
            String shown = executeInEdt(() -> text(about));
            assertFalse(shown.contains("Checkmarx"), shown);
            assertTrue(shown.contains("running WireZap against"), shown);
            assertTrue(shown.contains("ZAP Development Team"), shown);
            assertTrue(shown.contains("Paros Proxy"), shown);
        } finally {
            executeInEdt(about::dispose);
        }
    }

    private static String text(Component root) {
        List<String> parts = new ArrayList<>();
        collect(root, parts);
        return String.join("\n", parts);
    }

    private static void collect(Component component, List<String> parts) {
        if (component instanceof JLabel label && label.getText() != null) {
            parts.add(label.getText());
        } else if (component instanceof JTextComponent area) {
            parts.add(area.getText());
        }
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                collect(child, parts);
            }
        }
    }
}
