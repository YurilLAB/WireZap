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

import static org.assertj.swing.core.matcher.JButtonMatcher.withText;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Component;
import java.awt.Container;
import java.awt.event.KeyEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.UIManager;
import javax.swing.plaf.basic.BasicHTML;
import javax.swing.text.JTextComponent;
import javax.swing.text.View;
import org.assertj.swing.fixture.DialogFixture;
import org.assertj.swing.fixture.FrameFixture;
import org.assertj.swing.timing.Condition;
import org.assertj.swing.timing.Pause;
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
            frame.label("lblVersion").requireText("Version " + Constant.getProductVersion());
            frame.label("wirezap.splash.tips.heading").requireText("Did you know?");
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
            assertEquals(
                    "WireZap",
                    executeInEdt(
                            () -> wordmark.target().getAccessibleContext().getAccessibleName()));
            assertInstanceOf(
                    WireZapLogoIcon.class, executeInEdt(() -> wordmark.target().getIcon()));
            dialog.label("lblBasedOn").requireText("Based on ZAP");
            dialog.label("lblVersion").requireText("Version " + Constant.getProductVersion());
            var ok = dialog.button(withText("OK")).target();
            // Focus arrives after the dialog opens, and Xvfb may not activate the window, so wait
            // for the control the dialog focuses whenever it is active. Otherwise it is the link.
            Pause.pause(
                    new Condition("OK takes the initial focus") {
                        @Override
                        public boolean test() {
                            return executeInEdt(() -> about.getMostRecentFocusOwner() == ok);
                        }
                    },
                    10000);
            assertEquals(
                    "OK", executeInEdt(() -> about.getRootPane().getDefaultButton().getText()));
            String shown = executeInEdt(() -> text(about));
            assertFalse(shown.contains("Checkmarx"), shown);
            assertTrue(shown.contains("running WireZap against"), shown);
            assertTrue(shown.contains("ZAP Development Team"), shown);
            assertTrue(shown.contains("The WireZap Development Team"), shown);
            assertTrue(shown.contains("WireZap is based on ZAP"), shown);
            assertTrue(shown.contains("Paros Proxy"), shown);
            assertFalse(shown.contains("zaproxy.org"), shown);
        } finally {
            executeInEdt(about::dispose);
        }
    }

    @Test
    void sessionPromptAtStartupNamesWireZap() {
        var prompt = executeInEdt(() -> new PersistSessionDialog(null));
        try {
            assertEquals("WireZap", executeInEdt(prompt::getTitle));
            String shown = executeInEdt(() -> text(prompt));
            assertTrue(shown.contains("Do you want to persist the WireZap session?"), shown);
            assertFalse(shown.matches("(?s).*\\bZAP\\b.*"), shown);
        } finally {
            executeInEdt(prompt::dispose);
        }
    }

    @Test
    void aboutHomepageIsAKeyboardLinkToTheWireZapProject() {
        var opened = new ArrayList<String>();
        var window =
                executeInEdt(
                        () -> {
                            var dialog = new JDialog();
                            dialog.add(new AboutPanel(url -> opened.add(url)));
                            dialog.pack();
                            dialog.setVisible(true);
                            return dialog;
                        });
        try {
            var link = new DialogFixture(robot(), window).button("lblHomepage");
            link.requireText("https://github.com/YurilLAB/WireZap");
            link.requireToolTip("Open the WireZap project page in your web browser");
            assertTrue(executeInEdt(() -> link.target().isFocusable()));
            link.focus().pressAndReleaseKeys(KeyEvent.VK_SPACE);
            robot().waitForIdle();
            assertEquals(List.of("https://github.com/YurilLAB/WireZap"), opened);
        } finally {
            executeInEdt(window::dispose);
        }
    }

    @Test
    void aboutDialogShowsEveryParagraphInFullAndFitsTheScreen() throws Exception {
        // The default WireZap theme's fonts are where the fixed panel size cut off the text.
        var previousLaf = UIManager.getLookAndFeel();
        executeInEdt(() -> UIManager.setLookAndFeel(new WireZapLightLaf()));
        var about = executeInEdt(() -> new AboutDialog(null, false));
        try {
            executeInEdt(() -> about.setVisible(true));
            robot().waitForIdle();
            var panel =
                    (AboutPanel)
                            robot().finder()
                                    .find(about, component -> component instanceof AboutPanel);
            executeInEdt(
                    () -> {
                        var screen = about.getGraphicsConfiguration().getBounds();
                        assertTrue(
                                about.getHeight() <= screen.height, about.getBounds().toString());
                        // The panel is never squeezed below the height its text needs.
                        assertTrue(
                                panel.getHeight() >= panel.getPreferredSize().height,
                                panel.getSize() + " < " + panel.getPreferredSize());
                        for (String name :
                                new String[] {
                                    "lblDisclaimer", "lblCopyrightDetail", "lblOtherCopyright"
                                }) {
                            var paragraph = (JLabel) find(panel, name);
                            var view = (View) paragraph.getClientProperty(BasicHTML.propertyKey);
                            view.setSize(paragraph.getWidth(), 0);
                            assertTrue(
                                    view.getPreferredSpan(View.Y_AXIS) <= paragraph.getHeight() + 1,
                                    name + " is cut off");
                            assertTrue(
                                    paragraph.getY() + paragraph.getHeight()
                                            <= panel.getHeight() - panel.getInsets().bottom,
                                    name + " runs past the panel");
                        }
                    });
        } finally {
            executeInEdt(about::dispose);
            executeInEdt(() -> UIManager.setLookAndFeel(previousLaf));
        }
    }

    private static Component find(Container root, String name) {
        for (Component child : root.getComponents()) {
            if (name.equals(child.getName())) {
                return child;
            }
            if (child instanceof Container container) {
                Component found = find(container, name);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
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
