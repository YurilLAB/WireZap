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

import static org.junit.jupiter.api.Assertions.assertSame;

import java.awt.KeyboardFocusManager;
import java.awt.event.WindowEvent;
import java.util.concurrent.Callable;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JTextField;
import org.assertj.swing.timing.Condition;
import org.assertj.swing.timing.Pause;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.zaproxy.testutils.AbstractGuiTest;

/** GUI tests for {@link FocusRecovery}. */
class FocusRecoveryGuiTest extends AbstractGuiTest {

    private JFrame frame;
    private JButton first;
    private JTextField other;

    @BeforeEach
    void showFrame() {
        executeInEdt(
                () -> {
                    frame = new JFrame("Focus recovery");
                    first = new JButton("First");
                    other = new JTextField(10);
                    var content = new JPanel();
                    content.add(first);
                    content.add(other);
                    frame.setContentPane(content);
                    frame.pack();
                    FocusRecovery.install(frame);
                    frame.setVisible(true);
                });
        // A newly shown window gets focus, even without a window manager.
        waitFor("the frame to have a focus owner", () -> frame.getFocusOwner() != null);
    }

    @AfterEach
    void disposeFrame() {
        executeInEdt(() -> frame.dispose());
    }

    @Test
    void shouldFocusTheDefaultComponentWhenTheWindowGainsFocusWithoutAFocusOwner() {
        // The state a failed restore leaves: the window is focused, but no component is.
        executeInEdt(
                () ->
                        KeyboardFocusManager.getCurrentKeyboardFocusManager()
                                .clearGlobalFocusOwner());
        waitFor(
                "the focus owner to clear",
                () -> frame.isFocused() && frame.getFocusOwner() == null);

        gainFocus();

        waitFor("the default button to have focus", () -> frame.getFocusOwner() == first);
    }

    @Test
    void shouldKeepTheFocusOwnerThatSwingRestored() {
        executeInEdt(() -> other.requestFocusInWindow());
        waitFor("the text field to have focus", () -> frame.getFocusOwner() == other);

        gainFocus();
        robot().waitForIdle();

        assertSame(other, executeInEdt(frame::getFocusOwner));
    }

    private void gainFocus() {
        // Without a window manager focus does not move between windows, so deliver the event.
        executeInEdt(
                () -> {
                    var event = new WindowEvent(frame, WindowEvent.WINDOW_GAINED_FOCUS);
                    for (var listener : frame.getWindowFocusListeners()) {
                        listener.windowGainedFocus(event);
                    }
                });
    }

    private static void waitFor(String description, Callable<Boolean> check) {
        Pause.pause(
                new Condition(description) {
                    @Override
                    public boolean test() {
                        return executeInEdt(check);
                    }
                },
                5000);
    }
}
