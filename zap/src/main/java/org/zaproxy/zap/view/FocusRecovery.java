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

import java.awt.Component;
import java.awt.EventQueue;
import java.awt.Window;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;

/**
 * Gives a window a focus owner when it gains focus without one.
 *
 * <p>When a window gains focus, Swing restores focus to the component that last had it, or to the
 * window's initial component. If that fails, for example because the component was chosen before
 * the window was laid out and is no longer showing, the window keeps no focus owner. Keyboard and
 * screen reader users then reach no control until they click. This falls back to the window's
 * default component.
 *
 * @since 2.18.0
 */
public final class FocusRecovery {

    private FocusRecovery() {}

    /**
     * Installs the fallback on the given window.
     *
     * @param window the window that should always have a focus owner while it is focused.
     */
    public static void install(Window window) {
        window.addWindowFocusListener(
                new WindowAdapter() {
                    @Override
                    public void windowGainedFocus(WindowEvent e) {
                        // Swing restores the previous focus owner after the listeners run, and
                        // queues that change, so check once the queued change is done.
                        EventQueue.invokeLater(() -> EventQueue.invokeLater(() -> recover(window)));
                    }
                });
    }

    private static void recover(Window window) {
        if (!window.isFocused() || window.getFocusOwner() != null) {
            return;
        }
        Component target = window.getFocusTraversalPolicy().getDefaultComponent(window);
        if (target != null) {
            target.requestFocusInWindow();
        }
    }
}
