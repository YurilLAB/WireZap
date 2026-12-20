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

import javax.accessibility.AccessibleContext;
import javax.accessibility.AccessibleRole;
import javax.swing.JLayeredPane;
import javax.swing.JRootPane;

/**
 * A window root pane whose layered pane assistive technologies see as a plain panel.
 *
 * <p>Every Swing window keeps its content in a layered pane. Orca, the Linux screen reader, says
 * "layered pane" whenever focus enters a window, because it skips that role only on the desktop.
 * Screen readers skip a panel without a name, so the window's controls are read without it.
 */
public class QuietRootPane extends JRootPane {

    private static final long serialVersionUID = 1L;

    /** Constructs an opaque root pane, as a window creates by default. */
    public QuietRootPane() {
        setOpaque(true);
    }

    @Override
    protected JLayeredPane createLayeredPane() {
        JLayeredPane pane = new PlainLayeredPane();
        pane.setName(getName() + ".layeredPane");
        return pane;
    }

    private static final class PlainLayeredPane extends JLayeredPane {

        private static final long serialVersionUID = 1L;

        @Override
        public AccessibleContext getAccessibleContext() {
            if (accessibleContext == null) {
                accessibleContext = new AccessiblePlainLayeredPane();
            }
            return accessibleContext;
        }

        private final class AccessiblePlainLayeredPane extends AccessibleJLayeredPane {

            private static final long serialVersionUID = 1L;

            @Override
            public AccessibleRole getAccessibleRole() {
                return AccessibleRole.PANEL;
            }
        }
    }
}
