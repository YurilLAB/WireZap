/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2010 The ZAP Development Team
 * Changes made for WireZap are copyright The WireZap Development Team.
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

import java.awt.Frame;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.HeadlessException;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.AbstractDialog;
import org.zaproxy.zap.utils.DisplayUtils;

public class AboutDialog extends AbstractDialog {

    private static final long serialVersionUID = 1L;

    /**
     * Constructs an {@code AboutDialog} with no owner and not modal.
     *
     * @throws HeadlessException when {@code GraphicsEnvironment.isHeadless()} returns {@code true}
     */
    public AboutDialog() {
        this(null, false);
    }

    /**
     * Constructs an {@code AboutDialog} with the given owner and whether or not it's modal.
     *
     * @param owner the {@code Frame} from which the dialog is displayed
     * @param modal {@code true} if the dialogue should be modal, {@code false} otherwise
     * @throws HeadlessException when {@code GraphicsEnvironment.isHeadless()} returns {@code true}
     * @see org.zaproxy.zap.view.AboutPanel
     */
    public AboutDialog(Frame owner, boolean modal) {
        super(owner, modal);

        JPanel mainPanel = new JPanel();
        mainPanel.setLayout(new GridBagLayout());

        GridBagConstraints gbcPanel = new GridBagConstraints();
        GridBagConstraints gbcButtons = new GridBagConstraints();

        gbcPanel.gridx = 0;
        gbcPanel.gridy = 0;
        gbcPanel.insets = new Insets(0, 0, 0, 0);
        gbcPanel.fill = GridBagConstraints.BOTH;
        gbcPanel.anchor = GridBagConstraints.NORTHWEST;
        gbcPanel.weightx = 1.0D;
        gbcPanel.weighty = 1.0D;
        gbcPanel.gridwidth = 2;

        gbcButtons.gridx = 1;
        gbcButtons.gridy = 1;
        gbcButtons.insets = new Insets(2, 2, 2, 2);
        gbcButtons.anchor = GridBagConstraints.SOUTHEAST;

        // The panel is as tall as its text. On a small screen it scrolls instead of cutting it off.
        var scroll =
                new JScrollPane(
                        new AboutPanel(),
                        JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                        JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.getVerticalScrollBar().setUnitIncrement(DisplayUtils.getScaledSize(16));
        mainPanel.add(scroll, gbcPanel);

        JButton btnOk = new JButton();
        btnOk.setText(Constant.messages.getString("all.button.ok"));
        btnOk.addActionListener(e -> dispose());

        mainPanel.add(btnOk, gbcButtons);
        // Enter closes the dialog. The homepage link stays reachable with Tab.
        setDefaultButton(btnOk);
        addWindowListener(
                new WindowAdapter() {
                    @Override
                    public void windowOpened(WindowEvent event) {
                        btnOk.requestFocusInWindow();
                    }
                });

        this.setTitle(Constant.messages.getString("wirezap.desktop.name"));
        this.setContentPane(mainPanel);
        this.pack();
        var screen = getGraphicsConfiguration();
        var bounds = screen.getBounds();
        var insets = Toolkit.getDefaultToolkit().getScreenInsets(screen);
        int maxHeight = bounds.height - insets.top - insets.bottom;
        if (getHeight() > maxHeight) {
            // Leave room for the vertical scroll bar the shorter window needs.
            setSize(getWidth() + scroll.getVerticalScrollBar().getPreferredSize().width, maxHeight);
        }
    }
}
