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

import com.formdev.flatlaf.FlatClientProperties;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Insets;
import java.awt.KeyboardFocusManager;
import java.awt.Rectangle;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.beans.PropertyChangeEvent;
import java.beans.PropertyChangeListener;
import java.io.IOException;
import java.io.StringReader;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JToggleButton;
import javax.swing.JToolBar;
import javax.swing.SwingUtilities;
import javax.swing.ToolTipManager;
import javax.swing.plaf.basic.BasicHTML;
import javax.swing.text.BadLocationException;
import javax.swing.text.html.HTMLEditorKit;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.control.Control.Mode;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.utils.DisplayUtils;
import org.zaproxy.zap.utils.Stats;

public class MainToolbarPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private static final Logger LOGGER = LogManager.getLogger(MainToolbarPanel.class);

    private JToolBar toolbar = null;
    private JScrollPane scrollPane;
    private transient PropertyChangeListener toolbarFocusListener;

    private JComboBox<String> modeSelect = null;
    private JButton btnNew = null;
    private JButton btnOpen = null;
    private JButton btnSave = null;
    private JButton btnSnapshot = null;
    private JButton btnSession = null;
    private JButton btnOptions = null;

    public MainToolbarPanel() {
        super();
        initialise();
    }

    public void initialise() {
        if (scrollPane != null) {
            return;
        }
        setLayout(new BorderLayout());
        scrollPane =
                new JScrollPane(
                        getToolbar(),
                        JScrollPane.VERTICAL_SCROLLBAR_NEVER,
                        JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        scrollPane.setBorder(BorderFactory.createEmptyBorder());
        scrollPane.setViewportBorder(BorderFactory.createEmptyBorder());
        scrollPane.getHorizontalScrollBar().setUnitIncrement(DisplayUtils.getScaledSize(24));
        add(scrollPane, BorderLayout.CENTER);

        JLabel wordmark = new JLabel(Constant.messages.getString("wirezap.desktop.name"));
        wordmark.putClientProperty(FlatClientProperties.STYLE_CLASS, "wirezapWordmark");
        int gap = DisplayUtils.getScaledSize(8);
        wordmark.setBorder(BorderFactory.createEmptyBorder(0, gap, 0, gap));
        toolbar.add(wordmark);
        toolbar.add(getModeSelect());
        toolbar.addSeparator();
        toolbar.add(getBtnNew());
        toolbar.add(getBtnOpen());
        toolbar.add(getBtnSave());
        toolbar.add(getBtnSnapshot());
        toolbar.add(getBtnSession());
        toolbar.add(getBtnOptions());

        toolbar.addSeparator();
    }

    @Override
    public Dimension getPreferredSize() {
        if (scrollPane == null || isPreferredSizeSet()) {
            return super.getPreferredSize();
        }
        Dimension preferred = toolbar.getPreferredSize();
        Insets insets = getInsets();
        int width = preferred.width + insets.left + insets.right;
        int height = preferred.height + insets.top + insets.bottom;
        // BorderLayout asks for the north panel's height before setting its new width.
        if (getParent() != null && getParent().getWidth() > 0) {
            Insets parentInsets = getParent().getInsets();
            int available = getParent().getWidth() - parentInsets.left - parentInsets.right;
            if (width > available) {
                height += scrollPane.getHorizontalScrollBar().getPreferredSize().height;
            }
        }
        return new Dimension(width, height);
    }

    @Override
    public void addNotify() {
        super.addNotify();
        if (toolbarFocusListener == null) {
            toolbarFocusListener = this::scrollToFocusedControl;
            KeyboardFocusManager.getCurrentKeyboardFocusManager()
                    .addPropertyChangeListener("focusOwner", toolbarFocusListener);
        }
    }

    @Override
    public void removeNotify() {
        if (toolbarFocusListener != null) {
            KeyboardFocusManager.getCurrentKeyboardFocusManager()
                    .removePropertyChangeListener("focusOwner", toolbarFocusListener);
            toolbarFocusListener = null;
        }
        super.removeNotify();
    }

    private void scrollToFocusedControl(PropertyChangeEvent event) {
        if (event.getNewValue() instanceof Component focused
                && SwingUtilities.isDescendingFrom(focused, toolbar)) {
            Rectangle target =
                    SwingUtilities.convertRectangle(
                            focused.getParent(), focused.getBounds(), toolbar);
            toolbar.scrollRectToVisible(target);
        }
    }

    private JToolBar getToolbar() {
        if (toolbar == null) {
            toolbar = new JToolBar();
            toolbar.setEnabled(true);
            toolbar.setFloatable(false);
            toolbar.setRollover(true);
            toolbar.setName("Main Toolbar");
            toolbar.putClientProperty(FlatClientProperties.STYLE_CLASS, "wirezapMain");
            toolbar.putClientProperty(FlatClientProperties.STYLE, "focusableButtons: true");
            int inset = DisplayUtils.getScaledSize(5);
            toolbar.setBorder(BorderFactory.createEmptyBorder(inset, inset, inset, inset));
        }
        return toolbar;
    }

    /**
     * Adds the given component to the tool bar.
     *
     * <p>The icons of the buttons ({@code JButton} and {@code JToggleButton}) added are
     * automatically scaled.
     *
     * @param component the component to add.
     * @throws IllegalArgumentException if the component is {@code null}.
     * @since 2.6.0
     * @see DisplayUtils#scaleIcon(JButton)
     * @see DisplayUtils#scaleIcon(JToggleButton)
     */
    public void addToolBarComponent(Component component) {
        validateComponentNonNull(component);

        if (component instanceof JButton) {
            addButton((JButton) component);
        } else if (component instanceof JToggleButton) {
            addButton((JToggleButton) component);
        } else {
            getToolbar().add(component);
            revalidateAndRepaintToolbar();
        }
    }

    /**
     * Validates that the given component is non-{@code null}.
     *
     * @param component the component to validate.
     * @throws IllegalArgumentException if the component is {@code null}.
     */
    private void validateComponentNonNull(Component component) {
        if (component == null) {
            throw new IllegalArgumentException("The component must not be null.");
        }
    }

    private void revalidateAndRepaintToolbar() {
        getToolbar().revalidate();
        getToolbar().repaint();
        // The scroll pane is a validation root. A new add-on button may also change our height.
        revalidate();
    }

    /**
     * Removes the given component to the tool bar.
     *
     * @param component the component to remove.
     * @throws IllegalArgumentException if the component is {@code null}.
     * @since 2.6.0
     */
    public void removeToolBarComponent(Component component) {
        validateComponentNonNull(component);

        getToolbar().remove(component);
        revalidateAndRepaintToolbar();
    }

    public void addButton(JButton button) {
        DisplayUtils.scaleIcon(button);
        getToolbar().add(button);
        revalidateAndRepaintToolbar();
    }

    public void removeButton(JButton button) {
        removeToolBarComponent(button);
    }

    public void addButton(JToggleButton button) {
        DisplayUtils.scaleIcon(button);
        getToolbar().add(button);
        revalidateAndRepaintToolbar();
    }

    public void removeButton(JToggleButton button) {
        removeToolBarComponent(button);
    }

    public void addSeparator() {
        getToolbar().addSeparator();
        revalidateAndRepaintToolbar();
    }

    public void addSeparator(JToolBar.Separator separator) {
        getToolbar().add(separator);
        revalidateAndRepaintToolbar();
    }

    public void removeSeparator(JToolBar.Separator separator) {
        removeToolBarComponent(separator);
    }

    /**
     * Returns the text of a Swing HTML string, with line breaks as spaces, or the string itself if
     * it is not HTML.
     */
    static String plainText(String text) {
        if (!BasicHTML.isHTMLString(text)) {
            return text;
        }
        var kit = new HTMLEditorKit();
        var document = kit.createDefaultDocument();
        try {
            kit.read(new StringReader(text), document, 0);
            return document.getText(0, document.getLength()).replaceAll("\\s+", " ").strip();
        } catch (IOException | BadLocationException e) {
            return text.replaceAll("<[^>]*>", " ").replaceAll("\\s+", " ").strip();
        }
    }

    private JComboBox<String> getModeSelect() {
        if (modeSelect == null) {
            modeSelect = new JComboBox<>();
            modeSelect.addItem(Constant.messages.getString("view.toolbar.mode.safe.select"));
            modeSelect.addItem(Constant.messages.getString("view.toolbar.mode.protect.select"));
            modeSelect.addItem(Constant.messages.getString("view.toolbar.mode.standard.select"));
            modeSelect.addItem(Constant.messages.getString("view.toolbar.mode.attack.select"));

            String tooltip = Constant.messages.getString("view.toolbar.mode.tooltip");
            modeSelect.setToolTipText(tooltip);
            // Screen readers read markup aloud, so give them a short name and the tooltip's text.
            var accessible = modeSelect.getAccessibleContext();
            accessible.setAccessibleName(Constant.messages.getString("wirezap.toolbar.mode.name"));
            accessible.setAccessibleDescription(plainText(tooltip));
            // Increase the time the tooltip is displayed, to give people a chance to read it!
            ToolTipManager.sharedInstance().setDismissDelay(12000);
            ToolTipManager.sharedInstance().registerComponent(modeSelect);

            // Control wont have finished initialising yet, so get from the params
            Mode mode =
                    Mode.valueOf(Model.getSingleton().getOptionsParam().getViewParam().getMode());
            switch (mode) {
                case safe:
                    modeSelect.setSelectedIndex(0);
                    break;
                case protect:
                    modeSelect.setSelectedIndex(1);
                    break;
                case standard:
                    modeSelect.setSelectedIndex(2);
                    break;
                case attack:
                    modeSelect.setSelectedIndex(3);
                    break;
            }

            modeSelect.addActionListener(
                    new java.awt.event.ActionListener() {
                        @Override
                        public void actionPerformed(java.awt.event.ActionEvent e) {
                            Mode mode = null;
                            switch (modeSelect.getSelectedIndex()) {
                                case 0:
                                    mode = Mode.safe;
                                    break;
                                case 1:
                                    mode = Mode.protect;
                                    break;
                                case 2:
                                    mode = Mode.standard;
                                    break;
                                case 3:
                                    mode = Mode.attack;
                                    break;
                                default:
                                    return; // Not recognised
                            }
                            Control.getSingleton().setMode(mode);
                            View.getSingleton().getMainFrame().getMainMenuBar().setMode(mode);
                            Stats.incCounter(
                                    "stats.ui.maintoolbar.dropdown.mode." + mode.toString());
                        }
                    });
        }
        return modeSelect;
    }

    public void setMode(final Mode mode) {
        SwingUtilities.invokeLater(
                new Runnable() {
                    @Override
                    public void run() {
                        getModeSelect()
                                .setSelectedItem(
                                        Constant.messages.getString(
                                                "view.toolbar.mode." + mode.name() + ".select"));
                    }
                });
    }

    private JButton getBtnNew() {
        if (btnNew == null) {
            btnNew = new JButton();
            btnNew.setIcon(SessionToolbarIcon.NEW);
            btnNew.setToolTipText(Constant.messages.getString("menu.file.newSession"));
            btnNew.getAccessibleContext()
                    .setAccessibleName(Constant.messages.getString("menu.file.newSession"));

            btnNew.addActionListener(
                    new java.awt.event.ActionListener() {

                        @Override
                        public void actionPerformed(java.awt.event.ActionEvent e) {
                            Stats.incCounter("stats.ui.maintoolbar.button.new");
                            try {
                                Control.getSingleton().getMenuFileControl().newSession(true);
                            } catch (Exception ex) {
                                LOGGER.error(ex.getMessage(), ex);
                                View.getSingleton()
                                        .showWarningDialog(
                                                Constant.messages.getString(
                                                        "menu.file.newSession.error"));
                            }
                        }
                    });
        }
        return btnNew;
    }

    private JButton getBtnOpen() {
        if (btnOpen == null) {
            btnOpen = new JButton();
            btnOpen.setIcon(SessionToolbarIcon.OPEN);
            btnOpen.setToolTipText(Constant.messages.getString("menu.file.openSession"));
            btnOpen.getAccessibleContext()
                    .setAccessibleName(Constant.messages.getString("menu.file.openSession"));

            btnOpen.addActionListener(
                    new java.awt.event.ActionListener() {

                        @Override
                        public void actionPerformed(java.awt.event.ActionEvent e) {
                            Stats.incCounter("stats.ui.maintoolbar.button.open");
                            try {
                                Control.getSingleton().getMenuFileControl().openSession();
                            } catch (Exception ex) {
                                LOGGER.error(ex.getMessage(), ex);
                                View.getSingleton()
                                        .showWarningDialog(
                                                Constant.messages.getString(
                                                        "menu.file.openSession.error"));
                            }
                        }
                    });
        }
        return btnOpen;
    }

    private JButton getBtnSave() {
        if (btnSave == null) {
            btnSave = new JButton();
            btnSave.setIcon(SessionToolbarIcon.SAVE);
            btnSave.setToolTipText(Constant.messages.getString("menu.file.persistSession"));
            btnSave.getAccessibleContext()
                    .setAccessibleName(Constant.messages.getString("menu.file.persistSession"));

            btnSave.addActionListener(
                    new java.awt.event.ActionListener() {

                        @Override
                        public void actionPerformed(java.awt.event.ActionEvent e) {
                            Stats.incCounter("stats.ui.mainstoolbar.button.persist");
                            try {
                                if (Model.getSingleton().getSession().isNewState()) {
                                    Control.getSingleton().getMenuFileControl().saveAsSession();
                                } else {
                                    View.getSingleton()
                                            .showWarningDialog(
                                                    Constant.messages.getString(
                                                            "menu.file.sessionExists.error"));
                                }
                            } catch (Exception ex) {
                                LOGGER.error(ex.getMessage(), ex);
                                View.getSingleton()
                                        .showWarningDialog(
                                                Constant.messages.getString(
                                                        "menu.file.persistSession.error"));
                            }
                        }
                    });
        }
        return btnSave;
    }

    private JButton getBtnSnapshot() {
        if (btnSnapshot == null) {
            btnSnapshot = new JButton();
            btnSnapshot.setIcon(SessionToolbarIcon.SNAPSHOT);
            btnSnapshot.setToolTipText(Constant.messages.getString("menu.file.snapshotSession"));
            btnSnapshot
                    .getAccessibleContext()
                    .setAccessibleName(Constant.messages.getString("menu.file.snapshotSession"));

            btnSnapshot.addActionListener(
                    new java.awt.event.ActionListener() {

                        @Override
                        public void actionPerformed(java.awt.event.ActionEvent e) {
                            Stats.incCounter("stats.ui.maintoolbar.button.snapshot");
                            try {
                                if (Model.getSingleton().getSession().isNewState()) {
                                    View.getSingleton()
                                            .showWarningDialog(
                                                    Constant.messages.getString(
                                                            "menu.file.sessionNotExist.error"));
                                } else {
                                    Control.getSingleton().getMenuFileControl().saveSnapshot();
                                }
                            } catch (Exception ex) {
                                LOGGER.error(ex.getMessage(), ex);
                                View.getSingleton()
                                        .showWarningDialog(
                                                Constant.messages.getString(
                                                        "menu.file.persistSession.error"));
                            }
                        }
                    });
        }
        return btnSnapshot;
    }

    private JButton getBtnSession() {
        if (btnSession == null) {
            btnSession = new JButton();
            btnSession.setIcon(SessionToolbarIcon.PROPERTIES);
            btnSession.setToolTipText(Constant.messages.getString("menu.file.sessionProperties"));
            btnSession
                    .getAccessibleContext()
                    .setAccessibleName(Constant.messages.getString("menu.file.sessionProperties"));

            btnSession.addActionListener(
                    new java.awt.event.ActionListener() {

                        @Override
                        public void actionPerformed(java.awt.event.ActionEvent e) {
                            Control.getSingleton().getMenuFileControl().properties();
                            Stats.incCounter("stats.ui.maintoolbar.button.session");
                        }
                    });
        }
        return btnSession;
    }

    private JButton getBtnOptions() {
        if (btnOptions == null) {
            btnOptions = new JButton();
            btnOptions.setToolTipText(Constant.messages.getString("menu.tools.options"));
            btnOptions
                    .getAccessibleContext()
                    .setAccessibleName(Constant.messages.getString("menu.tools.options"));
            btnOptions.setIcon(SessionToolbarIcon.OPTIONS);
            btnOptions.addActionListener(
                    new ActionListener() {
                        @Override
                        public void actionPerformed(ActionEvent e) {
                            Control.getSingleton().getMenuToolsControl().options();
                            Stats.incCounter("stats.ui.maintoolbar.button.options");
                        }
                    });
        }
        return btnOptions;
    }

    public void sessionChanged(Session session) {
        if (session != null) {
            this.getBtnSave().setEnabled(session.isNewState());
            this.getBtnSnapshot().setEnabled(!session.isNewState());
        }
    }
}
