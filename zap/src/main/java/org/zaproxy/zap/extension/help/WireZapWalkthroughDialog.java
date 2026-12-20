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
package org.zaproxy.zap.extension.help;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.KeyEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JRootPane;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter;
import org.jdesktop.swingx.JXPanel;
import org.jdesktop.swingx.ScrollableSizeHint;
import org.jdesktop.swingx.WrapLayout;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.view.QuietRootPane;

/** An offline practice window. Its controls operate only on the current example. */
@SuppressWarnings("serial")
final class WireZapWalkthroughDialog extends JDialog {

    private final List<WalkthroughStep> steps = WalkthroughStep.steps();
    private final JLabel progress = new JLabel();
    private final JComboBox<String> stepPicker = new JComboBox<>();
    private final JTextArea location = text("location");
    private final JTextArea instruction = text("instruction");
    private final JTextArea preview = text("preview");
    private final JLabel previewLabel = new JLabel();
    private final JButton action = new JButton();
    private final FlowLayout actionLayout = new FlowLayout(FlowLayout.LEADING);
    private final JPanel spotlight = new JPanel(actionLayout);
    private final JButton back = button("back");
    private final JButton next = button("next");
    private final JButton restart = button("restart");
    private final JScrollPane scroll;
    private int index;

    /**
     * Creates a root pane whose layered pane screen readers skip, so they do not say "layered pane"
     * when focus enters the dialog.
     */
    @Override
    protected JRootPane createRootPane() {
        return new QuietRootPane();
    }

    WireZapWalkthroughDialog(Window owner) {
        super(owner, msg("title"), ModalityType.DOCUMENT_MODAL);
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        var content = new JPanel(new BorderLayout(0, 8));
        content.setBorder(BorderFactory.createEmptyBorder(12, 14, 10, 14));
        setContentPane(content);

        progress.setName("wirezap.walkthrough.progress");
        stepPicker.setName("wirezap.walkthrough.picker");
        stepPicker.getAccessibleContext().setAccessibleName(msg("picker"));
        stepPicker.setToolTipText(msg("picker"));
        stepPicker.setMaximumRowCount(6);
        for (var step : steps) {
            stepPicker.addItem(
                    Constant.messages.getString(
                            "wirezap.walkthrough.choice",
                            stepPicker.getItemCount() + 1,
                            step.control()));
        }
        stepPicker.addActionListener(
                event -> {
                    int selected = stepPicker.getSelectedIndex();
                    if (selected >= 0 && selected != index) {
                        showStep(selected);
                    }
                });
        var header = new JPanel(new BorderLayout(8, 0));
        progress.setLabelFor(stepPicker);
        header.add(progress, BorderLayout.LINE_START);
        header.add(stepPicker, BorderLayout.CENTER);
        content.add(header, BorderLayout.PAGE_START);

        var body = new JXPanel(new GridBagLayout());
        body.setScrollableWidthHint(ScrollableSizeHint.FIT);
        body.setScrollableHeightHint(ScrollableSizeHint.NONE);
        var row = new GridBagConstraints();
        row.gridx = 0;
        row.weightx = 1;
        row.fill = GridBagConstraints.HORIZONTAL;
        row.anchor = GridBagConstraints.FIRST_LINE_START;
        row.insets = new Insets(0, 0, 8, 0);
        location.setFont(
                location.getFont().deriveFont(Font.BOLD, location.getFont().getSize2D() * 1.2f));
        location.getAccessibleContext().setAccessibleName(msg("location"));
        body.add(location, row);
        body.add(instruction, row);
        action.setName("wirezap.walkthrough.action");
        action.addActionListener(event -> practice());
        var outline = BorderFactory.createLineBorder(progress.getForeground(), 2);
        spotlight.setBorder(BorderFactory.createTitledBorder(outline, msg("spotlight")));
        spotlight.add(action);
        spotlight.addComponentListener(
                new ComponentAdapter() {
                    @Override
                    public void componentResized(ComponentEvent event) {
                        updateControlLabel();
                    }
                });
        action.addPropertyChangeListener("font", event -> updateControlLabel());
        body.add(spotlight, row);
        previewLabel.setLabelFor(preview);
        body.add(previewLabel, row);
        row.weighty = 1;
        body.add(preview, row);
        scroll = new JScrollPane(body);
        scroll.setBorder(null);
        content.add(scroll, BorderLayout.CENTER);

        var footer = new JPanel(new BorderLayout());
        var hint = text("hint");
        hint.setText(msg("hint"));
        getAccessibleContext().setAccessibleDescription(msg("hint"));
        footer.add(hint, BorderLayout.PAGE_START);
        var navigation = new JPanel(new WrapLayout(FlowLayout.TRAILING));
        navigation.addComponentListener(
                new ComponentAdapter() {
                    @Override
                    public void componentResized(ComponentEvent event) {
                        navigation.revalidate();
                    }
                });
        var close = button("close");
        close.addActionListener(event -> dispose());
        restart.addActionListener(event -> showStep(0));
        back.addActionListener(event -> showStep(index - 1));
        next.addActionListener(
                event -> {
                    if (index + 1 == steps.size()) {
                        dispose();
                    } else {
                        showStep(index + 1);
                    }
                });
        navigation.add(close);
        navigation.add(restart);
        navigation.add(back);
        navigation.add(next);
        footer.add(navigation, BorderLayout.PAGE_END);
        content.add(footer, BorderLayout.PAGE_END);
        getRootPane().setDefaultButton(next);
        getRootPane()
                .registerKeyboardAction(
                        event -> dispose(),
                        KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        addWindowListener(
                new WindowAdapter() {
                    @Override
                    public void windowOpened(WindowEvent event) {
                        action.requestFocusInWindow();
                    }
                });
        showStep(0);

        var screen = getGraphicsConfiguration();
        var bounds = screen.getBounds();
        var insets = Toolkit.getDefaultToolkit().getScreenInsets(screen);
        int em = Math.max(12, progress.getFont().getSize());
        setSize(
                new Dimension(
                        Math.min(48 * em, bounds.width - insets.left - insets.right),
                        Math.min(39 * em, bounds.height - insets.top - insets.bottom)));
        setLocationRelativeTo(owner);
    }

    private static String msg(String key) {
        return Constant.messages.getString("wirezap.walkthrough." + key);
    }

    private static JTextArea text(String name) {
        var area = new JTextArea();
        area.setName("wirezap.walkthrough." + name);
        area.setEditable(false);
        // Keep Tab on the controls. The focused practice button describes this text.
        area.setFocusable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setBorder(null);
        area.setOpaque(false);
        area.setFont(UIManager.getFont("Label.font"));
        area.setForeground(UIManager.getColor("Label.foreground"));
        return area;
    }

    private static JButton button(String key) {
        var button = new JButton(msg(key));
        button.setName("wirezap.walkthrough." + key);
        return button;
    }

    private void showStep(int position) {
        index = position;
        stepPicker.setSelectedIndex(index);
        var step = steps.get(index);
        progress.setText(
                Constant.messages.getString(
                        "wirezap.walkthrough.progress", index + 1, steps.size()));
        instruction.setText(step.instruction());
        instruction.getAccessibleContext().setAccessibleName(step.control());
        preview.getHighlighter().removeAllHighlights();
        preview.setText(step.preview());
        preview.setCaretPosition(0);
        String caption = msg("preview");
        if (!step.selection().isEmpty()) {
            int start = step.preview().indexOf(step.selection());
            if (start >= 0) {
                // Paint the practice range without claiming the desktop's primary selection.
                Color ink = preview.getForeground();
                var tint = new Color(ink.getRed(), ink.getGreen(), ink.getBlue(), 58);
                try {
                    preview.getHighlighter()
                            .addHighlight(
                                    start,
                                    start + step.selection().length(),
                                    new DefaultHighlighter.DefaultHighlightPainter(tint));
                } catch (BadLocationException e) {
                    throw new IllegalStateException(e);
                }
                caption =
                        Constant.messages.getString(
                                "wirezap.walkthrough.selection", step.selection());
            }
        }
        previewLabel.setText(caption);
        preview.getAccessibleContext().setAccessibleName(caption);
        updateControlLabel();
        action.setToolTipText(step.control());
        action.getAccessibleContext()
                .setAccessibleDescription(
                        Constant.messages.getString(
                                "wirezap.walkthrough.description",
                                progress.getText(),
                                step.location(),
                                step.instruction(),
                                caption,
                                step.preview()));
        action.setEnabled(true);
        back.setEnabled(index > 0);
        boolean last = index == steps.size() - 1;
        restart.setVisible(last);
        next.setText(msg(last ? "finish" : "next"));
        next.getAccessibleContext().setAccessibleDescription(null);
        scroll.getVerticalScrollBar().setValue(0);
        if (!stepPicker.isFocusOwner()) {
            action.requestFocusInWindow();
        }
    }

    private void updateControlLabel() {
        var step = steps.get(index);
        var outer = spotlight.getInsets();
        int available =
                spotlight.getWidth() - outer.left - outer.right - 2 * actionLayout.getHgap();
        // Show the full control name in the wrapping menu path when the button cannot fit it.
        action.setText(step.control());
        boolean compact = spotlight.getWidth() > 0 && action.getPreferredSize().width > available;
        if (compact) {
            action.setText(msg("try"));
        }
        action.getAccessibleContext()
                .setAccessibleName(
                        compact
                                ? Constant.messages.getString(
                                        "wirezap.walkthrough.compactName",
                                        action.getText(),
                                        step.control())
                                : step.control());
        String path =
                compact ? WalkthroughStep.path(step.location(), step.control()) : step.location();
        if (!path.equals(location.getText())) {
            location.setText(path);
        }
    }

    private void practice() {
        var step = steps.get(index);
        preview.getHighlighter().removeAllHighlights();
        previewLabel.setText(msg("result"));
        preview.getAccessibleContext().setAccessibleName(msg("result"));
        preview.setText(step.result());
        preview.setCaretPosition(0);
        action.setEnabled(false);
        next.getAccessibleContext().setAccessibleDescription(step.result());
        next.requestFocusInWindow();
        // Wrapped text has its final height after Swing lays out the new result.
        SwingUtilities.invokeLater(
                () -> {
                    if (isShowing() && !action.isEnabled()) {
                        int height =
                                Math.min(preview.getHeight(), scroll.getViewport().getHeight());
                        preview.scrollRectToVisible(new Rectangle(0, 0, 1, height));
                    }
                });
    }
}
