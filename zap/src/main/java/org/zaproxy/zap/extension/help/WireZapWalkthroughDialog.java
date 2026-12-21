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

import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.Shape;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.event.ActionEvent;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.awt.geom.Area;
import java.awt.geom.RoundRectangle2D;
import java.util.List;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;
import java.util.function.Supplier;
import javax.swing.AbstractAction;
import javax.swing.Action;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JLayeredPane;
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JPanel;
import javax.swing.JRootPane;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.MenuSelectionManager;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.jdesktop.swingx.JXPanel;
import org.jdesktop.swingx.ScrollableSizeHint;
import org.jdesktop.swingx.WrapLayout;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.view.MainFooterPanel;
import org.zaproxy.zap.view.QuietRootPane;
import org.zaproxy.zap.view.ZapMenuItem;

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

    /** The first practice step inside the report review window. */
    static int firstReviewStep(List<WalkthroughStep> steps) {
        String review = Constant.messages.getString("wirezap.reportreview.title");
        for (int i = 0; i < steps.size(); i++) {
            if (review.equals(steps.get(i).location())) {
                return i;
            }
        }
        return 0;
    }

    /** Opens the practice window at its report redaction steps. */
    static WireZapWalkthroughDialog practiceRedaction(Window owner) {
        var dialog = new WireZapWalkthroughDialog(owner);
        dialog.showStep(firstReviewStep(dialog.steps));
        return dialog;
    }

    /**
     * The guided tour that Help > WireZap Walkthrough starts. It dims the real window except for
     * one part at a time and puts a callout beside that part. Clicks go through the dim to the
     * window, so each part can be tried in place; Show me does it instead. A stop whose part is not
     * in the window (an add-on removed, a panel closed) is skipped.
     */
    static final class Tour {

        private static final Logger LOGGER = LogManager.getLogger(Tour.class);
        private static final String KEY = "wirezap.tour.";

        /** How far the highlight reaches past the part, in pixels. */
        static final int PAD = 5;

        /** The space between the highlight and the callout, and the window's edge. */
        static final int GAP = 12;

        /** The tour's layer: over the window's content and title bar, under its popups. */
        static final Integer LAYER = JLayeredPane.MODAL_LAYER;

        private static final int DIM_ALPHA = 150;
        private static final int REFRESH_MS = 150;

        /**
         * A stop. {@code area} gives the part's bounds on screen, or null when it is not in the
         * window; a stop without {@code area} has a centred callout and nothing highlighted.
         */
        record Stop(
                String id,
                Supplier<Rectangle> area,
                Runnable showMe,
                BooleanSupplier done,
                String showMeKey) {

            Stop(String id, Supplier<Rectangle> area, Runnable showMe, BooleanSupplier done) {
                this(id, area, showMe, done, "showme");
            }

            String title() {
                return Constant.messages.getString(KEY + id + ".title");
            }

            String text() {
                return Constant.messages.getString(KEY + id + ".text");
            }

            String doneText() {
                String key = KEY + id + ".done";
                return Constant.messages.getString(
                        Constant.messages.containsKey(key) ? key : KEY + "done");
            }
        }

        private static Tour current;

        private final JRootPane root;
        private final List<Stop> stops;
        private final ComponentAdapter follow =
                new ComponentAdapter() {
                    @Override
                    public void componentResized(ComponentEvent event) {
                        tick();
                    }
                };
        private final Color accent = accent();
        private final Overlay overlay = new Overlay();
        private final Callout callout = new Callout();
        private final JLabel progress = new JLabel();
        private final JLabel title = new JLabel();
        private final JTextArea body = text("tour.text");
        private final JTextArea status = text("tour.status");
        private final JButton close = tourButton("close");
        private final JButton showMe = tourButton("showme");
        private final JButton back = tourButton("back");
        private final JButton next = tourButton("next");
        private final Timer refresh = new Timer(REFRESH_MS, event -> tick());
        private int index = -1;
        private Rectangle hole;
        private Pointer pointer;
        private boolean doneShown;
        private boolean doneAtStart;
        private boolean triedShowMe;
        private boolean open;

        Tour(JRootPane root, List<Stop> stops) {
            this.root = root;
            this.stops = stops;

            body.setName(KEY + "text");
            status.setName(KEY + "status");
            overlay.setName(KEY + "overlay");
            overlay.setLayout(null);
            overlay.setOpaque(false);
            overlay.add(callout);

            callout.setName(KEY + "callout");
            callout.setOpaque(false);
            callout.setLayout(new BorderLayout(0, 8));
            callout.setBorder(BorderFactory.createEmptyBorder(14, 16, 12, 16));
            callout.getAccessibleContext().setAccessibleName(tourMsg("name"));
            // Clicks on the callout's own background must not reach the window beneath it.
            callout.addMouseListener(new MouseAdapter() {});

            Font base = UIManager.getFont("Label.font");
            if (base == null) {
                base = progress.getFont();
            }
            progress.setName(KEY + "progress");
            progress.setFont(base.deriveFont(base.getSize2D() * 0.9f));
            title.setName(KEY + "title");
            title.setFont(base.deriveFont(Font.BOLD, base.getSize2D() * 1.25f));
            var head = new JPanel(new BorderLayout(0, 2));
            head.setOpaque(false);
            head.add(progress, BorderLayout.PAGE_START);
            head.add(title, BorderLayout.CENTER);
            callout.add(head, BorderLayout.PAGE_START);
            callout.add(body, BorderLayout.CENTER);

            status.setFont(base.deriveFont(Font.BOLD));
            var buttons = new JPanel(new FlowLayout(FlowLayout.TRAILING, 6, 0));
            buttons.setOpaque(false);
            buttons.add(showMe);
            buttons.add(back);
            buttons.add(next);
            var row = new JPanel(new BorderLayout(12, 0));
            row.setOpaque(false);
            row.add(close, BorderLayout.LINE_START);
            row.add(buttons, BorderLayout.LINE_END);
            var foot = new JPanel(new BorderLayout(0, 8));
            foot.setOpaque(false);
            foot.add(status, BorderLayout.PAGE_START);
            foot.add(row, BorderLayout.PAGE_END);
            callout.add(foot, BorderLayout.PAGE_END);

            close.addActionListener(event -> close());
            back.addActionListener(event -> show(index - 1, -1));
            next.addActionListener(event -> show(index + 1, 1));
            showMe.addActionListener(event -> showMe());
            var keys = callout.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT);
            keys.put(KeyStroke.getKeyStroke(KeyEvent.VK_LEFT, 0), "back");
            keys.put(KeyStroke.getKeyStroke(KeyEvent.VK_RIGHT, 0), "next");
            callout.getActionMap().put("back", action(() -> back.doClick(0)));
            callout.getActionMap().put("next", action(() -> next.doClick(0)));
        }

        /** Starts the tour over the given window, or returns to the one already running there. */
        static Tour start(JFrame frame) {
            if (current != null && current.open) {
                if (current.root == frame.getRootPane()) {
                    current.next.requestFocusInWindow();
                    return current;
                }
                current.close();
            }
            var tour = new Tour(frame.getRootPane(), stops(frame));
            current = tour;
            tour.open();
            return tour;
        }

        /** The tour running now, or null. */
        static Tour current() {
            return current != null && current.open ? current : null;
        }

        void open() {
            open = true;
            // Above the content and the title bar (where some looks and feels put the menu bar),
            // below menus and tooltips, so an open menu shows over the dim.
            JLayeredPane layers = root.getLayeredPane();
            layers.add(overlay, LAYER);
            fit();
            layers.addComponentListener(follow);
            root.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW)
                    .put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), KEY + "close");
            root.getActionMap().put(KEY + "close", action(this::close));
            refresh.start();
            show(0, 1);
        }

        void close() {
            if (!open) {
                return;
            }
            open = false;
            refresh.stop();
            MenuSelectionManager.defaultManager().clearSelectedPath();
            root.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW)
                    .remove(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0));
            root.getActionMap().remove(KEY + "close");
            JLayeredPane layers = root.getLayeredPane();
            layers.removeComponentListener(follow);
            layers.remove(overlay);
            layers.repaint();
            if (current == this) {
                current = null;
            }
        }

        boolean isOpen() {
            return open;
        }

        Stop stop() {
            return stops.get(index);
        }

        /** The highlighted area, in the window's coordinates, or null. */
        Rectangle hole() {
            return hole == null ? null : new Rectangle(hole);
        }

        JPanel callout() {
            return callout;
        }

        /** Moves to the first stop it can show from {@code position}, going {@code step} way. */
        void show(int position, int step) {
            int found = available(position, step);
            if (found < 0) {
                if (step > 0) {
                    close();
                }
                return;
            }
            MenuSelectionManager.defaultManager().clearSelectedPath();
            index = found;
            Stop stop = stops.get(index);
            doneShown = false;
            triedShowMe = false;
            // A part already in the state the stop asks for is not something the user just did.
            doneAtStart = isDone(stop);
            int shown = 0;
            int total = 0;
            for (int i = 0; i < stops.size(); i++) {
                if (isAvailable(stops.get(i))) {
                    total++;
                    if (i <= index) {
                        shown++;
                    }
                }
            }
            progress.setText(Constant.messages.getString(KEY + "progress", shown, total));
            title.setText(stop.title());
            body.setText(stop.text());
            status.setText("");
            status.setVisible(false);
            showMe.setVisible(stop.showMe() != null);
            showMe.setText(tourMsg(stop.showMeKey()));
            back.setEnabled(available(index - 1, -1) >= 0);
            next.setText(tourMsg(available(index + 1, 1) < 0 ? "finish" : "next"));
            callout.getAccessibleContext().setAccessibleName(stop.title());
            describe(null);
            layout();
            next.requestFocusInWindow();
        }

        private int available(int from, int step) {
            for (int i = from; i >= 0 && i < stops.size(); i += step) {
                if (isAvailable(stops.get(i))) {
                    return i;
                }
            }
            return -1;
        }

        private static boolean isAvailable(Stop stop) {
            return stop.area() == null || area(stop) != null;
        }

        private static Rectangle area(Stop stop) {
            try {
                return stop.area().get();
            } catch (RuntimeException e) {
                LOGGER.debug("Tour stop {} has no part: {}", stop.id(), e.getMessage());
                return null;
            }
        }

        /**
         * Screen readers read the stop, and any outcome first, as the Next button's description.
         */
        private void describe(String outcome) {
            String text = progress.getText() + ". " + title.getText() + ". " + body.getText();
            next.getAccessibleContext()
                    .setAccessibleDescription(outcome == null ? text : outcome + " " + text);
        }

        private void showMe() {
            Stop stop = stop();
            triedShowMe = true;
            try {
                stop.showMe().run();
            } catch (RuntimeException e) {
                LOGGER.warn("Tour stop {} could not show its part: {}", stop.id(), e.getMessage());
                String why = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                report(Constant.messages.getString(KEY + "failed", why));
                return;
            }
            tick();
        }

        private void report(String outcome) {
            status.setText(outcome);
            status.setVisible(true);
            describe(outcome);
            layout();
        }

        /** Follows the part as the window changes, and notices when the user has done the step. */
        void tick() {
            if (!open) {
                return;
            }
            if (!root.isShowing()) {
                close();
                return;
            }
            Stop stop = stop();
            if (!doneShown && stop.done() != null) {
                boolean done = isDone(stop);
                if (!done) {
                    doneAtStart = false;
                } else if (!doneAtStart || triedShowMe) {
                    doneShown = true;
                    report(stop.doneText());
                    return;
                }
            }
            layout();
        }

        private static boolean isDone(Stop stop) {
            if (stop.done() == null) {
                return false;
            }
            try {
                return stop.done().getAsBoolean();
            } catch (RuntimeException e) {
                return false;
            }
        }

        private void fit() {
            JLayeredPane layers = root.getLayeredPane();
            var all = new Rectangle(0, 0, layers.getWidth(), layers.getHeight());
            if (!all.equals(overlay.getBounds())) {
                overlay.setBounds(all);
            }
        }

        JComponent overlay() {
            return overlay;
        }

        private void layout() {
            fit();
            Stop stop = stop();
            Rectangle part = stop.area() == null ? null : area(stop);
            var area = new Rectangle(0, 0, overlay.getWidth(), overlay.getHeight());
            Rectangle now = null;
            if (part != null && overlay.isShowing()) {
                Point origin = overlay.getLocationOnScreen();
                now = new Rectangle(part);
                now.translate(-origin.x, -origin.y);
                now.grow(PAD, PAD);
                now = now.intersection(area);
                if (now.isEmpty()) {
                    now = null;
                }
            }
            int em = Math.max(12, body.getFont().getSize());
            Insets insets = callout.getInsets();
            int width =
                    Math.max(
                            30 * em,
                            close.getPreferredSize().width
                                    + showMe.getPreferredSize().width
                                    + back.getPreferredSize().width
                                    + next.getPreferredSize().width
                                    + insets.left
                                    + insets.right
                                    + 36);
            if (area.width > 0) {
                width = Math.min(width, Math.max(10 * em, area.width - 2 * GAP));
            }
            int inner = width - insets.left - insets.right;
            body.setSize(inner, Short.MAX_VALUE);
            status.setSize(inner, Short.MAX_VALUE);
            var size = new Dimension(width, callout.getPreferredSize().height);
            var bounds = new Rectangle(place(now, size, area, GAP), size);
            if (!bounds.equals(callout.getBounds()) || !Objects.equals(now, hole)) {
                hole = now;
                pointer = Pointer.between(now, bounds);
                callout.setBounds(bounds);
                callout.revalidate();
                overlay.repaint();
            }
        }

        /** The pointer on the card's edge, or null. */
        Pointer pointer() {
            return pointer;
        }

        /**
         * The small triangle on the card's edge that points at the highlighted part. {@code shape}
         * is in the window's coordinates; {@code side} is the card's edge it sits on and {@code at}
         * how far along that edge its middle is.
         */
        record Pointer(java.awt.Polygon shape, int side, int at) {

            static final int SIZE = 9;

            /** Leaves the card's rounded corners clear. */
            private static final int CORNER = 18;

            static Pointer between(Rectangle hole, Rectangle card) {
                if (hole == null) {
                    return null;
                }
                int x;
                int y;
                if (card.y >= hole.y + hole.height) {
                    x =
                            clamp(
                                    hole.x + hole.width / 2,
                                    card.x + CORNER,
                                    card.x + card.width - CORNER);
                    return new Pointer(
                            triangle(x - SIZE, card.y + 1, x + SIZE, card.y + 1, x, card.y - SIZE),
                            SwingUtilities.TOP,
                            x - card.x);
                }
                if (card.y + card.height <= hole.y) {
                    x =
                            clamp(
                                    hole.x + hole.width / 2,
                                    card.x + CORNER,
                                    card.x + card.width - CORNER);
                    int edge = card.y + card.height - 2;
                    return new Pointer(
                            triangle(x - SIZE, edge, x + SIZE, edge, x, edge + SIZE + 1),
                            SwingUtilities.BOTTOM,
                            x - card.x);
                }
                if (card.x >= hole.x + hole.width) {
                    y =
                            clamp(
                                    hole.y + hole.height / 2,
                                    card.y + CORNER,
                                    card.y + card.height - CORNER);
                    return new Pointer(
                            triangle(card.x + 1, y - SIZE, card.x + 1, y + SIZE, card.x - SIZE, y),
                            SwingUtilities.LEFT,
                            y - card.y);
                }
                if (card.x + card.width <= hole.x) {
                    y =
                            clamp(
                                    hole.y + hole.height / 2,
                                    card.y + CORNER,
                                    card.y + card.height - CORNER);
                    int edge = card.x + card.width - 2;
                    return new Pointer(
                            triangle(edge, y - SIZE, edge, y + SIZE, edge + SIZE + 1, y),
                            SwingUtilities.RIGHT,
                            y - card.y);
                }
                // The card sits inside the part: nothing to point across.
                return null;
            }

            /** The tip, the vertex furthest from the card. */
            java.awt.Point tip() {
                return new java.awt.Point(shape.xpoints[2], shape.ypoints[2]);
            }

            private static java.awt.Polygon triangle(
                    int x1, int y1, int x2, int y2, int x3, int y3) {
                return new java.awt.Polygon(new int[] {x1, x2, x3}, new int[] {y1, y2, y3}, 3);
            }
        }

        /**
         * Where the callout goes: below the highlighted part, else above it, else beside it, else
         * inside its lower corner, always inside {@code area}. With nothing highlighted, centred.
         */
        static Point place(Rectangle hole, Dimension size, Rectangle area, int gap) {
            int minX = area.x + gap;
            int maxX = area.x + area.width - size.width - gap;
            int minY = area.y + gap;
            int maxY = area.y + area.height - size.height - gap;
            if (hole == null) {
                return new Point(
                        clamp(area.x + (area.width - size.width) / 2, minX, maxX),
                        clamp(area.y + (area.height - size.height) / 2, minY, maxY));
            }
            int x = clamp(hole.x, minX, maxX);
            if (hole.y + hole.height + gap <= maxY) {
                return new Point(x, hole.y + hole.height + gap);
            }
            if (hole.y - gap - size.height >= minY) {
                return new Point(x, hole.y - gap - size.height);
            }
            int y = clamp(hole.y, minY, maxY);
            if (hole.x + hole.width + gap <= maxX) {
                return new Point(hole.x + hole.width + gap, y);
            }
            if (hole.x - gap - size.width >= minX) {
                return new Point(hole.x - gap - size.width, y);
            }
            return new Point(
                    clamp(hole.x + hole.width - size.width - gap, minX, maxX),
                    clamp(hole.y + hole.height - size.height - gap, minY, maxY));
        }

        private static int clamp(int value, int min, int max) {
            return max < min ? min : Math.max(min, Math.min(value, max));
        }

        /** The stops over WireZap's main window. */
        static List<Stop> stops(JFrame frame) {
            JRootPane root = frame.getRootPane();
            String spider = Constant.messages.getString("adaptiveSpider.panel.title");
            String mode = Constant.messages.getString("wirezap.toolbar.mode.name");
            // Quick Start is an add-on: its stop is skipped when the add-on is not installed.
            String quickStart =
                    Constant.messages.containsKey("quickstart.panel.title")
                            ? Constant.messages.getString("quickstart.panel.title")
                            : null;
            return List.of(
                    new Stop("welcome", null, null, null),
                    new Stop(
                            "wirezap",
                            () -> menuArea(root, "menu.wirezap"),
                            () -> openMenu(root, "menu.wirezap"),
                            () -> isMenuOpen(root, "menu.wirezap")),
                    new Stop(
                            "mode",
                            () ->
                                    onScreen(
                                            find(
                                                    root,
                                                    JComboBox.class,
                                                    box -> mode.equals(accessibleName(box)))),
                            null,
                            null),
                    tabStop("sites", root, Constant.messages.getString("sites.panel.title")),
                    tabStop("quickstart", root, quickStart),
                    tabStop(
                            "request",
                            root,
                            Constant.messages.getString("http.panel.request.title")),
                    tabStop("history", root, Constant.messages.getString("history.panel.title")),
                    tabStop("alerts", root, Constant.messages.getString("alerts.panel.title")),
                    new Stop(
                            "adaptive",
                            () -> {
                                Rectangle tab = tabArea(root, spider);
                                return tab != null ? tab : menuArea(root, "menu.wirezap");
                            },
                            () -> clickMenuItem(root, "adaptiveSpider.menu.wirezap.results"),
                            () -> isTabSelected(root, spider)),
                    new Stop(
                            "report",
                            () -> menuArea(root, "menu.report"),
                            () -> openMenu(root, "menu.report"),
                            () -> isMenuOpen(root, "menu.report")),
                    new Stop(
                            "options",
                            () -> menuArea(root, "menu.tools"),
                            () -> openOptions(Constant.messages.getString("view.options.title")),
                            null),
                    new Stop(
                            "status",
                            () -> onScreen(find(root, MainFooterPanel.class, footer -> true)),
                            null,
                            null),
                    new Stop(
                            "help",
                            () -> menuArea(root, "menu.help"),
                            () -> openMenu(root, "menu.help"),
                            () -> isMenuOpen(root, "menu.help")),
                    new Stop(
                            "finish",
                            null,
                            () -> {
                                Window owner = SwingUtilities.getWindowAncestor(root);
                                if (current != null) {
                                    current.close();
                                }
                                // The practice window is modal: open it once the tour has gone.
                                SwingUtilities.invokeLater(
                                        () -> practiceRedaction(owner).setVisible(true));
                            },
                            null,
                            "practice"));
        }

        private static Stop tabStop(String id, JRootPane root, String tab) {
            return new Stop(
                    id,
                    () -> tab == null ? null : tabArea(root, tab),
                    () -> selectTab(root, tab),
                    () -> tab != null && isTabSelected(root, tab));
        }

        private static String accessibleName(Component component) {
            var context = component.getAccessibleContext();
            return context == null ? null : context.getAccessibleName();
        }

        private static void openOptions(String panel) {
            Control control = Control.getSingleton();
            if (control == null) {
                throw new IllegalStateException(tourMsg("missing"));
            }
            control.getMenuToolsControl().options(panel);
        }

        /** The first component of the type in the container that passes the test. */
        static <T extends Component> T find(Container root, Class<T> type, Predicate<T> test) {
            for (Component child : root.getComponents()) {
                if (type.isInstance(child) && test.test(type.cast(child))) {
                    return type.cast(child);
                }
                if (child instanceof Container container) {
                    T found = find(container, type, test);
                    if (found != null) {
                        return found;
                    }
                }
            }
            return null;
        }

        /** The component's bounds on screen, or null when it is not showing. */
        static Rectangle onScreen(Component component) {
            return component == null
                    ? null
                    : onScreen(
                            component,
                            new Rectangle(0, 0, component.getWidth(), component.getHeight()));
        }

        static Rectangle onScreen(Component component, Rectangle area) {
            if (component == null || area == null || !component.isShowing()) {
                return null;
            }
            Point origin = component.getLocationOnScreen();
            var bounds = new Rectangle(area);
            bounds.translate(origin.x, origin.y);
            return bounds;
        }

        /** The menu bar's menu named by the key, or titled by its text. */
        static JMenu menu(JRootPane root, String key) {
            JMenuBar bar = root.getJMenuBar();
            if (bar == null) {
                return null;
            }
            String text =
                    Constant.messages.containsKey(key) ? Constant.messages.getString(key) : null;
            for (int i = 0; i < bar.getMenuCount(); i++) {
                JMenu menu = bar.getMenu(i);
                if (menu != null
                        && (key.equals(menu.getName())
                                || (text != null && text.equals(menu.getText())))) {
                    return menu;
                }
            }
            return null;
        }

        /** The menu's title, and its items too while it is open. */
        static Rectangle menuArea(JRootPane root, String key) {
            JMenu menu = menu(root, key);
            Rectangle area = onScreen(menu);
            if (area != null && menu.isPopupMenuVisible()) {
                Rectangle items = onScreen(menu.getPopupMenu());
                if (items != null) {
                    area = area.union(items);
                }
            }
            return area;
        }

        static boolean isMenuOpen(JRootPane root, String key) {
            JMenu menu = menu(root, key);
            return menu != null && menu.isPopupMenuVisible();
        }

        static void openMenu(JRootPane root, String key) {
            JMenu menu = menu(root, key);
            if (menu == null || !menu.isShowing()) {
                throw new IllegalStateException(tourMsg("missing"));
            }
            if (!menu.isPopupMenuVisible()) {
                menu.doClick(0);
            }
        }

        /** Runs the WireZap menu's item with the identifier. */
        static void clickMenuItem(JRootPane root, String identifier) {
            JMenu menu = menu(root, "menu.wirezap");
            if (menu != null) {
                for (Component item : menu.getMenuComponents()) {
                    if (item instanceof ZapMenuItem zap && identifier.equals(zap.getIdentifier())) {
                        zap.doClick(0);
                        return;
                    }
                }
            }
            throw new IllegalStateException(tourMsg("missing"));
        }

        /** The tab pane holding a tab with this title. */
        static JTabbedPane tabs(JRootPane root, String title) {
            return find(root, JTabbedPane.class, pane -> pane.indexOfTab(title) >= 0);
        }

        /** The whole tab pane when the tab is showing, else the tab's title, to click. */
        static Rectangle tabArea(JRootPane root, String title) {
            JTabbedPane pane = tabs(root, title);
            if (pane == null) {
                return null;
            }
            int tab = pane.indexOfTab(title);
            Rectangle header = pane.getSelectedIndex() == tab ? null : pane.getBoundsAt(tab);
            return header == null ? onScreen(pane) : onScreen(pane, header);
        }

        static boolean isTabSelected(JRootPane root, String title) {
            JTabbedPane pane = tabs(root, title);
            return pane != null && pane.getSelectedIndex() == pane.indexOfTab(title);
        }

        static void selectTab(JRootPane root, String title) {
            JTabbedPane pane = title == null ? null : tabs(root, title);
            if (pane == null) {
                throw new IllegalStateException(tourMsg("missing"));
            }
            pane.setSelectedIndex(pane.indexOfTab(title));
        }

        private static String tourMsg(String key) {
            return Constant.messages.getString(KEY + key);
        }

        private static JButton tourButton(String key) {
            var button = new JButton(tourMsg(key));
            button.setName(KEY + key);
            return button;
        }

        private static Action action(Runnable runnable) {
            return new AbstractAction() {
                private static final long serialVersionUID = 1L;

                @Override
                public void actionPerformed(ActionEvent event) {
                    runnable.run();
                }
            };
        }

        private Color cardColour() {
            Color background = UIManager.getColor("Panel.background");
            return background == null ? callout.getBackground() : background;
        }

        /** The look and feel's accent, or WireZap's green where it has none. */
        private static Color accent() {
            for (String key : List.of("Component.accentColor", "ProgressBar.foreground")) {
                Color color = UIManager.getColor(key);
                if (color != null) {
                    return color;
                }
            }
            return new Color(0x12806F);
        }

        /**
         * The dim, with a hole and an outline around the part the stop is about. It has no mouse
         * listeners, so clicks go through it to the window.
         */
        private final class Overlay extends JComponent {

            private static final long serialVersionUID = 1L;

            @Override
            protected void paintComponent(Graphics graphics) {
                var g = (Graphics2D) graphics.create();
                try {
                    g.setRenderingHint(
                            RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    var dim = new Area(new Rectangle(0, 0, getWidth(), getHeight()));
                    Shape cut =
                            hole == null
                                    ? null
                                    : new RoundRectangle2D.Float(
                                            hole.x, hole.y, hole.width, hole.height, 12, 12);
                    if (cut != null) {
                        dim.subtract(new Area(cut));
                    }
                    g.setColor(new Color(0, 0, 0, DIM_ALPHA));
                    g.fill(dim);
                    if (cut != null) {
                        g.setColor(
                                new Color(
                                        accent.getRed(), accent.getGreen(), accent.getBlue(), 90));
                        g.setStroke(new BasicStroke(8f));
                        g.draw(cut);
                        g.setColor(accent);
                        g.setStroke(new BasicStroke(3f));
                        g.draw(cut);
                    }
                    if (pointer != null) {
                        // Under the card, which covers the base and the outline across it.
                        var shape = pointer.shape();
                        g.setColor(cardColour());
                        g.fill(shape);
                        g.setColor(accent);
                        g.setStroke(
                                new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                        g.drawLine(
                                shape.xpoints[0],
                                shape.ypoints[0],
                                shape.xpoints[2],
                                shape.ypoints[2]);
                        g.drawLine(
                                shape.xpoints[1],
                                shape.ypoints[1],
                                shape.xpoints[2],
                                shape.ypoints[2]);
                    }
                } finally {
                    g.dispose();
                }
            }
        }

        /** A rounded card in the window's colours, outlined in the accent. */
        private final class Callout extends JPanel {

            private static final long serialVersionUID = 1L;

            @Override
            protected void paintComponent(Graphics graphics) {
                var g = (Graphics2D) graphics.create();
                try {
                    g.setRenderingHint(
                            RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    var card =
                            new RoundRectangle2D.Float(
                                    1, 1, getWidth() - 3, getHeight() - 3, 14, 14);
                    g.setColor(cardColour());
                    g.fill(card);
                    g.setColor(accent);
                    g.setStroke(new BasicStroke(2f));
                    g.draw(card);
                    if (pointer != null) {
                        // Open the outline where the pointer joins the card.
                        g.setColor(cardColour());
                        int half = Pointer.SIZE - 2;
                        int at = pointer.at();
                        switch (pointer.side()) {
                            case SwingUtilities.TOP -> g.fillRect(at - half, 0, 2 * half, 4);
                            case SwingUtilities.BOTTOM -> g.fillRect(
                                    at - half, getHeight() - 4, 2 * half, 4);
                            case SwingUtilities.LEFT -> g.fillRect(0, at - half, 4, 2 * half);
                            default -> g.fillRect(getWidth() - 4, at - half, 4, 2 * half);
                        }
                    }
                } finally {
                    g.dispose();
                }
            }
        }
    }
}
