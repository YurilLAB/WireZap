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
package org.zaproxy.zap.extension.alert;

import com.formdev.flatlaf.FlatClientProperties;
import com.formdev.flatlaf.util.UIScale;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;
import java.util.function.Predicate;
import javax.accessibility.AccessibleContext;
import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.DefaultListCellRenderer;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JRadioButton;
import javax.swing.JRootPane;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultCaret;
import javax.swing.text.DefaultEditorKit;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.Highlighter;
import javax.swing.text.PlainDocument;
import org.jdesktop.swingx.WrapLayout;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.view.QuietRootPane;

/** Review a frozen report as plain text. The share writer can see only the current document. */
@SuppressWarnings("serial")
final class ReportReviewDialog extends JDialog {

    /** Undo keeps at least the latest step, and older steps up to about 16 MiB of text. */
    private static final long HISTORY_CHARS = 8L << 20;

    /** What a redaction replaces, chosen by the user after seeing the counts. */
    private enum Scope {
        SELECTION,
        EXACT,
        ALL_FORMS
    }

    private final JTextArea text = new ReviewArea();

    /** Where the report came from and what to check; it wraps in a narrow window. */
    private final JTextArea source = new StatusArea();

    private final JTextArea status = new StatusArea();
    private final JButton open = button("open", () -> openReport(false));
    private final JButton recover = button("recover", () -> openReport(true));
    private final JButton protect = button("protect", this::protectOriginal);
    private final JButton find = button("find", this::findSensitiveText);
    private final JButton redact = button("redact", () -> redact(false));
    private final JButton redactAll = button("redactall", () -> redact(true));
    private final JButton undo = button("undo", this::undoRedaction);
    private final JButton redo = button("redo", this::redoRedaction);
    private final JButton save = button("save", () -> export(Export.TEXT));
    private final JButton savePdf = button("savepdf", () -> export(Export.PDF));
    private final JButton copyPdf = button("copypdf", () -> export(Export.COPY_PDF));
    private final JButton emailPdf = button("emailpdf", () -> export(Export.EMAIL_DRAFT));
    private final JButton close = button("close", this::closeReview);
    private final JButton redactItem = button("redactitem", this::redactListedItem);
    private final JButton redactListed = button("redactlisted", this::redactListedItems);
    private final JRadioButton startFindings = new JRadioButton(msg("startfindings"));
    private final JRadioButton startCounts = new JRadioButton(msg("startcounts"));
    private final ButtonGroup startChoice = new ButtonGroup();

    /** Likely sensitive text in the report as last checked, in the order it appears. */
    private final DefaultListModel<Listed> listed = new DefaultListModel<>();

    private final JList<Listed> listedView = new JList<>(listed);
    private final JLabel listedTitle = new JLabel(" ");
    private final List<Object> marks = new ArrayList<>();
    private final String findingsText;
    private final String countsText;

    /** The report shown is the findings report this review started from. */
    private boolean fromFindings;

    /** The list describes the text shown. */
    private boolean listCurrent;

    private int scanGeneration;
    private String scannedText = "";

    /** Highlights and list rows shown at most, so a very long report stays responsive. */
    static final int MAX_LISTED = 2_000;

    private final Predicate<Path> openDraft;
    private final Set<Path> sharedFolders = new HashSet<>();
    private final Set<Path> recoveryFolders = new HashSet<>();
    private final FocusAdapter announcementReader =
            new FocusAdapter() {
                @Override
                public void focusLost(FocusEvent event) {
                    if (!event.isTemporary()) {
                        clearAnnouncement();
                    }
                }
            };

    /**
     * Versions for Undo and Redo, and the redacted passages for Find Sensitive Text, encrypted in
     * memory until the review closes.
     */
    private final ReportReviewHistory history = new ReportReviewHistory(HISTORY_CHARS);

    /** Fingerprints of the text as loaded, and as last loaded or exported. */
    private byte[] loadedPrint = history.fingerprint("");

    private byte[] savedPrint = loadedPrint;
    private JComponent announced;

    /**
     * Screen readers read a newly focused control, description included, a little after the focus
     * change. An outcome set on it in the meantime would be read twice: with the control and again
     * as a change. Such an outcome waits until the control has had focus this long.
     */
    private static final int FOCUS_SETTLE_MS = 500;

    private Timer pendingAnnouncement;
    private Component lastFocused;
    private long lastFocusedAt;
    private final FocusAdapter focusClock =
            new FocusAdapter() {
                @Override
                public void focusGained(FocusEvent event) {
                    lastFocused = event.getComponent();
                    lastFocusedAt = System.nanoTime();
                }
            };
    private boolean originalProtected;
    private boolean hasReport;
    private boolean imported;
    private boolean edited;
    private boolean dirty;
    private boolean busy;

    ReportReviewDialog(Window owner, String snapshot) {
        this(owner, snapshot, ReportPdfHandoff::openDraft);
    }

    ReportReviewDialog(Window owner, String snapshot, Predicate<Path> openDraft) {
        this(owner, snapshot, null, openDraft);
    }

    /**
     * @param snapshot the alert counts, or {@code null}
     * @param findings the findings report, or {@code null}; when given, the review starts from it
     *     and can switch to the counts
     */
    ReportReviewDialog(Window owner, String snapshot, String findings, Predicate<Path> openDraft) {
        super(owner, msg("title"), ModalityType.DOCUMENT_MODAL);
        this.openDraft = openDraft;
        this.findingsText = findings;
        this.countsText = snapshot;
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        addWindowListener(
                new WindowAdapter() {
                    @Override
                    public void windowClosing(WindowEvent event) {
                        closeReview();
                    }
                });

        var groups = new ArrayList<JLabel>();
        var fileActions = actionRow("groupreport", groups);
        fileActions.add(open);
        fileActions.add(protect);
        fileActions.add(recover);
        var top = new JPanel(new BorderLayout());
        top.add(fileActions, BorderLayout.PAGE_START);
        var sourceRow = new JPanel(new BorderLayout(12, 0));
        sourceRow.add(source, BorderLayout.CENTER);
        if (findings != null) {
            startChoice.add(startFindings);
            startChoice.add(startCounts);
            startFindings.setName("wirezap.reportreview.startfindings");
            startCounts.setName("wirezap.reportreview.startcounts");
            startFindings.addActionListener(event -> startFrom(true));
            startCounts.addActionListener(event -> startFrom(false));
            startCounts.setEnabled(snapshot != null);
            var choices = new JPanel(new FlowLayout(FlowLayout.TRAILING, 8, 0));
            var startLabel = new JLabel(msg("startfrom"));
            startLabel.setLabelFor(startFindings);
            choices.add(startLabel);
            choices.add(startFindings);
            choices.add(startCounts);
            sourceRow.add(choices, BorderLayout.LINE_END);
        }
        top.add(sourceRow, BorderLayout.PAGE_END);

        text.setName("wirezap.reportreview.text");
        source.setName("wirezap.reportreview.source");
        text.addCaretListener(event -> refreshActions());
        var editActions = actionRow("groupredact", groups);
        find.setToolTipText(msg("findtip"));
        editActions.add(find);
        editActions.add(redact);
        editActions.add(redactAll);
        editActions.add(undo);
        editActions.add(redo);
        var exportActions = actionRow("groupshare", groups);
        exportActions.add(save);
        String pdfDescription = msg("pdfformat");
        savePdf.setToolTipText(pdfDescription);
        copyPdf.setToolTipText(pdfDescription);
        emailPdf.setToolTipText(pdfDescription);
        exportActions.add(savePdf);
        exportActions.add(copyPdf);
        exportActions.add(emailPdf);
        var footer = new JPanel(new BorderLayout());
        footer.add(exportActions, BorderLayout.CENTER);
        var closeAction = new JPanel(new FlowLayout(FlowLayout.TRAILING));
        closeAction.add(close);
        footer.add(closeAction, BorderLayout.LINE_END);
        var bottom = new JPanel(new BorderLayout());
        bottom.add(status, BorderLayout.PAGE_START);
        bottom.add(editActions, BorderLayout.CENTER);
        bottom.add(footer, BorderLayout.PAGE_END);
        status.setName("wirezap.reportreview.status");
        status.getAccessibleContext().setAccessibleName(msg("statusname"));
        getRootPane()
                .registerKeyboardAction(
                        event -> closeReview(),
                        KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        int shortcut = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        undo.setToolTipText(
                Constant.messages.getString(
                        "wirezap.reportreview.undotip",
                        InputEvent.getModifiersExText(shortcut)
                                + "+"
                                + KeyEvent.getKeyText(KeyEvent.VK_Z)));
        getRootPane()
                .registerKeyboardAction(
                        event -> {
                            if (undo.isEnabled()) {
                                undoRedaction();
                            }
                        },
                        KeyStroke.getKeyStroke(KeyEvent.VK_Z, shortcut),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        redo.setToolTipText(
                Constant.messages.getString(
                        "wirezap.reportreview.redotip",
                        InputEvent.getModifiersExText(shortcut)
                                + "+"
                                + KeyEvent.getKeyText(KeyEvent.VK_Y)));
        for (var keys :
                List.of(
                        KeyStroke.getKeyStroke(KeyEvent.VK_Y, shortcut),
                        KeyStroke.getKeyStroke(
                                KeyEvent.VK_Z, shortcut | InputEvent.SHIFT_DOWN_MASK))) {
            getRootPane()
                    .registerKeyboardAction(
                            event -> {
                                if (redo.isEnabled()) {
                                    redoRedaction();
                                }
                            },
                            keys,
                            JComponent.WHEN_IN_FOCUSED_WINDOW);
        }

        var content = new JPanel(new BorderLayout(0, 8));
        content.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        content.add(top, BorderLayout.PAGE_START);
        var middle = new JPanel(new BorderLayout(10, 0));
        middle.add(new JScrollPane(text), BorderLayout.CENTER);
        middle.add(listedPanel(), BorderLayout.LINE_END);
        content.add(middle, BorderLayout.CENTER);
        content.add(bottom, BorderLayout.PAGE_END);
        alignGroups(groups);
        setContentPane(content);
        timeFocus(content);
        if (findings != null) {
            fromFindings = true;
            startFindings.setSelected(true);
            load(findings, "findingsource");
        } else if (snapshot == null) {
            setSource(msg("choosefirst"));
            status.setText(msg("hint"));
            refreshActions();
        } else {
            load(snapshot, "snapshot");
        }
        packForScreen(this, owner);
    }

    /**
     * Creates a root pane whose layered pane screen readers skip, so they do not say "layered pane"
     * when focus enters the dialog.
     */
    @Override
    protected JRootPane createRootPane() {
        return new QuietRootPane();
    }

    private void timeFocus(Container container) {
        for (Component child : container.getComponents()) {
            child.addFocusListener(focusClock);
            if (child instanceof Container nested) {
                timeFocus(nested);
            }
        }
    }

    private static void packForScreen(JDialog dialog, Window owner) {
        dialog.pack();
        var screen = dialog.getGraphicsConfiguration();
        var bounds = screen.getBounds();
        var insets = Toolkit.getDefaultToolkit().getScreenInsets(screen);
        dialog.setSize(
                Math.min(dialog.getWidth(), bounds.width - insets.left - insets.right),
                Math.min(dialog.getHeight(), bounds.height - insets.top - insets.bottom));
        dialog.setLocationRelativeTo(owner);
    }

    /** A row of actions that starts with the name of their group. */
    private static JPanel actionRow(String group, List<JLabel> groups) {
        var row = new JPanel(new WrapLayout(FlowLayout.LEADING));
        var name = new JLabel(msg(group));
        name.setForeground(UIManager.getColor("Label.disabledForeground"));
        groups.add(name);
        row.add(name);
        row.addComponentListener(
                new ComponentAdapter() {
                    @Override
                    public void componentResized(ComponentEvent event) {
                        // The preferred height of a wrapping row depends on its current width.
                        row.revalidate();
                    }
                });
        return row;
    }

    private static String msg(String key) {
        return Constant.messages.getString("wirezap.reportreview." + key);
    }

    private static JButton button(String key, Runnable action) {
        var button = new JButton(msg(key));
        button.addActionListener(event -> action.run());
        return button;
    }

    /** Shows where the report came from, which also names the report text for screen readers. */
    private void setSource(String value) {
        source.setText(value);
        text.getAccessibleContext().setAccessibleName(value);
    }

    // A fresh document also drops undo listeners or cached edits installed by a look and feel.
    private static void replaceText(JTextArea area, String value) {
        var document = new PlainDocument();
        try {
            document.insertString(0, value, null);
        } catch (BadLocationException e) {
            throw new IllegalStateException(e);
        }
        // Swing's word-wrapped view can spend seconds laying out a large unbroken JSON line.
        // Switch to scrolling before installing such a line, and wrap anything else, however long:
        // a findings report of many short lines must not need scrolling sideways.
        boolean wrap = longestLine(value) <= MAX_WRAPPED_LINE;
        if (!wrap) {
            area.setLineWrap(false);
        }
        area.setDocument(document);
        if (wrap) {
            area.setLineWrap(true);
        }
        area.setCaretPosition(0);
    }

    /** The longest line that is still wrapped, in characters. */
    static final int MAX_WRAPPED_LINE = 16_384;

    static int longestLine(String value) {
        int longest = 0;
        for (int start = 0; start <= value.length(); ) {
            int end = value.indexOf('\n', start);
            if (end < 0) {
                end = value.length();
            }
            longest = Math.max(longest, end - start);
            start = end + 1;
        }
        return longest;
    }

    private void load(String value, String label) {
        originalProtected = false;
        hasReport = true;
        history.clear();
        loadedPrint = history.fingerprint(value);
        savedPrint = loadedPrint;
        display(value);
        setSource(msg(label));
        status.setText(msg("hint"));
        refreshActions();
    }

    /** Displays a version of the report and records whether it differs from the loaded one. */
    private void display(String value) {
        replaceText(text, value);
        scanSensitive(value);
        // Undoing every redaction restores the original, which may then be protected.
        byte[] print = history.fingerprint(value);
        edited = !MessageDigest.isEqual(print, loadedPrint);
        dirty = !MessageDigest.isEqual(print, savedPrint);
    }

    private void refreshActions() {
        boolean selected = text.getSelectionStart() < text.getSelectionEnd();
        open.setEnabled(!busy);
        protect.setEnabled(!busy && hasReport && !edited && !originalProtected);
        recover.setEnabled(!busy);
        find.setEnabled(!busy && hasReport);
        redact.setEnabled(!busy && selected);
        redactAll.setEnabled(!busy && selected);
        undo.setEnabled(!busy && history.canUndo());
        redo.setEnabled(!busy && history.canRedo());
        save.setEnabled(!busy && hasReport);
        savePdf.setEnabled(!busy && hasReport);
        copyPdf.setEnabled(!busy && hasReport);
        emailPdf.setEnabled(!busy && hasReport);
        close.setEnabled(!busy);
        redactItem.setEnabled(!busy && listCurrent && listedView.getSelectedIndex() >= 0);
        redactListed.setEnabled(!busy && listCurrent && !listed.isEmpty());
        startFindings.setEnabled(!busy && findingsText != null);
        startCounts.setEnabled(!busy && countsText != null);
    }

    private boolean confirm(String message, String title) {
        return confirmWithCounts(msg(message), msg(title));
    }

    private void closeReview() {
        if (!busy && (!dirty || confirm("discard", "title"))) {
            replaceText(text, "");
            dispose();
        }
    }

    private Path choose(String title, boolean directory) {
        var chooser = new JFileChooser();
        chooser.setDialogTitle(msg(title));
        chooser.setFileSelectionMode(
                directory ? JFileChooser.DIRECTORIES_ONLY : JFileChooser.FILES_ONLY);
        if (chooser.showDialog(this, msg(directory ? "choosefolder" : "choosefile"))
                != JFileChooser.APPROVE_OPTION) {
            return null;
        }
        return chooser.getSelectedFile().toPath();
    }

    private void openReport(boolean recovery) {
        Path file = choose(recovery ? "openrecovery" : "openfile", false);
        if (file == null) {
            return;
        }
        if (recovery) {
            char[] secret = password(false);
            if (secret != null) {
                runTask(
                        recover,
                        () -> {
                            try {
                                return ReportReviewFiles.readRecovery(file, secret);
                            } finally {
                                Arrays.fill(secret, '\0');
                            }
                        },
                        original -> {
                            recoveryFolders.add(file.toAbsolutePath().getParent());
                            showRecovered(original);
                        },
                        "unlockfailed");
            }
        } else if (!dirty || confirm("discard", "opentitle")) {
            runTask(
                    open,
                    () -> ReportReviewFiles.readText(file),
                    value -> {
                        load(value, "opened");
                        imported = true;
                        fromFindings = false;
                        startChoice.clearSelection();
                    },
                    "readfailed");
        }
    }

    private void showRecovered(String original) {
        var dialog = new JDialog(this, msg("recovered"), ModalityType.DOCUMENT_MODAL);
        var privateText = new ReviewArea();
        privateText.setName("wirezap.reportreview.recovered");
        replaceText(privateText, original);
        var label = new JLabel(msg("privateview"));
        label.setLabelFor(privateText);
        var content = new JPanel(new BorderLayout(0, 8));
        content.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        content.add(label, BorderLayout.PAGE_START);
        content.add(new JScrollPane(privateText), BorderLayout.CENTER);
        var actions = new JPanel(new FlowLayout(FlowLayout.TRAILING));
        actions.add(button("close", dialog::dispose));
        content.add(actions, BorderLayout.PAGE_END);
        dialog.setContentPane(content);
        dialog.setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        dialog.getRootPane()
                .registerKeyboardAction(
                        event -> dialog.dispose(),
                        KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
        packForScreen(dialog, this);
        try {
            dialog.setVisible(true);
        } finally {
            replaceText(privateText, "");
            dialog.dispose();
        }
    }

    private void redact(boolean allMatches) {
        redact(allMatches, allMatches ? redactAll : redact);
    }

    private void redact(boolean allMatches, JComponent origin) {
        int start = text.getSelectionStart();
        int end = text.getSelectionEnd();
        if (start >= end) {
            return;
        }
        String before = text.getText();
        // Counting is linear in the report length, so the user decides with the numbers in view.
        var found = ReportTextRedaction.occurrences(before, start, end);
        Scope scope = allMatches ? confirmAllMatches(found) : confirmSelection(found);
        if (scope == null) {
            return;
        }
        int[] ranges =
                switch (scope) {
                    case SELECTION -> found.selection();
                    case EXACT -> found.exact();
                    case ALL_FORMS -> found.allForms();
                };
        int remaining =
                switch (scope) {
                    case SELECTION -> found.remainingAfterSelection();
                    case EXACT -> found.similarCount();
                    case ALL_FORMS -> 0;
                };
        runTask(
                origin,
                () -> {
                    String after = ReportTextRedaction.redact(before, ranges);
                    return after.getBytes(StandardCharsets.UTF_8).length
                                    > ReportReviewFiles.MAX_TEXT_BYTES
                            ? null
                            : after;
                },
                after -> {
                    if (after == null) {
                        status.setText(msg("toolarge"));
                        return;
                    }
                    history.record(before, start, end, found.passage());
                    display(after);
                    text.setCaretPosition(Math.min(start, after.length()));
                    status.setText(
                            remaining == 0
                                    ? msg("removed")
                                    : Constant.messages.getString(
                                            "wirezap.reportreview.removedsome", remaining));
                    refreshActions();
                },
                "editfailed");
    }

    private Scope confirmSelection(ReportTextRedaction.Occurrences found) {
        return confirmWithCounts(
                        Constant.messages.getString(
                                "wirezap.reportreview.confirmone", found.remainingAfterSelection()),
                        msg("redact"))
                ? Scope.SELECTION
                : null;
    }

    private Scope confirmAllMatches(ReportTextRedaction.Occurrences found) {
        if (found.similarCount() == 0) {
            return confirmWithCounts(
                            Constant.messages.getString(
                                    "wirezap.reportreview.confirmall", found.exactCount()),
                            msg("redactall"))
                    ? Scope.EXACT
                    : null;
        }
        Object[] choices = {
            msg("exactonly"), msg("allforms"), Constant.messages.getString("all.button.cancel")
        };
        // Including the other forms is the default: they are what an exact search misses.
        int choice =
                JOptionPane.showOptionDialog(
                        this,
                        Constant.messages.getString(
                                "wirezap.reportreview.confirmforms",
                                found.exactCount(),
                                found.similarCount()),
                        msg("redactall"),
                        JOptionPane.YES_NO_CANCEL_OPTION,
                        JOptionPane.QUESTION_MESSAGE,
                        null,
                        choices,
                        choices[1]);
        return switch (choice) {
            case 0 -> Scope.EXACT;
            case 1 -> Scope.ALL_FORMS;
            default -> null;
        };
    }

    private boolean confirmWithCounts(Object message, String title) {
        return JOptionPane.showConfirmDialog(
                        this,
                        message,
                        title,
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.QUESTION_MESSAGE)
                == JOptionPane.YES_OPTION;
    }

    /**
     * Restores the text before the latest redaction and selects the restored passage, so it can be
     * redacted again with another choice. A protected original is unaffected.
     */
    private void undoRedaction() {
        if (busy || !history.canUndo()) {
            return;
        }
        clearAnnouncement();
        var step = history.undo(text.getText());
        display(step.text());
        text.select(step.start(), step.end());
        reveal(step.start(), step.end());
        status.setText(msg("undone"));
        refreshActions();
        returnFocus(undo);
    }

    /** Applies the latest undone redaction again. */
    private void redoRedaction() {
        if (busy || !history.canRedo()) {
            return;
        }
        clearAnnouncement();
        var step = history.redo(text.getText());
        display(step.text());
        text.setCaretPosition(Math.min(step.start(), step.text().length()));
        status.setText(msg("redone"));
        refreshActions();
        returnFocus(redo);
    }

    /** Overwrites the history keys, so earlier versions cannot be decrypted after the review. */
    @Override
    public void dispose() {
        stopPendingAnnouncement();
        if (!history.isClosed()) {
            history.close();
        }
        super.dispose();
    }

    /**
     * Selects the next likely secret after the caret. Findings are suggestions: nothing changes
     * until the user redacts the selection.
     */
    private void findSensitiveText() {
        String snapshot = text.getText();
        int from = text.getSelectionEnd();
        var passages = List.copyOf(new LinkedHashSet<>(history.passages()));
        runTask(
                find,
                () -> ReportSensitiveText.find(snapshot, passages),
                findings -> {
                    if (findings.isEmpty()) {
                        status.setText(msg("foundnone"));
                        return;
                    }
                    int index = 0;
                    while (index < findings.size() && findings.get(index).start() < from) {
                        index++;
                    }
                    if (index == findings.size()) {
                        // Continue from the start of the report.
                        index = 0;
                    }
                    var finding = findings.get(index);
                    text.select(finding.start(), finding.end());
                    reveal(finding.start(), finding.end());
                    status.setText(
                            Constant.messages.getString(
                                    "wirezap.reportreview.found",
                                    index + 1,
                                    findings.size(),
                                    lineOf(snapshot, finding.start()),
                                    msg("kind." + finding.kind().key())));
                    refreshActions();
                },
                "findfailed");
    }

    private static int lineOf(String value, int offset) {
        int line = 1;
        for (int i = value.indexOf('\n'); i >= 0 && i < offset; i = value.indexOf('\n', i + 1)) {
            line++;
        }
        return line;
    }

    /** Scrolls a passage into view, keeping its start visible. */
    private void reveal(int start, int end) {
        try {
            var last = text.modelToView2D(end);
            var first = text.modelToView2D(start);
            if (last != null) {
                text.scrollRectToVisible(last.getBounds());
            }
            if (first != null) {
                text.scrollRectToVisible(first.getBounds());
            }
        } catch (BadLocationException e) {
            // The passage is part of the text just displayed.
        }
    }

    /** Starts the review again from the findings report or from the alert counts. */
    private void startFrom(boolean findings) {
        if (busy || (findings == fromFindings && hasReport && !imported)) {
            return;
        }
        if (dirty && !confirm("discard", "starttitle")) {
            if (fromFindings) {
                startFindings.setSelected(true);
            } else if (!imported) {
                startCounts.setSelected(true);
            } else {
                startChoice.clearSelection();
            }
            return;
        }
        clearAnnouncement();
        load(findings ? findingsText : countsText, findings ? "findingsource" : "snapshot");
        imported = false;
        fromFindings = findings;
        returnFocus(findings ? startFindings : startCounts);
    }

    /** One likely secret, with what the list shows of it. */
    record Listed(int start, int end, ReportSensitiveText.Kind kind, int line, String preview) {}

    private JComponent listedPanel() {
        listedView.setName("wirezap.reportreview.listed");
        listedView.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        listedView.setVisibleRowCount(12);
        listedView.setCellRenderer(new ListedRenderer());
        listedView.getAccessibleContext().setAccessibleName(msg("listedname"));
        listedView.addListSelectionListener(
                event -> {
                    if (!event.getValueIsAdjusting()) {
                        showListed();
                    }
                });
        listedTitle.setName("wirezap.reportreview.listedtitle");
        listedTitle.setLabelFor(listedView);
        var buttons = new JPanel(new GridLayout(0, 1, 0, 4));
        buttons.add(redactItem);
        buttons.add(redactListed);
        var legend = new StatusArea();
        legend.setText(msg("legend"));
        var lower = new JPanel(new BorderLayout(0, 6));
        lower.add(buttons, BorderLayout.PAGE_START);
        lower.add(legend, BorderLayout.CENTER);
        var scroll =
                new JScrollPane(
                        listedView,
                        JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                        // A row wider than the list (a long kind, a far line) scrolls, not cut.
                        JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        // Wide enough for "Authorization header value, line 1234"; longer rows scroll.
        scroll.setPreferredSize(new Dimension(UIScale.scale(300), UIScale.scale(120)));
        var panel = new JPanel(new BorderLayout(0, 6));
        panel.add(listedTitle, BorderLayout.PAGE_START);
        panel.add(scroll, BorderLayout.CENTER);
        panel.add(lower, BorderLayout.PAGE_END);
        return panel;
    }

    /** Gives the group names one width, so the actions of each row start in the same place. */
    private static void alignGroups(List<JLabel> groups) {
        int width = 0;
        for (JLabel group : groups) {
            width = Math.max(width, group.getPreferredSize().width);
        }
        for (JLabel group : groups) {
            var size = group.getPreferredSize();
            group.setPreferredSize(new Dimension(width + UIScale.scale(8), size.height));
        }
    }

    /** Checks the text shown for likely secrets in the background, then lists and marks them. */
    private void scanSensitive(String shown) {
        int generation = ++scanGeneration;
        listCurrent = false;
        clearMarks();
        listed.clear();
        if (shown.isEmpty() || history.isClosed()) {
            scannedText = "";
            listedTitle.setText(" ");
            return;
        }
        listedTitle.setText(msg("listedscanning"));
        var passages = List.copyOf(new LinkedHashSet<>(history.passages()));
        new SwingWorker<Scan, Void>() {
            @Override
            protected Scan doInBackground() {
                var found = ReportSensitiveText.find(shown, passages);
                return new Scan(listedIn(shown, found), found.size());
            }

            @Override
            protected void done() {
                if (generation != scanGeneration || !isDisplayable()) {
                    return;
                }
                try {
                    showScan(shown, get());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException e) {
                    listedTitle.setText(msg("listedfailed"));
                }
            }
        }.execute();
    }

    /** What a scan listed, and how many it found in all (more than it lists past the cap). */
    record Scan(List<Listed> listed, int found) {}

    static List<Listed> listedIn(String shown, List<ReportSensitiveText.Finding> findings) {
        var sorted = new ArrayList<>(findings);
        sorted.sort(
                Comparator.comparingInt(ReportSensitiveText.Finding::start)
                        .thenComparingInt(ReportSensitiveText.Finding::end));
        var result = new ArrayList<Listed>();
        int line = 1;
        int at = 0;
        for (var finding : sorted) {
            if (result.size() >= MAX_LISTED) {
                break;
            }
            for (; at < finding.start(); at++) {
                if (shown.charAt(at) == '\n') {
                    line++;
                }
            }
            result.add(
                    new Listed(
                            finding.start(),
                            finding.end(),
                            finding.kind(),
                            line,
                            preview(shown.substring(finding.start(), finding.end()))));
        }
        return result;
    }

    /** At most about 32 characters of a passage, on one line. */
    static String preview(String passage) {
        String line = passage.replaceAll("\\s+", " ").strip();
        if (line.codePointCount(0, line.length()) <= 32) {
            return line;
        }
        return line.substring(0, line.offsetByCodePoints(0, 31)) + "\u2026";
    }

    private void showScan(String shown, Scan scan) {
        var found = scan.listed();
        scannedText = shown;
        listCurrent = true;
        listed.addAll(found);
        listedTitle.setText(listedTitle(found.size(), scan.found()));
        mark(shown, found);
        refreshActions();
    }

    /** The list's title: how many were found, and how many of them are listed. */
    static String listedTitle(int listedCount, int found) {
        if (found == 0) {
            return msg("listednone");
        }
        return found > listedCount
                ? Constant.messages.getString(
                        "wirezap.reportreview.listedcount.capped", found, listedCount)
                : Constant.messages.getString("wirezap.reportreview.listedcount", found);
    }

    private void clearMarks() {
        var highlighter = text.getHighlighter();
        for (Object tag : marks) {
            highlighter.removeHighlight(tag);
        }
        marks.clear();
    }

    /** Shades what is already redacted and highlights what looks sensitive. */
    private void mark(String shown, List<Listed> found) {
        clearMarks();
        var highlighter = text.getHighlighter();
        Color ink = text.getForeground();
        Highlighter.HighlightPainter redacted =
                new DefaultHighlighter.DefaultHighlightPainter(
                        new Color(ink.getRed(), ink.getGreen(), ink.getBlue(), 56));
        Highlighter.HighlightPainter sensitive =
                new DefaultHighlighter.DefaultHighlightPainter(new Color(232, 163, 23, 96));
        String marker = ReportTextRedaction.MARKER;
        try {
            for (int at = shown.indexOf(marker);
                    at >= 0 && marks.size() < MAX_LISTED;
                    at = shown.indexOf(marker, at + marker.length())) {
                marks.add(highlighter.addHighlight(at, at + marker.length(), redacted));
            }
            for (Listed item : found) {
                marks.add(highlighter.addHighlight(item.start(), item.end(), sensitive));
            }
        } catch (BadLocationException e) {
            // The text changed since the check; the next check marks it again.
            clearMarks();
        }
    }

    /** Selects the listed item in the text, so it can be read and redacted. */
    private void showListed() {
        int index = listedView.getSelectedIndex();
        if (index >= 0 && listCurrent && !busy) {
            Listed item = listed.get(index);
            text.select(item.start(), item.end());
            reveal(item.start(), item.end());
            status.setText(
                    Constant.messages.getString(
                            "wirezap.reportreview.listedshown",
                            index + 1,
                            listed.size(),
                            item.line(),
                            msg("kind." + item.kind().key())));
            if (listedView.isFocusOwner()) {
                announce(listedView, status.getText());
            }
        }
        refreshActions();
    }

    /** Redacts the listed item that is selected, with the usual confirmation. */
    private void redactListedItem() {
        int index = listedView.getSelectedIndex();
        if (busy || index < 0 || !listCurrent) {
            return;
        }
        Listed item = listed.get(index);
        text.select(item.start(), item.end());
        redact(false, redactItem);
    }

    /** Redacts every listed item in one step, after showing what kinds they are. */
    private void redactListedItems() {
        if (busy || !listCurrent || listed.isEmpty()) {
            return;
        }
        clearAnnouncement();
        String before = scannedText;
        var items = Collections.list(listed.elements());
        var kinds = new TreeMap<String, Integer>();
        for (Listed item : items) {
            kinds.merge(msg("kind." + item.kind().key()), 1, Integer::sum);
        }
        var breakdown = new StringBuilder();
        for (var kind : kinds.entrySet()) {
            breakdown.append(
                    Constant.messages.getString(
                            "wirezap.reportreview.listedkind", kind.getKey(), kind.getValue()));
            breakdown.append('\n');
        }
        if (!confirmWithCounts(
                Constant.messages.getString(
                        "wirezap.reportreview.confirmlisted"
                                + (items.size() == 1 ? ".one" : ".many"),
                        items.size(),
                        breakdown.toString().stripTrailing()),
                msg("redactlisted"))) {
            return;
        }
        int[] ranges = new int[items.size() * 2];
        var passages = new LinkedHashSet<String>();
        for (int i = 0; i < items.size(); i++) {
            ranges[2 * i] = items.get(i).start();
            ranges[2 * i + 1] = items.get(i).end();
            passages.add(before.substring(items.get(i).start(), items.get(i).end()));
        }
        int first = items.get(0).start();
        int firstEnd = items.get(0).end();
        runTask(
                redactListed,
                () -> {
                    String after = ReportTextRedaction.redact(before, ranges);
                    return after.getBytes(StandardCharsets.UTF_8).length
                                    > ReportReviewFiles.MAX_TEXT_BYTES
                            ? null
                            : after;
                },
                after -> {
                    if (after == null) {
                        status.setText(msg("toolargelisted"));
                        return;
                    }
                    history.record(
                            before,
                            first,
                            firstEnd,
                            ReportReviewHistory.join(List.copyOf(passages)));
                    display(after);
                    text.setCaretPosition(Math.min(first, after.length()));
                    status.setText(
                            Constant.messages.getString(
                                    "wirezap.reportreview.removedlisted"
                                            + (items.size() == 1 ? ".one" : ".many"),
                                    items.size()));
                    refreshActions();
                },
                "editfailed");
    }

    /** Shows a listed item as its kind, line and the start of its text. */
    private static final class ListedRenderer extends DefaultListCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public Component getListCellRendererComponent(
                JList<?> list, Object value, int index, boolean selected, boolean focused) {
            if (!(value instanceof Listed item)) {
                return super.getListCellRendererComponent(list, value, index, selected, focused);
            }
            String where =
                    Constant.messages.getString(
                            "wirezap.reportreview.listeditem",
                            msg("kind." + item.kind().key()),
                            item.line());
            // Two lines: what and where, then the start of the text itself.
            String shown =
                    "<html><b>" + html(where) + "</b><br>" + html(item.preview()) + "</html>";
            var label =
                    (JLabel)
                            super.getListCellRendererComponent(
                                    list, shown, index, selected, focused);
            label.setBorder(BorderFactory.createEmptyBorder(3, 6, 3, 6));
            label.setToolTipText(where + ": " + item.preview());
            label.getAccessibleContext().setAccessibleName(where + ": " + item.preview());
            return label;
        }

        private static String html(String value) {
            return value.replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;")
                    .replace("\"", "&quot;");
        }
    }

    private enum Export {
        TEXT,
        PDF,
        COPY_PDF,
        EMAIL_DRAFT
    }

    private void export(Export format) {
        if (imported && !edited && !confirm("unmarked", "sharetitle")) {
            return;
        }
        if (fromFindings && !edited && !confirm("findingsunmarked", "sharetitle")) {
            return;
        }
        Path directory = choose("sharedir", true);
        if (directory == null) {
            return;
        }
        String visible = text.getText();
        JButton origin =
                switch (format) {
                    case TEXT -> save;
                    case PDF -> savePdf;
                    case COPY_PDF -> copyPdf;
                    case EMAIL_DRAFT -> emailPdf;
                };
        var draft =
                format == Export.EMAIL_DRAFT ? ReportReviewFiles.DraftText.fromMessages() : null;
        runTask(
                origin,
                () -> {
                    checkSeparate(directory, recoveryFolders);
                    return switch (format) {
                        case TEXT -> {
                            ReportReviewFiles.writeShare(directory, visible);
                            yield new ReportReviewFiles.SavedReport(
                                    directory.resolve(ReportReviewFiles.SHARE_NAME), false);
                        }
                        case PDF, COPY_PDF, EMAIL_DRAFT -> ReportReviewFiles.savePdfForSharing(
                                directory, visible, draft);
                    };
                },
                saved -> {
                    sharedFolders.add(directory);
                    savedPrint = history.fingerprint(visible);
                    dirty = false;
                    switch (format) {
                        case TEXT -> status.setText(msg("saved"));
                        case PDF -> showExportStatus("pdfsaved", saved.imageOnly());
                        case COPY_PDF -> {
                            try {
                                ReportPdfHandoff.copy(saved.path());
                                showExportStatus("pdfcopied", saved.imageOnly());
                            } catch (IOException e) {
                                showExportStatus("copyfailed", saved.imageOnly());
                            }
                        }
                        case EMAIL_DRAFT -> runTask(
                                origin,
                                () -> openDraft.test(saved.path()),
                                opened ->
                                        showExportStatus(
                                                opened ? "draftopened" : "draftsaved",
                                                saved.imageOnly()),
                                "draftsaved");
                    }
                },
                "writefailed");
    }

    private void showExportStatus(String outcome, boolean imageOnly) {
        String message = msg(outcome);
        status.setText(
                imageOnly
                        ? Constant.messages.getString("wirezap.reportreview.imagesaved", message)
                        : message);
    }

    private void protectOriginal() {
        Path directory = choose("privatedir", true);
        if (directory == null) {
            return;
        }
        char[] secret = password(true);
        if (secret == null) {
            return;
        }
        String original = text.getText();
        runTask(
                protect,
                () -> {
                    try {
                        checkSeparate(directory, sharedFolders);
                        ReportReviewFiles.writeRecovery(directory, original, secret);
                        return directory;
                    } finally {
                        Arrays.fill(secret, '\0');
                    }
                },
                saved -> {
                    recoveryFolders.add(saved);
                    originalProtected = true;
                    status.setText(msg("protected"));
                    refreshActions();
                },
                "writefailed");
    }

    private static void checkSeparate(Path chosen, Set<Path> previousFolders) throws IOException {
        for (Path previous : previousFolders) {
            try {
                if (Files.isSameFile(previous, chosen)) {
                    throw new ReportReviewFiles.MixedFoldersException();
                }
            } catch (NoSuchFileException ignored) {
                // A previously used directory may have been removed.
            }
        }
    }

    private char[] password(boolean creating) {
        String problem = null;
        while (true) {
            var first = new JPasswordField(24);
            var second = new JPasswordField(24);
            first.setName("wirezap.reportreview.password");
            second.setName("wirezap.reportreview.confirm");
            var fields = new JPanel(new GridLayout(0, 1, 0, 4));
            if (problem != null) {
                var error = new JLabel(problem);
                error.setName("wirezap.reportreview.passwordfailed");
                fields.add(error);
                first.getAccessibleContext().setAccessibleDescription(problem);
                first.putClientProperty(
                        FlatClientProperties.OUTLINE, FlatClientProperties.OUTLINE_ERROR);
                second.putClientProperty(
                        FlatClientProperties.OUTLINE, FlatClientProperties.OUTLINE_ERROR);
            }
            var label = new JLabel(msg(creating ? "newpassword" : "password"));
            label.setLabelFor(first);
            fields.add(label);
            fields.add(first);
            if (creating) {
                label = new JLabel(msg("confirm"));
                label.setLabelFor(second);
                fields.add(label);
                fields.add(second);
            }
            var prompt =
                    new JOptionPane(
                            fields, JOptionPane.PLAIN_MESSAGE, JOptionPane.OK_CANCEL_OPTION) {
                        @Override
                        public void selectInitialValue() {
                            // Keep OK as the Enter button, but start typing in the password.
                            super.selectInitialValue();
                            first.requestFocusInWindow();
                        }
                    };
            prompt.setComponentOrientation(getComponentOrientation());
            try {
                var dialog =
                        prompt.createDialog(this, msg(creating ? "protecttitle" : "openrecovery"));
                dialog.setVisible(true);
                dialog.dispose();
                if (!Integer.valueOf(JOptionPane.OK_OPTION).equals(prompt.getValue())) {
                    return null;
                }
                char[] secret = first.getPassword();
                if (creating) {
                    char[] repeated = second.getPassword();
                    boolean valid =
                            ReportRecovery.validPassword(secret) && Arrays.equals(secret, repeated);
                    Arrays.fill(repeated, '\0');
                    if (!valid) {
                        // Ask again here so the chosen folder and the review stay as they are.
                        Arrays.fill(secret, '\0');
                        problem = msg("passwordfailed");
                        continue;
                    }
                }
                return secret;
            } finally {
                first.setText("");
                second.setText("");
            }
        }
    }

    /**
     * Runs a file operation off the event thread. Disabling the actions moves keyboard focus away,
     * so it returns to {@code origin} afterwards, or to the review text if that action is no longer
     * available.
     */
    private <T> void runTask(
            JComponent origin, Callable<T> operation, Consumer<T> success, String failure) {
        busy = true;
        clearAnnouncement();
        status.setText(msg("working"));
        refreshActions();
        new SwingWorker<T, Void>() {
            @Override
            protected T doInBackground() throws Exception {
                return operation.call();
            }

            @Override
            protected void done() {
                busy = false;
                refreshActions();
                try {
                    T value = get();
                    status.setText(" ");
                    success.accept(value);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    status.setText(msg(failure));
                } catch (ExecutionException e) {
                    Throwable cause = e.getCause();
                    String message = failure;
                    if (cause instanceof ReportReviewFiles.MixedFoldersException) {
                        message = "separate";
                    } else if (cause instanceof ReportReviewFiles.ExportPendingException) {
                        message = "pending";
                    } else if (cause instanceof FileAlreadyExistsException) {
                        message = "exists";
                    } else if (cause instanceof ReportReviewPdf.UnsupportedTextException) {
                        message = "pdfunsupported";
                    }
                    status.setText(msg(message));
                }
                // A successful email export starts a second task that reports the outcome.
                if (!busy && isDisplayable()) {
                    returnFocus(origin);
                }
            }
        }.execute();
    }

    /**
     * Returns focus to the control that started an action, or to the review text if that control is
     * no longer available, and lets it carry the outcome for screen readers.
     */
    private void returnFocus(JComponent origin) {
        JComponent target =
                origin.isEnabled() && origin.isShowing() && origin.isFocusable() ? origin : text;
        target.requestFocusInWindow();
        announce(target, status.getText());
    }

    /**
     * Swing has no live regions. Screen readers speak a description change on the focused control
     * and read the description when a control gains focus, so the outcome stays there until focus
     * moves on.
     */
    private void announce(JComponent target, String message) {
        if (message.isBlank()) {
            clearAnnouncement();
            return;
        }
        if (announced != target) {
            clearAnnouncement();
            announced = target;
            target.addFocusListener(announcementReader);
        }
        stopPendingAnnouncement();
        long wait =
                target == lastFocused
                        ? FOCUS_SETTLE_MS - (System.nanoTime() - lastFocusedAt) / 1_000_000
                        : 0;
        if (wait <= 0) {
            // A new outcome on the same control replaces the old one directly, so its tooltip is
            // not read in between.
            target.getAccessibleContext().setAccessibleDescription(message);
            return;
        }
        pendingAnnouncement =
                new Timer(
                        (int) wait,
                        event -> {
                            pendingAnnouncement = null;
                            if (announced == target) {
                                target.getAccessibleContext().setAccessibleDescription(message);
                            }
                        });
        pendingAnnouncement.setRepeats(false);
        pendingAnnouncement.start();
    }

    private void stopPendingAnnouncement() {
        if (pendingAnnouncement != null) {
            pendingAnnouncement.stop();
            pendingAnnouncement = null;
        }
    }

    private void clearAnnouncement() {
        stopPendingAnnouncement();
        if (announced == null) {
            return;
        }
        JComponent previous = announced;
        announced = null;
        previous.removeFocusListener(announcementReader);
        if (previous.isFocusOwner()) {
            // Keep the outcome until focus moves on, such as when a task disables the control.
            previous.addFocusListener(
                    new FocusAdapter() {
                        @Override
                        public void focusLost(FocusEvent event) {
                            if (!event.isTemporary()) {
                                previous.removeFocusListener(this);
                                restoreDescription(previous);
                            }
                        }
                    });
        } else {
            restoreDescription(previous);
        }
    }

    /**
     * Restores a control's own description once the focus change has been delivered. The dialog's
     * controls have no description of their own; buttons fall back to their tooltip, which a screen
     * reader would otherwise read as news on the control it is leaving.
     */
    private void restoreDescription(JComponent previous) {
        SwingUtilities.invokeLater(
                () -> {
                    if (announced != previous) {
                        previous.getAccessibleContext().setAccessibleDescription(null);
                    }
                });
    }

    private static final class ReviewArea extends JTextArea {
        ReviewArea() {
            super(20, 66);
            setEditable(false);
            setLineWrap(true);
            setWrapStyleWord(true);
            setTransferHandler(null);
            // Preserve the platform copy shortcut without Swing's unrestricted transfer handler.
            getActionMap().put(DefaultEditorKit.copyAction, new DefaultEditorKit.CopyAction());
            getActionMap().put("copy", new DefaultEditorKit.CopyAction());
            // A look and feel keeps a caret that is not its own when the theme changes.
            var caret = new ReviewCaret();
            caret.setBlinkRate(getCaret().getBlinkRate());
            setCaret(caret);
            caret.setSelectionVisible(true);
        }

        /**
         * Keeps the passage a redaction will replace highlighted while a button has focus, and
         * shows a passage that Find Sensitive Text or Undo Redaction selects. Swing hides the
         * selection whenever the text loses focus, such as when the user moves to Redact Selection.
         */
        private static final class ReviewCaret extends DefaultCaret {
            @Override
            public void setSelectionVisible(boolean visible) {
                super.setSelectionVisible(true);
            }
        }

        @Override
        public String getSelectedText() {
            // Swing's caret otherwise publishes every highlight to the X11 primary selection.
            return "";
        }

        @Override
        public AccessibleContext getAccessibleContext() {
            if (accessibleContext == null) {
                accessibleContext = new AccessibleReviewArea();
            }
            return accessibleContext;
        }

        /** Screen readers announce the passage a redaction will remove. */
        private final class AccessibleReviewArea extends AccessibleJTextArea {
            @Override
            public String getSelectedText() {
                int start = ReviewArea.this.getSelectionStart();
                int end = ReviewArea.this.getSelectionEnd();
                if (start >= end) {
                    return null;
                }
                try {
                    return ReviewArea.this.getText(start, end - start);
                } catch (BadLocationException e) {
                    return null;
                }
            }
        }

        @Override
        public void copy() {
            if (getSelectionEnd() <= getSelectionStart()) {
                return;
            }
            try {
                String visible =
                        getText(getSelectionStart(), getSelectionEnd() - getSelectionStart());
                Toolkit.getDefaultToolkit()
                        .getSystemClipboard()
                        .setContents(new StringSelection(visible), null);
            } catch (BadLocationException | IllegalStateException e) {
                Toolkit.getDefaultToolkit().beep();
            }
        }
    }

    /** Outcome text that wraps in a narrow window instead of hiding its advice. */
    private static final class StatusArea extends JTextArea {
        StatusArea() {
            setEditable(false);
            setFocusable(false);
            setLineWrap(true);
            setWrapStyleWord(true);
            setOpaque(false);
            setBorder(BorderFactory.createEmptyBorder());
            addComponentListener(
                    new ComponentAdapter() {
                        @Override
                        public void componentResized(ComponentEvent event) {
                            // The wrapped height depends on the width the layout just assigned.
                            revalidate();
                        }
                    });
        }

        @Override
        public void updateUI() {
            super.updateUI();
            setFont(UIManager.getFont("Label.font"));
            setForeground(UIManager.getColor("Label.foreground"));
        }
    }
}
