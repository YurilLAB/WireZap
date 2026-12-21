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
package org.zaproxy.zap.extension.adaptivespider;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.EventQueue;
import java.awt.Font;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import javax.swing.BorderFactory;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.table.AbstractTableModel;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.extension.adaptivespider.crawl.Crawler;
import org.zaproxy.zap.extension.adaptivespider.crawl.Evidence;
import org.zaproxy.zap.model.ScanController;
import org.zaproxy.zap.model.Target;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.DisplayUtils;
import org.zaproxy.zap.view.ScanPanel2;

/** Keeps the Adaptive Spider scans. Scans start only through {@link #start}. */
public class AdaptiveSpiderController implements ScanController<AdaptiveSpiderScan> {

    private static final Logger LOGGER = LogManager.getLogger(AdaptiveSpiderController.class);

    private final Function<ScanRequest, AdaptiveSpiderScan> factory;
    private final Map<Integer, AdaptiveSpiderScan> scans = new LinkedHashMap<>();
    private int nextId;
    private volatile Consumer<AdaptiveSpiderScan> startListener;

    AdaptiveSpiderController(Function<ScanRequest, AdaptiveSpiderScan> factory) {
        this.factory = factory;
    }

    /**
     * Sets what is told of each scan once it has started (the desktop's Adaptive Spider tab), or
     * {@code null}. It only hears of scans; it cannot start one.
     */
    void setStartListener(Consumer<AdaptiveSpiderScan> listener) {
        this.startListener = listener;
    }

    /** Starts a scan; the request is the first context-specific object. */
    @Override
    public int startScan(
            String displayName, Target target, User user, Object[] contextSpecificObjects) {
        if (contextSpecificObjects == null
                || contextSpecificObjects.length == 0
                || !(contextSpecificObjects[0] instanceof ScanRequest)) {
            throw new IllegalArgumentException("A ScanRequest is required.");
        }
        return start(displayName, (ScanRequest) contextSpecificObjects[0]);
    }

    /** Builds and starts a scan; returns its id. */
    public int start(String displayName, ScanRequest request) {
        AdaptiveSpiderScan scan = factory.apply(request);
        synchronized (scans) {
            int id = nextId++;
            scan.setScanId(id);
            scan.setDisplayName(displayName);
            scans.put(id, scan);
        }
        scan.start();
        Consumer<AdaptiveSpiderScan> listener = startListener;
        if (listener != null) {
            try {
                listener.accept(scan);
            } catch (RuntimeException e) {
                // The scan runs whatever the tab makes of it.
                LOGGER.warn("Adaptive Spider tab not told of scan {}: {}", scan.getScanId(), e, e);
            }
        }
        return scan.getScanId();
    }

    @Override
    public List<AdaptiveSpiderScan> getAllScans() {
        synchronized (scans) {
            return new ArrayList<>(scans.values());
        }
    }

    @Override
    public List<AdaptiveSpiderScan> getActiveScans() {
        List<AdaptiveSpiderScan> active = new ArrayList<>();
        for (AdaptiveSpiderScan s : getAllScans()) {
            if (s.isRunning()) {
                active.add(s);
            }
        }
        return active;
    }

    @Override
    public AdaptiveSpiderScan getScan(int id) {
        synchronized (scans) {
            return scans.get(id);
        }
    }

    @Override
    public void stopScan(int id) {
        AdaptiveSpiderScan s = getScan(id);
        if (s != null) {
            s.stopScan();
        }
    }

    @Override
    public void stopAllScans() {
        getAllScans().forEach(AdaptiveSpiderScan::stopScan);
    }

    @Override
    public void pauseScan(int id) {
        AdaptiveSpiderScan s = getScan(id);
        if (s != null) {
            s.pauseScan();
        }
    }

    @Override
    public void pauseAllScans() {
        getAllScans().forEach(AdaptiveSpiderScan::pauseScan);
    }

    @Override
    public void resumeScan(int id) {
        AdaptiveSpiderScan s = getScan(id);
        if (s != null) {
            s.resumeScan();
        }
    }

    @Override
    public void resumeAllScans() {
        getAllScans().forEach(AdaptiveSpiderScan::resumeScan);
    }

    /** Stops the scan if running and forgets it. */
    @Override
    public AdaptiveSpiderScan removeScan(int id) {
        AdaptiveSpiderScan s;
        synchronized (scans) {
            s = scans.remove(id);
        }
        if (s != null) {
            s.stopScan();
        }
        return s;
    }

    @Override
    public int removeAllScans() {
        List<AdaptiveSpiderScan> all;
        synchronized (scans) {
            all = new ArrayList<>(scans.values());
            scans.clear();
        }
        all.forEach(AdaptiveSpiderScan::stopScan);
        return all.size();
    }

    @Override
    public int removeFinishedScans() {
        int n = 0;
        synchronized (scans) {
            for (Iterator<AdaptiveSpiderScan> it = scans.values().iterator(); it.hasNext(); ) {
                if (!it.next().isRunning()) {
                    it.remove();
                    n++;
                }
            }
        }
        return n;
    }

    @Override
    public AdaptiveSpiderScan getLastScan() {
        synchronized (scans) {
            AdaptiveSpiderScan last = null;
            for (AdaptiveSpiderScan s : scans.values()) {
                last = s;
            }
            return last;
        }
    }

    /**
     * One table of a scan's results: fixed columns, rows replaced as the crawl goes on.
     *
     * <p>Package-private for the tests.
     */
    @SuppressWarnings("serial")
    static final class RowsModel extends AbstractTableModel {

        private static final long serialVersionUID = 1L;

        private final String[] columns;
        private final Class<?>[] classes;
        private transient List<Object[]> rows = List.of();

        RowsModel(String... columnKeys) {
            columns = new String[columnKeys.length];
            classes = new Class<?>[columnKeys.length];
            for (int i = 0; i < columnKeys.length; i++) {
                columns[i] = Constant.messages.getString(columnKeys[i]);
                classes[i] = Object.class;
            }
        }

        /** Replaces the rows, keeping the table's selection when nothing changed. */
        void setRows(List<Object[]> newRows) {
            if (sameRows(rows, newRows)) {
                return;
            }
            rows = List.copyOf(newRows);
            boolean structure = false;
            for (int c = 0; c < classes.length; c++) {
                Class<?> found = Object.class;
                for (Object[] row : rows) {
                    if (row[c] != null) {
                        found = row[c].getClass();
                        break;
                    }
                }
                if (found != Object.class && classes[c] != found) {
                    classes[c] = found;
                    structure = true;
                }
            }
            if (structure) {
                // New column classes need new renderers and sorting comparators.
                fireTableStructureChanged();
            } else {
                fireTableDataChanged();
            }
        }

        private static boolean sameRows(List<Object[]> a, List<Object[]> b) {
            if (a.size() != b.size()) {
                return false;
            }
            for (int i = 0; i < a.size(); i++) {
                if (!java.util.Arrays.equals(a.get(i), b.get(i))) {
                    return false;
                }
            }
            return true;
        }

        Object[] getRow(int row) {
            return row >= 0 && row < rows.size() ? rows.get(row) : null;
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return columns.length;
        }

        @Override
        public String getColumnName(int column) {
            return columns[column];
        }

        @Override
        public Class<?> getColumnClass(int column) {
            // Fixed per table: the renderer asks for every cell it paints.
            return classes[column];
        }

        @Override
        public Object getValueAt(int row, int column) {
            return rows.get(row)[column];
        }
    }

    /** The rows of the Pages table: every request the crawl made or found and left. */
    static List<Object[]> pageRows(Evidence evidence) {
        List<Object[]> rows = new ArrayList<>();
        for (Evidence.Node n : evidence.getNodes()) {
            rows.add(
                    new Object[] {
                        n.identity(),
                        n.method(),
                        n.url(),
                        n.status() > 0 ? n.status() : null,
                        n.verified(),
                        n.reason(),
                        n.source(),
                        n.depth() >= 0 ? n.depth() : null,
                        n.historyId()
                    });
        }
        return rows;
    }

    /** The rows of the Gaps table: what the crawl did not cover and why. */
    static List<Object[]> gapRows(Evidence evidence) {
        List<Object[]> rows = new ArrayList<>();
        for (Evidence.Gap g : evidence.getGaps()) {
            rows.add(new Object[] {g.kind(), g.identity(), g.target(), g.reason(), g.count()});
        }
        return rows;
    }

    /** The rows of the Not Sent table: actions refused for their risk class. */
    static List<Object[]> skippedRows(Evidence evidence) {
        List<Object[]> rows = new ArrayList<>();
        for (Evidence.SkippedAction s : evidence.getSkippedActions()) {
            rows.add(
                    new Object[] {
                        s.identity(), s.method(), s.url(), s.riskClass(), s.reason(), s.foundOn()
                    });
        }
        return rows;
    }

    /** The rows of the Attack Surface table: requests found and left for the user to authorise. */
    static List<Object[]> observedRows(Evidence evidence) {
        List<Object[]> rows = new ArrayList<>();
        for (Evidence.Observed o : evidence.getObserved()) {
            rows.add(
                    new Object[] {
                        o.identity(), o.method(), o.url(), o.riskClass(), o.reason(), o.foundOn()
                    });
        }
        return rows;
    }

    /** One line about a scan: its state, counts, time and what it may send. */
    static String summaryOf(AdaptiveSpiderScan scan) {
        Crawler c = scan.getCrawler();
        String state;
        if (c.isFinished()) {
            state =
                    Constant.messages.getString(
                            "adaptiveSpider.panel.state.ended", c.getStopReason().getApiName());
        } else if (c.isPaused()) {
            state = Constant.messages.getString("adaptiveSpider.panel.state.paused");
        } else {
            state = Constant.messages.getString("adaptiveSpider.panel.state.running");
        }
        long seconds = c.getElapsedMillis() / 1000;
        return Constant.messages.getString(
                "adaptiveSpider.panel.summary",
                scan.getStartUrl(),
                state,
                Integer.toString(c.getRequestCount()),
                Integer.toString(c.getStateCount()),
                Integer.toString(c.getEvidence().getGapCount()),
                Integer.toString(c.getEvidence().getSkippedCount()),
                String.format(Locale.ROOT, "%d:%02d", seconds / 60, seconds % 60),
                ExtensionAdaptiveSpider.describe(c.getConfig().getActionPolicy()));
    }

    /**
     * The Adaptive Spider tab: each scan's progress, then the pages it crawled, the gaps it left,
     * the actions it did not send and its attack surface. A scan that found nothing says why at the
     * top. Built only with a view; it starts nothing itself (New Scan opens the dialog).
     */
    @SuppressWarnings("serial")
    static final class ResultsPanel
            extends ScanPanel2<AdaptiveSpiderScan, AdaptiveSpiderController> {

        private static final long serialVersionUID = 1L;

        static final String PREFIX = "adaptiveSpider";
        private static final int REFRESH_MILLIS = 1000;
        private static final int SCANS_SHOWN = 20;

        // Built from the super constructor (getWorkPanel, getNewScanButton): no initialisers.
        private transient Runnable newScan;
        private transient Function<AdaptiveSpiderScan, String> problemOf;
        private JButton newScanButton;
        private JPanel workPanel;
        private JTextArea summary;
        private JTabbedPane tabs;
        private RowsModel pages;
        private RowsModel gaps;
        private RowsModel skipped;
        private RowsModel observed;
        private JTable pagesTable;
        private Timer refresher;

        ResultsPanel(
                AdaptiveSpiderController controller,
                Runnable newScan,
                Function<AdaptiveSpiderScan, String> problemOf) {
            super(PREFIX, icon(), controller);
            this.newScan = newScan;
            this.problemOf = problemOf;
            refresher = new Timer(REFRESH_MILLIS, e -> refresh());
            refresher.setRepeats(true);
        }

        static ImageIcon icon() {
            java.net.URL url = ResultsPanel.class.getResource("/resource/icon/16/spider.png");
            return url == null ? null : DisplayUtils.getScaledIcon(new ImageIcon(url));
        }

        @Override
        protected Component getWorkPanel() {
            if (workPanel == null) {
                pages =
                        new RowsModel(
                                "adaptiveSpider.panel.col.identity",
                                "adaptiveSpider.panel.col.method",
                                "adaptiveSpider.panel.col.url",
                                "adaptiveSpider.panel.col.status",
                                "adaptiveSpider.panel.col.verified",
                                "adaptiveSpider.panel.col.reason",
                                "adaptiveSpider.panel.col.source",
                                "adaptiveSpider.panel.col.depth",
                                "adaptiveSpider.panel.col.historyId");
                gaps =
                        new RowsModel(
                                "adaptiveSpider.panel.col.kind",
                                "adaptiveSpider.panel.col.identity",
                                "adaptiveSpider.panel.col.target",
                                "adaptiveSpider.panel.col.reason",
                                "adaptiveSpider.panel.col.count");
                skipped =
                        new RowsModel(
                                "adaptiveSpider.panel.col.identity",
                                "adaptiveSpider.panel.col.method",
                                "adaptiveSpider.panel.col.url",
                                "adaptiveSpider.panel.col.risk",
                                "adaptiveSpider.panel.col.reason",
                                "adaptiveSpider.panel.col.foundOn");
                observed =
                        new RowsModel(
                                "adaptiveSpider.panel.col.identity",
                                "adaptiveSpider.panel.col.method",
                                "adaptiveSpider.panel.col.url",
                                "adaptiveSpider.panel.col.risk",
                                "adaptiveSpider.panel.col.reason",
                                "adaptiveSpider.panel.col.foundOn");
                summary = new JTextArea();
                summary.setName("adaptiveSpider.panel.summary");
                summary.setEditable(false);
                summary.setLineWrap(true);
                summary.setWrapStyleWord(true);
                summary.setOpaque(false);
                summary.setFont(UIManager.getFont("Label.font"));
                summary.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
                summary.setText(Constant.messages.getString("adaptiveSpider.panel.empty"));
                summary.getAccessibleContext()
                        .setAccessibleName(
                                Constant.messages.getString("adaptiveSpider.panel.summaryName"));

                pagesTable =
                        table(
                                pages,
                                "adaptiveSpider.panel.tab.pages",
                                80,
                                60,
                                420,
                                55,
                                60,
                                150,
                                100,
                                50,
                                70);
                pagesTable
                        .getSelectionModel()
                        .addListSelectionListener(
                                e -> {
                                    if (!e.getValueIsAdjusting()) {
                                        showSelectedPage();
                                    }
                                });
                tabs = new JTabbedPane();
                tabs.setName("adaptiveSpider.panel.tabs");
                addTab(pagesTable, "adaptiveSpider.panel.tab.pages");
                addTab(
                        table(gaps, "adaptiveSpider.panel.tab.gaps", 80, 80, 300, 420, 60),
                        "adaptiveSpider.panel.tab.gaps");
                addTab(
                        table(
                                skipped,
                                "adaptiveSpider.panel.tab.skipped",
                                80,
                                60,
                                380,
                                110,
                                260,
                                300),
                        "adaptiveSpider.panel.tab.skipped");
                addTab(
                        table(
                                observed,
                                "adaptiveSpider.panel.tab.observed",
                                80,
                                60,
                                380,
                                110,
                                260,
                                300),
                        "adaptiveSpider.panel.tab.observed");

                workPanel = new JPanel(new BorderLayout());
                workPanel.add(summary, BorderLayout.NORTH);
                workPanel.add(tabs, BorderLayout.CENTER);
            }
            return workPanel;
        }

        /**
         * A results table, its columns sized so the URL and reason get the room (the table resets
         * them when its columns change type, so they are sized again then).
         */
        private static JTable table(RowsModel model, String nameKey, int... widths) {
            JTable table = new JTable(model);
            sizeColumns(table, widths);
            model.addTableModelListener(
                    e -> {
                        if (e.getFirstRow() == javax.swing.event.TableModelEvent.HEADER_ROW) {
                            EventQueue.invokeLater(() -> sizeColumns(table, widths));
                        }
                    });
            table.setName(nameKey);
            table.setAutoCreateRowSorter(true);
            table.setFillsViewportHeight(true);
            table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            table.getAccessibleContext()
                    .setAccessibleName(Constant.messages.getString(nameKey + ".name"));
            return table;
        }

        static void sizeColumns(JTable table, int... widths) {
            javax.swing.table.TableColumnModel columns = table.getColumnModel();
            for (int i = 0; i < widths.length && i < columns.getColumnCount(); i++) {
                columns.getColumn(i).setPreferredWidth(widths[i]);
            }
        }

        private void addTab(JTable table, String key) {
            tabs.addTab(Constant.messages.getString(key), new JScrollPane(table));
            tabs.setToolTipTextAt(
                    tabs.getTabCount() - 1, Constant.messages.getString(key + ".tooltip"));
        }

        @Override
        protected JButton getNewScanButton() {
            if (newScanButton == null) {
                newScanButton =
                        new JButton(Constant.messages.getString("adaptiveSpider.panel.newScan"));
                newScanButton.setName("adaptiveSpider.panel.newScan");
                newScanButton.setIcon(icon());
                newScanButton.setToolTipText(
                        Constant.messages.getString("adaptiveSpider.panel.newScan.tooltip"));
                newScanButton.addActionListener(
                        e -> {
                            if (newScan != null) {
                                newScan.run();
                            }
                        });
            }
            return newScanButton;
        }

        @Override
        protected int getNumberOfScansToShow() {
            return SCANS_SHOWN;
        }

        @Override
        protected void switchView(AdaptiveSpiderScan scan) {
            show(scan);
        }

        /** A scan started (from anywhere): list it, select it and follow it until it ends. */
        void started(AdaptiveSpiderScan scan) {
            runOnEdt(
                    () -> {
                        scannerStarted(scan);
                        refresher.start();
                    });
        }

        /** A scan ended: refresh it one last time. */
        void ended(AdaptiveSpiderScan scan) {
            runOnEdt(
                    () -> {
                        scanFinshed(scan.getScanId(), scan.getStartUrl());
                        refresh();
                    });
        }

        private static void runOnEdt(Runnable r) {
            if (EventQueue.isDispatchThread()) {
                r.run();
            } else {
                EventQueue.invokeLater(r);
            }
        }

        private void refresh() {
            try {
                AdaptiveSpiderScan selected = getSelectedScanner();
                if (selected != null) {
                    scanProgress(selected.getScanId(), selected.getStartUrl(), 0, 100);
                    show(selected);
                }
                if (getController().getActiveScans().isEmpty()) {
                    refresher.stop();
                }
            } catch (RuntimeException e) {
                // Never let a refresh fault take the tab down: the next tick tries again.
                LOGGER.warn("Adaptive Spider tab not refreshed: {}", e.toString(), e);
            }
        }

        /** Shows the scan's results, or the tab's empty text when no scan is selected. */
        void show(AdaptiveSpiderScan scan) {
            if (workPanel == null) {
                return;
            }
            if (scan == null) {
                summary.setText(Constant.messages.getString("adaptiveSpider.panel.empty"));
                summary.setForeground(UIManager.getColor("Label.foreground"));
                for (RowsModel m : List.of(pages, gaps, skipped, observed)) {
                    m.setRows(List.of());
                }
                return;
            }
            Evidence evidence = scan.getCrawler().getEvidence();
            pages.setRows(pageRows(evidence));
            gaps.setRows(gapRows(evidence));
            skipped.setRows(skippedRows(evidence));
            observed.setRows(observedRows(evidence));
            updateTabTitles();
            String text = summaryOf(scan);
            String problem =
                    scan.getCrawler().isFinished() && problemOf != null
                            ? problemOf.apply(scan)
                            : null;
            if (problem != null) {
                summary.setText(text + "\n" + problem);
                summary.setForeground(problemColour());
                summary.setFont(summary.getFont().deriveFont(Font.BOLD));
            } else {
                summary.setText(text);
                summary.setForeground(UIManager.getColor("Label.foreground"));
                summary.setFont(UIManager.getFont("Label.font"));
            }
        }

        private void updateTabTitles() {
            String[] keys = {
                "adaptiveSpider.panel.tab.pages",
                "adaptiveSpider.panel.tab.gaps",
                "adaptiveSpider.panel.tab.skipped",
                "adaptiveSpider.panel.tab.observed"
            };
            RowsModel[] models = {pages, gaps, skipped, observed};
            for (int i = 0; i < keys.length && i < tabs.getTabCount(); i++) {
                tabs.setTitleAt(
                        i,
                        Constant.messages.getString(keys[i])
                                + " ("
                                + models[i].getRowCount()
                                + ")");
            }
        }

        private static Color problemColour() {
            Color c = UIManager.getColor("Component.error.focusedBorderColor");
            return c != null ? c : new Color(0xB0, 0x20, 0x20);
        }

        /** Shows the selected page's request and answer in the Request and Response tabs. */
        private void showSelectedPage() {
            int viewRow = pagesTable.getSelectedRow();
            if (viewRow < 0) {
                return;
            }
            Object[] row = pages.getRow(pagesTable.convertRowIndexToModel(viewRow));
            if (row == null || !(row[8] instanceof Integer id) || id <= 0) {
                return;
            }
            try {
                HistoryReference ref = new HistoryReference(id);
                View.getSingleton().displayMessage(ref.getHttpMessage());
            } catch (Exception e) {
                // The session may have been closed or the record pruned.
                LOGGER.debug("Page {} not shown: {}", id, e.getMessage());
            }
        }

        /** The currently shown text at the top of the tab, for the tests. */
        String getSummaryText() {
            return summary == null ? "" : summary.getText();
        }

        RowsModel getPagesModel() {
            return pages;
        }

        RowsModel getGapsModel() {
            return gaps;
        }

        @Override
        public void reset() {
            super.reset();
            show(null);
        }

        @Override
        protected void unload() {
            if (refresher != null) {
                refresher.stop();
            }
            super.unload();
        }
    }
}
