/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2017 The ZAP Development Team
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
package org.parosproxy.paros.extension.history;

import java.awt.Insets;
import javax.swing.JLabel;
import javax.swing.JLayer;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.event.RowSorterEvent;
import javax.swing.event.TableModelEvent;
import javax.swing.plaf.LayerUI;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.view.table.HistoryReferencesTable;

/** A {@code HistoryReferencesTable} for History tab. */
class HistoryTable extends HistoryReferencesTable {

    private static final long serialVersionUID = 1L;

    private final JLabel emptyMessage =
            new JLabel(Constant.messages.getString("history.view.empty"));

    private JPanel emptyLayer;

    /** Constructs a {@code HistoryTable}. */
    public HistoryTable() {
        super(new HistoryTableModel());

        emptyMessage.setToolTipText(Constant.messages.getString("history.view.empty.help"));
        // A labelling component would keep naming the table after rows appear.
        getAccessibleContext()
                .setAccessibleName(Constant.messages.getString("history.panel.title"));
        updateEmptyMessage();
        setAutoCreateColumnsFromModel(false);

        setName("History Table");
        super.loadColumnConfiguration("HistoryTable");
        if (this.config == null) {
            this.applyDefaultColumnConfigurations();
        }
    }

    @Override
    protected void applyDefaultColumnConfigurations() {
        getColumnExt(Constant.messages.getString("view.href.table.header.timestamp.response"))
                .setVisible(false);
        getColumnExt(Constant.messages.getString("view.href.table.header.size.requestheader"))
                .setVisible(false);
        getColumnExt(Constant.messages.getString("view.href.table.header.size.requestbody"))
                .setVisible(false);
        getColumnExt(Constant.messages.getString("view.href.table.header.size.responseheader"))
                .setVisible(false);
        getColumnExt(Constant.messages.getString("view.href.table.header.hostname"))
                .setVisible(false);
        getColumnExt(Constant.messages.getString("view.href.table.header.pathandquery"))
                .setVisible(false);
    }

    JLabel getEmptyMessage() {
        return emptyMessage;
    }

    /**
     * Wraps the table's scroll pane so the empty hint floats over the table body.
     *
     * <p>Unlike a panel, a layer paints the hint correctly over the changing table, and its glass
     * pane passes mouse events through except over the hint. The glass pane shows only while the
     * table is empty.
     */
    JLayer<JScrollPane> withEmptyMessage(JScrollPane scroll) {
        var layer =
                new JLayer<>(
                        scroll,
                        new LayerUI<JScrollPane>() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void doLayout(JLayer<? extends JScrollPane> layer) {
                                super.doLayout(layer);
                                placeEmptyMessage(layer);
                            }
                        });
        emptyLayer = layer.getGlassPane();
        emptyLayer.setLayout(null);
        emptyLayer.add(emptyMessage);
        updateEmptyMessage();
        return layer;
    }

    private void placeEmptyMessage(JLayer<? extends JScrollPane> layer) {
        // Center the hint in the table body, below the column headers. The header height is
        // read on each layout, so a new font or look and feel keeps the hint in place.
        Insets insets = layer.getView().getInsets();
        int top = insets.top + getTableHeader().getPreferredSize().height;
        int width = layer.getWidth() - insets.left - insets.right;
        int height = layer.getHeight() - top - insets.bottom;
        var size = emptyMessage.getPreferredSize();
        int labelWidth = Math.min(size.width, Math.max(0, width));
        emptyMessage.setBounds(
                insets.left + (width - labelWidth) / 2,
                top + Math.max(0, (height - size.height) / 2),
                labelWidth,
                size.height);
    }

    @Override
    public void tableChanged(TableModelEvent event) {
        super.tableChanged(event);
        updateEmptyMessage();
    }

    @Override
    public void sorterChanged(RowSorterEvent event) {
        super.sorterChanged(event);
        updateEmptyMessage();
    }

    private void updateEmptyMessage() {
        // JTable can notify listeners while its superclass constructor is running.
        if (emptyMessage != null) {
            boolean empty = getRowCount() == 0;
            emptyMessage.setVisible(empty);
            if (emptyLayer != null) {
                emptyLayer.setVisible(empty);
            }
            // Assistive technology reads the hint only while the table has no visible rows.
            getAccessibleContext()
                    .setAccessibleDescription(
                            empty
                                    ? Constant.messages.getString("history.view.empty.description")
                                    : null);
        }
    }

    /**
     * Sets whether or not the selected message should be displayed in Request/Response tabs.
     *
     * @param display {@code true} if the selected message should be displayed, {@code false}
     *     otherwise.
     */
    void setDisplaySelectedMessage(boolean display) {
        getDefaultSelectionListener().setEnabled(display);
    }
}
