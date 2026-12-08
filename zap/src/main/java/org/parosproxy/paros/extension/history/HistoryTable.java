/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2017 The ZAP Development Team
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

import javax.swing.JLabel;
import javax.swing.event.RowSorterEvent;
import javax.swing.event.TableModelEvent;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.view.table.HistoryReferencesTable;

/** A {@code HistoryReferencesTable} for History tab. */
class HistoryTable extends HistoryReferencesTable {

    private static final long serialVersionUID = 1L;

    private final JLabel emptyMessage =
            new JLabel(Constant.messages.getString("history.view.empty"));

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
