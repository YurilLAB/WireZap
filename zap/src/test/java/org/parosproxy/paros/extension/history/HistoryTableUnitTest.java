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
package org.parosproxy.paros.extension.history;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.util.Locale;
import javax.swing.JScrollPane;
import javax.swing.SwingUtilities;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.HistoryReference;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.view.table.DefaultHistoryReferencesTableEntry;
import org.zaproxy.zap.view.table.HistoryReferencesTableModel.Column;

class HistoryTableUnitTest extends WithConfigsTest {

    @BeforeEach
    void useEnglishMessages() {
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @Test
    void accessibleNameStaysOnTheTableAndTheEmptyHintFollowsTheVisibleRows() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var table = new HistoryTable();
                    var context = table.getAccessibleContext();
                    assertEquals("History", context.getAccessibleName());
                    assertTrue(table.getEmptyMessage().isVisible());
                    assertEquals(
                            "No requests in this view. Browse through the proxy or check the"
                                    + " History filters.",
                            context.getAccessibleDescription());

                    var model = (HistoryTableModel) table.getModel();
                    model.addEntry(new DefaultHistoryReferencesTableEntry(request(), columns()));
                    assertEquals(1, table.getRowCount());
                    assertEquals("History", context.getAccessibleName());
                    assertFalse(table.getEmptyMessage().isVisible());
                    assertNull(context.getAccessibleDescription());

                    model.clear();
                    assertEquals("History", context.getAccessibleName());
                    assertTrue(table.getEmptyMessage().isVisible());
                    assertEquals(
                            Constant.messages.getString("history.view.empty.description"),
                            context.getAccessibleDescription());
                });
    }

    @Test
    void emptyHintFloatsOverTheTableBodyAndOnlyWhileTheTableIsEmpty() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var table = new HistoryTable();
                    var layer = table.withEmptyMessage(new JScrollPane(table));
                    var hint = table.getEmptyMessage();
                    var glass = layer.getGlassPane();
                    layer.setSize(600, 400);
                    layer.doLayout();

                    assertSame(glass, hint.getParent());
                    assertTrue(glass.isVisible());
                    // A layer that shows overlapping children must not use optimized drawing.
                    assertFalse(layer.isOptimizedDrawingEnabled());
                    var insets = layer.getView().getInsets();
                    int top = insets.top + table.getTableHeader().getPreferredSize().height;
                    var bounds = hint.getBounds();
                    assertTrue(bounds.y >= top, bounds + " overlaps the column headers");
                    assertEquals(
                            (top + 400 - insets.bottom) / 2.0,
                            bounds.getCenterY(),
                            1.0,
                            bounds.toString());
                    assertEquals(300, bounds.getCenterX(), 1.0, bounds.toString());
                    // Clicks reach the table everywhere except on the hint itself.
                    assertFalse(glass.contains(5, 395));
                    assertTrue(
                            glass.contains((int) bounds.getCenterX(), (int) bounds.getCenterY()));

                    // A larger header font moves the hint down on the next layout.
                    var header = table.getTableHeader();
                    header.setFont(header.getFont().deriveFont(header.getFont().getSize2D() * 3));
                    layer.doLayout();
                    int largerTop = insets.top + header.getPreferredSize().height;
                    assertTrue(largerTop > top);
                    assertTrue(hint.getY() >= largerTop, hint.getBounds().toString());

                    var model = (HistoryTableModel) table.getModel();
                    model.addEntry(new DefaultHistoryReferencesTableEntry(request(), columns()));
                    assertFalse(glass.isVisible());
                    assertFalse(
                            glass.contains((int) bounds.getCenterX(), (int) bounds.getCenterY()));
                    model.clear();
                    assertTrue(glass.isVisible());
                });
    }

    private static HistoryReference request() {
        HistoryReference reference =
                mock(HistoryReference.class, withSettings().strictness(Strictness.LENIENT));
        given(reference.getHistoryId()).willReturn(1);
        given(reference.getMethod()).willReturn("GET");
        try {
            given(reference.getURI()).willReturn(new URI("https://example.com/status", true));
        } catch (Exception e) {
            throw new AssertionError(e);
        }
        return reference;
    }

    private static Column[] columns() {
        return new Column[] {Column.HREF_ID, Column.METHOD, Column.URL};
    }
}
