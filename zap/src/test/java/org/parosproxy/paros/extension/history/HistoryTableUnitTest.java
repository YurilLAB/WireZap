/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.util.Locale;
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
