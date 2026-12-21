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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.withSettings;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import javax.swing.JButton;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.event.TableModelEvent;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.db.RecordHistory;
import org.parosproxy.paros.db.TableHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.extension.history.HistoryFilterPlusDialog;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.view.table.DefaultHistoryReferencesTableEntry;
import org.zaproxy.zap.view.table.HistoryReferencesTableModel.Column;

class HistoryTableUnitTest extends WithConfigsTest {

    /**
     * The test bridge for rust/history-benchmark. Rust supplies the workloads and checks results.
     */
    public static void main(String[] args) throws Exception {
        var input = new DataInputStream(new BufferedInputStream(System.in));
        var output = new DataOutputStream(new BufferedOutputStream(System.out));
        // Keep application startup messages out of the benchmark's binary response stream.
        System.setOut(System.err);
        Constant.messages = new I18N(Locale.ENGLISH);
        var table = mock(TableHistory.class, withSettings().stubOnly());
        HistoryReference.setTableHistory(table);
        var record = new AtomicReference<RecordHistory>();
        given(table.read(anyInt())).willAnswer(call -> record.get());
        var columns = new HistoryTableModel().getColumns();
        var entries = new DefaultHistoryReferencesTableEntry[input.readUnsignedShort()];
        for (int i = 0; i < entries.length; i++) {
            int id = input.readInt();
            record.set(
                    new RecordHistory(
                            id,
                            HistoryReference.TYPE_TEMPORARY,
                            1,
                            1,
                            1,
                            input.readUTF(),
                            new byte[0],
                            "HTTP/1.1 200 OK\r\n\r\n",
                            new byte[0],
                            null,
                            input.readUTF(),
                            true));
            // Use real cached references, keeping the message so neither version needs database
            // I/O.
            entries[i] =
                    new DefaultHistoryReferencesTableEntry(new HistoryReference(id, true), columns);
        }
        var tagged = entries[0].getHistoryReference();
        var tags = new ArrayList<String>();
        for (int n = input.readUnsignedShort(); n > 0; n--) {
            tags.add(input.readUTF());
        }
        tagged.getTags().addAll(tags);
        var tagRow = new DefaultHistoryReferencesTableEntry(tagged, new Column[] {Column.TAGS});
        var filter = new HistoryFilter();
        filter.setNote(HistoryFilter.NOTES_PRESENT);
        for (int op = input.readUnsignedByte(); op != 0; op = input.readUnsignedByte()) {
            var model = new HistoryTableModel();
            int initial = input.readUnsignedShort();
            for (int i = 0; i < initial; i++) {
                model.addEntry(entries[i]);
            }
            int[] operations = new int[input.readUnsignedShort()];
            for (int i = 0; i < operations.length; i++) {
                operations[i] = input.readInt();
            }
            long start = System.nanoTime();
            switch (op) {
                case 'A' -> {
                    for (int index : operations) {
                        model.addHistoryReference(entries[index].getHistoryReference());
                    }
                }
                case 'D' -> {
                    for (int id : operations) {
                        model.removeEntry(id);
                    }
                }
                case 'L' -> {
                    for (int i = 0; i < operations.length; i++) {
                        operations[i] = model.getEntryRowIndex(operations[i]);
                    }
                }
                case 'N' -> {
                    for (int i = 0; i < operations.length; i++) {
                        var reference = entries[operations[i]].getHistoryReference();
                        operations[i] = filter.matches(reference) ? 1 : 0;
                    }
                }
                case 'T' -> {
                    for (int i = 0; i < operations.length; i++) {
                        tagRow.refreshCachedValues();
                    }
                }
                default -> throw new IOException("Unknown history operation");
            }
            output.writeLong(System.nanoTime() - start);
            var buffer = new ByteArrayOutputStream();
            var result = new DataOutputStream(buffer);
            if (op == 'L' || op == 'N') {
                for (int index : operations) {
                    result.writeInt(index);
                }
            }
            result.writeUTF(tagRow.getTags());
            result.writeInt(model.getRowCount());
            for (int i = 0; i < model.getRowCount(); i++) {
                result.writeInt(model.getEntry(i).getHistoryId());
            }
            for (var entry : entries) {
                result.writeInt(model.getEntryRowIndex(entry.getHistoryId()));
            }
            output.writeInt(buffer.size());
            buffer.writeTo(output);
            output.flush();
        }
    }

    @BeforeEach
    void useEnglishMessages() {
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @Test
    void resetClearsBothUrlFiltersWithoutMutatingTheCallersLists() {
        var filter = new HistoryFilter();
        var original = filter.toLongString();
        var include = List.of(Pattern.compile(".*/other"), Pattern.compile(".*/status"));
        var exclude = List.of(Pattern.compile("https://example[.]com/.*"));
        filter.setUrlIncPatternList(include);
        assertTrue(filter.matches(request()));
        filter.setUrlExcPatternList(exclude);
        assertFalse(filter.matches(request()));
        filter.reset();
        assertTrue(filter.matches(request()));
        assertTrue(filter.getUrlIncPatternList().isEmpty());
        assertTrue(filter.getUrlExcPatternList().isEmpty());
        assertEquals(2, include.size());
        assertEquals(1, exclude.size());
        assertEquals(original, filter.toLongString());
    }

    @Test
    void urlOnlyFilterTooltipDescribesTheActiveFilters() {
        var filter = new HistoryFilter();
        filter.setUrlIncPatternList(List.of(Pattern.compile(".*")));
        filter.setUrlExcPatternList(List.of(Pattern.compile("private")));
        String text = filter.toLongString();
        assertTrue(text.contains(Constant.messages.getString("history.filter.label.urlincregex")));
        assertTrue(text.contains(Constant.messages.getString("history.filter.label.urlexcregex")));
        assertFalse(text.contains(Constant.messages.getString("history.filter.label.off")));
    }

    @Test
    void notesStayConsistentAfterEditsAndFailedWritesToARetainedMessage() throws Exception {
        TableHistory table = mock(TableHistory.class);
        var record = new RecordHistory();
        record.setHistoryId(13);
        record.setHistoryType(HistoryReference.TYPE_TEMPORARY);
        record.getHttpMessage()
                .getRequestHeader()
                .setURI(new URI("https://example.invalid/record", true));
        given(table.read(13)).willReturn(record);
        HistoryReference.setTableHistory(table);
        try {
            var reference = new HistoryReference(13, true);
            var filter = new HistoryFilter();
            filter.setNote(HistoryFilter.NOTES_PRESENT);
            assertFalse(filter.matches(reference));
            reference.setNote("saved");
            assertTrue(filter.matches(reference));
            assertEquals("saved", reference.getHttpMessage().getNote());
            doThrow(new DatabaseException("test write failure")).when(table).updateNote(13, "");
            reference.setNote("");
            assertTrue(filter.matches(reference));
            assertEquals("saved", reference.getHttpMessage().getNote());
            reference.setNote(null);
            assertFalse(filter.matches(reference));
            assertNull(reference.getHttpMessage().getNote());
            verify(table).read(13);
        } finally {
            HistoryReference.setTableHistory(null);
        }
    }

    @Test
    void tagSelectionSurvivesAShrinkingListAndCancellingClearKeepsTheAppliedFilter()
            throws Exception {
        // Exercise the real Swing controls without creating a native window on CI.
        SwingUtilities.invokeAndWait(
                () -> {
                    try {
                        var dialog = mock(HistoryFilterPlusDialog.class, CALLS_REAL_METHODS);
                        doNothing().when(dialog).dispose();
                        var panel = HistoryFilterPlusDialog.class.getDeclaredMethod("getJPanel");
                        panel.setAccessible(true);
                        panel.invoke(dialog);
                        var filterField = HistoryFilterPlusDialog.class.getDeclaredField("filter");
                        filterField.setAccessible(true);
                        filterField.set(dialog, new HistoryFilter());
                        dialog.setAllTags(List.of("gone", "kept"));
                        var tags = field(dialog, "tagList", JList.class);
                        tags.setSelectedIndices(new int[] {0, 1});
                        dialog.setAllTags(List.of("kept"));
                        assertEquals(List.of("kept"), tags.getSelectedValuesList());
                        tags.clearSelection();
                        var include = field(dialog, "regexInc", JTextArea.class);
                        include.setText(".*/other");
                        var apply = field(dialog, "btnApply", JButton.class);
                        var clear = field(dialog, "btnReset", JButton.class);
                        var cancel = field(dialog, "btnCancel", JButton.class);
                        assertEquals(
                                JOptionPane.OK_OPTION, interact(dialog, () -> apply.doClick(0)));
                        var reference = request();
                        assertFalse(dialog.getFilter().matches(reference));
                        try (var views = mockStatic(View.class)) {
                            var view = mock(View.class);
                            views.when(View::getSingleton).thenReturn(view);
                            var exclude = field(dialog, "regexExc", JTextArea.class);
                            int result =
                                    interact(
                                            dialog,
                                            () -> {
                                                include.setText(".*");
                                                exclude.setText("[");
                                                apply.doClick(0);
                                                assertFalse(dialog.getFilter().matches(reference));
                                                cancel.doClick(0);
                                            });
                            assertEquals(JOptionPane.CANCEL_OPTION, result);
                            verify(view).showWarningDialog(anyString());
                            assertEquals("", exclude.getText());
                        }
                        assertEquals(
                                JOptionPane.CANCEL_OPTION,
                                interact(
                                        dialog,
                                        () -> {
                                            clear.doClick(0);
                                            cancel.doClick(0);
                                        }));
                        assertFalse(dialog.getFilter().matches(reference));
                        assertEquals(".*/other", include.getText());
                        assertEquals(
                                JOptionPane.OK_OPTION,
                                interact(
                                        dialog,
                                        () -> {
                                            clear.doClick(0);
                                            apply.doClick(0);
                                        }));
                        assertTrue(dialog.getFilter().matches(reference));
                        assertEquals(JOptionPane.CANCEL_OPTION, interact(dialog, () -> {}));
                    } catch (ReflectiveOperationException e) {
                        throw new AssertionError(e);
                    }
                });
    }

    private static int interact(HistoryFilterPlusDialog dialog, Runnable actions) {
        doAnswer(
                        call -> {
                            actions.run();
                            return null;
                        })
                .when(dialog)
                .setVisible(true);
        return dialog.showDialog();
    }

    private static <T> T field(HistoryFilterPlusDialog dialog, String name, Class<T> type)
            throws ReflectiveOperationException {
        var field = HistoryFilterPlusDialog.class.getDeclaredField(name);
        field.setAccessible(true);
        return type.cast(field.get(dialog));
    }

    @Test
    void statusMethodTagAndUrlFiltersCombineWithoutChangingTheSelectionOrder() {
        var filter = new HistoryFilter();
        var reference = request();
        given(reference.getStatusCode()).willReturn(201);
        given(reference.getTags()).willReturn(List.of("other", "active"));
        filter.setMethods(List.of("GET", "POST"));
        filter.setCodes(List.of(200, 201, 202, 400, 404));
        filter.setTags(List.of("todo", "active", "complete"));
        filter.setUrlIncPatternList(List.of(Pattern.compile(".*/status")));
        filter.setUrlExcPatternList(List.of(Pattern.compile(".*/draft")));
        assertTrue(filter.matches(reference));
        assertTrue(filter.toLongString().contains("200-202 400 404"));
        assertTrue(filter.toLongString().contains("todo active complete"));
        filter.setCodes(List.of(200, 202));
        assertFalse(filter.matches(reference));
        filter.setCodes(List.of());
        assertTrue(filter.matches(reference));
        filter.setTags(List.of("todo"));
        assertFalse(filter.matches(reference));
        filter.setTags(List.of());
        filter.setMethods(List.of("POST"));
        assertFalse(filter.matches(reference));
        filter.reset();
        assertTrue(filter.matches(reference));
        assertFalse(filter.matches(null));
    }

    @Test
    void filtersUseOnlyTheCachedFieldsTheyNeed() throws Exception {
        var filter = new HistoryFilter();
        var reference = request();
        filter.setUrlIncPatternList(null);
        filter.setUrlExcPatternList(List.of());
        filter.setMethods(List.of("GET"));
        assertTrue(filter.matches(reference));
        given(reference.hasNote()).willReturn(false, true, true, false);
        filter.setNote(HistoryFilter.NOTES_PRESENT);
        assertFalse(filter.matches(reference));
        assertTrue(filter.matches(reference));
        filter.setNote(HistoryFilter.NOTES_ABSENT);
        assertFalse(filter.matches(reference));
        assertTrue(filter.matches(reference));
        verify(reference, never()).getHttpMessage();
        verify(reference, never()).getURI();
    }

    @Test
    void anUnreadableFieldCannotSatisfyAnActiveFilter() {
        var filter = new HistoryFilter();
        filter.setMethods(List.of("GET"));
        var reference = mock(HistoryReference.class);
        given(reference.getMethod()).willThrow(IllegalStateException.class);
        assertFalse(filter.matches(reference));
        filter.reset();
        assertTrue(filter.matches(reference));
        filter.setUrlIncPatternList(List.of(Pattern.compile(".*")));
        assertFalse(filter.matches(reference));
        filter.setUrlIncPatternList(null);
        filter.setUrlExcPatternList(List.of(Pattern.compile(".*/blocked")));
        assertFalse(filter.matches(reference));
    }

    @Test
    void locationFiltersOnlyReadAddressesWhenNeededAndHandleMissingReferences() {
        var missing = mock(HistoryReference.class);
        assertFalse(ExtensionHistory.matchesLocation(null, null, null));
        assertTrue(ExtensionHistory.matchesLocation(missing, null, null));
        verify(missing, never()).getURI();
        assertFalse(ExtensionHistory.matchesLocation(missing, null, "https://example.com/"));
        var session = mock(Session.class);
        var reference = request();
        assertTrue(ExtensionHistory.matchesLocation(reference, null, "https://example.com/"));
        assertFalse(ExtensionHistory.matchesLocation(reference, null, "https://other.invalid/"));
        assertFalse(ExtensionHistory.matchesLocation(reference, session, null));
        given(session.isInScope("https://example.com/status")).willReturn(true);
        assertTrue(ExtensionHistory.matchesLocation(reference, session, null));
        assertFalse(ExtensionHistory.matchesLocation(reference, session, "https://other.invalid/"));
    }

    @Test
    void selectingAFilteredRowLeavesTheVisibleSelectionAlone() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    var table = spy(new HistoryTable());
                    table.setDisplaySelectedMessage(false);
                    var model = (HistoryTableModel) table.getModel();
                    model.addEntry(entry(14));
                    model.addEntry(entry(25));
                    table.setRowFilter(RowFilter.regexFilter("^25$", 0));
                    assertEquals(1, table.getRowCount());
                    table.selectHistoryReference(25);
                    assertSame(model.getHistoryReference(25), table.getSelectedHistoryReference());
                    table.selectHistoryReference(14);
                    table.selectHistoryReference(999);
                    assertSame(model.getHistoryReference(25), table.getSelectedHistoryReference());
                    verify(table, never()).scrollRowToVisible(-1);
                });
    }

    @Test
    void localizedSeparatorsTreatBracesAndApostrophesAsTagText() {
        var reference = request();
        given(reference.getTags()).willReturn(List.of("team {abc}", "owner's", "{0}", "last"));
        I18N localized = mock(I18N.class);
        given(localized.getString("generic.value.text.separator.comma")).willReturn("{0} / {1}");
        var english = Constant.messages;
        try {
            Constant.messages = localized;
            var entry =
                    new DefaultHistoryReferencesTableEntry(reference, new Column[] {Column.TAGS});
            assertEquals("team {abc} / owner's / {0} / last", entry.getTags());
        } finally {
            Constant.messages = english;
        }
    }

    @Test
    void rowsWithoutAVisibleIdColumnCanBeLookedUpRefreshedAndRemoved() {
        var model = new HistoryTableModel();
        var reference = request();
        given(reference.getTags()).willReturn(List.of("first")).willReturn(List.of("updated"));
        var entry = new DefaultHistoryReferencesTableEntry(reference, new Column[] {Column.TAGS});
        assertNull(entry.getHistoryId());
        model.addEntry(entry);
        assertSame(entry, model.getEntryWithHistoryId(1));
        assertEquals("first", entry.getTags());
        model.refreshEntryRows();
        assertEquals("updated", entry.getTags());
        model.removeHistoryReference(reference);
        assertEquals(0, model.getRowCount());
        assertNull(model.getHistoryReference(1));
    }

    @Test
    void removingTheNewestDuplicateRestoresThePreviousRowAndItsCurrentIndex() {
        var model = new HistoryTableModel();
        var before = entry(38);
        var first = entry(7);
        var between = entry(42);
        var latest = entry(7);
        var events = new ArrayList<String>();
        model.addTableModelListener(
                e -> events.add(e.getType() + "/" + e.getFirstRow() + "/" + e.getLastRow()));
        for (var row : List.of(before, first, between, latest)) {
            model.addEntry(row);
        }
        model.removeEntry(38);
        assertSame(latest, model.getEntryWithHistoryId(7));
        assertEquals(2, model.getEntryRowIndex(7));
        model.removeEntry(7);
        assertSame(first, model.getEntryWithHistoryId(7));
        assertEquals(0, model.getEntryRowIndex(7));
        assertSame(between, model.getEntry(1));
        model.refreshEntryRow(7);
        model.removeEntry(7);
        model.removeEntry(7);
        model.refreshEntryRow(7);
        assertNull(model.getEntryWithHistoryId(7));
        assertEquals(-1, model.getEntryRowIndex(7));
        assertSame(between.getHistoryReference(), model.getHistoryReference(42));
        assertEquals(0, model.getEntryRowIndex(42));
        assertEquals(
                List.of("1/0/0", "1/1/1", "1/2/2", "1/3/3", "-1/0/0", "-1/2/2", "0/0/0", "-1/0/0"),
                events);
        model.clear();
        assertEquals(0, model.getRowCount());
        assertEquals(-1, model.getEntryRowIndex(42));
        model.addEntry(latest);
        assertEquals(0, model.getEntryRowIndex(7));
        model.removeEntry(7);
        assertEquals(-1, model.getEntryRowIndex(7));
    }

    @Test
    void aFailureReadingTheIdDoesNotAddAPhantomRowOrFireAnEvent() {
        var model = new HistoryTableModel();
        var existing = entry(23);
        model.addEntry(existing);
        var events = new ArrayList<TableModelEvent>();
        model.addTableModelListener(events::add);
        var broken = entry(13);
        given(broken.getHistoryReference().getHistoryId()).willThrow(IllegalStateException.class);
        assertThrows(IllegalStateException.class, () -> model.addEntry(broken));
        assertThrows(NullPointerException.class, () -> model.addEntry(null));
        assertEquals(1, model.getRowCount());
        assertSame(existing, model.getEntry(0));
        assertTrue(events.isEmpty());
        model.removeHistoryReference(null);
        model.addEntry(entry(24));
        assertEquals(1, events.size());
        assertEquals(1, events.get(0).getFirstRow());
    }

    @Test
    void messageSizeIncludesHeadersAndBothBodiesWithoutIntegerOverflow() {
        var reference = request();
        given(reference.getRequestHeaderLength()).willReturn(500);
        given(reference.getResponseHeaderLength()).willReturn(200);
        given(reference.getRequestBodyLength()).willReturn(Integer.MAX_VALUE);
        given(reference.getResponseBodyLength()).willReturn(Integer.MAX_VALUE);
        var entry =
                new DefaultHistoryReferencesTableEntry(
                        reference, new Column[] {Column.SIZE_MESSAGE, Column.SIZE_REQUEST_BODY});
        assertEquals(2L * Integer.MAX_VALUE + 700, entry.getMessageSize());
        assertEquals(Integer.MAX_VALUE, entry.getRequestBodySize());
        assertNull(entry.getResponseBodySize());
    }

    @Test
    void anIncompleteReferenceKeepsAvailableColumnsAndReadsItsAddressOnce() {
        var missing = mock(HistoryReference.class);
        given(missing.getHistoryId()).willReturn(19);
        Column[] projection = {Column.URL, Column.HOSTNAME, Column.PATH_AND_QUERY, Column.HREF_ID};
        var row = new DefaultHistoryReferencesTableEntry(missing, projection);
        assertNull(row.getUri());
        assertNull(row.getHostName());
        assertNull(row.getPathAndQuery());
        assertEquals(19, row.getHistoryId());
        verify(missing).getURI();
        var populated = request();
        var second = new DefaultHistoryReferencesTableEntry(populated, projection);
        assertEquals("https://example.com/status", second.getUri());
        assertEquals("example.com", second.getHostName());
        assertEquals("/status", second.getPathAndQuery());
        verify(populated).getURI();
        var idOnly = mock(HistoryReference.class);
        var minimal = new DefaultHistoryReferencesTableEntry(idOnly, new Column[] {Column.HREF_ID});
        assertNull(minimal.getUri());
        assertEquals(0L, minimal.getMessageSize());
        verify(idOnly, never()).getURI();
        verify(idOnly, never()).getResponseBodyLength();
    }

    @Test
    void tagsRemainLiteralWhenTheRowIsCreatedAndRefreshed() {
        var reference = request();
        given(reference.getTags()).willReturn(List.of("team {abc}", "owner's", "{0}", "last"));
        var entry = new DefaultHistoryReferencesTableEntry(reference, new Column[] {Column.TAGS});
        assertEquals("team {abc}, owner's, {0}, last", entry.getTags());
        given(reference.getTags()).willReturn(List.of("a'b", "two", "three"));
        entry.refreshCachedValues();
        assertEquals("a'b, two, three", entry.getTags());
        given(reference.getTags()).willReturn(List.of());
        entry.refreshCachedValues();
        assertEquals("", entry.getTags());
    }

    private static DefaultHistoryReferencesTableEntry entry(int id) {
        var reference = request();
        given(reference.getHistoryId()).willReturn(id);
        return new DefaultHistoryReferencesTableEntry(reference, columns());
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
