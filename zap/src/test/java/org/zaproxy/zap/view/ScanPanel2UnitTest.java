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
package org.zaproxy.zap.view;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.awt.Component;
import java.awt.EventQueue;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JEditorPane;
import javax.swing.JLabel;
import javax.swing.JPanel;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.model.GenericScanner2;
import org.zaproxy.zap.model.ScanController;

class ScanPanel2UnitTest extends WithConfigsTest {

    @Mock private ScanController<GenericScanner2> controller;

    @Test
    void backgroundBurstRefreshesLatestModelOnceBeforeNextUserAction() throws Exception {
        var ref = new AtomicReference<Panel>();
        var scanner = mock(GenericScanner2.class);
        when(scanner.getScanId()).thenReturn(7);
        when(scanner.getMaximum()).thenReturn(100);
        EventQueue.invokeAndWait(
                () -> {
                    var panel = new Panel(controller);
                    ref.set(panel);
                    panel.scannerStarted(scanner);
                    clearInvocations((Object) controller);
                    // The EDT is busy while worker threads publish progress from two runs.
                    var worker =
                            new Thread(
                                    () -> {
                                        for (int i = 0; i < 1000; i++) {
                                            panel.scanProgress(
                                                    i % 2 == 0 ? 7 : 8, "fixture", i % 100, 100);
                                        }
                                    });
                    worker.setDaemon(true);
                    worker.start();
                    try {
                        worker.join(5000);
                        assertFalse(
                                worker.isAlive(),
                                "A progress callback blocked waiting for the EDT");
                    } catch (InterruptedException e) {
                        throw new AssertionError(e);
                    }
                    when(scanner.getProgress()).thenReturn(76);
                });
        EventQueue.invokeAndWait(
                () -> {
                    assertEquals(76, ref.get().getProgressBar().getValue());
                    verify(controller, times(1)).getActiveScans();
                    clearInvocations((Object) controller);
                });
        ref.get().scanProgress(7, "fixture", 76, 100);
        EventQueue.invokeAndWait(() -> verify(controller, times(1)).getActiveScans());
    }

    @Test
    void largerProgressRangeIsAppliedBeforeDisplayingItsValue() throws Exception {
        var scanner = mock(GenericScanner2.class);
        when(scanner.getMaximum()).thenReturn(10);
        when(scanner.getProgress()).thenReturn(9);
        EventQueue.invokeAndWait(
                () -> {
                    var panel = new Panel(controller);
                    panel.scannerStarted(scanner);
                    assertEquals(9, panel.getProgressBar().getValue());
                    when(scanner.getMaximum()).thenReturn(200);
                    when(scanner.getProgress()).thenReturn(150);
                    panel.updateScannerUI();
                    assertEquals(200, panel.getProgressBar().getMaximum());
                    assertEquals(150, panel.getProgressBar().getValue());
                });
    }

    @Test
    void clearingFinishedHistoryKeepsSelectedRunningViewAndItsControls() throws Exception {
        var finished = mock(GenericScanner2.class);
        var running = mock(GenericScanner2.class);
        when(finished.getScanId()).thenReturn(1);
        when(running.getScanId()).thenReturn(2);
        when(running.getProgress()).thenReturn(42);
        when(running.getMaximum()).thenReturn(100);
        when(controller.removeFinishedScans()).thenReturn(1);
        EventQueue.invokeAndWait(
                () -> {
                    var panel = new Panel(controller);
                    panel.scannerStarted(finished);
                    panel.scannerStarted(running);
                    when(controller.getAllScans()).thenReturn(List.of(running));
                    int switches = panel.switches;
                    panel.clearFinishedScans();
                    assertSame(running, panel.getSelectedScanner());
                    assertEquals(switches, panel.switches);
                    assertEquals(42, panel.getProgressBar().getValue());
                    assertTrue(panel.getStopScanButton().isEnabled());
                    assertEquals(2, panel.getProgressSelect().getItemCount());

                    when(controller.getAllScans()).thenReturn(List.of());
                    panel.clearFinishedScans();
                    assertNull(panel.getSelectedScanner());
                    assertFalse(panel.getStopScanButton().isEnabled());
                    assertFalse(panel.getProgressSelect().isEnabled());
                });
    }

    @Test
    void activeCountUpdatesAtStartAndSessionReset() throws Exception {
        var scanner = mock(GenericScanner2.class);
        EventQueue.invokeAndWait(
                () -> {
                    var panel = new Panel(controller);
                    var countLabel = panel.currentCountLabel();
                    when(controller.getActiveScans()).thenReturn(List.of(scanner));
                    panel.scannerStarted(scanner);
                    assertEquals("1", countLabel.getText());
                    when(controller.getActiveScans()).thenReturn(List.of());
                    panel.reset();
                    assertEquals("0", countLabel.getText());
                    assertFalse(panel.getProgressSelect().isEnabled());
                });
    }

    @Test
    void activeScanTooltipRendersTheLiteralDisplayName() throws Exception {
        var scanner = mock(GenericScanner2.class);
        String name = "Guide &copy; <archive>";
        when(scanner.getDisplayName()).thenReturn(name);
        EventQueue.invokeAndWait(
                () -> {
                    var panel = new Panel(controller);
                    var countLabel = panel.currentCountLabel();
                    when(controller.getActiveScans()).thenReturn(List.of(scanner));
                    panel.scanProgress(1, name, 0, 100);
                    var document =
                            new JEditorPane("text/html", countLabel.getToolTipText()).getDocument();
                    try {
                        assertTrue(document.getText(0, document.getLength()).contains(name));
                    } catch (javax.swing.text.BadLocationException e) {
                        throw new AssertionError(e);
                    }
                });
    }

    @Test
    void startingARunSwitchesItsResultViewOnlyOnce() throws Exception {
        var scanner = mock(GenericScanner2.class);
        EventQueue.invokeAndWait(
                () -> {
                    var panel = new Panel(controller);
                    int before = panel.switches;
                    panel.scannerStarted(scanner);
                    assertEquals(1, panel.switches - before);
                });
    }

    @Test
    void delayedStartNotificationDoesNotDuplicateRunAlreadyLoadedByClear() throws Exception {
        var finished = mock(GenericScanner2.class);
        var pending = mock(GenericScanner2.class);
        when(finished.getScanId()).thenReturn(1);
        when(pending.getScanId()).thenReturn(2);
        when(controller.removeFinishedScans()).thenReturn(1);
        EventQueue.invokeAndWait(
                () -> {
                    var panel = new Panel(controller);
                    panel.scannerStarted(finished);
                    when(controller.getAllScans()).thenReturn(List.of(pending));
                    panel.clearFinishedScans();
                    assertNull(panel.getSelectedScanner());
                    assertEquals(2, panel.getProgressSelect().getItemCount());
                    panel.scannerStarted(pending);
                    assertSame(pending, panel.getSelectedScanner());
                    assertEquals(2, panel.getProgressSelect().getItemCount());
                });
    }

    @Test
    void clearingHistoryUsesCurrentControllerInstanceForSelectedId() throws Exception {
        var previous = mock(GenericScanner2.class);
        var latest = mock(GenericScanner2.class);
        when(previous.getScanId()).thenReturn(7);
        when(latest.getScanId()).thenReturn(7);
        when(latest.getMaximum()).thenReturn(100);
        when(latest.getProgress()).thenReturn(64);
        when(controller.removeFinishedScans()).thenReturn(1);
        EventQueue.invokeAndWait(
                () -> {
                    var panel = new Panel(controller);
                    panel.scannerStarted(previous);
                    when(controller.getAllScans()).thenReturn(List.of(latest));
                    panel.clearFinishedScans();
                    assertSame(latest, panel.getSelectedScanner());
                    assertEquals(64, panel.getProgressBar().getValue());
                });
    }

    @SuppressWarnings("serial")
    private static final class Panel
            extends ScanPanel2<GenericScanner2, ScanController<GenericScanner2>> {
        private int switches;

        Panel(ScanController<GenericScanner2> controller) {
            super("spider", new ImageIcon(), controller);
        }

        @Override
        protected Component getWorkPanel() {
            return new JPanel();
        }

        @Override
        protected void switchView(GenericScanner2 scanner) {
            switches++;
        }

        private JLabel currentCountLabel() {
            return Arrays.stream(getProgressBar().getParent().getComponents())
                    .filter(JLabel.class::isInstance)
                    .map(JLabel.class::cast)
                    .filter(label -> "0".equals(label.getText()))
                    .findFirst()
                    .orElseThrow();
        }

        @Override
        protected JButton getNewScanButton() {
            return null;
        }

        @Override
        protected int getNumberOfScansToShow() {
            return 10;
        }
    }
}
