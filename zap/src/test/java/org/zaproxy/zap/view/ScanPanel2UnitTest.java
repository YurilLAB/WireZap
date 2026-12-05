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
package org.zaproxy.zap.view;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.awt.Component;
import java.awt.EventQueue;
import java.util.concurrent.atomic.AtomicReference;
import javax.swing.ImageIcon;
import javax.swing.JButton;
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

    @SuppressWarnings("serial")
    private static final class Panel
            extends ScanPanel2<GenericScanner2, ScanController<GenericScanner2>> {
        Panel(ScanController<GenericScanner2> controller) {
            super("spider", new ImageIcon(), controller);
        }

        @Override
        protected Component getWorkPanel() {
            return new JPanel();
        }

        @Override
        protected void switchView(GenericScanner2 scanner) {}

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
