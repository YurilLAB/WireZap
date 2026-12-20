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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.HistoryReference;
import org.zaproxy.zap.testutils.Stress;
import org.zaproxy.zap.utils.I18N;

/**
 * The findings report is made while the scan still raises alerts, and several reports can be made
 * at once (the review dialog, an export, the API). None may fail or see a tree half changed, and
 * reports of one tree are the same text whichever thread makes them.
 */
class FindingsReportStressTest {

    private static final LocalDate DAY = LocalDate.of(2026, 12, 19);
    private static final String[] NAMES = {
        "SQL Injection", "Cross Site Scripting (Reflected)", "Path Traversal", "Missing Header"
    };

    private I18N previous;
    private final AtomicInteger ids = new AtomicInteger();

    @BeforeEach
    void setUp() {
        previous = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
    }

    @AfterEach
    void tearDown() {
        Constant.messages = previous;
        Stress.assertNoDeadlock();
    }

    private Alert alert(Random random) {
        int kind = random.nextInt(NAMES.length);
        var alert =
                new Alert(40018 + kind, 1 + random.nextInt(3), 1 + random.nextInt(3), NAMES[kind]);
        alert.setAlertId(ids.incrementAndGet());
        String uri = "https://shop.example/p" + random.nextInt(40) + "?q=" + random.nextInt(5);
        alert.setUri(uri);
        alert.setNodeName(uri);
        alert.setParam("q");
        alert.setEvidence("evidence " + random.nextInt(1000));
        HistoryReference reference = mock(HistoryReference.class, withSettings().stubOnly());
        given(reference.getMethod()).willReturn(random.nextBoolean() ? "GET" : "POST");
        try {
            given(reference.getURI()).willReturn(new URI(uri, true));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        alert.setHistoryRef(reference);
        return alert;
    }

    @Test
    void reportsMadeWhileAlertsArriveNeverFail() throws Exception {
        for (int round = 0; round < Stress.rounds(5); round++) {
            AlertTreeModel model = new AlertTreeModel(mock(ExtensionAlert.class));
            Random random = new Random(round);
            List<Alert> alerts = new ArrayList<>();
            for (int i = 0; i < 400; i++) {
                alerts.add(alert(random));
            }
            List<Throwable> failures = new CopyOnWriteArrayList<>();
            AtomicInteger reports = new AtomicInteger();
            CountDownLatch go = new CountDownLatch(1);
            List<Thread> threads = new ArrayList<>();
            int writers = 4;
            for (int w = 0; w < writers; w++) {
                List<Alert> mine = alerts.subList(w * 100, (w + 1) * 100);
                threads.add(
                        new Thread(
                                () -> {
                                    try {
                                        go.await();
                                        for (Alert a : mine) {
                                            model.addPath(a);
                                        }
                                    } catch (Throwable e) {
                                        failures.add(e);
                                    }
                                },
                                "stress-alerts-" + w));
            }
            for (int r = 0; r < 4; r++) {
                threads.add(
                        new Thread(
                                () -> {
                                    try {
                                        go.await();
                                        for (int i = 0; i < 40; i++) {
                                            String text = FindingsReport.from(model).text(DAY);
                                            assertFalse(text.isEmpty());
                                            reports.incrementAndGet();
                                        }
                                    } catch (Throwable e) {
                                        failures.add(e);
                                    }
                                },
                                "stress-report-" + r));
            }
            threads.forEach(Thread::start);
            go.countDown();
            for (Thread t : threads) {
                t.join(60_000);
                assertFalse(t.isAlive(), t.getName() + " is stuck");
            }
            assertTrue(failures.isEmpty(), "failed: " + failures);
            assertEquals(160, reports.get());

            // Made from the finished tree, by many threads at once: the same report.
            String expected = FindingsReport.from(model).text(DAY);
            List<String> texts = Collections.synchronizedList(new ArrayList<>());
            CountDownLatch again = new CountDownLatch(1);
            List<Thread> readers = new ArrayList<>();
            for (int r = 0; r < 8; r++) {
                Thread t =
                        new Thread(
                                () -> {
                                    try {
                                        again.await();
                                        texts.add(FindingsReport.from(model).text(DAY));
                                    } catch (Throwable e) {
                                        failures.add(e);
                                    }
                                });
                readers.add(t);
                t.start();
            }
            again.countDown();
            for (Thread t : readers) {
                t.join(60_000);
            }
            assertTrue(failures.isEmpty(), "failed: " + failures);
            assertEquals(8, texts.size());
            for (String text : texts) {
                assertEquals(expected, text, "a report made at the same time differs");
            }
        }
    }
}
