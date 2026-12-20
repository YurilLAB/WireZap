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
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.util.ArrayList;
import java.util.Random;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.HistoryReference;
import org.zaproxy.zap.WithConfigsTest;

/**
 * Seeded property test of {@link RedactedAlertSummary#from(AlertTreeModel)}: for random alert trees
 * built with additions, updates and deletions, the counts match a walk over every instance row, and
 * the text holds only the fixed wording and those counts. See {@link ReportFuzz}.
 */
class RedactedAlertSummaryFuzzUnitTest extends WithConfigsTest {

    private static final String[] NAMES = {"SQL Injection", "XSS", "Cookie Flag", "Header"};
    private static final String[] URIS = {
        "https://a.example/", "https://a.example/x", "https://b.example/?id=1", "http://c.example/"
    };
    // Valid risks, the unknown risk of an imported alert, and values outside the range.
    private static final int[] RISKS = {
        Alert.RISK_INFO, Alert.RISK_LOW, Alert.RISK_MEDIUM, Alert.RISK_HIGH, -1, 4, -7
    };
    private static final int[] CONFIDENCES = {
        Alert.CONFIDENCE_FALSE_POSITIVE,
        Alert.CONFIDENCE_LOW,
        Alert.CONFIDENCE_MEDIUM,
        Alert.CONFIDENCE_HIGH,
        Alert.CONFIDENCE_USER_CONFIRMED
    };

    @BeforeEach
    void setUp() {
        WithConfigsTest.setUpConstantMessages();
    }

    @Test
    void countsMatchEveryInstanceRowOfRandomTrees() throws Exception {
        long seed = ReportFuzz.seed(1_980);
        Random random = new Random(seed);
        int trees = Math.max(1, ReportFuzz.iterations(400) / 20);
        int id = 0;
        for (int tree = 0; tree < trees; tree++) {
            var model = new AlertTreeModel(stub(ExtensionAlert.class));
            var added = new ArrayList<Alert>();
            for (int op = 0; op < 60; op++) {
                int choice = random.nextInt(10);
                if (choice < 6 || added.isEmpty()) {
                    Alert alert = alert(random, id++);
                    added.add(alert);
                    model.addPath(alert);
                } else if (choice < 9) {
                    // Change the risk or confidence, as marking a false positive does.
                    Alert alert = added.get(random.nextInt(added.size()));
                    alert.setRiskConfidence(
                            RISKS[random.nextInt(RISKS.length)],
                            CONFIDENCES[random.nextInt(CONFIDENCES.length)]);
                    model.updatePath(alert);
                } else {
                    model.deletePath(added.remove(random.nextInt(added.size())));
                }
                String context = "seed " + seed + " tree " + tree + " op " + op;
                var summary = RedactedAlertSummary.from(model);
                assertEquals(reference(model), summary, context);
                String text = summary.text();
                for (String name : NAMES) {
                    assertFalse(text.contains(name), context);
                }
                assertFalse(text.contains("example"), context);
            }
        }
    }

    /** Counts each instance row by its own alert, not by the group it is filed under. */
    private static RedactedAlertSummary reference(AlertTreeModel model) {
        long[] counts = new long[4];
        long falsePositives = 0;
        long unclassified = 0;
        AlertNode root = model.getRoot();
        for (int i = 0; i < root.getChildCount(); i++) {
            AlertNode group = root.getChildAt(i);
            for (int j = 0; j < group.getChildCount(); j++) {
                Alert alert = group.getChildAt(j).getAlert();
                if (alert.getConfidence() == Alert.CONFIDENCE_FALSE_POSITIVE) {
                    falsePositives++;
                } else if (alert.getRisk() >= Alert.RISK_INFO
                        && alert.getRisk() <= Alert.RISK_HIGH) {
                    counts[alert.getRisk()]++;
                } else {
                    unclassified++;
                }
            }
        }
        return new RedactedAlertSummary(
                counts[Alert.RISK_HIGH],
                counts[Alert.RISK_MEDIUM],
                counts[Alert.RISK_LOW],
                counts[Alert.RISK_INFO],
                falsePositives,
                unclassified);
    }

    private static Alert alert(Random random, int id) throws Exception {
        var alert =
                new Alert(
                        10000 + random.nextInt(3),
                        RISKS[random.nextInt(RISKS.length)],
                        CONFIDENCES[random.nextInt(CONFIDENCES.length)],
                        NAMES[random.nextInt(NAMES.length)]);
        String uri = URIS[random.nextInt(URIS.length)];
        alert.setUri(uri);
        alert.setAlertId(id);
        alert.setNodeName(uri);
        alert.setParam(random.nextBoolean() ? "" : "q");
        alert.setHistoryRef(
                REFERENCES.computeIfAbsent(
                        uri, RedactedAlertSummaryFuzzUnitTest::historyReference));
        return alert;
    }

    private static final java.util.Map<String, HistoryReference> REFERENCES =
            new java.util.concurrent.ConcurrentHashMap<>();

    private static HistoryReference historyReference(String uri) {
        HistoryReference reference = stub(HistoryReference.class);
        given(reference.getMethod()).willReturn("GET");
        try {
            given(reference.getURI()).willReturn(new URI(uri, true));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return reference;
    }

    /** A mock that keeps no record of its calls, so long campaigns do not run out of memory. */
    private static <T> T stub(Class<T> type) {
        return mock(type, withSettings().stubOnly());
    }

    @Test
    void emptyTreeCountsNothing() {
        var model = new AlertTreeModel(mock(ExtensionAlert.class));
        assertEquals(new RedactedAlertSummary(0, 0, 0, 0, 0, 0), RedactedAlertSummary.from(model));
    }
}
