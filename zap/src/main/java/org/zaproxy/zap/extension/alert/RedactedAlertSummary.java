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

import java.io.IOException;
import java.nio.file.Path;
import java.util.Locale;
import org.parosproxy.paros.core.scanner.Alert;

/** A snapshot of the instance rows retained in the unfiltered desktop Alerts tree. */
record RedactedAlertSummary(
        long high,
        long medium,
        long low,
        long informational,
        long falsePositives,
        long unclassified) {
    static final String FILE_NAME = "wirezap-alert-summary.txt";

    static RedactedAlertSummary from(AlertTreeModel model) {
        long[] counts = new long[4];
        long falsePositives = 0;
        long unclassified = 0;
        synchronized (model) {
            AlertNode root = model.getRoot();
            for (int i = 0; i < root.getChildCount(); i++) {
                AlertNode group = root.getChildAt(i);
                int risk = group.getRisk();
                if (risk >= Alert.RISK_INFO && risk <= Alert.RISK_HIGH) {
                    counts[risk] += group.getChildCount();
                } else if (risk == -1) {
                    // The tree uses -1 for false positives. An imported unknown risk may also be
                    // -1.
                    for (int j = 0; j < group.getChildCount(); j++) {
                        if (group.getChildAt(j).getAlert().getConfidence()
                                == Alert.CONFIDENCE_FALSE_POSITIVE) {
                            falsePositives++;
                        } else {
                            unclassified++;
                        }
                    }
                } else {
                    unclassified += group.getChildCount();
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

    String text() {
        return String.format(
                Locale.ROOT,
                """
                WireZap alert summary

                Instance counts in the unfiltered desktop Alerts tree.
                Duplicate suppression and display limits apply.

                High: %d
                Medium: %d
                Low: %d
                Informational: %d
                Marked false positive: %d
                Unclassified: %d
                """,
                high,
                medium,
                low,
                informational,
                falsePositives,
                unclassified);
    }

    void write(Path directory) throws IOException {
        ReportReviewFiles.writeSummary(directory, text());
    }
}
