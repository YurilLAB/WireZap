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
package org.zaproxy.zap.extension.alert;

import java.io.IOException;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.Locale;
import java.util.UUID;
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
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Choose an existing directory.");
        }
        FileAttribute<?>[] attributes =
                Files.getFileStore(directory)
                                .supportsFileAttributeView(PosixFileAttributeView.class)
                        ? new FileAttribute<?>[] {
                            PosixFilePermissions.asFileAttribute(
                                    PosixFilePermissions.fromString("rw-------"))
                        }
                        : new FileAttribute<?>[0];
        var temporary = directory.resolve(".wirezap-" + UUID.randomUUID() + ".tmp");
        var channel =
                FileChannel.open(
                        temporary,
                        EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                        attributes);
        try {
            try (var writer = Channels.newWriter(channel, StandardCharsets.UTF_8)) {
                writer.write(text());
            }
            // The destination links to this new file, with no source file attributes or embedded
            // metadata.
            var neutralTime = FileTime.fromMillis(315532800000L);
            Files.getFileAttributeView(
                            temporary, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)
                    .setTimes(neutralTime, neutralTime, null);
            Files.createLink(directory.resolve(FILE_NAME), temporary);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
