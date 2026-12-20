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

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.FormatStyle;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;

/**
 * A readable report of the Alerts tree, for people rather than tools: what was found, how serious
 * it is, where it was found and how to fix it.
 *
 * <p>The text is plain, with a few Markdown-style marks the recipient PDF turns into layout: a line
 * that starts with {@code # } to {@code #### } is a heading, one that starts with {@code - } is a
 * list item and one indented by four spaces is quoted evidence ({@link ReportStyledLayout}). It
 * holds the target's URLs, parameters and evidence, which the review window checks for sensitive
 * text before anything is shared.
 */
final class FindingsReport {

    /** The places listed for one finding; the rest are counted. */
    static final int MAX_PLACES = 10;

    /** Evidence is cut to this many characters. */
    static final int MAX_EVIDENCE = 240;

    /** A description or solution is cut to about this many characters, at a word. */
    static final int MAX_PARAGRAPH = 1_500;

    /** Room left under the review window's size limit for the closing lines. */
    private static final int RESERVE_BYTES = 4_096;

    record Place(String method, String uri, String parameter) {}

    record Finding(
            String name,
            int risk,
            int confidence,
            int count,
            List<Place> places,
            String description,
            String solution,
            String evidence,
            List<String> references,
            int cweId) {}

    private final List<Finding> findings;
    private final Set<String> hosts;
    private final long falsePositives;
    private final long unclassified;

    private FindingsReport(
            List<Finding> findings, Set<String> hosts, long falsePositives, long unclassified) {
        this.findings = findings;
        this.hosts = hosts;
        this.falsePositives = falsePositives;
        this.unclassified = unclassified;
    }

    /** Takes what the report needs from the tree, under its lock. */
    static FindingsReport from(AlertTreeModel model) {
        List<Finding> findings = new ArrayList<>();
        var hosts = new TreeSet<String>();
        long falsePositives = 0;
        long unclassified = 0;
        // A finding's places: alerts at one method, URL and parameter (forms or evidence apart)
        // are one place, also across the rules a finding is merged from.
        var spots = new HashMap<String, Set<Place>>();
        synchronized (model) {
            AlertNode root = model.getRoot();
            for (int i = 0; i < root.getChildCount(); i++) {
                AlertNode group = root.getChildAt(i);
                int risk = group.getRisk();
                if (risk < Alert.RISK_INFO || risk > Alert.RISK_HIGH) {
                    for (int j = 0; j < group.getChildCount(); j++) {
                        Alert alert = group.getChildAt(j).getAlert();
                        if (alert != null
                                && alert.getConfidence() == Alert.CONFIDENCE_FALSE_POSITIVE) {
                            falsePositives++;
                        } else {
                            unclassified++;
                        }
                    }
                    continue;
                }
                Finding finding = finding(group, risk, hosts, spots);
                if (finding != null) {
                    findings.add(finding);
                }
            }
        }
        findings = merge(findings);
        findings.replaceAll(f -> withPlaces(f, spots.get(key(f.risk(), f.name())).size()));
        findings.sort(
                Comparator.comparingInt(Finding::risk)
                        .reversed()
                        .thenComparing(Comparator.comparingInt(Finding::confidence).reversed())
                        .thenComparing(Comparator.comparingInt(Finding::count).reversed())
                        .thenComparing(Finding::name));
        return new FindingsReport(List.copyOf(findings), hosts, falsePositives, unclassified);
    }

    private static String key(int risk, String name) {
        return risk + "\n" + name;
    }

    private static Finding withPlaces(Finding f, int places) {
        return new Finding(
                f.name(),
                f.risk(),
                f.confidence(),
                places,
                f.places(),
                f.description(),
                f.solution(),
                f.evidence(),
                f.references(),
                f.cweId());
    }

    private static Finding finding(
            AlertNode group, int risk, Set<String> hosts, Map<String, Set<Place>> spots) {
        Alert first = null;
        int confidence = Alert.CONFIDENCE_LOW;
        int count = 0;
        String evidence = "";
        var places = new LinkedHashSet<Place>();
        var at = new HashSet<Place>();
        for (int j = 0; j < group.getChildCount(); j++) {
            Alert alert = group.getChildAt(j).getAlert();
            if (alert == null) {
                continue;
            }
            if (first == null) {
                first = alert;
            }
            count++;
            confidence = Math.max(confidence, alert.getConfidence());
            if (evidence.isEmpty() && alert.getEvidence() != null) {
                evidence = alert.getEvidence().strip();
            }
            String host = host(alert.getUri());
            if (host != null) {
                hosts.add(host);
            }
            var place =
                    new Place(
                            clean(alert.getMethod()),
                            clean(alert.getUri()),
                            clean(alert.getParam()));
            at.add(place);
            if (places.size() < MAX_PLACES) {
                places.add(place);
            }
        }
        if (first == null) {
            return null;
        }
        spots.computeIfAbsent(key(risk, clean(first.getName())), k -> new HashSet<>()).addAll(at);
        return new Finding(
                clean(first.getName()),
                risk,
                confidence,
                count,
                List.copyOf(places),
                paragraph(first.getDescription()),
                paragraph(first.getSolution()),
                evidence(evidence),
                references(first.getReference()),
                first.getCweId());
    }

    /**
     * Joins findings with the same name and risk, which the Alerts tab files apart when they come
     * from different rules, so a reader sees one finding with all its places.
     */
    static List<Finding> merge(List<Finding> findings) {
        var merged = new java.util.LinkedHashMap<String, Finding>();
        for (Finding f : findings) {
            merged.merge(
                    f.risk() + "\n" + f.name(),
                    f,
                    (a, b) -> {
                        var places = new LinkedHashSet<>(a.places());
                        for (Place place : b.places()) {
                            if (places.size() < MAX_PLACES) {
                                places.add(place);
                            }
                        }
                        var references = new ArrayList<>(a.references());
                        for (String reference : b.references()) {
                            if (references.size() < 5 && !references.contains(reference)) {
                                references.add(reference);
                            }
                        }
                        return new Finding(
                                a.name(),
                                a.risk(),
                                Math.max(a.confidence(), b.confidence()),
                                a.count() + b.count(),
                                List.copyOf(places),
                                a.description().isEmpty() ? b.description() : a.description(),
                                a.solution().isEmpty() ? b.solution() : a.solution(),
                                a.evidence().isEmpty() ? b.evidence() : a.evidence(),
                                List.copyOf(references),
                                a.cweId() > 0 ? a.cweId() : b.cweId());
                    });
        }
        return new ArrayList<>(merged.values());
    }

    private static String host(String uri) {
        if (uri == null) {
            return null;
        }
        try {
            String host = new URI(uri).getHost();
            return host == null || host.isBlank() ? null : host.toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return null;
        }
    }

    boolean isEmpty() {
        return findings.isEmpty() && falsePositives == 0 && unclassified == 0;
    }

    List<Finding> findings() {
        return findings;
    }

    /** The report, dated {@code date}, in the desktop's language. */
    String text(LocalDate date) {
        var out = new StringBuilder();
        out.append("# ").append(title()).append("\n\n");
        String when =
                DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG)
                        .withLocale(Constant.getLocale())
                        .format(date);
        long attention = findings.stream().filter(f -> f.risk() >= Alert.RISK_LOW).count();
        out.append(msg("intro", when)).append(' ');
        out.append(attention == 0 ? msg("verdict.none") : plural("verdict", attention, attention))
                .append("\n");
        if (hosts.size() > 1) {
            out.append(msg("sites", String.join(", ", hosts))).append("\n");
        }
        out.append("\n");

        if (findings.isEmpty()) {
            out.append(msg("empty")).append("\n");
        } else {
            summary(out);
            fixFirst(out);
        }

        var serious = findings.stream().filter(f -> f.risk() >= Alert.RISK_LOW).toList();
        // The size so far, kept as the report grows: encoding the whole report again for each
        // section takes seconds on a large Alerts tab.
        long used;
        if (!serious.isEmpty()) {
            out.append("## ").append(msg("list")).append("\n\n");
            used = bytes(out);
            int written = 0;
            for (Finding finding : serious) {
                var section = new StringBuilder();
                details(section, finding);
                long size = bytes(section);
                if (used + size > limit()) {
                    String cut =
                            plural("cut", serious.size() - written, serious.size() - written)
                                    + "\n\n";
                    out.append(cut);
                    used += bytes(cut);
                    break;
                }
                out.append(section);
                used += size;
                written++;
            }
        } else {
            used = bytes(out);
        }

        var notes = findings.stream().filter(f -> f.risk() == Alert.RISK_INFO).toList();
        if (!notes.isEmpty() && used < limit()) {
            String head = "## " + msg("notes") + "\n\n" + msg("notes.intro") + "\n\n";
            out.append(head);
            used += bytes(head);
            for (Finding note : notes) {
                String line = "- " + plural("note", note.count(), note.name(), note.count()) + "\n";
                long size = bytes(line);
                if (used + size > limit()) {
                    break;
                }
                out.append(line);
                used += size;
            }
            out.append("\n");
        }
        if (falsePositives > 0 || unclassified > 0) {
            out.append("## ").append(msg("left")).append("\n\n");
            if (falsePositives > 0) {
                out.append("- ").append(plural("falsepositive", falsePositives, falsePositives));
                out.append("\n");
            }
            if (unclassified > 0) {
                out.append("- ").append(plural("unclassified", unclassified, unclassified));
                out.append("\n");
            }
            out.append("\n");
        }
        return out.toString().stripTrailing() + "\n";
    }

    private String title() {
        if (hosts.size() == 1) {
            return msg("title.one", hosts.iterator().next());
        }
        return hosts.isEmpty() ? msg("title.none") : msg("title.many", hosts.size());
    }

    private void summary(StringBuilder out) {
        out.append("## ").append(msg("summary")).append("\n\n");
        for (int risk = Alert.RISK_HIGH; risk >= Alert.RISK_LOW; risk--) {
            int level = risk;
            var at = findings.stream().filter(f -> f.risk() == level).toList();
            int places = at.stream().mapToInt(Finding::count).sum();
            out.append("- ")
                    .append(
                            msg(
                                    "summary.risk",
                                    riskName(risk),
                                    plural("issues", at.size(), at.size()),
                                    plural("places", places, places)))
                    .append("\n");
        }
        long notes = findings.stream().filter(f -> f.risk() == Alert.RISK_INFO).count();
        out.append("- ").append(plural("summary.notes", notes, notes)).append("\n\n");
    }

    private void fixFirst(StringBuilder out) {
        var first = findings.stream().filter(f -> f.risk() >= Alert.RISK_MEDIUM).toList();
        if (first.isEmpty()) {
            return;
        }
        out.append("## ").append(msg("first")).append("\n\n");
        int n = 0;
        for (Finding finding : first) {
            if (++n > 10) {
                out.append(plural("first.more", first.size() - 10, first.size() - 10));
                out.append("\n");
                break;
            }
            out.append(n)
                    .append(". ")
                    .append(
                            msg(
                                    "first.item",
                                    finding.name(),
                                    riskName(finding.risk()),
                                    plural("places", finding.count(), finding.count())))
                    .append("\n");
        }
        out.append("\n");
    }

    private static void details(StringBuilder out, Finding finding) {
        out.append("### ")
                .append(msg("heading", riskName(finding.risk()), finding.name()))
                .append("\n\n");
        out.append(
                        msg(
                                "confidence",
                                confidenceName(finding.confidence()),
                                plural("places", finding.count(), finding.count())))
                .append("\n\n");
        if (!finding.description().isEmpty()) {
            out.append("#### ")
                    .append(msg("what"))
                    .append("\n")
                    .append(finding.description())
                    .append("\n\n");
        }
        if (!finding.solution().isEmpty()) {
            out.append("#### ")
                    .append(msg("fix"))
                    .append("\n")
                    .append(finding.solution())
                    .append("\n\n");
        }
        out.append("#### ").append(msg("where")).append("\n");
        for (Place place : finding.places()) {
            String method = place.method().isEmpty() ? "" : place.method() + " ";
            out.append("- ")
                    .append(
                            place.parameter().isEmpty()
                                    ? msg("where.plain", method, place.uri())
                                    : msg("where.param", method, place.uri(), place.parameter()))
                    .append("\n");
        }
        int more = finding.count() - finding.places().size();
        if (more > 0) {
            out.append("- ").append(plural("where.more", more, more)).append("\n");
        }
        out.append("\n");
        if (!finding.evidence().isEmpty()) {
            out.append("#### ").append(msg("evidence")).append("\n");
            for (String line : finding.evidence().split("\n", -1)) {
                out.append("    ").append(line).append("\n");
            }
            out.append("\n");
        }
        if (!finding.references().isEmpty() || finding.cweId() > 0) {
            out.append("#### ").append(msg("references")).append("\n");
            if (finding.cweId() > 0) {
                out.append("- ").append(msg("cwe", Integer.toString(finding.cweId())));
                out.append("\n");
            }
            for (String reference : finding.references()) {
                out.append("- ").append(reference).append("\n");
            }
            out.append("\n");
        }
    }

    private static long bytes(CharSequence text) {
        return text.toString().getBytes(StandardCharsets.UTF_8).length;
    }

    private static long limit() {
        return ReportReviewFiles.MAX_TEXT_BYTES - RESERVE_BYTES;
    }

    static String riskName(int risk) {
        return Constant.messages.getString("wirezap.findings.risk." + risk);
    }

    static String confidenceName(int confidence) {
        int value =
                Math.max(
                        Alert.CONFIDENCE_LOW,
                        Math.min(Alert.CONFIDENCE_USER_CONFIRMED, confidence));
        return Constant.messages.getString("wirezap.findings.confidence." + value);
    }

    private static String msg(String key, Object... args) {
        return Constant.messages.getString("wirezap.findings." + key, args);
    }

    /** One message for a count of one, another for other counts. */
    private static String plural(String key, long count, Object... args) {
        return msg(key + (count == 1 ? ".one" : ".many"), args);
    }

    private static List<String> references(String reference) {
        var result = new ArrayList<String>();
        if (reference == null) {
            return result;
        }
        for (String line : reference.split("\\R")) {
            String value = clean(line);
            if (!value.isEmpty() && result.size() < 5 && !result.contains(value)) {
                result.add(shorten(value, 300));
            }
        }
        return result;
    }

    /** One line of text the PDF can show: no controls, no line breaks, no extra spaces. */
    static String clean(String value) {
        if (value == null) {
            return "";
        }
        var out = new StringBuilder(value.length());
        value.codePoints()
                .forEach(
                        point ->
                                out.appendCodePoint(
                                        point == '\n'
                                                        || point == '\r'
                                                        || point == '\t'
                                                        || ReportReviewPdf.invalidDisplayCodePoint(
                                                                point)
                                                ? ' '
                                                : point));
        return out.toString().replaceAll(" {2,}", " ").strip();
    }

    /**
     * Evidence: each line cleaned, blank lines left out, then cut. The lines stay apart, so text
     * whose shape is its line breaks (a private key) is still recognized when it is reviewed.
     */
    static String evidence(String value) {
        if (value == null) {
            return "";
        }
        var lines = new ArrayList<String>();
        for (String line : value.split("\\R")) {
            String cleaned = clean(line);
            if (!cleaned.isEmpty()) {
                lines.add(cleaned);
            }
        }
        return shorten(String.join("\n", lines), MAX_EVIDENCE);
    }

    /** Text of several lines: each line cleaned, at most one blank line in a row, then cut. */
    static String paragraph(String value) {
        if (value == null) {
            return "";
        }
        var lines = new ArrayList<String>();
        boolean blank = false;
        for (String line : value.split("\\R", -1)) {
            String cleaned = clean(line);
            if (cleaned.isEmpty()) {
                blank = !lines.isEmpty();
                continue;
            }
            if (blank) {
                lines.add("");
                blank = false;
            }
            lines.add(cleaned);
        }
        return shorten(String.join("\n", lines), MAX_PARAGRAPH);
    }

    /** Cuts {@code value} at a word near {@code max} characters, marking the cut. */
    static String shorten(String value, int max) {
        if (value.length() <= max) {
            return value;
        }
        // At a space or a line break, if one is near the end.
        int cut = Math.max(value.lastIndexOf(' ', max), value.lastIndexOf('\n', max));
        if (cut < max / 2) {
            cut = max;
        }
        if (Character.isLowSurrogate(value.charAt(cut)) && cut > 0) {
            cut--;
        }
        return value.substring(0, cut).stripTrailing() + " \u2026";
    }
}
