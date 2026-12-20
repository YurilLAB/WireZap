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
package org.zaproxy.zap.extension.adaptivespider.crawl;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What the crawl found and did not do (rule 14): nodes with their parent edge, gaps, skipped
 * actions and the access matrix. Thread-safe; the getters return copies.
 */
public final class Evidence {

    /**
     * A node: a fetched request (verified or not) or a lead that was found but not fetched.
     *
     * @param id the node id; {@code parentId} is the node whose response led here (-1 for seeds).
     * @param verified fetched, in scope, not soft-404, not an error or sign-in page.
     * @param reason why it is not verified (for example cap, budget, risk, scope, soft-404).
     */
    public record Node(
            long id,
            String identity,
            String method,
            String url,
            String template,
            int status,
            String shape,
            int historyId,
            String source,
            int depth,
            boolean verified,
            String reason,
            long parentId) {}

    /** A coverage gap, aggregated: the same kind, identity, target and reason counts up. */
    public record Gap(String kind, String identity, String target, String reason, int count) {}

    /** An action found but never sent because of its risk class. */
    public record SkippedAction(
            String identity,
            String url,
            String method,
            String riskClass,
            String reason,
            String foundOn) {}

    /**
     * A request found and not sent because of its risk class, as the crawl would have sent it: the
     * attack surface a read-only crawl leaves for someone to authorise.
     *
     * @param id the id {@code sendObserved} takes.
     * @param url the request URL (a GET form's with the query the crawl would have built).
     * @param contentType the body's media type, empty without a body.
     * @param body the body the crawl would have sent (form fields as the crawl fills them; password
     *     fields stay empty), empty for a GET.
     * @param form whether a form built it: an authorised send rebuilds it from a fresh copy of the
     *     page that holds it, for fresh tokens.
     */
    public record Observed(
            long id,
            String identity,
            String method,
            String url,
            String contentType,
            String body,
            String riskClass,
            String reason,
            String foundOn,
            boolean form) {}

    /**
     * What became of an observed request someone authorised: sent once (with the history id and
     * status of the answer), or why it was not.
     */
    public record Authorised(long id, boolean sent, int historyId, int status, String outcome) {}

    /** One route of the access matrix: identity name to outcome. */
    public record AccessRow(String method, String url, Map<String, String> cells) {}

    private final List<Node> nodes = new ArrayList<>();

    /** Observed requests whose record masks secrets: the URL and body as the request had them. */
    private final Map<Long, String[]> unmasked = new java.util.HashMap<>();

    private int nodeCap = Integer.MAX_VALUE;
    private int droppedNodes;
    private final Map<Long, String> urls = new java.util.HashMap<>();
    private final Map<String, int[]> gapCounts = new LinkedHashMap<>();
    private final Map<String, String[]> gapKeys = new LinkedHashMap<>();
    private final Map<String, SkippedAction> skipped = new LinkedHashMap<>();
    private final Map<Long, Observed> observed = new LinkedHashMap<>();
    private final java.util.Set<String> observedKeys = new java.util.HashSet<>();
    private final Map<String, Integer> gapKeysPerKind = new java.util.HashMap<>();
    private final Map<String, Integer> droppedGapsPerKind = new LinkedHashMap<>();
    private int recordCap = Integer.MAX_VALUE;
    private int droppedSkipped;
    private int droppedObserved;
    private final Map<Long, Authorised> authorised = new LinkedHashMap<>();
    private final Map<String, Map<String, String>> matrix = new LinkedHashMap<>();
    private long nextId = 1;

    synchronized long nextId() {
        return nextId++;
    }

    /** At most this many nodes are kept; the rest are counted (and reported as a gap). */
    synchronized void setNodeCap(int cap) {
        this.nodeCap = cap;
    }

    synchronized int getDroppedNodes() {
        return droppedNodes;
    }

    /**
     * At most this many refused actions, observed requests and distinct gaps of each kind are kept;
     * the rest are counted, and {@link #reportDropped(String)} names the counts.
     */
    synchronized void setRecordCap(int cap) {
        this.recordCap = cap;
    }

    /**
     * Records, as gaps of kind {@code cap}, how many refused actions, observed requests and gaps
     * were not kept because of the record cap. These gaps are never capped themselves.
     */
    synchronized void reportDropped(String target) {
        if (droppedSkipped > 0) {
            putGap(
                    "cap",
                    "",
                    target,
                    droppedSkipped + " more refused actions not recorded (cap " + recordCap + ")");
        }
        if (droppedObserved > 0) {
            putGap(
                    "cap",
                    "",
                    target,
                    droppedObserved
                            + " more observed requests not recorded (cap "
                            + recordCap
                            + ")");
        }
        for (Map.Entry<String, Integer> e : droppedGapsPerKind.entrySet()) {
            putGap(
                    "cap",
                    "",
                    target,
                    e.getValue()
                            + " more gaps of kind "
                            + e.getKey()
                            + " not recorded (cap "
                            + recordCap
                            + " a kind)");
        }
    }

    private void putGap(String kind, String identity, String target, String reason) {
        String key = kind + "\u0000" + identity + "\u0000" + target + "\u0000" + reason;
        gapKeys.putIfAbsent(key, new String[] {kind, identity, target, reason});
        gapCounts.computeIfAbsent(key, k -> new int[1])[0]++;
    }

    synchronized void addNode(Node node) {
        if (nodes.size() >= nodeCap) {
            droppedNodes++;
            return;
        }
        nodes.add(node);
        urls.put(node.id(), node.url());
    }

    /** Marks a recorded node as not verified (its answer was the wrong view), with the reason. */
    synchronized void unverify(long id, String reason) {
        for (int i = nodes.size() - 1; i >= 0; i--) {
            Node n = nodes.get(i);
            if (n.id() == id) {
                if (n.verified()) {
                    nodes.set(
                            i,
                            new Node(
                                    n.id(),
                                    n.identity(),
                                    n.method(),
                                    n.url(),
                                    n.template(),
                                    n.status(),
                                    n.shape(),
                                    n.historyId(),
                                    n.source(),
                                    n.depth(),
                                    false,
                                    reason,
                                    n.parentId()));
                }
                return;
            }
        }
    }

    /** The URL of a node, or empty. */
    synchronized String urlOf(long id) {
        return urls.getOrDefault(id, "");
    }

    synchronized void gap(String kind, String identity, String target, String reason) {
        // A gap names the request it is about: its secrets stay out (Redactor).
        target = Redactor.url(target);
        reason = Redactor.text(reason);
        String key = kind + "\u0000" + identity + "\u0000" + target + "\u0000" + reason;
        int[] count = gapCounts.get(key);
        if (count == null) {
            int ofKind = gapKeysPerKind.getOrDefault(kind, 0);
            if (ofKind >= recordCap) {
                droppedGapsPerKind.merge(kind, 1, Integer::sum);
                return;
            }
            gapKeysPerKind.put(kind, ofKind + 1);
            gapKeys.put(key, new String[] {kind, identity, target, reason});
            count = new int[1];
            gapCounts.put(key, count);
        }
        count[0]++;
    }

    /**
     * @return {@code true} if the action was not recorded before.
     */
    synchronized boolean skip(SkippedAction action) {
        String masked = Redactor.url(action.url());
        String reason = Redactor.text(action.reason());
        if (!masked.equals(action.url()) || !java.util.Objects.equals(reason, action.reason())) {
            action =
                    new SkippedAction(
                            action.identity(),
                            masked,
                            action.method(),
                            action.riskClass(),
                            reason,
                            action.foundOn());
        }
        String key =
                action.identity()
                        + "\u0000"
                        + action.method()
                        + "\u0000"
                        + action.url()
                        + "\u0000"
                        + action.riskClass();
        if (skipped.containsKey(key)) {
            return false;
        }
        if (skipped.size() >= recordCap) {
            droppedSkipped++;
            return false;
        }
        skipped.put(key, action);
        return true;
    }

    /**
     * Records an observed request under the next observed id (1, 2 ...; node ids are apart), once
     * for each key.
     *
     * @param key what makes two observed requests the same (the crawl's choice).
     * @return the request recorded, or {@code null} if one with the key was recorded before or the
     *     record cap is reached.
     */
    synchronized Observed observe(
            String key,
            String identity,
            String method,
            String url,
            String contentType,
            String body,
            String riskClass,
            String reason,
            String foundOn,
            boolean form) {
        if (observedKeys.contains(key)) {
            return null;
        }
        if (observed.size() >= recordCap) {
            droppedObserved++;
            return null;
        }
        observedKeys.add(key);
        // The record shows what the request would send with its secrets masked; the request
        // itself is kept apart, for a send the user authorises.
        String maskedUrl = Redactor.url(url);
        String maskedBody = Redactor.body(contentType, body);
        Observed request =
                new Observed(
                        observed.size() + 1L,
                        identity,
                        method,
                        maskedUrl,
                        contentType,
                        maskedBody,
                        riskClass,
                        Redactor.text(reason),
                        foundOn,
                        form);
        observed.put(request.id(), request);
        if (!maskedUrl.equals(url) || !java.util.Objects.equals(maskedBody, body)) {
            unmasked.put(request.id(), new String[] {url, body});
        }
        return request;
    }

    /** The URL an observed request would send, its secrets as recorded. */
    synchronized String requestUrl(Observed o) {
        String[] raw = unmasked.get(o.id());
        return raw == null ? o.url() : raw[0];
    }

    /** The body an observed request would send, its secrets as recorded. */
    synchronized String requestBody(Observed o) {
        String[] raw = unmasked.get(o.id());
        return raw == null ? o.body() : raw[1];
    }

    synchronized void authorised(Authorised outcome) {
        authorised.put(outcome.id(), outcome);
    }

    synchronized void accessCell(String method, String url, String identity, String outcome) {
        matrix.computeIfAbsent(method + " " + url, k -> new LinkedHashMap<>())
                .putIfAbsent(identity, outcome);
    }

    synchronized boolean hasAccessCell(String method, String url, String identity) {
        Map<String, String> row = matrix.get(method + " " + url);
        return row != null && row.containsKey(identity);
    }

    public synchronized List<Node> getNodes() {
        return new ArrayList<>(nodes);
    }

    public synchronized List<Gap> getGaps() {
        List<Gap> gaps = new ArrayList<>();
        for (Map.Entry<String, String[]> e : gapKeys.entrySet()) {
            String[] k = e.getValue();
            gaps.add(new Gap(k[0], k[1], k[2], k[3], gapCounts.get(e.getKey())[0]));
        }
        return gaps;
    }

    public synchronized List<SkippedAction> getSkippedActions() {
        return new ArrayList<>(skipped.values());
    }

    /** The requests found and not sent because of their risk class, in the order found. */
    public synchronized List<Observed> getObserved() {
        return new ArrayList<>(observed.values());
    }

    /** The outcome of an authorised send of the observed request, or {@code null} if none. */
    public synchronized Authorised getAuthorised(long id) {
        return authorised.get(id);
    }

    public synchronized List<AccessRow> getAccessMatrix() {
        List<AccessRow> rows = new ArrayList<>();
        for (Map.Entry<String, Map<String, String>> e : matrix.entrySet()) {
            int sp = e.getKey().indexOf(' ');
            rows.add(
                    new AccessRow(
                            e.getKey().substring(0, sp),
                            e.getKey().substring(sp + 1),
                            new LinkedHashMap<>(e.getValue())));
        }
        return rows;
    }

    public synchronized int getGapCount() {
        int n = 0;
        for (int[] c : gapCounts.values()) {
            n += c[0];
        }
        return n;
    }

    /** The number of refused actions, including those not kept because of the record cap. */
    public synchronized int getSkippedCount() {
        return skipped.size() + droppedSkipped;
    }
}
