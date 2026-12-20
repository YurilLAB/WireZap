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
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Learns request templates for one identity (rule 4).
 *
 * <p>A URL has positions: its path segments and its query parameters. A position whose value is of
 * a {@link ValueClass} (numeric, uuid, hex, date, long random) is a candidate. URLs that are the
 * same once every candidate is replaced by its class form a group. Inside a group a position is
 * generalised only after two fetched instances that differ there produced the same shape; until
 * then the literal value is part of the template, so router values (words, or numbers that change
 * the shape) stay distinct templates.
 */
public final class TemplateLearner {

    /** Per-template counters derived from the fetched instances, in fetch order. */
    public record Stats(int fetched, int shapes, int noNewShapeRun) {}

    private record Instance(Map<String, String> values, Shape shape) {}

    private static final class Group {
        final List<Instance> instances = new ArrayList<>();
        final Set<String> generalised = new HashSet<>();
    }

    private static final class Parsed {
        String method;
        String origin;
        String body;
        String group;
        Map<String, String> values = new LinkedHashMap<>();
        Map<String, String> classes = new LinkedHashMap<>();
        List<String> pathParts = new ArrayList<>();
        List<String[]> queryParts = new ArrayList<>();
    }

    private final Canonicalizer canonicalizer;
    private final int threshold;
    private final Map<String, Group> groups = new HashMap<>();

    public TemplateLearner(Canonicalizer canonicalizer, int simhashThreshold) {
        this.canonicalizer = canonicalizer;
        this.threshold = simhashThreshold;
    }

    /**
     * The template key of a request.
     *
     * @param method the HTTP method.
     * @param url the canonical URL.
     * @param bodySignature the sorted body field names of a form submission, or empty.
     */
    public synchronized String templateKey(String method, CanonicalUrl url, String bodySignature) {
        Parsed p = parse(method, url, bodySignature);
        Group g = groups.get(p.group);
        return render(p, g == null ? Set.of() : g.generalised);
    }

    /** The group key (all candidates generalised) of a request. */
    public synchronized String groupKey(String method, CanonicalUrl url, String bodySignature) {
        return parse(method, url, bodySignature).group;
    }

    /**
     * Records a fetched instance and its shape, generalising positions where it shares a shape with
     * an earlier instance that differs there.
     *
     * @return the positions newly generalised (empty if none).
     */
    public synchronized Set<String> observe(
            String method, CanonicalUrl url, String bodySignature, Shape shape) {
        Parsed p = parse(method, url, bodySignature);
        Group g = groups.computeIfAbsent(p.group, k -> new Group());
        Set<String> newly = new HashSet<>();
        Map<String, String> candidates = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : p.values.entrySet()) {
            if (p.classes.get(e.getKey()) != null) {
                candidates.put(e.getKey(), e.getValue());
            }
        }
        for (Instance other : g.instances) {
            if (!other.shape.isNearDuplicate(shape, threshold)) {
                continue;
            }
            for (Map.Entry<String, String> e : candidates.entrySet()) {
                String o = other.values.get(e.getKey());
                if (o != null && !o.equals(e.getValue()) && g.generalised.add(e.getKey())) {
                    newly.add(e.getKey());
                }
            }
        }
        g.instances.add(new Instance(candidates, shape));
        return newly;
    }

    /** The counters of the template the request belongs to now. */
    public synchronized Stats stats(String method, CanonicalUrl url, String bodySignature) {
        Parsed p = parse(method, url, bodySignature);
        Group g = groups.get(p.group);
        if (g == null) {
            return new Stats(0, 0, 0);
        }
        String key = render(p, g.generalised);
        int fetched = 0;
        int run = 0;
        List<Shape> seen = new ArrayList<>();
        for (Instance i : g.instances) {
            if (!key.equals(renderInstance(p, i.values, g.generalised))) {
                continue;
            }
            fetched++;
            boolean known = false;
            for (Shape s : seen) {
                if (s.isNearDuplicate(i.shape, threshold)) {
                    known = true;
                    break;
                }
            }
            if (known) {
                run++;
            } else {
                seen.add(i.shape);
                run = 0;
            }
        }
        return new Stats(fetched, seen.size(), run);
    }

    /** The number of fetched instances in the request's group (all candidates generalised). */
    public synchronized int groupSize(String method, CanonicalUrl url, String bodySignature) {
        Group g = groups.get(parse(method, url, bodySignature).group);
        return g == null ? 0 : g.instances.size();
    }

    /** Whether an earlier instance of the template had a near-duplicate of this shape. */
    public synchronized boolean isKnownShape(
            String method, CanonicalUrl url, String bodySignature, Shape shape) {
        Parsed p = parse(method, url, bodySignature);
        Group g = groups.get(p.group);
        if (g == null) {
            return false;
        }
        String key = render(p, g.generalised);
        for (Instance i : g.instances) {
            if (key.equals(renderInstance(p, i.values, g.generalised))
                    && i.shape.isNearDuplicate(shape, threshold)) {
                return true;
            }
        }
        return false;
    }

    private String render(Parsed p, Set<String> generalised) {
        return renderInstance(p, p.values, generalised);
    }

    /** Renders the template of the given position values with the parsed request's layout. */
    private static String renderInstance(
            Parsed p, Map<String, String> values, Set<String> generalised) {
        StringBuilder sb = new StringBuilder();
        sb.append(p.method).append(' ').append(p.origin);
        int i = 0;
        for (String part : p.pathParts) {
            sb.append('/').append(value(p, "s" + i, part, values, generalised));
            i++;
        }
        boolean first = true;
        for (String[] q : p.queryParts) {
            sb.append(first ? '?' : '&').append(q[1]).append('=');
            sb.append(value(p, q[0], q[2], values, generalised));
            first = false;
        }
        if (!p.body.isEmpty()) {
            sb.append(' ').append(p.body);
        }
        return sb.toString();
    }

    private static String value(
            Parsed p,
            String pos,
            String literal,
            Map<String, String> values,
            Set<String> generalised) {
        String cls = p.classes.get(pos);
        if (cls == null) {
            return literal;
        }
        if (generalised.contains(pos)) {
            return cls;
        }
        String v = values.get(pos);
        return v == null ? literal : v;
    }

    private Parsed parse(String method, CanonicalUrl url, String bodySignature) {
        Parsed p = new Parsed();
        p.method = method;
        p.origin = url.getOrigin();
        p.body = bodySignature == null ? "" : bodySignature;
        StringBuilder group = new StringBuilder();
        group.append(method).append(' ').append(p.origin);
        String[] segs = url.getPath().substring(1).split("/", -1);
        for (int i = 0; i < segs.length; i++) {
            String seg = segs[i];
            // A session path parameter never makes a different template.
            int semi = seg.toLowerCase(Locale.ROOT).indexOf(";jsessionid=");
            if (semi >= 0) {
                seg = seg.substring(0, semi);
            }
            String pos = "s" + i;
            ValueClass c = ValueClass.of(seg);
            p.pathParts.add(seg);
            p.values.put(pos, seg);
            if (c != null) {
                p.classes.put(pos, c.placeholder());
            }
            group.append('/').append(c == null ? seg : c.placeholder());
        }
        // Query: sorted by name then value; dropped (session, token) parameters left out.
        TreeMap<String, List<String>> byName = new TreeMap<>();
        for (CanonicalUrl.Param param : url.getParams()) {
            if (canonicalizer.isDropped(param.name(), param.value())) {
                continue;
            }
            byName.computeIfAbsent(param.name(), k -> new ArrayList<>()).add(param.value());
        }
        boolean first = true;
        for (Map.Entry<String, List<String>> e : byName.entrySet()) {
            List<String> vals = new ArrayList<>(e.getValue());
            vals.sort(null);
            for (int i = 0; i < vals.size(); i++) {
                String pos = "q:" + e.getKey() + ":" + i;
                String v = vals.get(i);
                ValueClass c = ValueClass.of(v);
                p.queryParts.add(new String[] {pos, e.getKey(), v});
                p.values.put(pos, v);
                if (c != null) {
                    p.classes.put(pos, c.placeholder());
                }
                group.append(first ? '?' : '&')
                        .append(e.getKey())
                        .append('=')
                        .append(c == null ? v : c.placeholder());
                first = false;
            }
        }
        if (!p.body.isEmpty()) {
            group.append(' ').append(p.body);
        }
        p.group = group.toString();
        return p;
    }
}
