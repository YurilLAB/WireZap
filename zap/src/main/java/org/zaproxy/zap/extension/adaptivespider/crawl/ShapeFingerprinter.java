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
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import net.sf.json.JSONArray;
import net.sf.json.JSONException;
import net.sf.json.JSONObject;

/**
 * Builds {@link Shape}s from the working parts of a response: links, forms with field names and
 * types, controls, scripts and frames (HTML); key paths and value types (JSON); status class,
 * content type and redirect target template. Text, numbers and random-looking values are left out.
 */
public final class ShapeFingerprinter {

    private static final int MAX_FEATURES = 2000;
    private static final int MAX_JSON_DEPTH = 8;

    private final Canonicalizer canonicalizer;

    public ShapeFingerprinter(Canonicalizer canonicalizer) {
        this.canonicalizer = canonicalizer;
    }

    /**
     * @param url the URL that was requested.
     * @param status the response status code.
     * @param contentType the response content type (may be empty).
     * @param body the response body as text (may be truncated).
     * @param location the Location header for a redirect, or {@code null}.
     * @param html the parsed page if the response is HTML, else {@code null}.
     */
    public Shape fingerprint(
            CanonicalUrl url,
            int status,
            String contentType,
            String body,
            String location,
            HtmlPage html) {
        Set<String> features = new HashSet<>();
        features.add("status|" + (status / 100) + "xx");
        String ct = mediaType(contentType);
        features.add("ctype|" + ct);
        if (location != null) {
            features.add("redirect|" + refTemplate(url, location));
        }
        String text;
        if (html != null) {
            htmlFeatures(url, html, features);
            text = html.getText();
        } else if (ct.contains("json")) {
            jsonFeatures(body, features);
            text = "";
        } else {
            text = ct.startsWith("text/") ? body : "";
        }
        List<String> words = words(text, url);
        long textSimhash = SimHash.of(new TreeSet<>(words));
        List<String> limited = new ArrayList<>(features);
        if (limited.size() > MAX_FEATURES) {
            limited = new ArrayList<>(new TreeSet<>(limited)).subList(0, MAX_FEATURES);
        }
        return new Shape(limited, textSimhash, words.size(), status / 100);
    }

    private void htmlFeatures(CanonicalUrl url, HtmlPage page, Set<String> features) {
        for (HtmlPage.Link link : page.getLinks()) {
            features.add(
                    "link|"
                            + link.tag()
                            + "|"
                            + link.tagPath()
                            + "|"
                            + refTemplate(url, link.href()));
        }
        for (HtmlPage.PageForm pf : page.getForms()) {
            FormModel form = pf.form();
            TreeSet<String> fields = new TreeSet<>();
            for (FormModel.Field f : form.getFields()) {
                fields.add(f.name() + ":" + f.type());
            }
            for (FormModel.Submit s : form.getSubmits()) {
                fields.add(s.name() + ":submit");
            }
            String action = form.getAction().isEmpty() ? "" : refTemplate(url, form.getAction());
            features.add(
                    "form|"
                            + pf.tagPath()
                            + "|"
                            + form.getMethod()
                            + "|"
                            + action
                            + "|"
                            + String.join(",", fields));
        }
        for (HtmlPage.Control c : page.getControls()) {
            features.add(
                    "control|" + c.tag() + "|" + c.type() + "|" + c.name() + "|" + c.tagPath());
        }
        for (String src : page.getScriptSrcs()) {
            features.add("script|" + refTemplate(url, src));
        }
        for (String src : page.getFrameSrcs()) {
            features.add("frame|" + refTemplate(url, src));
        }
        if (page.getMetaRefresh() != null) {
            features.add("refresh|" + refTemplate(url, page.getMetaRefresh()));
        }
    }

    /** The template of a reference: path with classed segments generalised, parameter names. */
    String refTemplate(CanonicalUrl base, String ref) {
        if (ref.startsWith("#")) {
            return ref.startsWith("#/") || ref.startsWith("#!") ? "#route" : "#";
        }
        CanonicalUrl u;
        try {
            u = canonicalizer.resolve(base, ref);
        } catch (Canonicalizer.RejectedUrlException e) {
            return "x:" + e.getMessage();
        }
        StringBuilder sb = new StringBuilder();
        if (!u.getOrigin().equals(base.getOrigin())) {
            sb.append(u.getOrigin());
        }
        sb.append(generalisePath(u.getPath()));
        TreeSet<String> names = new TreeSet<>();
        for (CanonicalUrl.Param p : u.getParams()) {
            if (!canonicalizer.isDropped(p.name(), p.value())) {
                names.add(p.name());
            }
        }
        if (!names.isEmpty()) {
            sb.append('?').append(String.join("&", names));
        }
        if (u.getRouteFragment() != null) {
            sb.append("#route");
        }
        return sb.toString();
    }

    static String generalisePath(String path) {
        String[] segs = path.split("/", -1);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < segs.length; i++) {
            if (i > 0) {
                sb.append('/');
            }
            sb.append(ValueClass.generalise(segs[i]));
        }
        return sb.toString();
    }

    private static void jsonFeatures(String body, Set<String> features) {
        // Every JSON answer comes through here: the spider's own reader takes it in one pass,
        // and json-lib only what that reader does not take, if it is short enough for it.
        Object json = HttpSources.strictJson(body);
        if (json == null) {
            try {
                json = HttpSources.lenientJson(body, true);
            } catch (JSONException | ClassCastException e) {
                features.add("json|invalid");
                return;
            }
        }
        walk(json, "$", features, 0);
    }

    private static void walk(Object value, String path, Set<String> features, int depth) {
        if (features.size() > MAX_FEATURES || depth > MAX_JSON_DEPTH) {
            return;
        }
        if (value instanceof JSONObject) {
            JSONObject o = (JSONObject) value;
            if (o.isNullObject()) {
                features.add("json|" + path + ":null");
                return;
            }
            features.add("json|" + path + ":object");
            for (String key : HttpSources.sortedKeys(o)) {
                walk(o.get(key), path + "." + key, features, depth + 1);
            }
        } else if (value instanceof JSONArray) {
            features.add("json|" + path + ":array");
            for (Object e : (JSONArray) value) {
                walk(e, path + "[]", features, depth + 1);
            }
        } else if (value instanceof Map) {
            Map<?, ?> o = (Map<?, ?>) value;
            features.add("json|" + path + ":object");
            for (String key : HttpSources.sortedKeys(o)) {
                walk(o.get(key), path + "." + key, features, depth + 1);
            }
        } else if (value instanceof List) {
            features.add("json|" + path + ":array");
            for (Object e : (List<?>) value) {
                walk(e, path + "[]", features, depth + 1);
            }
        } else if (value instanceof String) {
            features.add("json|" + path + ":string");
        } else if (value instanceof Number) {
            features.add("json|" + path + ":number");
        } else if (value instanceof Boolean) {
            features.add("json|" + path + ":boolean");
        } else {
            features.add("json|" + path + ":null");
        }
    }

    static String mediaType(String contentType) {
        if (contentType == null) {
            return "";
        }
        int idx = contentType.indexOf(';');
        return (idx < 0 ? contentType : contentType.substring(0, idx))
                .trim()
                .toLowerCase(Locale.ROOT);
    }

    /** Lower-case words of the text, without the words of the request path and query. */
    static List<String> words(String text, CanonicalUrl url) {
        Set<String> urlWords = new HashSet<>();
        for (String w : url.getPath().toLowerCase(Locale.ROOT).split("[^a-z]+")) {
            urlWords.add(w);
        }
        if (url.getQuery() != null) {
            for (String w : url.getQuery().toLowerCase(Locale.ROOT).split("[^a-z]+")) {
                urlWords.add(w);
            }
        }
        List<String> words = new ArrayList<>();
        if (text == null) {
            return words;
        }
        String t = text.length() > 65536 ? text.substring(0, 65536) : text;
        for (String w : t.toLowerCase(Locale.ROOT).split("[^\\p{L}]+")) {
            if (w.length() >= 2 && !urlWords.contains(w)) {
                words.add(w);
            }
        }
        return words;
    }
}
