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
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;

/** A form as served: what is needed to classify, fill and find it again on a fresh page. */
public final class FormModel {

    /** A select or datalist option. */
    public record Option(String value, String text, boolean selected) {}

    /** A form field (input, select or textarea; submit buttons are {@link Submit}s). */
    public record Field(
            String tag,
            String type,
            String name,
            String value,
            boolean required,
            boolean checked,
            Map<String, String> attributes,
            List<Option> options) {

        public String attribute(String name) {
            return attributes.get(name);
        }
    }

    /**
     * A submit control, with its own formaction, formmethod and formenctype (empty when the button
     * does not override the form's).
     */
    public record Submit(
            String name,
            String value,
            String label,
            String id,
            String formAction,
            String formMethod,
            String formEnctype) {

        public Submit(String name, String value, String label, String id) {
            this(name, value, label, id, "", "", "");
        }
    }

    private final String method;
    private final String action;
    private final String enctype;
    private final String id;
    private final String name;
    private final List<Field> fields;
    private final List<Submit> submits;

    public FormModel(
            String method,
            String action,
            String enctype,
            String id,
            String name,
            List<Field> fields,
            List<Submit> submits) {
        // As a browser reads it: post, or get for anything else (a missing, empty or unknown
        // value). A dialog form sends nothing; it is read as a GET form, which changes nothing.
        this.method = method != null && "POST".equalsIgnoreCase(method.trim()) ? "POST" : "GET";
        this.action = action == null ? "" : action;
        this.enctype = enctype == null ? "" : enctype.toLowerCase(Locale.ROOT);
        this.id = id == null ? "" : id;
        this.name = name == null ? "" : name;
        this.fields = Collections.unmodifiableList(new ArrayList<>(fields));
        this.submits = Collections.unmodifiableList(new ArrayList<>(submits));
    }

    /** GET or POST (anything else is read as GET, as browsers do). */
    public String getMethod() {
        return "POST".equals(method) ? "POST" : "GET";
    }

    /** The action as written in the page (empty means the page itself). */
    public String getAction() {
        return action;
    }

    public boolean isMultipart() {
        return enctype.startsWith("multipart/form-data");
    }

    /** The method the form is sent with by this submit control (its formmethod wins). */
    public String methodFor(Submit submit) {
        if (submit != null && !submit.formMethod().isEmpty()) {
            return "POST".equalsIgnoreCase(submit.formMethod().trim()) ? "POST" : "GET";
        }
        return getMethod();
    }

    /** The action the form is sent to by this submit control (its formaction wins). */
    public String actionFor(Submit submit) {
        if (submit != null && !submit.formAction().isEmpty()) {
            return submit.formAction();
        }
        return action;
    }

    /** Whether this submit control sends the form as multipart (its formenctype wins). */
    public boolean isMultipartFor(Submit submit) {
        if (submit != null && !submit.formEnctype().isEmpty()) {
            return submit.formEnctype().toLowerCase(Locale.ROOT).startsWith("multipart/form-data");
        }
        return isMultipart();
    }

    public String getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public List<Field> getFields() {
        return fields;
    }

    public List<Submit> getSubmits() {
        return submits;
    }

    public long countPasswordFields() {
        return fields.stream().filter(f -> "password".equals(f.type())).count();
    }

    /**
     * The form's identity across fetches: method, action and the sorted field names and types (no
     * values, so a fresh CSRF token does not change it).
     */
    public String signature() {
        TreeSet<String> names = new TreeSet<>();
        for (Field f : fields) {
            names.add(f.name() + ":" + f.type());
        }
        for (Submit s : submits) {
            if (!s.name().isEmpty()) {
                names.add(s.name() + ":submit");
            }
        }
        return getMethod() + " " + actionKey(action) + " " + String.join(",", names);
    }

    /** The action path with the query reduced to sorted parameter names (tokens vary). */
    static String actionKey(String action) {
        int h = action.indexOf('#');
        String a = h < 0 ? action : action.substring(0, h);
        int q = a.indexOf('?');
        if (q < 0) {
            return a;
        }
        TreeSet<String> names = new TreeSet<>();
        for (CanonicalUrl.Param p : Canonicalizer.parseQuery(a.substring(q + 1))) {
            names.add(p.name());
        }
        return a.substring(0, q) + "?" + String.join("&", names);
    }
}
