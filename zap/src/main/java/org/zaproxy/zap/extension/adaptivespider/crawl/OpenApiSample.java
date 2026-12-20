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

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import net.sf.json.JSONArray;
import net.sf.json.JSONNull;
import net.sf.json.JSONObject;

/**
 * Builds the request an OpenAPI 3 or Swagger 2 operation describes: its parameters with a value
 * each, and its body (JSON, urlencoded, multipart, XML or YAML) from the examples and schemas of
 * the definition. Nothing here sends anything; the values are the definition's own examples,
 * defaults and first enum values, or plain ones ({@code test}, {@code 1}) as the form filler uses.
 */
final class OpenApiSample {

    /** A body the definition describes: its media type and text. */
    record Body(String contentType, String text) {}

    /** How deep a schema is followed: a schema that names itself ends there. */
    static final int MAX_DEPTH = 8;

    /** The most properties read from one object schema. */
    static final int MAX_PROPERTIES = 100;

    /** The most values one body is built from. */
    static final int MAX_VALUES = 2000;

    static final String MULTIPART_BOUNDARY = "----WireZapAdaptiveSpiderOpenApi";

    private static final Object OMIT = new Object();

    private final JSONObject spec;
    private final Set<String> open = new HashSet<>();
    private int values;

    OpenApiSample(JSONObject spec) {
        this.spec = spec;
    }

    /**
     * What {@code o} stands for: itself, or what its {@code $ref} points at in this document
     * ({@code #/components/...}, {@code #/definitions/...}). A reference to another document, to
     * nothing, or in a loop gives {@code null}.
     */
    Object resolve(Object o) {
        Object current = o;
        for (int hops = 0; hops < MAX_DEPTH; hops++) {
            String ref = ref(current);
            if (ref == null) {
                return current;
            }
            current = pointer(ref);
        }
        return null;
    }

    private static String ref(Object o) {
        if (o instanceof JSONObject && !((JSONObject) o).isNullObject()) {
            Object ref = ((JSONObject) o).opt("$ref");
            if (ref instanceof String) {
                return (String) ref;
            }
        }
        return null;
    }

    private Object pointer(String ref) {
        if (!ref.startsWith("#/")) {
            return null;
        }
        Object current = spec;
        for (String part : ref.substring(2).split("/", -1)) {
            if (!(current instanceof JSONObject) || ((JSONObject) current).isNullObject()) {
                return null;
            }
            current = ((JSONObject) current).opt(part.replace("~1", "/").replace("~0", "~"));
        }
        return current;
    }

    private static JSONObject object(Object o) {
        return o instanceof JSONObject && !((JSONObject) o).isNullObject() ? (JSONObject) o : null;
    }

    /**
     * The operation's parameters with the path item's, references followed; one of the operation
     * replaces the path item's of the same name and place.
     */
    List<JSONObject> parameters(JSONObject item, JSONObject op) {
        Map<String, JSONObject> out = new LinkedHashMap<>();
        for (JSONObject holder : new JSONObject[] {item, op}) {
            Object params = holder.opt("parameters");
            if (!(params instanceof JSONArray)) {
                continue;
            }
            for (Object p : (JSONArray) params) {
                JSONObject parameter = object(resolve(p));
                if (parameter != null) {
                    out.put(
                            parameter.optString("in") + '\u0000' + parameter.optString("name"),
                            parameter);
                }
            }
        }
        return new ArrayList<>(out.values());
    }

    /** The value to send for a parameter: its example, its default, or a plain value. */
    String parameterValue(JSONObject p) {
        values = 0;
        try {
            return value(p);
        } catch (IllegalArgumentException e) {
            // An example too large to be one parameter's value.
            return "1";
        }
    }

    private String value(JSONObject p) {
        if (p.has("example")) {
            return text(plain(p.get("example")));
        }
        JSONObject examples = object(p.opt("examples"));
        if (examples != null) {
            for (String key : HttpSources.sortedKeys(examples)) {
                JSONObject example = object(resolve(examples.get(key)));
                if (example != null && example.has("value")) {
                    return text(plain(example.get("value")));
                }
            }
        }
        if (p.has("x-example")) {
            return text(plain(p.get("x-example")));
        }
        // Swagger 2 keeps the type, default and enum on the parameter itself.
        JSONObject schema = object(resolve(p.opt("schema")));
        JSONObject s = schema == null ? p : schema;
        if ("array".equals(type(s)) && !s.has("example") && !s.has("default")) {
            JSONObject items = object(resolve(s.opt("items")));
            if (items != null) {
                s = items;
            }
        }
        if (s.has("example")) {
            return text(plain(s.get("example")));
        }
        if (s.has("default")) {
            return text(plain(s.get("default")));
        }
        Object options = s.opt("enum");
        if (options instanceof JSONArray && !((JSONArray) options).isEmpty()) {
            return text(plain(((JSONArray) options).get(0)));
        }
        if (s != p && p.has("default")) {
            return text(plain(p.get("default")));
        }
        switch (type(s)) {
            case "string":
                return "test";
            case "boolean":
                return "true";
            default:
                return "1";
        }
    }

    /**
     * The body the operation describes.
     *
     * @return the body; one with an empty media type and text if the operation has none; {@code
     *     null} if it has one this cannot build (another media type without an example, a body over
     *     the value cap).
     */
    Body requestBody(JSONObject item, JSONObject op) {
        values = 0;
        open.clear();
        try {
            if (op.has("requestBody")) {
                return openApi3(object(resolve(op.get("requestBody"))));
            }
            return swagger2(item, op);
        } catch (IllegalArgumentException e) {
            // A value the writer cannot put in JSON (nested too deep, not a number).
            return null;
        }
    }

    private Body openApi3(JSONObject requestBody) {
        JSONObject content = requestBody == null ? null : object(requestBody.opt("content"));
        if (content == null || content.isEmpty()) {
            return requestBody == null ? null : new Body("", "");
        }
        List<String> types = HttpSources.sortedKeys(content);
        String chosen = null;
        for (String wanted :
                new String[] {"json", "x-www-form-urlencoded", "multipart/form-data"}) {
            for (String t : types) {
                if (chosen == null && t.toLowerCase(Locale.ROOT).contains(wanted)) {
                    chosen = t;
                }
            }
        }
        if (chosen == null) {
            // Another media type (XML, plain text): as the definition spells it out.
            for (String t : types) {
                Object example = example(object(content.get(t)));
                if (example instanceof String && !t.contains("*")) {
                    return new Body(t, (String) example);
                }
            }
            // Without that, XML and YAML are written from the schema as JSON is.
            for (String t : types) {
                if (t.contains("*") || writtenAs(t) == null) {
                    continue;
                }
                JSONObject media = object(content.get(t));
                Object value = example(media);
                if (value == OMIT && media != null) {
                    value = sample(media.opt("schema"), 0);
                }
                if (value == OMIT || values > MAX_VALUES) {
                    return null;
                }
                return new Body(t, write(t, media == null ? null : media.opt("schema"), value));
            }
            return null;
        }
        JSONObject media = object(content.get(chosen));
        Object value = OMIT;
        if (media != null) {
            value = example(media);
            if (value == OMIT) {
                value = sample(media.opt("schema"), 0);
            }
        }
        if (values > MAX_VALUES) {
            return null;
        }
        String lower = chosen.toLowerCase(Locale.ROOT);
        if (lower.contains("json")) {
            return new Body(chosen, Json.write(value == OMIT ? new LinkedHashMap<>() : value));
        }
        Map<String, Object> fields = fields(value);
        if (lower.contains("x-www-form-urlencoded")) {
            return new Body("application/x-www-form-urlencoded", urlencoded(fields));
        }
        return multipart(fields, binaryProperties(media));
    }

    /** A media type's own example: {@code example}, or the first of {@code examples}. */
    private Object example(JSONObject media) {
        if (media == null) {
            return OMIT;
        }
        if (media.has("example")) {
            return plain(media.get("example"));
        }
        JSONObject examples = object(media.opt("examples"));
        if (examples != null) {
            for (String key : HttpSources.sortedKeys(examples)) {
                JSONObject example = object(resolve(examples.get(key)));
                if (example != null && example.has("value")) {
                    return plain(example.get("value"));
                }
            }
        }
        return OMIT;
    }

    private Body swagger2(JSONObject item, JSONObject op) {
        Map<String, Object> form = new LinkedHashMap<>();
        Set<String> files = new HashSet<>();
        JSONObject bodyParameter = null;
        for (JSONObject p : parameters(item, op)) {
            String in = p.optString("in");
            if ("body".equals(in)) {
                bodyParameter = p;
            } else if ("formData".equals(in) && form.size() < MAX_PROPERTIES) {
                String name = p.optString("name");
                if ("file".equals(p.optString("type"))) {
                    files.add(name);
                    form.put(name, "test");
                } else {
                    form.put(name, value(p));
                }
            }
        }
        List<String> consumes = new ArrayList<>();
        for (JSONObject holder : new JSONObject[] {op, spec}) {
            Object c = holder.opt("consumes");
            if (consumes.isEmpty() && c instanceof JSONArray) {
                for (Object t : (JSONArray) c) {
                    consumes.add(String.valueOf(t));
                }
            }
        }
        if (bodyParameter != null) {
            String type = "application/json";
            for (String c : consumes) {
                if (c.toLowerCase(Locale.ROOT).contains("json")) {
                    type = c;
                    break;
                }
            }
            if (!consumes.isEmpty() && !consumes.contains(type)) {
                // An API that takes only XML or YAML is written that way.
                type = null;
                for (String c : consumes) {
                    if (type == null && writtenAs(c) != null) {
                        type = c;
                    }
                }
                if (type == null) {
                    return null;
                }
            }
            Object value = sample(bodyParameter.opt("schema"), 0);
            if (values > MAX_VALUES) {
                return null;
            }
            if (!type.toLowerCase(Locale.ROOT).contains("json")) {
                if (value == OMIT) {
                    return null;
                }
                return new Body(type, write(type, bodyParameter.opt("schema"), value));
            }
            return new Body(type, Json.write(value == OMIT ? new LinkedHashMap<>() : value));
        }
        if (form.isEmpty()) {
            return new Body("", "");
        }
        boolean multipart = !files.isEmpty();
        for (String c : consumes) {
            multipart |=
                    c.toLowerCase(Locale.ROOT).startsWith("multipart/")
                            && !consumes.contains("application/x-www-form-urlencoded");
        }
        return multipart
                ? multipart(form, files)
                : new Body("application/x-www-form-urlencoded", urlencoded(form));
    }

    /**
     * How a body of the media type is written from its schema: {@code "xml"} ({@code
     * application/xml}, {@code text/xml}, {@code +xml}; not SOAP, which needs an envelope), {@code
     * "yaml"}, or {@code null} for neither.
     */
    static String writtenAs(String mediaType) {
        String t = mediaType.toLowerCase(Locale.ROOT);
        int semicolon = t.indexOf(';');
        if (semicolon >= 0) {
            t = t.substring(0, semicolon);
        }
        t = t.trim();
        if (t.contains("soap")) {
            return null;
        }
        if (t.endsWith("/xml") || t.endsWith("+xml")) {
            return "xml";
        }
        if (t.endsWith("/yaml") || t.endsWith("/x-yaml") || t.endsWith("+yaml")) {
            return "yaml";
        }
        return null;
    }

    private String write(String mediaType, Object schema, Object value) {
        if ("yaml".equals(writtenAs(mediaType))) {
            // JSON is YAML (1.2, flow style): every YAML parser reads it, and it quotes what a
            // plain YAML scalar would turn into another type (yes, 0012, ~).
            return Json.write(value);
        }
        StringBuilder xml = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
        writeXml(xml, rootName(schema), schema, value, 0);
        return xml.toString();
    }

    /**
     * The name of the document's element: the schema's {@code xml.name}, or the name it is given
     * under {@code components/schemas} or {@code definitions}, as OpenAPI's XML object says.
     */
    private String rootName(Object schema) {
        String ref = ref(schema);
        JSONObject s = object(resolve(schema));
        JSONObject xml = s == null ? null : object(s.opt("xml"));
        if (xml != null && !xml.optString("name").isEmpty()) {
            return xmlName(xml.optString("name"));
        }
        if (ref != null && ref.startsWith("#/")) {
            return xmlName(ref.substring(ref.lastIndexOf('/') + 1));
        }
        return "root";
    }

    /**
     * Writes {@code value} as the element {@code name}: an object's members as child elements, or
     * as attributes where their schema says {@code xml.attribute}; an array as one element per
     * value, wrapped in an element of its own name where the schema says {@code xml.wrapped}.
     */
    private void writeXml(StringBuilder out, String name, Object schema, Object value, int depth) {
        JSONObject s = depth > MAX_DEPTH ? null : object(resolve(schema));
        if (value instanceof List) {
            JSONObject xml = s == null ? null : object(s.opt("xml"));
            Object items = s == null ? null : s.opt("items");
            JSONObject itemXml =
                    object(
                            object(resolve(items)) == null
                                    ? null
                                    : object(resolve(items)).opt("xml"));
            String itemName =
                    itemXml != null && !itemXml.optString("name").isEmpty()
                            ? xmlName(itemXml.optString("name"))
                            : name;
            boolean wrapped = xml != null && xml.optBoolean("wrapped", false);
            if (wrapped) {
                out.append('<').append(name).append('>');
            }
            for (Object element : (List<?>) value) {
                writeXml(out, itemName, items, element, depth + 1);
            }
            if (wrapped) {
                out.append("</").append(name).append('>');
            }
            return;
        }
        out.append('<').append(name);
        if (!(value instanceof Map)) {
            out.append('>');
            out.append(escapeXml(value == null ? "" : text(value)));
            out.append("</").append(name).append('>');
            return;
        }
        List<Map.Entry<?, ?>> children = new ArrayList<>();
        for (Map.Entry<?, ?> e : ((Map<?, ?>) value).entrySet()) {
            JSONObject property = object(resolve(propertySchema(s, String.valueOf(e.getKey()))));
            JSONObject xml = property == null ? null : object(property.opt("xml"));
            if (xml != null
                    && xml.optBoolean("attribute", false)
                    && !(e.getValue() instanceof Map)
                    && !(e.getValue() instanceof List)) {
                out.append(' ')
                        .append(elementName(String.valueOf(e.getKey()), xml))
                        .append("=\"")
                        .append(escapeXml(e.getValue() == null ? "" : text(e.getValue())))
                        .append('"');
            } else {
                children.add(e);
            }
        }
        out.append('>');
        for (Map.Entry<?, ?> e : children) {
            Object property = propertySchema(s, String.valueOf(e.getKey()));
            JSONObject resolved = object(resolve(property));
            JSONObject xml = resolved == null ? null : object(resolved.opt("xml"));
            writeXml(
                    out,
                    elementName(String.valueOf(e.getKey()), xml),
                    property,
                    e.getValue(),
                    depth + 1);
        }
        out.append("</").append(name).append('>');
    }

    /** The schema of an object's property, in its own properties or those of its allOf. */
    private Object propertySchema(JSONObject schema, String name) {
        if (schema == null) {
            return null;
        }
        JSONObject properties = object(schema.opt("properties"));
        if (properties != null && properties.has(name)) {
            return properties.get(name);
        }
        Object allOf = schema.opt("allOf");
        if (allOf instanceof JSONArray) {
            for (Object part : (JSONArray) allOf) {
                JSONObject p = object(resolve(part));
                JSONObject partProperties = p == null ? null : object(p.opt("properties"));
                if (partProperties != null && partProperties.has(name)) {
                    return partProperties.get(name);
                }
            }
        }
        return null;
    }

    private static String elementName(String property, JSONObject xml) {
        return xml != null && !xml.optString("name").isEmpty()
                ? xmlName(xml.optString("name"))
                : xmlName(property);
    }

    /** A name XML allows: other characters become {@code _}, and it starts with a letter or _. */
    static String xmlName(String name) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean ok =
                    Character.isLetter(c)
                            || c == '_'
                            || (i > 0 && (Character.isDigit(c) || c == '-' || c == '.'));
            sb.append(ok ? c : '_');
        }
        if (sb.length() == 0 || sb.toString().toLowerCase(Locale.ROOT).startsWith("xml")) {
            sb.insert(0, '_');
        }
        return sb.toString();
    }

    private static String escapeXml(String text) {
        StringBuilder sb = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '<':
                    sb.append("&lt;");
                    break;
                case '>':
                    sb.append("&gt;");
                    break;
                case '&':
                    sb.append("&amp;");
                    break;
                case '"':
                    sb.append("&quot;");
                    break;
                default:
                    if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') {
                        continue;
                    }
                    sb.append(c);
            }
        }
        return sb.toString();
    }

    /** The names of an object schema's properties that are files ({@code format: binary}). */
    private Set<String> binaryProperties(JSONObject media) {
        Set<String> out = new HashSet<>();
        JSONObject schema = media == null ? null : object(resolve(media.opt("schema")));
        JSONObject properties = schema == null ? null : object(schema.opt("properties"));
        if (properties != null) {
            for (String name : HttpSources.sortedKeys(properties)) {
                JSONObject property = object(resolve(properties.get(name)));
                if (property != null && "binary".equals(property.optString("format"))) {
                    out.add(name);
                }
            }
        }
        return out;
    }

    /** A value for a schema: its example, default or first enum value, or one of its type. */
    private Object sample(Object schemaObject, int depth) {
        if (depth > MAX_DEPTH || ++values > MAX_VALUES) {
            return OMIT;
        }
        String ref = ref(schemaObject);
        if (ref != null) {
            if (!open.add(ref)) {
                // The schema names itself (a tree's children): the loop ends here.
                return OMIT;
            }
            try {
                return sample(pointer(ref), depth + 1);
            } finally {
                open.remove(ref);
            }
        }
        JSONObject s = object(schemaObject);
        if (s == null) {
            return "test";
        }
        for (String own : new String[] {"example", "default", "const"}) {
            if (s.has(own)) {
                return plain(s.get(own));
            }
        }
        Object options = s.opt("enum");
        if (options instanceof JSONArray && !((JSONArray) options).isEmpty()) {
            return plain(((JSONArray) options).get(0));
        }
        Object allOf = s.opt("allOf");
        if (allOf instanceof JSONArray) {
            Map<String, Object> merged = new LinkedHashMap<>();
            Object other = OMIT;
            for (Object part : (JSONArray) allOf) {
                Object v = sample(part, depth + 1);
                if (v instanceof Map) {
                    for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                        merged.put(String.valueOf(e.getKey()), e.getValue());
                    }
                } else if (v != OMIT) {
                    other = v;
                }
            }
            properties(s, merged, depth);
            return merged.isEmpty() ? other : merged;
        }
        for (String choice : new String[] {"oneOf", "anyOf"}) {
            Object choices = s.opt(choice);
            if (choices instanceof JSONArray && !((JSONArray) choices).isEmpty()) {
                return sample(((JSONArray) choices).get(0), depth + 1);
            }
        }
        String type = type(s);
        if ("object".equals(type) || object(s.opt("properties")) != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            properties(s, out, depth);
            return out;
        }
        switch (type) {
            case "array":
                List<Object> list = new ArrayList<>();
                Object element = sample(s.opt("items"), depth + 1);
                if (element != OMIT) {
                    list.add(element);
                }
                return list;
            case "integer":
            case "number":
                return 1L;
            case "boolean":
                return Boolean.TRUE;
            default:
                return string(s.optString("format"));
        }
    }

    private void properties(JSONObject schema, Map<String, Object> out, int depth) {
        JSONObject properties = object(schema.opt("properties"));
        if (properties == null) {
            return;
        }
        for (String name : HttpSources.sortedKeys(properties)) {
            if (out.size() >= MAX_PROPERTIES) {
                return;
            }
            JSONObject property = object(resolve(properties.get(name)));
            if (property != null && property.optBoolean("readOnly", false)) {
                // The server's to give (an id, a creation date): not sent.
                continue;
            }
            Object v = sample(properties.get(name), depth + 1);
            if (v != OMIT) {
                out.put(name, v);
            }
        }
    }

    /** A string of the format, as the form filler fills fields; a password stays empty. */
    private static String string(String format) {
        switch (format.toLowerCase(Locale.ROOT)) {
            case "date":
                return "2026-01-15";
            case "date-time":
                return "2026-01-15T12:00:00Z";
            case "email":
                return "wz1000@example.com";
            case "uri":
            case "url":
                return "https://example.com/";
            case "uuid":
                return "00000000-0000-4000-8000-000000000000";
            case "byte":
                return "dGVzdA==";
            case "password":
                return "";
            default:
                return "test";
        }
    }

    /** The schema's type; of several ({@code ["string", "null"]}) the first that is not null. */
    private static String type(JSONObject s) {
        Object type = s.opt("type");
        if (type instanceof String) {
            return (String) type;
        }
        if (type instanceof JSONArray) {
            for (Object t : (JSONArray) type) {
                if (t instanceof String && !"null".equals(t)) {
                    return (String) t;
                }
            }
        }
        return "";
    }

    /** A value of the definition as plain maps, lists, strings, numbers and booleans. */
    private Object plain(Object o) {
        return plain(o, 0);
    }

    private Object plain(Object o, int depth) {
        if (++values > MAX_VALUES || depth > Json.MAX_DEPTH) {
            throw new IllegalArgumentException("example too large");
        }
        if (o == null || o instanceof JSONNull) {
            return null;
        }
        if (o instanceof JSONObject) {
            JSONObject object = (JSONObject) o;
            if (object.isNullObject()) {
                return null;
            }
            Map<String, Object> out = new LinkedHashMap<>();
            for (String key : HttpSources.sortedKeys(object)) {
                out.put(key, plain(object.get(key), depth + 1));
            }
            return out;
        }
        if (o instanceof JSONArray) {
            List<Object> out = new ArrayList<>();
            for (Object element : (JSONArray) o) {
                out.add(plain(element, depth + 1));
            }
            return out;
        }
        if (o instanceof String || o instanceof Boolean || o instanceof Number) {
            return o;
        }
        return String.valueOf(o);
    }

    /** A value as one parameter's text: a list gives its first value, an object its JSON. */
    private static String text(Object value) {
        Object v = value;
        while (v instanceof List) {
            v = ((List<?>) v).isEmpty() ? "" : ((List<?>) v).get(0);
        }
        if (v == null) {
            return "";
        }
        if (v instanceof Map) {
            return Json.write(v);
        }
        if (v instanceof Double
                && ((Double) v) == Math.rint((Double) v)
                && Math.abs((Double) v) < 1e15) {
            return Long.toString(((Double) v).longValue());
        }
        return String.valueOf(v);
    }

    /** The fields a form body sends for a value: an object's members, one level. */
    private static Map<String, Object> fields(Object value) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (value instanceof Map) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) value).entrySet()) {
                out.put(String.valueOf(e.getKey()), e.getValue());
            }
        }
        return out;
    }

    private static String urlencoded(Map<String, Object> fields) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Object> e : fields.entrySet()) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8))
                    .append('=')
                    .append(URLEncoder.encode(text(e.getValue()), StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    private static Body multipart(Map<String, Object> fields, Set<String> files) {
        String boundary = MULTIPART_BOUNDARY;
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Object> e : fields.entrySet()) {
            String value = text(e.getValue());
            if (value.contains(boundary)) {
                value = value.replace(boundary, "");
            }
            sb.append("--").append(boundary).append("\r\n");
            sb.append("Content-Disposition: form-data; name=\"")
                    .append(partName(e.getKey()))
                    .append('"');
            if (files.contains(e.getKey())) {
                sb.append("; filename=\"test.txt\"\r\nContent-Type: text/plain");
            }
            sb.append("\r\n\r\n").append(value).append("\r\n");
        }
        sb.append("--").append(boundary).append("--\r\n");
        return new Body("multipart/form-data; boundary=" + boundary, sb.toString());
    }

    /** A part's name as browsers write it: no quote or line break can end the header. */
    static String partName(String name) {
        return name.replace("\r", "%0D").replace("\n", "%0A").replace("\"", "%22");
    }

    /** A query or path value, percent-encoded. */
    static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
