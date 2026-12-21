/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2018 The ZAP Development Team
 * Changes made for WireZap are copyright The WireZap Development Team.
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
package org.zaproxy.zap.utils;

import java.io.IOException;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import net.sf.json.JSONArray;
import net.sf.json.JSONException;
import net.sf.json.JSONObject;
import net.sf.json.regexp.RegexpMatcher;
import net.sf.json.regexp.RegexpUtils;
import net.sf.json.util.JSONUtils;
import org.codehaus.jackson.JsonFactory;
import org.codehaus.jackson.JsonGenerator;
import org.codehaus.jackson.JsonParser;
import org.codehaus.jackson.JsonToken;
import org.zaproxy.zap.model.SessionStructure;

/**
 * Utilities to workaround "quirks" of {@link JSONObject} and related classes.
 *
 * @since 2.8.0
 */
public final class JsonUtil {

    private static final JsonFactory STRUCTURE_JSON_FACTORY =
            new JsonFactory()
                    .enable(JsonParser.Feature.ALLOW_UNQUOTED_FIELD_NAMES)
                    .enable(JsonParser.Feature.ALLOW_SINGLE_QUOTES)
                    .enable(JsonParser.Feature.ALLOW_COMMENTS);

    private JsonUtil() {}

    private static final String FUNCTION_PATTERN = "^function[ ]?\\(.*\\)[ ]?\\{.*\\}$";
    private static final RegexpMatcher FUNCTION_MACTHER = RegexpUtils.getMatcher(FUNCTION_PATTERN);

    /**
     * net.sf.json.util.JSONUtils tries to be clever and detects things which look like JS
     * functions. This breaks our API :( Regex taken from
     * http://json-lib.sourceforge.net/apidocs/jdk15/net/sf/json/util/JSONUtils.html
     *
     * @param value
     * @return
     */
    private static boolean isFunction(String value) {
        return FUNCTION_MACTHER.matches(value);
    }

    /**
     * Gets the given value in a form that can be safely put in a {@code JSONObject}.
     *
     * <p>{@code JSONObject} automatically parses strings that look like JSON arrays/objects, so
     * they need to be processed (quoted) to prevent that behaviour.
     *
     * @param value the value to process.
     * @return the value that can be safely put in a {@code JSONObject}.
     */
    public static String getJsonFriendlyString(String value) {
        if (!"null".equals(value) && (JSONUtils.mayBeJSON(value) || isFunction(value))) {
            return "'" + value + "'";
        }
        return value;
    }

    public static List<String> toStringList(JSONArray array) {
        List<String> list = new ArrayList<>();
        Iterator<?> iter = JSONArray.toCollection(array).iterator();
        while (iter.hasNext()) {
            list.add(iter.next().toString());
        }
        return list;
    }

    public static String getJsonKeyString(Object obj) throws JSONException {
        StringBuilder sb = new StringBuilder();
        if (obj instanceof String json) {
            obj = readBoundedStructure(json);
        }
        appendJsonKeyString(obj, sb, 1);
        if (sb.length() > SessionStructure.MAX_NODE_NAME_SIZE) {
            return sb.substring(0, SessionStructure.MAX_NODE_NAME_SIZE - 3) + "...";
        }

        return sb.toString();
    }

    /**
     * Check depth with a streaming parser before handing structure to json-lib. Replace scalar
     * values as we read so json-lib cannot reinterpret a quoted value as another JSON document.
     */
    private static String readBoundedStructure(String json) {
        StringWriter structure = new StringWriter();
        try (JsonParser parser = STRUCTURE_JSON_FACTORY.createJsonParser(json);
                JsonGenerator writer = STRUCTURE_JSON_FACTORY.createJsonGenerator(structure)) {
            int depth = 0;
            boolean seenRoot = false;
            JsonToken token;
            while ((token = parser.nextToken()) != null) {
                if (depth == 0) {
                    if (seenRoot
                            || (token != JsonToken.START_OBJECT
                                    && token != JsonToken.START_ARRAY
                                    && token != JsonToken.VALUE_NULL)) {
                        throw new JSONException("Expected a single JSON structure.");
                    }
                    seenRoot = true;
                }
                switch (token) {
                    case START_ARRAY, START_OBJECT -> {
                        if (++depth > SessionStructure.MAX_BODY_STRUCTURE_DEPTH) {
                            throw new StructureDepthException();
                        }
                        writer.copyCurrentEvent(parser);
                    }
                    case END_ARRAY, END_OBJECT -> {
                        depth--;
                        writer.copyCurrentEvent(parser);
                    }
                    case FIELD_NAME -> writer.writeFieldName(parser.getCurrentName());
                    case VALUE_STRING -> writer.writeString("");
                    case VALUE_NULL -> writer.writeNull();
                    default -> writer.writeNumber(0);
                }
            }
            if (!seenRoot) {
                throw new JSONException("Expected a JSON structure.");
            }
        } catch (IOException e) {
            throw new JSONException(e);
        }
        return structure.toString();
    }

    /** A JSON container exceeded the configured request structure depth. */
    public static final class StructureDepthException extends JSONException {
        private static final long serialVersionUID = 1L;

        private StructureDepthException() {
            super("JSON structure exceeds nesting limit.");
        }
    }

    private static void appendJsonKeyString(Object obj, StringBuilder sb, int depth) {
        if (depth > SessionStructure.MAX_BODY_STRUCTURE_DEPTH
                && (obj instanceof JSONObject || obj instanceof JSONArray)) {
            throw new StructureDepthException();
        }
        if (!(obj instanceof JSONObject) && !(obj instanceof JSONArray)) {
            try {
                obj = JSONObject.fromObject(obj);
            } catch (JSONException e) {
                obj = JSONArray.fromObject(obj);
            }
        }
        if (obj instanceof JSONObject object) {
            appendJsonObjectKeyString(object, sb, depth);
        } else {
            appendJsonArrayKeyString((JSONArray) obj, sb, depth);
        }
    }

    private static void appendJsonObjectKeyString(
            JSONObject jsonObject, StringBuilder sb, int depth) {
        sb.append('{');
        String prefix = "";
        for (Object key : jsonObject.keySet()) {
            if (sb.length() > SessionStructure.MAX_NODE_NAME_SIZE) {
                break;
            }
            sb.append(prefix);
            prefix = ",";
            Object obj = jsonObject.get(key);
            sb.append(key);
            if (obj instanceof JSONObject || obj instanceof JSONArray) {
                sb.append(':');
                appendJsonKeyString(obj, sb, depth + 1);
            }
        }
        sb.append('}');
    }

    private static void appendJsonArrayKeyString(JSONArray jsonArray, StringBuilder sb, int depth) {
        sb.append('[');
        String postfix = "..";
        String lastChild = null;
        for (Object child : jsonArray) {
            if (sb.length() > SessionStructure.MAX_NODE_NAME_SIZE) {
                break;
            }
            if (child instanceof String) {
                continue;
            }
            StringBuilder sb2 = new StringBuilder();
            appendJsonKeyString(child, sb2, depth + 1);

            if (lastChild == null) {
                lastChild = sb2.toString();
                sb.append(lastChild);
            } else if (lastChild.equals(sb2.toString())) {
                sb.append(postfix);
                postfix = "";
            } else {
                lastChild = sb2.toString();
                sb.append(',');
                sb.append(lastChild);
                postfix = "..";
            }
        }
        sb.append(']');
    }
}
