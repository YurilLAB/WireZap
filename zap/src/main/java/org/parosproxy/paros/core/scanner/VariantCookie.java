/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2013 The ZAP Development Team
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
package org.parosproxy.paros.core.scanner;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;

/**
 * A {@code Variant} for Cookie headers, allowing to attack the names and values of the cookies.
 *
 * @author andy
 * @see Variant
 */
public class VariantCookie implements Variant {

    private List<NameValuePair> params = Collections.emptyList();

    private boolean encodeCookieValues;

    private static final String SHORT_NAME = "cookie";

    public VariantCookie() {}

    public VariantCookie(boolean encodeCookieValues) {
        this.encodeCookieValues = encodeCookieValues;
    }

    @Override
    public String getShortName() {
        return SHORT_NAME;
    }

    /**
     * @throws IllegalArgumentException if {@code message} is {@code null}.
     */
    @Override
    public void setMessage(HttpMessage message) {
        if (message == null) {
            throw new IllegalArgumentException("Parameter message must not be null.");
        }

        List<String> cookieLines = message.getRequestHeader().getHeaderValues(HttpHeader.COOKIE);
        if (cookieLines.isEmpty()) {
            params = Collections.emptyList();
            return;
        }

        ArrayList<NameValuePair> extractedParameters = new ArrayList<>();
        for (String cookieLine : cookieLines) {
            if (cookieLine.trim().isEmpty()) {
                continue;
            }

            String[] cookieArray = cookieLine.split("; ?");
            for (String cookie : cookieArray) {
                String[] nameValuePair = cookie.split("=", 2);
                boolean hasNameValuePair = nameValuePair.length == 2;
                String name = hasNameValuePair ? nameValuePair[0] : null;
                String value =
                        getUnescapedValue(!hasNameValuePair ? nameValuePair[0] : nameValuePair[1]);
                extractedParameters.add(
                        new NameValuePair(
                                NameValuePair.TYPE_COOKIE,
                                name,
                                value,
                                extractedParameters.size()));
            }
        }

        if (extractedParameters.isEmpty()) {
            params = Collections.emptyList();
        } else {
            extractedParameters.trimToSize();
            params = Collections.unmodifiableList(extractedParameters);
        }
    }

    /**
     * Encodes the given {@code value}.
     *
     * @param value the value that needs to be encoded, must not be {@code null}.
     * @return the encoded value
     */
    private String getEscapedValue(String value) {
        if (encodeCookieValues) {
            return AbstractPlugin.getURLEncode(value);
        }
        // WireZap: a value a Cookie header cannot carry is percent-encoded rather than cut short.
        return isCarriedRaw(value) ? value : percentEncode(value);
    }

    /**
     * WireZap: tells whether a Cookie header carries the given value as it is. A semicolon ends the
     * cookie, so a raw {@code ";cat /etc/passwd"} reaches the application as an empty value, and a
     * control character (CR, LF, NUL...) may not appear in a header field (RFC 9110, section 5.5).
     * Every other character is sent as it is, as before: lenient servers take spaces and quotes in
     * a value without decoding it.
     *
     * @param value the value.
     * @return {@code true} if the value can be sent raw.
     */
    static boolean isCarriedRaw(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ';' || c < 0x20 || c == 0x7f) {
                return false;
            }
        }
        return true;
    }

    /**
     * WireZap: percent-encodes every byte of the value's UTF-8 form except the unreserved
     * characters of RFC 3986, so that an application that decodes its cookies (with a form decoder
     * or {@code decodeURIComponent}) gets the value back exactly; a space becomes {@code %20}, not
     * {@code +}.
     *
     * @param value the value.
     * @return the encoded value.
     */
    static String percentEncode(String value) {
        StringBuilder encoded = new StringBuilder(value.length() * 3);
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            if ((c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '-'
                    || c == '.'
                    || c == '_'
                    || c == '~') {
                encoded.append((char) c);
            } else {
                encoded.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)));
                encoded.append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return encoded.toString();
    }

    /**
     * Decodes the given {@code value}.
     *
     * @param value the value that needs to be decoded, must not be {@code null}.
     * @return the decoded value
     */
    private String getUnescapedValue(String value) {
        return encodeCookieValues ? AbstractPlugin.getURLDecode(value) : value;
    }

    /**
     * Gets the list of parameters (that is, cookies) extracted from the request header of the
     * message.
     *
     * @return an unmodifiable {@code List} containing the extracted parameters, never {@code null}.
     */
    @Override
    public List<NameValuePair> getParamList() {
        return params;
    }

    @Override
    public String setParameter(
            HttpMessage msg, NameValuePair originalPair, String name, String value) {
        return setParameter(msg, originalPair, name, value, false);
    }

    @Override
    public String setEscapedParameter(
            HttpMessage msg, NameValuePair originalPair, String name, String value) {
        return setParameter(msg, originalPair, name, value, true);
    }

    private String setParameter(
            HttpMessage msg,
            NameValuePair originalPair,
            String name,
            String value,
            boolean escaped) {
        String escapedValue = value == null ? null : escaped ? value : getEscapedValue(value);
        StringBuilder cookieString = new StringBuilder();
        for (int idx = 0; idx < params.size(); idx++) {
            String cookieName = null;
            String cookieValue = null;
            if (idx == originalPair.getPosition()) {
                if (!(name == null && escapedValue == null)) {
                    cookieName = name;
                    if (escapedValue != null) {
                        cookieValue = escapedValue;
                    }
                }
            } else {
                NameValuePair param = params.get(idx);
                cookieName = param.getName();
                cookieValue = param.getValue();
                if (cookieValue != null) {
                    cookieValue = getEscapedValue(cookieValue);
                }
            }

            if (cookieString.length() != 0
                    && !((cookieName == null || cookieName.isEmpty()) && cookieValue == null)) {
                cookieString.append("; ");
            }

            if (cookieName != null && !cookieName.isEmpty()) {
                cookieString.append(cookieName);
                cookieString.append('=');
            }

            if (cookieValue != null) {
                cookieString.append(cookieValue);
            }
        }

        msg.getRequestHeader().setHeader(HttpHeader.COOKIE, null);
        if (cookieString.length() != 0) {
            msg.getRequestHeader().setHeader(HttpHeader.COOKIE, cookieString.toString());
        }

        if (escapedValue == null) {
            if (name == null || name.isEmpty()) {
                return null;
            }
            return name + "=";
        }

        if (name == null) {
            return escapedValue;
        }

        return name + "=" + escapedValue;
    }
}
