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
package org.parosproxy.paros.core.scanner;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import org.apache.commons.configuration.Configuration;
import org.parosproxy.paros.network.HttpMessage;

/**
 * WireZap: the values whose last character the application does not use, attacked with one more
 * character at their end.
 *
 * <p>An application may drop the last character of a value, or replace it, before it uses the
 * value: {@code value.substring(0, value.length() - 1)}. A scan rule's payload then arrives without
 * its end ({@code <script>alert(1)</script} for {@code <script>alert(1)</script>}), the rule does
 * not find its payload in the answer, and an injection that any longer value would show goes
 * unreported. This injection point offers the same parameters as the query, form, header and cookie
 * injection points, and adds {@value #PAD} to every value a rule sets, so that the character the
 * application drops is that one and the payload arrives whole. The names of query and form
 * parameters ({@link VariantParameterNames}) are offered the same way where scans attack names.
 *
 * <p>A rule is offered a parameter here only when {@link CutTailProbes} shows that the application
 * cuts its value's tail, so a scan of an application that does not (nearly all) sends no request
 * for it.
 */
public class VariantCutTails implements Variant {

    /**
     * The option that says whether scans attack the values whose last character the application
     * drops: {@code probe} (the default) attacks those a probe shows, {@code off} none; {@code
     * true} and {@code false} mean {@code probe} and {@code off}. For example {@code -config
     * wirezap.ascan.cutTails=off}.
     */
    public static final String MODE_KEY = "wirezap.ascan.cutTails";

    /** The character added to the end of each value. */
    static final String PAD = "z";

    private static final String SHORT_NAME = "cuttails";

    private final List<Variant> sources;
    private List<NameValuePair> params = Collections.emptyList();
    private List<Target> targets = Collections.emptyList();

    private record Target(Variant variant, NameValuePair pair) {}

    /**
     * Constructs a {@code VariantCutTails}.
     *
     * @param sources the injection points whose parameters are offered again, each an instance of
     *     its own (not one a scan also uses directly).
     */
    public VariantCutTails(List<Variant> sources) {
        this.sources = List.copyOf(sources);
    }

    /**
     * Tells whether scans attack the values whose last character the application drops.
     *
     * @param config the configuration, might be {@code null}.
     * @return the {@link #MODE_KEY} option, {@code true} if not set or not understood.
     */
    public static boolean isEnabled(Configuration config) {
        if (config == null) {
            return true;
        }
        String value;
        try {
            value = config.getString(MODE_KEY, null);
        } catch (RuntimeException e) {
            return true;
        }
        if (value == null) {
            return true;
        }
        switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "off":
            case "false":
                return false;
            default:
                return true;
        }
    }

    @Override
    public String getShortName() {
        return SHORT_NAME;
    }

    /**
     * Gets the short name of the injection point the parameter comes from (the query, a header),
     * which is where an alert's attack was sent.
     *
     * @param pair a parameter of {@link #getParamList()}.
     * @return the short name, this injection point's own for a parameter it does not know.
     */
    String getShortName(NameValuePair pair) {
        int position = pair == null ? -1 : pair.getPosition();
        if (position < 0 || position >= targets.size()) {
            return SHORT_NAME;
        }
        return targets.get(position).variant().getShortName();
    }

    /**
     * Tells whether the parameter is the name of a query or form parameter (offered by {@link
     * VariantParameterNames}), where the attack replaces the name and not the value.
     *
     * @param pair a parameter of {@link #getParamList()}.
     * @return {@code true} if an attack on it is in a parameter's name.
     */
    boolean isName(NameValuePair pair) {
        int position = pair == null ? -1 : pair.getPosition();
        return position >= 0
                && position < targets.size()
                && targets.get(position).variant() instanceof VariantParameterNames;
    }

    @Override
    public void setMessage(HttpMessage msg) {
        List<NameValuePair> values = new ArrayList<>();
        List<Target> owners = new ArrayList<>();
        for (Variant variant : sources) {
            variant.setMessage(msg);
            for (NameValuePair pair : variant.getParamList()) {
                if (pair.getValue() == null) {
                    continue;
                }
                values.add(
                        new NameValuePair(
                                pair.getType(), pair.getName(), pair.getValue(), values.size()));
                owners.add(new Target(variant, pair));
            }
        }
        params = Collections.unmodifiableList(values);
        targets = owners;
    }

    @Override
    public List<NameValuePair> getParamList() {
        return params;
    }

    /** Sets the value with {@value #PAD} added at its end. */
    @Override
    public String setParameter(
            HttpMessage msg, NameValuePair originalPair, String name, String value) {
        Target target = targets.get(originalPair.getPosition());
        return target.variant().setParameter(msg, target.pair(), name, padded(value));
    }

    /** Sets the value, already escaped, with {@value #PAD} added at its end. */
    @Override
    public String setEscapedParameter(
            HttpMessage msg, NameValuePair originalPair, String name, String value) {
        Target target = targets.get(originalPair.getPosition());
        return target.variant().setEscapedParameter(msg, target.pair(), name, padded(value));
    }

    /**
     * Sets the value as it is, with nothing added: what {@link CutTailProbes} sends to see what the
     * application does with a value's end.
     */
    String setWholeValue(HttpMessage msg, NameValuePair originalPair, String value) {
        Target target = targets.get(originalPair.getPosition());
        return target.variant().setParameter(msg, target.pair(), target.pair().getName(), value);
    }

    private static String padded(String value) {
        // A rule removes a parameter by setting no value: nothing is added to nothing.
        return value == null ? null : value + PAD;
    }
}
