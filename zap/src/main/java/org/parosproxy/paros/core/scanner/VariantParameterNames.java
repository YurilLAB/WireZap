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
 * WireZap: the names of the query and {@code application/x-www-form-urlencoded} body parameters as
 * input vectors (zaproxy#343, "Attack parameter names").
 *
 * <p>An application may read a parameter's name as data: it lists the parameters it was sent, or
 * looks for the one with a given value, and uses that name in a query, a command, a file name or
 * its answer. A scan rule attacks the name as it would a value: each parameter is offered with its
 * name as the value, and the rule's payload replaces the name while the value is kept. A parameter
 * keeps its type ({@link NameValuePair#TYPE_QUERY_STRING} or {@link NameValuePair#TYPE_POST_DATA}),
 * so the scan's parameter exclusions and anti-CSRF tokens leave its name alone too. Parameters
 * without a name are not offered.
 */
public class VariantParameterNames implements Variant {

    /**
     * The option that says which names scans attack: {@code probe} (the default) attacks the names
     * that {@link ParameterNameProbes} shows the application reads as data, {@code all} attacks
     * every name and {@code off} none; {@code true} and {@code false} mean {@code all} and {@code
     * off}. For example {@code -config wirezap.ascan.paramNames=off}.
     */
    public static final String MODE_KEY = "wirezap.ascan.paramNames";

    /** Which parameter names a scan attacks. */
    public enum Mode {
        /** None. */
        OFF,
        /** Those that a probe shows the application reads as data. */
        PROBE,
        /** All. */
        ALL
    }

    static final Mode DEFAULT_MODE = Mode.PROBE;

    private static final String SHORT_NAME = "paramnames";

    private final List<VariantAbstractQuery> sources;
    private final boolean probed;
    private List<NameValuePair> params = Collections.emptyList();
    private List<Target> targets = Collections.emptyList();

    private record Target(VariantAbstractQuery variant, NameValuePair pair) {}

    /** Constructs a {@code VariantParameterNames} for the names of query and body parameters. */
    public VariantParameterNames() {
        this(true, true, false);
    }

    /**
     * Constructs a {@code VariantParameterNames}.
     *
     * @param queryNames {@code true} to attack the names of query parameters.
     * @param formNames {@code true} to attack the names of {@code
     *     application/x-www-form-urlencoded} body parameters.
     * @param probed {@code true} if a rule attacks only the names that a probe shows the
     *     application reads (see {@link ParameterNameProbes}).
     */
    public VariantParameterNames(boolean queryNames, boolean formNames, boolean probed) {
        List<VariantAbstractQuery> list = new ArrayList<>(2);
        if (queryNames) {
            list.add(new VariantURLQuery());
        }
        if (formNames) {
            list.add(new VariantFormQuery());
        }
        sources = List.copyOf(list);
        this.probed = probed;
    }

    /**
     * Tells whether the names are probed before they are attacked.
     *
     * @return {@code true} if a rule attacks only the names a probe shows the application reads.
     */
    public boolean isProbed() {
        return probed;
    }

    /**
     * Gets which parameter names scans attack.
     *
     * @param config the configuration, might be {@code null}.
     * @return the {@link #MODE_KEY} option, or the default if not set or not understood.
     */
    public static Mode getMode(Configuration config) {
        if (config == null) {
            return DEFAULT_MODE;
        }
        String value;
        try {
            value = config.getString(MODE_KEY, null);
        } catch (RuntimeException e) {
            return DEFAULT_MODE;
        }
        if (value == null) {
            return DEFAULT_MODE;
        }
        switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "off":
            case "false":
                return Mode.OFF;
            case "all":
            case "true":
                return Mode.ALL;
            case "probe":
                return Mode.PROBE;
            default:
                return DEFAULT_MODE;
        }
    }

    @Override
    public String getShortName() {
        return SHORT_NAME;
    }

    @Override
    public void setMessage(HttpMessage msg) {
        List<NameValuePair> names = new ArrayList<>();
        List<Target> owners = new ArrayList<>();
        for (VariantAbstractQuery variant : sources) {
            variant.setMessage(msg);
            for (NameValuePair pair : variant.getParamList()) {
                if (pair.getName().isEmpty()) {
                    continue;
                }
                names.add(
                        new NameValuePair(
                                pair.getType(), pair.getName(), pair.getName(), names.size()));
                owners.add(new Target(variant, pair));
            }
        }
        params = Collections.unmodifiableList(names);
        targets = owners;
    }

    @Override
    public List<NameValuePair> getParamList() {
        return params;
    }

    /**
     * Puts {@code value} in place of the parameter's name; {@code name} is not used, a rule passes
     * the parameter's own name.
     */
    @Override
    public String setParameter(
            HttpMessage msg, NameValuePair originalPair, String name, String value) {
        return setName(msg, originalPair, value, false);
    }

    @Override
    public String setEscapedParameter(
            HttpMessage msg, NameValuePair originalPair, String name, String value) {
        return setName(msg, originalPair, value, true);
    }

    private String setName(
            HttpMessage msg, NameValuePair originalPair, String value, boolean escaped) {
        Target target = targets.get(originalPair.getPosition());
        return target.variant()
                .setParameterName(msg, target.pair(), value == null ? "" : value, escaped);
    }
}
