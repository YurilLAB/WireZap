/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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

/**
 * Finds leads in a fetched page. The coordinator runs every source that accepts a page and does all
 * canonicalisation, scope checks, risk classification and dedup itself, so a source (such as the
 * browser source of version 2) only reports what it saw.
 */
public interface DiscoverySource {

    /** A fetched, verified page. */
    interface Page {
        CanonicalUrl getUrl();

        int getStatus();

        /** The media type, lower case, without parameters. */
        String getMediaType();

        String getBody();

        /** The parsed page if HTML, else {@code null}. */
        HtmlPage getHtml();

        String getIdentityName();
    }

    /** Where sources report what they found. */
    interface Sink {
        /**
         * A URL to GET.
         *
         * @param base the URL relative references resolve against.
         * @param reference the reference as found.
         * @param source the source name (rule 14).
         * @param text link text, if any.
         * @param labels id, name, title and similar, if any.
         */
        void link(CanonicalUrl base, String reference, String source, String text, String labels);

        /** A form found in the page. */
        void form(CanonicalUrl base, FormModel form, String source);

        /** Something found that is listed but not requested, with the reason. */
        void note(CanonicalUrl base, String reference, String method, String source, String reason);

        /**
         * A coverage gap the source met (a cap, a part not read), recorded with the page.
         *
         * @param kind the gap kind (cap, truncated ...).
         * @param target what was not read (usually the page URL).
         * @param reason what was left out and why.
         */
        default void gap(String kind, String target, String reason) {}
    }

    String getName();

    boolean accepts(Page page);

    void discover(Page page, Sink sink);
}
