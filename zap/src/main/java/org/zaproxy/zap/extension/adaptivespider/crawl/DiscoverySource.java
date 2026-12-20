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

import java.util.List;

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

        /** The request method that fetched the page. */
        default String getMethod() {
            return "GET";
        }

        /** The page's template (pages of one template are sampled). */
        default String getTemplateKey() {
            return getUrl().getDedupKey();
        }

        /** The response headers as fetched, name and value. */
        default List<String[]> getResponseHeaders() {
            return List.of();
        }

        /** The response body as fetched, decoded (no content coding). */
        default byte[] getResponseBytes() {
            return getBody().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    /**
     * A request a page asked for while it ran in the browser.
     *
     * @param method the method.
     * @param url the absolute URL.
     * @param headers the request headers the page set, name and value.
     * @param body the body, empty if none.
     * @param kind what asked: {@code script}, {@code xhr}, {@code fetch}, {@code frame}, {@code
     *     navigation} or {@code other}.
     * @param text the text and labels of the control the crawl clicked last, if any.
     * @param confirmed whether the page asked "are you sure?" (confirm()) before the request.
     * @param form the form of the control the crawl used last, as HTML, or {@code null}: the
     *     request is judged as that form too.
     */
    record Request(
            String method,
            String url,
            List<String[]> headers,
            byte[] body,
            String kind,
            String text,
            boolean confirmed,
            String form) {

        /** The Content-Type header, or empty. */
        public String contentType() {
            for (String[] h : headers) {
                if ("content-type".equalsIgnoreCase(h[0])) {
                    return h[1];
                }
            }
            return "";
        }
    }

    /**
     * The answer to a {@link Request}: what the crawl fetched, to hand back to the page.
     *
     * @param status the status code.
     * @param headers the response headers, name and value.
     * @param body the decoded body.
     */
    record Answer(int status, List<String[]> headers, byte[] body) {}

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
         * A request an API definition gives in full and the crawl does not send (anything but a
         * GET): listed like {@link #note}, and kept with its body as attack surface someone can
         * authorise.
         *
         * @param text what names the operation (its id and summary), for the risk classes.
         * @param contentType the body's media type, empty without a body.
         * @param body the body the definition describes, empty if it has none.
         */
        default void operation(
                CanonicalUrl base,
                String reference,
                String method,
                String source,
                String reason,
                String text,
                String contentType,
                String body) {
            note(base, reference, method, source, reason);
        }

        /**
         * A coverage gap the source met (a cap, a part not read), recorded with the page.
         *
         * @param kind the gap kind (cap, truncated ...).
         * @param target what was not read (usually the page URL).
         * @param reason what was left out and why.
         */
        default void gap(String kind, String target, String reason) {}

        /**
         * A request a page made while it ran in the browser. The coordinator decides: it answers a
         * read it may send (fetched through the crawl, which also keeps it as a lead) and records
         * anything else as attack surface, never sent.
         *
         * @param base the page the request was made on.
         * @return the answer, or {@code null} if the request is not sent.
         */
        default Answer request(CanonicalUrl base, Request request) {
            return null;
        }

        /**
         * Where to report what the page's rendered document holds: like this sink, but a form in it
         * is submitted from this copy (the page as fetched may not have it).
         */
        default Sink forRenderedPage(HtmlPage rendered) {
            return this;
        }

        /** Whether the crawl is stopping (stopped, out of time): a long source ends early. */
        default boolean halted() {
            return false;
        }
    }

    /** Thrown through a source when the crawl stops (stopped, out of time): not a failure. */
    class Halted extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public Halted(String reason) {
            super(reason, null, false, false);
        }
    }

    String getName();

    boolean accepts(Page page);

    void discover(Page page, Sink sink);
}
