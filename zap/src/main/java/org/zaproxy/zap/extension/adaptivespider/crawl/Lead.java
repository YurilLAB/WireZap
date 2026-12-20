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

/** A request the crawl may make: a GET of a URL, or a submission of a form found on a page. */
final class Lead {

    /** The sources that find leads (rule 14). */
    static final String SOURCE_START = "start";

    static final String SOURCE_LINK = "http-link";
    static final String SOURCE_FORM = "http-form";
    static final String SOURCE_ROBOTS = "robots";
    static final String SOURCE_SITEMAP = "sitemap";
    static final String SOURCE_FEED = "feed";
    static final String SOURCE_JSON = "json";
    static final String SOURCE_JS = "js";
    static final String SOURCE_OPENAPI = "openapi";
    static final String SOURCE_REDIRECT = "redirect";
    static final String SOURCE_ACCESS_MATRIX = "access-matrix";
    static final String SOURCE_WELL_KNOWN = "well-known";
    static final String SOURCE_BROWSER = "browser";

    /** A URL another spider (or the user's browsing) put in the session. */
    static final String SOURCE_SESSION = "session";

    final String method;
    final CanonicalUrl url;
    final String source;
    final long parentId;
    final int depth;
    final RiskClass risk;
    final String riskReason;
    final String text;

    // Form submissions only.
    final CanonicalUrl holdingPage;
    final String formSignature;
    final String submitName;
    final String bodySignature;

    // Operations of an API definition only (POST, PUT, PATCH): the body it describes, sent as is.
    final String contentType;
    final String body;

    /** The number of query parameters (facet combinations are tried with fewer first). */
    final int queryParams;

    /**
     * A form found in the answer to a POST (preview, then confirm): that answer is the fresh page,
     * a POST target is never fetched again as GET.
     */
    HtmlPage heldPage;

    /** On a retry after a rejection: the fields the answer marked invalid. */
    java.util.Set<String> implicated;

    int attempt;
    int sessionRetries;

    /** Session losses that were this lead's doing (see Crawler#onSessionLost). */
    int sessionStrikes;

    int throttleRetries;
    int timeoutRetries;
    int redirectHops;
    boolean urgent;
    boolean novel;

    /** An earlier identity left this request at a template cap: taken first among equals. */
    boolean leftBefore;

    long tieBreak;
    long sequence;

    Lead(
            String method,
            CanonicalUrl url,
            String source,
            long parentId,
            int depth,
            RiskClass risk,
            String riskReason,
            String text,
            CanonicalUrl holdingPage,
            String formSignature,
            String submitName,
            String bodySignature) {
        this(
                method,
                url,
                source,
                parentId,
                depth,
                risk,
                riskReason,
                text,
                holdingPage,
                formSignature,
                submitName,
                bodySignature,
                null,
                null);
    }

    private Lead(
            String method,
            CanonicalUrl url,
            String source,
            long parentId,
            int depth,
            RiskClass risk,
            String riskReason,
            String text,
            CanonicalUrl holdingPage,
            String formSignature,
            String submitName,
            String bodySignature,
            String contentType,
            String body) {
        this.method = method;
        this.url = url;
        this.source = source;
        this.parentId = parentId;
        this.depth = depth;
        this.risk = risk;
        this.riskReason = riskReason;
        this.text = text;
        this.holdingPage = holdingPage;
        this.formSignature = formSignature;
        this.submitName = submitName == null ? "" : submitName;
        this.bodySignature = bodySignature == null ? "" : bodySignature;
        this.contentType = contentType == null ? "" : contentType;
        this.body = body;
        this.queryParams =
                url.getQuery() == null ? 0 : Canonicalizer.parseQuery(url.getQuery()).size();
    }

    static Lead get(
            CanonicalUrl url, String source, long parentId, int depth, String reason, String text) {
        return new Lead(
                "GET",
                url,
                source,
                parentId,
                depth,
                RiskClass.READ,
                reason,
                text,
                null,
                null,
                null,
                null);
    }

    /**
     * An operation an API definition describes, sent with the body the definition gives it (see
     * {@link OpenApiSample}).
     *
     * @param contentType the body's media type, empty for none.
     * @param body the body, empty for none.
     */
    static Lead operation(
            String method,
            CanonicalUrl url,
            String source,
            long parentId,
            int depth,
            RiskClass risk,
            String reason,
            String text,
            String contentType,
            String body) {
        return new Lead(
                method,
                url,
                source,
                parentId,
                depth,
                risk,
                reason,
                text,
                null,
                null,
                null,
                null,
                contentType,
                body == null ? "" : body);
    }

    /** Whether the lead is sent with a body of its own (an API operation), not as a GET. */
    boolean hasBody() {
        return body != null;
    }

    boolean isForm() {
        return holdingPage != null;
    }

    boolean isMutating() {
        return risk.isMutating();
    }

    /** What makes two leads the same request for one identity. */
    String dedupKey() {
        if (isForm()) {
            return method + " " + url.getDedupKey() + " " + formSignature + " " + submitName;
        }
        return method + " " + url.getDedupKey();
    }

    /**
     * A confirmation fetch of a page already crawled: only its links are compared (volatile
     * parameters), nothing is recorded.
     */
    boolean confirm;

    /** Sent again because its first answer came in a session that had ended (D1). */
    boolean redo;

    /** A held script route tried at the end of the identity's crawl: not held again. */
    boolean heldProbe;

    /**
     * An instance sampling left out, sent when the identity's crawl ended with budget left: the
     * template caps do not apply to it again.
     */
    boolean completion;

    Lead copyForRetry() {
        Lead l =
                new Lead(
                        method,
                        url,
                        source,
                        parentId,
                        depth,
                        risk,
                        riskReason,
                        text,
                        holdingPage,
                        formSignature,
                        submitName,
                        bodySignature,
                        hasBody() ? contentType : null,
                        body);
        l.attempt = attempt;
        l.sessionRetries = sessionRetries;
        l.sessionStrikes = sessionStrikes;
        l.throttleRetries = throttleRetries;
        l.timeoutRetries = timeoutRetries;
        l.heldProbe = heldProbe;
        l.completion = completion;
        l.redirectHops = redirectHops;
        l.tieBreak = tieBreak;
        // Its place in the frontier is the original's: a retry is not taken after leads of
        // templates already fetched.
        l.novel = novel;
        l.leftBefore = leftBefore;
        l.heldPage = heldPage;
        l.implicated = implicated;
        l.confirm = confirm;
        l.redo = redo;
        return l;
    }

    @Override
    public String toString() {
        return method + " " + url + (isForm() ? " (form on " + holdingPage + ")" : "");
    }
}
