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
import java.util.List;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Decides whether a canonical URL may be requested. Checked at every hop. */
public interface ScopePolicy {

    /**
     * @return {@code null} if the URL is in scope, otherwise the reason it is not.
     */
    String outOfScopeReason(CanonicalUrl url);

    /**
     * The start URL's origin (exact scheme, host and port: no suffix match) and its path prefix
     * (the start path up to its last slash).
     */
    static ScopePolicy origin(CanonicalUrl start) {
        String origin = start.getOrigin();
        String prefix = start.getDirectory();
        return url -> {
            if (!origin.equals(url.getOrigin())) {
                return "origin";
            }
            if (!url.getPath().startsWith(prefix)) {
                return "path";
            }
            return null;
        };
    }

    /** A ZAP context: the URL (as requested) must be in the context. */
    static ScopePolicy context(Predicate<String> inContext) {
        return url -> inContext.test(url.getRequestUrl()) ? null : "context";
    }

    /**
     * Wraps a policy with exclude regexes (ZAP session spider and global excludes), matched against
     * the whole request URL.
     */
    static ScopePolicy excluding(ScopePolicy inner, List<String> excludeRegexes) {
        List<Pattern> patterns = new ArrayList<>();
        for (String regex : excludeRegexes) {
            try {
                patterns.add(Pattern.compile(regex, Pattern.CASE_INSENSITIVE));
            } catch (PatternSyntaxException e) {
                // ZAP validates them on entry; ignore a broken one.
            }
        }
        return url -> {
            String reason = inner.outOfScopeReason(url);
            if (reason != null) {
                return reason;
            }
            String u = url.getRequestUrl();
            for (Pattern p : patterns) {
                if (p.matcher(u).matches()) {
                    return "excluded";
                }
            }
            return null;
        };
    }
}
