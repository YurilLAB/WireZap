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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigDecimal;
import java.math.BigInteger;
import org.junit.jupiter.api.Test;

/**
 * What the Jazzer fuzz tests (src/testFuzz) found, kept as plain unit tests: each failed before its
 * fix.
 */
class AdaptiveSpiderFuzzFindingsUnitTest {

    private final Canonicalizer canon = new Canonicalizer();

    private void fixedPoint(CanonicalUrl url) throws Exception {
        CanonicalUrl again = new Canonicalizer().canonicalize(url.toString());
        assertThat(again.toString(), is(url.toString()));
        assertThat(again.getDedupKey(), is(url.getDedupKey()));
    }

    @Test
    void aStrayPercentSignDoesNotStartAnEscapeWithWhatIsDecodedAfterIt() throws Exception {
        // %%37 was read as %7 once %37 was decoded, and %77 is w: the address sent was not the
        // one the page names, and it changed each time it was read.
        CanonicalUrl page = canon.canonicalize("http://site.test/dir/page");
        CanonicalUrl relative = canon.resolve(page, "Q%%37777");
        assertThat(relative.getRequestUrl(), is("http://site.test/dir/Q%257777"));
        fixedPoint(relative);
        assertThat(
                canon.canonicalize("http://site.test/dir/Q%%37777").getRequestUrl(),
                is(relative.getRequestUrl()));
        // Control: escapes of unreserved characters are still decoded.
        assertThat(
                canon.canonicalize("http://site.test/%7Euser/%41").getRequestUrl(),
                is("http://site.test/~user/A"));
    }

    @Test
    void anIpv6HostMustBeWhole() throws Exception {
        assertThrows(
                Canonicalizer.RejectedUrlException.class,
                () -> canon.resolve(canon.canonicalize("http://site.test/a"), "//[s/x"));
        assertThrows(
                Canonicalizer.RejectedUrlException.class,
                () -> canon.canonicalize("http://[zz::1]/"));
        // Control: real IPv6 literals are kept.
        CanonicalUrl loopback = canon.canonicalize("http://[::1]:8080/a");
        assertThat(loopback.getHost(), is("[::1]"));
        fixedPoint(loopback);
        fixedPoint(canon.canonicalize("https://[2001:DB8::ffff:192.0.2.1]/x?y=1"));
    }

    @Test
    void aHostThatIdnWritesWithASpaceIsRejected() throws Exception {
        // U+FC5F, U+037A and U+FE70 are letters, but IDN writes them with a space: Jazzer's
        // reference gave the canonical host "xn--s___ ____________-42vwd", which was refused when
        // the address was read again.
        CanonicalUrl page = canon.canonicalize("http://site.test/a");
        for (char letter : new char[] {'\ufc5f', '\u037a', '\ufe70'}) {
            String reference = "\f\u0010\u0000#//s___" + letter + "____________#";
            assertThrows(
                    Canonicalizer.RejectedUrlException.class,
                    () -> canon.resolve(page, reference),
                    reference);
        }
        // Control: other international hosts are written in IDN and read the same again.
        CanonicalUrl idn = canon.resolve(page, "\f\u0010\u0000#//b\u00fccher.test#");
        assertThat(idn.getHost(), is("xn--bcher-kva.test"));
        fixedPoint(idn);
        fixedPoint(canon.resolve(page, "//\u0645\u062b\u0627\u0644.test/x"));
    }

    @Test
    void aRouteIsEscapedSoThatItReadsTheSameAgain() throws Exception {
        CanonicalUrl page = canon.canonicalize("http://site.test/app");
        CanonicalUrl route = canon.resolve(page, "#/orders/a b\u0000");
        assertThat(route.getRouteFragment(), not(containsString(" ")));
        fixedPoint(route);
        fixedPoint(canon.resolve(page, "##//\u0000##\u0000##"));
    }

    @Test
    void jsonIntegersAreReadExactly() {
        assertThat(Json.parse("-612145360190078663"), is(-612145360190078663L));
        assertThat(
                Json.parse("123456789012345678901234567890"),
                is(new BigInteger("123456789012345678901234567890")));
        // Beyond a double: kept, so that it can be written back.
        Object huge = Json.parse("7e4444");
        assertThat(huge, is(new BigDecimal("7e4444")));
        assertThat(Json.parse(Json.write(huge)), is(huge));
        assertThat(Json.parse("1.5"), is(1.5));
    }

    @Test
    void aFormBodyIsReadAsAFormWhateverItStartsWith() {
        String body = "<b>=x&privateKey=Zq77p4ofugx&note=1";
        assertThat(
                Redactor.body("application/x-www-form-urlencoded", body),
                not(containsString("Zq77p4ofugx")));
        // Control: a body without a type is still read by what it holds.
        assertThat(
                Redactor.body("", "<r><password>Zq77p4ofugx</password></r>"),
                not(containsString("Zq77p4ofugx")));
    }

    @Test
    void maskingWhatWasMaskedChangesNothing() {
        // The carried URL was shown with its escapes undone after one pass, and a second pass then
        // read it otherwise: a record could hold what masking it again would remove.
        for (String url :
                new String[] {
                    "http://site.test/p?next=%2Freset%3Ftoken%3Dabc123def%26a%3Db&x=1",
                    "http://site.test/p?next=%2Fitems%3Fpage%3D2&filter=a=b",
                    "http://site.test/a;jsessionid=Zq77p4ofugx/b?q=%26password%3Dx"
                }) {
            String masked = Redactor.url(url);
            assertThat(url, Redactor.url(masked), is(masked));
            assertThat(url, Redactor.text(Redactor.text(url)), is(Redactor.text(url)));
        }
        String body = "next=%2Freset%3Ftoken%3Dabc%26a%3Db&x=1";
        String masked = Redactor.body("application/x-www-form-urlencoded", body);
        assertThat(Redactor.body("application/x-www-form-urlencoded", masked), is(masked));
    }
}
