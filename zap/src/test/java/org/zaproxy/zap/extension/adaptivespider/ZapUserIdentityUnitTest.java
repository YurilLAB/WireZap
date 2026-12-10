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
package org.zaproxy.zap.extension.adaptivespider;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.users.User;

/** The ZAP user as a crawl identity: the sign-ins ZAP makes inside prepare() are counted. */
class ZapUserIdentityUnitTest {

    @Test
    void aSignInThatPrepareMakesIsCounted() throws Exception {
        User user = mock(User.class);
        given(user.getName()).willReturn("customer");
        given(user.requiresAuthentication()).willReturn(true, false);
        ZapUserIdentity identity = new ZapUserIdentity(user);
        HttpMessage msg = new HttpMessage(new URI("http://site.test/", true));
        identity.prepare(msg);
        identity.prepare(msg);
        assertThat(identity.getSignIns(), is(1));
        verify(user, times(2)).processMessageToMatchUser(msg);
    }

    @Test
    void anIdentityThatZapWouldSignInFirstNeedsASignIn() {
        User user = mock(User.class);
        given(user.requiresAuthentication()).willReturn(true);
        assertThat(new ZapUserIdentity(user).needsSignIn(), is(true));
    }
}
