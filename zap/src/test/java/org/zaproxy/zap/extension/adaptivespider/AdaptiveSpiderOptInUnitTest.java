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
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.extension.ExtensionHook;
import org.zaproxy.zap.extension.api.ApiElement;
import org.zaproxy.zap.extension.api.ApiException;

/** The spider is opt-in: nothing but the API scan action and the popup starts it. */
class AdaptiveSpiderOptInUnitTest {

    @Test
    void hookRegistersNoListenerThatCouldStartAScan() {
        ExtensionAdaptiveSpider ext = new ExtensionAdaptiveSpider();
        ext.init();
        ExtensionHook hook = mock(ExtensionHook.class);
        ext.hook(hook);
        // Options, the session listener (stops scans on session change) and the API. No proxy,
        // HTTP sender, scanner or Automation Framework hook; the popup only with a view.
        verify(hook).addOptionsParamSet(any());
        verify(hook).addSessionListener(ext);
        verify(hook).addApiImplementor(any());
        verifyNoMoreInteractions(hook);
        assertThat(ext.getController().getAllScans().size(), is(0));
    }

    @Test
    void noOptionEnablesTheSpider() throws Exception {
        List<String> keys = new ArrayList<>();
        for (Field f : AdaptiveSpiderParam.class.getDeclaredFields()) {
            if (Modifier.isStatic(f.getModifiers()) && f.getName().endsWith("_KEY")) {
                f.setAccessible(true);
                keys.add((String) f.get(null));
            }
        }
        for (String k : keys) {
            String lower = k.toLowerCase(Locale.ROOT);
            assertThat(
                    k,
                    lower.contains("enable") || lower.contains("auto") || lower.contains("run"),
                    is(false));
        }
        assertThat(keys.size(), is(12));
    }

    @Test
    void apiOffersTheSpecifiedElements() {
        AdaptiveSpiderAPI api = new AdaptiveSpiderAPI(null);
        assertThat(api.getPrefix(), is("adaptiveSpider"));
        assertThat(
                api.getApiActions().stream().map(ApiElement::getName).collect(Collectors.toList()),
                containsInAnyOrder(
                        "scan", "stop", "pause", "resume", "removeScan", "removeAllScans"));
        assertThat(
                api.getApiViews().stream().map(ApiElement::getName).collect(Collectors.toList()),
                containsInAnyOrder(
                        "status",
                        "scanState",
                        "scans",
                        "states",
                        "gaps",
                        "accessMatrix",
                        "skippedActions"));
        ApiElement scan = api.getApiAction("scan");
        assertThat(scan.getMandatoryParamNames(), containsInAnyOrder("url"));
        assertThat(
                scan.getOptionalParamNames(),
                containsInAnyOrder(
                        "contextName",
                        "userNames",
                        "guest",
                        "maxDuration",
                        "maxRequests",
                        "maxDepth",
                        "seed",
                        "threadsPerHost"));
    }

    @Test
    void guestAcceptsTrueAndFalseOnly() throws Exception {
        assertThat(
                AdaptiveSpiderAPI.booleanParam(JSONObject.fromObject("{}"), "guest", true),
                is(true));
        assertThat(
                AdaptiveSpiderAPI.booleanParam(
                        JSONObject.fromObject("{\"guest\":\"false\"}"), "guest", true),
                is(false));
        assertThat(
                AdaptiveSpiderAPI.booleanParam(
                        JSONObject.fromObject("{\"guest\":\"TRUE\"}"), "guest", false),
                is(true));
        assertThrows(
                ApiException.class,
                () ->
                        AdaptiveSpiderAPI.booleanParam(
                                JSONObject.fromObject("{\"guest\":\"yes\"}"), "guest", true));
    }
}
