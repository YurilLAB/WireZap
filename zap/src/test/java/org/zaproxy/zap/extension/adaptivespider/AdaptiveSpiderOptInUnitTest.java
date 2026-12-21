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
package org.zaproxy.zap.extension.adaptivespider;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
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
import org.zaproxy.zap.extension.adaptivespider.crawl.ActionPolicy;
import org.zaproxy.zap.extension.adaptivespider.crawl.BrowserOptions;
import org.zaproxy.zap.extension.api.ApiElement;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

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
    void theDesktopTabOnlyHearsOfScansAndCannotStopOneStarting() {
        // The tab, menus and Quick Start choice open the dialog or start a scan the user asked
        // for; the controller only tells the tab once a scan has started.
        AdaptiveSpiderScan scan = mock(AdaptiveSpiderScan.class);
        AdaptiveSpiderController controller = new AdaptiveSpiderController(r -> scan);
        List<AdaptiveSpiderScan> heard = new ArrayList<>();
        controller.setStartListener(heard::add);
        assertThat(controller.getAllScans().size(), is(0));
        controller.start("http://site.test/", null);
        assertThat(heard, contains(scan));
        verify(scan).start();
        // A tab that fails does not keep the scan from running or its id from the caller.
        controller.setStartListener(
                s -> {
                    throw new IllegalStateException("tab broken");
                });
        controller.start("http://site.test/", null);
        verify(scan, times(2)).start();
        assertThat(controller.getAllScans().size(), is(2));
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
        // Budgets, limits, probes, the action mode and change allowlist (round 6), the browser
        // source's program, limits, per-scan default (off) and whether it may run without its
        // sandbox (off), and whether scripts are analysed by wirezap-js-calls when it is installed.
        assertThat(keys.size(), is(23));
    }

    @Test
    void apiOffersTheSpecifiedElements() {
        AdaptiveSpiderAPI api = new AdaptiveSpiderAPI(null);
        assertThat(api.getPrefix(), is("adaptiveSpider"));
        assertThat(
                api.getApiActions().stream().map(ApiElement::getName).collect(Collectors.toList()),
                containsInAnyOrder(
                        "scan",
                        "stop",
                        "pause",
                        "resume",
                        "removeScan",
                        "removeAllScans",
                        "sendObserved"));
        assertThat(
                api.getApiViews().stream().map(ApiElement::getName).collect(Collectors.toList()),
                containsInAnyOrder(
                        "status",
                        "scanState",
                        "scans",
                        "states",
                        "gaps",
                        "accessMatrix",
                        "skippedActions",
                        "attackSurface"));
        // Sending what a crawl refused needs the scan and the risk classes authorised by name.
        ApiElement sendObserved = api.getApiAction("sendObserved");
        assertThat(sendObserved.getMandatoryParamNames(), containsInAnyOrder("scanId", "classes"));
        assertThat(sendObserved.getOptionalParamNames(), containsInAnyOrder("ids"));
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
                        "threadsPerHost",
                        "actionMode",
                        "changeAllowlist",
                        "browser",
                        "fromSession"));
    }

    @Test
    void pagesRunInABrowserOnlyWhenTheScanOrTheUsersDefaultSaysSo() throws Exception {
        org.zaproxy.zap.utils.I18N saved = org.parosproxy.paros.Constant.messages;
        org.parosproxy.paros.Constant.messages =
                new org.zaproxy.zap.utils.I18N(java.util.Locale.ENGLISH);
        java.nio.file.Path program = java.nio.file.Files.createTempFile("wirezap-browser", ".sh");
        try {
            program.toFile().setExecutable(true);
            AdaptiveSpiderParam fresh = new AdaptiveSpiderParam();
            fresh.load(new ZapXmlConfiguration());
            assertThat(fresh.isBrowserByDefault(), is(false));
            assertThat(fresh.toConfig(0, 0, -1, 0).getBrowser(), is(nullValue()));
            assertThat(fresh.toConfig(0, 0, -1, 0, null, false).getBrowser(), is(nullValue()));
            ZapXmlConfiguration conf = new ZapXmlConfiguration();
            conf.setProperty("adaptiveSpider.browser.path", program.toString());
            conf.setProperty("adaptiveSpider.browser.maxPages", 7);
            AdaptiveSpiderParam p = new AdaptiveSpiderParam();
            p.load(conf);
            assertThat(p.toConfig(0, 0, -1, 0).getBrowser(), is(nullValue()));
            BrowserOptions asked = p.toConfig(0, 0, -1, 0, null, true).getBrowser();
            assertThat(asked.executable(), is(program.toString()));
            assertThat(asked.maxPages(), is(7));
            // The browser stays in its sandbox unless the options say otherwise.
            assertThat(fresh.isBrowserAllowNoSandbox(), is(false));
            assertThat(asked.allowNoSandbox(), is(false));
            conf.setProperty("adaptiveSpider.browser.allowNoSandbox", true);
            p.load(conf);
            assertThat(p.toConfig(0, 0, -1, 0, null, true).getBrowser().allowNoSandbox(), is(true));
            conf.setProperty("adaptiveSpider.browser.allowNoSandbox", false);
            p.load(conf);
            conf.setProperty("adaptiveSpider.browser.byDefault", true);
            p.load(conf);
            assertThat(p.toConfig(0, 0, -1, 0).getBrowser().executable(), is(program.toString()));
            // A scan may still say no.
            assertThat(p.toConfig(0, 0, -1, 0, null, false).getBrowser(), is(nullValue()));
            // A scan that asks for the browser does not start without one.
            conf.setProperty("adaptiveSpider.browser.path", program + ".missing");
            p.load(conf);
            IllegalArgumentException e =
                    assertThrows(
                            IllegalArgumentException.class,
                            () -> p.toConfig(0, 0, -1, 0, null, true));
            assertThat(e.getMessage(), containsString(".missing"));
        } finally {
            java.nio.file.Files.deleteIfExists(program);
            org.parosproxy.paros.Constant.messages = saved;
        }
    }

    @Test
    void theScanApiTakesItsActionPolicyOrTheOptionsDefault() throws Exception {
        AdaptiveSpiderParam defaults = new AdaptiveSpiderParam();
        ZapXmlConfiguration conf = new ZapXmlConfiguration();
        conf.addProperty("adaptiveSpider.changeAllowlist.pattern", "https://a[.]test/x{1,3}");
        defaults.load(conf);
        assertThat(AdaptiveSpiderAPI.actionPolicy(new JSONObject(), defaults), is(nullValue()));
        JSONObject params = new JSONObject();
        params.put("actionMode", "readOnly");
        assertThat(
                AdaptiveSpiderAPI.actionPolicy(params, defaults).getMode(),
                is(ActionPolicy.Mode.READ_ONLY));
        params = new JSONObject();
        params.put("actionMode", "readAndChange");
        // The options' allowlist applies when the call names none.
        assertThat(
                AdaptiveSpiderAPI.actionPolicy(params, defaults).getChangeAllowlist(),
                is(List.of("https://a[.]test/x{1,3}")));
        params = new JSONObject();
        params.put("changeAllowlist", "https://a[.]test/y.*\n\n https://a[.]test/z \n");
        // An allowlist alone does not turn changes on: the options' mode (read only) applies.
        assertThat(
                AdaptiveSpiderAPI.actionPolicy(params, defaults).getMode(),
                is(ActionPolicy.Mode.READ_ONLY));
        params.put("actionMode", "readAndChange");
        ActionPolicy own = AdaptiveSpiderAPI.actionPolicy(params, defaults);
        assertThat(own.getMode(), is(ActionPolicy.Mode.READ_AND_CHANGE));
        assertThat(
                own.getChangeAllowlist(),
                is(List.of("https://a[.]test/y.*", "https://a[.]test/z")));
        JSONObject badMode = new JSONObject();
        badMode.put("actionMode", "write");
        ApiException e =
                assertThrows(
                        ApiException.class,
                        () -> AdaptiveSpiderAPI.actionPolicy(badMode, defaults));
        assertThat(e.getType(), is(ApiException.Type.ILLEGAL_PARAMETER));
        JSONObject badPattern = new JSONObject();
        badPattern.put("changeAllowlist", "a(");
        e =
                assertThrows(
                        ApiException.class,
                        () -> AdaptiveSpiderAPI.actionPolicy(badPattern, defaults));
        assertThat(e.getType(), is(ApiException.Type.ILLEGAL_PARAMETER));
    }

    @Test
    void anUnknownActionModeInTheOptionsCrawlsReadOnly() {
        // A mode nobody knows must not widen what the crawl sends.
        AdaptiveSpiderParam p = new AdaptiveSpiderParam();
        ZapXmlConfiguration conf = new ZapXmlConfiguration();
        conf.setProperty("adaptiveSpider.actionMode", "everything");
        p.load(conf);
        assertThat(p.getActionMode(), is(ActionPolicy.Mode.READ_ONLY));
        assertThat(
                p.toConfig(0, 0, -1, 0).getActionPolicy().getMode(),
                is(ActionPolicy.Mode.READ_ONLY));
        AdaptiveSpiderParam defaults = new AdaptiveSpiderParam();
        defaults.load(new ZapXmlConfiguration());
        assertThat(defaults.getActionPolicy(), is(ActionPolicy.DEFAULT));
    }

    @Test
    void theCrawlIsReadOnlyByDefault() {
        AdaptiveSpiderParam fresh = new AdaptiveSpiderParam();
        assertThat(fresh.getActionMode(), is(ActionPolicy.Mode.READ_ONLY));
        AdaptiveSpiderParam loaded = new AdaptiveSpiderParam();
        loaded.load(new ZapXmlConfiguration());
        assertThat(loaded.getActionMode(), is(ActionPolicy.Mode.READ_ONLY));
        assertThat(
                loaded.toConfig(0, 0, -1, 0).getActionPolicy().getMode(),
                is(ActionPolicy.Mode.READ_ONLY));
        assertThat(ActionPolicy.DEFAULT.getMode(), is(ActionPolicy.Mode.READ_ONLY));
    }

    @Test
    void aBrokenAllowlistPatternInTheOptionsStopsTheScanFromStarting() {
        // Better no crawl than one that sends changes the user meant to limit.
        AdaptiveSpiderParam p = new AdaptiveSpiderParam();
        ZapXmlConfiguration conf = new ZapXmlConfiguration();
        conf.addProperty("adaptiveSpider.changeAllowlist.pattern", "a(");
        p.load(conf);
        assertThrows(IllegalArgumentException.class, () -> p.toConfig(0, 0, -1, 0));
        // A scan's own policy does not read the options' allowlist.
        assertThat(
                p.toConfig(0, 0, -1, 0, ActionPolicy.of(ActionPolicy.Mode.READ_ONLY, List.of()))
                        .getActionPolicy()
                        .getMode(),
                is(ActionPolicy.Mode.READ_ONLY));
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
