/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2020 The ZAP Development Team
 * Changes made for WireZap are copyright The WireZap Development Team.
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
package org.zaproxy.zap.extension.ascan;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.withSettings;

import java.util.List;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.mockito.quality.Strictness;
import org.mockito.stubbing.Answer;
import org.parosproxy.paros.core.scanner.NameValuePair;
import org.parosproxy.paros.core.scanner.ScannerParam;
import org.parosproxy.paros.core.scanner.Variant;
import org.parosproxy.paros.core.scanner.VariantCookie;
import org.parosproxy.paros.core.scanner.VariantCustom;
import org.parosproxy.paros.core.scanner.VariantCutTails;
import org.parosproxy.paros.core.scanner.VariantDdnPath;
import org.parosproxy.paros.core.scanner.VariantDirectWebRemotingQuery;
import org.parosproxy.paros.core.scanner.VariantFormQuery;
import org.parosproxy.paros.core.scanner.VariantGWTQuery;
import org.parosproxy.paros.core.scanner.VariantHeader;
import org.parosproxy.paros.core.scanner.VariantJSONQuery;
import org.parosproxy.paros.core.scanner.VariantMultipartFormParameters;
import org.parosproxy.paros.core.scanner.VariantODataFilterQuery;
import org.parosproxy.paros.core.scanner.VariantODataIdQuery;
import org.parosproxy.paros.core.scanner.VariantParameterNames;
import org.parosproxy.paros.core.scanner.VariantPlainBody;
import org.parosproxy.paros.core.scanner.VariantScript;
import org.parosproxy.paros.core.scanner.VariantURLPath;
import org.parosproxy.paros.core.scanner.VariantURLQuery;
import org.parosproxy.paros.core.scanner.VariantUserDefined;
import org.parosproxy.paros.core.scanner.VariantXMLQuery;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HtmlParameter;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.extension.script.ExtensionScript;
import org.zaproxy.zap.extension.script.ScriptWrapper;
import org.zaproxy.zap.extension.script.ScriptsCache;
import org.zaproxy.zap.extension.script.ScriptsCache.CachedScript;
import org.zaproxy.zap.extension.script.ScriptsCache.Configuration;
import org.zaproxy.zap.extension.script.ScriptsCache.InterfaceErrorMessageProvider;
import org.zaproxy.zap.extension.script.ScriptsCache.ScriptWrapperAction;
import org.zaproxy.zap.model.StandardParameterParser;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

class VariantFactoryUnitTest extends WithConfigsTest {

    private static final String SCRIPT_TYPE = ExtensionActiveScan.SCRIPT_TYPE_VARIANT;
    private static final Class<VariantScript> TARGET_INTERFACE = VariantScript.class;

    private ExtensionScript extensionScript;

    VariantFactory factory;

    @BeforeEach
    void setUp() {
        extensionScript = mock(ExtensionScript.class);
        given(extensionLoader.getExtension(ExtensionScript.class)).willReturn(extensionScript);

        factory = new VariantFactory();
    }

    @Test
    void shouldReturnDefaultVariants() {
        // Given
        ScannerParam scanOptions = new ScannerParam();
        HttpMessage message = new HttpMessage();

        // When
        List<Variant> variants = factory.createVariants(scanOptions, message);
        // Then
        // WireZap: the names of query and body parameters, probed first, after their values,
        // and then the values whose last character the application drops.
        assertThat(variants.size(), is(equalTo(13)));
        assertThat(variants.get(0).getClass(), is(equalTo(VariantURLQuery.class)));
        assertThat(variants.get(1).getClass(), is(equalTo(VariantODataIdQuery.class)));
        assertThat(variants.get(2).getClass(), is(equalTo(VariantODataFilterQuery.class)));
        assertThat(variants.get(3).getClass(), is(equalTo(VariantDdnPath.class)));
        assertThat(variants.get(4).getClass(), is(equalTo(VariantFormQuery.class)));
        assertThat(variants.get(5).getClass(), is(equalTo(VariantMultipartFormParameters.class)));
        assertThat(variants.get(6).getClass(), is(equalTo(VariantXMLQuery.class)));
        assertThat(variants.get(7).getClass(), is(equalTo(VariantJSONQuery.class)));
        assertThat(variants.get(8).getClass(), is(equalTo(VariantGWTQuery.class)));
        assertThat(variants.get(9).getClass(), is(equalTo(VariantDirectWebRemotingQuery.class)));
        assertThat(variants.get(10).getClass(), is(equalTo(VariantParameterNames.class)));
        assertThat(variants.get(11).getClass(), is(equalTo(VariantCutTails.class)));
        assertThat(variants.get(12).getClass(), is(equalTo(VariantPlainBody.class)));
    }

    private static ScannerParam namesOptions(int targets, boolean names) {
        ScannerParam scanOptions = new ScannerParam();
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(VariantParameterNames.MODE_KEY, names ? "all" : "off");
        scanOptions.load(config);
        scanOptions.setTargetParamsInjectable(targets);
        scanOptions.setTargetParamsEnabledRPC(0);
        return scanOptions;
    }

    private static List<Class<?>> classes(List<Variant> variants) {
        return variants.stream().<Class<?>>map(Object::getClass).toList();
    }

    @Test
    void shouldProbeParameterNamesByDefault() {
        // Given
        ScannerParam scanOptions = new ScannerParam();
        scanOptions.load(new ZapXmlConfiguration());
        // When
        List<Variant> variants = factory.createVariants(scanOptions, new HttpMessage());
        // Then
        List<VariantParameterNames> names =
                variants.stream()
                        .filter(VariantParameterNames.class::isInstance)
                        .map(VariantParameterNames.class::cast)
                        .toList();
        assertThat(names.size(), is(equalTo(1)));
        assertThat(names.get(0).isProbed(), is(true));
    }

    @Test
    void shouldNotAttackParameterNamesWhenOff() {
        // When
        List<Variant> variants =
                factory.createVariants(
                        namesOptions(
                                ScannerParam.TARGET_QUERYSTRING | ScannerParam.TARGET_POSTDATA,
                                false),
                        new HttpMessage());
        // Then
        assertThat(variants.stream().anyMatch(VariantParameterNames.class::isInstance), is(false));
    }

    @Test
    void shouldAttackParameterNamesAfterTheirValuesWhenEnabled() {
        // Given
        ScannerParam scanOptions =
                namesOptions(
                        ScannerParam.TARGET_QUERYSTRING
                                | ScannerParam.TARGET_POSTDATA
                                | ScannerParam.TARGET_HTTPHEADERS,
                        true);
        scanOptions.setScanHeadersAllRequests(true);
        // When
        List<Variant> variants = factory.createVariants(scanOptions, new HttpMessage());
        // Then
        assertThat(
                classes(variants),
                is(
                        equalTo(
                                List.of(
                                        VariantURLQuery.class,
                                        VariantDdnPath.class,
                                        VariantFormQuery.class,
                                        VariantParameterNames.class,
                                        VariantHeader.class,
                                        VariantCutTails.class))));
    }

    private static Session sessionWithParsers() {
        Session session = mock(Session.class, withSettings().strictness(Strictness.LENIENT));
        StandardParameterParser parser = new StandardParameterParser();
        given(session.getUrlParamParser(any(String.class))).willReturn(parser);
        given(session.getFormParamParser(any(String.class))).willReturn(parser);
        given(session.getParameters(any(HttpMessage.class), any(HtmlParameter.Type.class)))
                .willCallRealMethod();
        return session;
    }

    private static ScannerParam tailsOptions(int targets, String mode) {
        ScannerParam scanOptions = new ScannerParam();
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        if (mode != null) {
            config.setProperty(VariantCutTails.MODE_KEY, mode);
        }
        scanOptions.load(config);
        scanOptions.setTargetParamsInjectable(targets);
        scanOptions.setTargetParamsEnabledRPC(0);
        return scanOptions;
    }

    private static HttpMessage formMessage() throws Exception {
        HttpMessage message = new HttpMessage(new URI("https://shop.example/search?q=shoes", true));
        message.getRequestHeader().setMethod("POST");
        message.getRequestHeader().setHeader("Content-Type", "application/x-www-form-urlencoded");
        message.getRequestHeader().setHeader("Referer", "https://shop.example/");
        message.getRequestHeader().setHeader("Cookie", "theme=dark");
        message.getRequestBody().setBody("color=red");
        return message;
    }

    private static List<String> cutTailNames(List<Variant> variants, HttpMessage message) {
        Variant tails =
                variants.stream()
                        .filter(VariantCutTails.class::isInstance)
                        .findFirst()
                        .orElseThrow();
        tails.setMessage(message);
        return tails.getParamList().stream().map(pair -> pair.getName()).toList();
    }

    @Test
    void shouldOfferValuesWithCutTailsAfterEveryOtherBuiltInInjectionPoint() throws Exception {
        // Given
        Session session = sessionWithParsers();
        given(model.getSession()).willReturn(session);
        ScannerParam scanOptions =
                tailsOptions(
                        ScannerParam.TARGET_QUERYSTRING
                                | ScannerParam.TARGET_POSTDATA
                                | ScannerParam.TARGET_HTTPHEADERS
                                | ScannerParam.TARGET_COOKIE,
                        null);
        HttpMessage message = formMessage();
        // When
        List<Variant> variants = factory.createVariants(scanOptions, message);
        // Then
        assertThat(classes(variants).get(variants.size() - 1), is(equalTo(VariantCutTails.class)));
        assertThat(
                variants.stream().filter(VariantCutTails.class::isInstance).count(),
                is(equalTo(1L)));
        List<String> names = cutTailNames(variants, message);
        assertThat(names.contains("q"), is(true));
        assertThat(names.contains("color"), is(true));
        assertThat(names.contains("Referer"), is(true));
        assertThat(names.contains("theme"), is(true));
    }

    @Test
    void shouldOfferValuesWithCutTailsOnlyWhereValuesAreAttacked() throws Exception {
        // Given
        Session session = sessionWithParsers();
        given(model.getSession()).willReturn(session);
        HttpMessage message = formMessage();
        // When
        List<String> queryOnly =
                cutTailNames(
                        factory.createVariants(
                                tailsOptions(ScannerParam.TARGET_QUERYSTRING, null), message),
                        message);
        List<String> cookieOnly =
                cutTailNames(
                        factory.createVariants(
                                tailsOptions(ScannerParam.TARGET_COOKIE, null), message),
                        message);
        List<Variant> pathOnly =
                factory.createVariants(tailsOptions(ScannerParam.TARGET_URLPATH, null), message);
        // Then
        // "q" as a value and, as scans attack names by default, once more as a name.
        assertThat(queryOnly, is(equalTo(List.of("q", "q"))));
        assertThat(cookieOnly, is(equalTo(List.of("theme"))));
        assertThat(pathOnly.stream().anyMatch(VariantCutTails.class::isInstance), is(false));
    }

    @Test
    void shouldNotOfferHeadersWithCutTailsForARequestWhoseHeadersAreNotScanned() throws Exception {
        // Given: a request without parameters, and headers scanned only on requests with some.
        Session session = sessionWithParsers();
        given(model.getSession()).willReturn(session);
        HttpMessage message = new HttpMessage(new URI("https://shop.example/about", true));
        message.getRequestHeader().setHeader("Referer", "https://shop.example/");
        ScannerParam scanOptions =
                tailsOptions(
                        ScannerParam.TARGET_QUERYSTRING | ScannerParam.TARGET_HTTPHEADERS, null);
        scanOptions.setScanHeadersAllRequests(false);
        // When
        List<Variant> variants = factory.createVariants(scanOptions, message);
        // Then
        assertThat(variants.stream().anyMatch(VariantHeader.class::isInstance), is(false));
        assertThat(cutTailNames(variants, message).contains("Referer"), is(false));
    }

    @Test
    void shouldOfferNamesWithCutTailsOnlyWhereNamesAreAttacked() throws Exception {
        // Given
        Session session = sessionWithParsers();
        given(model.getSession()).willReturn(session);
        HttpMessage message = formMessage();
        ScannerParam namesOff = tailsOptions(ScannerParam.TARGET_QUERYSTRING, null);
        namesOff.getConfig().setProperty(VariantParameterNames.MODE_KEY, "off");
        // When
        List<String> withoutNames =
                cutTailNames(factory.createVariants(namesOff, message), message);
        // Then
        assertThat(withoutNames, is(equalTo(List.of("q"))));
    }

    @Test
    void shouldNotOfferValuesWithCutTailsWhenOff() throws Exception {
        // When
        List<Variant> variants =
                factory.createVariants(
                        tailsOptions(
                                ScannerParam.TARGET_QUERYSTRING | ScannerParam.TARGET_POSTDATA,
                                "off"),
                        formMessage());
        // Then
        assertThat(variants.stream().anyMatch(VariantCutTails.class::isInstance), is(false));
    }

    @Test
    void shouldAttackParameterNamesOnlyWhereValuesAreAttacked() throws Exception {
        // Given
        HttpMessage message = new HttpMessage(new URI("https://shop.example/search?q=shoes", true));
        message.getRequestHeader().setMethod("POST");
        message.getRequestHeader().setHeader("Content-Type", "application/x-www-form-urlencoded");
        message.getRequestBody().setBody("color=red");
        Session session = mock(Session.class, withSettings().strictness(Strictness.LENIENT));
        StandardParameterParser parser = new StandardParameterParser();
        given(session.getUrlParamParser(any(String.class))).willReturn(parser);
        given(session.getFormParamParser(any(String.class))).willReturn(parser);
        given(session.getParameters(any(HttpMessage.class), any(HtmlParameter.Type.class)))
                .willCallRealMethod();
        given(model.getSession()).willReturn(session);
        // When
        Variant queryOnly =
                factory
                        .createVariants(
                                namesOptions(ScannerParam.TARGET_QUERYSTRING, true), message)
                        .stream()
                        .filter(VariantParameterNames.class::isInstance)
                        .findFirst()
                        .orElseThrow();
        queryOnly.setMessage(message);
        List<Variant> none =
                factory.createVariants(namesOptions(ScannerParam.TARGET_COOKIE, true), message);
        // Then
        assertThat(queryOnly.getParamList().size(), is(equalTo(1)));
        assertThat(queryOnly.getParamList().get(0).getName(), is(equalTo("q")));
        assertThat(none.stream().anyMatch(VariantParameterNames.class::isInstance), is(false));
    }

    @Test
    void shouldReturnNoVariantsWhenUnset() {
        // Given
        ScannerParam scanOptions =
                Mockito.mock(ScannerParam.class, withSettings().strictness(Strictness.LENIENT));
        Mockito.when(scanOptions.getConfig()).thenReturn(new ZapXmlConfiguration());
        HttpMessage message = new HttpMessage();

        scanOptions.setTargetParamsInjectable(0);

        // When
        List<Variant> variants = factory.createVariants(scanOptions, message);

        // Then
        assertThat(variants.size(), is(equalTo(0)));
    }

    @Test
    void shouldReturnAllVariantsWhenSet() throws Exception {
        // Given
        ScannerParam scanOptions =
                Mockito.mock(ScannerParam.class, withSettings().strictness(Strictness.LENIENT));
        Mockito.when(scanOptions.getConfig()).thenReturn(new ZapXmlConfiguration());
        Mockito.when(scanOptions.getTargetParamsInjectable()).thenReturn(-1);
        Mockito.when(scanOptions.getTargetParamsEnabledRPC()).thenReturn(-1);
        HttpMessage message = new HttpMessage(new URI("https://www.example.com/path?query", true));

        // When
        List<Variant> variants = factory.createVariants(scanOptions, message);

        // Then
        assertThat(variants.size(), is(equalTo(16)));
        assertThat(variants.get(0).getClass(), is(equalTo(VariantURLQuery.class)));
        assertThat(variants.get(1).getClass(), is(equalTo(VariantODataIdQuery.class)));
        assertThat(variants.get(2).getClass(), is(equalTo(VariantODataFilterQuery.class)));
        assertThat(variants.get(3).getClass(), is(equalTo(VariantFormQuery.class)));
        assertThat(variants.get(4).getClass(), is(equalTo(VariantMultipartFormParameters.class)));
        assertThat(variants.get(5).getClass(), is(equalTo(VariantXMLQuery.class)));
        assertThat(variants.get(6).getClass(), is(equalTo(VariantJSONQuery.class)));
        assertThat(variants.get(7).getClass(), is(equalTo(VariantGWTQuery.class)));
        assertThat(variants.get(8).getClass(), is(equalTo(VariantDirectWebRemotingQuery.class)));
        assertThat(variants.get(9).getClass(), is(equalTo(VariantParameterNames.class)));
        assertThat(variants.get(10).getClass(), is(equalTo(VariantHeader.class)));
        assertThat(variants.get(11).getClass(), is(equalTo(VariantURLPath.class)));
        assertThat(variants.get(12).getClass(), is(equalTo(VariantCookie.class)));
        assertThat(variants.get(13).getClass(), is(equalTo(VariantCutTails.class)));
        assertThat(variants.get(14).getClass(), is(equalTo(VariantUserDefined.class)));
        assertThat(variants.get(15).getClass(), is(equalTo(VariantPlainBody.class)));
    }

    @Test
    void shouldReturnCustomVariants() {
        // Given
        factory.addVariant(TestVariant.class);

        ScannerParam scanOptions = new ScannerParam();
        HttpMessage message = new HttpMessage();

        // When
        List<Variant> variants = factory.createVariants(scanOptions, message);
        // Then
        assertThat(variants.size(), is(equalTo(14)));
        assertThat(variants.get(0).getClass(), is(equalTo(VariantURLQuery.class)));
        assertThat(variants.get(1).getClass(), is(equalTo(VariantODataIdQuery.class)));
        assertThat(variants.get(2).getClass(), is(equalTo(VariantODataFilterQuery.class)));
        assertThat(variants.get(3).getClass(), is(equalTo(VariantDdnPath.class)));
        assertThat(variants.get(4).getClass(), is(equalTo(VariantFormQuery.class)));
        assertThat(variants.get(5).getClass(), is(equalTo(VariantMultipartFormParameters.class)));
        assertThat(variants.get(6).getClass(), is(equalTo(VariantXMLQuery.class)));
        assertThat(variants.get(7).getClass(), is(equalTo(VariantJSONQuery.class)));
        assertThat(variants.get(8).getClass(), is(equalTo(VariantGWTQuery.class)));
        assertThat(variants.get(9).getClass(), is(equalTo(VariantDirectWebRemotingQuery.class)));
        assertThat(variants.get(10).getClass(), is(equalTo(VariantParameterNames.class)));
        assertThat(variants.get(11).getClass(), is(equalTo(VariantCutTails.class)));
        assertThat(variants.get(12).getClass(), is(equalTo(VariantPlainBody.class)));
        assertThat(variants.get(13).getClass(), is(equalTo(TestVariant.class)));
    }

    @Test
    void shouldReturnNoSiteModifyingVariantsByDefault() {
        // Given

        // When
        List<Variant> variants = factory.createSiteModifyingVariants();

        // Then
        assertThat(variants.size(), is(equalTo(0)));
    }

    @Test
    void shouldReturnAddedSiteModifyingVariants() {
        // Given
        factory.addVariant(TestVariant.class);

        // When
        List<Variant> variants = factory.createSiteModifyingVariants();

        // Then
        assertThat(variants.size(), is(equalTo(1)));
        assertThat(variants.get(0).getClass(), is(equalTo(TestVariant.class)));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void shouldScanNullJsonValuesAsDefinedInOptions(boolean scanNulls) {
        // Given
        ScannerParam scanOptions = mock(ScannerParam.class);
        given(scanOptions.getTargetParamsInjectable()).willReturn(ScannerParam.TARGET_POSTDATA);
        given(scanOptions.getTargetParamsEnabledRPC()).willReturn(ScannerParam.RPC_JSON);
        given(scanOptions.isScanNullJsonValues()).willReturn(scanNulls);
        HttpMessage message = new HttpMessage();
        // When
        List<Variant> variants = factory.createVariants(scanOptions, message);
        // Then
        VariantJSONQuery jsonVariant = getVariant(variants, VariantJSONQuery.class);
        assertThat(jsonVariant.isScanNullValues(), is(equalTo(scanNulls)));
    }

    @Test
    void shouldNotCreateVariantScriptsIfExtensionScriptIsDisabled() {
        // Given
        given(extensionLoader.getExtension(ExtensionScript.class)).willReturn(null);
        // When
        List<Variant> variants = factory.createSiteModifyingVariants();
        // Then
        variants.forEach(e -> assertThat(e, is(not(instanceOf(VariantScript.class)))));
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldCreateScriptsCacheWithExpectedConfiguration() {
        // Given / When
        factory.createSiteModifyingVariants();
        // Then
        ArgumentCaptor<Configuration<VariantScript>> argumentCaptor =
                ArgumentCaptor.forClass(Configuration.class);
        verify(extensionScript).createScriptsCache(argumentCaptor.capture());
        Configuration<VariantScript> configuration = argumentCaptor.getValue();
        assertThat(configuration.getScriptType(), is(equalTo(SCRIPT_TYPE)));
        assertThat(configuration.getTargetInterface(), is(equalTo(TARGET_INTERFACE)));
        InterfaceErrorMessageProvider errorMessageProvider =
                configuration.getInterfaceErrorMessageProvider();
        assertThat(errorMessageProvider, is(not(nullValue())));
        assertThat(
                errorMessageProvider.getErrorMessage(mock(ScriptWrapper.class)),
                is(not(nullValue())));
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldUseVariantScripts() {
        // Given
        VariantScript script = mock(TARGET_INTERFACE);
        CachedScript<VariantScript> cachedScript = createCachedScript(script);
        ScriptsCache<VariantScript> scriptsCache = createScriptsCache(cachedScript);
        given(extensionScript.<VariantScript>createScriptsCache(any())).willReturn(scriptsCache);
        // When
        List<Variant> variants = factory.createSiteModifyingVariants();
        // Then
        verify(scriptsCache, times(1)).refreshAndExecute(any(ScriptWrapperAction.class));
        assertThat(variants, hasSize(1));
        assertThat(variants.get(0), is(instanceOf(VariantCustom.class)));
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldNotUseVariantScriptsIfNone() {
        // Given
        ScriptsCache<VariantScript> scriptsCache = mock(ScriptsCache.class);
        given(extensionScript.<VariantScript>createScriptsCache(any())).willReturn(scriptsCache);
        // When
        List<Variant> variants = factory.createSiteModifyingVariants();
        // Then
        verify(scriptsCache, times(1)).refreshAndExecute(any(ScriptWrapperAction.class));
        assertThat(variants, hasSize(0));
    }

    static class TestVariant implements Variant {
        TestVariant() {}

        @Override
        public void setMessage(HttpMessage msg) {}

        @Override
        public List<NameValuePair> getParamList() {
            return null;
        }

        @Override
        public String setParameter(
                HttpMessage msg, NameValuePair originalPair, String param, String value) {
            return null;
        }

        @Override
        public String setEscapedParameter(
                HttpMessage msg, NameValuePair originalPair, String param, String value) {
            return null;
        }
    }

    private static <T> T getVariant(List<Variant> variants, Class<T> clazz) {
        return clazz.cast(
                variants.stream()
                        .filter(v -> v.getClass() == clazz)
                        .findFirst()
                        .orElseThrow(
                                () ->
                                        new RuntimeException(
                                                "Variant " + clazz + " not found in the list.")));
    }

    @SuppressWarnings("unchecked")
    private static <T> CachedScript<T> createCachedScript(T script) {
        CachedScript<T> cachedScript = mock(CachedScript.class);
        given(cachedScript.getScript()).willReturn(script);
        given(cachedScript.getScriptWrapper()).willReturn(mock(ScriptWrapper.class));
        return cachedScript;
    }

    @SuppressWarnings("unchecked")
    private <T> ScriptsCache<T> createScriptsCache(CachedScript<T> cachedScript) {
        ScriptsCache<T> scriptsCache = mock(ScriptsCache.class);
        Answer<Void> answer =
                invocation -> {
                    ScriptWrapperAction<T> action =
                            (ScriptWrapperAction<T>) invocation.getArguments()[0];
                    try {
                        action.apply(cachedScript.getScriptWrapper(), cachedScript.getScript());
                    } catch (Throwable ignore) {
                    }
                    return null;
                };
        doAnswer(answer).when(scriptsCache).refreshAndExecute(any(ScriptWrapperAction.class));
        return scriptsCache;
    }
}
