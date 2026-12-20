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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.extension.alert.AlertPrecision;

/** WireZap: alerts a scan rule raises are checked against their own message first. */
class AbstractPluginPrecisionUnitTest extends WithConfigsTest {

    private HostProcess parent;
    private HttpSender sender;
    private final List<String> probes = new ArrayList<>();

    @BeforeEach
    void setUpParent() throws Exception {
        parent = mock(HostProcess.class);
        sender = mock(HttpSender.class);
        // Only the tests that send a probe use these.
        lenient().when(parent.getScannerParam()).thenReturn(mock(ScannerParam.class));
        lenient().when(parent.getHttpSender()).thenReturn(sender);
    }

    private void answerProbesWith(String responseHeader) throws IOException {
        // Lenient: some tests show that no probe is sent.
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage probe = invocation.getArgument(0);
                            probes.add(
                                    probe.getRequestHeader().getMethod()
                                            + " "
                                            + probe.getRequestHeader().getURI());
                            probe.setResponseHeader(new HttpResponseHeader(responseHeader));
                            return null;
                        })
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
    }

    private AbstractPlugin traversal() throws Exception {
        AbstractPlugin plugin = PluginTestUtils.createAbstractPlugin(6);
        plugin.init(new HttpMessage(new URI("http://shop.example/", true)), parent);
        return plugin;
    }

    private static HttpMessage attack(String url) throws Exception {
        HttpMessage message = new HttpMessage(new URI(url, true));
        // The rule followed the redirect, so it saw the final 200.
        message.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
        message.setResponseBody("<p>Plain page</p>");
        return message;
    }

    @Test
    void shouldDropFileNameTraversalThatCameThroughARedirectToTheValue() throws Exception {
        // Given
        answerProbesWith("HTTP/1.1 302 Found\r\nLocation: location\r\n");
        AbstractPlugin plugin = traversal();
        // When
        plugin.newAlert()
                .setAlertRef("6-5")
                .setParam("next")
                .setAttack("location")
                .setMessage(attack("http://shop.example/open-redirect/location?next=location"))
                .raise();
        // Then
        verify(parent, never()).alertFound(any(Alert.class));
        assertThat(
                probes,
                is(
                        equalTo(
                                List.of(
                                        "GET http://shop.example/open-redirect/location?next=location"))));
    }

    @Test
    void shouldKeepFileNameTraversalWhenThePageServesTheFile() throws Exception {
        // Given
        answerProbesWith("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n");
        AbstractPlugin plugin = traversal();
        // When
        plugin.newAlert()
                .setAlertRef("6-5")
                .setParam("page")
                .setAttack("index.php")
                .setMessage(attack("http://shop.example/index.php?page=index.php"))
                .raise();
        // Then
        verify(parent).alertFound(any(Alert.class));
        assertThat(probes.size(), is(equalTo(1)));
    }

    @Test
    void shouldKeepFileNameTraversalWhenTheProbeFails() throws Exception {
        // Given
        doThrow(new IOException("reset"))
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
        AbstractPlugin plugin = traversal();
        // When
        plugin.newAlert()
                .setAlertRef("6-5")
                .setParam("next")
                .setAttack("location")
                .setMessage(attack("http://shop.example/open-redirect/location?next=location"))
                .raise();
        // Then
        verify(parent).alertFound(any(Alert.class));
    }

    @Test
    void shouldNotProbeOtherTraversalAlerts() throws Exception {
        // Given
        answerProbesWith("HTTP/1.1 302 Found\r\nLocation: /etc/passwd\r\n");
        AbstractPlugin plugin = traversal();
        // When
        plugin.newAlert()
                .setAlertRef("6-1")
                .setParam("name")
                .setAttack("/etc/passwd")
                .setEvidence("root:x:0:0")
                .setMessage(attack("http://shop.example/read?name=/etc/passwd"))
                .raise();
        // Then
        verify(parent).alertFound(any(Alert.class));
        assertThat(probes.size(), is(equalTo(0)));
    }

    @Test
    void shouldKeepEverythingWhenTurnedOff() throws Exception {
        // Given
        Model.getSingleton()
                .getOptionsParam()
                .getConfig()
                .setProperty(AlertPrecision.ENABLED_KEY, false);
        answerProbesWith("HTTP/1.1 302 Found\r\nLocation: location\r\n");
        AbstractPlugin plugin = traversal();
        // When
        plugin.newAlert()
                .setAlertRef("6-5")
                .setParam("next")
                .setAttack("location")
                .setMessage(attack("http://shop.example/open-redirect/location?next=location"))
                .raise();
        // Then
        verify(parent).alertFound(any(Alert.class));
        assertThat(probes.size(), is(equalTo(0)));
    }

    @Test
    void shouldDropAnActiveAlertItsOwnMessageDisproves() throws Exception {
        // Given - the SQL injection rule's status 500 alert on an XPath error
        AbstractPlugin plugin = PluginTestUtils.createAbstractPlugin(40018);
        plugin.init(new HttpMessage(new URI("http://dir.example/", true)), parent);
        HttpMessage error = new HttpMessage(new URI("http://dir.example/user?user=%27", true));
        error.setResponseHeader(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n");
        error.setResponseBody("<b>Warning</b>: SimpleXMLElement::xpath(): Invalid predicate");
        // When
        plugin.newAlert()
                .setParam("user")
                .setAttack("'")
                .setEvidence("HTTP/1.1 500 Internal Server Error")
                .setMessage(error)
                .raise();
        // Then
        verify(parent, never()).alertFound(any(Alert.class));
    }

    private static final String MORE_DATA_KEY =
            "ascanrules.sqlinjection.alert.booleanbased.extrainfo.datanotexists";
    private static final String MORE_DATA_NOTE =
            "Data was NOT returned for the original parameter.";

    /** Answers each request with the given body for the original value, and another for others. */
    private void answerLogin(String originalBody, String attackBody) throws IOException {
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage probe = invocation.getArgument(0);
                            String url = probe.getRequestHeader().getURI().toString();
                            probes.add(probe.getRequestHeader().getMethod() + " " + url);
                            probe.setResponseHeader(
                                    new HttpResponseHeader(
                                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"));
                            probe.setResponseBody(
                                    url.endsWith("password=bar") ? originalBody : attackBody);
                            return null;
                        })
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
    }

    private void raiseMoreData() throws Exception {
        given(Constant.messages.containsKey(MORE_DATA_KEY)).willReturn(true);
        given(Constant.messages.getString(MORE_DATA_KEY)).willReturn(MORE_DATA_NOTE);
        scanWith(
                "bar' OR '1'='1' -- ",
                "bar' OR '1'='1' -- ",
                "The page results were successfully manipulated.\n" + MORE_DATA_NOTE);
    }

    /**
     * Scans the recorded sign-in request (no rows for {@code password=bar}) with a rule that raises
     * one alert of the boolean check, with the given attack, the value of the request it attaches
     * to the alert, and the other information.
     */
    private void scanWith(String attack, String attached, String otherInfo) throws Exception {
        Variant variant = mock(Variant.class);
        NameValuePair password =
                new NameValuePair(NameValuePair.TYPE_QUERY_STRING, "password", "bar", 0);
        lenient()
                .when(variant.setParameter(any(), any(), any(), any()))
                .thenAnswer(
                        invocation -> {
                            HttpMessage message = invocation.getArgument(0);
                            message.getRequestHeader()
                                    .getURI()
                                    .setEscapedQuery(
                                            "password="
                                                    + AbstractPlugin.getURLEncode(
                                                            invocation.getArgument(3)));
                            return null;
                        });
        lenient().when(variant.getParamList()).thenReturn(List.of(password));
        org.zaproxy.zap.extension.ascan.VariantFactory factory =
                mock(org.zaproxy.zap.extension.ascan.VariantFactory.class);
        lenient().when(factory.createVariants(any(), any())).thenReturn(List.of(variant));
        RaisingRule rule = new RaisingRule(factory, attack, attached, otherInfo);
        HttpMessage recorded =
                new HttpMessage(new URI("http://shop.example/login?password=bar", true));
        recorded.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
        recorded.setResponseBody("<p>No results</p>");
        rule.init(recorded, parent);
        rule.scan();
    }

    @Test
    void shouldDropAMoreDataSqlAlertWhenTheOriginalNowGetsTheSamePage() throws Exception {
        // Given: other requests changed the table, so the original value now shows the rows too.
        answerLogin("<p>foo</p><p>admin</p>", "<p>foo</p><p>admin</p>");
        // When
        raiseMoreData();
        // Then
        verify(parent, never()).alertFound(any(Alert.class));
        assertThat(
                probes,
                is(
                        equalTo(
                                List.of(
                                        "GET http://shop.example/login?password=bar",
                                        "GET http://shop.example/login?password=bar%27+OR+%271%27%3D%271%27+--+"))));
    }

    @Test
    void shouldKeepAMoreDataSqlAlertWhenTheAttackStillGetsMoreData() throws Exception {
        // Given
        answerLogin("<p>No results</p>", "<p>foo</p><p>admin</p>");
        // When
        raiseMoreData();
        // Then
        verify(parent).alertFound(any(Alert.class));
        assertThat(probes.size(), is(equalTo(2)));
    }

    @Test
    void shouldSendTheRestrictingValueForALessDataSqlAlert() throws Exception {
        // Given
        String lessKey = "ascanrules.sqlinjection.alert.booleanbased.extrainfo.dataexists";
        String lessNote = "Data was returned for the original parameter.";
        given(Constant.messages.containsKey(lessKey)).willReturn(true);
        given(Constant.messages.getString(lessKey)).willReturn(lessNote);
        answerLogin("<p>foo</p>", "<p>foo</p>");
        // When
        scanWith(
                "bar' AND '1'='1' -- ",
                "bar' AND '1'='1' -- ",
                "using the boolean conditions [bar' AND '1'='1' -- ] and [bar' AND '1'='2' -- ]\n"
                        + lessNote);
        // Then
        verify(parent, never()).alertFound(any(Alert.class));
        assertThat(
                probes,
                is(
                        equalTo(
                                List.of(
                                        "GET http://shop.example/login?password=bar",
                                        "GET http://shop.example/login?password=bar%27+AND+%271%27%3D%272%27+--+"))));
    }

    @Test
    void shouldTakeTheOriginalValueOutOfThePagesBeforeComparing() throws Exception {
        // Given: the page echoes the value it was given, and other requests put rows in the table.
        given(Constant.messages.containsKey(MORE_DATA_KEY)).willReturn(true);
        given(Constant.messages.getString(MORE_DATA_KEY)).willReturn(MORE_DATA_NOTE);
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage probe = invocation.getArgument(0);
                            probes.add(probe.getRequestHeader().getURI().toString());
                            String value =
                                    java.net.URLDecoder.decode(
                                            probe.getRequestHeader()
                                                    .getURI()
                                                    .getEscapedQuery()
                                                    .substring("password=".length()),
                                            java.nio.charset.StandardCharsets.UTF_8);
                            probe.setResponseHeader(
                                    new HttpResponseHeader(
                                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"));
                            probe.setResponseBody(
                                    "<p>Results for " + value + "</p><p>foo</p><p>admin</p>");
                            return null;
                        })
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
        // When
        raiseMoreData();
        // Then
        verify(parent, never()).alertFound(any(Alert.class));
        assertThat(probes.size(), is(equalTo(2)));
    }

    @Test
    void shouldSendTheAttackNotTheRequestTheRuleAttached() throws Exception {
        // Given: as on DVWA's blind SQL injection page, the original value finds no user, OR 1=1
        // finds one, and the rule attaches its AND 1=1 request (which finds none) to the alert.
        given(Constant.messages.containsKey(MORE_DATA_KEY)).willReturn(true);
        given(Constant.messages.getString(MORE_DATA_KEY)).willReturn(MORE_DATA_NOTE);
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage probe = invocation.getArgument(0);
                            String url = probe.getRequestHeader().getURI().toString();
                            probes.add(url);
                            probe.setResponseHeader(
                                    new HttpResponseHeader(
                                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"));
                            probe.setResponseBody(
                                    url.contains("+OR+")
                                            ? "<p>User exists</p>"
                                            : "<p>No results</p>");
                            return null;
                        })
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
        // When
        scanWith(
                "bar' OR '1'='1' -- ",
                "bar' AND '1'='1' -- ",
                "The page results were successfully manipulated using the boolean conditions"
                        + " [bar' AND '1'='1' -- ] and [bar' OR '1'='1' -- ]\n"
                        + MORE_DATA_NOTE);
        // Then
        verify(parent).alertFound(any(Alert.class));
        assertThat(
                probes,
                is(
                        equalTo(
                                List.of(
                                        "http://shop.example/login?password=bar",
                                        "http://shop.example/login?password=bar%27+OR+%271%27%3D%271%27+--+"))));
    }

    /** Answers each request by its query, with the body the given function makes of it. */
    private void answerByQuery(java.util.function.Function<String, String> bodyOf)
            throws IOException {
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage probe = invocation.getArgument(0);
                            String query = probe.getRequestHeader().getURI().getEscapedQuery();
                            probes.add(query);
                            probe.setResponseHeader(
                                    new HttpResponseHeader(
                                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"));
                            probe.setResponseBody(bodyOf.apply(query));
                            return null;
                        })
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
    }

    /** Scans {@code ?contact=Ada} with a rule of the given ID that raises one alert. */
    private void scanContactWith(int ruleId, String attack) throws Exception {
        Variant variant = mock(Variant.class);
        NameValuePair contact =
                new NameValuePair(NameValuePair.TYPE_QUERY_STRING, "contact", "Ada", 0);
        lenient()
                .when(variant.setParameter(any(), any(), any(), any()))
                .thenAnswer(
                        invocation -> {
                            HttpMessage message = invocation.getArgument(0);
                            message.getRequestHeader()
                                    .getURI()
                                    .setEscapedQuery(
                                            AbstractPlugin.getURLEncode(invocation.getArgument(2))
                                                    + "="
                                                    + AbstractPlugin.getURLEncode(
                                                            invocation.getArgument(3)));
                            return null;
                        });
        lenient().when(variant.getParamList()).thenReturn(List.of(contact));
        org.zaproxy.zap.extension.ascan.VariantFactory factory =
                mock(org.zaproxy.zap.extension.ascan.VariantFactory.class);
        lenient().when(factory.createVariants(any(), any())).thenReturn(List.of(variant));
        RaisingRule rule = new RaisingRule(factory, attack, attack, "", ruleId);
        HttpMessage recorded =
                new HttpMessage(new URI("http://shop.example/contacts/view?contact=Ada", true));
        recorded.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
        recorded.setResponseBody("<p>Ada</p>");
        rule.init(recorded, parent);
        rule.scan();
    }

    @Test
    void shouldDropAFileInclusionAlertWhenALookalikeValueGetsTheSamePage() throws Exception {
        // Given: the page echoes the value, whatever it is.
        answerByQuery(query -> "<contact><name>" + query.substring(8) + "</name></contact>");
        // When: the rule saw the page's own file name, view, give another page than its random
        // value.
        scanContactWith(43, "view");
        // Then
        verify(parent, never()).alertFound(any(Alert.class));
        assertThat(probes, is(equalTo(List.of("contact=view", "contact=ivrj"))));
    }

    @Test
    void shouldKeepAFileInclusionAlertWhenThePageIncludesTheFile() throws Exception {
        // Given: the file name gets the file's source; a name of no file gets an error.
        answerByQuery(
                query ->
                        query.equals("contact=view")
                                ? "<?php include 'header.php'; echo $contact; ?>"
                                : "<p>No such template</p>");
        // When
        scanContactWith(43, "view");
        // Then
        verify(parent).alertFound(any(Alert.class));
    }

    @Test
    void shouldDropAMongoOperatorAlertWhenAnUnknownOperatorChangesThePageTheSameWay()
            throws Exception {
        // Given: an XML API that answers any name with brackets with a parse error.
        answerByQuery(
                query ->
                        query.startsWith("contact%5B")
                                ? "<error>Malformed element name</error>"
                                : "<contact>Ada</contact>");
        // When
        scanContactWith(40033, "contact[$ne]");
        // Then
        verify(parent, never()).alertFound(any(Alert.class));
        assertThat(probes, is(equalTo(List.of("contact%5B%24ne%5D=", "contact%5B%24nx%5D="))));
    }

    @Test
    void shouldKeepAMongoOperatorAlertWhenTheOperatorRuns() throws Exception {
        // Given: Express's qs passes {$ne: ""} to MongoDB, which rejects an unknown operator.
        answerByQuery(
                query ->
                        query.startsWith("contact%5B%24ne%5D")
                                ? "<p>Every contact: Ada, Bob, Carol</p>"
                                : "<p>MongoServerError: unknown operator: $nx</p>");
        // When
        scanContactWith(40033, "contact[$ne]");
        // Then
        verify(parent).alertFound(any(Alert.class));
    }

    @Test
    void shouldSendTheMongoRuleRegexValueWithItsOperator() throws Exception {
        answerByQuery(query -> "<p>same</p>");
        scanContactWith(40033, "contact[$regex]");
        assertThat(
                probes, is(equalTo(List.of("contact%5B%24regex%5D=.*", "contact%5B%24nx%5D=.*"))));
    }

    @Test
    void shouldKeepAControlledAlertWhenTheControlCannotBeSent() throws Exception {
        doThrow(new IOException("reset"))
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
        scanContactWith(43, "view");
        verify(parent).alertFound(any(Alert.class));
    }

    /** Answers each request by the value of its password, decoded. */
    private void answerByPassword(java.util.function.Function<String, String> bodyOf)
            throws IOException {
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage probe = invocation.getArgument(0);
                            String query = probe.getRequestHeader().getURI().getEscapedQuery();
                            String value =
                                    java.net.URLDecoder.decode(
                                            query.substring("password=".length()),
                                            java.nio.charset.StandardCharsets.UTF_8);
                            probes.add(value);
                            probe.setResponseHeader(
                                    new HttpResponseHeader(
                                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"));
                            probe.setResponseBody(bodyOf.apply(value));
                            return null;
                        })
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
    }

    private void raiseLessData() throws Exception {
        String lessKey = "ascanrules.sqlinjection.alert.booleanbased.extrainfo.dataexists";
        String lessNote = "Data was returned for the original parameter.";
        given(Constant.messages.containsKey(lessKey)).willReturn(true);
        given(Constant.messages.getString(lessKey)).willReturn(lessNote);
        scanWith(
                "bar' AND '1'='1' -- ",
                "bar' AND '1'='1' -- ",
                "using the boolean conditions [bar' AND '1'='1' -- ] and [bar' AND '1'='2' -- ]\n"
                        + lessNote);
    }

    @Test
    void shouldDropALessDataSqlAlertWhenASecondTrueConditionGetsAnotherPage() throws Exception {
        // Given: a search that matches any word of the value; "2" matches another row.
        answerByPassword(
                value ->
                        value.contains("'2'")
                                ? "<p>foo</p><p>Q2 budget</p>"
                                : value.contains("'1'='2'") ? "<p>none</p>" : "<p>foo</p>");
        // When
        raiseLessData();
        // Then
        verify(parent, never()).alertFound(any(Alert.class));
        assertThat(
                probes,
                is(
                        equalTo(
                                List.of(
                                        "bar",
                                        "bar' AND '1'='2' -- ",
                                        "bar' AND '1'='1' -- ",
                                        "bar' AND '2'='2' -- "))));
    }

    @Test
    void shouldKeepALessDataSqlAlertWhenBothTrueConditionsGetTheOriginalPage() throws Exception {
        // Given: SQL, where AND 1=2 shows no rows and both true conditions show the original's.
        answerByPassword(value -> value.contains("'1'='2'") ? "<p>none</p>" : "<p>foo</p>");
        // When
        raiseLessData();
        // Then
        verify(parent).alertFound(any(Alert.class));
        assertThat(probes.size(), is(equalTo(4)));
    }

    /** Answers each request by the X-Original-URL it carries, following redirects as the rule. */
    private void answerByOriginalUrl(java.util.function.Function<String, String> responseOf)
            throws IOException {
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage probe = invocation.getArgument(0);
                            String path = probe.getRequestHeader().getHeader("X-Original-URL");
                            probes.add(path);
                            String[] response = responseOf.apply(path).split("\n", 2);
                            probe.setResponseHeader(
                                    new HttpResponseHeader(
                                            response[0] + "\r\nContent-Type: text/html\r\n"));
                            probe.setResponseBody(response[1]);
                            return null;
                        })
                .when(sender)
                .sendAndReceive(
                        any(HttpMessage.class),
                        org.mockito.ArgumentMatchers
                                .<org.zaproxy.zap.network.HttpRequestConfig>any());
    }

    /** Raises a Bypassing 403 alert on the site's root with X-Original-URL: /admin. */
    private void raiseHeaderBypass() throws Exception {
        AbstractPlugin plugin = PluginTestUtils.createAbstractPlugin(40038);
        plugin.init(new HttpMessage(new URI("http://shop.example/admin", true)), parent);
        HttpMessage message = new HttpMessage(new URI("http://shop.example/", true));
        message.getRequestHeader().setHeader("x-original-url", "/admin");
        message.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
        message.setResponseBody("<p>Home</p>");
        plugin.newAlert()
                .setAttack("x-original-url: /admin")
                .setOtherInfo("http://shop.example/admin")
                .setMessage(message)
                .raise();
    }

    @Test
    void shouldDropAHeaderBypassWhenTheSiteIgnoresTheHeader() throws Exception {
        // Given
        answerByOriginalUrl(path -> "HTTP/1.1 200 OK\n<p>Home</p>");
        // When
        raiseHeaderBypass();
        // Then
        verify(parent, never()).alertFound(any(Alert.class));
        assertThat(probes, is(equalTo(List.of("/admin", "/nqzva"))));
    }

    @Test
    void shouldKeepAHeaderBypassWhenTheSiteServesTheHeadersPath() throws Exception {
        // Given
        answerByOriginalUrl(
                path ->
                        "/admin".equals(path)
                                ? "HTTP/1.1 200 OK\n<p>Admin console</p>"
                                : "HTTP/1.1 404 Not Found\n<p>No such page</p>");
        // When
        raiseHeaderBypass();
        // Then
        verify(parent).alertFound(any(Alert.class));
        assertThat(probes, is(equalTo(List.of("/admin", "/nqzva"))));
    }

    @Test
    void shouldKeepAHeaderBypassWhenTheControlCannotBeSent() throws Exception {
        // Given
        doThrow(new IOException("reset"))
                .when(sender)
                .sendAndReceive(
                        any(HttpMessage.class),
                        org.mockito.ArgumentMatchers
                                .<org.zaproxy.zap.network.HttpRequestConfig>any());
        // When
        raiseHeaderBypass();
        // Then
        verify(parent).alertFound(any(Alert.class));
    }

    /**
     * A SQL injection rule that raises one alert of its boolean check on the parameter it scans.
     */
    private static class RaisingRule extends AbstractAppParamPlugin {
        private final org.zaproxy.zap.extension.ascan.VariantFactory factory;
        private final String attack;
        private final String attached;
        private final String otherInfo;
        private final int id;

        RaisingRule(
                org.zaproxy.zap.extension.ascan.VariantFactory factory,
                String attack,
                String attached,
                String otherInfo) {
            this(factory, attack, attached, otherInfo, 40018);
        }

        RaisingRule(
                org.zaproxy.zap.extension.ascan.VariantFactory factory,
                String attack,
                String attached,
                String otherInfo,
                int id) {
            this.factory = factory;
            this.attack = attack;
            this.attached = attached;
            this.otherInfo = otherInfo;
            this.id = id;
        }

        @Override
        org.zaproxy.zap.extension.ascan.VariantFactory getVariantFactory() {
            return factory;
        }

        @Override
        public void scan(HttpMessage msg, String param, String value) {
            HttpMessage attackMessage = getNewMsg();
            setParameter(attackMessage, param, attached);
            try {
                attackMessage.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
            } catch (org.parosproxy.paros.network.HttpMalformedHeaderException e) {
                throw new IllegalStateException(e);
            }
            attackMessage.setResponseBody("<p>foo</p>");
            newAlert()
                    .setParam(param)
                    .setAttack(attack)
                    .setOtherInfo(otherInfo)
                    .setMessage(attackMessage)
                    .raise();
        }

        @Override
        public int getId() {
            return id;
        }

        @Override
        public String getName() {
            return "SQL Injection";
        }

        @Override
        public String getDescription() {
            return "";
        }

        @Override
        public int getCategory() {
            return 0;
        }

        @Override
        public String getSolution() {
            return "";
        }

        @Override
        public String getReference() {
            return "";
        }

        @Override
        public void init() {}
    }

    @Test
    void shouldRefreshTheAntiCsrfTokensOfTheComparisonRequests() throws Exception {
        // Given: the scan handles anti-CSRF tokens, as the rule's own requests had them refreshed.
        answerLogin("<p>No results</p>", "<p>foo</p><p>admin</p>");
        org.zaproxy.zap.extension.anticsrf.ExtensionAntiCSRF antiCsrf =
                mock(org.zaproxy.zap.extension.anticsrf.ExtensionAntiCSRF.class);
        given(
                        extensionLoader.getExtension(
                                org.zaproxy.zap.extension.anticsrf.ExtensionAntiCSRF.class))
                .willReturn(antiCsrf);
        given(parent.handleAntiCsrfTokens()).willReturn(true);
        // When
        raiseMoreData();
        // Then
        verify(antiCsrf, org.mockito.Mockito.times(2))
                .regenerateAntiCsrfToken(any(HttpMessage.class), any(), any(), eq(false));
        assertThat(probes.size(), is(equalTo(2)));
        verify(parent).alertFound(any(Alert.class));
    }

    @Test
    void shouldKeepAMoreDataSqlAlertWhenTheComparisonCannotBeSent() throws Exception {
        // Given
        doThrow(new IOException("reset"))
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
        // When
        raiseMoreData();
        // Then
        verify(parent).alertFound(any(Alert.class));
    }
}
