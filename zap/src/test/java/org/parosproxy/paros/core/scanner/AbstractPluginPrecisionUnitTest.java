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
package org.parosproxy.paros.core.scanner;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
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
}
