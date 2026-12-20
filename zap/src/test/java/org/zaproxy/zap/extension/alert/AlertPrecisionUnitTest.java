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
package org.zaproxy.zap.extension.alert;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.BDDMockito.given;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.utils.Stats;

class AlertPrecisionUnitTest extends WithConfigsTest {

    private static final String STATUS_500 = "HTTP/1.1 500 Internal Server Error";
    private static final String GENERIC_500 =
            "<html><body><h1>Error</h1><p>Something went wrong. Please try again.</p></body></html>";

    private final List<String> scanned = new ArrayList<>();
    private Boolean verdict;

    @BeforeEach
    void setUp() {
        AlertPrecision.resetApplicationErrors();
        verdict = Boolean.FALSE;
        AlertPrecision.setLibraryScanner(
                message -> {
                    scanned.add(message.getRequestHeader().getURI().toString());
                    return verdict;
                });
    }

    @AfterEach
    void tearDown() {
        AlertPrecision.setLibraryScanner(null);
        AlertPrecision.resetApplicationErrors();
    }

    private static HttpMessage message(String url, String status, String fields, String body)
            throws Exception {
        HttpMessage message = new HttpMessage(new URI(url, true));
        message.setResponseHeader(new HttpResponseHeader(status + "\r\n" + fields));
        message.setResponseBody(body);
        message.getResponseHeader().setContentLength(message.getResponseBody().length());
        return message;
    }

    private static Alert alert(int pluginId, String alertRef, HttpMessage message) {
        Alert alert = new Alert(pluginId);
        if (alertRef != null) {
            alert.setAlertRef(alertRef);
        }
        alert.setMessage(message);
        alert.setUri(message.getRequestHeader().getURI().toString());
        return alert;
    }

    private static HttpMessage page(String status, String body) throws Exception {
        return message(
                "http://shop.example/contacts/view", status, "Content-Type: text/html\r\n", body);
    }

    private static Alert controlled(int pluginId, String param, String attack) {
        Alert alert = new Alert(pluginId);
        alert.setParam(param);
        alert.setAttack(attack);
        return alert;
    }

    @Test
    void shouldControlAFileInclusionAlertWithALookalikeOfItsFileName() {
        assertThat(
                AlertPrecision.control(controlled(43, "contact", "view")),
                is(equalTo(new AlertPrecision.ControlPair("contact", "view", "contact", "ivrj"))));
    }

    @Test
    void shouldKeepTheShapeOfALookalike() {
        assertThat(
                AlertPrecision.lookalike("../WEB-INF/web2.xml"),
                is(equalTo("../JRO-VAS/jro7.kzy")));
    }

    @Test
    void shouldNotControlAFileInclusionAlertWhoseValueHasNoLetterOrDigit() {
        assertThat(AlertPrecision.control(controlled(43, "contact", "../")), is(nullValue()));
    }

    @Test
    void shouldControlAMongoOperatorAlertWithAnOperatorMongoDbDoesNotHave() {
        assertThat(
                AlertPrecision.control(controlled(40033, "contact", "contact[$gt]")),
                is(
                        equalTo(
                                new AlertPrecision.ControlPair(
                                        "contact[$gt]", "0", "contact[$nx]", "0"))));
        assertThat(
                AlertPrecision.control(controlled(40033, "contact", "contact[$ne]")).attackValue(),
                is(equalTo("")));
    }

    @Test
    void shouldNotControlOtherMongoAlertsOrOtherRules() {
        // The rule's error and JSON checks, an attack on another name, and another rule.
        assertThat(AlertPrecision.control(controlled(40033, "contact", "'")), is(nullValue()));
        assertThat(
                AlertPrecision.control(controlled(40033, "contact", "other[$ne]")),
                is(nullValue()));
        assertThat(
                AlertPrecision.control(controlled(40033, "contact", "contact[$where]")),
                is(nullValue()));
        assertThat(AlertPrecision.control(controlled(40018, "contact", "view")), is(nullValue()));
        assertThat(AlertPrecision.control(controlled(43, "", "view")), is(nullValue()));
    }

    @Test
    void shouldKeepAControlledAlertWhoseControlGetsAnotherStatusOrPage() throws Exception {
        Alert alert = controlled(43, "contact", "view");
        AlertPrecision.ControlPair control = AlertPrecision.control(alert);
        HttpMessage attack = page("HTTP/1.1 200 OK", "<p>view</p>");
        assertThat(
                AlertPrecision.dropAfterControl(
                        alert, control, attack, page("HTTP/1.1 404 Not Found", "<p>ivrj</p>")),
                is(false));
        assertThat(
                AlertPrecision.dropAfterControl(
                        alert, control, attack, page("HTTP/1.1 200 OK", "<p>other ivrj</p>")),
                is(false));
        assertThat(AlertPrecision.dropAfterControl(alert, control, attack, null), is(false));
        assertThat(
                AlertPrecision.dropAfterControl(
                        alert, control, attack, page("HTTP/1.1 200 OK", "<p>ivrj</p>")),
                is(true));
    }

    private static Alert applicationError(String status, String evidence, String body)
            throws Exception {
        HttpMessage message =
                message("http://shop.example/cart", status, "Content-Type: text/html\r\n", body);
        Alert alert = alert(AlertPrecision.APPLICATION_ERROR, null, message);
        alert.setEvidence(evidence);
        return alert;
    }

    // Application Error Disclosure

    @ParameterizedTest
    @ValueSource(
            strings = {
                GENERIC_500,
                "",
                "Internal Server Error",
                "<center><h1>500 Internal Server Error</h1></center><hr><center>nginx</center>",
                "{\"error\":\"internal\",\"status\":500}",
                "<h1>Whitelabel Error Page</h1><div>There was an unexpected error (type=Internal Server Error, status=500).</div>",
                "<h1>Server Error (500)</h1>",
                "We're sorry, but something went wrong."
            })
    void shouldDropBareStatus500WithoutErrorDetail(String body) throws Exception {
        assertThat(AlertPrecision.drop(applicationError(STATUS_500, STATUS_500, body)), is(true));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                // Java
                "<pre>java.lang.NullPointerException: Cannot invoke \"String.length()\"\n\tat com.example.shop.CartServlet.doGet(CartServlet.java:42)</pre>",
                "<pre>\tat org.example.Cart.total(Cart.kt:7)</pre>",
                "{\"timestamp\":\"2026-12-10\",\"trace\":\"jakarta.servlet.ServletException: boom\"}",
                // .NET
                "<h1>Server Error in '/' Application.</h1><h2><i>Object reference not set to an instance of an object.</i></h2>",
                "[NullReferenceException: Object reference not set]\n   at Shop.Cart.Total() in C:\\src\\Cart.cs:line 12",
                "System.InvalidOperationException: Sequence contains no elements",
                // Python, including Werkzeug's and Django's HTML pages
                "Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 12, in cart\nIndexError",
                "<h2 class=\"traceback\">Traceback <em>(most recent call last)</em></h2>",
                "<textarea>Traceback (most recent call last):\n  File &quot;/usr/lib/python3/django.py&quot;, line 47, in inner</textarea>",
                // PHP
                "<b>Fatal error</b>:  Uncaught Exception: cart missing in /var/www/html/cart.php:17\nStack trace:\n#0 {main}\n  thrown in <b>/var/www/html/cart.php</b> on line <b>17</b>",
                "PHP Warning:  Undefined variable $cart in /var/www/html/cart.php on line 9",
                // Node.js, as Express shows it in HTML and as a JSON error body escapes it
                "<pre>TypeError: Cannot read properties of undefined (reading 'id')<br> &nbsp; &nbsp;at /app/routes/cart.js:12:15<br> &nbsp; &nbsp;at Layer.handle [as handle_request] (/app/node_modules/express/lib/router/layer.js:95:5)</pre>",
                "{\"error\":{\"message\":\"boom\",\"stack\":\"Error: boom\\n    at Object.<anonymous> (\\/app\\/server.js:3:9)\"}}",
                "Error: boom\n    at C:\\app\\server.js:3:9",
                // Ruby, Go, Perl, classic ASP
                "app/controllers/carts_controller.rb:12:in `show'",
                "panic: runtime error: index out of range\n\ngoroutine 1 [running]:\nmain.main()",
                "Can't locate object method \"total\" at /srv/cgi-bin/cart.pl line 31.",
                "Microsoft VBScript runtime error '800a000d'"
            })
    void shouldKeepStatus500ThatShowsErrorDetail(String body) throws Exception {
        assertThat(AlertPrecision.drop(applicationError(STATUS_500, STATUS_500, body)), is(false));
    }

    @Test
    void shouldKeepStatus500WithAPatternOfTheRulesOwnList() throws Exception {
        // Given the rule's own list in the home directory, as the passive rules add-on installs it
        Path xml = Paths.get(Constant.getZapHome(), "xml", "application_errors.xml");
        Files.createDirectories(xml.getParent());
        Files.writeString(
                xml,
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Patterns>"
                        + "<Pattern type=\"string\">ERROR: parser: parse error at or near</Pattern>"
                        + "</Patterns>",
                StandardCharsets.UTF_8);
        try {
            // When / Then
            assertThat(
                    AlertPrecision.drop(
                            applicationError(
                                    STATUS_500,
                                    STATUS_500,
                                    "<p>ERROR: parser: parse error at or near \"x\"</p>")),
                    is(false));
            assertThat(
                    AlertPrecision.drop(applicationError(STATUS_500, STATUS_500, GENERIC_500)),
                    is(true));
        } finally {
            Files.delete(xml);
        }
    }

    @Test
    void shouldKeepPatternMatchesOnOtherStatuses() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        applicationError(
                                "HTTP/1.1 200 OK",
                                "Internal Server Error",
                                "<p>Internal Server Error</p>")),
                is(false));
    }

    @Test
    void shouldKeepStatus500WhenTheEvidenceIsNotTheStatusLine() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        applicationError(STATUS_500, "Internal Server Error", GENERIC_500)),
                is(false));
    }

    @Test
    void shouldDropParentDirectoryOnADirectoryListing() throws Exception {
        String apache =
                "<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1>"
                        + "<a href=\"../\">Parent Directory</a></body></html>";
        String iis =
                "<html><body><pre><A HREF=\"/\">[To Parent Directory]</A><br><br>"
                        + " 1/1/2026 <A HREF=\"/a.txt\">a.txt</A></pre>Parent Directory</body></html>";
        assertThat(
                AlertPrecision.drop(
                        applicationError("HTTP/1.1 200 OK", "Parent Directory", apache)),
                is(true));
        assertThat(
                AlertPrecision.drop(applicationError("HTTP/1.1 200 OK", "Parent Directory", iis)),
                is(true));
    }

    @Test
    void shouldKeepParentDirectoryOutsideADirectoryListing() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        applicationError(
                                "HTTP/1.1 200 OK",
                                "Parent Directory",
                                "<p>Parent Directory not writable: /var/www/uploads</p>")),
                is(false));
    }

    @Test
    void shouldCheckAHugeGenericBodyQuickly() throws Exception {
        String huge = "<p>" + "Nothing went wrong here, just text. ".repeat(60_000) + "</p>";
        long start = System.nanoTime();
        boolean dropped = AlertPrecision.drop(applicationError(STATUS_500, STATUS_500, huge));
        long millis = (System.nanoTime() - start) / 1_000_000;
        assertThat(dropped, is(true));
        assertThat(millis, is(lessThan(5_000L)));
        assertThat(
                AlertPrecision.drop(
                        applicationError(
                                STATUS_500,
                                STATUS_500,
                                huge + "<pre>\tat com.example.A.b(A.java:1)</pre>")),
                is(false));
    }

    // Cross-domain wildcards on fonts

    @ParameterizedTest
    @ValueSource(
            strings = {
                "font/woff",
                "font/woff2",
                "font/ttf; charset=binary",
                "FONT/OTF",
                "application/font-woff",
                "application/font-woff2",
                "application/x-font-ttf",
                "application/vnd.ms-fontobject"
            })
    void shouldDropWildcardOnAFont(String type) throws Exception {
        HttpMessage font =
                message(
                        "http://cdn.example/f.woff",
                        "HTTP/1.1 200 OK",
                        "Content-Type: " + type + "\r\nAccess-Control-Allow-Origin: *\r\n",
                        "wOFF");
        assertThat(AlertPrecision.drop(alert(AlertPrecision.CROSS_DOMAIN, null, font)), is(true));
        assertThat(
                AlertPrecision.drop(alert(AlertPrecision.CORS, AlertPrecision.CORS_WILDCARD, font)),
                is(true));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "application/json",
                "text/html",
                "text/csv",
                "application/octet-stream",
                "image/svg+xml",
                "text/plain; note=font/woff"
            })
    void shouldKeepWildcardOnOtherContent(String type) throws Exception {
        HttpMessage data =
                message(
                        "http://intranet.example/fonts/list.json",
                        "HTTP/1.1 200 OK",
                        "Content-Type: " + type + "\r\nAccess-Control-Allow-Origin: *\r\n",
                        "{}");
        assertThat(AlertPrecision.drop(alert(AlertPrecision.CROSS_DOMAIN, null, data)), is(false));
        assertThat(
                AlertPrecision.drop(alert(AlertPrecision.CORS, AlertPrecision.CORS_WILDCARD, data)),
                is(false));
    }

    @Test
    void shouldKeepWildcardOnAFontWithoutAContentType() throws Exception {
        HttpMessage font =
                message(
                        "http://cdn.example/f.woff",
                        "HTTP/1.1 200 OK",
                        "Access-Control-Allow-Origin: *\r\n",
                        "wOFF");
        assertThat(AlertPrecision.drop(alert(AlertPrecision.CROSS_DOMAIN, null, font)), is(false));
    }

    @Test
    void shouldKeepAlertsOnAFontWhoseFieldIsNotTheWildcard() throws Exception {
        HttpMessage font =
                message(
                        "http://cdn.example/f.woff",
                        "HTTP/1.1 200 OK",
                        "Content-Type: font/woff\r\nAccess-Control-Allow-Origin: http://evil.example\r\n",
                        "wOFF");
        assertThat(AlertPrecision.drop(alert(AlertPrecision.CROSS_DOMAIN, null, font)), is(false));
        assertThat(
                AlertPrecision.drop(alert(AlertPrecision.CORS, AlertPrecision.CORS_WILDCARD, font)),
                is(false));
    }

    @Test
    void shouldKeepOtherCorsAlertsOnAFont() throws Exception {
        HttpMessage font =
                message(
                        "http://cdn.example/f.woff",
                        "HTTP/1.1 200 OK",
                        "Content-Type: font/woff\r\nAccess-Control-Allow-Origin: http://evil.example\r\n"
                                + "Access-Control-Allow-Credentials: true\r\n",
                        "wOFF");
        assertThat(AlertPrecision.drop(alert(AlertPrecision.CORS, "40040-3", font)), is(false));
        assertThat(AlertPrecision.drop(alert(AlertPrecision.CORS, "40040-1", font)), is(false));
    }

    // Private addresses that are version numbers

    private static Alert privateAddress(String body, String... listed) throws Exception {
        HttpMessage page =
                message(
                        "http://router.example/status",
                        "HTTP/1.1 200 OK",
                        "Content-Type: text/html\r\n",
                        body);
        Alert alert = alert(AlertPrecision.PRIVATE_ADDRESS, null, page);
        alert.setOtherInfo(String.join("\n", listed) + "\n");
        alert.setEvidence(listed[0]);
        return alert;
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "<p>Firmware release 10.4.1.2 is out.</p>",
                "<p>Version: 10.2.0.1</p>",
                "<tr><th>Version</th><td>10.2.0.1</td></tr>",
                "<p>Build&nbsp;10.2.0.1</p>",
                "<p>version 10.2.0.1, and again in RELEASE 10.2.0.1</p>",
                "{\"name\": \"router\", \"version\": \"10.2.0.1\"}",
                "<firmware version='10.2.0.1'/>"
            })
    void shouldDropAddressesThatAreVersions(String body) throws Exception {
        String address = body.contains("10.4.1.2") ? "10.4.1.2" : "10.2.0.1";
        assertThat(AlertPrecision.drop(privateAddress(body, address)), is(true));
    }

    @Test
    void shouldKeepAnAddressNearAVersionWordThatIsNotBeforeIt() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        privateAddress("<p>Build 1.4 deployed to 10.0.0.7</p>", "10.0.0.7")),
                is(false));
        assertThat(
                AlertPrecision.drop(
                        privateAddress("<p>Server 10.0.0.5 runs version 2.1</p>", "10.0.0.5")),
                is(false));
    }

    @Test
    void shouldKeepAnAddressInAFieldThatIsNotAVersion() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        privateAddress(
                                "{\"version\": \"1.0\", \"host\": \"10.0.0.5\"}", "10.0.0.5")),
                is(false));
    }

    @Test
    void shouldKeepAnAddressThatIsAVersionInOnePlaceOnly() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        privateAddress(
                                "<p>Release 10.4.1.2</p><p>Helpdesk: 10.4.1.2</p>", "10.4.1.2")),
                is(false));
        assertThat(
                AlertPrecision.drop(
                        privateAddress(
                                "<p>Release 10.4.1.2</p><p>Helpdesk: 10.0.0.5</p>",
                                "10.4.1.2",
                                "10.0.0.5")),
                is(false));
    }

    @Test
    void shouldKeepAddressesWithPortsOrCloudHostNames() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        privateAddress("<p>Version 10.1.2.3:8080</p>", "10.1.2.3:8080")),
                is(false));
        assertThat(
                AlertPrecision.drop(privateAddress("<p>release ip-10-0-0-5</p>", "ip-10-0-0-5")),
                is(false));
        assertThat(
                AlertPrecision.drop(privateAddress("<p>nothing here</p>", "10.9.9.9")), is(false));
    }

    // Error details in time linear in the body

    @ParameterizedTest
    @ValueSource(
            strings = {
                "PHP Warning:  Undefined variable $cart in /var/www/html/cart.php on line 9",
                "<b>Warning</b>:  Undefined variable $cart in <b>/var/www/html/cart.php</b> on line <b>9</b><br />",
                "<b>Fatal error</b>:  Uncaught Error in <b>C:\\xampp\\htdocs\\shop\\cart.php</b> on line <b>17</b>",
                "Notice: Undefined index: id in /srv/app/my in box/view.php on line 3",
                "Deprecated:  in /a.php on line 1",
                "Parse error:\nsyntax error, unexpected '}' in /var/www/html/a.php on line 12",
                "<p>x</p><p>Warning: fopen(/etc/x): failed to open stream in /var/www/a.php on line 4</p><p>y</p>",
                "{\"error\":\"Warning: Division by zero in \\/var\\/www\\/calc.php on line 7\"}"
            })
    void shouldFindPhpErrors(String body) {
        assertThat(AlertPrecision.showsErrorDetail(body), is(true));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                // No PHP error word, no file, no line number, or the parts on different lines.
                "The item is in /var/www/html/cart.php on line 9",
                "Warning: the order is on line 9 of the form",
                "Warning: see the notes in the manual on line nine",
                "Warning: something failed\nlook in /var/www/a.php on line 4",
                "Warning: failed in <a href=x>/var/www/a.php</a> on line 4",
                "Warnings in /var/www/a.php on line 4",
                "Warning: in  on line 4",
                "Warning: failed in  on line 4",
                "Warning: failed in <b></b> on line 4"
            })
    void shouldNotTakeOtherTextForAPhpError(String body) {
        assertThat(AlertPrecision.showsPhpError(body), is(false));
    }

    @Test
    void shouldBoundTheFileAndMessageOfAPhpError() {
        String start = "Warning: ";
        String end = " on line 4";
        assertThat(
                AlertPrecision.showsPhpError(
                        start + "m".repeat(690) + " in /" + "f".repeat(299) + end),
                is(true));
        assertThat(
                AlertPrecision.showsPhpError(start + "m".repeat(701) + " in /a.php" + end),
                is(false));
        assertThat(
                AlertPrecision.showsPhpError(start + "m in /" + "f".repeat(300) + end), is(false));
    }

    private static void assertChecksQuickly(String what, String body) {
        boolean[] detail = new boolean[1];
        org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                java.time.Duration.ofSeconds(4),
                () -> detail[0] = AlertPrecision.showsErrorDetail(body),
                what);
        assertThat(what, detail[0], is(false));
    }

    @Test
    void shouldReadAHostileBodyInLinearTime() {
        // Each took from seconds to a stack overflow with one megabyte, before the patterns
        // were made linear: a site decides what a status 500 carries.
        int mb = 1 << 20;
        assertChecksQuickly(
                "PHP words and \" in \" without a line",
                "Warning: in in in in in in in in in in ".repeat(mb / 39));
        assertChecksQuickly(
                "PHP errors that end in markup",
                "Warning: x in y in <z on line 1 ".repeat(mb / 32));
        assertChecksQuickly("\" on line \" without a file", " on line 1".repeat(mb / 10));
        assertChecksQuickly("a long dotted name after at", "at " + "a.".repeat(mb / 2));
        assertChecksQuickly("a chain of java.", "java.".repeat(mb / 5));
        assertChecksQuickly("a long path", "a/".repeat(3 * mb / 2));
        assertChecksQuickly("a long word", "a".repeat(mb));
        assertChecksQuickly("System. and a long name", "System." + "a.".repeat(mb / 2));
        assertChecksQuickly("at and spaces", "at a b c /x:1 ".repeat(mb / 14));
    }

    @Test
    void shouldKeepAnAlertWhenACheckOverflowsTheStack() throws Exception {
        // A check that fails, by an exception or by a stack overflow, keeps the alert.
        Alert alert =
                new Alert(AlertPrecision.APPLICATION_ERROR) {
                    @Override
                    public String getEvidence() {
                        throw new StackOverflowError();
                    }
                };
        alert.setMessage(
                message(
                        "http://shop.example/cart",
                        STATUS_500,
                        "Content-Type: text/html\r\n",
                        "x"));
        assertThat(AlertPrecision.drop(alert), is(false));
    }

    // SQL injection on an XPath error

    private static Alert sqlInjection(String status, String evidence, String body)
            throws Exception {
        HttpMessage page =
                message(
                        "http://dir.example/user?user=%27",
                        status, "Content-Type: text/html\r\n", body);
        Alert alert = alert(AlertPrecision.SQL_INJECTION, null, page);
        alert.setEvidence(evidence);
        alert.setAttack("'");
        alert.setParam("user");
        return alert;
    }

    @Test
    void shouldDropSqlStatus500ThatIsAnXPathError() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        sqlInjection(
                                STATUS_500,
                                STATUS_500,
                                "<b>Warning</b>: SimpleXMLElement::xpath(): Invalid predicate")),
                is(true));
        assertThat(
                AlertPrecision.drop(
                        sqlInjection(
                                STATUS_500,
                                STATUS_500,
                                "javax.xml.xpath.XPathExpressionException: XPathException")),
                is(true));
    }

    @Test
    void shouldKeepSqlStatus500ThatMentionsSql() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        sqlInjection(
                                STATUS_500,
                                STATUS_500,
                                "SQLSTATE[HY000]: XPathException in the export step")),
                is(false));
        assertThat(
                AlertPrecision.drop(
                        sqlInjection(
                                STATUS_500,
                                STATUS_500,
                                "Microsoft OLE DB Provider for ODBC Drivers error '80004005'")),
                is(false));
        assertThat(
                AlertPrecision.drop(sqlInjection(STATUS_500, STATUS_500, GENERIC_500)), is(false));
    }

    @Test
    void shouldKeepSqlAlertsThatAreNotTheBareStatus500() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        sqlInjection(
                                "HTTP/1.1 200 OK",
                                "SimpleXMLElement::xpath()",
                                "SimpleXMLElement::xpath()")),
                is(false));
        assertThat(
                AlertPrecision.drop(
                        sqlInjection(
                                STATUS_500,
                                "near \"'\": syntax error",
                                "SimpleXMLElement::xpath()")),
                is(false));
    }

    // Vulnerable libraries read from minified file names

    private Alert library(String url, String evidence) throws Exception {
        HttpMessage script =
                message(
                        url,
                        "HTTP/1.1 200 OK",
                        "Content-Type: text/javascript\r\n",
                        "//! moment.js\n//! version : 2.31.0\n");
        Alert alert = alert(AlertPrecision.VULNERABLE_LIBRARY, null, script);
        alert.setEvidence(evidence);
        return alert;
    }

    @Test
    void shouldAskRetireAgainWithoutTheMinifiedSuffix() throws Exception {
        // Given the add-on finds nothing once the suffix is gone
        verdict = Boolean.FALSE;
        // When / Then
        assertThat(
                AlertPrecision.drop(
                        library(
                                "http://shop.example/static/moment-2.31.0.min.js?v=3",
                                "moment-2.31.0.min.js")),
                is(true));
        assertThat(
                AlertPrecision.drop(
                        library(
                                "http://shop.example/static/jszip-3.8.0-min.js",
                                "jszip-3.8.0-min.js")),
                is(true));
        assertThat(
                scanned,
                contains(
                        "http://shop.example/static/moment-2.31.0.js?v=3",
                        "http://shop.example/static/jszip-3.8.0.js"));
    }

    @Test
    void shouldKeepALibraryStillVulnerableOrUnknownWithoutTheSuffix() throws Exception {
        verdict = Boolean.TRUE;
        assertThat(
                AlertPrecision.drop(
                        library(
                                "http://shop.example/static/moment-2.18.1.min.js",
                                "moment-2.18.1.min.js")),
                is(false));
        verdict = null;
        assertThat(
                AlertPrecision.drop(
                        library(
                                "http://shop.example/static/moment-2.31.0.min.js",
                                "moment-2.31.0.min.js")),
                is(false));
    }

    @Test
    void shouldNotAskRetireForVersionsNotReadFromAMinifiedFileName() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        library(
                                "http://cdn.example/moment.js/2.18.1/moment.min.js",
                                "/moment.js/2.18.1/moment.min.js")),
                is(false));
        assertThat(
                AlertPrecision.drop(
                        library("http://cdn.example/js/moment-2.18.1.js", "moment-2.18.1.js")),
                is(false));
        assertThat(
                AlertPrecision.drop(
                        library("http://cdn.example/js/app.min.js", "version : 2.18.1")),
                is(false));
        assertThat(scanned, is(empty()));
    }

    @Test
    void shouldRenameAnEscapedFileName() throws Exception {
        AlertPrecision.drop(
                library(
                        "http://shop.example/static%20files/moment-2.31.0.min.js",
                        "moment-2.31.0.min.js"));
        assertThat(scanned, contains("http://shop.example/static%20files/moment-2.31.0.js"));
    }

    // Redirects to the value

    private static HttpMessage redirect(int status, String location) throws Exception {
        String field = location == null ? "" : "Location: " + location + "\r\n";
        return message(
                "http://shop.example/open-redirect/location?next=location",
                "HTTP/1.1 " + status + " Found",
                field + "Content-Length: 0\r\n",
                "");
    }

    @Test
    void shouldFindRedirectsToTheValue() throws Exception {
        assertThat(
                AlertPrecision.redirectsToValue(redirect(302, "location"), "location"), is(true));
        assertThat(
                AlertPrecision.redirectsToValue(
                        redirect(303, "/open-redirect/location"), "location"),
                is(true));
        assertThat(
                AlertPrecision.redirectsToValue(redirect(301, "\\location"), "\\location"),
                is(true));
        assertThat(
                AlertPrecision.redirectsToValue(
                        redirect(307, "http://shop.example/a%2Flocation?x=1#y"), "/location"),
                is(true));
    }

    @Test
    void shouldNotFindRedirectsElsewhere() throws Exception {
        assertThat(
                AlertPrecision.redirectsToValue(
                        redirect(302, "/canonical?name=location"), "location"),
                is(false));
        assertThat(
                AlertPrecision.redirectsToValue(redirect(302, "/relocation"), "location"),
                is(false));
        assertThat(
                AlertPrecision.redirectsToValue(redirect(200, "location"), "location"), is(false));
        assertThat(AlertPrecision.redirectsToValue(redirect(302, null), "location"), is(false));
        assertThat(AlertPrecision.redirectsToValue(redirect(302, "/"), "/"), is(false));
        assertThat(AlertPrecision.redirectsToValue(null, "location"), is(false));
    }

    @Test
    void shouldNeedAProbeOnlyForTheFileNameCheck() throws Exception {
        HttpMessage page = redirect(302, "location");
        Alert fileName = alert(AlertPrecision.PATH_TRAVERSAL, "6-5", page);
        fileName.setAttack("location");
        Alert matched = alert(AlertPrecision.PATH_TRAVERSAL, "6-1", page);
        matched.setAttack("/etc/passwd");
        assertThat(AlertPrecision.needsProbe(fileName), is(true));
        assertThat(AlertPrecision.needsProbe(matched), is(false));
        assertThat(AlertPrecision.dropAfterProbe(fileName, page), is(true));
        assertThat(AlertPrecision.dropAfterProbe(fileName, null), is(false));
    }

    // The option and the statistics

    @Test
    void shouldKeepEverythingWhenTurnedOff() throws Exception {
        Model.getSingleton()
                .getOptionsParam()
                .getConfig()
                .setProperty(AlertPrecision.ENABLED_KEY, false);
        HttpMessage page = redirect(302, "location");
        Alert fileName = alert(AlertPrecision.PATH_TRAVERSAL, "6-5", page);
        fileName.setAttack("location");
        assertThat(
                AlertPrecision.drop(applicationError(STATUS_500, STATUS_500, GENERIC_500)),
                is(false));
        assertThat(AlertPrecision.needsProbe(fileName), is(false));
    }

    @Test
    void shouldCountDroppedAlerts() throws Exception {
        InMemoryStats stats = new InMemoryStats();
        Stats.addListener(stats);
        try {
            AlertPrecision.drop(applicationError(STATUS_500, STATUS_500, GENERIC_500));
            AlertPrecision.drop(applicationError(STATUS_500, STATUS_500, GENERIC_500));
            assertThat(stats.count(AlertPrecision.STATS_PREFIX + "90022"), is(equalTo(2L)));
        } finally {
            Stats.removeListener(stats);
        }
    }

    @Test
    void shouldIgnoreOtherRulesAndAlertsWithoutAResponse() throws Exception {
        HttpMessage request =
                new HttpMessage(new HttpRequestHeader("GET / HTTP/1.1\r\nHost: a\r\n"));
        assertThat(
                AlertPrecision.drop(alert(AlertPrecision.APPLICATION_ERROR, null, request)),
                is(false));
        assertThat(
                AlertPrecision.drop(alert(10020, null, message("http://a/", STATUS_500, "", ""))),
                is(false));
    }

    // SQL injection's boolean check that got more data with OR 1=1

    private static final String MORE_DATA_NOTE =
            "Data was NOT returned for the original parameter.\nThe vulnerability was detected by"
                    + " successfully retrieving more data than originally returned, by manipulating"
                    + " the parameter.";

    private static final String LESS_DATA_NOTE =
            "Data was returned for the original parameter.\nThe vulnerability was detected by"
                    + " successfully restricting the data originally returned, by manipulating the"
                    + " parameter.";

    private static void sqlNotes() {
        given(Constant.messages.containsKey(AlertPrecision.SQL_MORE_DATA_NOTE)).willReturn(true);
        given(Constant.messages.getString(AlertPrecision.SQL_MORE_DATA_NOTE))
                .willReturn(MORE_DATA_NOTE);
        given(Constant.messages.containsKey(AlertPrecision.SQL_LESS_DATA_NOTE)).willReturn(true);
        given(Constant.messages.getString(AlertPrecision.SQL_LESS_DATA_NOTE))
                .willReturn(LESS_DATA_NOTE);
    }

    private static String lessDataInfo(String attack, String restricting) {
        return "The page results were successfully manipulated using the boolean conditions ["
                + attack
                + "] and ["
                + restricting
                + "]\nThe parameter value being modified was stripped from the HTML output for the"
                + " purposes of the comparison.\n"
                + LESS_DATA_NOTE;
    }

    private static Alert moreData(String otherInfo) throws Exception {
        return moreData(AlertPrecision.SQL_INJECTION, otherInfo);
    }

    private static Alert moreData(int pluginId, String otherInfo) throws Exception {
        HttpMessage page =
                message(
                        "http://shop.example/login?password=bar%27+OR+%271%27%3D%271%27+--+",
                        "HTTP/1.1 200 OK",
                        "Content-Type: text/html\r\n",
                        "<p>For query: SELECT ... rows: foo</p>");
        Alert alert = alert(pluginId, String.valueOf(pluginId), page);
        alert.setParam("password");
        alert.setAttack("bar' OR '1'='1' -- ");
        alert.setOtherInfo(otherInfo);
        return alert;
    }

    private static HttpMessage answer(String status, String body) throws Exception {
        return message("http://shop.example/login", status, "Content-Type: text/html\r\n", body);
    }

    /** The original request as recorded before the scan: a page without a title. */
    private static HttpMessage recorded() throws Exception {
        return answer("HTTP/1.1 200 OK", "<p>No results</p>");
    }

    @Test
    void shouldCompareTheOriginalWithAMoreDataSqlAlertOnly() throws Exception {
        sqlNotes();
        String booleanNote =
                "The page results were successfully manipulated using the boolean conditions"
                        + " [bar' OR '1'='1' -- ] and [bar' AND '1'='2' -- ]\n";
        assertThat(
                AlertPrecision.needsOriginalComparison(moreData(booleanNote + MORE_DATA_NOTE)),
                is(true));
        // Other checks of the rule are not compared.
        assertThat(
                AlertPrecision.needsOriginalComparison(
                        moreData("The original page results were successfully replicated")),
                is(false));
        assertThat(AlertPrecision.needsOriginalComparison(moreData(null)), is(false));
        assertThat(
                AlertPrecision.needsOriginalComparison(moreData(40019, MORE_DATA_NOTE)), is(false));
    }

    @Test
    void shouldNotCompareWhenTheRulesNoteIsUnknown() throws Exception {
        // No ascanrules messages loaded: the alert's shape cannot be told, so it is kept.
        assertThat(AlertPrecision.needsOriginalComparison(moreData(MORE_DATA_NOTE)), is(false));
    }

    @Test
    void shouldNotCompareWhenTheChecksAreOff() throws Exception {
        sqlNotes();
        Model.getSingleton()
                .getOptionsParam()
                .getConfig()
                .setProperty(AlertPrecision.ENABLED_KEY, false);
        assertThat(AlertPrecision.needsOriginalComparison(moreData(MORE_DATA_NOTE)), is(false));
    }

    @Test
    void shouldDropAMoreDataSqlAlertWhenTheOriginalNowGetsTheSamePage() throws Exception {
        // The page shows the query with the value, HTML-escaped as ESAPI does, and rows that
        // other requests put in the table since the rule's first request.
        HttpMessage original =
                answer(
                        "HTTP/1.1 200 OK",
                        "<p>For query: SELECT * FROM USERS WHERE PASSWORD=&#x27;bar&#x27;</p><p>foo</p>");
        HttpMessage attack =
                answer(
                        "HTTP/1.1 200 OK",
                        "<p>For query: SELECT * FROM USERS WHERE PASSWORD=&#x27;bar&#x27; OR"
                                + " &#x27;1&#x27;&#x3d;&#x27;1&#x27; -- &#x27;</p><p>foo</p>");
        Alert alert = moreData(MORE_DATA_NOTE);
        alert.setAttack("bar' OR '1'='1' -- ");
        assertThat(
                AlertPrecision.dropAfterComparison(
                        alert, recorded(), original, attack, "bar", null),
                is(true));
    }

    @Test
    void shouldKeepAMoreDataSqlAlertWhenTheAttackStillGetsMoreData() throws Exception {
        HttpMessage original = answer("HTTP/1.1 200 OK", "<p>No results</p>");
        HttpMessage attack = answer("HTTP/1.1 200 OK", "<p>foo</p><p>admin</p><p>guest</p>");
        Alert alert = moreData(MORE_DATA_NOTE);
        assertThat(
                AlertPrecision.dropAfterComparison(
                        alert, recorded(), original, attack, "bar", null),
                is(false));
    }

    @Test
    void shouldKeepAMoreDataSqlAlertWhenTheStatusesDifferOrARequestFailed() throws Exception {
        HttpMessage ok = answer("HTTP/1.1 200 OK", "<p>same</p>");
        HttpMessage error = answer("HTTP/1.1 500 Internal Server Error", "<p>same</p>");
        Alert alert = moreData(MORE_DATA_NOTE);
        assertThat(
                AlertPrecision.dropAfterComparison(alert, recorded(), ok, error, "bar", null),
                is(false));
        assertThat(
                AlertPrecision.dropAfterComparison(alert, recorded(), null, ok, "bar", null),
                is(false));
        assertThat(
                AlertPrecision.dropAfterComparison(alert, recorded(), ok, null, "bar", null),
                is(false));
    }

    @Test
    void shouldReadTheRestrictingValueOfALessDataSqlAlert() throws Exception {
        sqlNotes();
        Alert alert = moreData(lessDataInfo("bar' AND '1'='1' -- ", "bar' AND '1'='2' -- "));
        alert.setAttack("bar' AND '1'='1' -- ");
        assertThat(AlertPrecision.needsOriginalComparison(alert), is(true));
        assertThat(AlertPrecision.restrictingValue(alert), is(equalTo("bar' AND '1'='2' -- ")));
        // A more-data alert sends its own request again.
        assertThat(AlertPrecision.restrictingValue(moreData(MORE_DATA_NOTE)), is(equalTo(null)));
    }

    @Test
    void shouldNotCompareALessDataSqlAlertWhoseRestrictingValueCannotBeRead() throws Exception {
        sqlNotes();
        for (String otherInfo :
                List.of(
                        LESS_DATA_NOTE,
                        lessDataInfo("something else", "x' AND '1'='2"),
                        lessDataInfo("bar' AND '1'='1' -- ", "bar' AND '1'='1' -- "),
                        "using [bar' AND '1'='1' -- ] and\n[split] " + LESS_DATA_NOTE)) {
            Alert alert = moreData(otherInfo);
            alert.setAttack("bar' AND '1'='1' -- ");
            assertThat(otherInfo, AlertPrecision.restrictingValue(alert), is(equalTo(null)));
            assertThat(otherInfo, AlertPrecision.needsOriginalComparison(alert), is(false));
        }
    }

    @Test
    void shouldDropALessDataSqlAlertWhenTheRestrictingValueNowGetsTheSamePage() throws Exception {
        HttpMessage original = answer("HTTP/1.1 200 OK", "<p>Query: &#x27;bar&#x27;</p><p>foo</p>");
        HttpMessage restricted =
                answer(
                        "HTTP/1.1 200 OK",
                        "<p>Query: &#x27;bar&#x27; AND &#x27;1&#x27;&#x3d;&#x27;2&#x27; --"
                                + " &#x27;</p><p>foo</p>");
        Alert alert = moreData(LESS_DATA_NOTE);
        alert.setAttack("bar' AND '1'='1' -- ");
        assertThat(
                AlertPrecision.dropAfterComparison(
                        alert, recorded(), original, restricted, "bar", "bar' AND '1'='2' -- "),
                is(true));
    }

    @Test
    void shouldKeepALessDataSqlAlertWhenTheRestrictingValueStillShowsLess() throws Exception {
        HttpMessage original = answer("HTTP/1.1 200 OK", "<p>foo</p><p>admin</p>");
        HttpMessage restricted = answer("HTTP/1.1 200 OK", "<p>No results</p>");
        Alert alert = moreData(LESS_DATA_NOTE);
        alert.setAttack("bar' AND '1'='1' -- ");
        assertThat(
                AlertPrecision.dropAfterComparison(
                        alert, recorded(), original, restricted, "bar", "bar' AND '1'='2' -- "),
                is(false));
    }

    @Test
    void shouldKeepASqlAlertWhenTheOriginalNoLongerGetsTheSameKindOfPage() throws Exception {
        // The session ended, or the scanner was blocked: both requests get the same other page.
        Alert alert = moreData(MORE_DATA_NOTE);
        HttpMessage recorded =
                answer("HTTP/1.1 200 OK", "<html><title>Orders</title><p>No results</p></html>");
        String signIn = "<html><title>Sign in</title><form>...</form></html>";
        assertThat(
                AlertPrecision.dropAfterComparison(
                        alert,
                        recorded,
                        answer("HTTP/1.1 200 OK", signIn),
                        answer("HTTP/1.1 200 OK", signIn),
                        "bar",
                        null),
                is(false));
        String blocked = "<html><title>Orders</title><p>Too many requests</p></html>";
        assertThat(
                AlertPrecision.dropAfterComparison(
                        alert,
                        recorded,
                        answer("HTTP/1.1 429 Too Many Requests", blocked),
                        answer("HTTP/1.1 429 Too Many Requests", blocked),
                        "bar",
                        null),
                is(false));
        // The same kind of page, now showing the rows for the original value too.
        String rows = "<html><TITLE> Orders </TITLE><p>foo</p><p>admin</p></html>";
        assertThat(
                AlertPrecision.dropAfterComparison(
                        alert,
                        recorded,
                        answer("HTTP/1.1 200 OK", rows),
                        answer("HTTP/1.1 200 OK", rows),
                        "bar",
                        null),
                is(true));
    }

    @Test
    void shouldKeepASqlAlertWhenTheOriginalWasRecordedWithoutAResponse() throws Exception {
        HttpMessage same = answer("HTTP/1.1 200 OK", "<p>same</p>");
        HttpMessage unanswered =
                new HttpMessage(
                        new HttpRequestHeader("GET /login HTTP/1.1\r\nHost: shop.example\r\n"));
        Alert alert = moreData(MORE_DATA_NOTE);
        assertThat(
                AlertPrecision.dropAfterComparison(alert, unanswered, same, same, "bar", null),
                is(false));
        assertThat(
                AlertPrecision.dropAfterComparison(alert, null, same, same, "bar", null),
                is(false));
        // Nothing answered at all, as when the scan stops: there is no page to compare.
        HttpMessage unansweredAgain =
                new HttpMessage(
                        new HttpRequestHeader("GET /login HTTP/1.1\r\nHost: shop.example\r\n"));
        assertThat(
                AlertPrecision.dropAfterComparison(
                        alert, unanswered, unansweredAgain, unansweredAgain, "bar", null),
                is(false));
        assertThat(
                AlertPrecision.dropAfterComparison(alert, recorded(), same, same, "bar", null),
                is(true));
    }

    @Test
    void shouldTakeTheValuesOutLongestFirstAndUrlEncodedToo() {
        assertThat(
                AlertPrecision.withoutValues(
                        "a=bar%27+OR+1 [bar' OR 1] [bar] &lt;b&gt;", "bar", "bar' OR 1"),
                is(equalTo("a= [] [] <b>")));
    }

    // The rule's list names two errors that show nothing

    private static void installErrorList(String... patterns) throws Exception {
        Path xml = Paths.get(Constant.getZapHome(), "xml", "application_errors.xml");
        Files.createDirectories(xml.getParent());
        StringBuilder content =
                new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Patterns>");
        for (String pattern : patterns) {
            content.append(pattern);
        }
        Files.writeString(xml, content.append("</Patterns>").toString(), StandardCharsets.UTF_8);
    }

    @Test
    void shouldDropStatus500WhoseOnlyPatternsOfTheRulesListAreGeneric() throws Exception {
        // Given the phrases of the rule's own list, as the passive rules add-on installs it
        installErrorList(
                "<Pattern type=\"string\">internal error [IBM][CLI Driver][DB2/6000]</Pattern>",
                "<Pattern type=\"string\">internal error</Pattern>",
                "<Pattern type=\"string\">Internal Server Error</Pattern>",
                "<Pattern type=\"string\">SyntaxError: Unexpected token</Pattern>",
                "<Pattern type=\"regex\">(?i)ORA\\-\\d{4,5}:\\s</Pattern>");
        try {
            for (String body :
                    List.of(
                            "{\"error\": \"internal error\", \"reference\": \"a1f3c9\"}",
                            "<h1>Internal Server Error</h1><p>internal error</p>",
                            GENERIC_500)) {
                assertThat(
                        body,
                        AlertPrecision.drop(applicationError(STATUS_500, STATUS_500, body)),
                        is(true));
            }
            for (String body :
                    List.of(
                            "{\"error\": \"SyntaxError: Unexpected token 'b'\"}",
                            "<p>internal error</p><p>ORA-00933: SQL command not properly ended</p>",
                            "<p>internal error [IBM][CLI Driver][DB2/6000] SQL0104N</p>",
                            "<h1>Internal Server Error</h1><pre>at com.acme.Cart.total(Cart.java:12)</pre>")) {
                assertThat(
                        body,
                        AlertPrecision.drop(applicationError(STATUS_500, STATUS_500, body)),
                        is(false));
            }
        } finally {
            Files.delete(Paths.get(Constant.getZapHome(), "xml", "application_errors.xml"));
        }
    }

    // Private IP Disclosure on the private ranges

    private static Alert privateAddresses(String listed, String body) throws Exception {
        HttpMessage page = page("HTTP/1.1 200 OK", body);
        Alert alert = alert(AlertPrecision.PRIVATE_ADDRESS, null, page);
        alert.setEvidence(listed.split("\n")[0]);
        alert.setOtherInfo(listed);
        return alert;
    }

    @Test
    void shouldDropPrivateAddressesThatNameTheRanges() throws Exception {
        assertThat(
                AlertPrecision.drop(
                        privateAddresses(
                                "10.0.0.0\n172.16.0.0\n192.168.0.0\n",
                                "<p>Allow traffic from your private ranges (10.0.0.0/8,"
                                        + " 172.16.0.0/12 and 192.168.0.0/16) to our relay.</p>")),
                is(true));
        assertThat(
                AlertPrecision.drop(
                        privateAddresses("169.254.0.0\n", "<code>169.254.0.0/16</code>")),
                is(true));
    }

    @Test
    void shouldKeepPrivateAddressesOfHostsOrWithoutAPrefixLength() throws Exception {
        for (String[] listedAndBody :
                new String[][] {
                    {"10.20.4.17\n", "{\"node\": \"10.20.4.17:8080\"}"},
                    {"192.168.12.40\n", "<!-- rendered by app-03 (192.168.12.40) -->"},
                    // A range's first address alone can be a host's.
                    {"10.0.0.0\n", "<p>Gateway: 10.0.0.0</p>"},
                    {"10.0.0.0\n", "<p>10.0.0.0/8, and the gateway 10.0.0.0</p>"},
                    {"10.0.0.0\n", "<p>10.0.0.0/33</p>"},
                    // A host's subnet names the site's own network.
                    {"10.20.4.0\n", "<p>10.20.4.0/24</p>"},
                    {"10.0.0.0\n192.168.12.40\n", "<p>10.0.0.0/8 and 192.168.12.40</p>"}
                }) {
            assertThat(
                    listedAndBody[1],
                    AlertPrecision.drop(privateAddresses(listedAndBody[0], listedAndBody[1])),
                    is(false));
        }
    }

    // CSP: Wildcard Directive on workers under 'strict-dynamic'

    private static final String STRICT =
            "default-src 'self'; script-src 'nonce-rV3cV7qG9oClmom3' 'strict-dynamic'"
                    + " 'unsafe-inline' https:; object-src 'none'; base-uri 'none'";

    private static final String BROAD =
            "The following directives either allow wildcard sources (or ancestors), are not"
                    + " defined, or are overly broadly defined:\n";

    private static Alert csp(String alertRef, String policy, String named) throws Exception {
        Alert alert = alert(AlertPrecision.CSP, alertRef, page("HTTP/1.1 200 OK", "<p>Hi</p>"));
        alert.setParam("Content-Security-Policy");
        alert.setEvidence(policy);
        alert.setOtherInfo(BROAD + named);
        return alert;
    }

    @Test
    void shouldDropAWildcardWorkerSourceThatStrictDynamicSwitchesOff() throws Exception {
        assertThat(AlertPrecision.drop(csp("10055-4", STRICT, "worker-src")), is(true));
        assertThat(
                AlertPrecision.drop(
                        csp(
                                "10055-4",
                                "default-src 'sha256-abc=' 'strict-dynamic' https:; base-uri 'none'",
                                "worker-src")),
                is(true));
    }

    @Test
    void shouldKeepWildcardDirectivesThatStrictDynamicDoesNotCover() throws Exception {
        for (String[] policyAndNamed :
                new String[][] {
                    // script-src itself, or another directive, named too
                    {STRICT, "script-src, worker-src"},
                    {STRICT, "worker-src, style-src"},
                    {STRICT, "style-src"},
                    // no 'strict-dynamic', or no nonce or hash for it to trust
                    {"default-src 'self'; script-src 'self' https:", "worker-src"},
                    {"script-src 'nonce-abc' https:; base-uri 'none'", "worker-src"},
                    {"script-src 'strict-dynamic' https:; base-uri 'none'", "worker-src"},
                    // workers have a directive of their own
                    {STRICT + "; child-src *", "worker-src"},
                    {STRICT + "; worker-src https:", "worker-src"}
                }) {
            assertThat(
                    policyAndNamed[0] + " / " + policyAndNamed[1],
                    AlertPrecision.drop(csp("10055-4", policyAndNamed[0], policyAndNamed[1])),
                    is(false));
        }
        // The rule's other alerts, such as script-src 'unsafe-inline'.
        assertThat(AlertPrecision.drop(csp("10055-5", STRICT, "worker-src")), is(false));
    }

    // Bypassing 403 through a header

    private static Alert bypass(String attack, String header, String value) throws Exception {
        HttpMessage message = page("HTTP/1.1 200 OK", "<p>Home</p>");
        if (header != null) {
            message.getRequestHeader().setHeader(header, value);
        }
        Alert alert = alert(AlertPrecision.FORBIDDEN_BYPASS, null, message);
        alert.setAttack(attack);
        alert.setOtherInfo("http://shop.example/admin");
        return alert;
    }

    @Test
    void shouldControlAHeaderBypassWithAValueThatNamesNothing() throws Exception {
        assertThat(
                AlertPrecision.headerControl(
                        bypass("x-original-url: /admin", "x-original-url", "/admin")),
                is(
                        equalTo(
                                new AlertPrecision.HeaderControl(
                                        "x-original-url", "/admin", "/nqzva"))));
        assertThat(
                AlertPrecision.headerControl(bypass("referer: /uploads/", "Referer", "/uploads/")),
                is(equalTo(new AlertPrecision.HeaderControl("referer", "/uploads/", "/hcybnqf/"))));
        assertThat(
                AlertPrecision.headerControl(
                        bypass("x-forwarded-for: 127.0.0.1", "X-Forwarded-For", "127.0.0.1")),
                is(
                        equalTo(
                                new AlertPrecision.HeaderControl(
                                        "x-forwarded-for",
                                        "127.0.0.1",
                                        AlertPrecision.UNTRUSTED_ADDRESS))));
    }

    @Test
    void shouldNotControlPathBypassesOrHeadersTheMessageDoesNotCarry() throws Exception {
        assertThat(AlertPrecision.headerControl(bypass("/%2e/admin", null, null)), is(nullValue()));
        assertThat(
                AlertPrecision.headerControl(bypass("x-original-url: /admin", null, null)),
                is(nullValue()));
        assertThat(
                AlertPrecision.headerControl(
                        bypass("x-original-url: /admin", "x-original-url", "/other")),
                is(nullValue()));
        // A path with nothing to change, and a header the rule does not send.
        assertThat(
                AlertPrecision.headerControl(bypass("x-original-url: /", "x-original-url", "/")),
                is(nullValue()));
        assertThat(
                AlertPrecision.headerControl(bypass("x-other: /admin", "x-other", "/admin")),
                is(nullValue()));
        Alert sql = bypass("x-original-url: /admin", "x-original-url", "/admin");
        Alert other = new Alert(40018);
        other.setMessage(sql.getMessage());
        other.setAttack(sql.getAttack());
        assertThat(AlertPrecision.headerControl(other), is(nullValue()));
    }

    @Test
    void shouldDropAHeaderBypassOnlyWhenTheControlGetsTheSamePage() throws Exception {
        Alert alert = bypass("x-original-url: /admin", "x-original-url", "/admin");
        AlertPrecision.HeaderControl control = AlertPrecision.headerControl(alert);
        HttpMessage home = page("HTTP/1.1 200 OK", "<p>Home</p>");
        HttpMessage admin = page("HTTP/1.1 200 OK", "<p>Admin console</p>");
        assertThat(
                AlertPrecision.dropAfterHeaderControl(
                        alert, control, home, page("HTTP/1.1 200 OK", "<p>Home</p>")),
                is(true));
        // The site serves the header's path: the control's names nothing.
        assertThat(
                AlertPrecision.dropAfterHeaderControl(
                        alert, control, admin, page("HTTP/1.1 404 Not Found", "<p>No /nqzva</p>")),
                is(false));
        assertThat(
                AlertPrecision.dropAfterHeaderControl(
                        alert, control, admin, page("HTTP/1.1 200 OK", "<p>Home</p>")),
                is(false));
        assertThat(AlertPrecision.dropAfterHeaderControl(alert, control, home, null), is(false));
        assertThat(AlertPrecision.dropAfterHeaderControl(alert, control, null, home), is(false));
    }

    // SQL injection's boolean check against a second true condition

    private static Alert lessData(String attack, String restricting) throws Exception {
        sqlNotes();
        Alert alert = moreData(lessDataInfo(attack, restricting));
        alert.setAttack(attack);
        return alert;
    }

    @Test
    void shouldMakeTheSecondTrueConditionOfTheFalseOnesNumbers() throws Exception {
        assertThat(
                AlertPrecision.secondTruth(
                        lessData("launch plan AND 1=1 -- ", "launch plan AND 1=2 -- ")),
                is(equalTo("launch plan AND 2=2 -- ")));
        assertThat(
                AlertPrecision.secondTruth(
                        lessData("bar' AND '1'='1' -- ", "bar' AND '1'='2' -- ")),
                is(equalTo("bar' AND '2'='2' -- ")));
        assertThat(
                AlertPrecision.secondTruth(lessData("5\" AND \"1\" = \"1", "5\" AND \"1\" = \"2")),
                is(equalTo("5\" AND \"2\" = \"2")));
        assertThat(
                AlertPrecision.secondTruth(lessData("bar' AND '1'='1", "bar' AND '1'='2")),
                is(equalTo("bar' AND '2'='2")));
        assertThat(
                AlertPrecision.secondTruth(lessData("7 AND 11=11", "7 AND 11=12")),
                is(equalTo("7 AND 12=12")));
        // The original value's own comparison is kept.
        assertThat(
                AlertPrecision.secondTruth(lessData("a 1=1 AND 3=3", "a 1=1 AND 3=4")),
                is(equalTo("a 1=1 AND 4=4")));
        assertThat(
                AlertPrecision.secondTruth(lessData("x AND 2=2", "x AND 2=1")),
                is(equalTo("x AND 1=1")));
    }

    @Test
    void shouldHaveNoSecondTrueConditionForOtherAlerts() throws Exception {
        sqlNotes();
        assertThat(AlertPrecision.secondTruth(moreData(MORE_DATA_NOTE)), is(nullValue()));
        // The values differ outside the comparison, or neither is a comparison of numbers.
        assertThat(
                AlertPrecision.secondTruth(lessData("bar AND 1=1 -- ", "baz AND 1=2 -- ")),
                is(nullValue()));
        assertThat(
                AlertPrecision.secondTruth(lessData("bar AND 1=1 -- ", "bar AND 1=2 #")),
                is(nullValue()));
        assertThat(
                AlertPrecision.secondTruth(lessData("bar AND a=a", "bar AND a=b")),
                is(nullValue()));
        assertThat(
                AlertPrecision.secondTruth(lessData("bar AND 1=2", "bar AND 1=3")),
                is(nullValue()));
    }

    @Test
    void shouldDropALessDataSqlAlertWhenASecondTrueConditionGetsAnotherPage() throws Exception {
        // A search that matches any word of the value: "2" matches another row.
        Alert alert = lessData("launch plan AND 1=1 -- ", "launch plan AND 1=2 -- ");
        HttpMessage original = answer("HTTP/1.1 200 OK", "<p>Launch plan</p>");
        HttpMessage truth = answer("HTTP/1.1 200 OK", "<p>Launch plan</p>");
        HttpMessage second = answer("HTTP/1.1 200 OK", "<p>Launch plan</p><p>Q2 budget</p>");
        assertThat(
                AlertPrecision.dropAfterSecondTruth(
                        alert, recorded(), original, truth, second, "launch plan"),
                is(true));
    }

    @Test
    void shouldKeepALessDataSqlAlertWhenBothTrueConditionsGetThePage() throws Exception {
        Alert alert = lessData("bar' AND '1'='1' -- ", "bar' AND '1'='2' -- ");
        // The page echoes the value, escaped: taken out before comparing.
        HttpMessage original = answer("HTTP/1.1 200 OK", "<p>Rows for bar</p><p>foo</p>");
        HttpMessage truth =
                answer(
                        "HTTP/1.1 200 OK",
                        "<p>Rows for bar&#39; AND &#39;1&#39;=&#39;1&#39; -- </p><p>foo</p>");
        HttpMessage second =
                answer(
                        "HTTP/1.1 200 OK",
                        "<p>Rows for bar&#39; AND &#39;2&#39;=&#39;2&#39; -- </p><p>foo</p>");
        assertThat(
                AlertPrecision.dropAfterSecondTruth(
                        alert, recorded(), original, truth, second, "bar"),
                is(false));
    }

    @Test
    void shouldKeepALessDataSqlAlertWhenTheSecondTruthCannotBeJudged() throws Exception {
        Alert alert = lessData("launch plan AND 1=1 -- ", "launch plan AND 1=2 -- ");
        HttpMessage one = answer("HTTP/1.1 200 OK", "<p>Launch plan</p>");
        HttpMessage two = answer("HTTP/1.1 200 OK", "<p>Launch plan</p><p>Q2 budget</p>");
        HttpMessage error = answer("HTTP/1.1 500 Internal Server Error", "<p>Launch plan</p>");
        // The attack no longer gets the original page: the page changes by itself.
        assertThat(
                AlertPrecision.dropAfterSecondTruth(
                        alert, recorded(), one, two, one, "launch plan"),
                is(false));
        // Another status, a request that failed, or another kind of page.
        assertThat(
                AlertPrecision.dropAfterSecondTruth(
                        alert, recorded(), one, one, error, "launch plan"),
                is(false));
        assertThat(
                AlertPrecision.dropAfterSecondTruth(
                        alert, recorded(), one, one, null, "launch plan"),
                is(false));
        assertThat(
                AlertPrecision.dropAfterSecondTruth(
                        alert,
                        answer("HTTP/1.1 200 OK", "<title>Sign in</title>"),
                        one,
                        one,
                        two,
                        "launch plan"),
                is(false));
    }

    private static final class InMemoryStats extends org.zaproxy.zap.extension.stats.InMemoryStats {
        long count(String key) {
            Long value = getStat(key);
            return value == null ? 0 : value;
        }
    }
}
