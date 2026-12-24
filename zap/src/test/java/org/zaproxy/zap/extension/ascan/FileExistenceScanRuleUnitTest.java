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
package org.zaproxy.zap.extension.ascan;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.startsWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import java.io.File;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.HostProcess;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.parosproxy.paros.core.scanner.Plugin.AttackStrength;
import org.parosproxy.paros.core.scanner.ScannerParam;
import org.parosproxy.paros.core.scanner.Variant;
import org.parosproxy.paros.core.scanner.VariantURLQuery;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HtmlParameter;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpResponseHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.extension.ascan.FileExistenceScanRule.Target;
import org.zaproxy.zap.model.StandardParameterParser;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link FileExistenceScanRule}. */
class FileExistenceScanRuleUnitTest extends WithConfigsTest {

    /** The files of the pretend server. */
    private static final Set<String> FILES =
            Set.of("/etc/passwd", "/etc/hosts", "/srv/app/files/leaflet.txt");

    private static final String PASSWD = "root:x:0:0:root:/root:/bin/bash\n";

    private HostProcess parent;
    private final List<String> sent = new ArrayList<>();
    private Function<String, String[]> application;

    /** The answer of a page: a status and a body. */
    private static String[] answer(int status, String body) {
        return new String[] {Integer.toString(status), body};
    }

    /** Where a value leads from the folder the application reads from, as a file system has it. */
    private static String resolved(String value) {
        return withSlashes(Path.of("/srv/app/files/").resolve(value).normalize());
    }

    /** The path as the application's server writes it, whatever system the test runs on. */
    private static String withSlashes(Path path) {
        return path.toString().replace(File.separatorChar, '/');
    }

    /** HTML as a careful application writes a value: every "/" and "." as a character reference. */
    private static String html(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace("/", "&#x2f;");
    }

    @BeforeEach
    void setUp() throws Exception {
        Constant.messages = new I18N(Locale.ENGLISH);
        Session session = mock(Session.class);
        StandardParameterParser parser = new StandardParameterParser();
        lenient().when(session.getUrlParamParser(anyString())).thenReturn(parser);
        lenient().when(session.getFormParamParser(anyString())).thenReturn(parser);
        lenient()
                .when(session.getParameters(any(HttpMessage.class), any(HtmlParameter.Type.class)))
                .thenCallRealMethod();
        lenient().when(model.getSession()).thenReturn(session);
        // The query's parameters as the only injection point.
        VariantFactory factory = mock(VariantFactory.class);
        lenient()
                .when(factory.createVariants(any(), any()))
                .thenAnswer(invocation -> List.<Variant>of(new VariantURLQuery()));
        lenient().when(model.getVariantFactory()).thenReturn(factory);

        HttpSender sender = mock(HttpSender.class);
        parent = mock(HostProcess.class);
        lenient().when(parent.getScannerParam()).thenReturn(mock(ScannerParam.class));
        lenient().when(parent.getHttpSender()).thenReturn(sender);
        lenient()
                .doAnswer(
                        invocation -> {
                            HttpMessage message = invocation.getArgument(0);
                            String query = message.getRequestHeader().getURI().getEscapedQuery();
                            String value =
                                    URLDecoder.decode(
                                            query.substring("name=".length()),
                                            StandardCharsets.UTF_8);
                            sent.add(value);
                            String[] answer = application.apply(value);
                            message.setResponseHeader(
                                    new HttpResponseHeader(
                                            "HTTP/1.1 " + answer[0] + " OK\r\n\r\n"));
                            message.setResponseBody(answer[1]);
                            return null;
                        })
                .when(sender)
                .sendAndReceive(any(HttpMessage.class), eq(false));
    }

    private FileExistenceScanRule rule() throws Exception {
        FileExistenceScanRule rule = new FileExistenceScanRule();
        rule.setConfig(new ZapXmlConfiguration());
        rule.init(
                new HttpMessage(new URI("https://shop.example/leaflet?name=leaflet.txt", true)),
                parent);
        return rule;
    }

    private List<Alert> scan(Function<String, String[]> page) throws Exception {
        return scan(page, rule());
    }

    private List<Alert> scan(Function<String, String[]> page, FileExistenceScanRule rule)
            throws Exception {
        application = page;
        rule.scan();
        ArgumentCaptor<Alert> raised = ArgumentCaptor.forClass(Alert.class);
        verify(parent, atLeast(0)).alertFound(raised.capture());
        return raised.getAllValues();
    }

    // ------------------------------------------------------------ pages that tell of a file

    /** As the OWASP Benchmark's cases: the path it was given, and whether a file is there. */
    private static String[] existencePage(String value) {
        String path = resolved(value);
        return answer(
                200,
                "Access to file: '"
                        + html("/srv/app/files/" + value)
                        + "' created.\n"
                        + (FILES.contains(path)
                                ? " And file already exists.\n"
                                : " But file doesn't exist yet.\n"));
    }

    @Test
    void shouldReportAPageThatSaysWhetherTheNamedFileExists() throws Exception {
        // When
        List<Alert> alerts = scan(FileExistenceScanRuleUnitTest::existencePage);
        // Then
        assertThat(alerts, hasSize(1));
        Alert alert = alerts.get(0);
        assertThat(alert.getPluginId(), is(equalTo(300001)));
        assertThat(alert.getParam(), is(equalTo("name")));
        assertThat(alert.getAttack(), is(equalTo("../../../../../../../.././././etc/passwd")));
        assertThat(alert.getEvidence(), is(equalTo("And file already exists.")));
        assertThat(alert.getRisk(), is(equalTo(Alert.RISK_MEDIUM)));
        assertThat(alert.getConfidence(), is(equalTo(Alert.CONFIDENCE_MEDIUM)));
        assertThat(alert.getCweId(), is(equalTo(22)));
        assertThat(alert.getOtherInfo(), containsString(sent.get(1)));
        assertThat(alert.getOtherInfo(), containsString(sent.get(2)));
        // The file, its changed name, the folder that is not there, the parts reversed, the file
        // again.
        assertThat(sent, hasSize(5));
        assertThat(sent.get(0), is(equalTo("../../../../../../../.././././etc/passwd")));
        assertThat(sent.get(1), matchesPattern("(\\.\\./){8}\\./\\./\\./e[a-z]{2}/passwd"));
        assertThat(sent.get(1).endsWith("/etc/passwd"), is(false));
        assertThat(
                sent.get(2),
                matchesPattern(
                        "\\.\\./\\.\\./\\.\\./\\.\\./\\.\\./\\.\\./\\.\\./\\.\\./[a-z]{5}/etc/passwd"));
        assertThat(sent.get(3), is(equalTo("../../../../../../../.././././passwd/etc")));
        assertThat(sent.get(4), is(equalTo(sent.get(0))));
        for (String value : sent) {
            assertThat(value.length(), is(equalTo(sent.get(0).length())));
        }
    }

    @Test
    void shouldReportAPageThatAnswersAnotherStatusForAFileThatExists() throws Exception {
        // Given: an absolute path only, and nothing in the body.
        Function<String, String[]> page =
                value ->
                        value.startsWith("/") && FILES.contains(resolved(value))
                                ? answer(200, "")
                                : answer(404, "");
        // When
        List<Alert> alerts = scan(page);
        // Then
        assertThat(alerts, hasSize(1));
        assertThat(alerts.get(0).getAttack(), is(equalTo("/./././etc/passwd")));
        assertThat(alerts.get(0).getEvidence(), startsWith("HTTP/1.1 200"));
    }

    @Test
    void shouldLeaveAPageThatShowsTheFileToThePathTraversalRule() throws Exception {
        // Given
        Function<String, String[]> page =
                value ->
                        resolved(value).equals("/etc/passwd")
                                ? answer(200, PASSWD)
                                : answer(200, "No such leaflet.\n");
        // When
        List<Alert> alerts = scan(page);
        // Then: one request, and no more for this parameter.
        assertThat(alerts, is(empty()));
        assertThat(sent, hasSize(1));
    }

    @Test
    void shouldLeaveAPageThatShowsTheFileWrittenAsHtmlToThePathTraversalRule() throws Exception {
        // Given: every ":" and "/" of the file as a character reference, as some pages write it.
        Function<String, String[]> page =
                value ->
                        resolved(value).equals("/etc/passwd")
                                ? answer(200, PASSWD.replace(":", "&#x3a;").replace("/", "&#x2f;"))
                                : answer(200, "No such leaflet.\n");
        // When
        List<Alert> alerts = scan(page);
        // Then
        assertThat(alerts, is(empty()));
        assertThat(sent, hasSize(1));
    }

    @Test
    void shouldAskForASecondFileAtAHighThreshold() throws Exception {
        // Given
        FileExistenceScanRule rule = rule();
        rule.setAlertThreshold(AlertThreshold.HIGH);
        // When
        List<Alert> alerts = scan(FileExistenceScanRuleUnitTest::existencePage, rule);
        // Then
        assertThat(alerts, hasSize(1));
        assertThat(sent, hasSize(7));
        assertThat(sent.get(5), is(equalTo("../../../../../../../.././././etc/hosts")));
        assertThat(sent.get(6), matchesPattern("(\\.\\./){8}\\./\\./\\./e[a-z]{2}/hosts"));
    }

    @Test
    void shouldNotReportAtAHighThresholdWhenOnlyOneFileGivesTheSign() throws Exception {
        // Given: only the one name gets another answer (a page about passwd, not a disk).
        FileExistenceScanRule rule = rule();
        rule.setAlertThreshold(AlertThreshold.HIGH);
        Function<String, String[]> page =
                value ->
                        resolved(value).equals("/etc/passwd")
                                ? answer(200, "Found.")
                                : answer(200, "Not found.");
        // When
        List<Alert> alerts = scan(page, rule);
        // Then
        assertThat(alerts, is(empty()));
    }

    @Test
    void shouldStillReportAfterAPageThatWritesTheNamedFileWasAsked() throws Exception {
        // Given: one page creates the file it is asked for (where its folder exists), another
        // says whether a file is there, as the OWASP Benchmark's write and existence cases.
        Set<String> written = new java.util.HashSet<>();
        Set<String> folders = Set.of("/etc", "/srv/app/files", "/");
        Function<String, String[]> writing =
                value -> {
                    Path path = Path.of(resolved(value));
                    if (path.getParent() != null
                            && folders.contains(withSlashes(path.getParent()))) {
                        written.add(withSlashes(path));
                        return answer(200, "Now ready to write to file.");
                    }
                    return answer(200, "");
                };
        Function<String, String[]> telling =
                value -> {
                    String path = resolved(value);
                    return answer(
                            200,
                            FILES.contains(path) || written.contains(path)
                                    ? "And file already exists."
                                    : "But file doesn't exist yet.");
                };
        // When: the writing page is scanned first, then the telling page.
        List<Alert> first = scan(writing);
        sent.clear();
        List<Alert> alerts = scan(telling);
        // Then: nothing the first scan asked for was created besides the file itself, so the
        // second page's answers for the names that are not there are still its "no".
        assertThat(written, is(equalTo(Set.of("/etc/passwd"))));
        assertThat(alerts.size() - first.size(), is(equalTo(1)));
    }

    // ------------------------------------------------------------ pages that only look like it

    @Test
    void shouldNotReportAPageThatAnswersEveryValueAlike() throws Exception {
        // When
        List<Alert> alerts = scan(value -> answer(200, "<p>Welcome.</p>"));
        // Then: two requests for each of the three targets of a medium scan.
        assertThat(alerts, is(empty()));
        assertThat(sent, hasSize(6));
    }

    @Test
    void shouldNotReportAPageThatRepeatsTheValue() throws Exception {
        // As it was sent, as HTML writes it and as a URL carries it.
        assertThat(scan(value -> answer(200, "<p>No leaflet " + value + ".</p>")), is(empty()));
        assertThat(
                scan(value -> answer(200, "<p>No leaflet " + html(value) + ".</p>")), is(empty()));
        assertThat(
                scan(
                        value ->
                                answer(
                                        200,
                                        "<a href=\"/leaflet?name="
                                                + java.net.URLEncoder.encode(
                                                        value, StandardCharsets.UTF_8)
                                                + "\">Again</a>")),
                is(empty()));
    }

    @Test
    void shouldNotReportAPageThatReadsOnlyTheFileNameFromItsOwnFolder() throws Exception {
        // Given: the last part of the path, looked up in the application's folder (a fixed page).
        Function<String, String[]> page =
                value -> {
                    String name = value.substring(value.lastIndexOf('/') + 1);
                    return FILES.contains("/srv/app/files/" + name) || name.equals("passwd")
                            ? answer(200, "The leaflet " + name + ".")
                            : answer(404, "No such leaflet.");
                };
        // When / Then: the folder that is not there ends in the same name and gets the same page.
        assertThat(scan(page), is(empty()));
    }

    @Test
    void shouldNotReportAFilterThatKnowsTheNameOfTheFile() throws Exception {
        // Given: a firewall in front of the application.
        Function<String, String[]> page =
                value ->
                        value.contains("etc/passwd") || value.contains("win.ini")
                                ? answer(403, "<h1>Request blocked</h1>")
                                : answer(200, "<p>No such leaflet.</p>");
        // When / Then: the folder that is not there is blocked too, the changed name is not.
        assertThat(scan(page), is(empty()));
    }

    @Test
    void shouldNotReportASearchThatFindsPagesAboutTheWords() throws Exception {
        // Given: a search of a site that has a page about /etc/passwd; every word must match.
        Set<String> indexed = Set.of("etc", "passwd", "linux", "users");
        Function<String, String[]> page =
                value -> {
                    for (String word : value.toLowerCase(Locale.ROOT).split("[^a-z0-9]+")) {
                        if (!word.isEmpty() && !indexed.contains(word)) {
                            return answer(200, "<p>No results.</p>");
                        }
                    }
                    return answer(200, "<p>1 result: Managing users on Linux.</p>");
                };
        // When / Then: the same words the other way round are found as well.
        assertThat(scan(page), is(empty()));
    }

    @Test
    void shouldNotReportAPageThatAnswersByTheLengthOrTheLastCharacterAlone() throws Exception {
        assertThat(
                scan(
                        value ->
                                value.length() > 30
                                        ? answer(400, "Name too long.")
                                        : answer(200, "No such leaflet.")),
                is(empty()));
        // The last character alone: the folder that is not there ends in "d" as the file does.
        assertThat(
                scan(value -> value.endsWith("d") ? answer(200, "Odd.") : answer(200, "Even.")),
                is(empty()));
    }

    @Test
    void shouldNotReportAPageThatChangesByItself() throws Exception {
        // Given
        AtomicInteger visits = new AtomicInteger();
        Function<String, String[]> page =
                value -> answer(200, "<p>Visit " + visits.incrementAndGet() + ".</p>");
        // When / Then
        assertThat(scan(page), is(empty()));
    }

    @Test
    void shouldNotReportAPageThatTellsOfTheFileOnlyOnce() throws Exception {
        // Given: the first answer for the file is another, then it is as any other (a cache).
        AtomicInteger asked = new AtomicInteger();
        Function<String, String[]> page =
                value ->
                        resolved(value).equals("/etc/passwd") && asked.getAndIncrement() == 0
                                ? answer(200, "Fetching.")
                                : answer(200, "No such leaflet.");
        // When / Then
        assertThat(scan(page), is(empty()));
    }

    @Test
    void shouldGoOnToTheNextPlaceAfterOneThatOnlyLookedLikeIt() throws Exception {
        // Given: behind "../" the answers only look like a file's (each of the three ways a check
        // ends late), and an absolute path is really looked up on the disk.
        AtomicInteger visits = new AtomicInteger();
        List<Function<String, String[]>> relative =
                List.of(
                        // A filter that knows the name: the folder that is not there is blocked.
                        value ->
                                value.contains("etc/passwd")
                                        ? answer(403, "Blocked.")
                                        : answer(200, "No such leaflet."),
                        // A search: the same words the other way round are found too.
                        value ->
                                value.contains("passwd") && !value.matches(".*/[a-z]{5}/etc/.*")
                                        ? answer(200, "1 result.")
                                        : answer(200, "No results."),
                        // A page that changes: the file's second answer is another.
                        value ->
                                value.endsWith("/etc/passwd")
                                                && !value.matches(".*/[a-z]{5}/etc/.*")
                                        ? answer(200, "Visit " + visits.incrementAndGet())
                                        : answer(200, "No such leaflet."));
        for (Function<String, String[]> behindDots : relative) {
            sent.clear();
            int before = raisedSoFar();
            Function<String, String[]> page =
                    value ->
                            value.startsWith("../")
                                    ? behindDots.apply(value)
                                    : FILES.contains(resolved(value))
                                            ? answer(200, "Found.")
                                            : answer(200, "No such leaflet.");
            // When
            List<Alert> alerts = scan(page);
            // Then: reported at the absolute path, the second place a medium scan asks.
            assertThat(alerts.size() - before, is(equalTo(1)));
            assertThat(alerts.get(alerts.size() - 1).getAttack(), is(equalTo("/./././etc/passwd")));
        }
    }

    private int raisedSoFar() {
        ArgumentCaptor<Alert> raised = ArgumentCaptor.forClass(Alert.class);
        verify(parent, atLeast(0)).alertFound(raised.capture());
        return raised.getAllValues().size();
    }

    // ------------------------------------------------------------ the parts

    @Test
    void shouldAskForMoreAtAHigherStrengthAndOnlyForTheSystemsInScope() {
        assertThat(FileExistenceScanRule.targets(AttackStrength.LOW, true, true), hasSize(1));
        assertThat(FileExistenceScanRule.targets(AttackStrength.LOW, false, true), hasSize(1));
        assertThat(
                FileExistenceScanRule.targets(AttackStrength.LOW, false, true).get(0).file(),
                is(equalTo(FileExistenceScanRule.WIN_INI)));
        List<Target> medium = FileExistenceScanRule.targets(AttackStrength.MEDIUM, true, true);
        assertThat(medium, hasSize(3));
        assertThat(medium.get(0).prefix(), is(equalTo("../../../../../../../../")));
        assertThat(medium.get(1).prefix(), is(equalTo("/")));
        assertThat(medium.get(2).file(), is(equalTo(FileExistenceScanRule.WIN_INI)));
        assertThat(FileExistenceScanRule.targets(AttackStrength.MEDIUM, true, false), hasSize(2));
        assertThat(FileExistenceScanRule.targets(AttackStrength.MEDIUM, false, true), hasSize(1));
        assertThat(FileExistenceScanRule.targets(AttackStrength.MEDIUM, false, false), is(empty()));
        assertThat(FileExistenceScanRule.targets(AttackStrength.HIGH, true, true), hasSize(6));
        assertThat(FileExistenceScanRule.targets(AttackStrength.INSANE, true, true), hasSize(6));
    }

    @Test
    void shouldKeepTheFourValuesOfAFileTheSameLength() {
        for (FileExistenceScanRule.KnownFile file :
                List.of(
                        FileExistenceScanRule.PASSWD,
                        FileExistenceScanRule.HOSTS,
                        FileExistenceScanRule.WIN_INI,
                        FileExistenceScanRule.SYSTEM_INI)) {
            assertThat(file.reversed().length(), is(equalTo(file.path().length())));
            int slash = file.path().indexOf('/');
            for (int i = 0; i < 200; i++) {
                String absent = file.absent();
                // The same file name, in a folder whose last two letters are others.
                assertThat(absent.length(), is(equalTo(file.path().length())));
                assertThat(absent.substring(slash), is(equalTo(file.path().substring(slash))));
                assertThat(
                        absent.substring(0, slash - 2),
                        is(equalTo(file.path().substring(0, slash - 2))));
                assertThat(absent.equalsIgnoreCase(file.path()), is(false));
                assertThat(absent.substring(slash - 2, slash), matchesPattern("[a-z]{2}"));
            }
        }
        // Drawn anew each time, so that a file one request made is not found by the next.
        assertThat(
                java.util.stream.Stream.generate(FileExistenceScanRule.PASSWD::absent)
                                .limit(200)
                                .distinct()
                                .count()
                        > 50,
                is(true));
        for (int i = 0; i < 50; i++) {
            assertThat(FileExistenceScanRule.ghost(), matchesPattern("[a-z]{5}/"));
        }
        assertThat(
                FileExistenceScanRule.ghost().length(),
                is(equalTo(FileExistenceScanRule.FILLER.length())));
    }

    @Test
    void shouldTakeTheValueOutOfAPageHoweverThePageWritesIt() {
        String value = "../a b/etc";
        assertThat(FileExistenceScanRule.withoutValue("x " + value + " y", value), is("x  y"));
        assertThat(
                FileExistenceScanRule.withoutValue("x ..&#x2f;a b&#47;etc y", value), is("x  y"));
        assertThat(FileExistenceScanRule.withoutValue("x ..%2Fa+b%2Fetc y", value), is("x  y"));
        assertThat(FileExistenceScanRule.withoutValue("x ..%2Fa%20b%2Fetc y", value), is("x  y"));
        assertThat(FileExistenceScanRule.withoutValue("x y", value), is("x y"));
    }

    @Test
    void shouldShowWhereThePagesDiffer() {
        assertThat(
                FileExistenceScanRule.difference(
                        "Access to file: '' created.\n And file already exists.\n",
                        "Access to file: '' created.\n But file doesn't exist yet.\n"),
                is(equalTo("And file already exists.")));
        assertThat(
                FileExistenceScanRule.difference("x".repeat(500) + " yes", "x".repeat(500) + " no")
                        .length(),
                is(lessThanOrEqualTo(120)));
        assertThat(FileExistenceScanRule.difference("Found", ""), is(equalTo("Found")));
    }

    @Test
    void shouldBeOneOfTheRulesTheCoreBrings() throws Exception {
        FileExistenceScanRule rule = rule();
        assertThat(rule.getId(), is(equalTo(FileExistenceScanRule.ID)));
        assertThat(rule.getName(), is(equalTo("Path Traversal (File Existence)")));
        assertThat(rule.getDescription().isEmpty(), is(false));
        assertThat(rule.getSolution().isEmpty(), is(false));
        assertThat(rule.getReference(), containsString("https://"));
        assertThat(rule.getWascId(), is(equalTo(33)));
        assertThat(rule.getAlertTags().containsKey("CWE-22"), is(true));
    }
}
