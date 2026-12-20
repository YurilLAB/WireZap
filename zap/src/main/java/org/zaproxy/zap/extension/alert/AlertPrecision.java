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

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.commons.configuration.FileConfiguration;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.apache.commons.text.StringEscapeUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.utils.ContentMatcher;
import org.zaproxy.zap.utils.Stats;

/**
 * Checks an alert against its own message, and drops it when the message shows that the condition
 * the rule reports does not hold.
 *
 * <p>Each check covers one rule (or one alert of a rule) of the bundled scan rule add-ons, matches
 * only the alerts with the shape that rule gives them, and keeps any alert it cannot judge, so a
 * rule that changes keeps its alerts. A check never adds or changes an alert. The checks:
 *
 * <ul>
 *   <li>Application Error Disclosure (90022) on a status 500 alone, when the response body shows no
 *       error detail, and on a directory listing, which the Directory Browsing rule reports.
 *   <li>Cross-Domain Misconfiguration (10098) and the CORS rule's wildcard alert (40040-2) on a
 *       font, which browsers fetch across origins only through CORS.
 *   <li>Private IP Disclosure (2) when every address it lists is a version number.
 *   <li>SQL Injection (40018) on a status 500 alone, when the response is an XPath error.
 *   <li>Vulnerable JS Library (10003) when the version came from a file name with a {@code .min} or
 *       {@code -min} suffix, which the Retire.js reference drops before comparing versions.
 *   <li>Path Traversal's file name check (6-5) when the response it saw came through a redirect to
 *       the parameter's value: see {@link #redirectsToValue(HttpMessage, String)}.
 *   <li>SQL Injection's boolean check (40018), which got more data with {@code OR 1=1} or less with
 *       {@code AND 1=2}, when the original value, sent again with that value, gets the same page:
 *       the page changed between the rule's requests (other requests changed the data it shows), so
 *       the difference did not come from the parameter. See {@link #dropAfterComparison(Alert,
 *       HttpMessage, HttpMessage, HttpMessage, String, String)}.
 *   <li>Source Code Disclosure - File Inclusion (43), which found that the page's own file name as
 *       the value gives another page than a random value, when a value of the same shape that names
 *       no file gets the same page: the page echoes or parses the value, it does not include a
 *       file.
 *   <li>NoSQL Injection - MongoDB (40033), which found that appending a query operator such as
 *       {@code [$ne]} to the parameter's name changes the page, when an operator MongoDB does not
 *       have ({@code [$nx]}) changes it the same way: the name was broken, no operator was run. See
 *       {@link #dropAfterControl(Alert, ControlPair, HttpMessage, HttpMessage)}.
 * </ul>
 *
 * <p>{@code -config wirezap.alerts.precision=false} turns the checks off. Dropped alerts are
 * counted in {@code stats.wirezap.alerts.precision.<rule ID>}.
 */
public final class AlertPrecision {

    /** The option that turns the checks off. */
    public static final String ENABLED_KEY = "wirezap.alerts.precision";

    /** The prefix of the statistics of dropped alerts, followed by the rule ID. */
    public static final String STATS_PREFIX = "stats.wirezap.alerts.precision.";

    static final int APPLICATION_ERROR = 90022;
    static final int CROSS_DOMAIN = 10098;
    static final int CORS = 40040;
    static final String CORS_WILDCARD = "40040-2";
    static final int PRIVATE_ADDRESS = 2;
    static final int SQL_INJECTION = 40018;
    static final int VULNERABLE_LIBRARY = 10003;
    static final int PATH_TRAVERSAL = 6;
    static final String PATH_TRAVERSAL_FILE_NAME = "6-5";
    static final int SOURCE_FILE_INCLUSION = 43;
    static final int MONGODB_INJECTION = 40033;

    /**
     * An operator MongoDB does not have, appended to a name as the MongoDB rule appends its own.
     */
    static final String UNKNOWN_OPERATOR = "[$nx]";

    /** The operators the MongoDB rule appends to a parameter's name, and the value it sends. */
    private static final Map<String, String> MONGODB_OPERATOR_VALUES =
            Map.of("[$ne]", "", "[$regex]", ".*", "[$gt]", "0", "[$eq]", "");

    /**
     * The SQL Injection rule's note on the alerts of its boolean check that got more data with
     * {@code OR 1=1} than the original value gave (ascanrules).
     */
    static final String SQL_MORE_DATA_NOTE =
            "ascanrules.sqlinjection.alert.booleanbased.extrainfo.datanotexists";

    /**
     * The SQL Injection rule's note on the alerts of its boolean check that restricted the data the
     * original value gave with {@code AND 1=2} (ascanrules).
     */
    static final String SQL_LESS_DATA_NOTE =
            "ascanrules.sqlinjection.alert.booleanbased.extrainfo.dataexists";

    private static final Logger LOGGER = LogManager.getLogger(AlertPrecision.class);

    /**
     * Error details a response can show: a stack frame, an exception, or the error page of a
     * language or framework that names the code that failed. Each one tells an attacker about the
     * code, which is what the Application Error Disclosure rule reports (CWE-550).
     */
    private static final List<Pattern> ERROR_DETAILS =
            List.of(
                    // Java and other JVM languages: a stack frame or a qualified exception. The
                    // dotted name is one run of characters, not a repeated group (which recurses
                    // once a segment and overflows the stack on a long name), and the exception's
                    // name is bounded (a chain of java.java.java. would be scanned from each).
                    Pattern.compile(
                            "\\bat [\\w$]+\\.[\\w$<>.]*[\\w$<>]\\((?:[\\w$-]+\\.(?:java|kt|scala|groovy|clj):\\d+|Native Method|Unknown Source)\\)"),
                    Pattern.compile(
                            "\\b(?:java|javax|jakarta|org\\.springframework|org\\.hibernate|org\\.apache)\\.[\\w.$]{0,200}(?:Exception|Error)\\b"),
                    // .NET: the error page, a qualified exception or a frame with its source line.
                    Pattern.compile("Server Error in '[^'\\n]{0,200}' Application"),
                    Pattern.compile("\\bSystem\\.[\\w.]{1,200}Exception\\b"),
                    Pattern.compile(
                            "\\bat [\\w.`<>\\[\\]]+\\([^)\\n]{0,300}\\) in [^\\n]{1,300}:line \\d+"),
                    // Python.
                    Pattern.compile(
                            "Traceback\\s*(?:<[^>]{1,40}>\\s*)?\\(most recent call last\\)"),
                    Pattern.compile("File \"[^\"\\n]{1,300}\", line \\d+, in "),
                    // PHP: its stack trace. Its "Warning: ... in FILE on line N" is found by
                    // showsPhpError, in linear time.
                    Pattern.compile("Stack trace:\\s*(?:<br\\s*/?>\\s*)?#0 "),
                    // Node.js and other JavaScript: a frame with a file, line and column.
                    Pattern.compile(
                            "\\bat (?:[^\\n()]{1,200} )?\\(?(?:/|[A-Za-z]:\\\\|file://|node:)[^\\s()]{1,300}:\\d+:\\d+\\)?"),
                    // Ruby, Go, Perl and classic ASP.
                    // One character of the file's name is enough: a run of up to 300 before ".rb"
                    // would be tried from every character of a long name.
                    Pattern.compile("[\\w/.-]\\.rb:\\d+:in [`']"),
                    Pattern.compile("goroutine \\d+ \\[[a-z ]{1,40}\\]:"),
                    Pattern.compile(" at [\\w/.-]{1,300}\\.p[lm] line \\d+"),
                    Pattern.compile("Microsoft VBScript (?:runtime|compilation) error"));

    /**
     * The XPath engine errors the XPath Injection rule (90021) looks for, without the OLE DB error
     * code it shares with SQL drivers. From zap-extensions ascanrules {@code
     * XpathInjectionScanRule.DEFAULT_ERRORS}.
     */
    private static final List<String> XPATH_ERRORS =
            List.of(
                    "XPathException",
                    "MS.Internal.Xml.",
                    "Unknown error in XPath",
                    "org.apache.xpath.XPath",
                    "A closing bracket expected in",
                    "An operand in Union Expression does not produce a node-set",
                    "Cannot convert expression to a number",
                    "Document Axis does not allow any context Location Steps",
                    "Empty Path Expression",
                    "Empty Relative Location Path",
                    "Empty Union Expression",
                    "Expected ')' in",
                    "Expected node test or name specification after axis operator",
                    "Incompatible XPath key",
                    "Incorrect Variable Binding",
                    "libxml2 library function failed",
                    "Expression must evaluate to a node-set.",
                    "Expected token ']'",
                    "4005 Notes error: Query is not understandable",
                    "SimpleXMLElement::xpath()",
                    "xmlXPathEval: evaluation failed");

    /** Words that show a response is about SQL, so a 500 there may be a SQL error after all. */
    private static final Pattern SQL_HINT =
            Pattern.compile(
                    "(?i)\\bsql|sqlstate|sqlite|mysql|mariadb|postgres|\\bora-\\d{5}|odbc|jdbc|ole ?db|syntax error at or near|unclosed quotation mark|quoted string not properly terminated");

    /** A directory listing as the Directory Browsing rule (10033) recognises one. */
    private static final List<Pattern> DIRECTORY_LISTINGS =
            List.of(
                    Pattern.compile("<title>Index of /[^<]+?</title>", Pattern.DOTALL),
                    Pattern.compile(
                            "<pre><A\\s+HREF\\s*=\\s*\"/[^>]*\">\\[To Parent Directory\\]</A><br><br>",
                            Pattern.DOTALL | Pattern.CASE_INSENSITIVE));

    /** Font media types (RFC 8081 and the older ones still served). */
    private static final Pattern FONT_TYPE =
            Pattern.compile(
                    "^\\s*(?:font/[\\w.+-]+|application/(?:font-woff2?|font-sfnt|x-font-[\\w.+-]+|vnd\\.ms-fontobject))\\s*(?:;.*)?$");

    /**
     * A version word right before a number, across markup, quotes or a separator (as in {@code
     * "version": "10.2.0.1"}): the number is a version, not an address.
     */
    private static final Pattern VERSION_BEFORE =
            Pattern.compile(
                    "(?i)\\b(?:version|ver|release|build|firmware|revision)\\.?(?:\\s|&nbsp;|<[^>]{0,60}>|[:#=\"'])*$");

    /** A file name with a minified suffix after the version, before the extension. */
    private static final Pattern MINIFIED_NAME = Pattern.compile("(?i)^(.*\\d)[.-]min(\\.js)$");

    private static final String RETIRE_EXTENSION = "ExtensionRetire";
    private static final String RETIRE_REPO_CLASS = "org.zaproxy.addon.retire.model.Repo";
    private static final String RETIRE_REPO_RESOURCE =
            "/org/zaproxy/addon/retire/resources/jsrepository.json";

    /** Answers whether the Retire add-on finds a message vulnerable, or {@code null}. */
    interface LibraryScanner {
        /**
         * @return {@code true} if vulnerable, {@code false} if not, {@code null} if unknown.
         */
        Boolean vulnerable(HttpMessage message);
    }

    private static volatile LibraryScanner libraryScanner = new RetireScanner();
    private static volatile ContentMatcher applicationErrors;

    private AlertPrecision() {}

    /**
     * Tells whether the checks are on.
     *
     * @return {@code true} unless {@value #ENABLED_KEY} is {@code false}.
     */
    public static boolean isEnabled() {
        try {
            OptionsParam options = Model.getSingleton().getOptionsParam();
            FileConfiguration config = options == null ? null : options.getConfig();
            return config == null || config.getBoolean(ENABLED_KEY, true);
        } catch (RuntimeException e) {
            LOGGER.warn("Unreadable {}, checking alerts.", ENABLED_KEY);
            return true;
        }
    }

    /**
     * Tells whether the alert should be dropped, and counts and logs it if so. Sends nothing.
     *
     * @param alert the alert, with its message.
     * @return {@code true} if its message shows the reported condition does not hold.
     */
    public static boolean drop(Alert alert) {
        String reason = reject(alert);
        if (reason == null || !isEnabled()) {
            return false;
        }
        dropped(alert, reason);
        return true;
    }

    /**
     * Counts and logs a dropped alert.
     *
     * @param alert the alert.
     * @param reason why it was dropped.
     */
    static void dropped(Alert alert, String reason) {
        Stats.incCounter(STATS_PREFIX + alert.getPluginId());
        LOGGER.debug(
                "Dropped alert {} ({}) on {}: {}",
                alert.getAlertRef(),
                alert.getName(),
                alert.getUri(),
                reason);
    }

    /**
     * Why an alert's own message disproves it, or {@code null} to keep it.
     *
     * @param alert the alert.
     * @return the reason, or {@code null}.
     */
    static String reject(Alert alert) {
        switch (alert.getPluginId()) {
            case APPLICATION_ERROR:
            case CROSS_DOMAIN:
            case CORS:
            case PRIVATE_ADDRESS:
            case SQL_INJECTION:
            case VULNERABLE_LIBRARY:
                break;
            default:
                return null;
        }
        HttpMessage message = alert.getMessage();
        if (message == null
                || message.getResponseHeader() == null
                || message.getResponseHeader().isEmpty()) {
            return null;
        }
        try {
            switch (alert.getPluginId()) {
                case APPLICATION_ERROR:
                    return applicationError(alert, message);
                case CROSS_DOMAIN:
                    return wildcardOnFont(message);
                case CORS:
                    return CORS_WILDCARD.equals(alert.getAlertRef())
                            ? wildcardOnFont(message)
                            : null;
                case PRIVATE_ADDRESS:
                    return versionNotAddress(alert, message);
                case SQL_INJECTION:
                    return xpathError(alert, message);
                case VULNERABLE_LIBRARY:
                    return minifiedVersion(alert, message);
                default:
                    return null;
            }
        } catch (RuntimeException e) {
            LOGGER.warn("Could not check alert {}, keeping it.", alert.getAlertRef(), e);
            return null;
        } catch (StackOverflowError e) {
            // A pattern that recursed too deep on what the site sent: the alert is kept.
            LOGGER.warn(
                    "Could not check alert {} (stack overflow), keeping it.", alert.getAlertRef());
            return null;
        }
    }

    /** The Application Error Disclosure rule on a bare status 500 or a directory listing. */
    static String applicationError(Alert alert, HttpMessage message) {
        String evidence = alert.getEvidence();
        if (evidence == null) {
            return null;
        }
        String body = message.getResponseBody().toString();
        if (message.getResponseHeader().getStatusCode() == 500
                && evidence.equals(message.getResponseHeader().getPrimeHeader())) {
            // The rule reports any 500 by its status line alone and does not read the body.
            return showsErrorDetail(body) ? null : "a status 500 whose body shows no error detail";
        }
        if ("Parent Directory".equals(evidence) && isDirectoryListing(body)) {
            return "a directory listing, which the Directory Browsing rule reports";
        }
        return null;
    }

    /**
     * Tells whether a response body shows an error detail: a stack frame, an exception, a
     * language's error page, or a pattern of the Application Error Disclosure rule's own list.
     */
    static boolean showsErrorDetail(String body) {
        if (body.isEmpty()) {
            return false;
        }
        String text = unescape(body);
        for (Pattern pattern : ERROR_DETAILS) {
            if (pattern.matcher(text).find()) {
                return true;
            }
        }
        if (showsPhpError(text)) {
            return true;
        }
        ContentMatcher matcher = applicationErrors();
        return matcher != null
                && (matcher.findInContent(body) != null || matcher.findInContent(text) != null);
    }

    private static final Pattern PHP_ERROR_START =
            Pattern.compile("(?:Fatal error|Parse error|Warning|Notice|Deprecated)(?:</b>)?:\\s");

    private static final String PHP_ON_LINE = " on line ";

    /** The longest file name and message read around a PHP error's " in ". */
    private static final int PHP_FILE = 300;

    private static final int PHP_MESSAGE = 700;

    /**
     * Tells whether the text shows a PHP error: {@code Warning: message in /path/file.php on line
     * 12}, with the markup of PHP's {@code html_errors} ({@code <b>Warning</b>:}, {@code in
     * <b>file</b> on line <b>12</b>}) or without.
     *
     * <p>Each {@code " on line N"} is read backwards: the file after the last {@code " in "} before
     * it, then one of PHP's error words before that, on the same line. The work for one {@code " on
     * line "} is bounded, so the time is linear in the text, whatever a site puts in a response; a
     * single pattern with a message and a file of any length between the three parts tries every
     * split of them and takes seconds on a megabyte written to make it fail.
     */
    static boolean showsPhpError(String text) {
        int at = text.indexOf(PHP_ON_LINE);
        while (at >= 0) {
            if (phpErrorEndsAt(text, at)) {
                return true;
            }
            at = text.indexOf(PHP_ON_LINE, at + 1);
        }
        return false;
    }

    private static boolean phpErrorEndsAt(String text, int onLine) {
        int number = onLine + PHP_ON_LINE.length();
        if (text.startsWith("<b>", number)) {
            number += 3;
        }
        if (number >= text.length() || text.charAt(number) < '0' || text.charAt(number) > '9') {
            return false;
        }
        // The file: what follows the last " in " before " on line", bare or in <b></b>.
        int fileEnd = onLine;
        if (fileEnd >= 4 && text.startsWith("</b>", fileEnd - 4)) {
            fileEnd -= 4;
        }
        int nearest = Math.max(0, fileEnd - PHP_FILE - 7);
        int in = text.substring(nearest, fileEnd).lastIndexOf(" in ");
        if (in < 0) {
            return false;
        }
        in += nearest;
        int fileStart = in + 4;
        if (text.startsWith("<b>", fileStart)) {
            fileStart += 3;
        }
        if (fileStart >= fileEnd || fileEnd - fileStart > PHP_FILE) {
            return false;
        }
        for (int i = fileStart; i < fileEnd; i++) {
            char c = text.charAt(i);
            if (c == '<' || c == '\n') {
                return false;
            }
        }
        // The message: after "Warning: " (or another of PHP's words) on the same line.
        int lineStart = Math.max(0, in - PHP_MESSAGE);
        for (int i = in - 1; i >= lineStart; i--) {
            if (text.charAt(i) == '\n') {
                lineStart = i + 1;
                break;
            }
        }
        // "Fatal error</b>:" and the blank after it, which may be the end of the line before.
        Matcher start = PHP_ERROR_START.matcher(text).region(Math.max(0, lineStart - 20), in);
        while (start.find()) {
            if (start.end() >= lineStart) {
                return true;
            }
        }
        return false;
    }

    /** Undoes the escapes an error detail commonly has in HTML and JSON bodies. */
    static String unescape(String body) {
        return body.replace("\\/", "/")
                .replace("\\n", "\n")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
                .replace("&nbsp;", " ")
                .replace("&#160;", " ")
                .replace("&quot;", "\"")
                .replace("&#34;", "\"")
                .replace("&#39;", "'")
                .replace("&#x27;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&");
    }

    private static ContentMatcher applicationErrors() {
        ContentMatcher matcher = applicationErrors;
        if (matcher != null) {
            return matcher;
        }
        // The rule's own list, which the passive rules add-on installs in the home directory.
        String home = Constant.getZapHome();
        if (home == null) {
            return null;
        }
        Path file = Paths.get(home, "xml", "application_errors.xml");
        if (!Files.isRegularFile(file)) {
            return null;
        }
        try (InputStream in = Files.newInputStream(file)) {
            matcher = ContentMatcher.getInstance(in);
            applicationErrors = matcher;
            return matcher;
        } catch (IOException | IllegalArgumentException e) {
            LOGGER.debug("Could not read {}: {}", file, e.getMessage());
            return null;
        }
    }

    static void resetApplicationErrors() {
        applicationErrors = null;
    }

    static boolean isDirectoryListing(String body) {
        for (Pattern pattern : DIRECTORY_LISTINGS) {
            if (pattern.matcher(body).find()) {
                return true;
            }
        }
        return false;
    }

    /**
     * {@code Access-Control-Allow-Origin: *} on a font. CSS Fonts 4 (4.9) makes browsers fetch
     * fonts across origins in CORS mode, so a font served for other sites must have it; with the
     * wildcard a browser never sends credentials, so it shares nothing an attacker could not fetch.
     */
    static String wildcardOnFont(HttpMessage message) {
        String type = message.getResponseHeader().getNormalisedContentTypeValue();
        if (type == null || !FONT_TYPE.matcher(type).matches()) {
            return null;
        }
        String origin = message.getResponseHeader().getHeader("Access-Control-Allow-Origin");
        if (origin == null || !"*".equals(origin.trim())) {
            return null;
        }
        return "a font, which other sites can only load through CORS";
    }

    /**
     * The Private IP Disclosure rule lists the addresses it found in the other information, one a
     * line. Drop the alert when every occurrence of every one in the body directly follows a
     * version word, as in "Firmware release 10.4.1.2".
     */
    static String versionNotAddress(Alert alert, HttpMessage message) {
        String listed = alert.getOtherInfo();
        if (listed == null || listed.isBlank()) {
            return null;
        }
        String body = message.getResponseBody().toString();
        for (String line : listed.split("\n")) {
            String address = line.trim();
            if (address.isEmpty()) {
                continue;
            }
            if (!address.matches("\\d{1,3}(?:\\.\\d{1,3}){3}")) {
                // A port, or the dashed form of a cloud host name: not a version.
                return null;
            }
            Matcher found =
                    Pattern.compile("(?<![\\d.])" + Pattern.quote(address) + "(?!\\.?\\d)")
                            .matcher(body);
            boolean any = false;
            while (found.find()) {
                any = true;
                String before = body.substring(Math.max(0, found.start() - 80), found.start());
                if (!VERSION_BEFORE.matcher(before).find()) {
                    return null;
                }
            }
            if (!any) {
                return null;
            }
        }
        return "every address it lists follows a version word";
    }

    /**
     * The SQL Injection rule reports a status 500 that a quote causes and a safe value does not,
     * with the status line as evidence. A quote breaks any query language; when the 500 shows an
     * XPath engine's error and nothing about SQL, the injection is into XPath, which the XPath
     * Injection rule reports.
     */
    static String xpathError(Alert alert, HttpMessage message) {
        if (message.getResponseHeader().getStatusCode() != 500
                || !message.getResponseHeader().getPrimeHeader().equals(alert.getEvidence())) {
            return null;
        }
        String body = message.getResponseBody().toString();
        if (SQL_HINT.matcher(body).find()) {
            return null;
        }
        for (String error : XPATH_ERRORS) {
            if (body.contains(error)) {
                return "the status 500 is an XPath error (" + error + ")";
            }
        }
        return null;
    }

    /**
     * Retire.js drops a {@code .min} or {@code -min} suffix from every version it extracts
     * (retire.js {@code node/lib/retire.js}, {@code scan()}); the ZAP add-on does not, so for a
     * library whose file name pattern has no minified suffix, {@code name-2.31.0.min.js} is read as
     * version {@code 2.31.0.min}, which compares below {@code 2.31.0}. Ask the add-on again with
     * the suffix gone and drop the alert if it then finds nothing.
     */
    static String minifiedVersion(Alert alert, HttpMessage message) {
        String evidence = alert.getEvidence();
        if (evidence == null || evidence.contains("/")) {
            // The version came from the URL's path or the content, not the file name.
            return null;
        }
        URI uri = message.getRequestHeader().getURI();
        String name;
        try {
            name = uri.getName();
        } catch (URIException e) {
            return null;
        }
        if (name == null || !name.endsWith(evidence)) {
            return null;
        }
        Matcher minified = MINIFIED_NAME.matcher(name);
        if (!minified.matches() || !MINIFIED_NAME.matcher(evidence).find()) {
            return null;
        }
        HttpMessage renamed = message.cloneAll();
        try {
            URI copy = (URI) uri.clone();
            String path = copy.getEscapedPath();
            String escapedName = path.substring(path.lastIndexOf('/') + 1);
            Matcher escaped = MINIFIED_NAME.matcher(escapedName);
            if (!escaped.matches()) {
                return null;
            }
            copy.setEscapedPath(
                    path.substring(0, path.length() - escapedName.length())
                            + escaped.group(1)
                            + escaped.group(2));
            renamed.getRequestHeader().setURI(copy);
        } catch (URIException | CloneNotSupportedException e) {
            return null;
        }
        Boolean vulnerable = libraryScanner.vulnerable(renamed);
        return Boolean.FALSE.equals(vulnerable)
                ? "the version is vulnerable only with the minified suffix in it"
                : null;
    }

    static void setLibraryScanner(LibraryScanner scanner) {
        libraryScanner = scanner == null ? new RetireScanner() : scanner;
    }

    /**
     * Tells whether a Path Traversal file name alert (6-5) came from a redirect to the value. The
     * rule sends the page's own file name as the value and follows redirects; a page that redirects
     * to its parameter then leads back to itself with a 200, which the rule reads as a file it
     * served. The probe is the same request sent again without following redirects.
     *
     * @param probe the alert's request, sent again without following redirects, with its response.
     * @param value the value the rule sent (the alert's attack).
     * @return {@code true} if the response redirects to a path that ends with the value.
     */
    public static boolean redirectsToValue(HttpMessage probe, String value) {
        if (probe == null || value == null || probe.getResponseHeader().isEmpty()) {
            return false;
        }
        int status = probe.getResponseHeader().getStatusCode();
        if (status < 300 || status > 399) {
            return false;
        }
        String location = probe.getResponseHeader().getHeader(HttpHeader.LOCATION);
        if (location == null) {
            return false;
        }
        String target = value.replaceFirst("^[/\\\\]+", "");
        if (target.isEmpty()) {
            return false;
        }
        String path = location.trim();
        int end = indexOfAny(path, '?', '#');
        if (end >= 0) {
            path = path.substring(0, end);
        }
        try {
            path = URLDecoder.decode(path.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            // Keep it as sent.
        }
        if (!path.endsWith(target)) {
            return false;
        }
        int at = path.length() - target.length();
        return at == 0 || path.charAt(at - 1) == '/' || path.charAt(at - 1) == '\\';
    }

    /**
     * Tells whether an active alert needs a probe before it is kept: a Path Traversal file name
     * alert, which {@link #dropAfterProbe(Alert, HttpMessage)} checks, while the checks are on.
     *
     * @param alert the alert.
     * @return {@code true} if the caller should send the probe.
     */
    public static boolean needsProbe(Alert alert) {
        return alert.getPluginId() == PATH_TRAVERSAL
                && PATH_TRAVERSAL_FILE_NAME.equals(alert.getAlertRef())
                && alert.getMessage() != null
                && alert.getAttack() != null
                && isEnabled();
    }

    /**
     * Tells whether the alert should be dropped after its probe, and counts and logs it if so.
     *
     * @param alert an alert for which {@link #needsProbe(Alert)} is {@code true}.
     * @param probe the alert's request sent again without following redirects, or {@code null} if
     *     it could not be sent.
     * @return {@code true} if the response the rule saw came through a redirect to its value.
     */
    public static boolean dropAfterProbe(Alert alert, HttpMessage probe) {
        if (!redirectsToValue(probe, alert.getAttack())) {
            return false;
        }
        dropped(alert, "the page redirects to the value, and the 200 came from the redirect");
        return true;
    }

    /**
     * Tells whether an active alert needs its original request and another request sent again, one
     * after the other, before it is kept: an alert of the SQL Injection rule's boolean check (more
     * data with {@code OR 1=1}, or less with {@code AND 1=2}), which {@link
     * #dropAfterComparison(Alert, HttpMessage, HttpMessage, HttpMessage, String, String)} checks,
     * while the checks are on. {@link #restrictingValue(Alert)} says which other request to send.
     *
     * @param alert the alert.
     * @return {@code true} if the caller should send the two requests.
     */
    public static boolean needsOriginalComparison(Alert alert) {
        if (alert.getPluginId() != SQL_INJECTION
                || alert.getMessage() == null
                || alert.getAttack() == null
                || alert.getOtherInfo() == null) {
            return false;
        }
        String more = message(SQL_MORE_DATA_NOTE);
        String less = message(SQL_LESS_DATA_NOTE);
        boolean booleanCheck =
                (more != null && alert.getOtherInfo().contains(more))
                        || (less != null
                                && alert.getOtherInfo().contains(less)
                                && restrictingValue(alert) != null);
        return booleanCheck && isEnabled();
    }

    /**
     * The value the SQL Injection rule's boolean check restricted the data with ({@code AND 1=2}),
     * for an alert of that check that restricted the data; {@code null} for one that got more data
     * with {@code OR 1=1}, whose own request is sent again instead.
     *
     * <p>The rule names both conditions in the alert's other information, the attack first: "using
     * the boolean conditions [attack] and [restricting value]".
     *
     * @param alert the alert.
     * @return the value, or {@code null}.
     */
    public static String restrictingValue(Alert alert) {
        String less = message(SQL_LESS_DATA_NOTE);
        String otherInfo = alert.getOtherInfo();
        if (less == null || otherInfo == null || !otherInfo.contains(less)) {
            return null;
        }
        String attack = "[" + alert.getAttack() + "]";
        int at = otherInfo.indexOf(attack);
        if (at < 0) {
            return null;
        }
        int open = otherInfo.indexOf('[', at + attack.length());
        int close = open < 0 ? -1 : otherInfo.indexOf(']', open + 1);
        int lineEnd = otherInfo.indexOf('\n', at);
        if (close < 0 || (lineEnd >= 0 && close > lineEnd)) {
            return null;
        }
        String value = otherInfo.substring(open + 1, close);
        return value.isEmpty() || value.equals(alert.getAttack()) ? null : value;
    }

    private static String message(String key) {
        try {
            return Constant.messages != null && Constant.messages.containsKey(key)
                    ? Constant.messages.getString(key)
                    : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Tells whether the alert should be dropped after its original request and the other request
     * were sent again, and counts and logs it if so.
     *
     * <p>The rule compares its attacks with an answer to the original value that it got earlier,
     * while other requests (its own, other rules', other users') may change the data the page
     * shows. A boolean check reports that the parameter changes what the page shows: {@code OR 1=1}
     * shows more than the original value, or {@code AND 1=2} shows less. When the original value,
     * sent again right before the attack (or the restricting value), gets the same page (the values
     * themselves and their HTML escapes taken out of both), the parameter does not change what the
     * page shows: the difference came from the page changing between the rule's requests. The
     * original must still get the same kind of page it got before the scan (see {@link
     * #samePageKind(HttpMessage, HttpMessage)}), or the alert is kept.
     *
     * <p>The other request carries the alert's attack, not the request the rule attached to the
     * alert: for {@code OR 1=1} after {@code AND 1=1}, the rule attaches the {@code AND 1=1}
     * request, which gets the original page.
     *
     * @param alert an alert for which {@link #needsOriginalComparison(Alert)} is {@code true}.
     * @param recorded the original request as recorded before the scan, with its response.
     * @param original the original request sent again, or {@code null} if it could not be sent.
     * @param other the request with the alert's attack, or with the {@link #restrictingValue(Alert)
     *     restricting value}, sent right after it, or {@code null} if it could not be sent.
     * @param originalValue the parameter's original value, or {@code null} if not known.
     * @param restrictingValue the restricting value, or {@code null} if the other request has the
     *     attack.
     * @return {@code true} if both get the same page.
     */
    public static boolean dropAfterComparison(
            Alert alert,
            HttpMessage recorded,
            HttpMessage original,
            HttpMessage other,
            String originalValue,
            String restrictingValue) {
        if (original == null || other == null || !samePageKind(recorded, original)) {
            return false;
        }
        if (original.getResponseHeader().getStatusCode()
                != other.getResponseHeader().getStatusCode()) {
            return false;
        }
        String attackValue = alert.getAttack();
        String one =
                withoutValues(
                        original.getResponseBody().toString(),
                        originalValue,
                        attackValue,
                        restrictingValue);
        String two =
                withoutValues(
                        other.getResponseBody().toString(),
                        originalValue,
                        attackValue,
                        restrictingValue);
        if (!one.equals(two)) {
            return false;
        }
        dropped(
                alert,
                "the original value, sent again with "
                        + (restrictingValue == null ? "the attack" : "the restricting value")
                        + ", gets the same page: the difference came from the page changing"
                        + " between the rule's requests");
        return true;
    }

    /**
     * The attack an alert reports and a control that should get the same page if the alert is
     * wrong: a parameter name and value each.
     *
     * @param attackName the parameter's name in the attack.
     * @param attackValue the attack's value.
     * @param controlName the parameter's name in the control.
     * @param controlValue the control's value.
     */
    public record ControlPair(
            String attackName, String attackValue, String controlName, String controlValue) {}

    /**
     * Tells whether an active alert needs its attack and a control sent before it is kept (see
     * {@link #control(Alert)}), while the checks are on.
     *
     * @param alert the alert.
     * @return {@code true} if the caller should send the two requests.
     */
    public static boolean needsControl(Alert alert) {
        return alert.getMessage() != null && control(alert) != null && isEnabled();
    }

    /**
     * The attack and control for an alert of Source Code Disclosure - File Inclusion (43) or of the
     * MongoDB rule's operator check (40033), or {@code null} for any other alert.
     *
     * <ul>
     *   <li>43: the attack is the file name the rule sent; the control is a {@link
     *       #lookalike(String) value of the same shape} that names no file.
     *   <li>40033: the attack is the parameter's name with the operator the rule appended, and the
     *       value it sends with it; the control is the name with an operator MongoDB does not have.
     * </ul>
     *
     * @param alert the alert.
     * @return the control, or {@code null}.
     */
    public static ControlPair control(Alert alert) {
        String param = alert.getParam();
        String attack = alert.getAttack();
        if (param == null || param.isEmpty() || attack == null || attack.isEmpty()) {
            return null;
        }
        if (alert.getPluginId() == SOURCE_FILE_INCLUSION) {
            String lookalike = lookalike(attack);
            return lookalike.equals(attack)
                    ? null
                    : new ControlPair(param, attack, param, lookalike);
        }
        if (alert.getPluginId() == MONGODB_INJECTION && attack.startsWith(param)) {
            String operator = attack.substring(param.length());
            String value = MONGODB_OPERATOR_VALUES.get(operator);
            if (value != null) {
                return new ControlPair(attack, value, param + UNKNOWN_OPERATOR, value);
            }
        }
        return null;
    }

    /**
     * A value of the same shape that names nothing the original names: every letter rotated by 13
     * and every digit by 5, everything else (dots, slashes, dashes) kept.
     *
     * @param value the value.
     * @return the lookalike.
     */
    static String lookalike(String value) {
        StringBuilder out = new StringBuilder(value.length());
        for (char c : value.toCharArray()) {
            if (c >= 'a' && c <= 'z') {
                out.append((char) ('a' + (c - 'a' + 13) % 26));
            } else if (c >= 'A' && c <= 'Z') {
                out.append((char) ('A' + (c - 'A' + 13) % 26));
            } else if (c >= '0' && c <= '9') {
                out.append((char) ('0' + (c - '0' + 5) % 10));
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    /**
     * Tells whether the alert should be dropped after its attack and the control were sent again,
     * one right after the other, and counts and logs it if so: when both get the same status and
     * the same page, with the names and values sent (and their HTML escapes) taken out of both, the
     * difference the rule saw did not come from what it reports.
     *
     * @param alert an alert for which {@link #needsControl(Alert)} is {@code true}.
     * @param control the alert's {@link #control(Alert) control}.
     * @param attack the attack sent again, or {@code null} if it could not be sent.
     * @param sentControl the control sent right after it, or {@code null} if it could not be sent.
     * @return {@code true} if both get the same page.
     */
    public static boolean dropAfterControl(
            Alert alert, ControlPair control, HttpMessage attack, HttpMessage sentControl) {
        if (attack == null
                || sentControl == null
                || attack.getResponseHeader().isEmpty()
                || attack.getResponseHeader().getStatusCode()
                        != sentControl.getResponseHeader().getStatusCode()) {
            return false;
        }
        String[] sent = {
            control.attackName(),
            control.attackValue(),
            control.controlName(),
            control.controlValue()
        };
        if (!withoutValues(attack.getResponseBody().toString(), sent)
                .equals(withoutValues(sentControl.getResponseBody().toString(), sent))) {
            return false;
        }
        dropped(
                alert,
                alert.getPluginId() == SOURCE_FILE_INCLUSION
                        ? "a value of the same shape that names no file gets the same page"
                        : "an operator MongoDB does not have changes the page the same way");
        return true;
    }

    private static final Pattern TITLE =
            Pattern.compile("<title[^>]{0,200}>([^<]{0,500})</title", Pattern.CASE_INSENSITIVE);

    /**
     * Tells whether the request sent again got the same kind of page as it did before the scan: the
     * same status and the same title. A sign-in page after the session ended, an error page about a
     * stale anti-CSRF token, or a page that blocks the scanner is not, and the comparison of such
     * pages proves nothing about the parameter. A recorded request without a response cannot tell.
     */
    static boolean samePageKind(HttpMessage seen, HttpMessage again) {
        return seen != null
                && seen.getResponseHeader().getStatusCode() > 0
                && seen.getResponseHeader().getStatusCode()
                        == again.getResponseHeader().getStatusCode()
                && Objects.equals(
                        title(seen.getResponseBody().toString()),
                        title(again.getResponseBody().toString()));
    }

    private static String title(String body) {
        Matcher matcher = TITLE.matcher(body);
        return matcher.find() ? matcher.group(1).strip() : null;
    }

    /**
     * The body with its HTML escapes undone and every occurrence of the values taken out, longest
     * first, as sent and URL-encoded.
     */
    static String withoutValues(String body, String... values) {
        String text = StringEscapeUtils.unescapeHtml4(body);
        List<String> forms = new ArrayList<>();
        for (String value : values) {
            if (value != null && !value.isEmpty()) {
                forms.add(value);
                forms.add(URLEncoder.encode(value, StandardCharsets.UTF_8));
            }
        }
        forms.sort((a, b) -> Integer.compare(b.length(), a.length()));
        for (String form : forms) {
            text = text.replace(form, "");
        }
        return text;
    }

    private static int indexOfAny(String text, char a, char b) {
        int first = text.indexOf(a);
        int second = text.indexOf(b);
        if (first < 0) {
            return second;
        }
        return second < 0 ? first : Math.min(first, second);
    }

    /** Asks the Retire add-on's own repository, through its public model class. */
    private static final class RetireScanner implements LibraryScanner {

        private Object repo;
        private Method scan;
        private boolean failed;

        @Override
        public synchronized Boolean vulnerable(HttpMessage message) {
            if (!load()) {
                return null;
            }
            try {
                return scan.invoke(repo, message) != null;
            } catch (ReflectiveOperationException | RuntimeException e) {
                LOGGER.debug("Retire scan failed: {}", e.getMessage());
                return null;
            }
        }

        private boolean load() {
            if (repo != null) {
                return true;
            }
            if (failed) {
                return false;
            }
            try {
                Extension extension =
                        Control.getSingleton().getExtensionLoader().getExtension(RETIRE_EXTENSION);
                if (extension == null) {
                    return false;
                }
                Class<?> type =
                        Class.forName(
                                RETIRE_REPO_CLASS, true, extension.getClass().getClassLoader());
                Constructor<?> constructor = type.getConstructor(String.class);
                Object loaded = constructor.newInstance(RETIRE_REPO_RESOURCE);
                scan = type.getMethod("scanJS", HttpMessage.class);
                repo = loaded;
                return true;
            } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
                failed = true;
                LOGGER.warn(
                        "Cannot read the Retire repository, keeping its alerts: {}",
                        e.getMessage());
                return false;
            }
        }
    }
}
