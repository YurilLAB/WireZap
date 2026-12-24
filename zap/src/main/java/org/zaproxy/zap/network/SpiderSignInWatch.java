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
package org.zaproxy.zap.network;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.utils.Stats;

/**
 * Watches the Traditional Spider for a sign-in partway through its crawl.
 *
 * <p>The Spider add-on fetches each resource once. When it signs in through a form after it fetched
 * pages that asked for a sign-in, it does not fetch those pages again, so they are not crawled
 * signed in. This keeps the number of such pages in the statistic {@link #STATS_UNREVISITED} and
 * logs them.
 *
 * <ul>
 *   <li>A page asks for a sign-in when a {@code GET} for it is answered with 401 or 403, or with a
 *       302, 303 or 307 redirect to another path of the same origin. A redirect that only adds or
 *       removes a trailing slash does not count.
 *   <li>A sign-in is a {@code POST} with a password field ({@code pass} or {@code pwd} in a field
 *       name) that is answered with a redirect that sets a cookie. A sign-in form that is refused
 *       is usually shown again with 200, so it does not count.
 *   <li>A page counts until the Spider receives a 2xx response for it.
 * </ul>
 *
 * @since 2.18.0
 */
public final class SpiderSignInWatch {

    /** The statistic with the number of sign-ins after which pages were left. */
    public static final String STATS_SIGN_INS = "stats.wirezap.spider.signin";

    /**
     * The statistic with the number of pages that asked for a sign-in before the Spider signed in
     * and were not fetched since.
     */
    public static final String STATS_UNREVISITED = "stats.wirezap.spider.signin.unrevisited";

    /** The most pages kept, in each set. */
    static final int MAX_PAGES = 4096;

    /** The most pages a log message names. */
    static final int NAMED_PAGES = 5;

    private static final Logger LOGGER = LogManager.getLogger(SpiderSignInWatch.class);

    /** The words of a field name that make it a password field (passengers, passport do not). */
    private static final Set<String> PASSWORD_WORDS =
            Set.of(
                    "pass",
                    "passw",
                    "passwd",
                    "password",
                    "passwort",
                    "pwd",
                    "pswd",
                    "pw",
                    "passphrase",
                    "passcode");

    private static final Pattern MULTIPART_NAME = Pattern.compile("name=\"([^\"]*)\"");
    private static final Set<Integer> REFUSALS = Set.of(401, 403);
    private static final Set<Integer> TEMPORARY_REDIRECTS = Set.of(302, 303, 307);

    private static final SpiderSignInWatch INSTANCE =
            new SpiderSignInWatch(SpiderSignInWatch::currentSession);

    private final Supplier<Object> session;
    private Object watchedSession;

    /** The pages that asked for a sign-in and were not fetched since, the oldest first. */
    private final Set<String> walls = new LinkedHashSet<>();

    /** The pages left by a sign-in that were not fetched since, the oldest first. */
    private final Set<String> unrevisited = new LinkedHashSet<>();

    SpiderSignInWatch(Supplier<Object> session) {
        this.session = session;
    }

    /**
     * Gets the watch shared by all senders.
     *
     * @return the watch, never {@code null}.
     */
    public static SpiderSignInWatch getInstance() {
        return INSTANCE;
    }

    /**
     * Records a message the Traditional Spider sent and received a response for.
     *
     * @param message the message, might be {@code null}.
     */
    public void observe(HttpMessage message) {
        if (message == null || message.getResponseHeader().isEmpty()) {
            return;
        }
        try {
            observeChecked(message);
        } catch (RuntimeException e) {
            LOGGER.debug("Could not check a Spider message for a sign-in: {}", e.getMessage());
        }
    }

    private void observeChecked(HttpMessage message) {
        HttpRequestHeader request = message.getRequestHeader();
        String method = request.getMethod();
        String url = request.getURI().toString();
        int status = message.getResponseHeader().getStatusCode();
        if (HttpRequestHeader.GET.equalsIgnoreCase(method)) {
            boolean wall = asksForSignIn(url, status, message);
            synchronized (this) {
                checkSession();
                if (status >= 200 && status < 300) {
                    walls.remove(url);
                    if (unrevisited.remove(url)) {
                        Stats.decCounter(STATS_UNREVISITED);
                    }
                } else if (wall) {
                    add(walls, url);
                }
            }
        } else if (HttpRequestHeader.POST.equalsIgnoreCase(method) && signsIn(status, message)) {
            List<String> left = new ArrayList<>();
            synchronized (this) {
                checkSession();
                for (String page : walls) {
                    if (add(unrevisited, page)) {
                        left.add(page);
                    }
                }
                walls.clear();
                if (left.isEmpty()) {
                    return;
                }
                Stats.incCounter(STATS_SIGN_INS);
                Stats.incCounter(STATS_UNREVISITED, left.size());
            }
            LOGGER.warn(
                    "The Spider signed in at {} partway through its crawl. It does not fetch a page"
                            + " twice, so {} page(s) it had fetched before, which asked for a sign-in,"
                            + " were not crawled signed in: {}. To crawl signed-in pages, spider as a"
                            + " context user.",
                    url,
                    left.size(),
                    named(left));
        }
    }

    /** Forgets every page, as a new session does. The statistics are left as they are. */
    public synchronized void clear() {
        walls.clear();
        unrevisited.clear();
    }

    /** Gets the pages left by a sign-in that were not fetched since, for tests. */
    synchronized List<String> unrevisited() {
        checkSession();
        return new ArrayList<>(unrevisited);
    }

    static String named(List<String> pages) {
        String names = String.join(", ", pages.subList(0, Math.min(NAMED_PAGES, pages.size())));
        return pages.size() > NAMED_PAGES
                ? names + " and " + (pages.size() - NAMED_PAGES) + " more"
                : names;
    }

    private static boolean add(Set<String> pages, String page) {
        if (!pages.add(page)) {
            return false;
        }
        if (pages.size() > MAX_PAGES) {
            Iterator<String> oldest = pages.iterator();
            oldest.next();
            oldest.remove();
        }
        return true;
    }

    private void checkSession() {
        Object current = session.get();
        if (!current.equals(watchedSession)) {
            watchedSession = current;
            walls.clear();
            unrevisited.clear();
        }
    }

    static boolean asksForSignIn(String url, int status, HttpMessage message) {
        if (REFUSALS.contains(status)) {
            return true;
        }
        if (!TEMPORARY_REDIRECTS.contains(status)) {
            return false;
        }
        List<String> locations = message.getResponseHeader().getHeaderValues(HttpHeader.LOCATION);
        if (locations.size() != 1 || locations.get(0).isBlank()) {
            return false;
        }
        try {
            URI page = new URI(url);
            URI target = page.resolve(locations.get(0).trim());
            return sameOrigin(page, target) && !samePath(page.getPath(), target.getPath());
        } catch (URISyntaxException | IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean sameOrigin(URI page, URI target) {
        return lower(page.getScheme()).equals(lower(target.getScheme()))
                && lower(page.getHost()).equals(lower(target.getHost()))
                && port(page) == port(target);
    }

    private static int port(URI uri) {
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        return "https".equals(lower(uri.getScheme())) ? 443 : 80;
    }

    private static String lower(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

    private static boolean samePath(String first, String second) {
        return trimSlashes(first).equals(trimSlashes(second));
    }

    private static String trimSlashes(String path) {
        String value = path == null ? "" : path;
        int end = value.length();
        while (end > 0 && value.charAt(end - 1) == '/') {
            end--;
        }
        return value.substring(0, end);
    }

    static boolean signsIn(int status, HttpMessage message) {
        if (status < 300 || status >= 400) {
            return false;
        }
        if (message.getResponseHeader().getHeaderValues(HttpHeader.SET_COOKIE).isEmpty()) {
            return false;
        }
        return fieldNames(message).stream().anyMatch(SpiderSignInWatch::isPasswordField);
    }

    /**
     * Whether a field name names a password: one of its words, split at anything but a letter and
     * where a lower-case letter meets an upper-case one, is a password word ({@code user_pass},
     * {@code userPassword}, {@code PWD}; not {@code passengers}, {@code passport_no}).
     */
    static boolean isPasswordField(String name) {
        int start = -1;
        for (int i = 0; i <= name.length(); i++) {
            char c = i < name.length() ? name.charAt(i) : ' ';
            boolean letter = Character.isLetter(c);
            boolean boundary =
                    !letter
                            || (start >= 0
                                    && Character.isUpperCase(c)
                                    && Character.isLowerCase(name.charAt(i - 1)));
            if (boundary && start >= 0) {
                if (PASSWORD_WORDS.contains(name.substring(start, i).toLowerCase(Locale.ROOT))) {
                    return true;
                }
                start = -1;
            }
            if (letter && start < 0) {
                start = i;
            }
        }
        return false;
    }

    private static List<String> fieldNames(HttpMessage message) {
        String type = message.getRequestHeader().getHeader(HttpHeader.CONTENT_TYPE);
        String contentType = type == null ? "" : type.toLowerCase(Locale.ROOT);
        String body = message.getRequestBody().toString();
        List<String> names = new ArrayList<>();
        if (contentType.contains("multipart/form-data")) {
            Matcher matcher = MULTIPART_NAME.matcher(body);
            while (matcher.find()) {
                names.add(matcher.group(1));
            }
        } else if (contentType.contains("json")) {
            addJsonKeys(body, names);
        } else {
            for (String pair : body.split("&")) {
                String name = pair.split("=", 2)[0];
                try {
                    names.add(URLDecoder.decode(name, StandardCharsets.UTF_8));
                } catch (IllegalArgumentException e) {
                    names.add(name);
                }
            }
        }
        return names;
    }

    /**
     * Adds the text of each string that a colon follows. Reads the body once, by hand: a pattern
     * for strings with escapes runs out of stack on a long value.
     */
    private static void addJsonKeys(String body, List<String> names) {
        int start = -1;
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (start >= 0 && c == '\\') {
                i++;
            } else if (c == '"') {
                if (start < 0) {
                    start = i + 1;
                    continue;
                }
                int next = i + 1;
                while (next < body.length() && Character.isWhitespace(body.charAt(next))) {
                    next++;
                }
                if (next < body.length() && body.charAt(next) == ':') {
                    names.add(body.substring(start, i));
                }
                start = -1;
                i = next - 1;
            }
        }
    }

    private static Object currentSession() {
        Session current = Model.getSingleton().getSession();
        return List.of(current, current.getSessionId());
    }
}
