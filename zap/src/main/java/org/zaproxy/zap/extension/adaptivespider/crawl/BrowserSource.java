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
package org.zaproxy.zap.extension.adaptivespider.crawl;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Runs fetched pages in a headless Chromium and reports what they show once their scripts ran:
 * links and forms the scripts built, history routes, requests the scripts made, and what clicking
 * their controls and opening their client-side routes adds.
 *
 * <p>The browser sends nothing itself. Each page is loaded from the answer the crawl already
 * fetched; every request the page makes after that is paused and handed to the crawl ({@link
 * DiscoverySource.Sink#request}), which answers a read it may send and records anything else as
 * attack surface. A navigation away from the page is reported as a link and cancelled, so the page
 * stays. Images, fonts, styles and beacons are refused without a request. Anything the source does
 * not see (a WebSocket, the browser's own traffic) goes to a proxy that refuses it ({@link
 * CdpBrowser}).
 *
 * <p>Each identity gets its own browser context (cookies, storage), and pages are sampled: at most
 * {@link BrowserOptions#pagesPerTemplate()} per template and {@link BrowserOptions#maxPages()} per
 * identity. Called on the crawl's thread only.
 */
final class BrowserSource implements DiscoverySource, AutoCloseable {

    private static final Logger LOGGER = LogManager.getLogger(BrowserSource.class);

    /** Starts the browser (tests may start it differently). */
    interface Launcher {
        CdpBrowser launch() throws IOException;
    }

    static final long COMMAND_MILLIS = 15_000;
    static final long START_MILLIS = 30_000;

    /** A page has settled when no request was paused for this long. */
    static final long QUIET_MILLIS = 200;

    /** The most a page may take to load before its links are read. */
    static final long LOAD_MILLIS = 8_000;

    /** The most one click, change or route may take to settle. */
    static final long EVENT_SETTLE_MILLIS = 1_500;

    /** Answers larger than this are refused to the page (the crawl still has them). */
    static final int MAX_ANSWER_BYTES = 16 * 1024 * 1024;

    /** The rendered document read per collection. */
    static final int MAX_RENDERED_CHARS = 4 * 1024 * 1024;

    /** Client-side routes opened per identity. */
    static final int MAX_ROUTES = 1_000;

    /** Rounds of finding new controls after the page changed. */
    static final int EVENT_ROUNDS = 3;

    /**
     * Controls an earlier click removed before they were used, reached again per page by loading
     * the page again and repeating the clicks before them.
     */
    static final int MAX_REPLAYS = 5;

    /**
     * Page loads a click sequence may cross: a click that loads another page of the site while the
     * tab holds session storage is followed there, in a tab that starts with that storage, up to
     * this many pages after the crawl's own.
     */
    static final int MAX_CHAIN = 3;

    /** Pages followed so from one page the crawl runs in the browser. */
    static final int MAX_FOLLOWED = 6;

    /** Session storage larger than this is not carried to the next page. */
    static final int MAX_SESSION_CHARS = 64 * 1024;

    /** The tab's session storage, as a JSON array of [key, value]. */
    static final String SESSION =
            """
            (() => {
              try {
                const r = [];
                for (let i = 0; i < sessionStorage.length && i < 500; i++) {
                  const k = sessionStorage.key(i);
                  r.push([k, sessionStorage.getItem(k)]);
                }
                return JSON.stringify(r);
              } catch (e) { return '[]'; }
            })()
            """;

    /** Page failures in a row after which the browser is no longer used. */
    static final int MAX_FAILURES = 3;

    /**
     * Polling: once requests of one shape (method, origin, path and parameter names) got the same
     * answer this many times in a row, the page's further requests of that shape are refused
     * without a request. A feed whose pages differ ({@code ?page=N}) is not polling.
     */
    static final int POLL_SAME_ANSWERS = 3;

    /** The last path segments of SockJS's polling and streaming transports. */
    private static final java.util.regex.Pattern SOCKJS_TRANSPORT =
            java.util.regex.Pattern.compile(
                    ".*/(?:xhr|xhr_send|xhr_streaming|eventsource|htmlfile|jsonp|jsonp_send)$");

    /** What a page loads that does not change what it links to: refused without a request. */
    static final Set<String> REFUSED_TYPES =
            Set.of(
                    "Image",
                    "Media",
                    "Font",
                    "Stylesheet",
                    "TextTrack",
                    "Ping",
                    "CSPViolationReport",
                    "Manifest",
                    "SignedExchange",
                    "Prefetch",
                    "Preflight",
                    "FedCM");

    /**
     * Takes WebRTC away from every frame: it reaches the network over UDP, past the interception
     * and the proxy. One of two layers: the browser is also started with WebRTC kept off UDP
     * ({@link CdpBrowser#WEBRTC_POLICY}), which a page cannot undo.
     */
    static final String WEBRTC_GUARD =
            """
            (() => {
              for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection',
                  'RTCDataChannel', 'RTCRtpSender', 'RTCRtpReceiver', 'RTCIceCandidate']) {
                try {
                  Object.defineProperty(window, name,
                      {value: undefined, writable: false, configurable: false});
                } catch (e) {}
              }
            })();
            """;

    /** For tests: false leaves pages their WebRTC, to check the browser's own layer. */
    static volatile boolean guardWebRtc = true;

    static final String HOOKS =
            """
            (() => {
              if (window.__wzState) { return; }
              const handlers = [];
              const known = new WeakSet();
              const kinds = new Set(['click', 'dblclick', 'mousedown', 'mouseup', 'pointerdown',
                  'pointerup', 'touchstart', 'touchend', 'submit', 'change', 'input', 'keydown',
                  'keyup', 'keypress']);
              const add = EventTarget.prototype.addEventListener;
              EventTarget.prototype.addEventListener = function (type, listener, options) {
                try {
                  if (this instanceof Element && kinds.has(String(type)) && !known.has(this)) {
                    known.add(this);
                    if (handlers.length < 20000) { handlers.push(this); }
                  }
                } catch (e) {}
                return add.call(this, type, listener, options);
              };
              const routes = [];
              const opened = [];
              const absolute = (u) => {
                try { return String(new URL(String(u), location.href)); } catch (e) { return null; }
              };
              for (const name of ['pushState', 'replaceState']) {
                const original = history[name];
                history[name] = function (state, title, url) {
                  if (url !== undefined && url !== null) {
                    const a = absolute(url);
                    if (a && routes.length < 1000) { routes.push(a); }
                  }
                  return original.apply(this, arguments);
                };
              }
              window.open = function (url) {
                if (url !== undefined && url !== null && url !== '') {
                  const a = absolute(url);
                  if (a && opened.length < 1000) { opened.push(a); }
                }
                return null;
              };
              window.close = function () {};
              window.print = function () {};
              Object.defineProperty(window, '__wzState', {
                value: {handlers, routes, opened, fired: new WeakSet(), targets: []},
                enumerable: false
              });
            })();
            """;

    static final String COLLECT =
            """
            (() => {
              const st = window.__wzState || {routes: [], opened: []};
              const root = document.documentElement;
              let html = root ? root.outerHTML : '';
              const cut = html.length > LIMIT;
              if (cut) { html = html.slice(0, LIMIT); }
              return JSON.stringify({base: document.baseURI, html, cut,
                  routes: st.routes.splice(0), opened: st.opened.splice(0)});
            })()
            """
                    .replace("LIMIT", Integer.toString(MAX_RENDERED_CHARS));

    static final String SIGNATURE =
            """
            (() => {
              const root = document.documentElement;
              return root ? root.outerHTML.length + ':' + document.getElementsByTagName('*').length
                  + ':' + location.href : '';
            })()
            """;

    /** Lists the controls not used yet: listeners, handler attributes and button-like elements. */
    static final String TARGETS =
            """
            (() => {
              const st = window.__wzState;
              if (!st) { return 0; }
              const out = [];
              const listed = new Set();
              const take = (el) => {
                if (el && el.isConnected && !st.fired.has(el) && !listed.has(el)
                    && el !== document.body && el !== document.documentElement) {
                  listed.add(el);
                  out.push(el);
                }
              };
              st.handlers.forEach(take);
              const props = ['onclick', 'ondblclick', 'onmousedown', 'onmouseup', 'onchange',
                  'oninput', 'onsubmit', 'onkeydown', 'onkeyup'];
              // A listener on a container (delegation) answers clicks on what looks clickable:
              // the outermost element with a pointer cursor that is not a plain link.
              const pointer = (el) => {
                try { return getComputedStyle(el).cursor === 'pointer'; } catch (e) { return false; }
              };
              const plainLink = (el) => {
                if (el.tagName !== 'A' || !el.hasAttribute('href')) { return false; }
                const h = el.getAttribute('href').trim().toLowerCase();
                return !(h === '' || h.startsWith('#') || h.startsWith('javascript:'));
              };
              let n = 0;
              for (const el of document.querySelectorAll('body *')) {
                if (++n > 5000) { break; }
                if (props.some((p) => typeof el[p] === 'function')) {
                  take(el);
                } else if (pointer(el) && !plainLink(el)
                    && !(el.parentElement && pointer(el.parentElement))) {
                  take(el);
                }
              }
              document.querySelectorAll('button, input[type=button], input[type=submit], '
                  + 'input[type=image], [role=button], [role=link], [role=tab], [role=menuitem], '
                  + 'a[href^="javascript:" i], a[href="#"], a:not([href]), summary, select, '
                  + '[data-href], [data-url], [data-action], [data-method], [hx-get], [hx-post], '
                  + '[hx-put], [hx-patch], [hx-delete], [ng-click]').forEach(take);
              st.targets = out;
              return out.length;
            })()
            """;

    /** The labels of every control {@link #TARGETS} listed, as {@link #LABEL} gives them. */
    static final String LABELS =
            """
            (() => {
              const st = window.__wzState;
              if (!st || !st.targets) { return []; }
              return st.targets.map((el) => {
                if (!el || !el.isConnected) { return null; }
                const parts = [el.innerText || '', el.value || '', el.getAttribute('title') || '',
                    el.getAttribute('aria-label') || '', el.id || '', el.getAttribute('name') || '',
                    el.getAttribute('href') || '', el.getAttribute('onclick') || ''];
                return parts.join(' ').replace(/\\s+/g, ' ').trim().slice(0, 300);
              });
            })()
            """;

    /** The text and labels of control INDEX, taken before it is used. */
    static final String LABEL =
            """
            ((i) => {
              const st = window.__wzState;
              const el = st && st.targets[i];
              if (!el || !el.isConnected) { return null; }
              const parts = [el.innerText || '', el.value || '', el.getAttribute('title') || '',
                  el.getAttribute('aria-label') || '', el.id || '', el.getAttribute('name') || '',
                  el.getAttribute('href') || '', el.getAttribute('onclick') || ''];
              return parts.join(' ').replace(/\\s+/g, ' ').trim().slice(0, 300);
            })(INDEX)
            """;

    /**
     * The form control INDEX belongs to (its {@code form} attribute or the form around it), as
     * HTML, or {@code null}: what the control leads to is judged as that form.
     */
    static final String FORM =
            """
            ((i) => {
              const st = window.__wzState;
              const el = st && st.targets[i];
              if (!el || !el.isConnected) { return null; }
              const f = el.form || (el.closest && el.closest('form'));
              return f ? f.outerHTML.slice(0, 262144) : null;
            })(INDEX)
            """;

    /**
     * Uses control INDEX: fills the empty fields of its form (or of the page, for a control outside
     * any form), then clicks it, or changes it if it is a field. Passwords stay empty.
     */
    static final String FIRE =
            """
            ((i) => {
              const st = window.__wzState;
              const el = st && st.targets[i];
              if (!el || !el.isConnected) { return 'gone'; }
              st.fired.add(el);
              for (const t of document.querySelectorAll('[target]')) { t.removeAttribute('target'); }
              const value = (f) => {
                const type = (f.type || '').toLowerCase();
                const name = ((f.name || '') + ' ' + (f.id || '')).toLowerCase();
                if (type === 'email' || name.includes('mail')) { return 'wirezap@example.com'; }
                if (type === 'number' || type === 'range') { return f.min || '1'; }
                if (type === 'tel' || name.includes('phone')) { return '5550100'; }
                if (type === 'url') { return 'https://example.com/'; }
                if (type === 'date') { return '2026-01-01'; }
                if (type === 'time') { return '12:00'; }
                if (type === 'color') { return '#336699'; }
                return 'WireZap';
              };
              const skipped = ['hidden', 'password', 'file', 'submit', 'button', 'image', 'reset',
                  'checkbox', 'radio'];
              const fill = (form) => {
                for (const f of form.querySelectorAll('input, textarea')) {
                  const type = (f.type || 'text').toLowerCase();
                  if (skipped.includes(type) || f.value) { continue; }
                  f.value = value(f);
                  f.dispatchEvent(new Event('input', {bubbles: true}));
                  f.dispatchEvent(new Event('change', {bubbles: true}));
                }
              };
              try {
                const tag = el.tagName.toLowerCase();
                const type = (el.type || '').toLowerCase();
                if (tag === 'select') {
                  if (el.options.length > 1) {
                    el.selectedIndex = (el.selectedIndex + 1) % el.options.length;
                  }
                  el.dispatchEvent(new Event('input', {bubbles: true}));
                  el.dispatchEvent(new Event('change', {bubbles: true}));
                  return 'change';
                }
                const field = (tag === 'input' && !['button', 'submit', 'image', 'reset',
                    'checkbox', 'radio'].includes(type)) || tag === 'textarea';
                if (field) {
                  if (type === 'password' || type === 'file' || type === 'hidden') {
                    return 'skip';
                  }
                  if (!el.value) { el.value = value(el); }
                  el.dispatchEvent(new Event('input', {bubbles: true}));
                  el.dispatchEvent(new KeyboardEvent('keyup', {bubbles: true, key: 'a'}));
                  el.dispatchEvent(new Event('change', {bubbles: true}));
                  return 'input';
                }
                if (type === 'reset') { return 'skip'; }
                // Its form's fields, or the page's when it has no form (fields bound by script).
                const form = el.form || (el.closest ? el.closest('form') : null);
                fill(form || document);
                for (const kind of ['pointerdown', 'mousedown', 'pointerup', 'mouseup']) {
                  el.dispatchEvent(new MouseEvent(kind, {bubbles: true, cancelable: true,
                      view: window}));
                }
                if (typeof el.click === 'function') {
                  el.click();
                } else {
                  el.dispatchEvent(new MouseEvent('click', {bubbles: true, cancelable: true,
                      view: window}));
                }
                return 'click';
              } catch (e) {
                return 'error';
              }
            })(INDEX)
            """;

    private final BrowserOptions options;
    private final Launcher launcher;

    /** The crawl's: whose dedup keys the crawl's pages have. */
    private final Canonicalizer canonicalizer;

    private CdpBrowser browser;
    private String disabled;
    private boolean busy;
    private int failures;

    private String identity;
    private String contextId;
    private String targetId;
    private String session;
    private long commandMillis = COMMAND_MILLIS;
    private String mainFrame;
    private boolean crashed;
    private int identityPages;
    private boolean capNoted;

    /** Whether the crawl was told the browser runs without its sandbox. */
    private boolean sandboxNoted;

    private final Map<String, Integer> perTemplate = new HashMap<>();
    private final Set<String> routesSeen = new HashSet<>();

    /** Gaps recorded once: push channels and polling, per origin and path. */
    private final Set<String> notedOnce = new HashSet<>();

    private Load load;

    private int pagesRun;
    private int eventsFired;
    private int routesOpened;
    private int answered;
    private int refused;
    private int blocked;
    private int navigations;

    /** Controls an earlier click removed that were reached by loading the page again. */
    private int replays;

    /** Pages a click loaded with session storage, run with it. */
    private int followed;

    private int formSubmissions;

    BrowserSource(BrowserOptions options) {
        this(options, new Canonicalizer());
    }

    /** Starts the browser, with or without its sandbox. */
    interface Starter {
        CdpBrowser start(boolean noSandbox) throws IOException;
    }

    static final String NO_SANDBOX_OPTION = "adaptiveSpider.browser.allowNoSandbox";

    BrowserSource(BrowserOptions options, Canonicalizer canonicalizer) {
        this(options, () -> launch(options), canonicalizer);
    }

    BrowserSource(BrowserOptions options, Launcher launcher) {
        this(options, launcher, new Canonicalizer());
    }

    BrowserSource(BrowserOptions options, Launcher launcher, Canonicalizer canonicalizer) {
        this.options = options;
        this.launcher = launcher;
        this.canonicalizer = canonicalizer;
    }

    /**
     * Starts the browser in its sandbox. As root on Linux, or when the sandbox cannot start (some
     * containers), it starts without it only if the options allow that ({@link
     * BrowserOptions#withNoSandboxAllowed()}); otherwise it does not start.
     */
    static CdpBrowser launch(BrowserOptions options) throws IOException {
        boolean root =
                System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("linux")
                        && "root".equals(System.getProperty("user.name"));
        return launch(
                root,
                options.allowNoSandbox(),
                noSandbox -> CdpBrowser.launch(options.executable(), noSandbox, START_MILLIS));
    }

    static CdpBrowser launch(boolean root, boolean allowNoSandbox, Starter starter)
            throws IOException {
        if (root) {
            if (!allowNoSandbox) {
                throw new IOException(
                        "its sandbox cannot run as root; set "
                                + NO_SANDBOX_OPTION
                                + "=true to run it without");
            }
            LOGGER.warn("Adaptive Spider browser runs as root: started without its sandbox.");
            return starter.start(true);
        }
        try {
            return starter.start(false);
        } catch (IOException e) {
            if (!String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT).contains("sandbox")) {
                throw e;
            }
            if (!allowNoSandbox) {
                throw new IOException(
                        "its sandbox could not start ("
                                + e.getMessage()
                                + "); set "
                                + NO_SANDBOX_OPTION
                                + "=true to run it without",
                        e);
            }
            LOGGER.warn(
                    "Adaptive Spider browser could not start its sandbox ({}): started without it.",
                    e.getMessage());
            return starter.start(true);
        }
    }

    @Override
    public String getName() {
        return Lead.SOURCE_BROWSER;
    }

    @Override
    public boolean accepts(Page page) {
        int status = page.getStatus();
        return disabled == null
                && !busy
                && page.getHtml() != null
                && "GET".equalsIgnoreCase(page.getMethod())
                && status >= 200
                && status < 300
                && hasScript(page.getHtml());
    }

    /** A page without scripts or handlers renders as it was fetched: nothing to run. */
    static boolean hasScript(HtmlPage html) {
        if (!html.getScriptSrcs().isEmpty()
                || !html.getInlineScripts().isEmpty()
                || !html.getEventHandlers().isEmpty()) {
            return true;
        }
        for (HtmlPage.Link link : html.getLinks()) {
            if (link.href() != null
                    && link.href().strip().toLowerCase(Locale.ROOT).startsWith("javascript:")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether the page would be run if it came now, with {@code waiting} more pages of its template
     * and {@code waitingPages} in all already waiting for the browser (its sampling).
     */
    boolean wouldRun(Page page, int waiting, int waitingPages) {
        if (!accepts(page)) {
            return false;
        }
        if (!page.getIdentityName().equals(identity)) {
            return waiting < options.pagesPerTemplate() && waitingPages < options.maxPages();
        }
        return identityPages + waitingPages < options.maxPages()
                && perTemplate.getOrDefault(page.getTemplateKey(), 0) + waiting
                        < options.pagesPerTemplate();
    }

    @Override
    public void discover(Page page, Sink sink) {
        busy = true;
        try {
            if (!page.getIdentityName().equals(identity)) {
                switchIdentity(page.getIdentityName());
            }
            if (identityPages >= options.maxPages()) {
                if (!capNoted) {
                    capNoted = true;
                    sink.gap(
                            "cap",
                            page.getUrl().getOrigin(),
                            "browser: "
                                    + identityPages
                                    + " pages run in the browser, later pages read without it"
                                    + " (cap "
                                    + options.maxPages()
                                    + ")");
                }
                return;
            }
            String template = page.getTemplateKey();
            int sampled = perTemplate.getOrDefault(template, 0);
            if (sampled >= options.pagesPerTemplate()) {
                return;
            }
            perTemplate.put(template, sampled + 1);
            identityPages++;
            ensureTarget();
            if (!sandboxNoted && !browser.isSandboxed()) {
                sandboxNoted = true;
                sink.gap(
                        "risk",
                        page.getUrl().getOrigin(),
                        "browser: runs without its sandbox ("
                                + NO_SANDBOX_OPTION
                                + "): the pages' scripts are not isolated from this machine");
            }
            Load first = new Load(page, sink, 0, null);
            run(first);
            follow(first, new int[] {MAX_FOLLOWED, 0});
            failures = 0;
        } catch (Halted e) {
            throw e;
        } catch (CdpBrowser.ClosedException e) {
            stop(sink, page, e.getMessage());
        } catch (IOException | RuntimeException e) {
            failures++;
            LOGGER.debug("Browser failed on {}: {}", page.getUrl(), e.toString());
            sink.gap(
                    "error",
                    page.getUrl().getRequestUrl(),
                    "browser: page not explored: " + e.getMessage());
            closeTarget();
            if (failures >= MAX_FAILURES) {
                stop(sink, page, failures + " pages failed in a row");
            }
        } finally {
            load = null;
            // Every page ends with its tab (B1): a timer, a meta refresh or a poll of this page
            // must not run on, and an event it left behind is of a session no page answers.
            closeTarget();
            busy = false;
        }
    }

    private void stop(Sink sink, Page page, String why) {
        disabled = why;
        sink.gap(
                "error",
                page.getUrl().getRequestUrl(),
                "browser stopped (" + why + "): later pages read without it");
        LOGGER.warn("Adaptive Spider browser stopped: {}", why);
        closeBrowser();
    }

    private void switchIdentity(String name) {
        closeTarget();
        if (contextId != null && browser != null && !browser.isClosed()) {
            try {
                browser.call(
                        "Target.disposeBrowserContext",
                        Map.of("browserContextId", contextId),
                        null,
                        commandMillis);
            } catch (IOException e) {
                LOGGER.debug("Browser context not disposed: {}", e.getMessage());
            }
        }
        contextId = null;
        identity = name;
        identityPages = 0;
        capNoted = false;
        perTemplate.clear();
        routesSeen.clear();
    }

    private void ensureTarget() throws IOException {
        if (browser == null) {
            try {
                browser = launcher.launch();
            } catch (IOException e) {
                // It would not start for the next page either.
                throw new CdpBrowser.ClosedException(e.getMessage());
            }
            browser.setHandler(this::onEvent);
            if (!browser.isSandboxed()) {
                LOGGER.warn("Adaptive Spider browser runs without its sandbox.");
            }
        }
        if (contextId == null) {
            contextId =
                    Json.string(
                            browser.call(
                                            "Target.createBrowserContext",
                                            Map.of("disposeOnDetach", true),
                                            null,
                                            commandMillis)
                                    .get("browserContextId"));
            try {
                browser.call(
                        "Browser.setDownloadBehavior",
                        Map.of("behavior", "deny", "browserContextId", contextId),
                        null,
                        commandMillis);
            } catch (CdpBrowser.ProtocolException e) {
                LOGGER.debug("Downloads not denied: {}", e.getMessage());
            }
        }
        if (session == null) {
            Map<String, Object> created =
                    browser.call(
                            "Target.createTarget",
                            Map.of("url", "about:blank", "browserContextId", contextId),
                            null,
                            commandMillis);
            targetId = Json.string(created.get("targetId"));
            session =
                    Json.string(
                            browser.call(
                                            "Target.attachToTarget",
                                            Map.of("targetId", targetId, "flatten", true),
                                            null,
                                            commandMillis)
                                    .get("sessionId"));
            crashed = false;
            call("Page.enable", Map.of());
            call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    Map.of("source", (guardWebRtc ? WEBRTC_GUARD : "") + HOOKS));
            Map<String, Object> pattern = new LinkedHashMap<>();
            pattern.put("urlPattern", "*");
            pattern.put("requestStage", "Request");
            call("Fetch.enable", Map.of("patterns", List.of(pattern)));
            mainFrame =
                    Json.string(
                            Json.object(
                                            Json.object(
                                                            call("Page.getFrameTree", Map.of())
                                                                    .get("frameTree"))
                                                    .get("frame"))
                                    .get("id"));
        }
    }

    private Map<String, Object> call(String method, Map<String, Object> params) throws IOException {
        return browser.call(method, params, session, commandMillis);
    }

    /** How long one browser command may take (tests shorten it). */
    void setCommandMillis(long millis) {
        this.commandMillis = millis;
    }

    /** One page: load, read, use its controls, open its routes. */
    private void run(Load l) throws IOException {
        load = l;
        pagesRun++;
        long deadline = System.currentTimeMillis() + options.pageMillis();
        l.lastActivity = System.currentTimeMillis();
        Map<String, Object> nav = call("Page.navigate", Map.of("url", l.url.getRequestUrl()));
        if (nav.get("errorText") != null && l.awaitingDocument) {
            throw new IOException("navigation failed: " + nav.get("errorText"));
        }
        settle(l, Math.min(deadline, System.currentTimeMillis() + LOAD_MILLIS), true);
        if (l.awaitingDocument) {
            throw new IOException("the page was not requested by the browser");
        }
        if (!l.loaded && !l.sink.halted()) {
            l.sink.gap(
                    "cap",
                    l.url.getRequestUrl(),
                    "browser: the page did not finish loading in "
                            + LOAD_MILLIS / 1000
                            + " s, read as it was");
        }
        checkCrash();
        collect(l);
        fireEvents(l, deadline, options.eventsPerPage(), true);
        visitRoutes(l, deadline);
    }

    private void checkCrash() throws IOException {
        if (crashed) {
            throw new IOException("the page crashed the browser tab");
        }
    }

    /** Handles events until the page has been quiet (and loaded) or the time is up. */
    private void settle(Load l, long until, boolean needLoad) throws IOException {
        while (true) {
            long now = System.currentTimeMillis();
            if (now >= until || crashed || l.sink.halted()) {
                return;
            }
            if ((!needLoad || l.loaded)
                    && !l.awaitingDocument
                    && now - l.lastActivity >= QUIET_MILLIS) {
                return;
            }
            browser.pump(Math.min(50, until - now));
        }
    }

    private Object evaluate(String expression) throws IOException {
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("expression", expression);
        params.put("returnByValue", true);
        params.put("awaitPromise", false);
        params.put("userGesture", true);
        params.put("timeout", 5_000);
        Map<String, Object> r = call("Runtime.evaluate", params);
        if (r.get("exceptionDetails") != null) {
            throw new IOException("page script failed");
        }
        return Json.object(r.get("result")).get("value");
    }

    /** Reads the rendered document and reports what it holds. */
    private void collect(Load l) throws IOException {
        checkCrash();
        String json = Json.string(evaluate(COLLECT));
        if (json == null) {
            return;
        }
        Map<String, Object> c = Json.object(Json.parse(json));
        String html = Json.string(c.get("html"));
        CanonicalUrl base = l.url;
        String baseUri = Json.string(c.get("base"));
        if (baseUri != null) {
            try {
                base = canonicalizer.canonicalize(baseUri).withoutRoute();
            } catch (Canonicalizer.RejectedUrlException e) {
                // Keep the page's URL.
            }
        }
        if (html != null && !html.isEmpty()) {
            String signature = html.length() + ":" + html.hashCode();
            if (l.readDocuments.add(signature)) {
                HtmlPage rendered = HtmlPage.parse(html);
                Sink sink = new Renamed(l.sink.forRenderedPage(rendered));
                new HttpSources.Html().discover(new Rendered(l.page, base, html, rendered), sink);
                if (Boolean.TRUE.equals(c.get("cut"))) {
                    l.sink.gap(
                            "cap",
                            l.url.getRequestUrl(),
                            "browser: rendered page over "
                                    + MAX_RENDERED_CHARS
                                    + " characters, the rest not read");
                }
                queueRoutes(l, base, rendered);
            }
        }
        for (Object r : Json.array(c.get("routes"))) {
            String u = Json.string(r);
            if (u != null) {
                l.sink.link(base, u, Lead.SOURCE_BROWSER, l.text, "history route");
            }
        }
        for (Object r : Json.array(c.get("opened"))) {
            String u = Json.string(r);
            if (u != null) {
                l.sink.link(base, u, Lead.SOURCE_BROWSER, l.text, "window.open");
            }
        }
    }

    /** Client-side routes of this document ({@code #/...}, {@code #!...}) to open in turn. */
    private void queueRoutes(Load l, CanonicalUrl base, HtmlPage rendered) {
        for (HtmlPage.Link link : rendered.getLinks()) {
            CanonicalUrl u;
            try {
                u = canonicalizer.resolve(base, link.href());
            } catch (Canonicalizer.RejectedUrlException e) {
                continue;
            }
            if (u.getRouteFragment() == null
                    || !u.withoutRoute().getDedupKey().equals(l.url.getDedupKey())) {
                continue;
            }
            if (routesSeen.size() >= MAX_ROUTES) {
                l.routesLeft++;
                continue;
            }
            if (routesSeen.add(u.getDedupKey())) {
                l.routes.addLast(u.getRouteFragment());
            }
        }
    }

    private void visitRoutes(Load l, long deadline) throws IOException {
        int opened = 0;
        while (!l.routes.isEmpty()) {
            if (opened >= options.routesPerPage()
                    || System.currentTimeMillis() >= deadline
                    || l.sink.halted()) {
                break;
            }
            String route = l.routes.removeFirst();
            opened++;
            routesOpened++;
            l.text = "";
            l.confirmed = false;
            l.lastActivity = System.currentTimeMillis();
            evaluate("location.hash = " + Json.write("#" + route) + "; true");
            settle(l, Math.min(deadline, System.currentTimeMillis() + EVENT_SETTLE_MILLIS), false);
            l.sink.note(
                    l.url,
                    l.url.getRequestUrl() + "#" + route,
                    "GET",
                    Lead.SOURCE_BROWSER,
                    "client-side route: opened in the browser");
            collect(l);
            fireEvents(l, deadline, Math.max(1, options.eventsPerPage() / 3), false);
        }
        int left = l.routes.size() + l.routesLeft;
        if (left > 0) {
            l.sink.gap(
                    "cap",
                    l.url.getRequestUrl(),
                    "browser: "
                            + opened
                            + " client-side routes opened, "
                            + left
                            + " more not (route cap or time)");
        }
    }

    /**
     * A control an earlier click of its round removed before it was used: the controls used in each
     * round before its own (by their place in that round's list), its place and its label.
     */
    private record Pending(List<List<Integer>> rounds, int index, String label) {}

    /**
     * Where a click went: a page of the site, by GET, and whether the page asked to confirm first
     * (the crawl judges the page by that when it is followed, as it judged the click).
     */
    private record Went(String url, String text, boolean confirmed) {}

    /** A page a click went to, and the session storage the tab held then (JSON). */
    private record FollowOn(String url, String text, String session, boolean confirmed) {}

    /**
     * After a click: where it went, if anywhere, is followed later with the session storage the tab
     * holds now. Without session storage the page there is what the crawl gets by itself.
     */
    private void noteFollowOns(Load l) throws IOException {
        if (l.wentTo.isEmpty()) {
            return;
        }
        List<Went> went = new ArrayList<>(l.wentTo);
        l.wentTo.clear();
        if (l.chain >= MAX_CHAIN || l.followOns.size() >= MAX_FOLLOWED) {
            return;
        }
        String session = sessionPairs(Json.string(evaluate(SESSION)));
        if (session == null) {
            return;
        }
        for (Went w : went) {
            boolean known =
                    l.followOns.stream()
                            .anyMatch(f -> f.url().equals(w.url()) && f.session().equals(session));
            if (!known && l.followOns.size() < MAX_FOLLOWED) {
                l.followOns.add(new FollowOn(w.url(), w.text(), session, w.confirmed()));
            }
        }
    }

    /**
     * The page's session storage as JSON written here (the page's own {@code JSON.stringify} may be
     * anything): string pairs only, or {@code null} if it holds none or too much.
     */
    static String sessionPairs(String json) {
        if (json == null || json.length() > MAX_SESSION_CHARS) {
            return null;
        }
        List<Object> pairs = new ArrayList<>();
        try {
            for (Object o : Json.array(Json.parse(json))) {
                List<Object> pair = Json.array(o);
                if (pair.size() != 2
                        || !(pair.get(0) instanceof String)
                        || !(pair.get(1) instanceof String)) {
                    return null;
                }
                pairs.add(List.of(pair.get(0), pair.get(1)));
            }
        } catch (IllegalArgumentException | ClassCastException e) {
            return null;
        }
        return pairs.isEmpty() ? null : Json.write(pairs);
    }

    /** Gives a new tab's documents of {@code origin} the session storage a click left. */
    static String seedSession(String origin, String pairs) {
        return "(() => { try { if (location.origin !== "
                + Json.write(origin)
                + ") { return; } for (const [k, v] of "
                + pairs
                + ") { if (sessionStorage.getItem(k) === null) { sessionStorage.setItem(k, v); } }"
                + " } catch (e) {} })();";
    }

    /**
     * Follows the clicks of a page that loaded another page of the site while the tab held session
     * storage: that page is asked of the crawl like any request of the page (a read it may send,
     * under the same rules), and runs in a new tab that starts with the storage, as it would have
     * after the click. Its own clicks are followed so in turn, up to {@link #MAX_CHAIN} pages on.
     *
     * @param budget pages left to follow from the crawl's page, and whether the cap was noted.
     */
    private void follow(Load from, int[] budget) throws IOException {
        for (FollowOn f : from.followOns) {
            if (budget[0] <= 0 || identityPages >= options.maxPages() || from.sink.halted()) {
                if (budget[1]++ > 0 || from.sink.halted()) {
                    return;
                }
                from.sink.gap(
                        "cap",
                        from.url.getRequestUrl(),
                        "browser: a page a click loaded with session storage not run with it"
                                + " (cap "
                                + MAX_FOLLOWED
                                + " a page, or the identity's pages or time)");
                return;
            }
            CanonicalUrl u;
            try {
                u = canonicalizer.canonicalize(f.url()).withoutRoute();
            } catch (Canonicalizer.RejectedUrlException | RuntimeException e) {
                continue;
            }
            DiscoverySource.Answer a =
                    from.sink.request(
                            from.url,
                            new DiscoverySource.Request(
                                    "GET",
                                    f.url(),
                                    List.of(),
                                    new byte[0],
                                    "document",
                                    f.text(),
                                    f.confirmed(),
                                    null));
            if (a == null || a.body().length > MAX_ANSWER_BYTES) {
                continue;
            }
            budget[0]--;
            identityPages++;
            followed++;
            closeTarget();
            ensureTarget();
            call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    Map.of("source", seedSession(u.getOrigin(), f.session())));
            Load next =
                    new Load(
                            new Followed(u, from.page.getIdentityName(), a),
                            from.sink,
                            from.chain + 1,
                            f.session());
            try {
                run(next);
            } catch (Halted | CdpBrowser.ClosedException e) {
                throw e;
            } catch (IOException | RuntimeException e) {
                // That page's failure, not the page with the click: the page was explored, and a
                // page a click loads must not count towards turning the browser off.
                LOGGER.debug("Browser failed on {}: {}", f.url(), e.toString());
                from.sink.gap(
                        "error",
                        u.getRequestUrl(),
                        "browser: a page a click loaded not explored: " + e.getMessage());
                closeTarget();
                continue;
            }
            follow(next, budget);
        }
    }

    /**
     * Uses the page's controls, collecting again after each one that changed the page. With {@code
     * replay}, controls a click removed before they were used are reached afterwards by loading the
     * page again ({@link #replay}).
     */
    private void fireEvents(Load l, long deadline, int cap, boolean replay) throws IOException {
        int fired = 0;
        boolean more = false;
        String why = null;
        List<List<Integer>> rounds = new ArrayList<>();
        List<Pending> pending = new ArrayList<>();
        l.signature = Json.string(evaluate(SIGNATURE));
        for (int round = 0; round < EVENT_ROUNDS && !more; round++) {
            if (System.currentTimeMillis() >= deadline || l.sink.halted()) {
                break;
            }
            int n = (int) Json.number(evaluate(TARGETS), 0);
            if (n == 0) {
                break;
            }
            List<Object> listed = replay ? Json.array(evaluate(LABELS)) : List.of();
            List<Integer> used = new ArrayList<>();
            boolean changed = false;
            for (int k = 0; k < n; k++) {
                if (fired >= cap) {
                    why = "cap " + cap + " a page";
                } else if (System.currentTimeMillis() >= deadline) {
                    why = "the page's time";
                } else if (l.sink.halted()) {
                    why = "the identity's budget";
                }
                if (why != null) {
                    more = true;
                    break;
                }
                String index = Integer.toString(k);
                String label = Json.string(evaluate(LABEL.replace("INDEX", index)));
                String outcome = null;
                if (label != null) {
                    l.text = label;
                    l.form = Json.string(evaluate(FORM.replace("INDEX", index)));
                    l.confirmed = false;
                    l.lastActivity = System.currentTimeMillis();
                    outcome = Json.string(evaluate(FIRE.replace("INDEX", index)));
                }
                if (label == null || "gone".equals(outcome)) {
                    // Removed by a click of this round: reached later from where it was listed.
                    String was = k < listed.size() ? Json.string(listed.get(k)) : null;
                    if (changed && was != null && pending.size() < MAX_REPLAYS * 4) {
                        pending.add(new Pending(List.copyOf(rounds), k, was));
                    }
                    continue;
                }
                used.add(k);
                if ("skip".equals(outcome)) {
                    continue;
                }
                fired++;
                eventsFired++;
                settle(
                        l,
                        Math.min(deadline, System.currentTimeMillis() + EVENT_SETTLE_MILLIS),
                        false);
                checkCrash();
                noteFollowOns(l);
                String signature = Json.string(evaluate(SIGNATURE));
                if (signature != null && !signature.equals(l.signature)) {
                    l.signature = signature;
                    changed = true;
                    collect(l);
                }
            }
            rounds.add(List.copyOf(used));
        }
        l.text = "";
        l.form = null;
        l.confirmed = false;
        if (more) {
            l.sink.gap(
                    why.startsWith("cap") ? "cap" : "budget",
                    l.url.getRequestUrl(),
                    "browser: "
                            + fired
                            + (fired == 1 ? " control" : " controls")
                            + " used, more not ("
                            + why
                            + ")");
        } else if (!pending.isEmpty()) {
            replay(l, pending, deadline, cap - fired);
        }
    }

    /**
     * Reaches controls an earlier click removed: for each, loads the page again (from the crawl's
     * answer, as the first time), uses again the controls of the rounds before its own, and uses it
     * if the page lists it again with the same label. Requests the page makes again are answered
     * from what the crawl fetched for it.
     */
    private void replay(Load l, List<Pending> pending, long deadline, int budget)
            throws IOException {
        int reached = 0;
        int differed = 0;
        int left = 0;
        for (Pending p : pending) {
            if (reached + differed >= Math.min(MAX_REPLAYS, budget)
                    || System.currentTimeMillis() >= deadline
                    || l.sink.halted()) {
                left++;
                continue;
            }
            if (!reload(l, deadline)) {
                left += pending.size() - pending.indexOf(p);
                break;
            }
            boolean same = true;
            for (List<Integer> round : p.rounds()) {
                int n = (int) Json.number(evaluate(TARGETS), 0);
                for (int k : round) {
                    if (k >= n || System.currentTimeMillis() >= deadline || l.sink.halted()) {
                        same = false;
                        break;
                    }
                    String index = Integer.toString(k);
                    String label = Json.string(evaluate(LABEL.replace("INDEX", index)));
                    l.text = label == null ? "" : label;
                    l.form = Json.string(evaluate(FORM.replace("INDEX", index)));
                    l.confirmed = false;
                    l.lastActivity = System.currentTimeMillis();
                    if ("skip".equals(Json.string(evaluate(FIRE.replace("INDEX", index))))) {
                        continue;
                    }
                    settle(
                            l,
                            Math.min(deadline, System.currentTimeMillis() + EVENT_SETTLE_MILLIS),
                            false);
                    checkCrash();
                    // Followed when first used.
                    l.wentTo.clear();
                }
                if (!same) {
                    break;
                }
            }
            String index = Integer.toString(p.index());
            if (same) {
                int n = (int) Json.number(evaluate(TARGETS), 0);
                same =
                        p.index() < n
                                && p.label()
                                        .equals(
                                                Json.string(
                                                        evaluate(LABEL.replace("INDEX", index))));
            }
            if (!same) {
                differed++;
                continue;
            }
            reached++;
            replays++;
            l.text = p.label();
            l.form = Json.string(evaluate(FORM.replace("INDEX", index)));
            l.confirmed = false;
            l.lastActivity = System.currentTimeMillis();
            String outcome = Json.string(evaluate(FIRE.replace("INDEX", index)));
            if ("gone".equals(outcome) || "skip".equals(outcome)) {
                continue;
            }
            eventsFired++;
            settle(l, Math.min(deadline, System.currentTimeMillis() + EVENT_SETTLE_MILLIS), false);
            checkCrash();
            noteFollowOns(l);
            l.signature = Json.string(evaluate(SIGNATURE));
            collect(l);
        }
        l.text = "";
        l.form = null;
        l.confirmed = false;
        if (differed > 0) {
            l.sink.gap(
                    "unsupported",
                    l.url.getRequestUrl(),
                    "browser: "
                            + differed
                            + (differed == 1 ? " control" : " controls")
                            + " an earlier click removed not reached again: the page differed when"
                            + " loaded again");
        }
        if (left > 0) {
            l.sink.gap(
                    "cap",
                    l.url.getRequestUrl(),
                    "browser: "
                            + reached
                            + " controls an earlier click removed reached by loading the page again, "
                            + left
                            + " more not (cap "
                            + MAX_REPLAYS
                            + " a page, or time)");
        }
    }

    /** Loads the page again from the crawl's answer, as a fresh document. */
    private boolean reload(Load l, long deadline) throws IOException {
        l.awaitingDocument = true;
        l.loaded = false;
        l.asked.clear();
        l.lastAnswer.clear();
        l.sameAnswers.clear();
        l.lastUrl.clear();
        l.text = "";
        l.form = null;
        l.confirmed = false;
        l.lastActivity = System.currentTimeMillis();
        Map<String, Object> nav = call("Page.navigate", Map.of("url", l.url.getRequestUrl()));
        if (nav.get("errorText") != null && l.awaitingDocument) {
            return false;
        }
        settle(l, Math.min(deadline, System.currentTimeMillis() + LOAD_MILLIS), true);
        checkCrash();
        return !l.awaitingDocument;
    }

    // ---------------------------------------------------------------- events

    private void onEvent(String method, Map<String, Object> params, String sessionId)
            throws IOException {
        switch (method) {
            case "Fetch.requestPaused":
                onPaused(params, sessionId);
                break;
            case "Page.javascriptDialogOpening":
                if (load != null && "confirm".equals(Json.string(params.get("type")))) {
                    load.confirmed = true;
                }
                try {
                    browser.call(
                            "Page.handleJavaScriptDialog",
                            Map.of("accept", true, "promptText", ""),
                            sessionId,
                            commandMillis);
                } catch (CdpBrowser.ProtocolException e) {
                    // Closed meanwhile.
                }
                break;
            case "Page.frameRequestedNavigation":
                {
                    String reason = Json.string(params.get("reason"));
                    String target = Json.string(params.get("url"));
                    if (load != null
                            && sessionId != null
                            && sessionId.equals(session)
                            && mainFrame != null
                            && mainFrame.equals(Json.string(params.get("frameId")))
                            && reason != null
                            && reason.startsWith("formSubmission")
                            && target != null
                            && load.formNavigations.size() < 1000) {
                        load.formNavigations.add(withoutFragment(target));
                    }
                    break;
                }
            case "Page.loadEventFired":
                if (load != null && sessionId != null && sessionId.equals(session)) {
                    load.loaded = true;
                }
                break;
            case "Inspector.targetCrashed":
                if (sessionId != null && sessionId.equals(session)) {
                    crashed = true;
                }
                break;
            default:
                break;
        }
    }

    private void onPaused(Map<String, Object> params, String sessionId) throws IOException {
        String requestId = Json.string(params.get("requestId"));
        Map<String, Object> request = Json.object(params.get("request"));
        String url = Json.string(request.get("url"));
        String method = Json.string(request.get("method"));
        String type = Json.string(params.get("resourceType"));
        String frame = Json.string(params.get("frameId"));
        Load l = load;
        if (l == null || sessionId == null || !sessionId.equals(session) || url == null) {
            fail(sessionId, requestId, "BlockedByClient");
            return;
        }
        if (!"Document".equals(type) && isPushChannel(url, request, type)) {
            // Held open or asked again for as long as the page is open, and no page or form of
            // its own: fetching it would spend the page's time and share on waiting.
            blocked++;
            noteOnce(
                    l,
                    "push " + path(url),
                    "the page opened a push channel (long polling or an"
                            + " event stream): refused in the browser");
            fail(sessionId, requestId, "BlockedByClient");
            return;
        }
        String shape = shape(method, url);
        if (!"Document".equals(type) && l.polled.contains(shape)) {
            // Polling: refused, and not activity, so the page still falls quiet.
            blocked++;
            noteOnce(
                    l,
                    "poll " + path(url),
                    "the page asked again for what it got "
                            + POLL_SAME_ANSWERS
                            + " times in a row (polling): refused in the browser");
            fail(sessionId, requestId, "BlockedByClient");
            return;
        }
        boolean fresh = l.asked.size() < 10_000 && l.asked.add(method + " " + url);
        if (fresh) {
            // Only a new request is activity: a page that polls the same URL has settled.
            l.lastActivity = System.currentTimeMillis();
        }
        boolean mainFrameDocument =
                "Document".equals(type) && frame != null && frame.equals(mainFrame);
        if (mainFrameDocument && l.awaitingDocument && !isPageDocument(l, url)) {
            // A navigation the page before started (a timer, a refresh), not this page's.
            blocked++;
            fail(sessionId, requestId, "BlockedByClient");
            return;
        }
        if (mainFrameDocument && l.awaitingDocument) {
            l.awaitingDocument = false;
            fulfil(
                    sessionId,
                    requestId,
                    l.page.getStatus(),
                    l.page.getResponseHeaders(),
                    l.page.getResponseBytes());
            return;
        }
        if (mainFrameDocument) {
            // Leaving the page: the target is a link (or a form's request), the page stays.
            navigations++;
            fail(sessionId, requestId, "Aborted");
            if (l.formNavigations.remove(withoutFragment(url))) {
                // A form the page submitted: the form reader judges it, from the rendered page, as
                // the form it is (password fields, hidden actions), not as a link to its URL.
                formSubmissions++;
                l.sink.note(
                        l.url,
                        url,
                        method == null ? "GET" : method.toUpperCase(Locale.ROOT),
                        Lead.SOURCE_BROWSER,
                        "form submitted in the browser: judged as a form by the form reader");
                return;
            }
            if (l.form != null) {
                // Leaving through a control of a form: judged as that form.
                l.sink.request(l.url, request(request, method, url, "navigation", l));
                return;
            }
            if ("GET".equalsIgnoreCase(method)) {
                l.sink.link(
                        l.url,
                        url,
                        Lead.SOURCE_BROWSER,
                        l.text,
                        "navigation" + (l.confirmed ? " confirm(" : ""));
                if (l.chain < MAX_CHAIN && l.wentTo.size() < 20 && sameOrigin(url, l.url)) {
                    l.wentTo.add(new Went(url, l.text, l.confirmed));
                }
            } else {
                l.sink.request(l.url, request(request, method, url, "navigation", l));
            }
            return;
        }
        String lower = url.toLowerCase(Locale.ROOT);
        if (REFUSED_TYPES.contains(type)
                || !(lower.startsWith("http:") || lower.startsWith("https:"))
                || isFavicon(lower)) {
            blocked++;
            fail(sessionId, requestId, "BlockedByClient");
            return;
        }
        DiscoverySource.Answer a =
                l.sink.request(l.url, request(request, method, url, kind(type), l));
        if (a == null || a.body().length > MAX_ANSWER_BYTES) {
            refused++;
            fail(sessionId, requestId, "BlockedByClient");
            return;
        }
        answered++;
        if (fresh && !"Document".equals(type)) {
            // A URL asked again is answered from what was fetched: only new URLs can be polling.
            noteAnswer(l, shape, url, a);
        }
        fulfil(sessionId, requestId, a.status(), a.headers(), a.body());
        if (fresh) {
            // The page waited for this answer while the crawl fetched it: quiet starts now, or
            // a fetch slower than the quiet time would end the page before it asks for more.
            l.lastActivity = System.currentTimeMillis();
        }
    }

    /** Counts a shape's answers that repeat the one before; marks the shape polled at the cap. */
    private static void noteAnswer(Load l, String shape, String url, DiscoverySource.Answer a) {
        if (l.lastAnswer.size() >= 10_000 && !l.lastAnswer.containsKey(shape)) {
            return;
        }
        String before = l.lastUrl.put(shape, url);
        if (before != null && namesIdentifyARecord(before, url)) {
            // B4: only a record's ID changed (detail?id=1, 2, 3): records alike are not a poll.
            l.lastAnswer.remove(shape);
            l.sameAnswers.remove(shape);
            return;
        }
        String digest =
                a.status() + ":" + a.body().length + ":" + java.util.Arrays.hashCode(a.body());
        if (digest.equals(l.lastAnswer.put(shape, digest))) {
            if (l.sameAnswers.merge(shape, 1, Integer::sum) + 1 >= POLL_SAME_ANSWERS) {
                l.polled.add(shape);
            }
        } else {
            l.sameAnswers.remove(shape);
        }
    }

    /**
     * Whether the request is a push channel: an {@code EventSource} (its type, or {@code Accept:
     * text/event-stream}), engine.io's transport ({@code /socket.io/?EIO=4&transport=polling}), a
     * SockJS session's ({@code /sockjs/.../xhr_streaming}) or SignalR's ({@code /signalr/poll},
     * {@code ?negotiateVersion=1}).
     */
    static boolean isPushChannel(String url, Map<String, Object> request, String type) {
        if ("EventSource".equals(type)) {
            return true;
        }
        for (Map.Entry<String, Object> h : Json.object(request.get("headers")).entrySet()) {
            String v = Json.string(h.getValue());
            if ("accept".equalsIgnoreCase(h.getKey())
                    && v != null
                    && v.toLowerCase(Locale.ROOT).contains("text/event-stream")) {
                return true;
            }
        }
        String lower = url.toLowerCase(Locale.ROOT);
        int q = lower.indexOf('?');
        String path = path(lower);
        String query = q < 0 ? "" : "&" + lower.substring(q + 1);
        return path.contains("/socket.io/")
                || path.contains("/engine.io/")
                || (path.contains("/sockjs/") && SOCKJS_TRANSPORT.matcher(path).matches())
                || path.contains("/signalr/")
                || (query.contains("&eio=") && query.contains("&transport="))
                || query.contains("&negotiateversion=");
    }

    /** The URL without its query and fragment. */
    private static String path(String url) {
        String u = withoutFragment(url);
        int q = u.indexOf('?');
        return q < 0 ? u : u.substring(0, q);
    }

    /** A request's shape: method, URL without query, and its parameter names, sorted. */
    /** Names of a parameter that picks a record rather than a moment (an ID, a slug, a page). */
    private static final Set<String> RECORD_NAMES =
            Set.of(
                    "id",
                    "ids",
                    "slug",
                    "sku",
                    "item",
                    "product",
                    "page",
                    "category",
                    "tag",
                    "user");

    /**
     * Whether two requests of one shape differ only in parameters that name a record ({@code id},
     * {@code productId}, {@code item_id}, {@code slug}): a page reading records one by one, which
     * may well get the same answer for several, not a page polling (a counter, a time, a buster).
     */
    static boolean namesIdentifyARecord(String before, String now) {
        Map<String, String> a = queryValues(before);
        Map<String, String> b = queryValues(now);
        boolean differ = false;
        for (Map.Entry<String, String> e : b.entrySet()) {
            if (!e.getValue().equals(a.get(e.getKey()))) {
                if (!isRecordName(e.getKey())) {
                    return false;
                }
                differ = true;
            }
        }
        return differ;
    }

    private static boolean isRecordName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return RECORD_NAMES.contains(lower)
                || lower.endsWith("_id")
                || lower.endsWith("-id")
                || (name.length() > 2
                        && name.endsWith("Id")
                        && Character.isLowerCase(name.charAt(name.length() - 3)))
                || (name.length() > 2
                        && name.endsWith("ID")
                        && Character.isLowerCase(name.charAt(name.length() - 3)));
    }

    private static Map<String, String> queryValues(String url) {
        String u = withoutFragment(url);
        int q = u.indexOf('?');
        Map<String, String> values = new HashMap<>();
        if (q >= 0) {
            for (String pair : u.substring(q + 1).split("&", 101)) {
                int eq = pair.indexOf('=');
                values.merge(
                        eq < 0 ? pair : pair.substring(0, eq),
                        eq < 0 ? "" : pair.substring(eq + 1),
                        (x, y) -> x + "&" + y);
            }
        }
        return values;
    }

    static String shape(String method, String url) {
        String u = withoutFragment(url);
        int q = u.indexOf('?');
        List<String> names = new ArrayList<>();
        if (q >= 0) {
            for (String pair : u.substring(q + 1).split("&")) {
                int eq = pair.indexOf('=');
                names.add(eq < 0 ? pair : pair.substring(0, eq));
            }
        }
        java.util.Collections.sort(names);
        return method + " " + (q < 0 ? u : u.substring(0, q)) + "?" + String.join("&", names);
    }

    private void noteOnce(Load l, String key, String reason) {
        if (notedOnce.size() < 1_000 && notedOnce.add(key)) {
            l.sink.gap("unsupported", l.url.getRequestUrl(), "browser: " + reason);
        }
    }

    private static boolean isFavicon(String lowerUrl) {
        int q = lowerUrl.indexOf('?');
        String path = q < 0 ? lowerUrl : lowerUrl.substring(0, q);
        return path.endsWith("/favicon.ico");
    }

    private static String kind(String resourceType) {
        if (resourceType == null) {
            return "other";
        }
        switch (resourceType) {
            case "Script":
                return "script";
            case "XHR":
                return "xhr";
            case "Fetch":
                return "fetch";
            case "Document":
                return "frame";
            case "EventSource":
                return "eventsource";
            default:
                return "other";
        }
    }

    private static DiscoverySource.Request request(
            Map<String, Object> request, String method, String url, String kind, Load l) {
        List<String[]> headers = new ArrayList<>();
        for (Map.Entry<String, Object> h : Json.object(request.get("headers")).entrySet()) {
            String v = Json.string(h.getValue());
            if (v != null) {
                headers.add(new String[] {h.getKey(), v});
            }
        }
        byte[] body = new byte[0];
        List<Object> entries = Json.array(request.get("postDataEntries"));
        if (!entries.isEmpty()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            for (Object e : entries) {
                String b64 = Json.string(Json.object(e).get("bytes"));
                if (b64 != null) {
                    try {
                        out.writeBytes(Base64.getDecoder().decode(b64));
                    } catch (IllegalArgumentException ex) {
                        // Not base64: left out.
                    }
                }
            }
            body = out.toByteArray();
        } else if (request.get("postData") instanceof String) {
            body = ((String) request.get("postData")).getBytes(StandardCharsets.UTF_8);
        }
        return new DiscoverySource.Request(
                method == null ? "GET" : method.toUpperCase(Locale.ROOT),
                url,
                headers,
                body,
                kind,
                l.text,
                l.confirmed,
                l.form);
    }

    private static String withoutFragment(String url) {
        int hash = url.indexOf('#');
        return hash < 0 ? url : url.substring(0, hash);
    }

    /** Response headers the browser must not get: the body handed over is decoded and whole. */
    private static final Set<String> DROPPED_RESPONSE_HEADERS =
            Set.of(
                    "content-encoding",
                    "content-length",
                    "transfer-encoding",
                    "connection",
                    "keep-alive",
                    "proxy-connection",
                    "trailer",
                    "upgrade");

    private void fulfil(
            String sessionId, String requestId, int status, List<String[]> headers, byte[] body)
            throws IOException {
        List<Object> out = new ArrayList<>();
        for (String[] h : headers) {
            if (h.length < 2
                    || h[0] == null
                    || h[1] == null
                    || DROPPED_RESPONSE_HEADERS.contains(h[0].toLowerCase(Locale.ROOT))
                    || h[1].indexOf('\n') >= 0
                    || h[1].indexOf('\r') >= 0) {
                continue;
            }
            Map<String, Object> header = new LinkedHashMap<>();
            header.put("name", h[0]);
            header.put("value", h[1]);
            out.add(header);
        }
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("requestId", requestId);
        params.put("responseCode", status >= 100 && status <= 599 ? status : 502);
        params.put("responseHeaders", out);
        params.put("body", Base64.getEncoder().encodeToString(body));
        try {
            browser.call("Fetch.fulfillRequest", params, sessionId, commandMillis);
        } catch (CdpBrowser.ProtocolException e) {
            // The page went on meanwhile (navigated, closed): nothing waits for the answer.
            LOGGER.debug("Answer not taken: {}", e.getMessage());
        }
    }

    private void fail(String sessionId, String requestId, String reason) throws IOException {
        if (requestId == null || sessionId == null) {
            return;
        }
        try {
            browser.call(
                    "Fetch.failRequest",
                    Map.of("requestId", requestId, "errorReason", reason),
                    sessionId,
                    commandMillis);
        } catch (CdpBrowser.ProtocolException e) {
            LOGGER.debug("Refusal not taken: {}", e.getMessage());
        }
    }

    // ---------------------------------------------------------------- lifecycle

    /** Whether a main-frame document request is for the page being loaded. */
    private boolean isPageDocument(Load l, String url) {
        return isSameDocument(canonicalizer, url, l.url);
    }

    /**
     * Whether a URL is the page's: both read now by one canonicalizer, since the dedup key the page
     * got earlier may have changed since (a name a later page proved to name content).
     */
    static boolean isSameDocument(Canonicalizer canonicalizer, String url, CanonicalUrl page) {
        try {
            return canonicalizer
                    .canonicalize(url)
                    .getDedupKey()
                    .equals(canonicalizer.canonicalize(page.getRequestUrl()).getDedupKey());
        } catch (Canonicalizer.RejectedUrlException | RuntimeException e) {
            return withoutFragment(url).equals(withoutFragment(page.getRequestUrl()));
        }
    }

    private void closeTarget() {
        if (targetId != null && browser != null && !browser.isClosed()) {
            try {
                // Through the browser, not the tab's session: a tab stuck in a script still goes.
                browser.call(
                        "Target.closeTarget", Map.of("targetId", targetId), null, commandMillis);
            } catch (IOException e) {
                LOGGER.debug("Browser tab not closed: {}", e.getMessage());
            }
        }
        targetId = null;
        session = null;
        mainFrame = null;
    }

    private void closeBrowser() {
        targetId = null;
        session = null;
        contextId = null;
        mainFrame = null;
        if (browser != null) {
            browser.close();
            browser = null;
        }
    }

    @Override
    public void close() {
        closeBrowser();
    }

    /** Why the browser stopped being used, or {@code null}. */
    String getDisabledReason() {
        return disabled;
    }

    int getPagesRun() {
        return pagesRun;
    }

    int getEventsFired() {
        return eventsFired;
    }

    int getRoutesOpened() {
        return routesOpened;
    }

    int getAnswered() {
        return answered;
    }

    int getRefused() {
        return refused;
    }

    int getBlocked() {
        return blocked;
    }

    /** Pages a click loaded while the tab held session storage, run with that storage. */
    int getFollowed() {
        return followed;
    }

    int getNavigations() {
        return navigations;
    }

    /** Forms the pages submitted in the browser, left to the form reader. */
    int getFormSubmissions() {
        return formSubmissions;
    }

    /** One page being explored. */
    private static final class Load {
        final Page page;
        final Sink sink;
        final CanonicalUrl url;
        final Set<String> readDocuments = new HashSet<>();

        /** The requests the page made (method and URL). */
        final Set<String> asked = new HashSet<>();

        /** Each request shape's last answer (status, length and a hash of the body). */
        final Map<String, String> lastAnswer = new HashMap<>();

        /** How many answers in a row repeated the one before, per shape. */
        final Map<String, Integer> sameAnswers = new HashMap<>();

        /** Each request shape's last URL. */
        final Map<String, String> lastUrl = new HashMap<>();

        /** The shapes the page polls: refused from now on. */
        final Set<String> polled = new HashSet<>();

        final Deque<String> routes = new ArrayDeque<>();
        int routesLeft;
        boolean awaitingDocument = true;
        boolean loaded;
        long lastActivity;
        String text = "";
        boolean confirmed;
        String signature;

        /** The form of the control in use, as HTML, or {@code null}. */
        String form;

        /** Navigations the page asked for by submitting a form (URLs, without fragment). */
        final Set<String> formNavigations = new HashSet<>();

        /** Pages loaded before this one in a click sequence (0: a page of the crawl's own). */
        final int chain;

        /** The session storage the tab started with (JSON pairs), or {@code null}. */
        final String session;

        /** Where the last click went (pages of the site, by GET). */
        final List<Went> wentTo = new ArrayList<>();

        /** Pages to run after this one with the session storage a click left. */
        final List<FollowOn> followOns = new ArrayList<>();

        Load(Page page, Sink sink, int chain, String session) {
            this.page = page;
            this.sink = sink;
            this.url = page.getUrl().withoutRoute();
            this.chain = chain;
            this.session = session;
        }
    }

    /** Whether a URL is of the page's origin. */
    static boolean sameOrigin(String url, CanonicalUrl page) {
        try {
            java.net.URI a = new java.net.URI(url);
            java.net.URI b = new java.net.URI(page.getRequestUrl());
            return a.getScheme() != null
                    && a.getScheme().equalsIgnoreCase(b.getScheme())
                    && a.getHost() != null
                    && a.getHost().equalsIgnoreCase(b.getHost())
                    && port(a) == port(b);
        } catch (java.net.URISyntaxException e) {
            return false;
        }
    }

    private static int port(java.net.URI u) {
        if (u.getPort() >= 0) {
            return u.getPort();
        }
        return "https".equalsIgnoreCase(u.getScheme()) ? 443 : 80;
    }

    /** A page a click went to, as the crawl answered it for the browser. */
    private static final class Followed implements Page {
        private final CanonicalUrl url;
        private final String identity;
        private final DiscoverySource.Answer answer;

        Followed(CanonicalUrl url, String identity, DiscoverySource.Answer answer) {
            this.url = url;
            this.identity = identity;
            this.answer = answer;
        }

        @Override
        public CanonicalUrl getUrl() {
            return url;
        }

        @Override
        public int getStatus() {
            return answer.status();
        }

        @Override
        public String getMediaType() {
            for (String[] h : answer.headers()) {
                if (h.length == 2 && "content-type".equalsIgnoreCase(h[0])) {
                    int semi = h[1].indexOf(';');
                    return (semi < 0 ? h[1] : h[1].substring(0, semi))
                            .trim()
                            .toLowerCase(Locale.ROOT);
                }
            }
            return "";
        }

        @Override
        public String getBody() {
            return new String(answer.body(), java.nio.charset.StandardCharsets.UTF_8);
        }

        @Override
        public HtmlPage getHtml() {
            return null;
        }

        @Override
        public String getIdentityName() {
            return identity;
        }

        @Override
        public String getTemplateKey() {
            return "followed " + url.getDedupKey();
        }

        @Override
        public List<String[]> getResponseHeaders() {
            return answer.headers();
        }

        @Override
        public byte[] getResponseBytes() {
            return answer.body();
        }
    }

    /** The rendered document as a page for the HTML source. */
    private static final class Rendered implements Page {
        private final Page fetched;
        private final CanonicalUrl base;
        private final String html;
        private final HtmlPage parsed;

        Rendered(Page fetched, CanonicalUrl base, String html, HtmlPage parsed) {
            this.fetched = fetched;
            this.base = base;
            this.html = html;
            this.parsed = parsed;
        }

        @Override
        public CanonicalUrl getUrl() {
            return base;
        }

        @Override
        public int getStatus() {
            return 200;
        }

        @Override
        public String getMediaType() {
            return "text/html";
        }

        @Override
        public String getBody() {
            return html;
        }

        @Override
        public HtmlPage getHtml() {
            return parsed;
        }

        @Override
        public String getIdentityName() {
            return fetched.getIdentityName();
        }
    }

    /** Links read from the rendered document are the browser's finds. */
    private static final class Renamed implements Sink {
        private final Sink target;

        Renamed(Sink target) {
            this.target = target;
        }

        @Override
        public void link(
                CanonicalUrl base, String reference, String source, String text, String labels) {
            target.link(
                    base,
                    reference,
                    Lead.SOURCE_LINK.equals(source) ? Lead.SOURCE_BROWSER : source,
                    text,
                    labels);
        }

        @Override
        public void form(CanonicalUrl base, FormModel form, String source) {
            target.form(base, form, source);
        }

        @Override
        public void note(
                CanonicalUrl base, String reference, String method, String source, String reason) {
            target.note(base, reference, method, source, reason);
        }

        @Override
        public void operation(
                CanonicalUrl base,
                String reference,
                String method,
                String source,
                String reason,
                String text,
                String contentType,
                String body) {
            target.operation(base, reference, method, source, reason, text, contentType, body);
        }

        @Override
        public void gap(String kind, String target, String reason) {
            this.target.gap(kind, target, reason);
        }

        @Override
        public Answer request(CanonicalUrl base, Request request) {
            return target.request(base, request);
        }

        @Override
        public boolean halted() {
            return target.halted();
        }
    }
}
