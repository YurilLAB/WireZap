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

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import net.sf.json.JSONArray;
import net.sf.json.JSONException;
import net.sf.json.JSONObject;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/**
 * The Adaptive Spider coordinator. See the class comments of the collaborators for each rule; this
 * class owns the order of work (rule 7), termination (rule 5), identities (rules 9 and 10),
 * soft-404 baselines (rule 11), politeness (rule 13) and evidence (rule 14).
 *
 * <p>Thread model: {@link #run()} runs on one thread and makes every decision. Batches of READ
 * requests are sent by a small pool (at most {@code threadsPerHost}); their results are applied in
 * batch order, so the dispatch sequence depends only on the seed and the site's responses. Mutating
 * actions are sent alone, from the coordinator thread.
 */
public final class Crawler {

    private static final Logger LOGGER = LogManager.getLogger(Crawler.class);

    /** Why the crawl ended. */
    public enum StopReason {
        FINISHED("finished"),
        TIME("time"),
        REQUESTS("requests"),
        STATES("states"),
        STOPPED("stopped"),
        /** The crawler itself failed (a bug or a page it could not handle): see the gaps. */
        ERROR("error");

        private final String apiName;

        StopReason(String apiName) {
            this.apiName = apiName;
        }

        public String getApiName() {
            return apiName;
        }
    }

    /**
     * Whether the reader of scripts ({@code wirezap-js-calls}) is installed. Without it a crawl
     * reads no script, and misses the links that only scripts hold.
     *
     * @return {@code true} if the program is found.
     * @since 1.0.2
     */
    public static boolean readsScripts() {
        return JsExtractor.installed();
    }

    static final String STAT_REQUESTS = "requests";
    static final String STAT_STATES = "states";
    static final String STAT_GAPS = "gaps";
    static final String STAT_SKIPPED = "skipped";
    static final String STAT_SIGNIN_LOST = "signin.lost";
    static final String STAT_SIGNIN_RECOVERED = "signin.recovered";
    static final String STAT_SIGNIN_PREPARED = "signin.prepare";
    static final String STAT_AUTHORISED = "authorised";

    private static final int MAX_THROTTLE_RETRIES = 5;

    /** A URL that timed out this often (all identities together) is not sent again. */
    static final int MAX_URL_TIMEOUTS = 2;

    static final int MAX_TIMEOUT_RETRIES = MAX_URL_TIMEOUTS - 1;

    private static final long MAX_TIMEOUT_BACKOFF_MILLIS = 30_000;
    private static final long MAX_WAIT_SLICE_MILLIS = 1000;
    private static final long WAIT_SLICE_MILLIS = 200;
    static final long REQUEST_WALL_CAP_MILLIS = 120_000;
    private static final List<String> WELL_KNOWN = List.of("/robots.txt", "/sitemap.xml");

    /**
     * Asked for only once the site looks like it has an API: a JSON answer from an API path (an
     * api, rest or version segment) or an api. host. A JSON data file elsewhere is not enough.
     */
    private static final List<String> API_WELL_KNOWN =
            List.of("/openapi.json", "/swagger.json", "/v3/api-docs");

    private static final Pattern API_PATH =
            Pattern.compile("(?i)/(?:api|apis|rest|graphql|odata|v\\d{1,2})(?:/|$)");

    private static final Pattern STATIC_RESOURCE =
            Pattern.compile(
                    "(?i).*\\.(?:png|jpe?g|gif|svg|ico|webp|bmp|tiff?|css|woff2?|ttf|otf|eot|mp3|mp4"
                            + "|m4a|webm|ogg|ogv|avi|mov|wav|flac|zip|gz|tgz|bz2|xz|7z|rar|tar|exe|dmg"
                            + "|iso|msi|apk|jar|woff|avif|jxl|heic|heif|apng|svgz)$");

    /**
     * Whether a URL robots.txt or a sitemap gives is a gzipped sitemap ({@code sitemap.xml.gz}, the
     * usual layout of a large site's sitemap index), which the static-file filter would drop.
     */
    static boolean isGzippedSitemap(CanonicalUrl u, String source) {
        if (!Lead.SOURCE_ROBOTS.equals(source) && !Lead.SOURCE_SITEMAP.equals(source)) {
            return false;
        }
        String path = u.getPath().toLowerCase(Locale.ROOT);
        return path.endsWith(".xml.gz") || (path.endsWith(".gz") && path.contains("sitemap"));
    }

    private final CrawlConfig config;
    private final CanonicalUrl start;
    private final ScopePolicy scope;
    private final Canonicalizer canonicalizer;
    private final List<Identity> identities;
    private final Transport transport;
    private final MessageSink sink;
    private final CrawlClock clock;
    private final long seed;
    private final Consumer<String> stats;
    private final ShapeFingerprinter fingerprinter;
    private final RiskClassifier classifier;
    private final FormFiller filler = new FormFiller();

    /** The forms of observed requests, by observed id: an authorised send rebuilds them. */
    private final Map<Long, FormRef> observedForms = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * The observed requests recorded with all they send (a script's request, an API operation, a
     * form found in the answer to a POST), by observed id: whether the body was kept whole. One cut
     * at {@link #MAX_OBSERVED_BODY}, or not text, is listed and never sent.
     */
    private final Map<Long, Boolean> observedRequests =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** The methods an authorised send takes from a recorded request (a GET is built anew). */
    private static final Set<String> RECORDED_METHODS = Set.of("POST", "PUT", "PATCH", "DELETE");

    /**
     * The GETs the crawl refused where it found them (by dedup key), with their risk class and why:
     * the same URL offered again from the session, without the page around it, stays refused.
     */
    private final Map<String, RiskClassifier.Verdict> refusedGets =
            new java.util.concurrent.ConcurrentHashMap<>();

    private final List<DiscoverySource> sources;

    /** Runs pages in a browser, or {@code null} (the default). */
    private final BrowserSource browserSource;

    private final Evidence evidence = new Evidence();

    private final Map<String, HostGate> gates = new HashMap<>();

    /**
     * When each request in flight was sent (crawl clock), by identity: a 429 is judged by the rate
     * before its request went out, however late its answer is handled.
     */
    private final Map<HttpMessage, Long> sentAt =
            Collections.synchronizedMap(new java.util.WeakHashMap<>());

    private final Set<String> softNotFoundNone = new HashSet<>();
    private final Map<String, Integer> probeTries = new HashMap<>();
    private final Map<String, Shape> guestShapes = new HashMap<>();
    private final Map<String, Route> routes = new LinkedHashMap<>();
    private final List<String> requestLog = Collections.synchronizedList(new ArrayList<>());
    private final AtomicInteger requests = new AtomicInteger();
    private final AtomicInteger states = new AtomicInteger();
    private final AtomicInteger formsSubmitted = new AtomicInteger();
    private final AtomicInteger formsAccepted = new AtomicInteger();
    private final AtomicInteger softNotFoundCount = new AtomicInteger();
    private final AtomicInteger sessionChecks = new AtomicInteger();
    private final AtomicInteger sessionLostCount = new AtomicInteger();
    private final AtomicInteger reauthentications = new AtomicInteger();
    private final AtomicInteger preparedSignIns = new AtomicInteger();

    /** Timeouts per URL (dedup key), all identities together. */
    private final Map<String, Integer> urlTimeouts = new HashMap<>();

    /** origin + path + NUL + parameter name: values that change on every visit. */
    private final Set<String> volatileParams = new HashSet<>();

    /**
     * Link slot (source URL with its query, the link's position among the page's links to the
     * target path, the target path, the parameter) to the fetch and value first seen in it.
     */
    private final Map<String, String[]> linkValues = new HashMap<>();

    /** Target paths whose source page was fetched again to confirm a token-like value. */
    private final Set<String> confirmRequested = new HashSet<>();

    /**
     * Requests an identity left at a template cap and no identity fetched since: later identities
     * take them first among equals, so the identities together cover more of a capped template.
     */
    private final Set<String> leftAtCap = new HashSet<>();

    /** Source pages already fetched again for a confirmation. */
    private final Set<String> confirmedSources = new HashSet<>();

    private long fetchIds;

    /** A lead is sent again at most this many times after session losses. */
    static final int MAX_SESSION_RETRIES = 2;

    /** Leads queued from one page at most (the rest are counted in a gap). */
    static final int MAX_PAGE_LEADS = 2000;

    /** A soft-404 probe answered 429 or 5xx is sent at most this many times. */
    static final int MAX_PROBE_TRIES = 3;

    /** Link reports read from one page at most (beyond the lead cap, only counted). */
    static final int MAX_PAGE_LINK_CALLS = 40_000;

    /**
     * A signed-in identity with no session confirmation for this many answers probes the anchor.
     */
    static final int PERIODIC_SESSION_CHECK = 20;

    private final int frontierCap;
    private final int seenCap;

    /**
     * The most refused actions, observed requests, distinct gaps of a kind, notes and refused GETs
     * kept: max(10,000, 2 x the frontier cap). A hostile page may hold 40,000 link calls.
     */
    private final int recordCap;

    private final Object pauseLock = new Object();

    private volatile boolean stopRequested;

    /** Set by {@link #stop()}, cleared when {@link #sendObserved} starts: ends a round of sends. */
    private volatile boolean sendStopRequested;

    private volatile boolean paused;
    private volatile boolean finished;
    private volatile StopReason stopReason;
    private volatile long startMillis = -1;
    private volatile long endMillis = -1;
    private volatile int identityIndex;
    private volatile IdentityCrawl current;
    private ExecutorService pool;

    /** A verified GET route, for the access matrix. */
    private static final class Route {
        final CanonicalUrl url;
        final String firstIdentity;
        final Shape shape;

        Route(CanonicalUrl url, String firstIdentity, Shape shape) {
            this.url = url;
            this.firstIdentity = firstIdentity;
            this.shape = shape;
        }
    }

    /** How far back the sends to a host are kept, to find the rate that met its limit. */
    static final long PACE_HISTORY_MILLIS = 10_000;

    /** The most sends kept per host for that (the busiest second of a very fast crawl). */
    static final int PACE_HISTORY_MAX = 10_000;

    /** Per host politeness state. */
    static final class HostGate {
        long notBefore;
        int consecutiveTimeouts;
        long throttleBackoff;
        boolean stopped;

        /** Paced rate in requests per second after a 429 (0: not paced), its ceiling. */
        double rate;

        double ceiling;
        long rateUpdated;
        long nextSlot;

        /** When the rate last went down, or {@link Long#MIN_VALUE}. */
        long lastSlowDown = Long.MIN_VALUE;

        /** Whether the host has answered this crawl with anything but a 429 or a busy 503. */
        boolean served;

        final java.util.ArrayDeque<Long> sent = new java.util.ArrayDeque<>();

        void noteSent(long now) {
            sent.addLast(now);
            while (!sent.isEmpty()
                    && (sent.peekFirst() < now - PACE_HISTORY_MILLIS
                            || sent.size() > PACE_HISTORY_MAX)) {
                sent.pollFirst();
            }
        }

        /** The most sends within any one second of [from, to]. */
        int busiestSecond(long from, long to) {
            List<Long> in = new ArrayList<>();
            for (long t : sent) {
                if (t >= from && t <= to) {
                    in.add(t);
                }
            }
            int most = 0;
            for (int i = 0, j = 0; j < in.size(); j++) {
                while (in.get(j) - in.get(i) >= 1000) {
                    i++;
                }
                most = Math.max(most, j - i + 1);
            }
            return most;
        }

        /**
         * Additive-increase, multiplicative-decrease pacing after a 429 (as core's throttle
         * back-off): the rate halves on each overload and recovers by 5% a second, never above 80%
         * of the rate that met the limit. That rate is the higher of the second before the 429 is
         * handled and the busiest second of the burst the request went out in (from 10 s before it
         * to 1 s after): a 429 handled after a wait (a Retry-After, a probe sent again) finds
         * almost nothing sent in the second before, and the request that met the limit may be the
         * first of its burst. A request already in flight when the rate last went down met the same
         * overload: its 429 changes nothing. Nor does a 429 before the host has served the crawl
         * anything: the host was limiting before the crawl got going (another client, an earlier
         * scan), so the few requests sent so far are not the rate that met the limit. Its
         * Retry-After is still waited out. A 429 to a request that went out alone (no other in any
         * second around it, as after a wait) halves the rate but keeps the ceiling a burst set: one
         * request measures no rate, and the ceiling it would set (0.8 a second, never raised) would
         * hold the host down for good after a limit that was still running when the wait ended.
         *
         * @return whether the rate went down
         */
        boolean slowDown(long now, long requestSent) {
            if (!served || (rate > 0 && requestSent < lastSlowDown)) {
                return false;
            }
            int handled = 0;
            for (long t : sent) {
                if (t >= now - 1000 && t <= now) {
                    handled++;
                }
            }
            int observed =
                    Math.max(
                            1,
                            Math.max(
                                    handled,
                                    busiestSecond(
                                            requestSent - PACE_HISTORY_MILLIS,
                                            requestSent + 1000)));
            if (observed > 1 || ceiling <= 0) {
                double limit = Math.max(0.5, observed * 0.8);
                ceiling = ceiling <= 0 ? limit : Math.min(ceiling, limit);
            }
            double base = rate > 0 ? currentRate(now) : observed;
            rate = Math.max(0.5, base / 2);
            rateUpdated = now;
            lastSlowDown = now;
            return true;
        }

        double currentRate(long now) {
            double secs = (now - rateUpdated) / 1000.0;
            if (secs > 0) {
                rate = Math.min(ceiling, rate * Math.pow(1.05, secs));
                rateUpdated = now;
            }
            return Math.max(0.5, rate);
        }
    }

    /** One path's query combinations (facets): one budget for all of them. */
    private static final class PathFamily {
        int fetched;
        int noNovelty;
        boolean novelTwo;
        final Set<String> shapes = new HashSet<>();
    }

    /** One identity's crawl state. */
    private final class IdentityCrawl {
        final Identity identity;
        final Frontier frontier;
        final TemplateLearner learner;
        final Set<String> seen = new HashSet<>();
        final Set<String> stateKeys = new HashSet<>();
        final Set<String> endSession = new HashSet<>();
        final Set<String> introspected = new HashSet<>();
        final Map<String, PathFamily> families = new HashMap<>();
        final Set<String> redirectedKeys = new HashSet<>();
        Set<String> marker;

        /** The marker tokens every signed-in page of the site's layout showed so far. */
        Set<String> layoutMarker;

        /** Templates confirmed signed in without the layout's marker (no check again). */
        final Set<String> layoutFree = new HashSet<>();

        /** Answers applied since the session was last confirmed (marker or anchor). */
        int unconfirmed;

        /** Those answers (lead and node), oldest first: redone if the session had ended (D1). */
        final List<Sent> window = new ArrayList<>();

        /**
         * Answers of a session found ended that wait for the identity's second try at signing in:
         * redone once it is signed in again, recorded as not redone if it never is.
         */
        final List<Sent> pendingLost = new ArrayList<>();

        /** Answers that fell out of the full window (never checked, never redone). */
        int windowDropped;

        /** Grows at each confirmation that the session is alive. */
        int confirmations;

        /** The last node recorded for this identity. */
        long lastNodeId = -1;

        /** Leads not queued because the frontier or the seen set was full. */
        int capDropped;

        /** Leads not queued while the heap was nearly full after a collection. */
        int memoryDropped;

        /** Out-of-scope URLs, client-side routes, traps and notes recorded once (capped). */
        final Set<String> noted = new HashSet<>();

        int notesDropped;

        /** Queued leads by their key without one parameter (parameter NUL key). */
        final Set<String> shadow = new HashSet<>();

        int anchorTries;
        int authFailures;

        /** Sign-ins after the first (the crawl's own and those ZAP made before a request). */
        int reauths;

        boolean signedInOnce;
        boolean apiProbes;

        /** Links to other paths added while the current page was discovered. */
        int otherPathLeads;

        String currentPath;
        String lastShapeId;

        /** Per route: a fixed access outcome, or the {@link Shape} fetched (compared later). */
        final Map<String, Object> outcomes = new HashMap<>();

        /**
         * Script routes per prefix ({@link #scriptPrefix}): how many answered 404 or 410, and how
         * many answered anything else.
         */
        final Map<String, int[]> scriptPrefixes = new HashMap<>();

        /**
         * Script routes not sent because their prefix looked dead, per prefix: sent after all if
         * anything under the prefix answers, recorded as unexplored when the identity ends.
         */
        final Map<String, List<Lead>> heldScriptRoutes = new LinkedHashMap<>();

        /**
         * The prefixes whose held routes were tried at the end of the crawl ({@link
         * #HELD_ROUTE_PROBES}).
         */
        final Set<String> probedPrefixes = new HashSet<>();

        /** Each page fetched, by its node: what a lead was found on. */
        final Map<Long, Page> pages = new HashMap<>();

        /**
         * Instances sampling left out that a page of another template linked to, oldest first: sent
         * at the end if the identity has budget left ({@link #completeSampling}), recorded as
         * unexplored otherwise.
         */
        final List<Sampled> sampled = new ArrayList<>();

        /** Requests the completion may still queue; -1 until it starts. */
        int completionLeft = -1;

        /**
         * Answers the browser source fetched, by lead key: taken as sent when the crawl gets to the
         * lead.
         */
        final Map<String, Fetch> prefetched = new HashMap<>();

        /** What the browser source fetched, kept to answer the browser again without a request. */
        final Map<String, DiscoverySource.Answer> browserAnswers = new HashMap<>();

        long browserAnswerBytes;

        /** Every GET the browser source fetched (each one once per identity). */
        final Set<String> browserFetched = new HashSet<>();

        /** When the identity's crawl started (crawl clock). */
        long startedMillis;

        /** The time the browser source took on this identity's pages. */
        long browserMillis;

        /**
         * Pages the browser source left while it was over its share of the time: run at the end,
         * while the identity has budget left.
         */
        final ArrayDeque<DeferredPage> browserDeferred = new ArrayDeque<>();

        /** The deferred pages per template (the browser runs a few of each). */
        final Map<String, Integer> browserDeferredTemplates = new HashMap<>();

        int browserDeferredDropped;

        /** The bytes the deferred pages' answers hold. */
        long browserDeferredBytes;

        /** The deferred pages are being run: no share applies. */
        boolean browserCatchingUp;

        CanonicalUrl anchor;
        Shape anchorShape;
        boolean aborted;
        int fetched;

        /** This identity's share of the budgets: absolute request count and elapsed millis. */
        int requestLimit = Integer.MAX_VALUE;

        long deadline = Long.MAX_VALUE;
        boolean shareSpent;

        /** The session's URLs were offered to this identity (once, after its own crawl). */
        boolean sessionOffered;

        /** Grows each time the identity signs in again. */
        volatile int epoch;

        IdentityCrawl(Identity identity, long frontierSeed) {
            this.identity = identity;
            this.frontier = new Frontier(frontierSeed);
            this.learner = new TemplateLearner(canonicalizer, config.getSimhashThreshold());
        }

        String name() {
            return identity.getName();
        }
    }

    /** An answer applied without a confirmation of the session since: its lead and node. */
    /**
     * An answer waiting for the next confirmation of the session. {@code refused}: the answer to a
     * change shows the site did not take it (signed out, denied, sent to sign in), so it may be
     * sent again; any other change may have been made before the session ended.
     */
    private record Sent(Lead lead, long nodeId, boolean refused) {}

    /**
     * A page the browser source has yet to run, with a copy of the answer the crawl fetched: the
     * page is not fetched again when its turn comes.
     */
    private record DeferredPage(Lead lead, long nodeId, HttpMessage msg) {
        long bytes() {
            return msg.getResponseHeader().toString().length()
                    + (long) msg.getResponseBody().length();
        }
    }

    /**
     * The browser source's share of an identity's time: while it has used more, the pages it would
     * run wait for the end of the identity's crawl, so the crawl over HTTP keeps going.
     */
    static final double BROWSER_SHARE = 0.5;

    /**
     * Sign-ins an identity may make after its first without a reason (S5), one more for every
     * {@link #REQUESTS_PER_REAUTH} requests it fetched, never more than {@link #MAX_REAUTHS}: a
     * session that keeps ending would otherwise be signed into hundreds of times (a locked test
     * account, a brute-force alarm).
     */
    static final int FREE_REAUTHS = 20;

    static final int REQUESTS_PER_REAUTH = 50;
    static final int MAX_REAUTHS = 100;

    static final int MAX_BROWSER_DEFERRED = 2_000;

    /** The answers deferred pages may hold, per identity. */
    static final long MAX_BROWSER_DEFERRED_BYTES = 64L << 20;

    /** Answers kept per identity until the session is confirmed (D1). */
    static final int MAX_WINDOW = 200;

    /** Answers kept per identity to answer the browser again without a request. */
    static final int MAX_BROWSER_ANSWERS = 2_000;

    static final long MAX_BROWSER_ANSWER_BYTES = 64L * 1024 * 1024;

    /** The part of a script's request body recorded (and read for its risk class). */
    static final int MAX_OBSERVED_BODY = 64 * 1024;

    /**
     * Request headers a page set that go with the crawl's GET: Accept and the page's own {@code X-}
     * headers (X-Requested-With, an anti-CSRF token). Never a cookie or credentials, and never a
     * header that makes the server treat the GET as another method, path or client (method
     * override, URL rewrite, forwarding): the request is judged by its method and URL.
     */
    static boolean forwarded(String name) {
        String n = name.toLowerCase(Locale.ROOT).trim();
        if (n.equals("accept") || n.equals("accept-language")) {
            return true;
        }
        if (!n.startsWith("x-")) {
            return false;
        }
        for (String part : NOT_FORWARDED_X_HEADERS) {
            if (n.contains(part)) {
                return false;
            }
        }
        return true;
    }

    /** Parts of X- header names never forwarded from a page (see {@link #forwarded}). */
    private static final List<String> NOT_FORWARDED_X_HEADERS =
            List.of(
                    "method",
                    "original",
                    "rewrite",
                    "override",
                    "forward",
                    "host",
                    "-ip",
                    "client",
                    "real",
                    "proto",
                    "scheme",
                    "port",
                    "url",
                    "uri",
                    "path",
                    "zap");

    /** Requests the browser source may have fetched for one page (and its routes, controls). */
    static final int MAX_BROWSER_FETCHES_PER_PAGE = 100;

    /** The time the browser source took, all identities (read by the API). */
    private final java.util.concurrent.atomic.AtomicLong browserMillisTotal =
            new java.util.concurrent.atomic.AtomicLong();

    private int browserFetches;

    /** Pages that waited for the browser while it was over its share, all identities. */
    private volatile int browserDeferredPages;

    /** Session URLs that became leads, over all identities. */
    private volatile int sessionLeads;

    /** Session URLs offered to an identity that it had found itself or refused. */
    private volatile int sessionNotQueued;

    /** Deferred pages the browser never ran (no budget left, or over the caps). */
    private volatile int browserDeferredNotRun;

    private int browserCacheHits;
    private int browserOutOfScope;

    /** The result of one send. */
    private static final class Fetch {
        HttpMessage msg;
        boolean noBudget;
        boolean timeout;

        /** The first pass found the session intact for the whole batch: no second check. */
        boolean sessionChecked;

        /** The answer was not applied (sent again, or a confirmation fetch): no family count. */
        boolean discarded;

        /** ZAP signed the identity in while preparing this request: the session had ended. */
        boolean preparedSignIn;

        IOException error;
        int historyId = -1;
        int epoch;

        boolean ok() {
            return msg != null && !noBudget && !timeout && error == null;
        }
    }

    /**
     * @param config the limits.
     * @param start the start URL.
     * @param scope the scope policy (checked at every hop).
     * @param canonicalizer the one canonicaliser.
     * @param identities guest first (if crawled), then the users, in order.
     * @param transport sends requests.
     * @param sink keeps every sent message.
     * @param clock the clock.
     * @param seed the seed of every random choice.
     * @param stats receives counter names to increment.
     */
    public Crawler(
            CrawlConfig config,
            CanonicalUrl start,
            ScopePolicy scope,
            Canonicalizer canonicalizer,
            List<Identity> identities,
            Transport transport,
            MessageSink sink,
            CrawlClock clock,
            long seed,
            Consumer<String> stats) {
        this.config = config;
        this.classifier = new RiskClassifier(config.getActionPolicy());
        this.start = start;
        this.scope = scope;
        this.canonicalizer = canonicalizer;
        this.identities = new ArrayList<>(identities);
        this.transport = transport;
        this.sink = sink;
        this.clock = clock;
        this.seed = seed;
        this.stats = stats == null ? s -> {} : stats;
        this.fingerprinter = new ShapeFingerprinter(canonicalizer);
        JsCalls analyser = config.getJsCalls();
        if (analyser == null && config.isAnalyseScripts()) {
            analyser = JsCalls.shared();
        }
        this.sources = HttpSources.defaults(analyser);
        if (config.getBrowser() != null) {
            // Last: what the page shows without scripts is queued first, under its own source.
            this.browserSource = new BrowserSource(config.getBrowser(), canonicalizer);
            this.sources.add(browserSource);
        } else {
            this.browserSource = null;
        }
        // Memory caps from the request budget and the heap (about 16 KB per lead and its node).
        long perLead = 16_384;
        int memCap = (int) Math.min(Integer.MAX_VALUE, Runtime.getRuntime().maxMemory() / perLead);
        this.frontierCap =
                (int)
                        Math.max(
                                5_000,
                                Math.min(
                                        Math.min(200_000, memCap),
                                        10L * this.config.getMaxRequests()));
        this.seenCap = 4 * frontierCap;
        this.recordCap = (int) Math.max(10_000, 2L * frontierCap);
        evidence.setRecordCap(recordCap);
        evidence.setNodeCap(
                (int)
                        Math.max(
                                10_000,
                                Math.min(
                                        Math.min(1_000_000, 4L * memCap),
                                        20L * this.config.getMaxRequests())));
    }

    // ---------------------------------------------------------------- control

    public void stop() {
        stopRequested = true;
        sendStopRequested = true;
        synchronized (pauseLock) {
            pauseLock.notifyAll();
        }
    }

    public void pause() {
        paused = true;
    }

    public void resume() {
        paused = false;
        synchronized (pauseLock) {
            pauseLock.notifyAll();
        }
    }

    public boolean isPaused() {
        return paused;
    }

    public boolean isFinished() {
        return finished;
    }

    public StopReason getStopReason() {
        return stopReason;
    }

    /** The crawl's configuration. */
    public CrawlConfig getConfig() {
        return config;
    }

    public long getSeed() {
        return seed;
    }

    public int getRequestCount() {
        return requests.get();
    }

    public int getFormsSubmitted() {
        return formsSubmitted.get();
    }

    public int getFormsAccepted() {
        return formsAccepted.get();
    }

    public int getSoftNotFoundCount() {
        return softNotFoundCount.get();
    }

    public int getSessionChecks() {
        return sessionChecks.get();
    }

    public int getSessionLostCount() {
        return sessionLostCount.get();
    }

    public int getReauthentications() {
        return reauthentications.get();
    }

    /** Sign-ins ZAP made inside a request's preparation (the user was not signed in). */
    public int getPreparedSignIns() {
        return preparedSignIns.get();
    }

    /**
     * What the browser source did, or an empty map when pages are not run in a browser: pages run,
     * controls used, routes opened, page requests answered (fetched, or again from what was
     * fetched), refused (not sent) and blocked (images, styles, beacons), navigations caught.
     */
    public Map<String, Object> getBrowserStats() {
        if (browserSource == null) {
            return Map.of();
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("pages", browserSource.getPagesRun());
        m.put("events", browserSource.getEventsFired());
        m.put("routes", browserSource.getRoutesOpened());
        m.put("answered", browserSource.getAnswered());
        m.put("fetched", browserFetches);
        m.put("answeredAgain", browserCacheHits);
        m.put("refused", browserSource.getRefused());
        m.put("outOfScope", browserOutOfScope);
        m.put("blocked", browserSource.getBlocked());
        m.put("navigations", browserSource.getNavigations());
        m.put("formSubmissions", browserSource.getFormSubmissions());
        m.put("followed", browserSource.getFollowed());
        m.put("millis", browserMillisTotal.get());
        m.put("deferred", browserDeferredPages);
        m.put("deferredNotRun", browserDeferredNotRun);
        String disabled = browserSource.getDisabledReason();
        m.put("stopped", disabled == null ? "" : disabled);
        return m;
    }

    /**
     * What the crawl did with the session's URLs (empty when it does not start from the session):
     * how many it took, how many it left out (over the cap), and over all identities how many
     * became leads and how many did not (already found by the identity, refused or out of scope).
     */
    public Map<String, Object> getSessionStats() {
        if (config.getSessionSeeds().isEmpty() && config.getSessionSeedsLeftOut() == 0) {
            return Map.of();
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("urls", config.getSessionSeeds().size());
        m.put("leftOut", config.getSessionSeedsLeftOut());
        m.put("leads", sessionLeads);
        m.put("notQueued", sessionNotQueued);
        return m;
    }

    /** The browser source, or {@code null} (tests). */
    BrowserSource browserSource() {
        return browserSource;
    }

    public int getStateCount() {
        return states.get();
    }

    public Evidence getEvidence() {
        return evidence;
    }

    /** Every request in dispatch order: {@code identity METHOD url}. */
    public List<String> getRequestLog() {
        synchronized (requestLog) {
            return new ArrayList<>(requestLog);
        }
    }

    public long getElapsedMillis() {
        if (startMillis < 0) {
            return 0;
        }
        return (endMillis >= 0 ? endMillis : clock.millis()) - startMillis;
    }

    /** 0 to 100. */
    public int getProgress() {
        if (finished) {
            return 100;
        }
        if (startMillis < 0) {
            return 0;
        }
        double budget =
                Math.max(
                        (double) requests.get() / config.getMaxRequests(),
                        (double) getElapsedMillis() / config.getMaxDurationMillis());
        IdentityCrawl ic = current;
        double inIdentity = 0;
        if (ic != null) {
            inIdentity = (double) ic.fetched / (ic.fetched + ic.frontier.size() + 1);
        }
        double phase = (identityIndex + inIdentity) / (identities.size() + 1.0);
        return (int) Math.min(99, 100 * Math.max(budget, phase));
    }

    // ---------------------------------------------------------------- run

    public void run() {
        startMillis = clock.millis();
        LOGGER.info(
                "Adaptive Spider starting at {} with seed {} ({})", start, seed, config.toString());
        pool =
                Executors.newFixedThreadPool(
                        config.getThreadsPerHost(),
                        r -> {
                            Thread t = new Thread(r, "ZAP-AdaptiveSpider-sender");
                            t.setDaemon(true);
                            return t;
                        });
        try {
            if (config.getSessionSeedsLeftOut() > 0) {
                gap(
                        "cap",
                        "",
                        start.getOrigin(),
                        "session: "
                                + config.getSessionSeedsLeftOut()
                                + " URLs other spiders found not offered (cap "
                                + CrawlConfig.MAX_SESSION_SEEDS
                                + ")");
            }
            int n = identities.size();
            int matrixShare = n > 1 ? 1 : 0;
            for (int i = 0; i < n && stopReason == null; i++) {
                identityIndex = i;
                Identity identity = identities.get(i);
                IdentityCrawl ic = new IdentityCrawl(identity, seed ^ (0x5DEECE66DL * (i + 1)));
                // Rule 5 per identity: an equal share of what is left (what one identity does
                // not use rolls over to the next), so the guest cannot eat the whole budget.
                int parts = n - i + matrixShare;
                int requestsLeft = config.getMaxRequests() - requests.get();
                ic.requestLimit = requests.get() + Math.max(1, requestsLeft / parts);
                long elapsed = clock.millis() - startMillis;
                long timeLeft = config.getMaxDurationMillis() - elapsed;
                ic.deadline = elapsed + Math.max(1, timeLeft / parts);
                current = ic;
                crawl(ic);
                drainUnexplored(ic);
                if (ic.notesDropped > 0) {
                    gap(
                            "cap",
                            ic.name(),
                            start.getOrigin(),
                            ic.notesDropped
                                    + " more out-of-scope URLs, routes or notes not recorded (cap "
                                    + recordCap
                                    + ")");
                }
                if (ic.capDropped > 0) {
                    gap(
                            "cap",
                            ic.name(),
                            start.getOrigin(),
                            ic.capDropped
                                    + " leads not queued: frontier or seen set full (frontier cap "
                                    + frontierCap
                                    + ")");
                }
                if (ic.memoryDropped > 0) {
                    gap(
                            "cap",
                            ic.name(),
                            start.getOrigin(),
                            ic.memoryDropped
                                    + " leads not queued: the heap stayed over "
                                    + Math.round(MemoryGuard.THRESHOLD * 100)
                                    + "% full after a collection");
                }
                // Kept only while the identity crawls: the answers held for the browser can be
                // tens of megabytes, and the crawler lives on for the access matrix and for
                // authorised sends.
                ic.prefetched.clear();
                ic.browserAnswers.clear();
                ic.browserAnswerBytes = 0;
                ic.browserFetched.clear();
                finishedCrawls.add(ic);
            }
            for (int i = finishedCrawls.size(); i < n; i++) {
                gap(
                        "budget",
                        identities.get(i).getName(),
                        start.getOrigin(),
                        "identity not crawled ("
                                + (stopReason == null ? "stopped" : stopReason.getApiName())
                                + ")");
            }
            identityIndex = identities.size();
            if (stopRequested && stopReason == null) {
                stopReason = StopReason.STOPPED;
            }
            if (stopReason == null) {
                accessMatrix();
            }
            evidence.reportDropped(start.getOrigin());
            if (evidence.getDroppedNodes() > 0) {
                gap(
                        "cap",
                        "",
                        start.getOrigin(),
                        evidence.getDroppedNodes() + " evidence nodes not kept (node cap reached)");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            stopReason = StopReason.STOPPED;
        } catch (Throwable e) {
            LOGGER.error("Adaptive Spider failed: {}", e.toString(), e);
            evidence.gap("error", "", start.getRequestUrl(), "crawler error: " + e);
            stats.accept(STAT_GAPS);
            // Never reported as finished: the crawl did not end by itself.
            stopReason = StopReason.ERROR;
            if (e instanceof VirtualMachineError && !(e instanceof StackOverflowError)) {
                throw (VirtualMachineError) e;
            }
        } finally {
            pool.shutdownNow();
            if (browserSource != null) {
                browserSource.close();
            }
            if (stopReason == null) {
                stopReason = StopReason.FINISHED;
            }
            endMillis = clock.millis();
            finished = true;
            LOGGER.info(
                    "Adaptive Spider ended ({}) after {} requests, {} states",
                    stopReason.getApiName(),
                    requests.get(),
                    states.get());
        }
    }

    private void wellKnown(IdentityCrawl ic, List<String> paths) {
        for (String path : paths) {
            try {
                CanonicalUrl u = canonicalizer.resolve(start, path);
                if (scope.outOfScopeReason(u) == null) {
                    addLead(ic, Lead.get(u, Lead.SOURCE_WELL_KNOWN, -1, 1, "", ""), start);
                }
            } catch (Canonicalizer.RejectedUrlException e) {
                // Cannot happen for these paths.
            }
        }
    }

    private void crawl(IdentityCrawl ic) throws InterruptedException {
        ic.startedMillis = clock.millis();
        String startReason = scope.outOfScopeReason(start);
        if (startReason != null) {
            outOfScope(ic, start, startReason, -1);
            return;
        }
        addLead(ic, Lead.get(start, Lead.SOURCE_START, -1, 0, "start", ""), start);
        if (config.isProbeWellKnown()) {
            wellKnown(ic, WELL_KNOWN);
        }
        crawlLoop(ic);
        // Routes held under a prefix are sent once anything there answers. Where nothing else
        // did, a few are tried before the identity ends, if it has budget left: one that answers
        // sends the rest.
        // Instances of a template that sampling left out, found on a page of another template
        // (the posts a listing links to, not the next page of a chain), are sent next, while the
        // identity has budget left.
        // Pages the browser source left while over its share of the time run last: they cost the
        // most, and with one identity they would otherwise take the time completion needs.
        // Then the URLs the other spiders (or the user) put in the session, which this identity
        // did not find itself: each is verified as this identity, after the same checks as a link.
        while (stopReason == null
                && (probeHeldRoutes(ic)
                        || completeSampling(ic)
                        || offerSessionUrls(ic)
                        || browserCatchUp(ic))) {
            crawlLoop(ic);
        }
        if (stopRequested && stopReason == null) {
            stopReason = StopReason.STOPPED;
        }
        if (!ic.sessionOffered && !config.getSessionSeeds().isEmpty()) {
            gap(
                    "budget",
                    ic.name(),
                    start.getOrigin(),
                    "session: "
                            + config.getSessionSeeds().size()
                            + " URLs other spiders found not checked (no budget left)");
        }
        int left = ic.browserDeferred.size() + ic.browserDeferredDropped;
        ic.browserDeferred.clear();
        ic.browserDeferredBytes = 0;
        if (left > 0) {
            browserDeferredNotRun += left;
            gap(
                    "budget",
                    ic.name(),
                    start.getOrigin(),
                    "browser: "
                            + left
                            + " pages read without the browser ("
                            + (stopReason == StopReason.STOPPED
                                    ? "the crawl was stopped"
                                    : "its share of the time was used")
                            + ")");
        }
    }

    /**
     * Offers the identity, once, the URLs other spiders and the user's own browsing put in the
     * session (opt-in, {@link CrawlConfig#getSessionSeeds()}). Each goes through what a link on a
     * page goes through: scope, then risk classification (a URL the classifier refuses is recorded
     * as skipped and never sent, whoever fetched it before), then the identity's own dedup, so what
     * the identity already fetched or queued is not fetched again. Template sampling and the
     * budgets apply as to any lead.
     *
     * @return whether leads were queued.
     */
    private static boolean fromSession(Lead lead) {
        return Lead.SOURCE_SESSION.equals(lead.source);
    }

    private boolean offerSessionUrls(IdentityCrawl ic) {
        if (ic.sessionOffered
                || config.getSessionSeeds().isEmpty()
                || ic.aborted
                || ic.shareSpent
                || stopRequested
                || requests.get() >= ic.requestLimit
                || clock.millis() - startMillis >= ic.deadline) {
            // Without budget they are not offered: crawl() records them as a gap.
            return false;
        }
        ic.sessionOffered = true;
        LeadSink sink = new LeadSink(ic, -1, 0, start, null, true, true);
        try {
            for (String url : config.getSessionSeeds()) {
                sink.link(start, url, Lead.SOURCE_SESSION, "", "");
            }
        } catch (DiscoveryHalted e) {
            // Stopped or out of time while offering them: what was queued is drained as usual.
        }
        sessionLeads += sink.queued;
        sessionNotQueued += config.getSessionSeeds().size() - sink.queued;
        return sink.queued > 0;
    }

    /**
     * Runs the pages the browser source left in the browser, from the answers the crawl kept, until
     * one finds something to crawl or none is left.
     *
     * @return whether leads were queued.
     */
    private boolean browserCatchUp(IdentityCrawl ic) {
        // Only when the crawl over HTTP is done: leads left in the frontier mean the identity is
        // out of budget (or another step has work), and nothing here would change that.
        if (browserSource == null
                || ic.browserDeferred.isEmpty()
                || ic.aborted
                || ic.shareSpent
                || !ic.frontier.isEmpty()) {
            return false;
        }
        ic.browserCatchingUp = true;
        try {
            while (!ic.browserDeferred.isEmpty() && ic.frontier.isEmpty()) {
                // The limits first: they turn a stop into the crawl's stop reason.
                if (!checkLimits()
                        || ic.shareSpent
                        || requests.get() >= ic.requestLimit
                        || clock.millis() - startMillis >= ic.deadline) {
                    return false;
                }
                DeferredPage d = ic.browserDeferred.pollFirst();
                ic.browserDeferredBytes -= d.bytes();
                HtmlPage html = parseHtmlOnce(d.msg());
                if (html == null) {
                    continue;
                }
                DiscoverySource.Page page = page(ic, d.lead(), d.msg(), html);
                if (browserSource.accepts(page)) {
                    LeadSink sink =
                            new LeadSink(ic, d.nodeId(), d.lead().depth, d.lead().url, null);
                    try {
                        runBrowser(ic, page, sink);
                    } catch (DiscoveryHalted e) {
                        return false;
                    }
                }
            }
        } finally {
            ic.browserCatchingUp = false;
        }
        return !ic.frontier.isEmpty();
    }

    private void runBrowser(IdentityCrawl ic, DiscoverySource.Page page, LeadSink sink) {
        long started = clock.millis();
        try {
            browserSource.discover(page, sink);
        } finally {
            long took = clock.millis() - started;
            ic.browserMillis += took;
            browserMillisTotal.addAndGet(took);
        }
    }

    /**
     * Puts the instances sampling left out back in the frontier, one template at a time in turn, up
     * to as many requests as the identity's crawl sent before (at least {@link #COMPLETION_FLOOR}).
     * Those left over are recorded as unexplored when the identity ends.
     *
     * @return whether any was put back.
     */
    private boolean completeSampling(IdentityCrawl ic) {
        if (ic.sampled.isEmpty()
                || ic.aborted
                || ic.shareSpent
                || stopRequested
                || requests.get() >= ic.requestLimit
                || clock.millis() - startMillis >= ic.deadline) {
            return false;
        }
        if (ic.completionLeft < 0) {
            ic.completionLeft = Math.max(ic.fetched, COMPLETION_FLOOR);
        }
        Map<String, ArrayDeque<Sampled>> byTemplate = new LinkedHashMap<>();
        for (Sampled sampled : ic.sampled) {
            byTemplate
                    .computeIfAbsent(templateKey(ic, sampled.lead()), k -> new ArrayDeque<>())
                    .add(sampled);
        }
        ic.sampled.clear();
        boolean queued = false;
        boolean more = true;
        while (more && ic.completionLeft > 0) {
            more = false;
            for (ArrayDeque<Sampled> instances : byTemplate.values()) {
                Sampled next = instances.poll();
                if (next == null || ic.completionLeft <= 0) {
                    continue;
                }
                next.lead().completion = true;
                ic.frontier.putBack(next.lead());
                ic.completionLeft--;
                queued = true;
                more |= !instances.isEmpty();
            }
        }
        for (ArrayDeque<Sampled> instances : byTemplate.values()) {
            ic.sampled.addAll(instances);
        }
        return queued;
    }

    /**
     * Whether a page of another kind linked to the lead: another template, and either another path
     * or other query parameters ({@code /?p=12} on {@code /?cat=3}). The next page of a chain
     * ({@code ?month=}, {@code ?page=}) and a filter added to a filter ({@code ?colour=red&size=s}
     * on {@code ?colour=red}) are not.
     */
    private boolean sibling(IdentityCrawl ic, Lead lead) {
        Page found = ic.pages.get(lead.parentId);
        if (lead.isForm() || found == null || found.template().equals(templateKey(ic, lead))) {
            return false;
        }
        String family = familyKey(lead);
        return family == null
                || !family.equals(found.family())
                || Collections.disjoint(paramNames(lead.url), found.params());
    }

    /**
     * Records a lead a template or path cap left out: kept for the completion when a page of
     * another template linked to it, unexplored otherwise (the next page of a chain, a form).
     */
    private void sampledOut(IdentityCrawl ic, Lead lead, String reason, String gapTarget) {
        if (sibling(ic, lead) && ic.sampled.size() < MAX_SAMPLED) {
            ic.sampled.add(new Sampled(lead, reason, gapTarget));
            return;
        }
        if (gapTarget == null) {
            unexplored(ic, lead, reason, "cap");
        } else {
            unexplored(ic, lead, reason, "cap", gapTarget);
        }
    }

    /**
     * Puts {@link #HELD_ROUTE_PROBES} of the routes held under each prefix not tried yet back in
     * the frontier: the middle one and the last, so the same seed tries the same ones.
     *
     * @return whether any was put back.
     */
    private boolean probeHeldRoutes(IdentityCrawl ic) {
        if (ic.aborted
                || ic.shareSpent
                || stopRequested
                || requests.get() >= ic.requestLimit
                || clock.millis() - startMillis >= ic.deadline) {
            return false;
        }
        boolean queued = false;
        for (Iterator<Map.Entry<String, List<Lead>>> it = ic.heldScriptRoutes.entrySet().iterator();
                it.hasNext(); ) {
            Map.Entry<String, List<Lead>> held = it.next();
            if (!ic.probedPrefixes.add(held.getKey())) {
                continue;
            }
            List<Lead> leads = held.getValue();
            TreeSet<Integer> picks = new TreeSet<>(Collections.reverseOrder());
            picks.add(leads.size() - 1);
            if (HELD_ROUTE_PROBES > 1) {
                picks.add(leads.size() / 2);
            }
            for (int i : picks) {
                Lead probe = leads.remove(i);
                probe.heldProbe = true;
                ic.frontier.putBack(probe);
                queued = true;
            }
            if (leads.isEmpty()) {
                it.remove();
            }
        }
        return queued;
    }

    private void crawlLoop(IdentityCrawl ic) throws InterruptedException {
        while (!ic.aborted) {
            if (!checkLimits()) {
                return;
            }
            if (ic.shareSpent
                    || requests.get() >= ic.requestLimit
                    || clock.millis() - startMillis >= ic.deadline) {
                ic.shareSpent = true;
                return;
            }
            waitWhilePaused();
            if (stopRequested) {
                stopReason = StopReason.STOPPED;
                return;
            }
            List<Lead> batch = selectBatch(ic);
            if (batch == null) {
                // Nothing left: what was answered since the last confirmation is checked once.
                if (!ic.identity.isGuest()
                        && !ic.aborted
                        && ic.anchor != null
                        && (!ic.window.isEmpty() || !ic.pendingLost.isEmpty())
                        && lostSilently(ic)) {
                    continue;
                }
                return;
            }
            if (batch.isEmpty()) {
                continue;
            }
            if (!ic.identity.isGuest() && ic.identity.needsSignIn()) {
                // ZAP would sign in inside prepare() and the first answer could still be the
                // guest's: sign in here, confirm it on the anchor, then send.
                if (!signInFirst(ic)) {
                    for (Lead l : batch) {
                        ic.frontier.putBack(l);
                    }
                    continue;
                }
            }
            if (batch.size() == 1 && batch.get(0).isForm()) {
                Lead form = batch.get(0);
                guarded(ic, form, () -> submitForm(ic, form));
                continue;
            }
            List<Fetch> results = sendBatch(ic, batch);
            if (!ic.identity.isGuest() && sessionLostInBatch(ic, batch, results)) {
                if (stopReason != null) {
                    return;
                }
                continue;
            }
            for (int i = 0; i < batch.size(); i++) {
                Lead lead = batch.get(i);
                Fetch result = results.get(i);
                guarded(ic, lead, () -> handleGet(ic, lead, result));
                if (stopReason != null) {
                    return;
                }
            }
            periodicSessionCheck(ic, batch);
        }
    }

    /**
     * B7: with no confirmation of the session (a page showing the marker, an anchor check) for
     * {@link #PERIODIC_SESSION_CHECK} answers, the anchor is probed at the end of the batch. A
     * session that ended without a sign is signed in again and the batch is fetched again.
     */
    private void periodicSessionCheck(IdentityCrawl ic, List<Lead> batch)
            throws InterruptedException {
        if (ic.identity.isGuest()
                || ic.aborted
                || ic.anchor == null
                || ic.unconfirmed < PERIODIC_SESSION_CHECK) {
            return;
        }
        lostSilently(ic);
    }

    /**
     * Probes the anchor; if the session had ended, signs in again and redoes what was answered
     * since the last confirmation.
     *
     * @return whether leads were queued again.
     */
    private boolean lostSilently(IdentityCrawl ic) throws InterruptedException {
        boolean waiting = !ic.pendingLost.isEmpty();
        SessionState state = probeAnchor(ic);
        if (state == SessionState.OK) {
            // Confirmed: what waited from a failed sign-in was queued again there.
            return waiting && ic.pendingLost.isEmpty();
        }
        if (state == SessionState.UNKNOWN) {
            // The anchor did not answer, or the site is refusing or failing: nothing is known,
            // so nothing is redone and the identity does not sign in again for it.
            gapOnce(
                    "error",
                    ic.name(),
                    ic.anchor.getRequestUrl(),
                    "the session could not be checked (no answer to judge by): answers since the"
                            + " last check are not confirmed");
            return false;
        }
        List<Sent> lost = takeWindow(ic);
        gap(
                "error",
                ic.name(),
                start.getOrigin(),
                "the session ended without a sign: "
                        + lost.size()
                        + " answers since the last check are fetched again");
        boolean signedIn = signInAgain(ic, null);
        redo(ic, lost, signedIn);
        return !lost.isEmpty();
    }

    /** Signs in before the identity's first request (or when ZAP says it is not signed in). */
    private boolean signInFirst(IdentityCrawl ic) throws InterruptedException {
        // Mid-crawl, ZAP finding the user signed out is a silent loss: what was answered since
        // the last check is redone once signed in.
        boolean first = !ic.signedInOnce;
        if (!first && reauthLimitReached(ic, start.getOrigin())) {
            return false;
        }
        List<Sent> lost = takeWindow(ic);
        reauthentications.incrementAndGet();
        if (!first) {
            ic.reauths++;
        }
        ic.signedInOnce = true;
        requests.incrementAndGet();
        boolean ok = ic.identity.reauthenticate() && !ic.identity.needsSignIn();
        ic.epoch++;
        if (ok && ic.anchor != null) {
            // A probe the site refuses or fails says nothing against the sign-in.
            ok = probeAnchor(ic) != SessionState.LOST;
        }
        if (ok) {
            ic.authFailures = 0;
            confirmed(ic);
            if (!lost.isEmpty()) {
                sessionLostCount.incrementAndGet();
                gap(
                        "error",
                        ic.name(),
                        start.getOrigin(),
                        "ZAP found the session ended: "
                                + lost.size()
                                + " answers since the last check are fetched again");
                redo(ic, lost, true);
            }
            return true;
        }
        if (++ic.authFailures >= 2) {
            gap(
                    "error",
                    ic.name(),
                    start.getOrigin(),
                    "sign-in failed twice: identity stopped (never crawled as the guest)");
            ic.aborted = true;
        }
        // Kept for the second try, or given up with the identity.
        redo(ic, lost, false);
        return false;
    }

    private interface Step {
        void run() throws InterruptedException;
    }

    /**
     * Runs one lead's processing; a page that breaks a parser (an exception or a stack overflow)
     * costs that lead, recorded as an error gap, not the crawl.
     */
    private void guarded(IdentityCrawl ic, Lead lead, Step step) throws InterruptedException {
        try {
            step.run();
        } catch (RuntimeException | StackOverflowError e) {
            LOGGER.warn("Adaptive Spider could not process {}: {}", lead.url, e.toString());
            gap("error", ic.name(), lead.url.getRequestUrl(), "processing failed: " + e);
            unexplored(ic, lead, "error", null);
        }
    }

    /**
     * @return false if a limit stopped the crawl.
     */
    private boolean checkLimits() {
        if (stopReason != null) {
            return false;
        }
        if (stopRequested) {
            stopReason = StopReason.STOPPED;
            return false;
        }
        if (clock.millis() - startMillis >= config.getMaxDurationMillis()) {
            stopReason = StopReason.TIME;
            return false;
        }
        if (requests.get() >= config.getMaxRequests()) {
            stopReason = StopReason.REQUESTS;
            return false;
        }
        return true;
    }

    private void waitWhilePaused() throws InterruptedException {
        synchronized (pauseLock) {
            while (paused && !stopRequested) {
                pauseLock.wait(500);
            }
        }
    }

    /**
     * Takes the next batch: up to {@code threadsPerHost} READ leads, or one mutating lead when no
     * READ lead is left.
     *
     * @return {@code null} when the identity's frontier is done, an empty list when it waited.
     */
    private List<Lead> selectBatch(IdentityCrawl ic) throws InterruptedException {
        List<Lead> batch = new ArrayList<>();
        List<Lead> heldBack = new ArrayList<>();
        Map<String, Integer> perTemplate = new HashMap<>();
        Map<String, Integer> perHost = new HashMap<>();
        Map<String, Integer> perFamily = new HashMap<>();
        // Origins that may not get another request in this batch: their leads stay in the
        // frontier untouched (S3), so a paced host does not cost a poll of every lead per batch.
        Set<String> closed = new HashSet<>();
        long now = clock.millis();
        while (batch.size() < config.getThreadsPerHost()) {
            Lead lead = ic.frontier.poll(l -> isNovel(ic, l), closed);
            if (lead == null) {
                break;
            }
            if (lead.isMutating() && !batch.isEmpty()) {
                ic.frontier.putBack(lead);
                break;
            }
            HostGate gate = gate(lead.url);
            if (gate.stopped) {
                unexplored(ic, lead, "unreachable", null);
                continue;
            }
            if (gate.notBefore > now || (gate.rate > 0 && gate.nextSlot > now)) {
                heldBack.add(lead);
                closed.add(lead.url.getOrigin());
                continue;
            }
            if (ic.endSession.contains(lead.dedupKey())) {
                continue;
            }
            if (urlTimeouts.getOrDefault(lead.url.getDedupKey(), 0) >= MAX_URL_TIMEOUTS) {
                gapOnce(
                        "error",
                        ic.name(),
                        lead.url.getRequestUrl(),
                        "timed out " + MAX_URL_TIMEOUTS + " times: not sent again");
                unexplored(ic, lead, "timed out before", null);
                continue;
            }
            if (lead.depth > config.getMaxDepth()) {
                unexplored(ic, lead, "depth", "cap");
                continue;
            }
            String deadPrefix = lead.heldProbe ? null : deadScriptPrefix(ic, lead);
            if (deadPrefix != null) {
                // Held, not dropped: any answer under the prefix later sends them after all.
                ic.heldScriptRoutes.computeIfAbsent(deadPrefix, k -> new ArrayList<>()).add(lead);
                continue;
            }
            String body = lead.bodySignature;
            String tKey = ic.learner.templateKey(lead.method, lead.url, body);
            int inBatch = perTemplate.getOrDefault(tKey, 0);
            String fKey = null;
            if (!lead.urgent) {
                // A completion lead was left out by a stop that guesses (no new shape); the
                // template caps still bound it.
                boolean sampling = !lead.completion;
                TemplateLearner.Stats st = ic.learner.stats(lead.method, lead.url, body);
                int groupSize = ic.learner.groupSize(lead.method, lead.url, body);
                int groupCap = config.getTemplateCap() * 3;
                if (inBatch > 0
                        && (st.fetched() + inBatch >= config.getTemplateCap()
                                || (sampling
                                        && st.noNewShapeRun() + inBatch
                                                >= config.getNoNewShapeStop())
                                || groupSize + inBatch >= groupCap)) {
                    // Instances already in this batch may reach a cap: decide after they return.
                    heldBack.add(lead);
                    continue;
                }
                if (st.fetched() >= config.getTemplateCap()) {
                    leftAtCap(lead);
                    unexplored(ic, lead, "template cap " + config.getTemplateCap(), "cap");
                    continue;
                }
                if (sampling && st.noNewShapeRun() >= config.getNoNewShapeStop()) {
                    leftAtCap(lead);
                    sampledOut(
                            ic,
                            lead,
                            "no new shape in " + config.getNoNewShapeStop() + " in a row",
                            null);
                    continue;
                }
                if (groupSize >= groupCap) {
                    unexplored(ic, lead, "template group cap " + groupCap, "cap");
                    continue;
                }
                fKey = familyKey(lead);
                if (fKey != null && sampling) {
                    PathFamily fam = ic.families.get(fKey);
                    int inFamily = perFamily.getOrDefault(fKey, 0);
                    int budget = config.getTemplateCap() * 3;
                    if (fam != null) {
                        if (inFamily > 0
                                && (fam.fetched + inFamily >= budget
                                        || fam.noNovelty + inFamily
                                                >= config.getNoNewShapeStop())) {
                            heldBack.add(lead);
                            continue;
                        }
                        if (fam.fetched >= budget) {
                            sampledOut(
                                    ic,
                                    lead,
                                    "path budget " + budget + " for all query combinations",
                                    fKey);
                            continue;
                        }
                        if (fam.noNovelty >= config.getNoNewShapeStop()) {
                            sampledOut(
                                    ic,
                                    lead,
                                    "no new shape or link on the path in "
                                            + config.getNoNewShapeStop()
                                            + " query combinations",
                                    fKey);
                            continue;
                        }
                        if (lead.queryParams > 2 && fam.fetched >= 2 && !fam.novelTwo) {
                            unexplored(
                                    ic,
                                    lead,
                                    "more than two query parameters without a new shape",
                                    "cap",
                                    fKey);
                            continue;
                        }
                    }
                }
            }
            String host = lead.url.getOrigin();
            if (perHost.getOrDefault(host, 0) >= config.getThreadsPerHost()
                    || (gate.rate > 0 && perHost.getOrDefault(host, 0) >= 1)) {
                heldBack.add(lead);
                closed.add(host);
                continue;
            }
            if (gate.rate > 0) {
                // Paced after a 429: one request per slot, the rate recovering by 5% a second.
                gate.nextSlot = now + (long) Math.ceil(1000.0 / currentRate(gate, now));
            }
            perTemplate.merge(tKey, 1, Integer::sum);
            perHost.merge(host, 1, Integer::sum);
            if (fKey != null) {
                // Counted only for leads that go: a lead held back for its host is not in it.
                perFamily.merge(fKey, 1, Integer::sum);
            }
            batch.add(lead);
            if (lead.isMutating()) {
                break;
            }
        }
        for (Lead l : heldBack) {
            ic.frontier.putBack(l);
        }
        if (!batch.isEmpty()) {
            return batch;
        }
        if (heldBack.isEmpty()) {
            return null;
        }
        // Everything left waits for a host: sleep until the first may go (or the deadline).
        long earliest = Long.MAX_VALUE;
        for (Lead l : heldBack) {
            HostGate g = gate(l.url);
            earliest = Math.min(earliest, Math.max(g.notBefore, g.rate > 0 ? g.nextSlot : 0));
        }
        long deadline = startMillis + config.getMaxDurationMillis();
        long wait = Math.min(earliest, deadline) - clock.millis();
        clock.sleep(Math.max(1, Math.min(wait, MAX_WAIT_SLICE_MILLIS)));
        return batch;
    }

    private void leftAtCap(Lead lead) {
        if (!lead.isForm()
                && !routes.containsKey(lead.url.getDedupKey())
                && leftAtCap.size() < 100_000) {
            leftAtCap.add(lead.dedupKey());
        }
    }

    private boolean isNovel(IdentityCrawl ic, Lead lead) {
        return ic.learner.stats(lead.method, lead.url, lead.bodySignature).fetched() == 0;
    }

    HostGate gate(CanonicalUrl url) {
        return gates.computeIfAbsent(url.getOrigin(), k -> new HostGate());
    }

    private List<Fetch> sendBatch(IdentityCrawl ic, List<Lead> batch) {
        List<HttpMessage> msgs = new ArrayList<>();
        List<Fetch> prefetched = new ArrayList<>();
        for (Lead lead : batch) {
            // The browser source fetched it already (for the page that asked): not sent again.
            // A confirmation or a redo wants a fetch of its own.
            Fetch f = ic.prefetched.isEmpty() ? null : ic.prefetched.remove(lead.dedupKey());
            if (lead.confirm || lead.redo) {
                f = null;
            }
            prefetched.add(f);
            if (f == null) {
                msgs.add(
                        lead.hasBody()
                                ? requestWithBody(
                                        lead.method, lead.url, "", lead.contentType, lead.body)
                                : getMessage(lead.url, null));
            }
        }
        List<Fetch> sent = msgs.isEmpty() ? List.of() : sendAll(ic, msgs);
        List<Fetch> results = new ArrayList<>();
        int next = 0;
        for (Fetch f : prefetched) {
            results.add(f != null ? f : sent.get(next++));
        }
        return results;
    }

    // ---------------------------------------------------------------- sending

    /** Sends one request (budget, log, persist) and waits for it within the limits. */
    private Fetch send(IdentityCrawl ic, HttpMessage msg) {
        // Probes, anchor checks and holding pages wait for the host like the crawl does.
        if (msg != null) {
            Fetch held = awaitGate(msg);
            if (held != null) {
                return held;
            }
        }
        return sendAll(ic, Collections.singletonList(msg)).get(0);
    }

    /** Sends one request now: for a caller that already waited for the host (the matrix). */
    private Fetch sendNow(IdentityCrawl ic, HttpMessage msg) {
        return sendAll(ic, Collections.singletonList(msg)).get(0);
    }

    /**
     * Waits until the host may get a request (Retry-After, pacing after a 429) and takes its slot.
     *
     * @return {@code null} to send, or the fetch to return instead (stopped, out of time).
     */
    private Fetch awaitGate(HttpMessage msg) {
        CanonicalUrl u;
        try {
            u = canonicalizer.canonicalize(msg.getRequestHeader().getURI().toString());
        } catch (Canonicalizer.RejectedUrlException | RuntimeException e) {
            return null;
        }
        HostGate gate = gate(u);
        while (gate.notBefore > clock.millis()
                || (gate.rate > 0 && gate.nextSlot > clock.millis())) {
            if (stopRequested || !checkLimits()) {
                Fetch f = new Fetch();
                f.noBudget = true;
                return f;
            }
            long until = Math.max(gate.notBefore, gate.rate > 0 ? gate.nextSlot : 0);
            try {
                clock.sleep(Math.max(1, Math.min(until - clock.millis(), MAX_WAIT_SLICE_MILLIS)));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                Fetch f = new Fetch();
                f.noBudget = true;
                return f;
            }
        }
        if (gate.stopped) {
            Fetch f = new Fetch();
            f.error = new IOException("host stopped");
            return f;
        }
        if (gate.rate > 0) {
            long now = clock.millis();
            gate.nextSlot = now + (long) Math.ceil(1000.0 / currentRate(gate, now));
        }
        return null;
    }

    /**
     * Sends the requests on the sender pool and waits for them, but never past a stop, the duration
     * budget or {@link #REQUEST_WALL_CAP_MILLIS} per request (a trickling response is cancelled and
     * its worker interrupted).
     *
     * <p>A signed-in identity's requests go one after another, in batch order: the site sees them
     * in a fixed order, so a session that ends after N requests ends at the same request in every
     * run (same seed, same requests), and no request is in flight while another ends the session.
     * The guest has no session: its batch is sent at once.
     */
    private List<Fetch> sendAll(IdentityCrawl ic, List<HttpMessage> msgs) {
        boolean oneByOne = !ic.identity.isGuest();
        List<Fetch> results = new ArrayList<>();
        List<Future<Fetch>> futures = new ArrayList<>();
        for (HttpMessage msg : msgs) {
            if (msg == null) {
                Fetch f = new Fetch();
                f.error = new IOException("request could not be built");
                results.add(f);
                futures.add(null);
                continue;
            }
            if (oneByOne && stopRequested) {
                Fetch f = new Fetch();
                f.noBudget = true;
                results.add(f);
                futures.add(null);
                continue;
            }
            Fetch early = reserve(ic, msg);
            results.add(early);
            if (early != null) {
                futures.add(null);
            } else if (oneByOne) {
                Future<Fetch> one = pool.submit(() -> transmit(ic, msg));
                results.set(results.size() - 1, await(ic, one, System.nanoTime()));
                futures.add(null);
            } else {
                futures.add(pool.submit(() -> transmit(ic, msg)));
            }
        }
        long started = System.nanoTime();
        for (int i = 0; i < futures.size(); i++) {
            Future<Fetch> future = futures.get(i);
            if (future == null) {
                continue;
            }
            results.set(i, await(ic, future, started));
        }
        return results;
    }

    private Fetch await(IdentityCrawl ic, Future<Fetch> future, long startedNanos) {
        while (true) {
            try {
                Fetch f = future.get(WAIT_SLICE_MILLIS, TimeUnit.MILLISECONDS);
                noteAnswer(f.msg);
                return f;
            } catch (TimeoutException e) {
                long waited = (System.nanoTime() - startedNanos) / 1_000_000L;
                boolean overTime = clock.millis() - startMillis >= ic.deadline;
                if (stopRequested || overTime || waited >= REQUEST_WALL_CAP_MILLIS) {
                    future.cancel(true);
                    Fetch f = new Fetch();
                    if (waited >= REQUEST_WALL_CAP_MILLIS && !stopRequested && !overTime) {
                        f.timeout = true;
                    } else {
                        f.noBudget = true;
                    }
                    return f;
                }
            } catch (ExecutionException e) {
                Fetch f = new Fetch();
                f.error = new IOException(e.getCause());
                return f;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                stopRequested = true;
                future.cancel(true);
                Fetch f = new Fetch();
                f.noBudget = true;
                return f;
            } catch (java.util.concurrent.CancellationException e) {
                Fetch f = new Fetch();
                f.noBudget = true;
                return f;
            }
        }
    }

    /**
     * Takes one request from the budget and logs the dispatch.
     *
     * @return {@code null} if the request may go, else a no-budget result.
     */
    private Fetch reserve(IdentityCrawl ic, HttpMessage msg) {
        return reserve(ic, msg, ic.name());
    }

    /** Takes one request from the budgets and logs it under the name it is sent as. */
    private Fetch reserve(IdentityCrawl ic, HttpMessage msg, String as) {
        if (requests.get() >= ic.requestLimit || clock.millis() - startMillis >= ic.deadline) {
            ic.shareSpent = true;
            Fetch f = new Fetch();
            f.noBudget = true;
            return f;
        }
        if (requests.get() >= config.getMaxRequests()
                || clock.millis() - startMillis >= config.getMaxDurationMillis()) {
            Fetch f = new Fetch();
            f.noBudget = true;
            if (stopReason == null) {
                stopReason =
                        requests.get() >= config.getMaxRequests()
                                ? StopReason.REQUESTS
                                : StopReason.TIME;
            }
            return f;
        }
        requests.incrementAndGet();
        stats.accept(STAT_REQUESTS);
        noteSent(msg);
        requestLog.add(
                as
                        + " "
                        + msg.getRequestHeader().getMethod()
                        + " "
                        + msg.getRequestHeader().getURI().toString());
        return null;
    }

    private Fetch transmit(IdentityCrawl ic, HttpMessage msg) {
        Fetch f = new Fetch();
        f.epoch = ic.epoch;
        try {
            int signInsBefore = ic.identity.getSignIns();
            transport.send(msg, ic.identity);
            int prepared = ic.identity.getSignIns() - signInsBefore;
            if (prepared > 0) {
                preparedSignIns.addAndGet(prepared);
                // ZAP's sign-in sent requests of its own: they count against the budget.
                requests.addAndGet(prepared);
                stats.accept(STAT_SIGNIN_PREPARED);
                f.preparedSignIn = true;
            }
            f.msg = msg;
            f.historyId = sink.persist(msg);
        } catch (IOException e) {
            if (isTimeout(e)) {
                f.timeout = true;
            } else {
                f.error = e;
            }
        } catch (RuntimeException e) {
            // One failed send must not end the crawl; it is recorded as an error gap.
            LOGGER.warn("Sending {} failed: {}", msg.getRequestHeader().getURI(), e.toString());
            f.error = new IOException(e);
        }
        return f;
    }

    private static boolean isTimeout(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SocketTimeoutException
                    || t.getClass().getSimpleName().contains("Timeout")) {
                return true;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return false;
    }

    /** A GET for the URL, or {@code null} if it cannot be built (sent as an error, not fatal). */
    private HttpMessage getMessage(CanonicalUrl url, CanonicalUrl referer) {
        try {
            HttpRequestHeader header =
                    new HttpRequestHeader(
                            HttpRequestHeader.GET,
                            new URI(url.getRequestUrl(), true),
                            HttpHeader.HTTP11);
            if (referer != null) {
                header.setHeader(HttpHeader.REFERER, referer.getRequestUrl());
            }
            return new HttpMessage(header);
        } catch (URIException | HttpMalformedHeaderException | RuntimeException e) {
            LOGGER.debug("Cannot build a request for {}: {}", url, e.getMessage());
            return null;
        }
    }

    // ---------------------------------------------------------------- results

    private void handleGet(IdentityCrawl ic, Lead lead, Fetch f) throws InterruptedException {
        ic.fetched++;
        if (f.noBudget) {
            unexplored(ic, lead, "budget", null);
            return;
        }
        HostGate gate = gate(lead.url);
        if (f.timeout) {
            onTimeout(ic, lead, gate);
            return;
        }
        if (f.error != null) {
            gate.consecutiveTimeouts = 0;
            gapOnce("error", ic.name(), lead.url.getRequestUrl(), "request failed: " + f.error);
            unexplored(ic, lead, "error", null);
            return;
        }
        gate.consecutiveTimeouts = 0;
        if (isThrottled(f.msg)) {
            onThrottle(ic, lead, gate, f.msg);
            return;
        }
        gate.throttleBackoff = 0;
        int confirmed = ic.confirmations;
        handleResponse(ic, lead, f);
        if (!f.discarded) {
            observeFamily(ic, lead, ic.lastShapeId);
        }
        sent(ic, lead, f, confirmed);
    }

    /**
     * D1: an answer applied with no confirmation of the session during its handling waits in the
     * window until the next confirmation; if the session turns out to have ended, it is redone.
     */
    private void sent(IdentityCrawl ic, Lead lead, Fetch f, int confirmedBefore) {
        if (ic.identity.isGuest() || f.discarded || ic.confirmations != confirmedBefore) {
            return;
        }
        if (ic.window.size() >= MAX_WINDOW) {
            ic.window.remove(0);
            ic.windowDropped++;
        }
        ic.window.add(
                new Sent(lead, ic.lastNodeId, lead.isMutating() && answerRefused(ic, lead, f.msg)));
    }

    /** Whether the answer shows the site refused the request: signed out, denied, sign in. */
    private boolean answerRefused(IdentityCrawl ic, Lead lead, HttpMessage msg) {
        if (msg == null) {
            return false;
        }
        int status = msg.getResponseHeader().getStatusCode();
        if (status == 401 || status == 403) {
            return true;
        }
        if (ic.identity.verify(msg) == Identity.Verdict.SIGNED_OUT) {
            return true;
        }
        return looksLikeSignIn(msg, parseHtmlOnce(msg), location(lead.url, msg), lead.url);
    }

    /** The session is alive: everything answered before now was answered signed in. */
    private void confirmed(IdentityCrawl ic) {
        ic.confirmations++;
        ic.unconfirmed = 0;
        ic.window.clear();
        if (!ic.pendingLost.isEmpty()) {
            // Answered in a session found ended, before a sign-in that failed: the session is
            // alive now, so they are sent again.
            List<Sent> pending = new ArrayList<>(ic.pendingLost);
            ic.pendingLost.clear();
            redo(ic, pending, true);
        }
    }

    /**
     * Takes the window of answers since the last confirmation (before signing in again), after
     * those that still wait from a sign-in that failed.
     */
    private List<Sent> takeWindow(IdentityCrawl ic) {
        List<Sent> lost = new ArrayList<>(ic.pendingLost);
        ic.pendingLost.clear();
        lost.addAll(ic.window);
        ic.window.clear();
        if (ic.windowDropped > 0) {
            gap(
                    "error",
                    ic.name(),
                    start.getOrigin(),
                    "sent in an ended session: "
                            + ic.windowDropped
                            + " older answers not checked and not redone");
            ic.windowDropped = 0;
        }
        return lost;
    }

    /**
     * D1: the session had ended without a sign; everything answered since the last confirmation was
     * the wrong view. Each is unrecorded as verified and sent again once, signed in (a form from a
     * fresh copy of its page, so its tokens are current); what cannot be redone is a gap.
     *
     * @param signedIn whether the identity is signed in again.
     */
    private void redo(IdentityCrawl ic, List<Sent> lost, boolean signedIn) {
        if (!signedIn && !ic.aborted && stopReason == null) {
            // One sign-in failed and the identity has a second try: what the ended session
            // answered waits for it (confirmed), and is given up only if that fails too.
            ic.pendingLost.addAll(lost);
            return;
        }
        for (Sent s : lost) {
            Lead l = s.lead();
            if (s.nodeId() >= 0) {
                evidence.unverify(s.nodeId(), "sent in an ended session");
            }
            String key = l.url.getDedupKey();
            if (!l.isForm()) {
                ic.outcomes.remove(key);
                Route route = routes.get(key);
                if (route != null && ic.name().equals(route.firstIdentity)) {
                    routes.remove(key);
                }
            }
            String why = null;
            if (!signedIn) {
                why = "the identity could not sign in again";
            } else if (l.sessionRetries > 0) {
                why = "already sent again once";
            } else if (l.isForm() && l.heldPage != null) {
                why = "its form came in an answer that cannot be fetched again";
            } else if (!l.isForm() && l.isMutating()) {
                why = "not a form or a read";
            } else if (l.isMutating() && !s.refused()) {
                // Its answer did not show it refused: it may have been made while the session was
                // still alive, and sending it again could make the change twice.
                why = "it may have changed the site before the session ended";
            }
            if (why != null) {
                gapOnce(
                        "error",
                        ic.name(),
                        l.method + " " + l.url.getRequestUrl(),
                        "sent in an ended session: not redone (" + why + ")");
                continue;
            }
            Lead again = l.copyForRetry();
            again.sessionRetries = 1;
            again.redo = true;
            again.urgent = true;
            ic.frontier.putBack(again);
        }
    }

    private void onTimeout(IdentityCrawl ic, Lead lead, HostGate gate) {
        gate.consecutiveTimeouts++;
        int urlTimes = urlTimeouts.merge(lead.url.getDedupKey(), 1, Integer::sum);
        if (gate.consecutiveTimeouts >= config.getMaxConsecutiveTimeouts()) {
            if (!gate.stopped) {
                gate.stopped = true;
                gap(
                        "unreachable",
                        ic.name(),
                        lead.url.getOrigin(),
                        gate.consecutiveTimeouts + " timeouts in a row: host stopped");
            }
            unexplored(ic, lead, "unreachable", null);
            return;
        }
        long backoff =
                Math.min(
                        MAX_TIMEOUT_BACKOFF_MILLIS,
                        // The shift is bounded: 1000 << 63 is negative, and << 64 is << 0.
                        1000L << Math.min(gate.consecutiveTimeouts - 1, 20));
        gate.notBefore = Math.max(gate.notBefore, clock.millis() + backoff);
        if (lead.isMutating()) {
            gap("error", ic.name(), lead.url.getRequestUrl(), "timeout: not resent (mutating)");
            unexplored(ic, lead, "error", null);
            return;
        }
        if (urlTimes >= MAX_URL_TIMEOUTS) {
            // Counted over all identities: a path that always times out costs two waits in all.
            gap(
                    "error",
                    ic.name(),
                    lead.url.getRequestUrl(),
                    "timed out " + MAX_URL_TIMEOUTS + " times");
            unexplored(ic, lead, "timeout", null);
            return;
        }
        Lead retry = lead.copyForRetry();
        retry.timeoutRetries++;
        ic.frontier.putBack(retry);
    }

    private boolean isThrottled(HttpMessage msg) {
        int status = msg.getResponseHeader().getStatusCode();
        return status == 429
                || (status == 503 && msg.getResponseHeader().getHeader("Retry-After") != null);
    }

    void noteSent(HttpMessage msg) {
        try {
            CanonicalUrl u = canonicalizer.canonicalize(msg.getRequestHeader().getURI().toString());
            HostGate g = gate(u);
            long now = clock.millis();
            g.noteSent(now);
            sentAt.put(msg, now);
        } catch (Canonicalizer.RejectedUrlException | RuntimeException e) {
            // Not paced.
        }
    }

    /** Notes that the host answered the request with something other than a throttle. */
    void noteAnswer(HttpMessage msg) {
        if (msg == null || msg.getResponseHeader().isEmpty() || isThrottled(msg)) {
            return;
        }
        try {
            gate(canonicalizer.canonicalize(msg.getRequestHeader().getURI().toString())).served =
                    true;
        } catch (Canonicalizer.RejectedUrlException | RuntimeException e) {
            // Not paced.
        }
    }

    /** Slows the host down for a 429 to the given request (see {@link HostGate#slowDown}). */
    void slowDown(HostGate g, HttpMessage msg) {
        long now = clock.millis();
        Long sent = sentAt.get(msg);
        g.slowDown(now, sent == null ? now : sent);
    }

    private double currentRate(HostGate g, long now) {
        return g.currentRate(now);
    }

    private void onThrottle(IdentityCrawl ic, Lead lead, HostGate gate, HttpMessage msg) {
        if (msg.getResponseHeader().getStatusCode() == 429) {
            slowDown(gate, msg);
        }
        long wait =
                retryAfterMillis(
                        msg.getResponseHeader().getHeader("Retry-After"), clock.wallMillis());
        if (wait <= 0) {
            // No Retry-After, or one that names no wait (0, a date already past): the crawl's
            // own back-off, not a retry at once.
            gate.throttleBackoff =
                    gate.throttleBackoff == 0 ? 1000 : Math.min(gate.throttleBackoff * 2, 60_000);
            wait = gate.throttleBackoff;
        }
        long cap = config.getRetryAfterCapSeconds() * 1000L;
        if (wait > cap) {
            if (!gate.stopped) {
                gate.stopped = true;
                gap(
                        "unreachable",
                        ic.name(),
                        lead.url.getOrigin(),
                        "asked to wait "
                                + (wait / 1000)
                                + " s, over the "
                                + config.getRetryAfterCapSeconds()
                                + " s cap: host stopped");
            }
            unexplored(ic, lead, "unreachable", null);
            return;
        }
        gate.notBefore = Math.max(gate.notBefore, clock.millis() + wait);
        if (lead.isMutating() || lead.throttleRetries >= MAX_THROTTLE_RETRIES) {
            gap(
                    "error",
                    ic.name(),
                    lead.url.getRequestUrl(),
                    lead.isMutating()
                            ? "throttled: not resent (mutating)"
                            : "throttled repeatedly");
            unexplored(ic, lead, "error", null);
            return;
        }
        Lead retry = lead.copyForRetry();
        retry.throttleRetries++;
        ic.frontier.putBack(retry);
    }

    /**
     * Retry-After in milliseconds (delta seconds or HTTP-date against the given wall clock), or -1
     * if absent or invalid. Huge values saturate at {@link Long#MAX_VALUE} (over any cap).
     */
    static long retryAfterMillis(String value, long nowWallMillis) {
        if (value == null || value.isBlank()) {
            return -1;
        }
        String v = value.trim();
        if (v.chars().allMatch(Character::isDigit)) {
            try {
                return Math.multiplyExact(Long.parseLong(v), 1000L);
            } catch (NumberFormatException | ArithmeticException e) {
                return Long.MAX_VALUE;
            }
        }
        if (v.startsWith("-")) {
            return -1;
        }
        try {
            ZonedDateTime date = ZonedDateTime.parse(v, DateTimeFormatter.RFC_1123_DATE_TIME);
            return Math.max(0, date.toInstant().toEpochMilli() - nowWallMillis);
        } catch (DateTimeParseException | ArithmeticException e) {
            return -1;
        }
    }

    /** Applies a response to a GET or form lead (not throttled, not failed). */
    private void handleResponse(IdentityCrawl ic, Lead lead, Fetch f) throws InterruptedException {
        ic.lastNodeId = -1;
        if (!leftAtCap.isEmpty()) {
            leftAtCap.remove(lead.dedupKey());
        }
        ic.otherPathLeads = 0;
        ic.currentPath = lead.url.getPath();
        ic.lastShapeId = null;
        HttpMessage msg = f.msg;
        int status = msg.getResponseHeader().getStatusCode();
        countScriptRoute(ic, lead, status);
        HtmlPage html = parseHtml(msg);
        CanonicalUrl location = location(lead.url, msg);
        if (!ic.identity.isGuest()
                && f.preparedSignIn
                && (!ic.window.isEmpty() || !ic.pendingLost.isEmpty())) {
            // ZAP signed in to send this request: the session had ended since the last check.
            List<Sent> lost = takeWindow(ic);
            gap(
                    "error",
                    ic.name(),
                    lead.url.getRequestUrl(),
                    "ZAP signed in again before this request: "
                            + lost.size()
                            + " answers since the last check are fetched again");
            sessionLostCount.incrementAndGet();
            ic.epoch++;
            ic.reauths++;
            if (reauthLimitReached(ic, lead.url.getRequestUrl())) {
                f.discarded = true;
                unexplored(ic, lead, "session lost too often", null);
                return;
            }
            redo(ic, lost, true);
        }
        if (!ic.identity.isGuest() && f.epoch != ic.epoch && !f.preparedSignIn) {
            // Sent before the identity signed in again (same batch as a request that lost the
            // session): its answer may be the signed-out view. Send it again.
            f.discarded = true;
            if (lead.isMutating() && !answerRefused(ic, lead, msg)) {
                // A change the site may have made is not sent a second time.
                gapOnce(
                        "error",
                        ic.name(),
                        lead.method + " " + lead.url.getRequestUrl(),
                        "sent as the session was renewed: not sent again (it may have made its"
                                + " change)");
                unexplored(ic, lead, "sent once", null);
                return;
            }
            Lead again = lead.copyForRetry();
            again.urgent = true;
            ic.frontier.putBack(again);
            return;
        }
        if (!ic.identity.isGuest()) {
            boolean trigger =
                    lead.isMutating()
                            || ic.identity.verify(msg) == Identity.Verdict.SIGNED_OUT
                            || status == 401
                            || status == 403
                            // Any redirect: sign-outs often redirect home, not to the sign-in page.
                            || (status >= 300 && status < 400)
                            || hasSignInForm(html, lead.url);
            if (trigger) {
                if (!f.sessionChecked
                        && checkSession(ic, msg, html, location) == SessionState.LOST) {
                    f.discarded = true;
                    onSessionLost(
                            ic,
                            lead,
                            isSignInUrl(lead.url) || looksLikeSignIn(msg, html, location, lead.url),
                            lead.isMutating() && !answerRefused(ic, lead, msg),
                            showsSignedOutView(ic, lead, msg));
                    return;
                }
                if (looksLikeSignIn(msg, html, location, lead.url)) {
                    String reason = location != null ? "redirected to sign-in" : "sign-in page";
                    long id = node(ic, lead, f, null, null, false, reason);
                    if (location == null && status >= 200 && status < 300 && html != null) {
                        observeSignInForms(ic, lead, html, id);
                    }
                    recordOutcome(ic, lead, "signin");
                    return;
                }
            } else if (!lead.isMutating()
                    && status >= 200
                    && status < 300
                    && html != null
                    && markerMissing(ic, lead, html)) {
                // B7: a page of the signed-in layout without the identity's marker. The anchor
                // decides; a silent end of the session is caught at this very answer.
                if (probeAnchor(ic) == SessionState.LOST) {
                    f.discarded = true;
                    onSessionLost(ic, lead, false, false, true);
                    return;
                }
                ic.layoutFree.add(templateKey(ic, lead));
            }
            ic.unconfirmed++;
        }
        if (lead.confirm) {
            // A confirmation fetch: its links are compared (volatile parameters), nothing else.
            f.discarded = true;
            if (html != null && status >= 200 && status < 300) {
                discover(ic, lead, lead.parentId, msg, html);
            }
            return;
        }
        if (location != null && status >= 300 && status < 400) {
            ic.redirectedKeys.add(lead.url.getDedupKey());
            Shape shape = shape(lead.url, msg, html);
            if (isSoftNotFound(ic, lead.url, msg, fromSession(lead))) {
                node(ic, lead, f, null, shape, false, "soft-404");
                recordOutcome(ic, lead, "notfound");
                observeOutcome(ic, lead, "soft-404", status);
                return;
            }
            long id = node(ic, lead, f, templateKey(ic, lead), shape, true, "");
            recordOutcome(ic, lead, shape);
            observeOutcome(
                    ic, lead, "redirect " + location.getOrigin() + location.getPath(), status);
            followRedirect(ic, lead, id, location);
            return;
        }
        if (status == 404 || status == 410) {
            node(ic, lead, f, null, null, false, "not-found");
            recordOutcome(ic, lead, "notfound");
            observeOutcome(ic, lead, "status " + status, status);
            return;
        }
        if (status >= 400) {
            String reason = status == 401 || status == 403 ? "denied" : "status " + status;
            node(ic, lead, f, null, null, false, reason);
            recordOutcome(ic, lead, status == 401 || status == 403 ? "denied" : "error");
            observeOutcome(ic, lead, "status " + status, status);
            return;
        }
        Shape shape = shape(lead.url, msg, html);
        if (isSoftNotFound(ic, lead.url, msg, fromSession(lead))) {
            node(ic, lead, f, null, shape, false, "soft-404");
            recordOutcome(ic, lead, "notfound");
            observeOutcome(ic, lead, "soft-404", status);
            return;
        }
        recordState(ic, lead, f, html, shape);
    }

    /**
     * Records an answer that is not a page as a fetched instance of its template, with a shape that
     * stands for the outcome: instances that all answer the same way (not found, denied, a redirect
     * to one place) are then sampled out like any other, and stop jumping the queue as never
     * fetched. It does not make a state.
     */
    private void observeOutcome(IdentityCrawl ic, Lead lead, String outcome, int status) {
        ic.learner.observe(
                lead.method, lead.url, lead.bodySignature, Shape.ofOutcome(outcome, status));
    }

    private void recordState(IdentityCrawl ic, Lead lead, Fetch f, HtmlPage html, Shape shape) {
        HttpMessage msg = f.msg;
        String body = lead.bodySignature;
        ic.learner.observe(lead.method, lead.url, body, shape);
        String tKey = ic.learner.templateKey(lead.method, lead.url, body);
        Shape rep = representative(ic, lead, shape);
        String stateKey = tKey + "\u0000" + rep.getId();
        boolean newState = ic.stateKeys.add(stateKey);
        long id = node(ic, lead, f, tKey, rep, true, "");
        if (newState) {
            states.incrementAndGet();
            stats.accept(STAT_STATES);
        }
        ic.lastShapeId = shape.getId();
        if (!ic.apiProbes
                && config.isProbeWellKnown()
                && ShapeFingerprinter.mediaType(
                                msg.getResponseHeader().getHeader(HttpHeader.CONTENT_TYPE))
                        .contains("json")
                && (API_PATH.matcher(lead.url.getPath()).find()
                        || lead.url.getHost().startsWith("api."))) {
            // An API answers with JSON: it may describe itself at the usual places.
            ic.apiProbes = true;
            wellKnown(ic, API_WELL_KNOWN);
        }
        if (!lead.isForm()) {
            if (ic.identity.isGuest()) {
                guestShapes.putIfAbsent(lead.url.getDedupKey(), shape);
                if (html != null && guestTokens.size() < 64) {
                    guestTokens.putIfAbsent(lead.url.getDedupKey(), markerTokens(lead.url, html));
                }
            } else if (ic.anchor == null
                    && ic.anchorTries < 3
                    && html != null
                    && !hasSignInForm(html, lead.url)
                    && !isSignInUrl(lead.url)) {
                try {
                    learnAnchor(ic, lead, html, shape);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            Route route = routes.get(lead.url.getDedupKey());
            if (route == null) {
                routes.put(lead.url.getDedupKey(), new Route(lead.url, ic.name(), shape));
            }
            ic.outcomes.putIfAbsent(lead.url.getDedupKey(), shape);
        }
        if (states.get() >= config.getMaxStates() && stopReason == null) {
            stopReason = StopReason.STATES;
        }
        discover(ic, lead, id, msg, html);
    }

    private Shape representative(IdentityCrawl ic, Lead lead, Shape shape) {
        // The first near-duplicate shape this identity recorded for the template stands for it.
        String tKey = ic.learner.templateKey(lead.method, lead.url, lead.bodySignature);
        Shape rep =
                representatives
                        .computeIfAbsent(ic.name() + "\u0000" + tKey, k -> new ArrayList<>())
                        .stream()
                        .filter(s -> s.isNearDuplicate(shape, config.getSimhashThreshold()))
                        .findFirst()
                        .orElse(null);
        if (rep == null) {
            representatives.get(ic.name() + "\u0000" + tKey).add(shape);
            return shape;
        }
        return rep;
    }

    private final Map<String, List<Shape>> representatives = new HashMap<>();

    private void recordOutcome(IdentityCrawl ic, Lead lead, Object outcome) {
        if (!lead.isForm()) {
            ic.outcomes.putIfAbsent(lead.url.getDedupKey(), outcome);
        }
    }

    private void followRedirect(IdentityCrawl ic, Lead lead, long nodeId, CanonicalUrl target) {
        if (lead.redirectHops + 1 > config.getMaxRedirectHops()) {
            gap(
                    "error",
                    ic.name(),
                    lead.url.getRequestUrl(),
                    "redirect chain longer than " + config.getMaxRedirectHops());
            return;
        }
        String reason = scope.outOfScopeReason(target);
        if (reason != null) {
            outOfScope(ic, target, reason, nodeId);
            return;
        }
        // A redirect target is an action like any link: /go?next=/logout must not be followed.
        RiskClassifier.Verdict v = classifier.classifyLink("GET", target, "", "");
        if (!v.allowed()) {
            skip(ic, target, "GET", v.riskClass(), v.reason() + " (redirect target)", nodeId);
            return;
        }
        if (ic.redirectedKeys.contains(target.getDedupKey())) {
            gapOnce(
                    "error",
                    ic.name(),
                    target.getRequestUrl(),
                    "redirect loop: " + lead.url.getPath() + " leads back to a redirect");
            return;
        }
        Lead next = Lead.get(target, Lead.SOURCE_REDIRECT, nodeId, lead.depth, "redirect", "");
        next.redirectHops = lead.redirectHops + 1;
        if (lead.isMutating()) {
            // The page an action leads to shows its result (a cart after adding): fetch it again
            // even if it was fetched before.
            next.urgent = true;
            ic.seen.add(dedupKey(next));
            ic.frontier.add(next, isNovel(ic, next));
            return;
        }
        addLead(ic, next, target);
    }

    private CanonicalUrl location(CanonicalUrl base, HttpMessage msg) {
        int status = msg.getResponseHeader().getStatusCode();
        if (status < 300 || status >= 400) {
            return null;
        }
        String loc = msg.getResponseHeader().getHeader(HttpHeader.LOCATION);
        if (loc == null || loc.isBlank()) {
            return null;
        }
        try {
            return canonicalizer.resolve(base, loc);
        } catch (Canonicalizer.RejectedUrlException e) {
            if ("userinfo".equals(e.getMessage())) {
                gap("scope", current == null ? "" : current.name(), sanitize(loc), "userinfo");
            }
            return null;
        }
    }

    private HtmlPage parseHtml(HttpMessage msg) {
        if (msg == htmlOf) {
            return htmlPage;
        }
        htmlOf = msg;
        htmlPage = parseHtmlOnce(msg);
        return htmlPage;
    }

    private HtmlPage parseHtmlOnce(HttpMessage msg) {
        String type =
                ShapeFingerprinter.mediaType(
                        msg.getResponseHeader().getHeader(HttpHeader.CONTENT_TYPE));
        String body = body(msg);
        boolean html =
                type.contains("html")
                        || (type.isEmpty()
                                && body.stripLeading().toLowerCase(Locale.ROOT).startsWith("<"));
        if (!html || body.isEmpty()) {
            return null;
        }
        return HtmlPage.parse(body);
    }

    private HttpMessage bodyOf;
    private String bodyText;
    private HttpMessage htmlOf;
    private HtmlPage htmlPage;

    /**
     * The response body as text, decoded once per response and only for text-like types, and only
     * up to {@code maxParseBytes} (a large PDF or archive is never decoded).
     */
    private String body(HttpMessage msg) {
        if (msg == bodyOf) {
            return bodyText;
        }
        String text = "";
        String type =
                ShapeFingerprinter.mediaType(
                        msg.getResponseHeader().getHeader(HttpHeader.CONTENT_TYPE));
        if (isTextLike(type)) {
            byte[] bytes = msg.getResponseBody().getBytes();
            int n = Math.min(bytes.length, config.getMaxParseBytes());
            if (bytes.length > n) {
                gapOnce(
                        "truncated",
                        current == null ? "" : current.name(),
                        msg.getRequestHeader().getURI().toString(),
                        "body of " + bytes.length + " bytes: only the first " + n + " were read");
            }
            // A byte order mark says how the body is written, before any header does, and is
            // not part of the text. Read with the header's character set (or with none, as
            // ISO-8859-1) it became three stray letters before the first bracket of a JSON
            // document, which was then not JSON.
            java.nio.charset.Charset cs;
            int skip = 0;
            if (n >= 3
                    && bytes[0] == (byte) 0xEF
                    && bytes[1] == (byte) 0xBB
                    && bytes[2] == (byte) 0xBF) {
                cs = StandardCharsets.UTF_8;
                skip = 3;
            } else if (n >= 2 && bytes[0] == (byte) 0xFF && bytes[1] == (byte) 0xFE) {
                cs = StandardCharsets.UTF_16LE;
                skip = 2;
            } else if (n >= 2 && bytes[0] == (byte) 0xFE && bytes[1] == (byte) 0xFF) {
                cs = StandardCharsets.UTF_16BE;
                skip = 2;
            } else {
                try {
                    cs = java.nio.charset.Charset.forName(msg.getResponseBody().getCharset());
                } catch (RuntimeException e) {
                    cs = StandardCharsets.UTF_8;
                }
            }
            text = new String(bytes, skip, n - skip, cs);
        }
        bodyOf = msg;
        bodyText = text;
        return text;
    }

    static boolean isTextLike(String mediaType) {
        return mediaType.isEmpty()
                || mediaType.startsWith("text/")
                || mediaType.contains("html")
                || mediaType.contains("xml")
                || mediaType.contains("json")
                || mediaType.contains("javascript")
                || mediaType.contains("ecmascript");
    }

    private Shape shape(CanonicalUrl url, HttpMessage msg, HtmlPage html) {
        String loc = msg.getResponseHeader().getHeader(HttpHeader.LOCATION);
        int status = msg.getResponseHeader().getStatusCode();
        return fingerprinter.fingerprint(
                url,
                status,
                msg.getResponseHeader().getHeader(HttpHeader.CONTENT_TYPE),
                body(msg),
                status >= 300 && status < 400 ? loc : null,
                html);
    }

    private String templateKey(IdentityCrawl ic, Lead lead) {
        return ic.learner.templateKey(lead.method, lead.url, lead.bodySignature);
    }

    // ---------------------------------------------------------------- soft-404

    /** A directory's answer to a random name: status class, tokens, redirect target. */
    private static final class SoftBaseline {
        final int statusClass;
        final Set<String> tokens;
        final String location;

        SoftBaseline(int statusClass, Set<String> tokens, String location) {
            this.statusClass = statusClass;
            this.tokens = tokens;
            this.location = location;
        }
    }

    private final Map<String, SoftBaseline> softBaselines = new HashMap<>();
    private final Map<String, Integer> dirPages = new HashMap<>();
    static final double SOFT404_JACCARD = 0.9;

    /**
     * Rule 11: compares the page with its directory's answer to a random name (one probe per
     * directory template, shared by the identities). The requested path, its last segment and the
     * probe name are removed from both bodies first, so a not-found page that echoes the path is
     * still recognised; token Jaccard at or over 0.9 is a soft-404, and so is a redirect to the
     * same target as the probe's. A hard 404 on the probe means the directory has no soft-404s.
     * Directory index pages (ending in /) are not checked.
     *
     * @param always check the first page seen in a directory too (a URL from the session: another
     *     spider may have followed the links of a soft-404 page to it).
     */
    private boolean isSoftNotFound(
            IdentityCrawl ic, CanonicalUrl url, HttpMessage msg, boolean always) {
        String key = url.getOrigin() + ShapeFingerprinter.generalisePath(url.getDirectory());
        int seenInDirectory = dirPages.merge(key, 1, Integer::sum);
        if (url.getPath().endsWith("/") && url.getQuery() == null) {
            return false;
        }
        if (softNotFoundNone.contains(key)) {
            return false;
        }
        SoftBaseline baseline = softBaselines.get(key);
        if (baseline == null && seenInDirectory < 2 && !always) {
            // The directory is probed once a second page under it is seen: a directory with one
            // linked page costs no probe.
            return false;
        }
        if (baseline == null) {
            baseline = probeNotFound(ic, url, key);
            if (baseline == null) {
                return false;
            }
        }
        int status = msg.getResponseHeader().getStatusCode();
        if (baseline.statusClass != status / 100) {
            return false;
        }
        boolean soft;
        if (status / 100 == 3) {
            CanonicalUrl loc = location(url, msg);
            soft =
                    baseline.location != null
                            && loc != null
                            && baseline.location.equals(loc.getDedupKey());
        } else {
            Set<String> mine = pageTokens(body(msg), url.getPath(), null);
            soft =
                    jaccard(baseline.tokens, mine) >= SOFT404_JACCARD
                            && symmetricDifference(baseline.tokens, mine)
                                    <= Math.max(1, (baseline.tokens.size() + mine.size()) / 40);
        }
        if (soft) {
            softNotFoundCount.incrementAndGet();
        }
        return soft;
    }

    static int symmetricDifference(Set<String> a, Set<String> b) {
        int d = 0;
        for (String t : a) {
            if (!b.contains(t)) {
                d++;
            }
        }
        for (String t : b) {
            if (!a.contains(t)) {
                d++;
            }
        }
        return d;
    }

    static double jaccard(Set<String> a, Set<String> b) {
        if (a.isEmpty() && b.isEmpty()) {
            return 1;
        }
        int both = 0;
        for (String t : a) {
            if (b.contains(t)) {
                both++;
            }
        }
        return both / (double) (a.size() + b.size() - both);
    }

    /** The body's word tokens, without the requested path, its last segment and the probe name. */
    static Set<String> pageTokens(String body, String path, String probeName) {
        String b = body.length() > 262_144 ? body.substring(0, 262_144) : body;
        if (path != null && path.length() > 1) {
            b = b.replace(path, " ");
            String last = path.substring(path.lastIndexOf('/') + 1);
            if (last.length() >= 3) {
                b = b.replace(last, " ");
            }
        }
        if (probeName != null) {
            b = b.replace(probeName, " ");
        }
        Set<String> tokens = new HashSet<>();
        for (String t : b.toLowerCase(Locale.ROOT).split("[^a-z0-9]+")) {
            // Long tokens with digits are ids and nonces: they differ on every answer.
            if (t.length() >= 2 && !(t.length() >= 12 && t.chars().anyMatch(Character::isDigit))) {
                tokens.add(t);
            }
        }
        return tokens;
    }

    private SoftBaseline probeNotFound(IdentityCrawl ic, CanonicalUrl url, String key) {
        Random r = new Random(seed ^ SimHash.hash64(key));
        StringBuilder name = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            name.append((char) ('a' + r.nextInt(26)));
        }
        name.append("-wz");
        CanonicalUrl probe;
        try {
            probe = canonicalizer.resolve(url, url.getDirectory() + name);
        } catch (Canonicalizer.RejectedUrlException e) {
            softNotFoundNone.add(key);
            return null;
        }
        if (scope.outOfScopeReason(probe) != null) {
            softNotFoundNone.add(key);
            return null;
        }
        Fetch f;
        int status;
        int tries = 0;
        while (true) {
            f = send(ic, getMessage(probe, null));
            if (!f.ok()) {
                // Not cached: a later page may probe again when the budget or host allows.
                if (!f.noBudget) {
                    softNotFoundNone.add(key);
                }
                return null;
            }
            status = f.msg.getResponseHeader().getStatusCode();
            if (status != 429 && status < 500 && !isThrottled(f.msg)) {
                break;
            }
            // B5: a busy or failing answer is no baseline. Sent again after a pause (the host's
            // Retry-After, or a back-off), at most three times; then the directory goes unchecked.
            HostGate g = gate(probe);
            if (status == 429) {
                slowDown(g, f.msg);
            }
            if (++tries >= MAX_PROBE_TRIES) {
                softNotFoundNone.add(key);
                gapOnce(
                        "error",
                        ic.name(),
                        url.getOrigin() + url.getDirectory(),
                        "soft-404 probe answered "
                                + status
                                + " "
                                + MAX_PROBE_TRIES
                                + " times: pages here not checked for soft 404");
                return null;
            }
            long wait =
                    retryAfterMillis(
                            f.msg.getResponseHeader().getHeader("Retry-After"), clock.wallMillis());
            if (wait <= 0 || wait > config.getRetryAfterCapSeconds() * 1000L) {
                wait = 1000L << (tries - 1);
            }
            g.notBefore = Math.max(g.notBefore, clock.millis() + wait);
        }
        if (status == 404 || status == 410) {
            softNotFoundNone.add(key);
            return null;
        }
        HtmlPage html = parseHtml(f.msg);
        if (!ic.identity.isGuest() && looksLikeSignIn(f.msg, html, location(probe, f.msg), probe)) {
            // Perhaps the session ended: no baseline from a signed-out answer. Probe again later,
            // but not forever (some sites send every unknown path to the sign-in page).
            if (probeTries.merge(key, 1, Integer::sum) >= 3) {
                softNotFoundNone.add(key);
            }
            return null;
        }
        CanonicalUrl loc = location(probe, f.msg);
        SoftBaseline b =
                new SoftBaseline(
                        status / 100,
                        pageTokens(body(f.msg), probe.getPath(), name.toString()),
                        loc == null ? null : loc.getDedupKey());
        softBaselines.put(key, b);
        return b;
    }

    // ---------------------------------------------------------------- sessions

    private enum SessionState {
        OK,
        LOST,
        /**
         * The anchor gave nothing to judge by: no answer, or the site refusing or failing (429,
         * 5xx). The session is neither lost nor confirmed.
         */
        UNKNOWN
    }

    private SessionState checkSession(
            IdentityCrawl ic, HttpMessage msg, HtmlPage html, CanonicalUrl location) {
        Identity.Verdict v = ic.identity.verify(msg);
        if (v == Identity.Verdict.SIGNED_IN) {
            return SessionState.OK;
        }
        // The anchor decides (its signed-in marker or ZAP's indicator on it), never a page that
        // merely shows a sign-in form or says "not signed in".
        if (ic.anchor != null) {
            return probeAnchor(ic);
        }
        if (v == Identity.Verdict.SIGNED_OUT) {
            return SessionState.LOST;
        }
        return looksLikeSignIn(msg, html, location, null) ? SessionState.LOST : SessionState.OK;
    }

    /** Refetches the identity's anchor page: signed out if it now looks like the guest's view. */
    private SessionState probeAnchor(IdentityCrawl ic) {
        SessionState state = probeAnchorOnce(ic);
        if (state == SessionState.OK) {
            confirmed(ic);
        }
        return state;
    }

    private SessionState probeAnchorOnce(IdentityCrawl ic) {
        sessionChecks.incrementAndGet();
        if (ic.identity.needsSignIn()) {
            // ZAP already knows the session ended: the probe would only sign in again.
            return SessionState.LOST;
        }
        Fetch f = send(ic, getMessage(ic.anchor, null));
        if (f.preparedSignIn) {
            // ZAP signed in to send the probe: the session had ended before it.
            return SessionState.LOST;
        }
        if (!f.ok()) {
            // No answer says nothing: the session is not confirmed by it.
            return SessionState.UNKNOWN;
        }
        HttpMessage msg = f.msg;
        int status = msg.getResponseHeader().getStatusCode();
        if (isThrottled(msg) || status >= 500) {
            // The site slowing the crawl down or failing shows an error page, not the guest's
            // view: read as a lost session, each one cost a sign-in, and two stopped the identity.
            if (isThrottled(msg)) {
                HostGate gate = gate(ic.anchor);
                if (status == 429) {
                    slowDown(gate, msg);
                }
                long wait =
                        retryAfterMillis(
                                msg.getResponseHeader().getHeader("Retry-After"),
                                clock.wallMillis());
                if (wait <= 0) {
                    gate.throttleBackoff =
                            gate.throttleBackoff == 0
                                    ? 1000
                                    : Math.min(gate.throttleBackoff * 2, 60_000);
                    wait = gate.throttleBackoff;
                }
                wait = Math.min(wait, config.getRetryAfterCapSeconds() * 1000L);
                gate.notBefore = Math.max(gate.notBefore, clock.millis() + wait);
            }
            return SessionState.UNKNOWN;
        }
        HtmlPage html = parseHtml(msg);
        CanonicalUrl location = location(ic.anchor, msg);
        if (status == 401 || status == 403 || (location != null && isSignInUrl(location))) {
            return SessionState.LOST;
        }
        Identity.Verdict v = ic.identity.verify(msg);
        if (v == Identity.Verdict.SIGNED_IN) {
            return SessionState.OK;
        }
        if (v == Identity.Verdict.SIGNED_OUT) {
            return SessionState.LOST;
        }
        if (ic.marker != null) {
            Set<String> now = markerTokens(ic.anchor, html);
            int present = 0;
            for (String t : ic.marker) {
                if (now.contains(t)) {
                    present++;
                }
            }
            return present * 2 >= ic.marker.size() ? SessionState.OK : SessionState.LOST;
        }
        if (looksLikeSignIn(msg, html, location, ic.anchor)) {
            return SessionState.LOST;
        }
        Shape now = shape(ic.anchor, msg, html);
        if (now.isNearDuplicate(ic.anchorShape, config.getSimhashThreshold())) {
            return SessionState.OK;
        }
        Shape guest = guestShapes.get(ic.anchor.getDedupKey());
        if (guest != null && guest.isNearDuplicate(now, config.getSimhashThreshold())) {
            return SessionState.LOST;
        }
        return SessionState.OK;
    }

    private final Map<String, Set<String>> guestTokens = new HashMap<>();

    /** Words and link paths of a page: what a signed-in marker is made of. */
    private Set<String> markerTokens(CanonicalUrl url, HtmlPage html) {
        Set<String> tokens = new HashSet<>();
        if (html == null) {
            return tokens;
        }
        for (String w : html.getText().toLowerCase(Locale.ROOT).split("[^a-z]+")) {
            if (w.length() >= 3) {
                tokens.add("w:" + w);
            }
        }
        for (HtmlPage.Link l : html.getLinks()) {
            try {
                tokens.add("l:" + canonicalizer.resolve(url, l.href()).getPath());
            } catch (Canonicalizer.RejectedUrlException e) {
                // Ignored.
            }
        }
        for (HtmlPage.PageForm pf : html.getForms()) {
            tokens.add("f:" + pf.form().getMethod() + " " + pf.form().getAction());
        }
        return tokens;
    }

    /**
     * Learns the identity's anchor and signed-in marker (Burp's model): the page as the identity
     * (twice, keeping what both show) minus the page as the guest. The marker is what only the
     * signed-in view has: a sign-out link, an account link, the user name.
     */
    private void learnAnchor(IdentityCrawl ic, Lead lead, HtmlPage html, Shape shape)
            throws InterruptedException {
        ic.anchorTries++;
        Set<String> mine = markerTokens(lead.url, html);
        Fetch again = send(ic, getMessage(lead.url, null));
        if (again.ok()) {
            mine.retainAll(markerTokens(lead.url, parseHtml(again.msg)));
        }
        Set<String> guest = guestTokens.get(lead.url.getDedupKey());
        if (guest == null) {
            Fetch g = sendAs(ic, Identity.guest(), getMessage(lead.url, null));
            if (g.ok()) {
                guest = markerTokens(lead.url, parseHtml(g.msg));
            }
        }
        if (guest != null) {
            mine.removeAll(guest);
            if (!mine.isEmpty()) {
                ic.anchor = lead.url;
                ic.anchorShape = shape;
                ic.marker = mine;
                return;
            }
        }
        Shape guestShape = guestShapes.get(lead.url.getDedupKey());
        if (guestShape == null
                || !guestShape.isNearDuplicate(shape, config.getSimhashThreshold())) {
            ic.anchor = lead.url;
            ic.anchorShape = shape;
        }
        if (ic.anchorTries >= 3 && ic.marker == null) {
            gapOnce(
                    "error",
                    ic.name(),
                    start.getOrigin(),
                    "no signed-in marker: ZAP indicators and page shapes decide the session");
        }
    }

    /** Sends as another identity (the guest view for a marker), counted and persisted. */
    private Fetch sendAs(IdentityCrawl ic, Identity as, HttpMessage msg) {
        if (msg == null) {
            Fetch f = new Fetch();
            f.error = new IOException("request could not be built");
            return f;
        }
        Fetch held = awaitGate(msg);
        if (held != null) {
            return held;
        }
        Fetch early = reserve(ic, msg, as.getName());
        if (early != null) {
            return early;
        }
        Fetch f = new Fetch();
        f.epoch = ic.epoch;
        try {
            transport.send(msg, as);
            f.msg = msg;
            f.historyId = sink.persist(msg);
        } catch (IOException | RuntimeException e) {
            f.error = e instanceof IOException ? (IOException) e : new IOException(e);
        }
        return f;
    }

    /**
     * First pass over a non-guest batch: does any answer show the session was lost? Every answer
     * that may show it (mutating, signed-out verdict, 401/403, redirect, sign-in form) is checked
     * in batch order, the anchor probed at most once. If the session was lost, the identity signs
     * in again and every member sent under the old session goes back to the frontier unrecorded (an
     * earlier plain 200 may be the signed-out view too); else the answers are marked checked and
     * applied in batch order as usual.
     *
     * @return {@code true} if the batch was consumed here (session lost).
     */
    private boolean sessionLostInBatch(IdentityCrawl ic, List<Lead> batch, List<Fetch> results)
            throws InterruptedException {
        int lostAt = -1;
        SessionState anchor = null;
        for (int i = 0; i < batch.size() && lostAt < 0; i++) {
            Fetch f = results.get(i);
            if (!f.ok() || f.epoch != ic.epoch || isThrottled(f.msg)) {
                continue;
            }
            // One answer that breaks the parser or the indicators is left to the per-lead step,
            // where it costs only its lead; the batch's other answers are still checked here.
            try {
                Lead lead = batch.get(i);
                HttpMessage msg = f.msg;
                int status = msg.getResponseHeader().getStatusCode();
                HtmlPage html = parseHtml(msg);
                CanonicalUrl location = location(lead.url, msg);
                Identity.Verdict v = ic.identity.verify(msg);
                boolean trigger =
                        lead.isMutating()
                                || v == Identity.Verdict.SIGNED_OUT
                                || status == 401
                                || status == 403
                                || (status >= 300 && status < 400)
                                || hasSignInForm(html, lead.url);
                if (!trigger || v == Identity.Verdict.SIGNED_IN) {
                    continue;
                }
                SessionState state;
                if (ic.anchor != null) {
                    if (anchor == null) {
                        anchor = probeAnchor(ic);
                    }
                    state = anchor;
                } else if (v == Identity.Verdict.SIGNED_OUT) {
                    state = SessionState.LOST;
                } else {
                    state =
                            looksLikeSignIn(msg, html, location, null)
                                    ? SessionState.LOST
                                    : SessionState.OK;
                }
                if (state == SessionState.LOST) {
                    lostAt = i;
                }
            } catch (RuntimeException | StackOverflowError e) {
                LOGGER.debug("Session check skipped an answer that could not be read: {}", e);
            }
        }
        if (lostAt < 0) {
            for (Fetch f : results) {
                f.sessionChecked = true;
            }
            return false;
        }
        Lead culprit = batch.get(lostAt);
        ic.fetched++;
        gate(culprit.url).consecutiveTimeouts = 0;
        HttpMessage cm = results.get(lostAt).msg;
        HtmlPage ch = parseHtml(cm);
        onSessionLost(
                ic,
                culprit,
                isSignInUrl(culprit.url)
                        || looksLikeSignIn(cm, ch, location(culprit.url, cm), culprit.url),
                culprit.isMutating() && !answerRefused(ic, culprit, cm),
                showsSignedOutView(ic, culprit, cm));
        for (int i = 0; i < batch.size(); i++) {
            if (i == lostAt) {
                continue;
            }
            Lead lead = batch.get(i);
            Fetch f = results.get(i);
            if (f.ok() && !isThrottled(f.msg)) {
                ic.fetched++;
                gate(lead.url).consecutiveTimeouts = 0;
                if (ic.aborted) {
                    unexplored(ic, lead, "identity stopped", null);
                    continue;
                }
                Lead again = lead.copyForRetry();
                again.urgent = true;
                ic.frontier.putBack(again);
            } else {
                guarded(ic, lead, () -> handleGet(ic, lead, f));
            }
        }
        return true;
    }

    private void onSessionLost(IdentityCrawl ic, Lead lead) {
        onSessionLost(ic, lead, false);
    }

    private void onSessionLost(IdentityCrawl ic, Lead lead, boolean signInPage) {
        onSessionLost(ic, lead, signInPage, false, false);
    }

    /**
     * Whether an answer is itself the signed-out view of a read (2xx, judged signed out): the
     * session may have gone before the request was sent, so the loss it shows need not be its own.
     */
    private boolean showsSignedOutView(IdentityCrawl ic, Lead lead, HttpMessage msg) {
        int status = msg.getResponseHeader().getStatusCode();
        return !lead.isMutating()
                && status >= 200
                && status < 300
                && ic.identity.verify(msg) == Identity.Verdict.SIGNED_OUT;
    }

    /**
     * The session was lost (confirmed by the anchor). Signs in again: a sign-in that fails twice in
     * a row stops the identity; one failure re-queues the action. The action is retried; lost by
     * its doing twice, it is END_SESSION, unless its page is a sign-in page (a sign-in form never
     * ends a session by being shown): then it is recorded unverified as a sign-in page.
     *
     * <p>A loss is the action's doing unless its own answer was the signed-out view of a read sent
     * mid-crawl ({@code signedOutView}): the session may have expired just before it was sent, and
     * a page met that way is sent again without a strike. Sent again right after signing in, any
     * loss is its doing. It is sent at most {@link #MAX_SESSION_RETRIES} times again.
     *
     * <p>A change the site may have made ({@code changeMayBeMade}: sent, and its answer did not
     * show it refused) is not sent again: it may have ended the session itself, or been made before
     * the session ended. It is recorded as one that may end the session, sent once.
     */
    private void onSessionLost(
            IdentityCrawl ic,
            Lead lead,
            boolean signInPage,
            boolean changeMayBeMade,
            boolean signedOutView) {
        List<Sent> lost = takeWindow(ic);
        // A change that may be made is never queued again, whether or not the sign-in succeeds:
        // a sign-in that fails once puts only other leads back.
        boolean signedIn = signInAgain(ic, changeMayBeMade ? null : lead);
        redo(ic, lost, signedIn);
        if (!signedIn && !changeMayBeMade) {
            return;
        }
        if (changeMayBeMade) {
            ic.endSession.add(lead.dedupKey());
            skip(
                    ic,
                    lead.url,
                    lead.method,
                    RiskClass.END_SESSION,
                    "the session ended with it or after it: not sent again (it may have made its"
                            + " change)",
                    lead.parentId);
            return;
        }
        int strikes = lead.sessionStrikes + (signedOutView && lead.sessionRetries == 0 ? 0 : 1);
        if (strikes < 2 && lead.sessionRetries < MAX_SESSION_RETRIES) {
            Lead retry = lead.copyForRetry();
            retry.sessionRetries = lead.sessionRetries + 1;
            retry.sessionStrikes = strikes;
            retry.urgent = true;
            ic.frontier.putBack(retry);
            return;
        }
        if (signInPage) {
            unexplored(ic, lead, "sign-in page", null);
            return;
        }
        ic.endSession.add(lead.dedupKey());
        skip(
                ic,
                lead.url,
                lead.method,
                RiskClass.END_SESSION,
                "ended the session twice",
                lead.parentId);
    }

    /**
     * Signs in again after a confirmed loss. A failure puts the lead back once; two in a row stop
     * the identity.
     *
     * @param lead the lead that showed the loss, or {@code null}.
     * @return {@code true} if the identity is signed in again.
     */
    private boolean signInAgain(IdentityCrawl ic, Lead lead) {
        stats.accept(STAT_SIGNIN_LOST);
        sessionLostCount.incrementAndGet();
        if (reauthLimitReached(ic, lead == null ? start.getOrigin() : lead.url.getRequestUrl())) {
            if (lead != null) {
                unexplored(ic, lead, "session lost too often", null);
            }
            return false;
        }
        reauthentications.incrementAndGet();
        ic.reauths++;
        // Each sign-in sends at least one request the site sees: it counts against the budget.
        requests.incrementAndGet();
        boolean ok = ic.identity.reauthenticate();
        ic.epoch++;
        if (ok && ic.anchor != null) {
            // A probe the site refuses or fails says nothing against the sign-in.
            ok = probeAnchor(ic) != SessionState.LOST;
        }
        if (!ok) {
            ic.authFailures++;
            if (ic.authFailures >= 2) {
                gap(
                        "error",
                        ic.name(),
                        lead == null ? start.getOrigin() : lead.url.getRequestUrl(),
                        "re-authentication failed: identity stopped");
                ic.aborted = true;
                if (lead != null) {
                    unexplored(ic, lead, "re-authentication failed", null);
                }
                return false;
            }
            if (lead != null) {
                Lead again = lead.copyForRetry();
                again.urgent = true;
                ic.frontier.putBack(again);
            }
            return false;
        }
        ic.authFailures = 0;
        confirmed(ic);
        stats.accept(STAT_SIGNIN_RECOVERED);
        return true;
    }

    /**
     * Whether the identity signed in again as often as it may (S5); if so it is stopped, with a
     * gap. A session that ends every few requests is a site that ends it on purpose or a test
     * account in trouble: signing in again each time would only add to it.
     */
    private boolean reauthLimitReached(IdentityCrawl ic, String target) {
        int limit = Math.min(MAX_REAUTHS, FREE_REAUTHS + ic.fetched / REQUESTS_PER_REAUTH);
        if (ic.reauths < limit) {
            return false;
        }
        if (!ic.aborted) {
            gap(
                    "error",
                    ic.name(),
                    target,
                    "the session was lost "
                            + ic.reauths
                            + " times after "
                            + ic.fetched
                            + " requests: identity stopped (signing in again each time could lock"
                            + " the account)");
            ic.aborted = true;
        }
        return true;
    }

    /**
     * B7: whether a signed-in HTML answer lacks the marker every signed-in page of the layout has
     * shown so far. A page that shows it narrows the layout's marker and confirms the session.
     */
    private boolean markerMissing(IdentityCrawl ic, Lead lead, HtmlPage html) {
        if (ic.marker == null || ic.marker.isEmpty()) {
            return false;
        }
        Set<String> expected = ic.layoutMarker != null ? ic.layoutMarker : ic.marker;
        Set<String> tokens = markerTokens(lead.url, html);
        Set<String> common = new HashSet<>(expected);
        common.retainAll(tokens);
        if (!common.isEmpty()) {
            ic.layoutMarker = common;
            confirmed(ic);
            return false;
        }
        return !ic.layoutFree.contains(templateKey(ic, lead));
    }

    private boolean hasSignInForm(HtmlPage html, CanonicalUrl pageUrl) {
        if (html == null) {
            return false;
        }
        for (HtmlPage.PageForm pf : html.getForms()) {
            CanonicalUrl action = pageUrl;
            if (!pf.form().getAction().isEmpty()) {
                try {
                    action = canonicalizer.resolve(pageUrl, pf.form().getAction());
                } catch (Canonicalizer.RejectedUrlException e) {
                    continue;
                }
            }
            if (classifier.classifyForm(pf.form(), action, null).riskClass() == RiskClass.SIGN_IN) {
                return true;
            }
        }
        return false;
    }

    private boolean isSignInUrl(CanonicalUrl url) {
        return RiskClassifier.isSignInPath(url.getPath());
    }

    /**
     * A page of a signed-in identity that holds a sign-in form while the session still holds (a
     * page that tests a sign-in form, a prompt to confirm the password): its sign-in forms are
     * recorded as observed requests, never sent, so they are in the attack surface. Nothing else on
     * the page is followed from here.
     */
    private void observeSignInForms(IdentityCrawl ic, Lead lead, HtmlPage html, long nodeId) {
        CanonicalUrl base = lead.url;
        if (html.getBaseHref() != null) {
            try {
                base = canonicalizer.resolve(lead.url, html.getBaseHref());
            } catch (Canonicalizer.RejectedUrlException e) {
                // Keep the page URL.
            }
        }
        LeadSink sink = new LeadSink(ic, nodeId, lead.depth, lead.url, null);
        for (HtmlPage.PageForm pf : html.getForms()) {
            CanonicalUrl action = base;
            if (!pf.form().getAction().isEmpty()) {
                try {
                    action = canonicalizer.resolve(base, pf.form().getAction());
                } catch (Canonicalizer.RejectedUrlException e) {
                    continue;
                }
            }
            if (classifier.classifyForm(pf.form(), action, null).riskClass() == RiskClass.SIGN_IN) {
                sink.form(base, pf.form(), Lead.SOURCE_FORM);
            }
        }
    }

    private boolean looksLikeSignIn(
            HttpMessage msg, HtmlPage html, CanonicalUrl location, CanonicalUrl pageUrl) {
        int status = msg.getResponseHeader().getStatusCode();
        if (status == 401) {
            return true;
        }
        if (location != null && isSignInUrl(location)) {
            return true;
        }
        CanonicalUrl page = pageUrl;
        if (page == null) {
            try {
                page = canonicalizer.canonicalize(msg.getRequestHeader().getURI().toString());
            } catch (Canonicalizer.RejectedUrlException e) {
                return false;
            }
        }
        return hasSignInForm(html, page);
    }

    // ---------------------------------------------------------------- forms

    private void submitForm(IdentityCrawl ic, Lead lead) throws InterruptedException {
        ic.fetched++;
        Fetch page = null;
        HtmlPage html;
        if (lead.heldPage != null) {
            // Found in the answer to a POST (preview, then confirm): that answer is the fresh
            // page; the POST target is never fetched again as GET.
            html = lead.heldPage;
        } else {
            // Rule 8: rebuild from a fresh copy of the page that holds the form.
            page = send(ic, getMessage(lead.holdingPage, null));
            if (page.noBudget) {
                unexplored(ic, lead, "budget", null);
                return;
            }
            if (!page.ok()) {
                gap("error", ic.name(), lead.holdingPage.getRequestUrl(), "form page fetch failed");
                unexplored(ic, lead, "error", null);
                return;
            }
            if (isThrottled(page.msg)) {
                onThrottle(ic, lead, gate(lead.holdingPage), page.msg);
                return;
            }
            html = parseHtml(page.msg);
        }
        FormModel form = null;
        FormModel.Submit submit = null;
        boolean submitFound = false;
        if (html != null) {
            for (HtmlPage.PageForm pf : html.getForms()) {
                if (pf.form().signature().equals(lead.formSignature)) {
                    form = pf.form();
                    List<FormModel.Submit> submits = form.getSubmits();
                    if (lead.submitName.isEmpty()) {
                        submitFound = submits.size() <= 1;
                        submit = submits.isEmpty() ? null : submits.get(0);
                    } else {
                        // The very control the lead was classified with: index, name, value
                        // and label must all match.
                        for (int i = 0; i < submits.size(); i++) {
                            if (submitKey(submits.get(i), i).equals(lead.submitName)) {
                                submit = submits.get(i);
                                submitFound = true;
                                break;
                            }
                        }
                    }
                    break;
                }
            }
        }
        if (form == null) {
            if (page != null && !ic.identity.isGuest()) {
                CanonicalUrl at = location(lead.holdingPage, page.msg);
                boolean suspect =
                        looksLikeSignIn(page.msg, html, at, lead.holdingPage)
                                || ic.identity.verify(page.msg) == Identity.Verdict.SIGNED_OUT
                                || (html != null
                                        && markerMissing(
                                                ic,
                                                Lead.get(
                                                        lead.holdingPage,
                                                        Lead.SOURCE_LINK,
                                                        lead.parentId,
                                                        lead.depth,
                                                        "",
                                                        ""),
                                                html));
                if (suspect && checkSession(ic, page.msg, html, at) == SessionState.LOST) {
                    onSessionLost(ic, lead);
                    return;
                }
            }
            gap("error", ic.name(), lead.holdingPage.getRequestUrl(), "form not on the fresh page");
            unexplored(ic, lead, "form gone", null);
            return;
        }
        if (!submitFound) {
            gap("error", ic.name(), lead.url.getRequestUrl(), "submit control changed: not sent");
            unexplored(ic, lead, "form changed", null);
            return;
        }
        if (!form.methodFor(submit).equals(lead.method)) {
            gap("error", ic.name(), lead.url.getRequestUrl(), "form method changed: not sent");
            unexplored(ic, lead, "form changed", null);
            return;
        }
        // Classify again against the fresh form: what is sent must be what was allowed.
        RiskClassifier.Verdict fresh = classifier.classifyForm(form, lead.url, submit);
        if (!fresh.allowed()) {
            skip(
                    ic,
                    lead.url,
                    lead.method,
                    fresh.riskClass(),
                    fresh.reason(),
                    lead.parentId,
                    formObservation(
                            lead.url,
                            lead.method,
                            form,
                            submit,
                            lead.submitName,
                            lead.heldPage == null ? lead.holdingPage : null));
            unexplored(ic, lead, "risk", null);
            return;
        }
        List<CanonicalUrl.Param> params =
                filler.fill(form, submit, seed, lead.attempt, lead.implicated);
        HttpMessage msg;
        CanonicalUrl target = lead.url;
        if ("GET".equals(lead.method)) {
            // A GET form: its fields go in the query, and the URL they build is judged as the
            // one of a read form is (?do=logout, ?op=delete).
            String query = queryString(params);
            try {
                target =
                        canonicalizer.canonicalize(
                                lead.url.getOrigin()
                                        + lead.url.getPath()
                                        + (query.isEmpty() ? "" : "?" + query));
            } catch (Canonicalizer.RejectedUrlException e) {
                gap(
                        "error",
                        ic.name(),
                        lead.url.getRequestUrl(),
                        "form request could not be built");
                unexplored(ic, lead, "error", null);
                return;
            }
            RiskClassifier.Verdict built =
                    classifier.classifyFormUrl(target, lead.text, crawlInputs(form));
            if (!built.allowed()) {
                skip(ic, target, "GET", built.riskClass(), built.reason(), lead.parentId);
                unexplored(ic, lead, "risk", null);
                return;
            }
            msg = getMessage(target, lead.holdingPage);
        } else {
            msg = formMessage(lead, form, submit, params);
        }
        if (msg == null) {
            gap("error", ic.name(), lead.url.getRequestUrl(), "form request could not be built");
            unexplored(ic, lead, "error", null);
            return;
        }
        if (scope.outOfScopeReason(target) != null) {
            outOfScope(ic, target, scope.outOfScopeReason(target), lead.parentId);
            return;
        }
        Fetch f = send(ic, msg);
        if (f.noBudget) {
            unexplored(ic, lead, "budget", null);
            return;
        }
        HostGate gate = gate(lead.url);
        if (f.timeout) {
            onTimeout(ic, lead, gate);
            return;
        }
        if (f.error != null) {
            gap("error", ic.name(), lead.url.getRequestUrl(), "request failed: " + f.error);
            unexplored(ic, lead, "error", null);
            return;
        }
        gate.consecutiveTimeouts = 0;
        if (isThrottled(f.msg)) {
            onThrottle(ic, lead, gate, f.msg);
            return;
        }
        formsSubmitted.incrementAndGet();
        if (isRejected(f.msg, lead, form, page == null ? null : body(page.msg))) {
            HtmlPage rejected = parseHtml(f.msg);
            if (lead.attempt == 0 && lead.heldPage != null && rejected == null) {
                // Its page was the answer to a POST, and this answer is no page: there is no copy
                // of the form to send again, and the POST's target is never fetched as a GET.
                node(ic, lead, f, null, null, false, "form rejected");
                gap(
                        "error",
                        ic.name(),
                        lead.url.getRequestUrl(),
                        "form rejected: not sent again (no page holds it)");
                return;
            }
            if (lead.attempt == 0) {
                node(ic, lead, f, null, null, false, "form rejected: retrying with other values");
                Lead retry = lead.copyForRetry();
                retry.attempt = 1;
                retry.urgent = true;
                if (lead.heldPage != null) {
                    // No GET for a POST target: the rejection page carries the form again.
                    retry.heldPage = rejected;
                }
                // Change only what the answer marked invalid (EvoCrawl: acceptance matters).
                if (rejected != null) {
                    for (HtmlPage.PageForm pf : rejected.getForms()) {
                        if (pf.form().signature().equals(lead.formSignature)) {
                            retry.implicated = FormFiller.implicated(pf.form());
                        }
                    }
                }
                ic.frontier.putBack(retry);
            } else {
                node(ic, lead, f, null, null, false, "form rejected twice");
                gap("error", ic.name(), lead.url.getRequestUrl(), "form rejected twice");
            }
            return;
        }
        if (f.msg.getResponseHeader().getStatusCode() < 400) {
            formsAccepted.incrementAndGet();
        }
        int confirmed = ic.confirmations;
        handleResponse(ic, lead, f);
        sent(ic, lead, f, confirmed);
    }

    /**
     * The names of the fields whose values the crawl chooses itself (all but the hidden ones): a
     * read-only crawl does not judge the URL a GET form builds by them.
     */
    private static Set<String> crawlInputs(FormModel form) {
        Set<String> crawlInputs = new HashSet<>();
        for (FormModel.Field f : form.getFields()) {
            if (!"hidden".equalsIgnoreCase(f.type()) && f.name() != null && !f.name().isEmpty()) {
                crawlInputs.add(f.name());
            }
        }
        return crawlInputs;
    }

    /** Identifies a submit control: index, name, value and label. Empty for none. */
    static String submitKey(FormModel.Submit submit, int index) {
        if (submit == null) {
            return "";
        }
        return index
                + "\u0001"
                + submit.name()
                + "\u0001"
                + submit.value()
                + "\u0001"
                + submit.label();
    }

    /**
     * What a page shows next to a form it sends back unaccepted. A page may carry any of them
     * always (a warning banner, Bootstrap's {@code invalid-feedback} blocks waiting for the
     * browser's own validation): only one the page did not have before the form was sent counts.
     */
    private static final List<String> REJECTION_MARKS =
            List.of(
                    "aria-invalid=\"true\"",
                    "class=\"error",
                    " error\"",
                    "invalid-feedback",
                    "alert-danger",
                    "class=\"errorlist",
                    "field_with_errors",
                    "has-error");

    /**
     * Whether the answer shows the form was not accepted, so that sending it once more with other
     * values does not make its change twice: the status says so (400, 422), or the answer holds the
     * form again and marks it as it was not marked before it was sent, on a field or on the page. A
     * form sent back as it was served (after a change that was made) is not a rejection.
     *
     * @param sent the form as served, before it was sent.
     * @param before the body of the page it was served on, or {@code null} if that is not kept.
     */
    private boolean isRejected(HttpMessage msg, Lead lead, FormModel sent, String before) {
        int status = msg.getResponseHeader().getStatusCode();
        if (status == 400 || status == 422) {
            return true;
        }
        if (status >= 300) {
            return false;
        }
        HtmlPage html = parseHtml(msg);
        if (html == null) {
            return false;
        }
        FormModel returned = null;
        for (HtmlPage.PageForm pf : html.getForms()) {
            if (pf.form().signature().equals(lead.formSignature)) {
                returned = pf.form();
            }
        }
        if (returned == null) {
            return false;
        }
        Set<String> marked = FormFiller.implicated(returned);
        marked.removeAll(FormFiller.implicated(sent));
        if (!marked.isEmpty()) {
            return true;
        }
        if (before == null) {
            return false;
        }
        String now = body(msg).toLowerCase(Locale.ROOT);
        String then = before.toLowerCase(Locale.ROOT);
        for (String mark : REJECTION_MARKS) {
            if (occurrences(now, mark) > occurrences(then, mark)) {
                return true;
            }
        }
        return false;
    }

    private static int occurrences(String text, String part) {
        int n = 0;
        for (int at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + part.length())) {
            n++;
        }
        return n;
    }

    private HttpMessage formMessage(
            Lead lead, FormModel form, FormModel.Submit submit, List<CanonicalUrl.Param> params) {
        return formMessage(lead.url, lead.holdingPage, form, submit, params);
    }

    private HttpMessage formMessage(
            CanonicalUrl url,
            CanonicalUrl holdingPage,
            FormModel form,
            FormModel.Submit submit,
            List<CanonicalUrl.Param> params) {
        try {
            HttpRequestHeader header =
                    new HttpRequestHeader(
                            HttpRequestHeader.POST,
                            new URI(url.getRequestUrl(), true),
                            HttpHeader.HTTP11);
            header.setHeader(HttpHeader.REFERER, holdingPage.getRequestUrl());
            HttpMessage msg = new HttpMessage(header);
            FormBody body = formBody(form, submit, params);
            header.setHeader(HttpHeader.CONTENT_TYPE, body.contentType());
            msg.getRequestBody().setBody(body.bytes());
            header.setContentLength(body.bytes().length);
            return msg;
        } catch (URIException | HttpMalformedHeaderException | RuntimeException e) {
            LOGGER.debug("Cannot build the form request for {}: {}", url, e.getMessage());
            return null;
        }
    }

    /** A form's body and its media type: multipart where the form says so, else urlencoded. */
    private record FormBody(String contentType, byte[] bytes) {}

    private FormBody formBody(
            FormModel form, FormModel.Submit submit, List<CanonicalUrl.Param> params) {
        StringBuilder sb = new StringBuilder();
        if (form.isMultipartFor(submit)) {
            String boundary = "----WireZapAdaptiveSpider" + Long.toHexString(seed & 0xffffffL);
            // A boundary no value holds: a value the page set could otherwise end its part and
            // start one of its own.
            for (int n = 0; n < 100 && holds(params, boundary); n++) {
                boundary += "x";
            }
            for (CanonicalUrl.Param p : params) {
                sb.append("--").append(boundary).append("\r\n");
                boolean file = isFileField(form, p.name());
                // As a browser writes a name: a quote or a line break in it is escaped, so the
                // name cannot end the header line and add headers of its own.
                sb.append("Content-Disposition: form-data; name=\"")
                        .append(
                                p.name()
                                        .replace("\"", "%22")
                                        .replace("\r", "%0D")
                                        .replace("\n", "%0A"))
                        .append('"');
                if (file) {
                    sb.append("; filename=\"\"\r\nContent-Type: application/octet-stream");
                }
                sb.append("\r\n\r\n").append(p.value()).append("\r\n");
            }
            sb.append("--").append(boundary).append("--\r\n");
            return new FormBody(
                    "multipart/form-data; boundary=" + boundary,
                    sb.toString().getBytes(StandardCharsets.UTF_8));
        }
        for (CanonicalUrl.Param p : params) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(encode(p.name())).append('=').append(encode(p.value()));
        }
        return new FormBody(
                HttpHeader.FORM_URLENCODED_CONTENT_TYPE,
                sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static boolean holds(List<CanonicalUrl.Param> params, String boundary) {
        for (CanonicalUrl.Param p : params) {
            if (p.value().contains(boundary)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isFileField(FormModel form, String name) {
        for (FormModel.Field f : form.getFields()) {
            if (f.name().equals(name) && "file".equals(f.type())) {
                return true;
            }
        }
        return false;
    }

    private static String encode(String s) {
        return java.net.URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    // ---------------------------------------------------------------- discovery

    /** A fetched page as the discovery sources see it. */
    private DiscoverySource.Page page(IdentityCrawl ic, Lead lead, HttpMessage msg, HtmlPage html) {
        String type =
                ShapeFingerprinter.mediaType(
                        msg.getResponseHeader().getHeader(HttpHeader.CONTENT_TYPE));
        String body = body(msg);
        // Before its links are read: a listing of ?sid=1, ?sid=2 shows sid names pages (U2).
        canonicalizer.notePage(body);
        CanonicalUrl pageUrl = lead.url;
        return new DiscoverySource.Page() {
            @Override
            public CanonicalUrl getUrl() {
                return pageUrl;
            }

            @Override
            public int getStatus() {
                return msg.getResponseHeader().getStatusCode();
            }

            @Override
            public String getMediaType() {
                return type;
            }

            @Override
            public String getBody() {
                return body;
            }

            @Override
            public HtmlPage getHtml() {
                return html;
            }

            @Override
            public String getIdentityName() {
                return ic.name();
            }

            @Override
            public String getMethod() {
                return lead.method;
            }

            @Override
            public String getTemplateKey() {
                return templateKey(ic, lead);
            }

            @Override
            public List<String[]> getResponseHeaders() {
                List<String[]> headers = new ArrayList<>();
                for (HttpHeaderField h : msg.getResponseHeader().getHeaders()) {
                    headers.add(new String[] {h.getName(), h.getValue()});
                }
                return headers;
            }

            @Override
            public byte[] getResponseBytes() {
                return msg.getResponseBody().getContent();
            }
        };
    }

    private void discover(
            IdentityCrawl ic, Lead lead, long nodeId, HttpMessage msg, HtmlPage html) {
        DiscoverySource.Page page = page(ic, lead, msg, html);
        CanonicalUrl pageUrl = lead.url;
        LeadSink leadSink =
                new LeadSink(
                        ic,
                        nodeId,
                        lead.depth,
                        pageUrl,
                        // The answer to a form or to another change is not fetched again: the
                        // forms it holds are sent from this copy.
                        lead.isForm() || !"GET".equals(lead.method) ? html : null);
        try {
            for (DiscoverySource source : sources) {
                if (source == browserSource) {
                    // A confirmation fetch only compares links.
                    if (!lead.confirm && source.accepts(page)) {
                        if (!ic.browserCatchingUp
                                && ic.browserMillis
                                        > BROWSER_SHARE * (clock.millis() - ic.startedMillis)) {
                            // Only a page the browser would still run waits for it.
                            String template = page.getTemplateKey();
                            int waiting = ic.browserDeferredTemplates.getOrDefault(template, 0);
                            boolean wanted =
                                    browserSource.wouldRun(
                                            page, waiting, ic.browserDeferred.size());
                            DeferredPage deferred =
                                    wanted && ic.browserDeferred.size() < MAX_BROWSER_DEFERRED
                                            ? new DeferredPage(lead, nodeId, msg.cloneAll())
                                            : null;
                            if (deferred != null
                                    && ic.browserDeferredBytes + deferred.bytes()
                                            <= MAX_BROWSER_DEFERRED_BYTES) {
                                ic.browserDeferred.addLast(deferred);
                                ic.browserDeferredBytes += deferred.bytes();
                                browserDeferredPages++;
                                ic.browserDeferredTemplates.merge(template, 1, Integer::sum);
                            } else if (wanted) {
                                ic.browserDeferredDropped++;
                                browserDeferredPages++;
                            }
                        } else {
                            runBrowser(ic, page, leadSink);
                        }
                    }
                    continue;
                }
                if (source.accepts(page)) {
                    source.discover(page, leadSink);
                }
            }
        } catch (DiscoveryHalted e) {
            gapOnce(
                    "budget",
                    ic.name(),
                    pageUrl.getRequestUrl(),
                    "discovery of the page stopped: " + e.getMessage());
        }
        if (leadSink.overflow > 0) {
            gap(
                    "cap",
                    ic.name(),
                    pageUrl.getRequestUrl(),
                    leadSink.overflow
                            + " more links on the page not queued (cap "
                            + MAX_PAGE_LEADS
                            + " per page)");
        }
    }

    /** Ends a page's discovery: the crawl is out of time or stopped. */
    private static final class DiscoveryHalted extends DiscoverySource.Halted {
        private static final long serialVersionUID = 1L;

        DiscoveryHalted(String reason) {
            super(reason);
        }
    }

    /** Turns what sources report into leads: canonicalise, scope, classify, dedup. */
    private final class LeadSink implements DiscoverySource.Sink {
        private final IdentityCrawl ic;
        private final long parentId;
        private final int parentDepth;
        private final CanonicalUrl foundOn;
        private final HtmlPage postAnswer;

        /** This fetch of the page (link slots compare values across fetches). */
        private final long fetchId;

        /** The page's links so far, per target path (a link's position among them). */
        private final Map<String, Integer> positions = new HashMap<>();

        private int queued;
        private int calls;
        int overflow;

        /** Requests fetched for the browser source on this page. */
        private int browserRequests;

        /**
         * The page's document as the browser rendered it: not another fetch of the page, so its
         * link slots are not compared with the fetched page's (volatile parameters).
         */
        private final boolean rendered;

        /**
         * The session's URLs, not one page's links: the per-page caps do not apply, a URL the crawl
         * refused where it found it stays refused, and the rest are judged without the page around
         * them ({@link RiskClassifier#classifySessionUrl}).
         */
        private final boolean session;

        LeadSink(
                IdentityCrawl ic,
                long parentId,
                int parentDepth,
                CanonicalUrl foundOn,
                HtmlPage postAnswer) {
            this(ic, parentId, parentDepth, foundOn, postAnswer, false);
        }

        LeadSink(
                IdentityCrawl ic,
                long parentId,
                int parentDepth,
                CanonicalUrl foundOn,
                HtmlPage postAnswer,
                boolean rendered) {
            this(ic, parentId, parentDepth, foundOn, postAnswer, rendered, false);
        }

        LeadSink(
                IdentityCrawl ic,
                long parentId,
                int parentDepth,
                CanonicalUrl foundOn,
                HtmlPage postAnswer,
                boolean rendered,
                boolean session) {
            this.ic = ic;
            this.parentId = parentId;
            this.parentDepth = parentDepth;
            this.foundOn = foundOn;
            this.postAnswer = postAnswer;
            this.rendered = rendered;
            this.session = session;
            this.fetchId = ++fetchIds;
        }

        @Override
        public DiscoverySource.Sink forRenderedPage(HtmlPage page) {
            // Forms in it are submitted from this copy: the page as fetched may not have them.
            return new LeadSink(ic, parentId, parentDepth, foundOn, page, true);
        }

        @Override
        public boolean halted() {
            return stopRequested
                    || clock.millis() - startMillis
                            >= Math.min(ic.deadline, config.getMaxDurationMillis())
                    || requests.get() >= Math.min(ic.requestLimit, config.getMaxRequests());
        }

        @Override
        public DiscoverySource.Answer request(CanonicalUrl base, DiscoverySource.Request r) {
            tick();
            String method = r.method();
            if ("HEAD".equals(method) || "OPTIONS".equals(method)) {
                return null;
            }
            CanonicalUrl u = resolve(base, r.url());
            if (u == null) {
                return null;
            }
            u = u.withoutRoute();
            String why = scopeReason(u, Lead.SOURCE_BROWSER);
            if (why != null) {
                browserOutOfScope++;
                if (firstNote(ic, "SCOPE " + u.getDedupKey())) {
                    outOfScope(ic, u, why, parentId);
                } else {
                    Crawler.this.gap("scope", ic.name(), u.getOrigin(), why);
                }
                return null;
            }
            byte[] raw = r.body();
            String body =
                    raw.length == 0
                            ? ""
                            : new String(
                                    raw,
                                    0,
                                    Math.min(raw.length, MAX_OBSERVED_BODY),
                                    StandardCharsets.UTF_8);
            // Sent again only as the page sent it: not a body cut here, or one that is not text.
            boolean whole =
                    raw.length <= MAX_OBSERVED_BODY
                            && Arrays.equals(body.getBytes(StandardCharsets.UTF_8), raw);
            // The body names the action too ({"op":"delete"}); a confirm() asked before it.
            String labels =
                    (r.confirmed() ? "confirm( " : "")
                            + (body.length() > 2048 ? body.substring(0, 2048) : body);
            RiskClassifier.Verdict v = classifier.classifyLink(method, u, r.text(), labels);
            RiskClassifier.Verdict asForm = r.form() == null ? null : formVerdict(base, r.form());
            if (asForm != null
                    && !asForm.allowed()
                    && (v.allowed() || v.riskClass() == RiskClass.READ)) {
                // What a control of a form leads to is that form's: a script's GET or the page it
                // goes to after "Change" on a change-password form changes the password too.
                v =
                        new RiskClassifier.Verdict(
                                asForm.riskClass(),
                                "after a control of a form the crawl does not submit: "
                                        + asForm.reason(),
                                false);
            }
            if (!"GET".equals(method)) {
                // The browser source never sends what a script would change: it is recorded with
                // its body, for someone to authorise (sendObserved).
                RiskClass rc = v.riskClass() == RiskClass.READ ? RiskClass.CHANGE : v.riskClass();
                skip(
                        ic,
                        u,
                        method,
                        rc,
                        "sent by the page's script ("
                                + r.kind()
                                + "), not by the crawl: "
                                + v.reason(),
                        parentId,
                        new Observation(u, r.contentType(), body, null, whole));
                return null;
            }
            if (!v.allowed()) {
                skip(ic, u, "GET", v.riskClass(), v.reason(), parentId);
                return null;
            }
            String key = "GET " + u.getDedupKey();
            if (ic.endSession.contains(key)) {
                // What ended this identity's session is not asked for again by a page's script.
                return null;
            }
            RiskClassifier.Verdict refusedBefore = refusedGets.get(u.getDedupKey());
            if (refusedBefore != null) {
                // Refused where the crawl found it (labelled Delete, behind a confirm()): a
                // script that fetches the same address, a prefetch of the link, is refused too.
                skip(
                        ic,
                        u,
                        "GET",
                        refusedBefore.riskClass(),
                        "refused before: " + refusedBefore.reason(),
                        parentId);
                return null;
            }
            DiscoverySource.Answer cached = ic.browserAnswers.get(key);
            if (cached != null) {
                browserCacheHits++;
                return cached;
            }
            if (browserRequests >= MAX_BROWSER_FETCHES_PER_PAGE) {
                gapOnce(
                        "cap",
                        ic.name(),
                        foundOn.getRequestUrl(),
                        "browser: "
                                + MAX_BROWSER_FETCHES_PER_PAGE
                                + " requests fetched for the page, more refused");
                return null;
            }
            if (!ic.browserFetched.add(key)) {
                // Fetched once already but not kept (memory cap): not fetched again.
                return null;
            }
            browserRequests++;
            HttpMessage msg = getMessage(u, foundOn);
            if (msg == null) {
                return null;
            }
            for (String[] h : r.headers()) {
                if (forwarded(h[0])) {
                    msg.getRequestHeader().setHeader(h[0], h[1]);
                }
            }
            Fetch f = send(ic, msg);
            if (!f.ok()) {
                return null;
            }
            browserFetches++;
            HttpMessage answered = f.msg;
            List<String[]> headers = new ArrayList<>();
            for (HttpHeaderField h : answered.getResponseHeader().getHeaders()) {
                headers.add(new String[] {h.getName(), h.getValue()});
            }
            DiscoverySource.Answer a =
                    new DiscoverySource.Answer(
                            answered.getResponseHeader().getStatusCode(),
                            headers,
                            answered.getResponseBody().getContent());
            if (ic.browserAnswers.size() < MAX_BROWSER_ANSWERS
                    && ic.browserAnswerBytes + a.body().length <= MAX_BROWSER_ANSWER_BYTES) {
                ic.browserAnswers.put(key, a);
                ic.browserAnswerBytes += a.body().length;
            }
            // The crawl handles the answer as its own GET (states, session checks, discovery)
            // when it takes the lead, without sending it again.
            Lead lead =
                    Lead.get(
                            u,
                            Lead.SOURCE_BROWSER,
                            parentId,
                            parentDepth + 1,
                            v.reason(),
                            r.text());
            if (addLead(ic, lead, foundOn)) {
                queued++;
            }
            if (ic.frontier.holds(lead.dedupKey())) {
                // Queued now, or earlier by another source and not sent yet.
                ic.prefetched.put(lead.dedupKey(), f);
            }
            return a;
        }

        /** Every 256 reports: a long parse ends when the crawl is out of time or stopped. */
        private void tick() {
            if ((++calls & 255) == 0) {
                if (stopRequested) {
                    throw new DiscoveryHalted("crawl stopped");
                }
                if (clock.millis() - startMillis >= config.getMaxDurationMillis()) {
                    throw new DiscoveryHalted("time limit");
                }
            }
        }

        @Override
        public void gap(String kind, String target, String reason) {
            gapOnce(kind, ic.name(), target, reason);
        }

        @Override
        public void link(
                CanonicalUrl base, String reference, String source, String text, String labels) {
            tick();
            if (!session && (queued >= MAX_PAGE_LEADS || calls > MAX_PAGE_LINK_CALLS)) {
                // B3: one page queues a bounded number of leads; the rest are only counted.
                overflow++;
                return;
            }
            CanonicalUrl u = resolve(base, reference);
            if (u == null) {
                return;
            }
            if (u.getRouteFragment() != null) {
                String key = "ROUTE " + u.getDedupKey();
                if (firstNote(ic, key)) {
                    noteNode(
                            ic,
                            "GET",
                            u,
                            source,
                            browserSource == null
                                    ? "client-side route: needs the browser source"
                                    : "client-side route: for the browser source");
                }
                u = u.withoutRoute();
            }
            if (STATIC_RESOURCE.matcher(u.getPath()).matches() && !isGzippedSitemap(u, source)) {
                return;
            }
            if (postAnswer != null && u.getDedupKey().equals(foundOn.getDedupKey())) {
                // "#top" on the answer to a POST names the action: no page links to it by GET.
                return;
            }
            String reason = scopeReason(u, source);
            if (reason != null) {
                if (firstNote(ic, "SCOPE " + u.getDedupKey())) {
                    outOfScope(ic, u, reason, parentId);
                } else {
                    Crawler.this.gap("scope", ic.name(), u.getOrigin(), reason);
                }
                return;
            }
            // Classified first: /logout/graphql is a logout before it is an endpoint.
            RiskClassifier.Verdict v;
            if (session) {
                // What the identity fetched or queued itself is not judged again without its page
                // (it was judged with it), nor recorded as refused after it was sent.
                Lead known = Lead.get(u, source, parentId, parentDepth + 1, "", text);
                String key = dedupKey(known);
                if (ic.endSession.contains(known.dedupKey())
                        || ic.seen.contains(key)
                        || shadowed(ic, known, key)) {
                    return;
                }
                RiskClassifier.Verdict refused = refusedGets.get(u.getDedupKey());
                v =
                        refused != null
                                ? new RiskClassifier.Verdict(
                                        refused.riskClass(),
                                        "refused before: " + refused.reason(),
                                        false)
                                : classifier.classifySessionUrl(u);
            } else if (Lead.SOURCE_JS.equals(source) && (text == null || text.isEmpty())) {
                // An address a script holds comes without the link text, the button or the
                // confirm() around it, as a session URL does: /items/7/archive names its action.
                v = classifier.classifySessionUrl(u);
            } else {
                v = classifier.classifyLink("GET", u, text, labels);
            }
            if (!v.allowed()) {
                skip(ic, u, "GET", v.riskClass(), v.reason(), parentId);
                return;
            }
            if (isGraphql(u)) {
                graphql(u, source);
                return;
            }
            if (repeatsItself(u.getPath())) {
                // /a/related/related: a path that grows by repeating its own segments is a trap.
                Lead l = Lead.get(u, source, parentId, parentDepth + 1, v.reason(), text);
                if (firstNote(ic, "REPEAT " + u.getDedupKey())) {
                    unexplored(ic, l, "path repeats its own segments", "cap");
                }
                return;
            }
            int position = positions.merge(u.getOrigin() + u.getPath(), 1, Integer::sum) - 1;
            if (!rendered) {
                observeLinkParams(ic, this, u, position);
            }
            if (addLead(
                    ic,
                    Lead.get(u, source, parentId, parentDepth + 1, v.reason(), text),
                    foundOn)) {
                queued++;
            }
        }

        @Override
        public void form(CanonicalUrl base, FormModel form, String source) {
            tick();
            List<FormModel.Submit> submits = new ArrayList<>(form.getSubmits());
            if (submits.size() <= 1) {
                submits = new ArrayList<>();
                submits.add(form.getSubmits().isEmpty() ? null : form.getSubmits().get(0));
            }
            for (int index = 0; index < submits.size(); index++) {
                FormModel.Submit submit = submits.get(index);
                // The control's formaction and formmethod win over the form's (rule 6 classifies
                // the effective action).
                String actionRef = form.actionFor(submit);
                CanonicalUrl action;
                if (actionRef.isEmpty()) {
                    action = foundOn;
                } else {
                    action = resolve(base, actionRef);
                    if (action == null) {
                        continue;
                    }
                }
                action = action.withoutRoute();
                String reason = scope.outOfScopeReason(action);
                if (reason != null) {
                    if (firstNote(ic, "SCOPE " + action.getDedupKey())) {
                        outOfScope(ic, action, reason, parentId);
                    }
                    continue;
                }
                RiskClassifier.Verdict v = classifier.classifyForm(form, action, submit);
                RiskClass rc = v.riskClass();
                CanonicalUrl holding = postAnswer == null ? foundOn : null;
                if (rc == RiskClass.SIGN_IN) {
                    // Identities sign in through ZAP's authentication; the crawl never sends a
                    // password, and the guest has none.
                    skip(
                            ic,
                            action,
                            form.methodFor(submit),
                            rc,
                            ic.identity.isGuest()
                                    ? "sign-in form: the guest has no credentials"
                                    : "sign-in form: " + ic.name() + " signs in through ZAP",
                            parentId,
                            formObservation(
                                    action,
                                    form.methodFor(submit),
                                    form,
                                    submit,
                                    submitKey(submit, index),
                                    holding));
                    continue;
                }
                if (!v.allowed()) {
                    skip(
                            ic,
                            action,
                            form.methodFor(submit),
                            rc,
                            v.reason(),
                            parentId,
                            formObservation(
                                    action,
                                    form.methodFor(submit),
                                    form,
                                    submit,
                                    submitKey(submit, index),
                                    holding));
                    continue;
                }
                String label = submit == null ? "" : submit.label();
                if (rc == RiskClass.READ) {
                    List<CanonicalUrl.Param> params = filler.fill(form, submit, seed, 0);
                    String query = queryString(params);
                    String ref =
                            action.getOrigin()
                                    + action.getPath()
                                    + (query.isEmpty() ? "" : "?" + query);
                    CanonicalUrl u;
                    try {
                        u = canonicalizer.canonicalize(ref);
                    } catch (Canonicalizer.RejectedUrlException e) {
                        continue;
                    }
                    // The URL the GET form builds is checked against the scope as a link to it
                    // would be: an exclusion can name its query (.*/search\\?.*), which the
                    // form's action does not have.
                    String builtReason = scope.outOfScopeReason(u);
                    if (builtReason != null) {
                        if (firstNote(ic, "SCOPE " + u.getDedupKey())) {
                            outOfScope(ic, u, builtReason, parentId);
                        }
                        continue;
                    }
                    // The URL the GET form builds is classified too (?do=logout, ?op=delete).
                    // Read-only judges what the page set (hidden fields, the button), not what
                    // the crawl typed or ticked.
                    RiskClassifier.Verdict built =
                            classifier.classifyFormUrl(u, label, crawlInputs(form));
                    if (!built.allowed()) {
                        skip(
                                ic,
                                u,
                                "GET",
                                built.riskClass(),
                                built.reason(),
                                parentId,
                                new Observation(
                                        u,
                                        "",
                                        "",
                                        holding == null
                                                ? null
                                                : new FormRef(
                                                        form.signature(),
                                                        submitKey(submit, index),
                                                        holding,
                                                        action,
                                                        "GET")));
                        continue;
                    }
                    addLead(
                            ic,
                            Lead.get(
                                    u,
                                    Lead.SOURCE_FORM,
                                    parentId,
                                    parentDepth + 1,
                                    v.reason(),
                                    label),
                            foundOn);
                    continue;
                }
                TreeSet<String> names = new TreeSet<>();
                for (FormModel.Field f : form.getFields()) {
                    names.add(f.name());
                }
                // Sent as the form sends it: a GET form that changes something (removes a line
                // of the cart, subscribes) is a GET with its fields in the query, not a POST.
                Lead lead =
                        new Lead(
                                form.methodFor(submit),
                                action,
                                Lead.SOURCE_FORM,
                                parentId,
                                parentDepth + 1,
                                rc,
                                v.reason(),
                                label,
                                foundOn,
                                form.signature(),
                                submitKey(submit, index),
                                "[" + String.join(",", names) + "]");
                lead.heldPage = postAnswer;
                addLead(ic, lead, foundOn);
            }
        }

        @Override
        public void note(
                CanonicalUrl base, String reference, String method, String source, String reason) {
            tick();
            CanonicalUrl u = resolve(base, reference);
            if (u == null) {
                return;
            }
            String why = scopeReason(u, source);
            if (why != null) {
                if (firstNote(ic, "SCOPE " + u.getDedupKey())) {
                    outOfScope(ic, u, why, parentId);
                }
                return;
            }
            if (isGraphql(u)) {
                graphql(u, source);
                return;
            }
            if (firstNote(ic, "NOTE " + method + " " + u.getDedupKey())) {
                noteNode(ic, method, u, source, reason);
            }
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
            tick();
            CanonicalUrl u = resolve(base, reference);
            if (u == null) {
                return;
            }
            String why = scopeReason(u, source);
            if (why != null) {
                if (firstNote(ic, "SCOPE " + u.getDedupKey())) {
                    outOfScope(ic, u, why, parentId);
                }
                return;
            }
            if (isGraphql(u)) {
                graphql(u, source);
                return;
            }
            boolean recorded =
                    RECORDED_METHODS.contains(method) && body.length() <= MAX_OBSERVED_BODY;
            // The body's field names count for the class as a script's body does
            // ({"op":"delete"}), and an operation that names no risk is a CHANGE: it writes.
            CanonicalUrl target = u.withoutRoute();
            RiskClassifier.Verdict v =
                    recorded
                            ? classifier.classifyLink(
                                    method,
                                    target,
                                    text,
                                    body.length() > 2048 ? body.substring(0, 2048) : body)
                            : null;
            RiskClass rc =
                    v == null || v.riskClass() == RiskClass.READ ? RiskClass.CHANGE : v.riskClass();
            if (recorded
                    && (Lead.SOURCE_OPENAPI.equals(source) || Lead.SOURCE_JS.equals(source))
                    && classifier.sendRefusal(rc, target) == null) {
                // A crawl that sends changes sends a write it knows whole (an API definition's
                // operation, a script's call wirezap-js-calls built) as it submits a posted form:
                // with that body, under the same classes and allowlist. DELETE, sign-out, payment
                // and credential operations are never sent.
                addLead(
                        ic,
                        Lead.operation(
                                method,
                                target,
                                source,
                                parentId,
                                parentDepth + 1,
                                rc,
                                reason + ": " + v.reason(),
                                text,
                                contentType,
                                body),
                        foundOn);
                return;
            }
            if (firstNote(ic, "NOTE " + method + " " + u.getDedupKey())) {
                noteNode(ic, method, u, source, reason);
            }
            if (!recorded) {
                return;
            }
            u = target;
            // Otherwise recorded with that body, for someone to authorise (sendObserved).
            skip(
                    ic,
                    u,
                    method,
                    rc,
                    reason + ": " + v.reason(),
                    parentId,
                    new Observation(u, contentType, body, null, true));
        }

        /** The scope check, plus: API definitions may only point at their own origin. */
        private String scopeReason(CanonicalUrl u, String source) {
            if (Lead.SOURCE_OPENAPI.equals(source) && !u.getOrigin().equals(foundOn.getOrigin())) {
                return "openapi server on another origin";
            }
            return scope.outOfScopeReason(u);
        }

        private void graphql(CanonicalUrl u, String source) {
            if (!firstNote(ic, "GRAPHQL " + u.getDedupKey())) {
                return;
            }
            RiskClassifier.Verdict v = classifier.classifyLink("GET", u, "", "");
            if (!v.allowed()) {
                skip(ic, u, "POST", v.riskClass(), v.reason(), parentId);
                return;
            }
            noteNode(ic, "POST", u, source, "graphql endpoint (not introspected)");
            if (config.isGraphqlIntrospection() && ic.introspected.add(u.getDedupKey())) {
                introspect(ic, u, parentId);
            }
        }

        /** The verdict on the first form in {@code html}, resolved against the page, or null. */
        private RiskClassifier.Verdict formVerdict(CanonicalUrl base, String html) {
            HtmlPage parsed;
            try {
                parsed = HtmlPage.parse(html);
            } catch (RuntimeException e) {
                return null;
            }
            if (parsed.getForms().isEmpty()) {
                return null;
            }
            FormModel form = parsed.getForms().get(0).form();
            String ref = form.getAction();
            CanonicalUrl action =
                    ref == null || ref.isBlank()
                            ? base
                            : Objects.requireNonNullElse(resolve(base, ref), base);
            return classifier.classifyForm(form, action.withoutRoute(), null);
        }

        private CanonicalUrl resolve(CanonicalUrl base, String reference) {
            try {
                return canonicalizer.resolve(base, reference);
            } catch (Canonicalizer.RejectedUrlException e) {
                if ("userinfo".equals(e.getMessage())) {
                    Crawler.this.gap("scope", ic.name(), sanitize(reference), "userinfo");
                } else if (Canonicalizer.TOO_LONG.equals(e.getMessage())) {
                    gapOnce(
                            "cap",
                            ic.name(),
                            foundOn.getRequestUrl(),
                            "reference too long (over "
                                    + Canonicalizer.MAX_REFERENCE_LENGTH
                                    + " characters): not followed");
                }
                return null;
            }
        }
    }

    /** A GraphQL endpoint: the last path segment is graphql or gql (not /graphql/logout). */
    private static boolean isGraphql(CanonicalUrl u) {
        String p = u.getPath().toLowerCase(Locale.ROOT);
        if (p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        return p.endsWith("/graphql") || p.endsWith("/gql");
    }

    private static String queryString(List<CanonicalUrl.Param> params) {
        StringBuilder sb = new StringBuilder();
        for (CanonicalUrl.Param p : params) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(encode(p.name())).append('=').append(encode(p.value()));
        }
        return sb.toString();
    }

    /** Sends a GraphQL introspection query (only with the option on) and lists the fields. */
    private void introspect(IdentityCrawl ic, CanonicalUrl u, long parentId) {
        try {
            HttpRequestHeader header =
                    new HttpRequestHeader(
                            HttpRequestHeader.POST,
                            new URI(u.getRequestUrl(), true),
                            HttpHeader.HTTP11);
            header.setHeader(HttpHeader.CONTENT_TYPE, "application/json");
            HttpMessage msg = new HttpMessage(header);
            byte[] body =
                    "{\"query\":\"query{__schema{queryType{fields{name}}mutationType{fields{name}}}}\"}"
                            .getBytes(StandardCharsets.UTF_8);
            msg.getRequestBody().setBody(body);
            header.setContentLength(body.length);
            Fetch f = send(ic, msg);
            if (!f.ok()) {
                return;
            }
            Lead lead = Lead.get(u, Lead.SOURCE_JS, parentId, 0, "graphql introspection", "");
            node(ic, lead, f, null, null, false, "graphql introspection");
            Object json = HttpSources.lenientJson(body(f.msg), false);
            if (!(json instanceof JSONObject)) {
                return;
            }
            JSONObject schema =
                    ((JSONObject) json).optJSONObject("data") == null
                            ? null
                            : ((JSONObject) json).getJSONObject("data").optJSONObject("__schema");
            if (schema == null) {
                return;
            }
            for (String kind : new String[] {"queryType", "mutationType"}) {
                JSONObject t = schema.optJSONObject(kind);
                if (t == null || !(t.opt("fields") instanceof JSONArray)) {
                    continue;
                }
                for (Object fieldObj : t.getJSONArray("fields")) {
                    if (fieldObj instanceof JSONObject) {
                        String name = ((JSONObject) fieldObj).optString("name");
                        noteNode(
                                ic,
                                "POST",
                                u,
                                Lead.SOURCE_JS,
                                "graphql " + kind.replace("Type", "") + " field: " + name);
                    }
                }
            }
        } catch (URIException
                | HttpMalformedHeaderException
                | JSONException
                | ClassCastException e) {
            LOGGER.debug("GraphQL introspection failed: {}", e.getMessage());
        }
    }

    /**
     * @return whether the lead was queued (new for the identity, within the caps).
     */
    private boolean addLead(IdentityCrawl ic, Lead lead, CanonicalUrl foundOn) {
        if (ic.endSession.contains(lead.dedupKey())) {
            return false;
        }
        String key = dedupKey(lead);
        if (ic.seen.contains(key) || shadowed(ic, lead, key)) {
            return false;
        }
        if (ic.frontier.size() >= frontierCap || ic.seen.size() >= seenCap) {
            // B3: bounded memory; what is dropped is counted in a gap.
            ic.capDropped++;
            return false;
        }
        if (MemoryGuard.isLow()) {
            // All crawls together may hold more than one cap: none grows while the heap stays
            // nearly full after a collection.
            ic.memoryDropped++;
            return false;
        }
        ic.seen.add(key);
        if (!lead.isForm() && lead.url.getQuery() != null) {
            // The same request without one parameter: if that parameter turns out volatile, a
            // later link with another value of it is this lead again.
            List<CanonicalUrl.Param> params = Canonicalizer.parseQuery(lead.url.getQuery());
            if (params.size() <= 8) {
                for (CanonicalUrl.Param p : params) {
                    ic.shadow.add(p.name() + "\u0000" + keyWithout(lead, p.name()));
                }
            }
        }
        if (!lead.url.getPath().equals(ic.currentPath)) {
            ic.otherPathLeads++;
        }
        lead.leftBefore = !leftAtCap.isEmpty() && leftAtCap.contains(lead.dedupKey());
        ic.frontier.add(lead, isNovel(ic, lead));
        return true;
    }

    /** The lead's key without one parameter, in {@link #dedupKey}'s collapsed form. */
    private static String keyWithout(Lead lead, String name) {
        List<String> kept = new ArrayList<>();
        for (CanonicalUrl.Param p : Canonicalizer.parseQuery(lead.url.getQuery())) {
            if (!p.name().equals(name)) {
                kept.add(p.name() + "=" + p.value());
            }
        }
        java.util.Collections.sort(kept);
        return lead.method
                + " "
                + lead.url.getOrigin()
                + lead.url.getPath()
                + (kept.isEmpty() ? "" : "?" + String.join("&", kept));
    }

    /** A lead whose one volatile parameter was dropped is a lead already queued with it. */
    private boolean shadowed(IdentityCrawl ic, Lead lead, String key) {
        if (lead.isForm() || lead.url.getQuery() == null || volatileParams.isEmpty()) {
            return false;
        }
        String prefix = lead.url.getOrigin() + lead.url.getPath() + "\u0000";
        String dropped = null;
        for (CanonicalUrl.Param p : Canonicalizer.parseQuery(lead.url.getQuery())) {
            if (volatileParams.contains(prefix + p.name())) {
                if (dropped != null && !dropped.equals(p.name())) {
                    return false;
                }
                dropped = p.name();
            }
        }
        return dropped != null && ic.shadow.contains(dropped + "\u0000" + key);
    }

    /** The lead's dedup key without parameters learned to be volatile. */
    private String dedupKey(Lead lead) {
        String key = lead.dedupKey();
        if (lead.isForm() || lead.url.getQuery() == null || volatileParams.isEmpty()) {
            return key;
        }
        String prefix = lead.url.getOrigin() + lead.url.getPath() + "\u0000";
        List<String> kept = new ArrayList<>();
        boolean dropped = false;
        for (CanonicalUrl.Param p : Canonicalizer.parseQuery(lead.url.getQuery())) {
            if (volatileParams.contains(prefix + p.name())) {
                dropped = true;
            } else {
                kept.add(p.name() + "=" + p.value());
            }
        }
        if (!dropped) {
            return key;
        }
        java.util.Collections.sort(kept);
        return lead.method
                + " "
                + lead.url.getOrigin()
                + lead.url.getPath()
                + (kept.isEmpty() ? "" : "?" + String.join("&", kept));
    }

    /**
     * Learns volatile parameters (B1). A slot is one link: the source URL with its query (volatile
     * parameters left out), the link's position among the page's links to the target path, the
     * target path and the parameter. A value is volatile only if the same slot carries another
     * token-like value on a later fetch of the source by the same identity (a resend, or one
     * confirmation fetch). Two links of one fetch (two "View" links, a cursor chain) never are, nor
     * the links two identities are served.
     */
    private void observeLinkParams(IdentityCrawl ic, LeadSink page, CanonicalUrl target, int pos) {
        if (target.getQuery() == null || linkValues.size() > 50_000) {
            return;
        }
        String source = sourceKey(page.foundOn);
        String targetPath = target.getOrigin() + target.getPath();
        // Each identity has its own slots: a value that is one identity's and another one for
        // the next (profile?id=<the account's own id>) is not a value that changes on every
        // visit. Compared across identities it made the parameter volatile for the whole crawl,
        // and every profile, order or document it names one page.
        String slot =
                ic.name() + "\u0000" + source + "\u0000" + pos + "\u0000" + targetPath + "\u0000";
        boolean suspicious = false;
        for (CanonicalUrl.Param p : Canonicalizer.parseQuery(target.getQuery())) {
            String[] first = linkValues.get(slot + p.name());
            if (first == null) {
                linkValues.put(
                        slot + p.name(), new String[] {Long.toString(page.fetchId), p.value()});
                suspicious |= looksLikeToken(p.value());
                continue;
            }
            if (!first[0].equals(Long.toString(page.fetchId))
                    && !first[1].equals(p.value())
                    && looksLikeToken(first[1])
                    && looksLikeToken(p.value())
                    && volatileParams.add(targetPath + "\u0000" + p.name())) {
                gap(
                        "dedup",
                        ic.name(),
                        targetPath,
                        "parameter "
                                + p.name()
                                + " changes on every visit: its values are one page");
            }
        }
        if (suspicious
                && page.postAnswer == null
                && !page.foundOn.equals(target)
                && confirmRequested.add(targetPath)
                && confirmedSources.add(source)) {
            // One confirmation fetch of the source decides (READ, budgeted, once per target path).
            Lead again =
                    Lead.get(
                            page.foundOn,
                            Lead.SOURCE_LINK,
                            page.parentId,
                            page.parentDepth,
                            "confirmation",
                            "");
            again.confirm = true;
            again.urgent = true;
            ic.frontier.putBack(again);
        }
    }

    /** A page's URL as a link source: its dedup key without parameters learned volatile. */
    private String sourceKey(CanonicalUrl url) {
        if (url.getQuery() == null || volatileParams.isEmpty()) {
            return url.getDedupKey();
        }
        String prefix = url.getOrigin() + url.getPath() + "\u0000";
        List<String> kept = new ArrayList<>();
        for (CanonicalUrl.Param p : Canonicalizer.parseQuery(url.getQuery())) {
            if (!volatileParams.contains(prefix + p.name())) {
                kept.add(p.name() + "=" + p.value());
            }
        }
        java.util.Collections.sort(kept);
        return url.getOrigin()
                + url.getPath()
                + (kept.isEmpty() ? "" : "?" + String.join("&", kept));
    }

    static boolean looksLikeToken(String v) {
        if (v.length() < 4) {
            return false;
        }
        ValueClass c = ValueClass.of(v);
        if (c == ValueClass.NUMERIC || c == ValueClass.DATE) {
            return false;
        }
        boolean digit = v.chars().anyMatch(Character::isDigit);
        boolean letter = v.chars().anyMatch(Character::isLetter);
        return c != null || (digit && letter);
    }

    /** Whether the path ends with a segment sequence repeated twice (/a/b/b, /a/b/c/b/c). */
    static boolean repeatsItself(String path) {
        String[] all = path.split("/");
        List<String> segs = new ArrayList<>();
        for (String x : all) {
            if (!x.isEmpty()) {
                segs.add(x);
            }
        }
        int n = segs.size();
        for (int k = 1; k * 2 <= n; k++) {
            if (segs.subList(n - k, n).equals(segs.subList(n - 2 * k, n - k))) {
                return true;
            }
        }
        return false;
    }

    /** Leads that are one path's query combinations share one budget (facets). */
    private static String familyKey(Lead lead) {
        if (lead.isForm() || lead.url.getQuery() == null) {
            return null;
        }
        return lead.method + " " + lead.url.getOrigin() + lead.url.getPath();
    }

    private void observeFamily(IdentityCrawl ic, Lead lead, String shapeId) {
        String key = familyKey(lead);
        if (key == null) {
            return;
        }
        PathFamily fam = ic.families.computeIfAbsent(key, k -> new PathFamily());
        fam.fetched++;
        // Novel: a shape the path's combinations had not shown, or a link to another path. An
        // empty result counts as nothing new.
        boolean novel = (shapeId != null && fam.shapes.add(shapeId)) || ic.otherPathLeads > 0;
        fam.noNovelty = novel ? 0 : fam.noNovelty + 1;
        if (novel && lead.queryParams == 2) {
            fam.novelTwo = true;
        }
    }

    // ---------------------------------------------------------------- evidence

    private long node(
            IdentityCrawl ic,
            Lead lead,
            Fetch f,
            String template,
            Shape shape,
            boolean verified,
            String reason) {
        long id = evidence.nextId();
        ic.lastNodeId = id;
        String pageTemplate = template == null ? templateKey(ic, lead) : template;
        ic.pages.put(id, new Page(pageTemplate, familyKey(lead), paramNames(lead.url)));
        evidence.addNode(
                new Evidence.Node(
                        id,
                        ic.name(),
                        lead.method,
                        lead.url.getRequestUrl(),
                        pageTemplate,
                        f.msg == null ? 0 : f.msg.getResponseHeader().getStatusCode(),
                        shape == null ? "" : shape.getId(),
                        f.historyId,
                        lead.source,
                        lead.depth,
                        verified,
                        reason,
                        lead.parentId));
        return id;
    }

    private void noteNode(
            IdentityCrawl ic, String method, CanonicalUrl u, String source, String reason) {
        evidence.addNode(
                new Evidence.Node(
                        evidence.nextId(),
                        ic.name(),
                        method,
                        u.getRequestUrl()
                                + (u.getRouteFragment() == null ? "" : "#" + u.getRouteFragment()),
                        "",
                        0,
                        "",
                        -1,
                        source,
                        -1,
                        false,
                        reason,
                        -1));
    }

    private void unexplored(IdentityCrawl ic, Lead lead, String reason, String gapKind) {
        unexplored(ic, lead, reason, gapKind, templateKey(ic, lead));
    }

    /** As above, with the gap's target given (a path family names its path). */
    private void unexplored(
            IdentityCrawl ic, Lead lead, String reason, String gapKind, String gapTarget) {
        evidence.addNode(
                new Evidence.Node(
                        evidence.nextId(),
                        ic.name(),
                        lead.method,
                        lead.url.getRequestUrl(),
                        templateKey(ic, lead),
                        0,
                        "",
                        -1,
                        lead.source,
                        lead.depth,
                        false,
                        reason,
                        lead.parentId));
        if (gapKind != null) {
            gap(gapKind, ic.name(), gapTarget, reason);
        }
    }

    private void outOfScope(IdentityCrawl ic, CanonicalUrl u, String reason, long parentId) {
        gap("scope", ic.name(), u.getOrigin(), reason);
        evidence.addNode(
                new Evidence.Node(
                        evidence.nextId(),
                        ic.name(),
                        "GET",
                        u.getRequestUrl(),
                        "",
                        0,
                        "",
                        -1,
                        "",
                        -1,
                        false,
                        "scope: " + reason,
                        parentId));
    }

    private void skip(
            IdentityCrawl ic,
            CanonicalUrl url,
            String method,
            RiskClass rc,
            String reason,
            long parentId) {
        skip(ic, url, method, rc, reason, parentId, null);
    }

    /**
     * Whether a note (out of scope, a route, a trap) is new for the identity; at the cap none is.
     */
    private boolean firstNote(IdentityCrawl ic, String key) {
        if (ic.noted.contains(key)) {
            return false;
        }
        if (ic.noted.size() >= recordCap) {
            ic.notesDropped++;
            return false;
        }
        return ic.noted.add(key);
    }

    private static final Pattern JSON_KEY = Pattern.compile("\"([^\"\\\\]{1,100})\"\\s*:");
    private static final Pattern PART_NAME = Pattern.compile("\\bname=\"([^\"]{1,100})\"");

    /**
     * What makes two refused requests the same action to observe: the identity, method, URL and
     * class, and for a form its signature and button, for a body without a form the names of its
     * fields (two scripted POSTs to one endpoint with other fields are two actions; the same fields
     * with other values are one).
     */
    private static String observedKey(
            IdentityCrawl ic, String method, CanonicalUrl url, RiskClass rc, Observation o) {
        StringBuilder key =
                new StringBuilder(ic.name())
                        .append('\u0000')
                        .append(method)
                        .append('\u0000')
                        .append(url.getRequestUrl())
                        .append('\u0000')
                        .append(rc.name());
        if (o == null) {
            return key.toString();
        }
        if (o.form() != null) {
            return key.append("\u0000form\u0000")
                    .append(o.form().signature())
                    .append('\u0000')
                    .append(o.form().submitKey())
                    .toString();
        }
        return key.append("\u0000body\u0000")
                .append(bodyNames(o.contentType(), o.body()))
                .toString();
    }

    static String bodyNames(String contentType, String body) {
        if (body.isEmpty()) {
            return "";
        }
        String ct = contentType.toLowerCase(Locale.ROOT);
        Set<String> names = new TreeSet<>();
        if (ct.contains("json")) {
            java.util.regex.Matcher m = JSON_KEY.matcher(body);
            while (m.find() && names.size() < 200) {
                names.add(m.group(1));
            }
        } else if (ct.startsWith("multipart/")) {
            java.util.regex.Matcher m = PART_NAME.matcher(body);
            while (m.find() && names.size() < 200) {
                names.add(m.group(1));
            }
        } else if (ct.contains("x-www-form-urlencoded")) {
            for (String pair : body.split("&", 201)) {
                int eq = pair.indexOf('=');
                names.add(eq < 0 ? pair : pair.substring(0, eq));
            }
        } else {
            return ct + " " + body.length() + " " + body.hashCode();
        }
        return ct + " " + String.join("&", names);
    }

    /**
     * Records an action not sent because of its risk class, and what it would have sent (the attack
     * surface left for someone to authorise).
     *
     * @param observation the request a form would have sent, or {@code null}: the URL alone.
     */
    private void skip(
            IdentityCrawl ic,
            CanonicalUrl url,
            String method,
            RiskClass rc,
            String reason,
            long parentId,
            Observation observation) {
        if (("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method))
                && refusedGets.size() < recordCap) {
            RiskClassifier.Verdict refused = new RiskClassifier.Verdict(rc, reason, false);
            refusedGets.putIfAbsent(url.getDedupKey(), refused);
            if (observation != null) {
                refusedGets.putIfAbsent(observation.url().getDedupKey(), refused);
            }
        }
        String foundOn = parentUrl(parentId);
        // The list of refused actions names each action once; what each would send is observed
        // once for each distinct request (two forms that post to one URL are two).
        if (evidence.skip(
                new Evidence.SkippedAction(
                        ic.name(), url.getRequestUrl(), method, rc.name(), reason, foundOn))) {
            stats.accept(STAT_SKIPPED);
            gap("risk", ic.name(), method + " " + url.getRequestUrl(), reason);
        }
        {
            Evidence.Observed observed =
                    evidence.observe(
                            observedKey(ic, method, url, rc, observation),
                            ic.name(),
                            method,
                            (observation == null ? url : observation.url()).getRequestUrl(),
                            observation == null ? "" : observation.contentType(),
                            observation == null ? "" : observation.body(),
                            rc.name(),
                            reason,
                            foundOn,
                            observation != null && observation.form() != null);
            if (observed != null && observation != null) {
                if (observation.form() != null) {
                    observedForms.put(observed.id(), observation.form());
                } else {
                    observedRequests.put(observed.id(), observation.whole());
                }
            }
        }
    }

    /** Where a refused form was found, so an authorised send can rebuild it from a fresh page. */
    private record FormRef(
            String signature,
            String submitKey,
            CanonicalUrl holdingPage,
            CanonicalUrl action,
            String method) {}

    /**
     * The request a refused action would have sent: URL, body, and its form if a form built it.
     *
     * @param whole whether the body is all the request sends (not cut, and text).
     */
    private record Observation(
            CanonicalUrl url, String contentType, String body, FormRef form, boolean whole) {

        Observation(CanonicalUrl url, String contentType, String body, FormRef form) {
            this(url, contentType, body, form, true);
        }
    }

    /**
     * What a refused form would have sent, filled as the crawl fills forms (password fields stay
     * empty): a GET form's URL with its query, a POST form's body.
     *
     * @param holdingPage the page to fetch again for a fresh copy of the form, or {@code null} when
     *     it was found in the answer to a POST (no GET gives it).
     */
    private Observation formObservation(
            CanonicalUrl action,
            String method,
            FormModel form,
            FormModel.Submit submit,
            String submitKey,
            CanonicalUrl holdingPage) {
        List<CanonicalUrl.Param> params =
                withEmptyPasswords(form, filler.fill(form, submit, seed, 0));
        FormRef ref =
                holdingPage == null
                        ? null
                        : new FormRef(form.signature(), submitKey, holdingPage, action, method);
        if ("GET".equalsIgnoreCase(method)) {
            return new Observation(withQuery(action, params), "", "", ref);
        }
        FormBody body = formBody(form, submit, params);
        return new Observation(
                action, body.contentType(), new String(body.bytes(), StandardCharsets.UTF_8), ref);
    }

    /**
     * The fields as the filler filled them, with each password field it leaves out added back
     * empty: an observed or authorised sign-in form shows every field, and no password.
     */
    static List<CanonicalUrl.Param> withEmptyPasswords(
            FormModel form, List<CanonicalUrl.Param> params) {
        Set<String> present = new HashSet<>();
        for (CanonicalUrl.Param p : params) {
            present.add(p.name());
        }
        List<CanonicalUrl.Param> out = new ArrayList<>(params);
        for (FormModel.Field f : form.getFields()) {
            if ("password".equalsIgnoreCase(f.type())
                    && !f.name().isEmpty()
                    && !f.attributes().containsKey("disabled")
                    && present.add(f.name())) {
                out.add(new CanonicalUrl.Param(f.name(), ""));
            }
        }
        return out;
    }

    /** The action with the query a GET form builds, or the action alone if that is rejected. */
    private CanonicalUrl withQuery(CanonicalUrl action, List<CanonicalUrl.Param> params) {
        String query = queryString(params);
        if (query.isEmpty()) {
            return action;
        }
        try {
            return canonicalizer.canonicalize(action.getOrigin() + action.getPath() + "?" + query);
        } catch (Canonicalizer.RejectedUrlException e) {
            return action;
        }
    }

    /**
     * Sends observed requests once each, on the authority of whoever asks: only those whose risk
     * class is one of {@code classes} and, if {@code ids} is not empty, only those ids. Only after
     * the crawl has ended. A form is built again from a fresh copy of the page that holds it (fresh
     * tokens) and classified again: one no longer of an authorised class is not sent. Each request
     * goes as the identity that found it, without following redirects, and is kept like the crawl's
     * (in the Sites tree, for the active scanner). A request already sent is not sent again.
     *
     * @return the outcome for each observed request of an authorised class (and each id named).
     * @throws IllegalStateException if the crawl has not ended.
     */
    public synchronized List<Evidence.Authorised> sendObserved(
            Set<RiskClass> classes, Set<Long> ids) {
        if (!finished) {
            throw new IllegalStateException("The crawl has not ended.");
        }
        sendStopRequested = false;
        List<Evidence.Authorised> outcomes = new ArrayList<>();
        for (Evidence.Observed o : evidence.getObserved()) {
            if (!ids.isEmpty() && !ids.contains(o.id())) {
                continue;
            }
            RiskClass rc = RiskClass.valueOf(o.riskClass());
            if (!classes.contains(rc)) {
                if (!ids.isEmpty()) {
                    outcomes.add(
                            new Evidence.Authorised(
                                    o.id(), false, -1, 0, "not sent: " + rc + " not authorised"));
                }
                continue;
            }
            Evidence.Authorised before = evidence.getAuthorised(o.id());
            if (before != null && before.sent()) {
                outcomes.add(before);
                continue;
            }
            Evidence.Authorised outcome =
                    sendStopRequested ? notSent(o, "stopped") : sendObserved(o, classes);
            evidence.authorised(outcome);
            if (outcome.sent()) {
                stats.accept(STAT_AUTHORISED);
            }
            outcomes.add(outcome);
        }
        return outcomes;
    }

    private Evidence.Authorised sendObserved(Evidence.Observed o, Set<RiskClass> classes) {
        Identity identity = null;
        for (Identity i : identities) {
            if (i.getName().equals(o.identity())) {
                identity = i;
            }
        }
        if (identity == null) {
            return notSent(o, "identity not in this crawl");
        }
        FormRef ref = observedForms.get(o.id());
        HttpMessage msg;
        CanonicalUrl url;
        if (ref != null) {
            String why = scope.outOfScopeReason(ref.holdingPage());
            if (why != null) {
                return notSent(o, "form page out of scope: " + why);
            }
            why = awaitObservedGate(ref.holdingPage());
            if (why != null) {
                return notSent(o, why);
            }
            HttpMessage page = getMessage(ref.holdingPage(), null);
            if (page == null) {
                return notSent(o, "form page request could not be built");
            }
            try {
                transport.send(page, identity);
            } catch (IOException e) {
                return notSent(o, "form page fetch failed: " + e.getMessage());
            }
            sink.persist(page);
            HtmlPage html = parseHtmlOnce(page);
            FormModel form = null;
            FormModel.Submit submit = null;
            boolean submitFound = false;
            for (HtmlPage.PageForm pf :
                    html == null ? List.<HtmlPage.PageForm>of() : html.getForms()) {
                if (!pf.form().signature().equals(ref.signature())) {
                    continue;
                }
                form = pf.form();
                List<FormModel.Submit> submits = form.getSubmits();
                if (ref.submitKey().isEmpty()) {
                    submitFound = submits.size() <= 1;
                    submit = submits.isEmpty() ? null : submits.get(0);
                } else {
                    for (int i = 0; i < submits.size(); i++) {
                        if (submitKey(submits.get(i), i).equals(ref.submitKey())) {
                            submit = submits.get(i);
                            submitFound = true;
                            break;
                        }
                    }
                }
                break;
            }
            if (form == null || !submitFound) {
                return notSent(o, "form not on the fresh page");
            }
            RiskClass fresh = classifier.classifyForm(form, ref.action(), submit).riskClass();
            List<CanonicalUrl.Param> params =
                    withEmptyPasswords(form, filler.fill(form, submit, seed, 0));
            boolean get = "GET".equalsIgnoreCase(ref.method());
            if (get != "GET".equals(form.methodFor(submit))) {
                return notSent(o, "the fresh form is sent with another method");
            }
            url = get ? withQuery(ref.action(), params) : ref.action();
            if (get && fresh == RiskClass.READ) {
                // A GET form is what the URL it builds is (?do=logout, ?op=delete): it was
                // recorded under that class, and is sent on that class's authority only.
                fresh =
                        classifier
                                .classifyFormUrl(
                                        url,
                                        submit == null ? "" : submit.label(),
                                        crawlInputs(form))
                                .riskClass();
            }
            if (!classes.contains(fresh)) {
                return notSent(o, "the fresh form is " + fresh + ", not authorised");
            }
            if (get) {
                msg = getMessage(url, ref.holdingPage());
            } else {
                msg = formMessage(url, ref.holdingPage(), form, submit, params);
            }
        } else {
            // A link, a redirect target, or a form found in the answer to a POST (no GET gives
            // it again): the request as recorded.
            try {
                url = canonicalizer.canonicalize(evidence.requestUrl(o));
            } catch (Canonicalizer.RejectedUrlException e) {
                return notSent(o, "URL not usable: " + e.getMessage());
            }
            Boolean whole = observedRequests.get(o.id());
            if ("GET".equals(o.method())) {
                msg = getMessage(url, null);
            } else if (whole == null) {
                return notSent(
                        o, "no request to send: only the URL of this " + o.method() + " is known");
            } else if (!whole) {
                return notSent(
                        o,
                        "no request to send: its body was not kept whole (over "
                                + MAX_OBSERVED_BODY
                                + " bytes, or not text)");
            } else if (RECORDED_METHODS.contains(o.method())) {
                msg = recordedRequest(url, o, evidence.requestBody(o));
            } else {
                return notSent(o, "no request to send: a " + o.method() + " is not sent");
            }
        }
        if (msg == null) {
            return notSent(o, "request could not be built");
        }
        String why = scope.outOfScopeReason(url);
        if (why != null) {
            return notSent(o, "out of scope: " + why);
        }
        why = awaitObservedGate(url);
        if (why != null) {
            return notSent(o, why);
        }
        try {
            transport.send(msg, identity);
        } catch (IOException e) {
            return notSent(o, "request failed: " + e.getMessage());
        }
        int historyId = sink.persist(msg);
        LOGGER.info(
                "Adaptive Spider sent observed {} {} ({}) on the user's authority: {}",
                msg.getRequestHeader().getMethod(),
                url.getRequestUrl(),
                o.riskClass(),
                msg.getResponseHeader().getStatusCode());
        return new Evidence.Authorised(
                o.id(), true, historyId, msg.getResponseHeader().getStatusCode(), "sent");
    }

    /**
     * The request an observed request recorded: its method (POST, PUT, PATCH or DELETE), its body
     * and media type, or no body if it has none.
     */
    private static HttpMessage recordedRequest(CanonicalUrl url, Evidence.Observed o, String text) {
        return requestWithBody(o.method(), url, o.foundOn(), o.contentType(), text);
    }

    /**
     * A request with a method other than GET, its body and media type, or no body if it has none.
     *
     * @param referer the page it was found on, empty for none.
     */
    private static HttpMessage requestWithBody(
            String method, CanonicalUrl url, String referer, String contentType, String text) {
        try {
            HttpRequestHeader header =
                    new HttpRequestHeader(
                            method, new URI(url.getRequestUrl(), true), HttpHeader.HTTP11);
            if (!referer.isEmpty()) {
                header.setHeader(HttpHeader.REFERER, referer);
            }
            if (!contentType.isEmpty()) {
                header.setHeader(HttpHeader.CONTENT_TYPE, contentType);
            }
            HttpMessage msg = new HttpMessage(header);
            byte[] body = text.getBytes(StandardCharsets.UTF_8);
            msg.getRequestBody().setBody(body);
            if (body.length > 0 || !"DELETE".equals(method)) {
                header.setContentLength(body.length);
            }
            return msg;
        } catch (URIException | HttpMalformedHeaderException | RuntimeException e) {
            LOGGER.debug("Cannot build the recorded request for {}: {}", url, e.getMessage());
            return null;
        }
    }

    /**
     * Applies the host gate the crawl kept to a request sent on the user's authority: a host the
     * crawl stopped is not sent to, and a wait it asked for (Retry-After, the pace after a 429) is
     * waited out, unless {@link #stop()} is called meanwhile.
     *
     * @return why the request is not sent, or {@code null} to send it.
     */
    private String awaitObservedGate(CanonicalUrl url) {
        HostGate gate = gates.get(url.getOrigin());
        if (gate == null) {
            return null;
        }
        if (gate.stopped) {
            return "the host was stopped during the crawl (no answer, or a wait over the cap)";
        }
        while (gate.notBefore > clock.millis()
                || (gate.rate > 0 && gate.nextSlot > clock.millis())) {
            if (sendStopRequested) {
                return "stopped";
            }
            long until = Math.max(gate.notBefore, gate.rate > 0 ? gate.nextSlot : 0);
            try {
                clock.sleep(Math.max(1, Math.min(until - clock.millis(), MAX_WAIT_SLICE_MILLIS)));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return "stopped";
            }
        }
        if (sendStopRequested) {
            return "stopped";
        }
        if (gate.rate > 0) {
            long now = clock.millis();
            gate.nextSlot = now + (long) Math.ceil(1000.0 / currentRate(gate, now));
        }
        return null;
    }

    private static Evidence.Authorised notSent(Evidence.Observed o, String why) {
        return new Evidence.Authorised(o.id(), false, -1, 0, "not sent: " + why);
    }

    private String parentUrl(long parentId) {
        return parentId < 0 ? "" : evidence.urlOf(parentId);
    }

    private void gap(String kind, String identity, String target, String reason) {
        evidence.gap(kind, identity, target, reason);
        stats.accept(STAT_GAPS);
    }

    private final Set<String> gapsOnce = new HashSet<>();

    /**
     * Script routes under one prefix that all answered 404 before the rest are not sent. Scripts
     * name routes relative to an API root the crawl cannot see (WordPress's /wp/v2/posts lives
     * under /wp-json/): on a real WordPress crawl 139 of 233 404s were under /wp/v2/.
     */
    static final int DEAD_PREFIX_MISSES = 8;

    /** How many routes held under a dead prefix are tried at the end of an identity's crawl. */
    static final int HELD_ROUTE_PROBES = 2;

    /**
     * The completion of sampled templates may queue as many requests as the identity's crawl sent
     * before it, and at least this many.
     */
    static final int COMPLETION_FLOOR = 100;

    /** At most this many sampled instances are kept for the completion per identity. */
    static final int MAX_SAMPLED = 20_000;

    /** An instance sampling left out, with the cap that left it out. */
    private record Sampled(Lead lead, String reason, String gapTarget) {}

    /** A page fetched: its template, its path family and its query parameter names. */
    private record Page(String template, String family, Set<String> params) {}

    private static Set<String> paramNames(CanonicalUrl url) {
        Set<String> names = new HashSet<>();
        for (CanonicalUrl.Param p : url.getParams()) {
            names.add(p.name());
        }
        return names;
    }

    /**
     * The prefix of a route: its origin and first two path segments ({@code /wp/v2/}), or {@code
     * null} for a route with fewer (a one-segment prefix such as /api/ is too broad to give up) and
     * for a file name with an extension.
     */
    static String scriptPrefix(CanonicalUrl url) {
        String[] segments = url.getPath().split("/", -1);
        if (segments.length < 4 || segments[1].isEmpty() || segments[2].isEmpty()) {
            return null;
        }
        if (segments[segments.length - 1].contains(".")) {
            // A file (/wp-includes/js/codemirror/csslint.js) exists or not on its own; only
            // routes named by a script are given up together.
            return null;
        }
        return url.getOrigin() + "/" + segments[1] + "/" + segments[2] + "/";
    }

    /**
     * The origin and first two path segments of any URL ({@code /wp/v2/}), file or not, or {@code
     * null} with fewer segments: anything that answers there shows the prefix is not dead.
     */
    static String routePrefix(CanonicalUrl url) {
        String[] segments = url.getPath().split("/", -1);
        if (segments.length < 4 || segments[1].isEmpty() || segments[2].isEmpty()) {
            return null;
        }
        return url.getOrigin() + "/" + segments[1] + "/" + segments[2] + "/";
    }

    private void countScriptRoute(IdentityCrawl ic, Lead lead, int status) {
        boolean miss = status == 404 || status == 410;
        String scriptPrefix =
                Lead.SOURCE_JS.equals(lead.source) && !lead.isForm()
                        ? scriptPrefix(lead.url)
                        : null;
        if (scriptPrefix != null) {
            ic.scriptPrefixes.computeIfAbsent(scriptPrefix, k -> new int[2])[miss ? 0 : 1]++;
        }
        if (miss) {
            return;
        }
        // Anything that answers under a prefix (a link, a form, a file, a route) shows it is not
        // dead: it is not given up, and the routes held there are sent after all.
        String prefix = routePrefix(lead.url);
        if (prefix == null) {
            return;
        }
        if (scriptPrefix == null) {
            ic.scriptPrefixes.computeIfAbsent(prefix, k -> new int[2])[1]++;
        }
        List<Lead> held = ic.heldScriptRoutes.remove(prefix);
        if (held != null) {
            for (Lead l : held) {
                ic.frontier.putBack(l);
            }
        }
    }

    /** The prefix of a script route whose routes so far all answered 404; else {@code null}. */
    private static String deadScriptPrefix(IdentityCrawl ic, Lead lead) {
        if (!Lead.SOURCE_JS.equals(lead.source) || lead.isForm()) {
            return null;
        }
        String prefix = scriptPrefix(lead.url);
        int[] counts = prefix == null ? null : ic.scriptPrefixes.get(prefix);
        return counts != null && counts[0] >= DEAD_PREFIX_MISSES && counts[1] == 0 ? prefix : null;
    }

    private void gapOnce(String kind, String identity, String target, String reason) {
        String key = kind + identity + target + reason;
        if (gapsOnce.contains(key) || gapsOnce.size() >= recordCap) {
            // At the cap the gap is still counted (the evidence keeps a count for each kind).
            if (!gapsOnce.contains(key)) {
                gap(kind, identity, target, reason);
            }
            return;
        }
        if (gapsOnce.add(key)) {
            gap(kind, identity, target, reason);
        }
    }

    private static String sanitize(String reference) {
        String r = reference.length() > 200 ? reference.substring(0, 200) : reference;
        return r.replaceAll("[\\r\\n\\t]", "");
    }

    private boolean atCap(IdentityCrawl ic, Lead lead) {
        TemplateLearner.Stats st = ic.learner.stats(lead.method, lead.url, lead.bodySignature);
        if (st.fetched() >= config.getTemplateCap()
                || st.noNewShapeRun() >= config.getNoNewShapeStop()) {
            return true;
        }
        String f = familyKey(lead);
        PathFamily fam = f == null ? null : ic.families.get(f);
        return fam != null
                && (fam.fetched >= config.getTemplateCap() * 3
                        || fam.noNovelty >= config.getNoNewShapeStop());
    }

    private void sampledOutLast(IdentityCrawl ic, Sampled sampled) {
        String reason =
                sampled.reason() + (ic.completionLeft == 0 ? " (completion budget used)" : "");
        if (sampled.gapTarget() == null) {
            unexplored(ic, sampled.lead(), reason, "cap");
        } else {
            unexplored(ic, sampled.lead(), reason, "cap", sampled.gapTarget());
        }
    }

    private void drainUnexplored(IdentityCrawl ic) {
        for (Map.Entry<String, List<Lead>> held : ic.heldScriptRoutes.entrySet()) {
            gap(
                    "cap",
                    ic.name(),
                    held.getKey(),
                    "script routes here: the first "
                            + DEAD_PREFIX_MISSES
                            + " answered 404 and nothing under the prefix answered otherwise"
                            + (ic.probedPrefixes.contains(held.getKey())
                                    ? " (" + HELD_ROUTE_PROBES + " more tried at the end)"
                                    : "")
                            + ", "
                            + held.getValue().size()
                            + " not sent");
            for (Lead lead : held.getValue()) {
                unexplored(ic, lead, "script routes here answer 404", null);
            }
        }
        ic.heldScriptRoutes.clear();
        for (Sampled sampled : ic.sampled) {
            sampledOutLast(ic, sampled);
        }
        ic.sampled.clear();
        List<Lead> left = ic.frontier.drain();
        if (left.isEmpty()) {
            return;
        }
        String reason =
                ic.aborted
                        ? "identity stopped"
                        : stopReason != null
                                ? "budget: " + stopReason.getApiName()
                                : ic.shareSpent ? "budget: identity share used" : "not reached";
        // One gap per template, so each trap names itself even when a budget ended the crawl;
        // a template already at a cap is recorded as that cap.
        Map<String, Integer> perTemplate = new LinkedHashMap<>();
        Map<String, Boolean> capped = new HashMap<>();
        for (Lead lead : left) {
            unexplored(ic, lead, reason, null);
            String f = familyKey(lead);
            String t = f != null ? f : templateKey(ic, lead);
            perTemplate.merge(t, 1, Integer::sum);
            capped.computeIfAbsent(t, k -> atCap(ic, lead));
        }
        int listed = 0;
        int rest = 0;
        for (Map.Entry<String, Integer> e : perTemplate.entrySet()) {
            if (listed++ >= 300) {
                rest += e.getValue();
                continue;
            }
            boolean cap = capped.get(e.getKey());
            gap(
                    cap ? "cap" : "budget",
                    ic.name(),
                    e.getKey(),
                    e.getValue()
                            + " leads not fetched ("
                            + (cap ? "template at its cap" : reason)
                            + ")");
        }
        if (rest > 0) {
            gap(
                    "budget",
                    ic.name(),
                    start.getOrigin(),
                    rest + " more leads not fetched (" + reason + ")");
        }
    }

    // ---------------------------------------------------------------- access matrix

    private void accessMatrix() throws InterruptedException {
        if (identities.size() < 2) {
            return;
        }
        // Outcomes from the crawls themselves need no request.
        Map<String, IdentityCrawl> crawls = new LinkedHashMap<>();
        for (IdentityCrawl ic : finishedCrawls) {
            crawls.put(ic.name(), ic);
            // The matrix pass gets what is left of the whole budget.
            ic.requestLimit = config.getMaxRequests();
            ic.deadline = config.getMaxDurationMillis();
            ic.shareSpent = false;
        }
        int missing = 0;
        for (Route route : new ArrayList<>(routes.values())) {
            for (Identity identity : identities) {
                IdentityCrawl ic = crawls.get(identity.getName());
                if (ic == null) {
                    continue;
                }
                Object outcome = ic.outcomes.get(route.url.getDedupKey());
                String routeKey = "GET " + route.url.getDedupKey();
                if (outcome == null
                        && (crawls.values().stream().anyMatch(c -> c.endSession.contains(routeKey))
                                || refusedGets.containsKey(route.url.getDedupKey())
                                || !classifier.classifyLink("GET", route.url, "", "").allowed())) {
                    // Never replay what ended any identity's session, what is not a read, or
                    // what the crawl refused where another identity found it (a link labelled
                    // Delete, one behind a confirm()): the matrix asks for the URL alone, and
                    // would not see what made it an action there.
                    gap(
                            "risk",
                            ic.name(),
                            "GET " + route.url.getRequestUrl(),
                            "access matrix: not requested (ends the session or not a read)");
                    continue;
                }
                if (outcome == null) {
                    if (ic.aborted || stopReason != null || !checkLimits()) {
                        missing++;
                        continue;
                    }
                    waitWhilePaused();
                    outcome = matrixRequest(ic, route);
                    if (outcome == null) {
                        missing++;
                        continue;
                    }
                    ic.outcomes.put(route.url.getDedupKey(), outcome);
                }
                String cell =
                        outcome instanceof Shape
                                ? (route.shape.isNearDuplicate(
                                                (Shape) outcome, config.getSimhashThreshold())
                                        ? "same"
                                        : "different")
                                : (String) outcome;
                evidence.accessCell("GET", route.url.getRequestUrl(), identity.getName(), cell);
            }
        }
        if (missing > 0) {
            gap("budget", "", start.getOrigin(), missing + " access matrix cells not requested");
        }
    }

    private final List<IdentityCrawl> finishedCrawls = new ArrayList<>();

    /** For tests: the leads taken out of the identities' frontiers in all. */
    int frontierPolls() {
        int n = 0;
        for (IdentityCrawl ic : finishedCrawls) {
            n += ic.frontier.polls;
        }
        return n;
    }

    /**
     * Signs the identity in again for the access matrix, as the crawl does: within the identity's
     * limit of sign-ins (a session that keeps ending stops it), and counted against the request
     * budget.
     *
     * @return whether the identity is signed in again.
     */
    private boolean matrixSignIn(IdentityCrawl ic, Route route) {
        stats.accept(STAT_SIGNIN_LOST);
        sessionLostCount.incrementAndGet();
        if (reauthLimitReached(ic, route.url.getRequestUrl())) {
            return false;
        }
        reauthentications.incrementAndGet();
        ic.reauths++;
        requests.incrementAndGet();
        boolean again = ic.identity.reauthenticate();
        ic.epoch++;
        if (again) {
            stats.accept(STAT_SIGNIN_RECOVERED);
            return true;
        }
        gap(
                "error",
                ic.name(),
                route.url.getRequestUrl(),
                "access matrix: re-authentication failed");
        return false;
    }

    /**
     * Requests a route once as an identity that never fetched it.
     *
     * @return one of same, different, denied, signin, notfound, error; {@code null} if no budget.
     */
    private String matrixRequest(IdentityCrawl ic, Route route) throws InterruptedException {
        Lead lead = Lead.get(route.url, Lead.SOURCE_ACCESS_MATRIX, -1, 0, "access matrix", "");
        int signIns = 0;
        int throttles = 0;
        int timeouts = 0;
        while (true) {
            // The same politeness as the crawl: host gate, Retry-After, timeout back-off.
            HostGate gate = gate(route.url);
            if (gate.stopped) {
                return "error";
            }
            while (gate.notBefore > clock.millis()
                    || (gate.rate > 0 && gate.nextSlot > clock.millis())) {
                if (stopRequested || !checkLimits()) {
                    return null;
                }
                long until = Math.max(gate.notBefore, gate.rate > 0 ? gate.nextSlot : 0);
                clock.sleep(Math.max(1, Math.min(until - clock.millis(), MAX_WAIT_SLICE_MILLIS)));
            }
            if (gate.rate > 0) {
                long now = clock.millis();
                gate.nextSlot = now + (long) Math.ceil(1000.0 / currentRate(gate, now));
            }
            if (urlTimeouts.getOrDefault(route.url.getDedupKey(), 0) >= MAX_URL_TIMEOUTS) {
                gapOnce(
                        "error",
                        ic.name(),
                        route.url.getRequestUrl(),
                        "timed out " + MAX_URL_TIMEOUTS + " times: not sent again");
                return "error";
            }
            Fetch f = sendNow(ic, getMessage(route.url, null));
            if (f.noBudget) {
                return null;
            }
            if (f.timeout) {
                urlTimeouts.merge(route.url.getDedupKey(), 1, Integer::sum);
                gate.consecutiveTimeouts++;
                if (gate.consecutiveTimeouts >= config.getMaxConsecutiveTimeouts()) {
                    if (!gate.stopped) {
                        gate.stopped = true;
                        gap(
                                "unreachable",
                                ic.name(),
                                route.url.getOrigin(),
                                gate.consecutiveTimeouts + " timeouts in a row: host stopped");
                    }
                    return "error";
                }
                gate.notBefore =
                        clock.millis()
                                + Math.min(
                                        MAX_TIMEOUT_BACKOFF_MILLIS,
                                        1000L << Math.min(gate.consecutiveTimeouts - 1, 20));
                if (timeouts++ >= MAX_TIMEOUT_RETRIES) {
                    return "error";
                }
                continue;
            }
            if (!f.ok()) {
                return "error";
            }
            gate.consecutiveTimeouts = 0;
            HttpMessage msg = f.msg;
            if (isThrottled(msg)) {
                if (msg.getResponseHeader().getStatusCode() == 429) {
                    slowDown(gate, msg);
                }
                long wait =
                        retryAfterMillis(
                                msg.getResponseHeader().getHeader("Retry-After"),
                                clock.wallMillis());
                if (wait < 0) {
                    gate.throttleBackoff =
                            gate.throttleBackoff == 0
                                    ? 1000
                                    : Math.min(gate.throttleBackoff * 2, 60_000);
                    wait = gate.throttleBackoff;
                }
                if (wait > config.getRetryAfterCapSeconds() * 1000L) {
                    if (!gate.stopped) {
                        gate.stopped = true;
                        gap(
                                "unreachable",
                                ic.name(),
                                route.url.getOrigin(),
                                "asked to wait "
                                        + (wait / 1000)
                                        + " s, over the cap: host stopped");
                    }
                    return "error";
                }
                gate.notBefore = Math.max(gate.notBefore, clock.millis() + wait);
                if (throttles++ >= MAX_THROTTLE_RETRIES) {
                    return "error";
                }
                continue;
            }
            gate.throttleBackoff = 0;
            int status = msg.getResponseHeader().getStatusCode();
            HtmlPage html = parseHtml(msg);
            CanonicalUrl location = location(route.url, msg);
            boolean signIn =
                    !ic.identity.isGuest() && looksLikeSignIn(msg, html, location, route.url);
            if (!ic.identity.isGuest()
                    && signIns == 0
                    && !signIn
                    && ic.identity.verify(msg) == Identity.Verdict.SIGNED_OUT) {
                // The page says signed out: if the anchor agrees, the session ended during the
                // matrix and this replay is the guest's view, not the identity's.
                signIns++;
                if (checkSession(ic, msg, html, location) == SessionState.LOST) {
                    if (matrixSignIn(ic, route)) {
                        continue;
                    }
                    node(ic, lead, f, null, null, false, "session lost");
                    return "error";
                }
            }
            if (signIn) {
                if (signIns++ == 0 && checkSession(ic, msg, html, location) == SessionState.LOST) {
                    if (matrixSignIn(ic, route)) {
                        continue;
                    }
                    // B6: the cell is not a sign-in page of the route, it is a failed sign-in.
                    node(ic, lead, f, null, null, false, "re-authentication failed");
                    return "error";
                }
                node(ic, lead, f, null, null, false, "sign-in page");
                return "signin";
            }
            if (status == 401 || status == 403) {
                node(ic, lead, f, null, null, false, "denied");
                return "denied";
            }
            if (status >= 300 && status < 400) {
                if (location != null && isSignInUrl(location)) {
                    node(ic, lead, f, null, null, false, "redirected to sign-in");
                    return "signin";
                }
                Shape redirectShape = shape(route.url, msg, html);
                node(ic, lead, f, null, redirectShape, true, "");
                return route.shape.isNearDuplicate(redirectShape, config.getSimhashThreshold())
                        ? "same"
                        : "different";
            }
            if (status == 404 || status == 410) {
                node(ic, lead, f, null, null, false, "not-found");
                return "notfound";
            }
            if (status >= 400) {
                node(ic, lead, f, null, null, false, "status " + status);
                return "error";
            }
            Shape shape = shape(route.url, msg, html);
            if (isSoftNotFound(ic, route.url, msg, false)) {
                node(ic, lead, f, null, shape, false, "soft-404");
                return "notfound";
            }
            String tKey = ic.learner.templateKey("GET", route.url, "");
            node(ic, lead, f, tKey, shape, true, "");
            return route.shape.isNearDuplicate(shape, config.getSimhashThreshold())
                    ? "same"
                    : "different";
        }
    }
}
