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
package org.zaproxy.zap.session;

import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.apache.commons.httpclient.Cookie;
import org.apache.commons.httpclient.HttpState;

/**
 * The cookie state of a web session shared by many threads (an active scan's rule threads, a
 * spider's), safe against the way the HTTP sender writes answers back.
 *
 * <p>For each request the network add-on copies the session's cookies ({@link #getCookies()}),
 * sends the request with the copy, then writes the copy back: {@link #clearCookies()} and one
 * {@link #addCookie(Cookie)} for each cookie it holds after the answer. On a plain {@link
 * HttpState} another thread that copies the cookies between the clear and the re-adds gets none:
 * its request goes without the session cookie, and its own write-back then deletes the session
 * cookie for every thread until an older copy puts it back. An old copy can also put an old value
 * back over a newer one (last write wins).
 *
 * <p>This state makes a thread's write-back a change relative to what the same thread read:
 *
 * <ul>
 *   <li>{@code clearCookies()} after a read on the same thread empties nothing: no thread ever sees
 *       the cookies missing;
 *   <li>a cookie added back unchanged since that read is skipped, so it never overwrites a value
 *       another thread set meanwhile; a new or changed cookie (the answer set it) is applied;
 *   <li>a cookie the thread read and did not add back (the answer deleted it, or it expired) is
 *       removed when the send ends ({@link #finishWriteBack()}), or else at the thread's next read,
 *       and only if nobody changed it since;
 *   <li>a write-back of a request sent with another session's cookies (the user signed in again
 *       while it was in flight) is ignored: those cookies belong to the old session.
 * </ul>
 *
 * A clear on a thread that read no session state, and {@link #clear()}, empty the state at once.
 *
 * @since 2.18.0
 */
public class SessionHttpState extends HttpState {

    /** What a thread last read, from which session state, and the write-back it is making. */
    private static final class Read {
        final SessionHttpState owner;
        final Map<Key, Cookie> cookies;
        final Set<Key> addedBack = new HashSet<>();

        /** The state being written back to, once the thread cleared one after this read. */
        SessionHttpState replacing;

        Read(SessionHttpState owner, Cookie[] cookies) {
            this.owner = owner;
            this.cookies = new HashMap<>();
            for (Cookie c : cookies) {
                this.cookies.put(new Key(c), copy(c));
            }
        }
    }

    /** A cookie's identity, as {@link Cookie#equals(Object)}: name, domain (any case), path. */
    private record Key(String name, String domain, String path) {
        Key(Cookie c) {
            this(
                    c.getName(),
                    c.getDomain() == null ? null : c.getDomain().toLowerCase(Locale.ROOT),
                    c.getPath());
        }
    }

    private static final ThreadLocal<Read> LAST_READ = new ThreadLocal<>();

    /**
     * {@inheritDoc}
     *
     * <p>Also records the cookies as this thread's read, after finishing the thread's previous
     * write-back (its deletions).
     */
    @Override
    public Cookie[] getCookies() {
        finishWriteBack();
        Cookie[] cookies;
        synchronized (this) {
            cookies = super.getCookies();
            LAST_READ.set(new Read(this, cookies));
        }
        return cookies;
    }

    @Override
    public synchronized void clearCookies() {
        Read read = LAST_READ.get();
        if (read == null || read.replacing != null) {
            // Not a write-back after a read: an explicit clear.
            super.clearCookies();
            return;
        }
        read.replacing = this;
    }

    @Override
    public synchronized void addCookie(Cookie cookie) {
        Read read = LAST_READ.get();
        if (cookie == null || read == null || read.replacing != this) {
            super.addCookie(cookie);
            return;
        }
        if (read.owner != this) {
            // The request was sent with another session's cookies.
            return;
        }
        Key key = new Key(cookie);
        read.addedBack.add(key);
        Cookie before = read.cookies.get(key);
        if (before != null && same(before, cookie)) {
            return;
        }
        super.addCookie(cookie);
    }

    @Override
    public void clear() {
        Read read = LAST_READ.get();
        if (read != null && (read.owner == this || read.replacing == this)) {
            LAST_READ.remove();
        }
        synchronized (this) {
            super.clearCookies();
            clearCredentials();
            clearProxyCredentials();
        }
    }

    /**
     * Finishes the calling thread's last write-back: removes the cookies it read and did not add
     * back, where nobody changed them since. {@code HttpSender} calls it when each send ends, once
     * the sender has written the answer's cookies back, so a thread that never sends again (an
     * active scan task's thread ends with its task) still applies the cookies its last answer
     * deleted. The thread's next read calls it too, for senders that do not.
     */
    public static void finishWriteBack() {
        Read read = LAST_READ.get();
        if (read == null) {
            return;
        }
        LAST_READ.remove();
        if (read.replacing == null || read.replacing != read.owner) {
            return;
        }
        read.owner.removeUnchanged(read);
    }

    private synchronized void removeUnchanged(Read read) {
        for (Map.Entry<Key, Cookie> entry : read.cookies.entrySet()) {
            if (read.addedBack.contains(entry.getKey())) {
                continue;
            }
            for (Cookie current : super.getCookies()) {
                if (new Key(current).equals(entry.getKey()) && same(current, entry.getValue())) {
                    Cookie expired = copy(current);
                    expired.setExpiryDate(new Date(0));
                    // HttpState removes the equal cookie and does not keep an expired one.
                    super.addCookie(expired);
                    break;
                }
            }
        }
    }

    private static boolean same(Cookie a, Cookie b) {
        return Objects.equals(a.getValue(), b.getValue())
                && Objects.equals(a.getExpiryDate(), b.getExpiryDate())
                && a.getSecure() == b.getSecure();
    }

    private static Cookie copy(Cookie c) {
        Cookie copy =
                new Cookie(
                        c.getDomain(),
                        c.getName(),
                        c.getValue(),
                        c.getPath(),
                        c.getExpiryDate(),
                        c.getSecure());
        copy.setDomainAttributeSpecified(c.isDomainAttributeSpecified());
        copy.setPathAttributeSpecified(c.isPathAttributeSpecified());
        return copy;
    }
}
