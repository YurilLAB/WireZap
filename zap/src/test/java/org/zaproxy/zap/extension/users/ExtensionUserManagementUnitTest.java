/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
package org.zaproxy.zap.extension.users;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Session;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.I18N;

/** Unit test for {@link ExtensionUserManagement}. */
class ExtensionUserManagementUnitTest extends WithConfigsTest {

    private static final int CONTEXT_ID = 1;

    private ExtensionUserManagement extension;

    @BeforeEach
    void setup() {
        Constant.messages = mock(I18N.class);

        extension = new ExtensionUserManagement();
    }

    @Test
    void shouldClearUsersWhenSessionIsAboutToChange() {
        // Given
        SessionChangedListener listener = hookAndGetSessionListener();
        extension.getContextUserAuthManager(CONTEXT_ID).addUser(new User(CONTEXT_ID, "user"));
        // When
        listener.sessionAboutToChange(mock(Session.class));
        // Then
        assertThat(extension.getContextUserAuthManager(CONTEXT_ID).getUsers(), is(empty()));
    }

    @Test
    void shouldKeepUsersWhenSessionChanged() {
        // Given
        SessionChangedListener listener = hookAndGetSessionListener();
        extension.getContextUserAuthManager(CONTEXT_ID).addUser(new User(CONTEXT_ID, "user"));
        // When
        listener.sessionChanged(mock(Session.class));
        // Then
        assertThat(extension.getContextUserAuthManager(CONTEXT_ID).getUsers(), hasSize(1));
    }

    @Test
    void shouldKeepUsersWhenTheSessionIsSaved() {
        // Given: saving fires the change events for the same session, with the same id.
        SessionChangedListener listener = hookAndGetSessionListener();
        User user = new User(CONTEXT_ID, "user");
        extension.getContextUserAuthManager(CONTEXT_ID).addUser(user);
        Session session = session(42L, CONTEXT_ID);
        // When
        listener.sessionAboutToChange(session);
        listener.sessionChanged(session);
        // Then
        assertThat(extension.getContextUserAuthManager(CONTEXT_ID).getUsers(), contains(user));
    }

    @Test
    void shouldDiscardUsersWhenAnotherSessionIsOpened() {
        // Given
        SessionChangedListener listener = hookAndGetSessionListener();
        extension.getContextUserAuthManager(CONTEXT_ID).addUser(new User(CONTEXT_ID, "user"));
        // When
        listener.sessionAboutToChange(session(42L, CONTEXT_ID));
        listener.sessionChanged(session(43L, CONTEXT_ID));
        // Then
        assertThat(extension.getContextUserAuthManager(CONTEXT_ID).getUsers(), is(empty()));
    }

    @Test
    void shouldDiscardUsersWhenTheSessionOpensAnotherFile() {
        // Given: opening a file keeps the Session object but reads its id from the file.
        SessionChangedListener listener = hookAndGetSessionListener();
        extension.getContextUserAuthManager(CONTEXT_ID).addUser(new User(CONTEXT_ID, "user"));
        Session session = session(42L, CONTEXT_ID);
        listener.sessionAboutToChange(session);
        given(session.getSessionId()).willReturn(43L);
        // When
        listener.sessionChanged(session);
        // Then
        assertThat(extension.getContextUserAuthManager(CONTEXT_ID).getUsers(), is(empty()));
    }

    @Test
    void shouldDiscardUsersWhenTheSessionIsDiscarded() {
        // Given
        SessionChangedListener listener = hookAndGetSessionListener();
        extension.getContextUserAuthManager(CONTEXT_ID).addUser(new User(CONTEXT_ID, "user"));
        // When
        listener.sessionAboutToChange(session(42L, CONTEXT_ID));
        listener.sessionChanged(null);
        // Then
        assertThat(extension.getContextUserAuthManager(CONTEXT_ID).getUsers(), is(empty()));
    }

    @Test
    void shouldNotKeepUsersOfAContextTheSavedSessionNoLongerHas() {
        // Given
        SessionChangedListener listener = hookAndGetSessionListener();
        extension.getContextUserAuthManager(CONTEXT_ID).addUser(new User(CONTEXT_ID, "user"));
        Session session = session(42L);
        // When
        listener.sessionAboutToChange(session);
        listener.sessionChanged(session);
        // Then
        assertThat(extension.getContextUserAuthManager(CONTEXT_ID).getUsers(), is(empty()));
    }

    @Test
    void shouldKeepUsersLoadedWhileTheSessionChanged() {
        // Given
        SessionChangedListener listener = hookAndGetSessionListener();
        extension.getContextUserAuthManager(CONTEXT_ID).addUser(new User(CONTEXT_ID, "old"));
        Session session = session(42L, CONTEXT_ID);
        listener.sessionAboutToChange(session);
        User loaded = new User(CONTEXT_ID, "loaded");
        extension.getContextUserAuthManager(CONTEXT_ID).addUser(loaded);
        // When
        listener.sessionChanged(session);
        // Then
        assertThat(extension.getContextUserAuthManager(CONTEXT_ID).getUsers(), contains(loaded));
    }

    private static Session session(long id, int... contextIds) {
        // Lenient: a path that discards the users never asks.
        Session session = mock(Session.class);
        lenient().when(session.getSessionId()).thenReturn(id);
        for (int contextId : contextIds) {
            lenient().when(session.getContext(contextId)).thenReturn(mock(Context.class));
        }
        return session;
    }

    private SessionChangedListener hookAndGetSessionListener() {
        ExtensionHook extensionHook = mock(ExtensionHook.class);
        extension.hook(extensionHook);
        ArgumentCaptor<SessionChangedListener> captor =
                ArgumentCaptor.forClass(SessionChangedListener.class);
        verify(extensionHook).addSessionListener(captor.capture());
        return captor.getValue();
    }
}
