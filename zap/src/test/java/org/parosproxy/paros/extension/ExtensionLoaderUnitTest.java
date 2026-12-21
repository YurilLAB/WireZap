/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2021 The ZAP Development Team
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
package org.parosproxy.paros.extension;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.view.View;

/** Unit test for {@link ExtensionLoader}. */
class ExtensionLoaderUnitTest {

    private Model model;
    private ExtensionLoader extensionLoader;

    @BeforeEach
    void setUp() {
        model = mock(Model.class);
        extensionLoader = new ExtensionLoader(model, null);

        Control.initSingletonForTesting(model, extensionLoader);
    }

    @Test
    void shouldNotSetViewToExtensionAdaptorWhenStartLifeCycleWithoutView() throws Exception {
        // Given
        ExtensionAdaptor extension = mock(ExtensionAdaptor.class);
        extensionLoader.addExtension(extension);
        // When
        extensionLoader.startLifeCycle();
        // Then
        verify(extension, times(0)).setView(any());
    }

    @Test
    void shouldSetViewToExtensionAdaptorWhenStartLifeCycleWithView() throws Exception {
        // Given
        View view = mock(View.class);
        extensionLoader = new ExtensionLoader(model, view);
        ExtensionAdaptor extension = mock(ExtensionAdaptor.class);
        extensionLoader.addExtension(extension);
        // When
        extensionLoader.startLifeCycle();
        // Then
        verify(extension).setView(view);
    }

    @Test
    void shouldNotInitViewWhenStartingExtensionWithoutView() throws Exception {
        // Given
        Extension extension = mock(Extension.class);
        // When
        extensionLoader.startLifeCycle(extension);
        // Then
        verify(extension, times(0)).initView(any());
    }

    @Test
    void shouldSetViewToExtensionAdaptorWhenStartingExtensionWithView() throws Exception {
        // Given
        View view = mock(View.class);
        extensionLoader = new ExtensionLoader(model, view);
        ExtensionAdaptor extension = mock(ExtensionAdaptor.class);
        // When
        extensionLoader.startLifeCycle(extension);
        // Then
        verify(extension).setView(view);
    }

    @Test
    void shouldInitViewWhenStartingExtensionWithView() throws Exception {
        // Given
        View view = mock(View.class);
        extensionLoader = new ExtensionLoader(model, view);
        Extension extension = mock(Extension.class);
        // When
        extensionLoader.startLifeCycle(extension);
        // Then
        verify(extension).initView(view);
    }

    @Test
    void shouldStopExtensionWhenRemoved() {
        // Given
        Extension extension = mock(Extension.class);
        extensionLoader.addExtension(extension);
        // When
        extensionLoader.removeExtension(extension);
        // Then
        verify(extension).stop();
    }

    @Test
    void shouldDestroyExtensionWhenRemoved() {
        // Given
        Extension extension = mock(Extension.class);
        extensionLoader.addExtension(extension);
        // When
        extensionLoader.removeExtension(extension);
        // Then
        verify(extension).destroy();
    }

    @Test
    void shouldStopBeforeDestroyExtensionWhenRemoved() {
        // Given
        Extension extension = mock(Extension.class);
        extensionLoader.addExtension(extension);
        InOrder inOrder = inOrder(extension);
        // When
        extensionLoader.removeExtension(extension);
        // Then
        inOrder.verify(extension).stop();
        inOrder.verify(extension).destroy();
    }

    @Test
    void shouldGetUnsavedResourcesFromExtensions() {
        // Given
        Extension extensionA = mock(Extension.class);
        given(extensionA.getUnsavedResources()).willReturn(Arrays.asList("Resource A"));
        extensionLoader.addExtension(extensionA);
        Extension extensionB = mock(Extension.class);
        given(extensionB.getUnsavedResources()).willReturn(null);
        extensionLoader.addExtension(extensionB);
        Extension extensionC = mock(Extension.class);
        given(extensionC.getUnsavedResources()).willReturn(Arrays.asList("Resource C"));
        extensionLoader.addExtension(extensionC);
        // When
        List<String> resources = extensionLoader.getUnsavedResources();
        // Then
        assertThat(resources, contains("Resource A", "Resource C"));
    }

    @Test
    void shouldGetUnsavedResourcesFromExtensionsWhileHandlingErrors() {
        // Given
        Extension extensionA = mock(Extension.class);
        given(extensionA.getUnsavedResources()).willAnswer(this::throwThrowable);
        extensionLoader.addExtension(extensionA);
        Extension extensionB = mock(Extension.class);
        given(extensionB.getUnsavedResources()).willReturn(null);
        extensionLoader.addExtension(extensionB);
        Extension extensionC = mock(Extension.class);
        given(extensionC.getUnsavedResources()).willReturn(Arrays.asList("Resource C"));
        extensionLoader.addExtension(extensionC);
        // When
        List<String> resources = extensionLoader.getUnsavedResources();
        // Then
        assertThat(resources, contains("Resource C"));
    }

    @Test
    void shouldGetActiveActionsFromExtensions() {
        // Given
        Extension extensionA = mock(Extension.class);
        given(extensionA.getActiveActions()).willReturn(Arrays.asList("Action A"));
        extensionLoader.addExtension(extensionA);
        Extension extensionB = mock(Extension.class);
        given(extensionB.getActiveActions()).willReturn(null);
        extensionLoader.addExtension(extensionB);
        Extension extensionC = mock(Extension.class);
        given(extensionC.getActiveActions()).willReturn(Arrays.asList("Action C"));
        extensionLoader.addExtension(extensionC);
        // When
        List<String> resources = extensionLoader.getActiveActions();
        // Then
        assertThat(resources, contains("Action A", "Action C"));
    }

    @Test
    void shouldGetActiveActionsFromExtensionsWhileHandlingErrors() {
        // Given
        Extension extensionA = mock(Extension.class);
        given(extensionA.getActiveActions()).willAnswer(this::throwThrowable);
        extensionLoader.addExtension(extensionA);
        Extension extensionB = mock(Extension.class);
        given(extensionB.getActiveActions()).willReturn(null);
        extensionLoader.addExtension(extensionB);
        Extension extensionC = mock(Extension.class);
        given(extensionC.getActiveActions()).willReturn(Arrays.asList("Action C"));
        extensionLoader.addExtension(extensionC);
        // When
        List<String> actions = extensionLoader.getActiveActions();
        // Then
        assertThat(actions, contains("Action C"));
    }

    @Test
    void shouldGroupEachExtensionsWireZapMenuItemsBetweenSeparators() {
        // Given
        javax.swing.JMenu menu = new javax.swing.JMenu();
        javax.swing.JMenuItem spider = new javax.swing.JMenuItem("spider");
        javax.swing.JMenuItem results = new javax.swing.JMenuItem("results");
        javax.swing.JMenuItem review = new javax.swing.JMenuItem("review");
        javax.swing.JMenuItem walkthrough = new javax.swing.JMenuItem("walkthrough");
        // When
        ExtensionLoader.addWireZapMenuItems(menu, List.of(spider, results));
        ExtensionLoader.addWireZapMenuItems(menu, List.of());
        ExtensionLoader.addWireZapMenuItems(menu, Arrays.asList(null, review));
        ExtensionLoader.addWireZapMenuItems(menu, List.of(walkthrough));
        // Then
        assertThat(
                menuText(menu), contains("spider", "results", "-", "review", "-", "walkthrough"));
    }

    @Test
    void shouldRemoveWireZapMenuItemsWithoutLeavingSeparatorsAtTheEdgesOrTogether() {
        // Given
        javax.swing.JMenu menu = new javax.swing.JMenu();
        javax.swing.JMenuItem spider = new javax.swing.JMenuItem("spider");
        javax.swing.JMenuItem review = new javax.swing.JMenuItem("review");
        javax.swing.JMenuItem walkthrough = new javax.swing.JMenuItem("walkthrough");
        ExtensionLoader.addWireZapMenuItems(menu, List.of(spider));
        ExtensionLoader.addWireZapMenuItems(menu, List.of(review));
        ExtensionLoader.addWireZapMenuItems(menu, List.of(walkthrough));
        // When / Then
        ExtensionLoader.removeWireZapMenuItems(menu, List.of(review));
        assertThat(menuText(menu), contains("spider", "-", "walkthrough"));
        ExtensionLoader.removeWireZapMenuItems(menu, List.of(spider));
        assertThat(menuText(menu), contains("walkthrough"));
        ExtensionLoader.removeWireZapMenuItems(menu, List.of(walkthrough));
        assertThat(menuText(menu), org.hamcrest.Matchers.empty());
    }

    @Test
    void shouldKeepTheWireZapMenuItemsAHookAdds() {
        // Given
        ExtensionHookMenu hookMenu = new ExtensionHookMenu();
        org.zaproxy.zap.view.ZapMenuItem item =
                new org.zaproxy.zap.view.ZapMenuItem("wirezap.test", "Test", null);
        // When
        hookMenu.addWireZapMenuItem(item);
        javax.swing.JMenu help = new javax.swing.JMenu("WireZap Help");
        hookMenu.addWireZapSubMenu(help);
        // Then the sub-menu follows the item, in the order added
        assertThat(hookMenu.getWireZapMenus(), contains(item, help));
        assertThat(new ExtensionHookMenu().getWireZapMenus(), org.hamcrest.Matchers.empty());
    }

    @Test
    void destroysNoExtensionWhilePassiveScanRulesAreStillRunning() {
        // Given: a passive scan rule that runs on for 300 ms, and an extension listed before the
        // passive scan whose destroy closes what such a rule uses, as the Params add-on closed its
        // database while its rule wrote to it (the two threads deadlocked).
        RunningRule rule = new RunningRule(300);
        org.zaproxy.zap.extension.pscan.ExtensionPassiveScan passiveScan =
                new org.zaproxy.zap.extension.pscan.ExtensionPassiveScan();
        passiveScan.setPassiveController(rule);
        List<Integer> runningAtDestroy = new java.util.ArrayList<>();
        ExtensionAdaptor closing =
                new ExtensionAdaptor("closing") {
                    @Override
                    public void destroy() {
                        runningAtDestroy.add(rule.getRecordsToScan());
                    }
                };
        extensionLoader.addExtension(closing);
        extensionLoader.addExtension(passiveScan);
        // When
        extensionLoader.destroyAllExtension();
        // Then: the queue was emptied and the rule had ended before any destroy.
        assertThat(runningAtDestroy, contains(0));
        assertThat(rule.cleared > 0, org.hamcrest.Matchers.is(true));
    }

    /** A passive scan with records queued and one rule running until a time. */
    static final class RunningRule implements org.zaproxy.zap.extension.pscan.PassiveController {
        private final long endsAt;
        volatile int queued = 5;
        volatile int cleared;

        RunningRule(long millis) {
            endsAt = System.nanoTime() + millis * 1_000_000;
        }

        @Override
        public int getRecordsToScan() {
            return queued + (System.nanoTime() - endsAt < 0 ? 1 : 0);
        }

        @Override
        public void clearQueue() {
            queued = 0;
            cleared++;
        }
    }

    private static List<String> menuText(javax.swing.JMenu menu) {
        List<String> text = new java.util.ArrayList<>();
        for (java.awt.Component c : menu.getMenuComponents()) {
            text.add(c instanceof javax.swing.JMenuItem item ? item.getText() : "-");
        }
        return text;
    }

    private <T> T throwThrowable(T arg) throws Throwable {
        throw new Throwable();
    }
}
