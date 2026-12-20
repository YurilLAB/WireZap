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
import static org.hamcrest.Matchers.is;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.ScannerParam;
import org.parosproxy.paros.model.Session;
import org.zaproxy.zap.WithConfigsTest;
import org.zaproxy.zap.model.StructuralNode;
import org.zaproxy.zap.model.Target;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link ActiveScanController}. */
class ActiveScanControllerUnitTest extends WithConfigsTest {

    @Test
    void shouldKeepScanBrowsersFromTheScanExclusionsButNotFromTheGlobalOnes() {
        // Given: real messages, as the scan's table model keeps its column names for the JVM.
        Constant.messages = new I18N(Locale.ENGLISH);
        ExtensionActiveScan extension = mock(ExtensionActiveScan.class);
        ScannerParam scannerParam = new ScannerParam();
        scannerParam.load(new ZapXmlConfiguration());
        given(extension.getScannerParam()).willReturn(scannerParam);
        given(extension.getModel()).willReturn(model);
        given(extension.getExcludeList()).willReturn(List.of("https://clinic\\.test/admin/.*"));
        Session session = mock(Session.class);
        given(model.getSession()).willReturn(session);
        given(session.getExcludeFromScanRegexs())
                .willReturn(List.of("https://clinic\\.test/portal/sign-out.*"));
        given(session.getGlobalExcludeURLRegexs())
                .willReturn(List.of("https://clinic\\.test/press.*"));
        PolicyManager policyManager = mock(PolicyManager.class);
        given(extension.getPolicyManager()).willReturn(policyManager);
        given(policyManager.getDefaultScanPolicy()).willReturn(mock(ScanPolicy.class));
        ActiveScanController controller = new ActiveScanController(extension);
        // When
        int id = controller.startScan("scan", new Target(mock(StructuralNode.class)), null, null);
        ActiveScan scan = controller.getScan(id);
        try {
            // Then
            assertThat(
                    scan.isInBrowserExcludeList("https://clinic.test/portal/sign-out"), is(true));
            assertThat(scan.isInBrowserExcludeList("https://clinic.test/admin/reset"), is(true));
            assertThat(scan.isInBrowserExcludeList("https://clinic.test/press"), is(false));
            assertThat(scan.isInBrowserExcludeList("https://clinic.test/portal/"), is(false));
            // The scan itself still leaves out the globally excluded URLs.
            assertThat(scan.isInScope("https://clinic.test/press"), is(false));
            assertThat(scan.isInScope("https://clinic.test/portal/sign-out"), is(false));
        } finally {
            controller.stopScan(id);
        }
    }
}
