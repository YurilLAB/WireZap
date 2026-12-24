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
package org.zaproxy.zap.extension.api;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.withSettings;

import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.OptionsParam;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.utils.I18N;

/** Unit test for {@link CoreAPI}. */
class CoreAPIUnitTest {

    private ApiImplementor networkApi;
    private CoreAPI coreApi;

    @BeforeEach
    void setUp() {
        Model model = mock(Model.class, withSettings().strictness(Strictness.LENIENT));
        Model.setSingletonForTesting(model);
        Constant.messages = mock(I18N.class, withSettings().strictness(Strictness.LENIENT));
        networkApi = mock(ApiImplementor.class, withSettings().strictness(Strictness.LENIENT));
        given(networkApi.getPrefix()).willReturn("network");
        API.getInstance().registerApiImplementor(networkApi);
        coreApi = new CoreAPI();
    }

    @AfterEach
    void cleanUp() {
        API.getInstance().removeApiImplementor(networkApi);
        Constant.messages = null;
    }

    @Test
    void shouldAddApiElements() {
        assertThat(coreApi.getApiActions(), hasSize(43));
        assertThat(coreApi.getApiViews(), hasSize(41));
        assertThat(coreApi.getApiOthers(), hasSize(13));
    }

    @Test
    void shouldCallNetworkApiWhenGeneratingRootCaCert() throws Exception {
        // Given
        String name = "generateRootCA";
        JSONObject params = new JSONObject();
        given(networkApi.handleApiAction(any(), any())).willReturn(ApiResponseElement.OK);
        // When
        ApiResponse response = coreApi.handleApiAction(name, params);
        // Then
        verify(networkApi).handleApiAction("generateRootCaCert", params);
        assertThat(response, is(equalTo(ApiResponseElement.OK)));
    }

    @Test
    void shouldCallNetworkApiWhenObtainingRootCaCert() throws Exception {
        // Given
        String name = "rootcert";
        JSONObject params = new JSONObject();
        HttpMessage message = new HttpMessage();
        given(networkApi.handleApiOther(any(), any(), any())).willReturn(message);
        // When
        HttpMessage response = coreApi.handleApiOther(message, name, params);
        // Then
        verify(networkApi).handleApiOther(message, "rootCaCert", params);
        assertThat(response, is(sameInstance(message)));
    }

    @Test
    void shouldUploadAndDownloadFileThroughApi(@TempDir Path temp) throws Exception {
        Path root = temp.toRealPath();
        try (var directory = Files.newDirectoryStream(root)) {
            assumeTrue(directory instanceof SecureDirectoryStream);
        }
        enableFileTransfer(root);
        String name = "notes/chapter.txt";
        String contents = "Edition café.";
        var upload = new HttpMessage();
        upload.getRequestHeader().setMethod("POST");
        var params = new JSONObject();
        params.put("fileName", name);
        params.put("fileContents", contents);

        coreApi.handleApiOther(upload, "fileUpload", params);

        assertThat(Files.readString(root.resolve(name)), is(contents));
        var download = new HttpMessage();
        var downloadParams = new JSONObject();
        downloadParams.put("fileName", name);
        coreApi.handleApiOther(download, "fileDownload", downloadParams);
        assertArrayEquals(
                contents.getBytes(StandardCharsets.UTF_8), download.getResponseBody().getBytes());
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void shouldReportUnavailableForTransfersOnWindows(@TempDir Path root) throws Exception {
        assertThat(root.getFileSystem(), is(sameInstance(FileSystems.getDefault())));
        enableFileTransfer(root);
        String name = "chapter.txt";
        Path existing = Files.writeString(root.resolve(name), "First edition.");
        var params = new JSONObject();
        params.put("fileName", name);

        assertTransferUnavailable(
                coreApi.handleApiOther(new HttpMessage(), "fileDownload", params));

        var upload = new HttpMessage();
        upload.getRequestHeader().setMethod("POST");
        params.put("fileContents", "Second edition.");
        assertTransferUnavailable(coreApi.handleApiOther(upload, "fileUpload", params));
        assertThat(Files.readString(existing), is("First edition."));

        params.put("fileName", "notes/chapter.txt");
        assertTransferUnavailable(coreApi.handleApiOther(upload, "fileUpload", params));
        assertFalse(Files.exists(root.resolve("notes")));
    }

    private void enableFileTransfer(Path root) {
        OptionsParam options = mock(OptionsParam.class);
        OptionsParamApi api = mock(OptionsParamApi.class);
        given(Model.getSingleton().getOptionsParam()).willReturn(options);
        given(options.getApiParam()).willReturn(api);
        given(api.getTransferDir()).willReturn(root.toString());
        given(api.isFileTransferAllowed()).willReturn(true);
        given(api.isIncErrorDetails()).willReturn(true);
    }

    private static void assertTransferUnavailable(HttpMessage response) {
        JSONObject error = JSONObject.fromObject(response.getResponseBody().toString());
        assertThat(error.getString("code"), is("bad_other"));
        assertThat(error.getString("detail"), containsString("secure directory handles"));
    }

    @Test
    void shouldGetOneLevelChildPath() throws Exception {
        // Given
        String parent = "/tmp/test";
        String child = "file.txt";
        // When
        Path childPath = CoreAPI.getChildPath(parent, child);
        // Then
        assertThat(childPath, is(equalTo(Path.of("/tmp/test/file.txt"))));
    }

    @Test
    void shouldGetMultiLevelChildPath() throws Exception {
        // Given
        String parent = "/tmp/test";
        String child = "/a/b/ccc/file.txt";
        // When
        Path childPath = CoreAPI.getChildPath(parent, child);
        // Then
        assertThat(childPath, is(equalTo(Path.of("/tmp/test/a/b/ccc/file.txt"))));
    }

    @Test
    void shouldDetectPathTraversalInChildPath() throws Exception {
        // Given
        String parent = "/tmp/test";
        String child = "../file.txt";
        // When
        ApiException e =
                assertThrows(ApiException.class, () -> CoreAPI.getChildPath(parent, child));
        // then
        assertThat(e.getMessage(), is(equalTo("ILLEGAL_PARAMETER (fileName)")));
    }

    @Test
    void shouldDetectPathTraversalInDeepChildPath() throws Exception {
        // Given
        String parent = "/tmp/test";
        String child = "aa/bb/../../../file.txt";
        // When
        ApiException e =
                assertThrows(ApiException.class, () -> CoreAPI.getChildPath(parent, child));
        // then
        assertThat(e.getMessage(), is(equalTo("ILLEGAL_PARAMETER (fileName)")));
    }
}
