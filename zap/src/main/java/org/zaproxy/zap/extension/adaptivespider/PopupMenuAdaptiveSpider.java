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
package org.zaproxy.zap.extension.adaptivespider;

import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.SiteNode;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.view.messagecontainer.http.HttpMessageContainer;
import org.zaproxy.zap.view.popup.PopupMenuItemSiteNodeContainer;

/** "Adaptive Spider..." in the Attack menu of the Sites tree and History: opens the dialog. */
@SuppressWarnings("serial")
class PopupMenuAdaptiveSpider extends PopupMenuItemSiteNodeContainer {

    private static final long serialVersionUID = 1L;

    private final ExtensionAdaptiveSpider extension;

    PopupMenuAdaptiveSpider(ExtensionAdaptiveSpider extension) {
        super(Constant.messages.getString("adaptiveSpider.popup"));
        this.extension = extension;
    }

    @Override
    public boolean isSubMenu() {
        return true;
    }

    @Override
    public String getParentMenuName() {
        return Constant.messages.getString("attack.site.popup");
    }

    @Override
    public boolean isEnableForInvoker(Invoker invoker, HttpMessageContainer httpMessageContainer) {
        return invoker == Invoker.SITES_PANEL || invoker == Invoker.HISTORY_PANEL;
    }

    @Override
    protected boolean isButtonEnabledForSiteNode(SiteNode siteNode) {
        return Control.getSingleton().getMode() != Control.Mode.safe;
    }

    @Override
    protected void performAction(SiteNode siteNode) {
        String url =
                siteNode.getHistoryReference() == null
                        ? siteNode.getNodeName()
                        : siteNode.getHistoryReference().getURI().toString();
        new AdaptiveSpiderDialog(View.getSingleton().getMainFrame(), extension, url)
                .setVisible(true);
    }
}
