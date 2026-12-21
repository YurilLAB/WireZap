/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2014 The ZAP Development Team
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
package org.zaproxy.zap.view.table;

import java.text.MessageFormat;
import java.util.Collections;
import java.util.Date;
import java.util.EnumSet;
import java.util.List;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.HistoryReference;
import org.zaproxy.zap.view.HrefTypeInfo;
import org.zaproxy.zap.view.table.HistoryReferencesTableModel.Column;

/**
 * A default implementation of {@code HistoryReferencesTableEntry}.
 *
 * <p>Only the necessary column values will be kept in memory as specified in constructor.
 */
public class DefaultHistoryReferencesTableEntry extends AbstractHistoryReferencesTableEntry {

    private final Integer historyId;
    private final Integer historyType;
    private final HrefTypeInfo hrefTypeInfo;
    private final Long sessionId;
    private final String method;
    private final String uri;
    private final String hostname;
    private final String pathAndQuery;
    private final Integer statusCode;
    private final String reason;
    private final Date timeSentMillis;
    private final Date timeReceivedMillis;
    private final Integer rtt;
    private final Long messageSize;
    private final Integer requestHeaderSize;
    private final Integer requestBodySize;
    private final Integer responseHeaderSize;
    private final Integer responseBodySize;
    private AlertRiskTableCellItem alertRiskCellItem;
    private final boolean highestAlertColumn;
    private Boolean note;
    private final boolean noteColumn;
    private String tags;
    private final boolean tagsColumn;

    public DefaultHistoryReferencesTableEntry(HistoryReference historyReference, Column[] columns) {
        super(historyReference);

        var enabled = EnumSet.noneOf(Column.class);
        Collections.addAll(enabled, columns);

        historyId = enabled.contains(Column.HREF_ID) ? historyReference.getHistoryId() : null;
        historyType = enabled.contains(Column.HREF_TYPE) ? historyReference.getHistoryType() : null;
        hrefTypeInfo =
                enabled.contains(Column.HREF_TYPE_INFO)
                        ? HrefTypeInfo.getFromType(historyReference.getHistoryType())
                        : super.getHistoryTypeInfo();
        sessionId = enabled.contains(Column.SESSION_ID) ? historyReference.getSessionId() : null;
        method = enabled.contains(Column.METHOD) ? historyReference.getMethod() : null;
        statusCode = enabled.contains(Column.STATUS_CODE) ? historyReference.getStatusCode() : null;
        reason = enabled.contains(Column.STATUS_REASON) ? historyReference.getReason() : null;
        rtt = enabled.contains(Column.RTT) ? historyReference.getRtt() : null;

        boolean addressNeeded =
                enabled.contains(Column.URL)
                        || enabled.contains(Column.HOSTNAME)
                        || enabled.contains(Column.PATH_AND_QUERY);
        var address = addressNeeded ? historyReference.getURI() : null;
        uri = address != null && enabled.contains(Column.URL) ? address.toString() : null;
        char[] rawHost =
                address != null && enabled.contains(Column.HOSTNAME) ? address.getRawHost() : null;
        hostname = rawHost == null ? null : new String(rawHost);
        pathAndQuery =
                address != null && enabled.contains(Column.PATH_AND_QUERY)
                        ? address.getEscapedPathQuery()
                        : null;
        timeSentMillis =
                enabled.contains(Column.REQUEST_TIMESTAMP)
                        ? new Date(historyReference.getTimeSentMillis())
                        : null;
        timeReceivedMillis =
                enabled.contains(Column.RESPONSE_TIMESTAMP)
                        ? new Date(historyReference.getTimeReceivedMillis())
                        : null;
        boolean total = enabled.contains(Column.SIZE_MESSAGE);
        int requestHeader =
                total || enabled.contains(Column.SIZE_REQUEST_HEADER)
                        ? historyReference.getRequestHeaderLength()
                        : 0;
        int requestBody =
                total || enabled.contains(Column.SIZE_REQUEST_BODY)
                        ? historyReference.getRequestBodyLength()
                        : 0;
        int responseHeader =
                total || enabled.contains(Column.SIZE_RESPONSE_HEADER)
                        ? historyReference.getResponseHeaderLength()
                        : 0;
        int responseBody =
                total || enabled.contains(Column.SIZE_RESPONSE_BODY)
                        ? historyReference.getResponseBodyLength()
                        : 0;
        requestHeaderSize = enabled.contains(Column.SIZE_REQUEST_HEADER) ? requestHeader : null;
        requestBodySize = enabled.contains(Column.SIZE_REQUEST_BODY) ? requestBody : null;
        responseHeaderSize = enabled.contains(Column.SIZE_RESPONSE_HEADER) ? responseHeader : null;
        responseBodySize = enabled.contains(Column.SIZE_RESPONSE_BODY) ? responseBody : null;
        messageSize =
                total ? (long) requestHeader + requestBody + responseHeader + responseBody : 0L;

        highestAlertColumn = enabled.contains(Column.HIGHEST_ALERT);
        noteColumn = enabled.contains(Column.NOTE);
        tagsColumn = enabled.contains(Column.TAGS);

        alertRiskCellItem = super.getHighestAlert();

        refreshCachedValues();
    }

    @Override
    public Integer getHistoryId() {
        return historyId;
    }

    @Override
    public Integer getHistoryType() {
        return historyType;
    }

    @Override
    public HrefTypeInfo getHistoryTypeInfo() {
        return hrefTypeInfo;
    }

    @Override
    public Long getSessionId() {
        return sessionId;
    }

    @Override
    public String getMethod() {
        return method;
    }

    @Override
    public String getUri() {
        return uri;
    }

    @Override
    public String getHostName() {
        return hostname;
    }

    @Override
    public String getPathAndQuery() {
        return pathAndQuery;
    }

    @Override
    public Integer getStatusCode() {
        return statusCode;
    }

    @Override
    public String getReason() {
        return reason;
    }

    @Override
    public Date getRequestTimestamp() {
        return timeSentMillis;
    }

    @Override
    public Date getResponseTimestamp() {
        return timeReceivedMillis;
    }

    @Override
    public Integer getRtt() {
        return rtt;
    }

    @Override
    public Long getMessageSize() {
        return messageSize;
    }

    @Override
    public Integer getRequestHeaderSize() {
        return requestHeaderSize;
    }

    @Override
    public Integer getRequestBodySize() {
        return requestBodySize;
    }

    @Override
    public Integer getResponseHeaderSize() {
        return responseHeaderSize;
    }

    @Override
    public Integer getResponseBodySize() {
        return responseBodySize;
    }

    @Override
    public AlertRiskTableCellItem getHighestAlert() {
        return alertRiskCellItem;
    }

    @Override
    public Boolean hasNote() {
        return note;
    }

    @Override
    public String getTags() {
        return tags;
    }

    /**
     * Refresh the cached values of {@code HistoryReference}'s mutable fields.
     *
     * @see HistoryReference#getHighestAlert()
     * @see HistoryReference#getTags()
     */
    public void refreshCachedValues() {
        if (noteColumn) {
            note = getHistoryReference().hasNote();
        }
        if (tagsColumn) {
            tags = listToCsv(getHistoryReference().getTags());
        }
        if (highestAlertColumn) {
            alertRiskCellItem =
                    AlertRiskTableCellItem.getItemForRisk(getHistoryReference().getHighestAlert());
        }
    }

    private static String listToCsv(List<String> list) {
        if (list == null || list.isEmpty()) {
            return "";
        } else if (list.size() == 1) {
            return list.get(0);
        }
        String pattern = Constant.messages.getString("generic.value.text.separator.comma");
        if ("{0}, {1}".equals(pattern)) {
            return String.join(", ", list);
        }

        // A tag is data, never part of the format pattern, even if it contains quotes or braces.
        var format = new MessageFormat(pattern);
        var values = list.listIterator(list.size());
        String tags = values.previous();
        while (values.hasPrevious()) {
            tags = format.format(new Object[] {values.previous(), tags});
        }
        return tags;
    }
}
