/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2010 The ZAP Development Team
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
package org.parosproxy.paros.extension.history;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.HistoryReference;

public class HistoryFilter {

    public static final String NOTES_IGNORE =
            Constant.messages.getString("history.filter.notes.ignore");
    public static final String NOTES_PRESENT =
            Constant.messages.getString("history.filter.notes.present");
    public static final String NOTES_ABSENT =
            Constant.messages.getString("history.filter.notes.absent");
    public static final String[] NOTES_OPTIONS = {NOTES_IGNORE, NOTES_PRESENT, NOTES_ABSENT};

    private List<String> methodList = new ArrayList<>();
    private final Set<Integer> codeList = new LinkedHashSet<>();
    private List<String> riskList = new ArrayList<>();
    private List<String> confidenceList = new ArrayList<>();
    private final Set<String> tagList = new LinkedHashSet<>();
    private String note;
    private Boolean requiredNote;
    private List<Pattern> urlIncPatternList = new ArrayList<>();
    private List<Pattern> urlExcPatternList = new ArrayList<>();

    private static final Logger LOGGER = LogManager.getLogger(HistoryFilter.class);

    public void setMethods(List<String> methods) {
        methodList.clear();
        methodList.addAll(methods);
    }

    public void setCodes(List<Integer> codes) {
        codeList.clear();
        codeList.addAll(codes);
    }

    public void setTags(List<String> tags) {
        tagList.clear();
        tagList.addAll(tags);
    }

    public void setRisks(List<String> risks) {
        riskList.clear();
        riskList.addAll(risks);
    }

    public void setReliabilities(List<String> reliabilities) {
        confidenceList.clear();
        confidenceList.addAll(reliabilities);
    }

    public void reset() {
        this.methodList.clear();
        this.codeList.clear();
        this.tagList.clear();
        this.riskList.clear();
        this.confidenceList.clear();
        setNote(null);
        // The pattern lists can belong to the caller and can be immutable.
        urlIncPatternList = new ArrayList<>();
        urlExcPatternList = new ArrayList<>();
    }

    public boolean matches(HistoryReference historyRef) {
        if (historyRef == null) {
            return false;
        }
        try {
            // A full message read here can trigger a database query for each row.
            if (requiredNote != null && requiredNote != historyRef.hasNote()) {
                return false;
            }
            return (methodList.isEmpty() || methodList.contains(historyRef.getMethod()))
                    && (codeList.isEmpty() || codeList.contains(historyRef.getStatusCode()))
                    && (tagList.isEmpty() || matchesTags(historyRef))
                    && ((riskList.isEmpty() && confidenceList.isEmpty())
                            || matchesAlerts(historyRef))
                    && matchesUrl(historyRef);
        } catch (RuntimeException e) {
            LOGGER.warn("Unable to evaluate the History filter for this row.", e);
            return false;
        }
    }

    private boolean matchesTags(HistoryReference reference) {
        for (String tag : reference.getTags()) {
            if (tagList.contains(tag)) {
                return true;
            }
        }
        return false;
    }

    private boolean matchesAlerts(HistoryReference reference) {
        for (Alert alert : reference.getAlerts()) {
            if ((riskList.isEmpty() || riskList.contains(Alert.MSG_RISK[alert.getRisk()]))
                    && (confidenceList.isEmpty()
                            || confidenceList.contains(
                                    Alert.MSG_CONFIDENCE[alert.getConfidence()]))) {
                return true;
            }
        }
        return false;
    }

    private boolean matchesUrl(HistoryReference reference) {
        boolean include = urlIncPatternList != null && !urlIncPatternList.isEmpty();
        boolean exclude = urlExcPatternList != null && !urlExcPatternList.isEmpty();
        if (!include && !exclude) {
            return true;
        }
        var uri = reference.getURI();
        if (uri == null) {
            return false;
        }
        String url = uri.toString();
        if (exclude) {
            for (Pattern pattern : urlExcPatternList) {
                if (pattern.matcher(url).matches()) {
                    return false;
                }
            }
        }
        if (include) {
            for (Pattern pattern : urlIncPatternList) {
                if (pattern.matcher(url).matches()) {
                    return true;
                }
            }
            return false;
        }
        return true;
    }

    public String toShortString() {
        StringBuilder sb = new StringBuilder(250);
        if (methodList.size() > 0) {
            sb.append(Constant.messages.getString("history.filter.desc.label.methods"));
        }
        if (!codeList.isEmpty()) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(Constant.messages.getString("history.filter.desc.label.codes"));
        }
        if (!tagList.isEmpty()) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(Constant.messages.getString("history.filter.desc.label.tags"));
        }
        if (riskList.size() > 0 || confidenceList.size() > 0) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(Constant.messages.getString("history.filter.desc.label.alerts"));
        }
        if (requiredNote != null) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(Constant.messages.getString("history.filter.desc.label.notes"));
        }
        if (urlIncPatternList != null && urlIncPatternList.size() > 0) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(Constant.messages.getString("history.filter.desc.label.urlincregex"));
        }
        if (urlExcPatternList != null && urlExcPatternList.size() > 0) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(Constant.messages.getString("history.filter.desc.label.urlexcregex"));
        }

        if (sb.length() > 0) {
            sb.insert(0, ' ');
            sb.insert(0, Constant.messages.getString("history.filter.label.on"));
            sb.insert(0, ' ');
            sb.insert(0, Constant.messages.getString("history.filter.label.filter"));
        } else {
            sb.append(Constant.messages.getString("history.filter.label.filter"));
            sb.append(' ');
            sb.append(Constant.messages.getString("history.filter.label.off"));
        }
        return sb.toString();
    }

    public String toLongString() {
        StringBuilder sb = new StringBuilder();
        sb.append(Constant.messages.getString("history.filter.label.filter"));
        sb.append(' ');
        boolean empty = true;
        if (methodList.size() > 0) {
            empty = false;
            sb.append(Constant.messages.getString("history.filter.label.methods"));
            sb.append(' ');
            for (String method : methodList) {
                sb.append(method);
                sb.append(' ');
            }
        }
        if (!codeList.isEmpty()) {
            empty = false;
            sb.append(Constant.messages.getString("history.filter.label.codes"));
            sb.append(' ');
            Integer lastCode = null;
            boolean inBlock = false;
            for (Integer code : codeList) {
                if (lastCode == null) {
                    // very first one
                    sb.append(code);
                } else if (code == lastCode + 1) {
                    // next in sequence
                    inBlock = true;
                } else if (inBlock) {
                    // no longer in a consecutive set of codes
                    sb.append('-');
                    sb.append(lastCode);
                    sb.append(' ');
                    sb.append(code);
                    inBlock = false;
                } else {
                    // Not in a block of codes
                    sb.append(' ');
                    sb.append(code);
                }
                lastCode = code;
            }
            if (inBlock) {
                // finish off the series
                sb.append('-');
                sb.append(lastCode);
            }
            sb.append(' ');
        }
        if (!tagList.isEmpty()) {
            empty = false;
            sb.append(Constant.messages.getString("history.filter.label.tags"));
            sb.append(' ');
            for (String tag : tagList) {
                sb.append(tag);
                sb.append(' ');
            }
        }
        if (riskList.size() > 0 || confidenceList.size() > 0) {
            empty = false;
            sb.append(Constant.messages.getString("history.filter.label.alerts"));
            sb.append(' ');
            for (String risk : riskList) {
                sb.append(risk);
                sb.append(' ');
            }
            for (String rel : confidenceList) {
                sb.append(rel);
                sb.append(' ');
            }
        }
        if (requiredNote != null) {
            empty = false;
            sb.append(Constant.messages.getString("history.filter.label.notes"));
            sb.append(' ');
            sb.append(note).append(' ');
        }
        if (urlIncPatternList != null && !urlIncPatternList.isEmpty()) {
            empty = false;
            sb.append(Constant.messages.getString("history.filter.label.urlincregex"));
            sb.append(urlIncPatternList.size()).append(' ');
        }
        if (urlExcPatternList != null && !urlExcPatternList.isEmpty()) {
            empty = false;
            sb.append(Constant.messages.getString("history.filter.label.urlexcregex"));
            sb.append(urlExcPatternList.size());
        }
        if (empty) {
            sb.append(Constant.messages.getString("history.filter.label.off"));
        }
        return sb.toString();
    }

    public void setNote(Object selectedItem) {
        note = selectedItem == null ? null : selectedItem.toString();
        requiredNote =
                note == null || note.equals(NOTES_IGNORE) ? null : note.equals(NOTES_PRESENT);
    }

    public List<Pattern> getUrlIncPatternList() {
        return urlIncPatternList;
    }

    public void setUrlIncPatternList(List<Pattern> urlIncPatternList) {
        this.urlIncPatternList = urlIncPatternList;
    }

    public List<Pattern> getUrlExcPatternList() {
        return urlExcPatternList;
    }

    public void setUrlExcPatternList(List<Pattern> urlExcPatternList) {
        this.urlExcPatternList = urlExcPatternList;
    }
}
