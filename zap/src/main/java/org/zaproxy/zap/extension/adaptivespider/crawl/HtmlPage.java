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

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import net.htmlparser.jericho.Attribute;
import net.htmlparser.jericho.Element;
import net.htmlparser.jericho.HTMLElementName;
import net.htmlparser.jericho.Source;
import net.htmlparser.jericho.StartTagType;
import net.htmlparser.jericho.Tag;

/** The working parts of one HTML page, read with Jericho. */
public final class HtmlPage {

    /** A link-like reference: anchors, areas, link elements. */
    public record Link(String tag, String href, String text, String labels, String tagPath) {}

    /** A control outside any form (input, button, select, textarea). */
    public record Control(String tag, String type, String name, String tagPath) {}

    /** A form with where it sits. */
    public record PageForm(FormModel form, String tagPath) {}

    /**
     * An element with {@code data-*} attributes: a handler may build a request from them ({@code
     * fetch(button.dataset.call)}). Its attributes are by lower-case name.
     */
    public record DataElement(String tag, Map<String, String> attributes, String text) {}

    /** The most elements with data attributes kept from one page, and attributes from one. */
    static final int MAX_DATA_ELEMENTS = 500;

    static final int MAX_DATA_ATTRIBUTES = 24;

    /** The longest attribute value kept from an element with data attributes. */
    static final int MAX_DATA_VALUE = 8192;

    /**
     * The most embedded resources read from one page, and from one {@code srcset}: a gallery of
     * thousands of images would otherwise fill the frontier with files that are mostly dropped.
     */
    static final int MAX_EMBEDS = 500;

    private final List<Link> links = new ArrayList<>();
    private final List<PageForm> forms = new ArrayList<>();
    private final List<Control> controls = new ArrayList<>();
    private final List<String> comments = new ArrayList<>();
    private final List<String> inlineScripts = new ArrayList<>();
    private final List<String> scriptSrcs = new ArrayList<>();
    private final List<String> frameSrcs = new ArrayList<>();
    private final List<String> embedSrcs = new ArrayList<>();
    private final List<String> eventHandlers = new ArrayList<>();
    private final List<DataElement> dataElements = new ArrayList<>();
    private String metaRefresh;
    private String baseHref;
    private String text = "";

    private HtmlPage() {}

    /** Never asks a read to stop: a page read on the caller's own thread is read to the end. */
    private static final BooleanSupplier NEVER = () -> false;

    /**
     * Reads a page. The HTML parser finds an element's end with a method that calls itself once for
     * each element of the same name inside it, so a {@code <div>} around a list of ten thousand
     * entries with a {@code <div>} each needs more stack than a crawl thread has: such a page is
     * read again by {@link DeepPages}, on a thread with a stack the size the page needs, when its
     * cost is bounded.
     *
     * <p>A page too deep for a crawl thread's stack in any case, and too costly to read on a deep
     * one, is left before the parser walks it ({@code DeepPages.reasonToLeaveUnread}).
     *
     * @throws StackOverflowError if the page cannot be read: it needs more stack than the caller's
     *     thread has and {@link DeepPages} leaves it (the message says why).
     */
    public static HtmlPage parse(String html) {
        Source source = source(html);
        String reason;
        try {
            // One pass over the tags, without the parser calling itself.
            source.fullSequentialParse();
            reason = DeepPages.reasonToLeaveUnread(source);
        } catch (StackOverflowError e) {
            return DeepPages.read(html, e);
        }
        if (reason != null) {
            throw DeepPages.leftUnread(reason);
        }
        try {
            return read(source, NEVER);
        } catch (StackOverflowError e) {
            // Before, the page was lost here and none of its links was crawled.
            return DeepPages.read(html, e);
        }
    }

    static Source source(String html) {
        Source source = new Source(html);
        source.setLogger(null);
        return source;
    }

    /**
     * Reads a page from its source, on this thread's stack.
     *
     * @param stopped asked before each element and before each long step: once it answers {@code
     *     true} the read ends with a {@link CancellationException}.
     */
    static HtmlPage read(Source source, BooleanSupplier stopped) {
        HtmlPage page = new HtmlPage();
        source.fullSequentialParse();
        checkStopped(stopped);
        List<Element> elements = source.getAllElements();
        checkStopped(stopped);
        // A control names the form it belongs to with form="id", wherever it sits (HTML's form
        // owner): a cart's "Check out" or "Delete" button outside the <form> element.
        Map<String, Element> formsById = new HashMap<>();
        Map<String, List<Element>> namedControls = new HashMap<>();
        // A form whose end tag is missing: the parser ends it at its start tag, a browser at
        // the end of the document. Its controls are those that follow it, up to the next form.
        Map<Element, List<Element>> unclosed = new HashMap<>();
        Set<Element> inUnclosed = new HashSet<>();
        Element open = null;
        for (Element e : elements) {
            checkStopped(stopped);
            String name = e.getName().toLowerCase(Locale.ROOT);
            if (HTMLElementName.FORM.equals(name)) {
                String id = attr(e, "id");
                if (!id.isEmpty()) {
                    formsById.putIfAbsent(id, e);
                }
                open = e.getEndTag() == null ? e : null;
                if (open != null) {
                    unclosed.put(open, new ArrayList<>());
                }
            } else if (isControl(name)) {
                if (e.getAttributeValue("form") != null) {
                    namedControls.computeIfAbsent(attr(e, "form"), k -> new ArrayList<>()).add(e);
                }
                if (open != null && !insideForm(e)) {
                    unclosed.get(open).add(e);
                    inUnclosed.add(e);
                }
            }
        }
        for (Element e : elements) {
            checkStopped(stopped);
            String name = e.getName().toLowerCase(Locale.ROOT);
            switch (name) {
                case HTMLElementName.A:
                    addLink(page, e, attr(e, "href"), text(e));
                    break;
                case HTMLElementName.AREA:
                    addLink(page, e, attr(e, "href"), attr(e, "alt"));
                    break;
                case HTMLElementName.LINK:
                    String rel = attr(e, "rel").toLowerCase(Locale.ROOT);
                    if (rel.contains("alternate")
                            || rel.contains("next")
                            || rel.contains("prev")
                            || rel.contains("canonical")) {
                        addLink(page, e, attr(e, "href"), "");
                    }
                    break;
                case HTMLElementName.FORM:
                    page.forms.add(
                            new PageForm(
                                    form(e, formsById, namedControls, unclosed.get(e)),
                                    tagPath(e)));
                    break;
                case HTMLElementName.INPUT:
                case HTMLElementName.BUTTON:
                case HTMLElementName.SELECT:
                case HTMLElementName.TEXTAREA:
                    if (!insideForm(e) && !inUnclosed.contains(e)) {
                        page.controls.add(
                                new Control(
                                        name,
                                        attr(e, "type").toLowerCase(Locale.ROOT),
                                        attr(e, "name"),
                                        tagPath(e)));
                    }
                    break;
                case HTMLElementName.SCRIPT:
                    String src = attr(e, "src");
                    if (!src.isEmpty()) {
                        page.scriptSrcs.add(src);
                    } else {
                        page.inlineScripts.add(e.getContent().toString());
                    }
                    break;
                case "img":
                case "source":
                case "embed":
                    addEmbed(page, attr(e, "src"));
                    for (String candidate : srcset(attr(e, "srcset"))) {
                        addEmbed(page, candidate);
                    }
                    break;
                case "object":
                    addEmbed(page, attr(e, "data"));
                    break;
                case HTMLElementName.IFRAME:
                case HTMLElementName.FRAME:
                    if (!attr(e, "src").isEmpty()) {
                        page.frameSrcs.add(attr(e, "src"));
                    }
                    break;
                case HTMLElementName.META:
                    if ("refresh".equalsIgnoreCase(attr(e, "http-equiv"))) {
                        page.metaRefresh = refreshUrl(attr(e, "content"));
                    }
                    break;
                case HTMLElementName.BASE:
                    if (page.baseHref == null && !attr(e, "href").isEmpty()) {
                        page.baseHref = attr(e, "href");
                    }
                    break;
                default:
                    break;
            }
            if (e.getAttributes() != null) {
                boolean data = false;
                for (Attribute a : e.getAttributes()) {
                    String attributeName = a.getName().toLowerCase(Locale.ROOT);
                    if (attributeName.startsWith("on") && a.getValue() != null) {
                        page.eventHandlers.add(a.getValue());
                    }
                    data |= attributeName.startsWith("data-") && a.getValue() != null;
                }
                if (data && page.dataElements.size() < MAX_DATA_ELEMENTS) {
                    Map<String, String> attributes = new LinkedHashMap<>();
                    for (Attribute a : e.getAttributes()) {
                        String v = a.getValue();
                        if (v != null
                                && v.length() <= MAX_DATA_VALUE
                                && attributes.size() < MAX_DATA_ATTRIBUTES) {
                            attributes.putIfAbsent(a.getName().toLowerCase(Locale.ROOT), v);
                        }
                    }
                    page.dataElements.add(new DataElement(name, attributes, text(e)));
                }
            }
        }
        for (Tag tag : source.getAllTags(StartTagType.COMMENT)) {
            String c = tag.toString();
            if (c.startsWith("<!--")) {
                c = c.substring(4);
            }
            if (c.endsWith("-->")) {
                c = c.substring(0, c.length() - 3);
            }
            page.comments.add(c);
        }
        checkStopped(stopped);
        page.text = source.getTextExtractor().toString();
        return page;
    }

    private static void checkStopped(BooleanSupplier stopped) {
        if (stopped.getAsBoolean()) {
            throw new CancellationException("the page's read was stopped");
        }
    }

    private static void addLink(HtmlPage page, Element e, String href, String text) {
        if (href.isEmpty()) {
            return;
        }
        String labels =
                String.join(
                        " ",
                        attr(e, "id"),
                        attr(e, "name"),
                        attr(e, "title"),
                        attr(e, "aria-label"),
                        attr(e, "onclick"));
        page.links.add(
                new Link(e.getName().toLowerCase(Locale.ROOT), href, text, labels, tagPath(e)));
    }

    private static boolean isControl(String name) {
        return HTMLElementName.INPUT.equals(name)
                || HTMLElementName.BUTTON.equals(name)
                || HTMLElementName.SELECT.equals(name)
                || HTMLElementName.TEXTAREA.equals(name);
    }

    /**
     * The controls a form submits, in document order: those nested in it that name no other form,
     * and those anywhere in the page that name it ({@code form="id"}). A control that names a form
     * the page does not have belongs to none, as in a browser.
     */
    private static List<Element> controlsOf(
            Element formElement,
            Map<String, Element> formsById,
            Map<String, List<Element>> namedControls,
            List<Element> following) {
        String id = attr(formElement, "id");
        boolean named = !id.isEmpty() && formsById.get(id) == formElement;
        List<Element> out = new ArrayList<>();
        // The controls nested in the form and, for a form without an end tag, those that follow
        // what the parser took as its end.
        List<Element> nested = new ArrayList<>(formElement.getAllElements());
        if (following != null) {
            nested.addAll(following);
        }
        for (Element e : nested) {
            if (!isControl(e.getName().toLowerCase(Locale.ROOT))) {
                continue;
            }
            if (e.getAttributeValue("form") == null || (named && id.equals(attr(e, "form")))) {
                out.add(e);
            }
        }
        if (named) {
            boolean outside = false;
            for (Element e : namedControls.getOrDefault(id, List.of())) {
                if (!formElement.encloses(e) && (following == null || !following.contains(e))) {
                    out.add(e);
                    outside = true;
                }
            }
            if (outside) {
                out.sort(Comparator.comparingInt(Element::getBegin));
            }
        }
        return out;
    }

    private static FormModel form(
            Element formElement,
            Map<String, Element> formsById,
            Map<String, List<Element>> namedControls,
            List<Element> following) {
        List<FormModel.Field> fields = new ArrayList<>();
        List<FormModel.Submit> submits = new ArrayList<>();
        for (Element e : controlsOf(formElement, formsById, namedControls, following)) {
            String name = e.getName().toLowerCase(Locale.ROOT);
            if (HTMLElementName.INPUT.equals(name)) {
                String type = attr(e, "type").toLowerCase(Locale.ROOT);
                if (type.isEmpty()) {
                    type = "text";
                }
                if ("submit".equals(type) || "image".equals(type)) {
                    submits.add(
                            new FormModel.Submit(
                                    attr(e, "name"),
                                    attr(e, "value"),
                                    attr(e, "value"),
                                    attr(e, "id"),
                                    attr(e, "formaction"),
                                    attr(e, "formmethod"),
                                    attr(e, "formenctype")));
                } else if (!"reset".equals(type) && !"button".equals(type)) {
                    fields.add(field(e, "input", type, attr(e, "value"), List.of()));
                }
            } else if (HTMLElementName.BUTTON.equals(name)) {
                String type = attr(e, "type").toLowerCase(Locale.ROOT);
                if (type.isEmpty() || "submit".equals(type)) {
                    submits.add(
                            new FormModel.Submit(
                                    attr(e, "name"),
                                    attr(e, "value"),
                                    text(e),
                                    attr(e, "id"),
                                    attr(e, "formaction"),
                                    attr(e, "formmethod"),
                                    attr(e, "formenctype")));
                }
            } else if (HTMLElementName.SELECT.equals(name)) {
                List<FormModel.Option> options = new ArrayList<>();
                for (Element o : e.getAllElements(HTMLElementName.OPTION)) {
                    String text = text(o);
                    String value = o.getAttributeValue("value");
                    options.add(
                            new FormModel.Option(
                                    value == null ? text : value,
                                    text,
                                    o.getAttributeValue("selected") != null
                                            || o.getAttributes().get("selected") != null));
                }
                fields.add(field(e, "select", "select", "", options));
            } else if (HTMLElementName.TEXTAREA.equals(name)) {
                fields.add(field(e, "textarea", "textarea", e.getContent().toString(), List.of()));
            }
        }
        return new FormModel(
                attr(formElement, "method"),
                formElement.getAttributeValue("action"),
                attr(formElement, "enctype"),
                attr(formElement, "id"),
                attr(formElement, "name"),
                fields,
                submits);
    }

    private static FormModel.Field field(
            Element e, String tag, String type, String value, List<FormModel.Option> options) {
        Map<String, String> attributes = new LinkedHashMap<>();
        if (e.getAttributes() != null) {
            for (Attribute a : e.getAttributes()) {
                attributes.put(
                        a.getName().toLowerCase(Locale.ROOT),
                        a.getValue() == null ? "" : a.getValue());
            }
        }
        return new FormModel.Field(
                tag,
                type,
                attr(e, "name"),
                value,
                attributes.containsKey("required"),
                attributes.containsKey("checked"),
                attributes,
                options);
    }

    private static boolean insideForm(Element e) {
        for (Element p = e.getParentElement(); p != null; p = p.getParentElement()) {
            if (HTMLElementName.FORM.equalsIgnoreCase(p.getName())) {
                return true;
            }
        }
        return false;
    }

    /** The names of up to five ancestors, outermost first. */
    static String tagPath(Element e) {
        List<String> names = new ArrayList<>();
        for (Element p = e.getParentElement();
                p != null && names.size() < 5;
                p = p.getParentElement()) {
            names.add(0, p.getName().toLowerCase(Locale.ROOT));
        }
        return String.join("/", names);
    }

    private static String attr(Element e, String name) {
        String v = e.getAttributeValue(name);
        return v == null ? "" : v.trim();
    }

    private static String text(Element e) {
        return e.getTextExtractor().toString().trim();
    }

    /**
     * Adds a resource the page embeds (an image, a media source, an embed or an object). Pages that
     * make images, such as {@code /thumbnail?url=} or {@code /captcha.php}, are attack surface;
     * files with a static extension are dropped when the link is followed.
     */
    private static void addEmbed(HtmlPage page, String src) {
        if (!src.isEmpty() && page.embedSrcs.size() < MAX_EMBEDS) {
            page.embedSrcs.add(src);
        }
    }

    /**
     * The addresses of a {@code srcset}, as HTML parses it: each candidate is a URL (any run of
     * characters but white space, commas included, as in a {@code data:} URL or {@code
     * ?crop=faces,edges}) and its size, and a comma outside brackets ends the size.
     */
    static List<String> srcset(String value) {
        List<String> urls = new ArrayList<>();
        int n = value.length();
        int i = 0;
        while (i < n && urls.size() < MAX_EMBEDS) {
            while (i < n && (isHtmlSpace(value.charAt(i)) || value.charAt(i) == ',')) {
                i++;
            }
            int start = i;
            while (i < n && !isHtmlSpace(value.charAt(i))) {
                i++;
            }
            String url = value.substring(start, i);
            if (url.endsWith(",")) {
                url = url.replaceFirst(",+$", "");
            } else {
                for (int depth = 0; i < n; i++) {
                    char c = value.charAt(i);
                    if (c == '(') {
                        depth++;
                    } else if (c == ')' && depth > 0) {
                        depth--;
                    } else if (c == ',' && depth == 0) {
                        i++;
                        break;
                    }
                }
            }
            if (!url.isEmpty()) {
                urls.add(url);
            }
        }
        return urls;
    }

    private static boolean isHtmlSpace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r';
    }

    /**
     * The address in a refresh value, as HTML reads it ({@code 5; url=/next}, {@code 0; URL =
     * '/next'}, {@code 0; /next}), or {@code null} when it names none: a delay alone, or a value
     * that does not start with a delay ({@code url=/next}), which a browser ignores.
     */
    static String refreshUrl(String content) {
        int n = content.length();
        int i = skipHtmlSpace(content, 0);
        int start = i;
        while (i < n && content.charAt(i) >= '0' && content.charAt(i) <= '9') {
            i++;
        }
        if (i == start && (i >= n || content.charAt(i) != '.')) {
            return null;
        }
        while (i < n
                && ((content.charAt(i) >= '0' && content.charAt(i) <= '9')
                        || content.charAt(i) == '.')) {
            i++;
        }
        if (i < n) {
            char c = content.charAt(i);
            if (c != ';' && c != ',' && !isHtmlSpace(c)) {
                return null;
            }
            i = skipHtmlSpace(content, i);
            if (i < n && (content.charAt(i) == ';' || content.charAt(i) == ',')) {
                i++;
            }
            i = skipHtmlSpace(content, i);
        }
        if (i >= n) {
            return null;
        }
        // "url =" is optional; so are quotes around the address.
        String url = content.substring(i);
        if ((content.charAt(i) | 0x20) == 'u') {
            int p = i + 1;
            if (p + 1 < n
                    && (content.charAt(p) | 0x20) == 'r'
                    && (content.charAt(p + 1) | 0x20) == 'l') {
                p = skipHtmlSpace(content, p + 2);
                if (p < n && content.charAt(p) == '=') {
                    url = unquoted(content, skipHtmlSpace(content, p + 1));
                }
            }
        } else {
            url = unquoted(content, i);
        }
        url = url.strip();
        return url.isEmpty() ? null : url;
    }

    /** The rest of a value from {@code from}, up to its closing quote if it starts with one. */
    private static String unquoted(String value, int from) {
        if (from < value.length() && (value.charAt(from) == '\'' || value.charAt(from) == '"')) {
            String rest = value.substring(from + 1);
            int end = rest.indexOf(value.charAt(from));
            return end < 0 ? rest : rest.substring(0, end);
        }
        return value.substring(from);
    }

    private static int skipHtmlSpace(String value, int from) {
        int i = from;
        while (i < value.length() && isHtmlSpace(value.charAt(i))) {
            i++;
        }
        return i;
    }

    public List<Link> getLinks() {
        return links;
    }

    public List<PageForm> getForms() {
        return forms;
    }

    public List<Control> getControls() {
        return controls;
    }

    public List<String> getComments() {
        return comments;
    }

    public List<String> getInlineScripts() {
        return inlineScripts;
    }

    public List<String> getScriptSrcs() {
        return scriptSrcs;
    }

    /** Images, media sources, embeds and objects the page names, in document order. */
    public List<String> getEmbedSrcs() {
        return embedSrcs;
    }

    public List<String> getFrameSrcs() {
        return frameSrcs;
    }

    /** The elements with {@code data-*} attributes, up to {@link #MAX_DATA_ELEMENTS}. */
    public List<DataElement> getDataElements() {
        return dataElements;
    }

    public List<String> getEventHandlers() {
        return eventHandlers;
    }

    public String getMetaRefresh() {
        return metaRefresh;
    }

    public String getBaseHref() {
        return baseHref;
    }

    /** The visible text (no scripts or styles). */
    public String getText() {
        return text;
    }
}
