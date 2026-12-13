/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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
    private String metaRefresh;
    private String baseHref;
    private String text = "";

    private HtmlPage() {}

    public static HtmlPage parse(String html) {
        HtmlPage page = new HtmlPage();
        Source source = new Source(html);
        source.setLogger(null);
        source.fullSequentialParse();
        for (Element e : source.getAllElements()) {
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
                    page.forms.add(new PageForm(form(e), tagPath(e)));
                    break;
                case HTMLElementName.INPUT:
                case HTMLElementName.BUTTON:
                case HTMLElementName.SELECT:
                case HTMLElementName.TEXTAREA:
                    if (!insideForm(e)) {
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
                for (Attribute a : e.getAttributes()) {
                    if (a.getName().toLowerCase(Locale.ROOT).startsWith("on")
                            && a.getValue() != null) {
                        page.eventHandlers.add(a.getValue());
                    }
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
        page.text = source.getTextExtractor().toString();
        return page;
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

    private static FormModel form(Element formElement) {
        List<FormModel.Field> fields = new ArrayList<>();
        List<FormModel.Submit> submits = new ArrayList<>();
        for (Element e : formElement.getAllElements()) {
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

    /** The addresses of a {@code srcset}: comma-separated candidates, each a URL and a size. */
    static List<String> srcset(String value) {
        List<String> urls = new ArrayList<>();
        if (value.isEmpty()) {
            return urls;
        }
        for (String candidate : value.split(",", MAX_EMBEDS + 1)) {
            String url = candidate.strip().split("\\s+", 2)[0];
            if (!url.isEmpty() && urls.size() < MAX_EMBEDS) {
                urls.add(url);
            }
        }
        return urls;
    }

    /** The address in a refresh value ({@code 5; url=/next}), or {@code null}. */
    static String refreshUrl(String content) {
        int idx = content.toLowerCase(Locale.ROOT).indexOf("url=");
        if (idx < 0) {
            return null;
        }
        String url = content.substring(idx + 4).trim();
        if (url.length() > 1
                && (url.charAt(0) == '\'' || url.charAt(0) == '"')
                && url.charAt(url.length() - 1) == url.charAt(0)) {
            url = url.substring(1, url.length() - 1);
        }
        return url.isEmpty() ? null : url;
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
