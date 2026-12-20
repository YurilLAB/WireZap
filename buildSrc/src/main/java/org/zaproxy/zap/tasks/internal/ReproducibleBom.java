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
package org.zaproxy.zap.tasks.internal;

import com.fasterxml.jackson.core.util.DefaultIndenter;
import com.fasterxml.jackson.core.util.DefaultPrettyPrinter;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.apache.commons.codec.digest.DigestUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/**
 * Makes a CycloneDX BOM written by the CycloneDX Gradle plugin the same in every build of the same
 * sources.
 *
 * <p>The plugin gives every BOM a random serial number and the time it was written, so the core
 * JAR, which carries its BOM, differed between two builds of one commit. This does what the
 * CycloneDX Maven plugin does in its reproducible mode: the metadata loses its timestamp and gains
 * the property {@code cdx:reproducible=enabled}, and the serial number is a name-based UUID. Here
 * the name is the artifact's coordinates and the SHA-256 of the BOM without its serial number, so
 * two BOMs with the same contents have the same serial number and any change of contents gives a
 * new one.
 */
public final class ReproducibleBom {

    static final String PROPERTY = "cdx:reproducible";

    /**
     * Where the sources come from, as every build records it: the CycloneDX plugin otherwise writes
     * the checkout's {@code git remote get-url origin}, so a fork, an SSH clone or a copy without
     * {@code .git} built a core JAR that differed from CI's.
     */
    public static final String REPOSITORY = "https://github.com/YurilLAB/WireZap";
    private static final String CYCLONEDX_XML_PREFIX = "http://cyclonedx.org/schema/bom/";

    private ReproducibleBom() {}

    /**
     * Rewrites the JSON BOM in place.
     *
     * @param file the BOM.
     * @param coordinates the artifact the BOM describes, {@code group:name:version}.
     * @throws IOException if the file cannot be read or written, or is not a JSON object.
     */
    public static void json(Path file, String coordinates) throws IOException {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode read = mapper.readTree(file.toFile());
        if (!(read instanceof ObjectNode)) {
            throw new IOException("Not a CycloneDX JSON BOM: " + file);
        }
        ObjectNode bom = (ObjectNode) read;
        bom.remove("serialNumber");
        JsonNode metadata = bom.get("metadata");
        if (metadata instanceof ObjectNode) {
            ObjectNode meta = (ObjectNode) metadata;
            meta.remove("timestamp");
            if (meta.get("component") instanceof ObjectNode) {
                pinRepository((ObjectNode) meta.get("component"));
            }
            JsonNode existing = meta.get("properties");
            ArrayNode properties =
                    existing instanceof ArrayNode
                            ? (ArrayNode) existing
                            : meta.putArray("properties");
            if (!hasProperty(properties)) {
                properties.addObject().put("name", PROPERTY).put("value", "enabled");
            }
        }
        String serial = serialNumber(coordinates, mapper.writeValueAsBytes(bom));

        // The serial number goes where the plugin writes it, after the specification version.
        ObjectNode out = mapper.createObjectNode();
        Iterator<Map.Entry<String, JsonNode>> fields = bom.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            out.set(field.getKey(), field.getValue());
            if ("specVersion".equals(field.getKey())) {
                out.put("serialNumber", serial);
            }
        }
        if (!out.has("serialNumber")) {
            out.put("serialNumber", serial);
        }
        DefaultPrettyPrinter printer =
                new DefaultPrettyPrinter()
                        .withObjectIndenter(DefaultIndenter.SYSTEM_LINEFEED_INSTANCE.withLinefeed("\n"));
        StringWriter text = new StringWriter();
        mapper.writer(printer).writeValue(text, out);
        Files.writeString(file, text + "\n", StandardCharsets.UTF_8);
    }

    /**
     * Rewrites the XML BOM in place.
     *
     * @param file the BOM.
     * @param coordinates the artifact the BOM describes, {@code group:name:version}.
     * @throws IOException if the file cannot be read, parsed or written.
     */
    public static void xml(Path file, String coordinates) throws IOException {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setExpandEntityReferences(false);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            Document document = factory.newDocumentBuilder().parse(file.toFile());
            Element bom = document.getDocumentElement();
            String ns = bom.getNamespaceURI();
            if (!"bom".equals(bom.getLocalName())
                    || ns == null
                    || !ns.startsWith(CYCLONEDX_XML_PREFIX)) {
                throw new IOException("Not a CycloneDX XML BOM: " + file);
            }
            bom.removeAttribute("serialNumber");
            Element metadata = child(bom, ns, "metadata");
            if (metadata != null) {
                Element timestamp = child(metadata, ns, "timestamp");
                if (timestamp != null) {
                    removeWithIndent(timestamp);
                }
                Element component = child(metadata, ns, "component");
                if (component != null) {
                    pinRepository(document, component, ns);
                }
                Element properties = child(metadata, ns, "properties");
                if (properties == null) {
                    properties = document.createElementNS(ns, "properties");
                    metadata.appendChild(properties);
                }
                if (!hasProperty(properties, ns)) {
                    Element property = document.createElementNS(ns, "property");
                    property.setAttribute("name", PROPERTY);
                    property.setTextContent("enabled");
                    properties.appendChild(property);
                }
            }
            bom.setAttribute("serialNumber", serialNumber(coordinates, serialize(document, false)));
            Files.write(file, serialize(document, true));
        } catch (ParserConfigurationException | SAXException | TransformerException e) {
            throw new IOException("Failed to rewrite the XML BOM " + file, e);
        }
    }

    /**
     * The serial number of a BOM with the given contents: {@code urn:uuid:} and a name-based UUID
     * of the coordinates and the SHA-256 of the contents.
     */
    static String serialNumber(String coordinates, byte[] contents) {
        String name = coordinates + ";sha256=" + DigestUtils.sha256Hex(contents);
        return "urn:uuid:" + UUID.nameUUIDFromBytes(name.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean hasProperty(ArrayNode properties) {
        for (JsonNode property : properties) {
            if (PROPERTY.equals(property.path("name").asText(null))) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasProperty(Element properties, String ns) {
        NodeList list = properties.getElementsByTagNameNS(ns, "property");
        for (int i = 0; i < list.getLength(); i++) {
            if (PROPERTY.equals(((Element) list.item(i)).getAttribute("name"))) {
                return true;
            }
        }
        return false;
    }

    private static Element child(Element parent, String ns, String name) {
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element
                    && ns.equals(node.getNamespaceURI())
                    && name.equals(node.getLocalName())) {
                return (Element) node;
            }
        }
        return null;
    }

    /** The component's VCS reference, in place of the plugin's (or added): {@link #REPOSITORY}. */
    static void pinRepository(ObjectNode component) {
        JsonNode existing = component.get("externalReferences");
        ArrayNode references =
                existing instanceof ArrayNode
                        ? (ArrayNode) existing
                        : component.putArray("externalReferences");
        boolean pinned = false;
        for (int i = references.size() - 1; i >= 0; i--) {
            JsonNode reference = references.get(i);
            if ("vcs".equals(reference.path("type").asText(null))) {
                if (pinned || !(reference instanceof ObjectNode)) {
                    references.remove(i);
                } else {
                    ((ObjectNode) reference).put("url", REPOSITORY);
                    pinned = true;
                }
            }
        }
        if (!pinned) {
            references.addObject().put("type", "vcs").put("url", REPOSITORY);
        }
    }

    private static void pinRepository(Document document, Element component, String ns) {
        Element references = child(component, ns, "externalReferences");
        if (references == null) {
            references = document.createElementNS(ns, "externalReferences");
            component.appendChild(references);
        }
        boolean pinned = false;
        NodeList children = references.getChildNodes();
        for (int i = children.getLength() - 1; i >= 0; i--) {
            Node node = children.item(i);
            if (node instanceof Element
                    && "reference".equals(node.getLocalName())
                    && "vcs".equals(((Element) node).getAttribute("type"))) {
                Element url = child((Element) node, ns, "url");
                if (pinned || url == null) {
                    removeWithIndent((Element) node);
                } else {
                    url.setTextContent(REPOSITORY);
                    pinned = true;
                }
            }
        }
        if (!pinned) {
            Element reference = document.createElementNS(ns, "reference");
            reference.setAttribute("type", "vcs");
            Element url = document.createElementNS(ns, "url");
            url.setTextContent(REPOSITORY);
            reference.appendChild(url);
            references.appendChild(reference);
        }
    }

    private static void removeWithIndent(Element element) {
        Node before = element.getPreviousSibling();
        if (before != null
                && before.getNodeType() == Node.TEXT_NODE
                && before.getTextContent().isBlank()) {
            element.getParentNode().removeChild(before);
        }
        element.getParentNode().removeChild(element);
    }

    private static byte[] serialize(Document document, boolean declaration)
            throws TransformerException {
        var transformer = TransformerFactory.newInstance().newTransformer();
        transformer.setOutputProperty(OutputKeys.ENCODING, "UTF-8");
        transformer.setOutputProperty(
                OutputKeys.OMIT_XML_DECLARATION, declaration ? "no" : "yes");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        transformer.transform(new DOMSource(document), new StreamResult(out));
        return out.toByteArray();
    }
}
