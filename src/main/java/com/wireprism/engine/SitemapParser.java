package com.wireprism.engine;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.ErrorHandler;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Hardened XXE-proof XML sitemap parser harvesting {@code <loc>} URLs from {@code <urlset>}
 * and {@code <sitemapindex>} documents (max 512 KiB per file, max 5 files, index depth max 1).
 */
public final class SitemapParser {
    public static final int MAX_SITEMAP_BYTES = 524_288; // 512 KiB
    public static final int MAX_SITEMAP_FILES = 5;
    public static final int MAX_INDEX_DEPTH = 1;
    private static final int MAX_URLS_PER_SITEMAP = 1000;

    private SitemapParser() {
    }

    public record SitemapResult(List<String> pageUrls, List<String> childSitemapUrls, boolean parseFailed) {
        public SitemapResult {
            pageUrls = pageUrls == null ? List.of() : List.copyOf(pageUrls);
            childSitemapUrls = childSitemapUrls == null ? List.of() : List.copyOf(childSitemapUrls);
        }
    }

    public static SitemapResult parse(String xmlContent) {
        if (xmlContent == null || xmlContent.isBlank()) {
            return new SitemapResult(List.of(), List.of(), false);
        }
        String bounded = xmlContent.length() > MAX_SITEMAP_BYTES
                ? xmlContent.substring(0, MAX_SITEMAP_BYTES)
                : xmlContent;
        if (bounded.length() < xmlContent.length()) {
            return new SitemapResult(List.of(), List.of(), true);
        }

        Document document;
        try {
            document = parseHardenedXml(bounded);
        } catch (IOException | SAXException | ParserConfigurationException ex) {
            return new SitemapResult(List.of(), List.of(), true);
        }

        Element root = document.getDocumentElement();
        if (root == null) {
            return new SitemapResult(List.of(), List.of(), false);
        }

        String rootName = localName(root);
        Set<String> pageUrls = new LinkedHashSet<>();
        Set<String> childSitemaps = new LinkedHashSet<>();

        if ("urlset".equals(rootName)) {
            collectLocs(root, "url", pageUrls);
        } else if ("sitemapindex".equals(rootName)) {
            collectLocs(root, "sitemap", childSitemaps);
        }
        return new SitemapResult(new ArrayList<>(pageUrls), new ArrayList<>(childSitemaps), false);
    }

    private static void collectLocs(Element root, String containerName, Set<String> target) {
        NodeList children = root.getChildNodes();
        for (int i = 0; i < children.getLength() && target.size() < MAX_URLS_PER_SITEMAP; i++) {
            Node child = children.item(i);
            if (child.getNodeType() != Node.ELEMENT_NODE) {
                continue;
            }
            if (!containerName.equals(localName(child))) {
                continue;
            }
            NodeList grandChildren = child.getChildNodes();
            for (int j = 0; j < grandChildren.getLength(); j++) {
                Node gc = grandChildren.item(j);
                if (gc.getNodeType() == Node.ELEMENT_NODE && "loc".equals(localName(gc))) {
                    String text = gc.getTextContent();
                    if (text != null) {
                        String trimmed = text.trim();
                        if (!trimmed.isEmpty() && target.size() < MAX_URLS_PER_SITEMAP) {
                            target.add(trimmed);
                        }
                    }
                    break;
                }
            }
        }
    }

    private static String localName(Node node) {
        String local = node.getLocalName();
        if (local != null && !local.isEmpty()) {
            return local.toLowerCase(Locale.ROOT);
        }
        String name = node.getNodeName();
        int colon = name.indexOf(':');
        return (colon >= 0 ? name.substring(colon + 1) : name).toLowerCase(Locale.ROOT);
    }

    private static Document parseHardenedXml(String xml)
            throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.setEntityResolver((publicId, systemId) -> new InputSource(new StringReader("")));
        builder.setErrorHandler(new ErrorHandler() {
            @Override
            public void warning(SAXParseException exception) {
                // Suppress raw Xerces stderr noise while permitting valid parsing to proceed.
            }

            @Override
            public void error(SAXParseException exception) throws SAXException {
                throw exception;
            }

            @Override
            public void fatalError(SAXParseException exception) throws SAXException {
                throw exception;
            }
        });
        return builder.parse(new InputSource(new StringReader(xml)));
    }
}
