package io.xdr.rasp.detectors;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.io.StringReader;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.TransformerFactory;
import org.xml.sax.EntityResolver;
import org.xml.sax.InputSource;
import org.xml.sax.SAXNotRecognizedException;
import org.xml.sax.SAXNotSupportedException;

/**
 * XML External Entity (XXE) hardener for JDK JAXP/StAX parser factories plus a blocking
 * {@link EntityResolver} preventing external entity URI resolution.
 */
public final class XxeHardener {

    private static final String FEATURE_DISALLOW_DOCTYPE =
            "http://apache.org/xml/features/disallow-doctype-decl";
    private static final String FEATURE_EXTERNAL_GENERAL_ENTITIES =
            "http://xml.org/sax/features/external-general-entities";
    private static final String FEATURE_EXTERNAL_PARAM_ENTITIES =
            "http://xml.org/sax/features/external-parameter-entities";
    private static final String FEATURE_LOAD_EXTERNAL_DTD =
            "http://apache.org/xml/features/nonvalidating/load-external-dtd";

    private static final List<String> BLOCKED_EXTERNAL_SCHEMES =
            List.of(
                    "file:",
                    "http:",
                    "https:",
                    "ftp:",
                    "jar:",
                    "netdoc:",
                    "gopher:",
                    "expect:",
                    "php:");

    private XxeHardener() {}

    /** Hardens a {@link DocumentBuilderFactory} against XXE, external DTDs, and XInclude. */
    public static DocumentBuilderFactory harden(DocumentBuilderFactory factory) {
        Objects.requireNonNull(factory, "factory");
        setFeatureStrict(factory, XMLConstants.FEATURE_SECURE_PROCESSING, true);
        setFeatureStrict(factory, FEATURE_DISALLOW_DOCTYPE, true);
        setFeatureStrict(factory, FEATURE_EXTERNAL_GENERAL_ENTITIES, false);
        setFeatureStrict(factory, FEATURE_EXTERNAL_PARAM_ENTITIES, false);
        setFeatureStrict(factory, FEATURE_LOAD_EXTERNAL_DTD, false);
        trySetAttribute(factory, XMLConstants.ACCESS_EXTERNAL_DTD, "");
        trySetAttribute(factory, XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        return factory;
    }

    /** Hardens a {@link SAXParserFactory} against XXE, external DTDs, and XInclude. */
    public static SAXParserFactory harden(SAXParserFactory factory) {
        Objects.requireNonNull(factory, "factory");
        setFeatureStrict(factory, XMLConstants.FEATURE_SECURE_PROCESSING, true);
        setFeatureStrict(factory, FEATURE_DISALLOW_DOCTYPE, true);
        setFeatureStrict(factory, FEATURE_EXTERNAL_GENERAL_ENTITIES, false);
        setFeatureStrict(factory, FEATURE_EXTERNAL_PARAM_ENTITIES, false);
        setFeatureStrict(factory, FEATURE_LOAD_EXTERNAL_DTD, false);
        factory.setXIncludeAware(false);
        return factory;
    }

    /** Hardens a StAX {@link XMLInputFactory} against DTD and external entity expansion. */
    public static XMLInputFactory harden(XMLInputFactory factory) {
        Objects.requireNonNull(factory, "factory");
        trySetProperty(factory, XMLInputFactory.SUPPORT_DTD, Boolean.FALSE);
        trySetProperty(factory, XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, Boolean.FALSE);
        trySetProperty(factory, XMLConstants.ACCESS_EXTERNAL_DTD, "");
        trySetProperty(factory, XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        return factory;
    }

    /** Hardens a {@link TransformerFactory} against external DTDs and stylesheets. */
    public static TransformerFactory harden(TransformerFactory factory) {
        Objects.requireNonNull(factory, "factory");
        try {
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        } catch (Exception ignored) {
            // Optional on non-standard JAXP providers.
        }
        try {
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        } catch (IllegalArgumentException ignored) {
            // Optional.
        }
        try {
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        } catch (IllegalArgumentException ignored) {
            // Optional.
        }
        return factory;
    }

    /**
     * Checks an XML {@link EntityResolver} {@code systemId}/{@code publicId} against external
     * schemes and enforces RASP blocking via {@code jvm.xxe.external_entity}.
     */
    public static Verdict checkExternalEntityUri(
            RaspRuntimeClient client, String publicId, String systemId) {
        String candidate = systemId == null ? "" : systemId.trim();
        if (candidate.isEmpty()) {
            return Verdict.allow();
        }
        String lower = candidate.toLowerCase(Locale.ROOT);
        for (String scheme : BLOCKED_EXTERNAL_SCHEMES) {
            if (lower.startsWith(scheme)) {
                String summary = "External XML entity URI blocked: " + candidate;
                Verdict verdict =
                        client.reportVmDetection(
                                ContextHolder.current(),
                                "jvm.xxe.external_entity",
                                "xxe",
                                true,
                                summary,
                                candidate + (publicId == null ? "" : " publicId=" + publicId),
                                Collections.emptyList(),
                                "");
                client.enforceVerdict(verdict, summary, null);
                return verdict;
            }
        }
        return Verdict.allow();
    }

    /** Returns an {@link EntityResolver} that blocks any external entity URI resolution. */
    public static EntityResolver blockingEntityResolver(RaspRuntimeClient client) {
        Objects.requireNonNull(client, "client");
        return (publicId, systemId) -> {
            checkExternalEntityUri(client, publicId, systemId);
            return new InputSource(new StringReader(""));
        };
    }

    private static void setFeatureStrict(
            DocumentBuilderFactory factory, String feature, boolean value) {
        try {
            factory.setFeature(feature, value);
        } catch (ParserConfigurationException e) {
            if (FEATURE_DISALLOW_DOCTYPE.equals(feature)) {
                throw new IllegalStateException("XML parser does not support disallow-doctype-decl", e);
            }
        }
    }

    private static void setFeatureStrict(
            SAXParserFactory factory, String feature, boolean value) {
        try {
            factory.setFeature(feature, value);
        } catch (ParserConfigurationException | SAXNotRecognizedException | SAXNotSupportedException e) {
            if (FEATURE_DISALLOW_DOCTYPE.equals(feature)) {
                throw new IllegalStateException("SAX parser does not support disallow-doctype-decl", e);
            }
        }
    }

    private static void trySetAttribute(DocumentBuilderFactory factory, String name, Object value) {
        try {
            factory.setAttribute(name, value);
        } catch (IllegalArgumentException ignored) {
            // Some third-party JAXP implementations reject XMLConstants attributes.
        }
    }

    private static void trySetProperty(XMLInputFactory factory, String name, Object value) {
        try {
            factory.setProperty(name, value);
        } catch (IllegalArgumentException ignored) {
            // Optional StAX property.
        }
    }
}
