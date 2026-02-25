package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;

import org.apache.xerces.parsers.SAXParser;
import org.apache.xerces.util.XMLGrammarPoolImpl;
import org.apache.xerces.xni.grammars.XMLGrammarPool;

import org.xml.sax.*;
import org.xml.sax.helpers.DefaultHandler;

import java.io.*;
import java.util.*;

@SpringBootApplication
@RestController
public class VulnerableXercesApplication {

    private static final String SCHEMA_VALIDATION_FEATURE =
        "http://apache.org/xml/features/validation/schema";
    private static final String GRAMMAR_POOL_PROPERTY =
        "http://apache.org/xml/properties/internal/grammar-pool";
    private static final String USE_GRAMMAR_POOL_ONLY =
        "http://apache.org/xml/features/internal/validation/schema/use-grammar-pool-only";

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", "healthy");
        result.put("vulnerability", "CVE-2020-14338");
        result.put("package", "xerces:xercesImpl 2.12.0");
        result.put("class", "org.apache.xerces.impl.xs.XMLSchemaValidator");
        result.put("function", "handleStartElement");
        result.put("java_version", System.getProperty("java.version"));
        return result;
    }

    /**
     * Validates XML with grammar-pool-only mode enabled.
     * CVE-2020-14338: handleStartElement() bypasses pool-only restriction
     * and still attempts schema type detection from xsi attributes/namespaces.
     */
    @PostMapping(value = "/api/validate/pool-only",
                 consumes = {MediaType.APPLICATION_XML_VALUE, MediaType.TEXT_XML_VALUE, "application/xml;charset=UTF-8"})
    public Map<String, Object> validatePoolOnly(@RequestBody String xml) {
        return doValidation(xml, true);
    }

    @PostMapping(value = "/api/validate/normal",
                 consumes = {MediaType.APPLICATION_XML_VALUE, MediaType.TEXT_XML_VALUE, "application/xml;charset=UTF-8"})
    public Map<String, Object> validateNormal(@RequestBody String xml) {
        return doValidation(xml, false);
    }

    private Map<String, Object> doValidation(String xml, boolean poolOnly) {
        Map<String, Object> result = new LinkedHashMap<>();
        List<String> errors = new ArrayList<>();
        List<String> entityResolveAttempts = new ArrayList<>();
        List<String> elementsProcessed = new ArrayList<>();

        try {
            // Use Xerces SAXParser directly (not JDK's)
            SAXParser parser = new SAXParser();

            // Enable schema validation
            parser.setFeature("http://xml.org/sax/features/validation", true);
            parser.setFeature(SCHEMA_VALIDATION_FEATURE, true);
            parser.setFeature("http://xml.org/sax/features/namespaces", true);

            if (poolOnly) {
                // Create empty grammar pool and lock it
                XMLGrammarPoolImpl pool = new XMLGrammarPoolImpl();
                pool.lockPool();
                parser.setProperty(GRAMMAR_POOL_PROPERTY, pool);
                result.put("grammar_pool", "empty_locked");

                try {
                    parser.setFeature(USE_GRAMMAR_POOL_ONLY, true);
                    result.put("pool_only_feature_set", true);
                } catch (SAXNotRecognizedException | SAXNotSupportedException e) {
                    result.put("pool_only_feature_set", false);
                    result.put("pool_only_feature_error", e.getMessage());
                }
            }

            // Track entity/schema resolution attempts
            parser.setEntityResolver((publicId, systemId) -> {
                String msg = "schema_resolve:" + systemId;
                entityResolveAttempts.add(msg);
                System.out.println("[VULN-DETECT] Entity resolution attempted: " + systemId);
                return new InputSource(new StringReader(""));
            });

            // Track element processing and schema-related errors
            parser.setContentHandler(new DefaultHandler() {
                @Override
                public void startElement(String uri, String localName, String qName, Attributes attrs) {
                    StringBuilder sb = new StringBuilder();
                    sb.append(qName);
                    if (uri != null && !uri.isEmpty()) sb.append(" (ns:").append(uri).append(")");
                    for (int i = 0; i < attrs.getLength(); i++) {
                        if (attrs.getQName(i).startsWith("xsi:")) {
                            sb.append(" [").append(attrs.getQName(i)).append("=").append(attrs.getValue(i)).append("]");
                        }
                    }
                    elementsProcessed.add(sb.toString());
                    System.out.println("[XERCES] handleStartElement: " + sb);
                }
            });

            parser.setErrorHandler(new DefaultHandler() {
                @Override
                public void error(SAXParseException e) {
                    errors.add(e.getMessage());
                    System.out.println("[XERCES-ERROR] " + e.getMessage());
                }
                @Override
                public void warning(SAXParseException e) {
                    errors.add("WARN: " + e.getMessage());
                }
                @Override
                public void fatalError(SAXParseException e) throws SAXException {
                    errors.add("FATAL: " + e.getMessage());
                    throw e;
                }
            });

            parser.parse(new InputSource(new StringReader(xml)));
            result.put("parsed", true);

        } catch (Exception e) {
            result.put("parsed", false);
            result.put("exception_type", e.getClass().getName());
            result.put("exception_message", e.getMessage());
        }

        result.put("pool_only_mode", poolOnly);
        result.put("validation_errors", errors);
        result.put("entity_resolve_attempts", entityResolveAttempts);
        result.put("elements_processed", elementsProcessed);

        // Vulnerability indicators
        boolean schemaProcessed = errors.stream().anyMatch(e ->
            e.contains("schema") || e.contains("Schema") ||
            e.contains("cvc-") || e.contains("type") ||
            e.contains("declaration") || e.contains("Cannot find") ||
            e.contains("not valid") || e.contains("complexType") ||
            e.contains("element") || e.contains("attribute"));
        boolean externalResolved = !entityResolveAttempts.isEmpty();

        result.put("schema_validation_triggered", schemaProcessed);
        result.put("external_resolution_attempted", externalResolved);

        if (poolOnly && (schemaProcessed || externalResolved)) {
            result.put("vulnerability_status", "VULNERABLE");
            result.put("detail", "CVE-2020-14338: handleStartElement() processed schema info despite grammar-pool-only mode");
        } else if (poolOnly) {
            result.put("vulnerability_status", "NEEDS_INVESTIGATION");
        } else {
            result.put("vulnerability_status", "BASELINE");
        }

        return result;
    }

    public static void main(String[] args) {
        System.out.println("[*] Starting vulnerable Xerces application");
        System.out.println("[*] CVE-2020-14338: XMLSchemaValidator.handleStartElement grammar-pool-only bypass");
        System.out.println("[*] Package: xerces:xercesImpl 2.12.0");
        System.out.println("[*] Vulnerable class: org.apache.xerces.impl.xs.XMLSchemaValidator");
        System.out.println("[*] Vulnerable function: handleStartElement");
        System.out.println("[*] Java version: " + System.getProperty("java.version"));
        SpringApplication.run(VulnerableXercesApplication.class, args);
    }
}
