package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;

import org.apache.xerces.parsers.SAXParser;
import org.xml.sax.*;
import org.xml.sax.helpers.DefaultHandler;

import java.io.*;
import java.util.*;

@SpringBootApplication
@RestController
public class VulnerableXercesHashApp {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", "healthy");
        result.put("vulnerability", "CVE-2012-0881");
        result.put("package", "xerces:xercesImpl 2.11.0");
        result.put("class", "org.apache.xerces.util.XMLAttributesImpl");
        result.put("function", "addAttribute");
        result.put("java_version", System.getProperty("java.version"));
        return result;
    }

    /**
     * Parse XML using Xerces SAXParser directly (not JDK's internal copy).
     * CVE-2012-0881: Deterministic hash in XMLAttributesImpl.addAttribute()
     * allows O(n^2) CPU consumption via crafted attribute/element names.
     */
    @PostMapping(value = "/api/parse",
                 consumes = {MediaType.APPLICATION_XML_VALUE, MediaType.TEXT_XML_VALUE,
                             MediaType.TEXT_PLAIN_VALUE, "application/xml;charset=UTF-8"})
    public Map<String, Object> parseXml(@RequestBody String xml) {
        Map<String, Object> result = new LinkedHashMap<>();
        List<String> errors = new ArrayList<>();
        int[] elementCount = {0};
        int[] attrCount = {0};

        long startTime = System.nanoTime();
        try {
            SAXParser parser = new SAXParser();
            parser.setFeature("http://xml.org/sax/features/namespaces", true);
            parser.setFeature("http://xml.org/sax/features/namespace-prefixes", true);

            parser.setContentHandler(new DefaultHandler() {
                @Override
                public void startElement(String uri, String localName, String qName, Attributes attrs) {
                    elementCount[0]++;
                    attrCount[0] += attrs.getLength();
                }
            });

            parser.setErrorHandler(new DefaultHandler() {
                @Override
                public void error(SAXParseException e) { errors.add(e.getMessage()); }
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
            result.put("exception", e.getClass().getName() + ": " + e.getMessage());
        }

        long elapsed = (System.nanoTime() - startTime) / 1_000_000;
        result.put("parse_time_ms", elapsed);
        result.put("element_count", elementCount[0]);
        result.put("attribute_count", attrCount[0]);
        result.put("errors", errors);
        result.put("parser_class", "org.apache.xerces.parsers.SAXParser");
        return result;
    }

    /**
     * Parse XML via JDK's SAXParser (for baseline comparison).
     */
    @PostMapping(value = "/api/parse/jdk",
                 consumes = {MediaType.APPLICATION_XML_VALUE, MediaType.TEXT_XML_VALUE,
                             MediaType.TEXT_PLAIN_VALUE, "application/xml;charset=UTF-8"})
    public Map<String, Object> parseXmlJdk(@RequestBody String xml) {
        Map<String, Object> result = new LinkedHashMap<>();
        int[] elementCount = {0};
        int[] attrCount = {0};

        long startTime = System.nanoTime();
        try {
            javax.xml.parsers.SAXParserFactory factory = javax.xml.parsers.SAXParserFactory.newInstance();
            factory.setNamespaceAware(true);
            javax.xml.parsers.SAXParser parser = factory.newSAXParser();

            parser.parse(new InputSource(new StringReader(xml)), new DefaultHandler() {
                @Override
                public void startElement(String uri, String localName, String qName, Attributes attrs) {
                    elementCount[0]++;
                    attrCount[0] += attrs.getLength();
                }
            });
            result.put("parsed", true);
        } catch (Exception e) {
            result.put("parsed", false);
            result.put("exception", e.getClass().getName() + ": " + e.getMessage());
        }

        long elapsed = (System.nanoTime() - startTime) / 1_000_000;
        result.put("parse_time_ms", elapsed);
        result.put("element_count", elementCount[0]);
        result.put("attribute_count", attrCount[0]);
        result.put("parser_class", "JDK default SAXParser");
        return result;
    }

    public static void main(String[] args) {
        System.out.println("[*] Starting vulnerable Xerces application");
        System.out.println("[*] CVE-2012-0881: Hash collision DoS in XMLAttributesImpl.addAttribute()");
        System.out.println("[*] Package: xerces:xercesImpl 2.11.0 (all versions before 2.12.0)");
        System.out.println("[*] Java version: " + System.getProperty("java.version"));
        SpringApplication.run(VulnerableXercesHashApp.class, args);
    }
}
