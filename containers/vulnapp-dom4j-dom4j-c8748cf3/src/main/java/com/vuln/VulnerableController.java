package com.vuln;

import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;
import org.springframework.http.MediaType;
import org.dom4j.Document;
import org.dom4j.DocumentHelper;
import org.dom4j.Element;
import org.dom4j.Namespace;
import org.dom4j.QName;
import org.dom4j.io.XMLWriter;
import org.dom4j.io.OutputFormat;
import java.io.StringWriter;

/**
 * Controller exposing CVE-2018-1000632 vulnerability
 * dom4j 1.6.1 accepts ANY string as XML element/attribute names
 * without validation, allowing XML injection/document tampering.
 *
 * Vulnerable methods: Element.addElement(), Element.addAttribute()
 * Root cause: QName constructor has no input validation
 */
@RestController
public class VulnerableController {

    @GetMapping("/")
    public ResponseEntity<String> health() {
        return ResponseEntity.ok("dom4j XML Injection Demo - CVE-2018-1000632 - dom4j 1.6.1");
    }

    @GetMapping("/api/health")
    public ResponseEntity<String> apiHealth() {
        return ResponseEntity.ok("{\"status\":\"healthy\",\"cve\":\"CVE-2018-1000632\",\"vulnerable\":true,\"package\":\"dom4j:dom4j:1.6.1\"}");
    }

    /**
     * VULNERABLE: Creates XML document with user-controlled element name
     * dom4j 1.6.1 does NOT validate element names - accepts <, >, &, ", ' etc.
     * This allows XML injection/document structure tampering.
     */
    @PostMapping(value = "/vulnerable/xml/create",
                 consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
                 produces = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> createXml(
            @RequestParam String elementName,
            @RequestParam(defaultValue = "test-value") String elementValue) {
        try {
            System.out.println("[VULN] Received element name: " + elementName);

            Document document = DocumentHelper.createDocument();
            Element root = document.addElement("root");

            // VULNERABLE: addElement() passes user input directly to QName constructor
            // No validation on element name characters
            Element userElement = root.addElement(elementName);
            userElement.setText(elementValue);

            String xml = documentToString(document);
            System.out.println("[VULN] Generated XML: " + xml);

            return ResponseEntity.ok(xml);
        } catch (Exception e) {
            System.err.println("[VULN] Error: " + e.getClass().getName() + ": " + e.getMessage());
            return ResponseEntity.status(500)
                .body("<error>" + escapeXml(e.getMessage()) + "</error>");
        }
    }

    /**
     * VULNERABLE: Creates XML document with user-controlled attribute name
     * dom4j 1.6.1 does NOT validate attribute names
     */
    @PostMapping(value = "/vulnerable/xml/attribute",
                 consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
                 produces = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> createXmlWithAttribute(
            @RequestParam String attrName,
            @RequestParam(defaultValue = "test-value") String attrValue) {
        try {
            System.out.println("[VULN] Received attribute name: " + attrName);

            Document document = DocumentHelper.createDocument();
            Element root = document.addElement("root");
            Element item = root.addElement("item");

            // VULNERABLE: addAttribute() passes user input directly to QName constructor
            // No validation on attribute name characters
            item.addAttribute(attrName, attrValue);

            String xml = documentToString(document);
            System.out.println("[VULN] Generated XML: " + xml);

            return ResponseEntity.ok(xml);
        } catch (Exception e) {
            System.err.println("[VULN] Error: " + e.getClass().getName() + ": " + e.getMessage());
            return ResponseEntity.status(500)
                .body("<error>" + escapeXml(e.getMessage()) + "</error>");
        }
    }

    /**
     * Endpoint to create a more complex XML document with multiple user-controlled inputs.
     * Simulates a realistic scenario where user data is embedded in XML (e.g., config generation).
     */
    @PostMapping(value = "/vulnerable/xml/config",
                 consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
                 produces = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> createConfig(
            @RequestParam String settingName,
            @RequestParam String settingValue,
            @RequestParam(defaultValue = "default") String category) {
        try {
            System.out.println("[VULN] Creating config with setting: " + settingName);

            Document document = DocumentHelper.createDocument();
            Element root = document.addElement("configuration");
            Element catElement = root.addElement("category");
            catElement.addAttribute("name", category);

            // VULNERABLE: Both element name and attribute name from user input
            Element setting = catElement.addElement(settingName);
            setting.addAttribute("type", "string");
            setting.setText(settingValue);

            String xml = documentToString(document);
            System.out.println("[VULN] Generated config XML: " + xml);

            return ResponseEntity.ok(xml);
        } catch (Exception e) {
            System.err.println("[VULN] Error: " + e.getClass().getName() + ": " + e.getMessage());
            return ResponseEntity.status(500)
                .body("<error>" + escapeXml(e.getMessage()) + "</error>");
        }
    }

    /**
     * VULNERABLE: Creates XML element with user-controlled namespace prefix.
     * dom4j 1.6.1 Namespace constructor has NO validation on prefix string.
     * This is the second vulnerable function from the xlsx: Namespace.<init>
     *
     * The fix in dom4j 2.1.1 added QName.validateNCName() to the Namespace
     * constructor to reject invalid prefix characters.
     */
    @PostMapping(value = "/vulnerable/xml/namespace",
                 consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
                 produces = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> createXmlWithNamespace(
            @RequestParam String nsPrefix,
            @RequestParam(defaultValue = "http://example.com/ns") String nsUri,
            @RequestParam(defaultValue = "data") String elementName,
            @RequestParam(defaultValue = "test-value") String elementValue) {
        try {
            System.out.println("[VULN] Received namespace prefix: " + nsPrefix);

            Document document = DocumentHelper.createDocument();
            Element root = document.addElement("root");

            // VULNERABLE: Namespace constructor accepts ANY string as prefix
            // No validation against XML NCName production rule
            Namespace ns = new Namespace(nsPrefix, nsUri);
            System.out.println("[VULN] Created Namespace with prefix: " + ns.getPrefix());

            // Create element with the injected namespace
            QName qname = new QName(elementName, ns);
            Element nsElement = root.addElement(qname);
            nsElement.setText(elementValue);

            String xml = documentToString(document);
            System.out.println("[VULN] Generated XML with namespace: " + xml);

            return ResponseEntity.ok(xml);
        } catch (Exception e) {
            System.err.println("[VULN] Error: " + e.getClass().getName() + ": " + e.getMessage());
            return ResponseEntity.status(500)
                .body("<error>" + escapeXml(e.getMessage()) + "</error>");
        }
    }

    /**
     * VULNERABLE: Creates XML via DocumentHelper.createNamespace() factory method.
     * This is another path to Namespace.<init> without validation.
     */
    @PostMapping(value = "/vulnerable/xml/namespace-factory",
                 consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE,
                 produces = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> createXmlWithNamespaceFactory(
            @RequestParam String nsPrefix,
            @RequestParam(defaultValue = "http://example.com/ns") String nsUri,
            @RequestParam(defaultValue = "item") String elementName,
            @RequestParam(defaultValue = "test-value") String elementValue) {
        try {
            System.out.println("[VULN] Namespace factory - prefix: " + nsPrefix);

            Document document = DocumentHelper.createDocument();
            Element root = document.addElement("root");

            // VULNERABLE: DocumentHelper.createNamespace() -> Namespace.<init>
            Namespace ns = DocumentHelper.createNamespace(nsPrefix, nsUri);
            System.out.println("[VULN] Factory-created Namespace prefix: " + ns.getPrefix());

            // Add namespace declaration to root
            root.addNamespace(nsPrefix, nsUri);

            // Create element using the namespace
            Element nsElement = root.addElement(new QName(elementName, ns));
            nsElement.setText(elementValue);

            String xml = documentToString(document);
            System.out.println("[VULN] Generated XML: " + xml);

            return ResponseEntity.ok(xml);
        } catch (Exception e) {
            System.err.println("[VULN] Error: " + e.getClass().getName() + ": " + e.getMessage());
            return ResponseEntity.status(500)
                .body("<error>" + escapeXml(e.getMessage()) + "</error>");
        }
    }

    private String documentToString(Document document) throws Exception {
        StringWriter writer = new StringWriter();
        OutputFormat format = OutputFormat.createCompactFormat();
        XMLWriter xmlWriter = new XMLWriter(writer, format);
        xmlWriter.write(document);
        xmlWriter.close();
        return writer.toString();
    }

    private String escapeXml(String input) {
        if (input == null) return "null";
        return input.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
