package com.vuln;

import org.springframework.http.ResponseEntity;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;

import javax.xml.XMLConstants;
import javax.xml.transform.*;
import javax.xml.transform.stream.*;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.HashMap;
import java.util.Map;

@RestController
public class XsltController {

    @PostMapping(value = "/transform", consumes = MediaType.APPLICATION_XML_VALUE, produces = MediaType.APPLICATION_XML_VALUE)
    public ResponseEntity<String> transform(@RequestBody String xsltContent) {
        try {
            // Explicitly use Apache Xalan TransformerFactory (not JDK built-in)
            TransformerFactory factory = TransformerFactory.newInstance(
                "org.apache.xalan.processor.TransformerFactoryImpl",
                Thread.currentThread().getContextClassLoader());

            // Enable secure processing - SHOULD restrict extensions/properties
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);

            System.out.println("[SECURITY] TransformerFactory: " + factory.getClass().getName());
            System.out.println("[SECURITY] FEATURE_SECURE_PROCESSING: true");

            String xml = "<root><data>test-data</data><secret>classified-info</secret></root>";
            Source xmlSource = new StreamSource(new StringReader(xml));
            Source xsltSource = new StreamSource(new StringReader(xsltContent));

            Transformer transformer = factory.newTransformer(xsltSource);
            StringWriter writer = new StringWriter();
            transformer.transform(xmlSource, new StreamResult(writer));

            String result = writer.toString();
            System.out.println("[TRANSFORM] Output: " + result.substring(0, Math.min(result.length(), 200)));
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            System.err.println("[ERROR] Transform failed: " + e.getClass().getName() + ": " + e.getMessage());
            return ResponseEntity.status(500).body("<error>" + e.getMessage() + "</error>");
        }
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, Object>> health() {
        Map<String, Object> status = new HashMap<>();
        status.put("status", "UP");
        try {
            TransformerFactory factory = TransformerFactory.newInstance(
                "org.apache.xalan.processor.TransformerFactoryImpl",
                Thread.currentThread().getContextClassLoader());
            status.put("factory", factory.getClass().getName());
            status.put("xalan_version", "2.7.1");
            status.put("secure_processing", "enabled");
        } catch (Exception e) {
            status.put("factory_error", e.getMessage());
        }
        return ResponseEntity.ok(status);
    }
}
