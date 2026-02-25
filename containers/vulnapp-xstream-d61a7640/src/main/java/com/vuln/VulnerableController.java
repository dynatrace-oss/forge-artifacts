package com.vuln;

import com.thoughtworks.xstream.XStream;
import org.springframework.web.bind.annotation.*;

import java.io.File;
import java.util.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> result = new HashMap<>();
        result.put("status", "UP");
        result.put("application", "CVE-2013-7285 XStream RCE");
        result.put("package", "com.thoughtworks.xstream:xstream:1.4.6");
        result.put("vulnerability", "No security framework - arbitrary type deserialization");
        // Confirm no security framework exists
        try {
            Class.forName("com.thoughtworks.xstream.security.TypePermission");
            result.put("security_framework", "PRESENT");
        } catch (ClassNotFoundException e) {
            result.put("security_framework", "ABSENT");
        }
        return result;
    }

    /**
     * Vulnerable endpoint: deserializes arbitrary XML via XStream.fromXML()
     * In XStream 1.4.6, there is NO security framework, so any Java class
     * can be instantiated during deserialization.
     *
     * Vulnerable functions exercised:
     * 1. XStream.unmarshal() - entry point for deserialization
     * 2. CachingMapper.realClass() - resolves element names to Java classes (no filtering)
     */
    @PostMapping(value = "/vulnerable/xstream", consumes = "application/xml")
    public Map<String, Object> deserialize(@RequestBody String xml) {
        Map<String, Object> result = new HashMap<>();
        result.put("input_length", xml.length());

        XStream xstream = new XStream();
        try {
            Object obj = xstream.fromXML(xml);
            result.put("status", "DESERIALIZED");
            result.put("type", obj != null ? obj.getClass().getName() : "null");
            result.put("value", String.valueOf(obj));

            // Check if RCE marker was created
            File marker = new File("/tmp/pwned");
            if (marker.exists()) {
                result.put("rce_marker", true);
                result.put("rce_evidence", "File /tmp/pwned exists - command was executed");
            }
        } catch (Exception e) {
            result.put("status", "ERROR");
            result.put("error_type", e.getClass().getName());
            result.put("error_message", e.getMessage());

            // Check for RCE marker even on error (gadget may execute before error)
            File marker = new File("/tmp/pwned");
            if (marker.exists()) {
                result.put("rce_marker", true);
                result.put("rce_evidence", "File /tmp/pwned exists despite error - RCE successful");
            }
        }
        return result;
    }

    /**
     * Check RCE evidence endpoint
     */
    @GetMapping("/vulnerable/check-rce")
    public Map<String, Object> checkRce() {
        Map<String, Object> result = new HashMap<>();
        File marker = new File("/tmp/pwned");
        result.put("rce_marker_exists", marker.exists());
        if (marker.exists()) {
            result.put("marker_size", marker.length());
            result.put("marker_modified", marker.lastModified());
        }

        // Check for additional evidence
        File evidence = new File("/tmp/rce_evidence.txt");
        if (evidence.exists()) {
            try {
                java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.FileReader(evidence));
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) sb.append(line).append("\n");
                reader.close();
                result.put("evidence_file_content", sb.toString().trim());
            } catch (Exception e) {
                result.put("evidence_read_error", e.getMessage());
            }
        }
        return result;
    }
}
