package com.vuln;

import com.thoughtworks.xstream.XStream;
import org.springframework.web.bind.annotation.*;
import java.io.File;
import java.util.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2020-26217");
        resp.put("package", "xstream:1.4.13");
        resp.put("vulnerable", true);
        return resp;
    }

    /**
     * Vulnerable endpoint: deserializes XML using XStream with default security.
     * CVE-2020-26217: ImageIO$ContainsFilter gadget enables RCE via fromXML().
     * setupSecurity() default blacklist does not include ImageIO$ContainsFilter.
     * Gadget chain: NativeString -> Base64Data -> SequenceInputStream ->
     * MultiUIDefaultsEnumerator -> FilterIterator -> ContainsFilter -> ProcessBuilder.start()
     */
    @PostMapping(value = "/vulnerable/xstream", consumes = "application/xml")
    public Map<String, Object> deserializeXml(@RequestBody String xml) {
        Map<String, Object> resp = new HashMap<>();
        try {
            System.out.println("[VULN] XStream.fromXML called with XML payload (" + xml.length() + " bytes)");
            XStream xstream = new XStream();
            Object result = xstream.fromXML(xml);
            resp.put("success", true);
            resp.put("result_type", result != null ? result.getClass().getName() : "null");
            System.out.println("[VULN] Deserialization completed: " + (result != null ? result.getClass().getName() : "null"));
        } catch (Exception e) {
            System.out.println("[VULN] Deserialization error: " + e.getClass().getName() + ": " + e.getMessage());
            resp.put("success", false);
            resp.put("error", e.getClass().getName());
            resp.put("error_message", e.getMessage());
            resp.put("note", "Error may occur after RCE payload executes during deserialization");
        }
        return resp;
    }

    /**
     * Check if RCE payload executed successfully by looking for marker file.
     */
    @GetMapping("/api/check-rce")
    public Map<String, Object> checkRce() {
        Map<String, Object> resp = new HashMap<>();
        File marker = new File("/tmp/pwned");
        resp.put("rce_confirmed", marker.exists());
        resp.put("marker_file", "/tmp/pwned");
        if (marker.exists()) {
            resp.put("marker_size", marker.length());
            resp.put("marker_last_modified", marker.lastModified());
        }
        return resp;
    }
}
