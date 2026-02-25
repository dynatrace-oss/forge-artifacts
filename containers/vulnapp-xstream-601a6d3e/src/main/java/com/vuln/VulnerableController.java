package com.vuln;

import com.thoughtworks.xstream.XStream;
import org.springframework.web.bind.annotation.*;
import java.util.*;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> resp = new HashMap<>();
        resp.put("status", "healthy");
        resp.put("cve", "CVE-2020-26258");
        resp.put("package", "xstream:1.4.14");
        resp.put("vulnerable", true);
        return resp;
    }

    /**
     * Vulnerable endpoint: deserializes XML using XStream with default security.
     * CVE-2020-26258: NativeString gadget triggers SSRF during unmarshalling.
     * setupSecurity() blacklist does not include NativeString (fixed in 1.4.15).
     * setupConverters() registers MapConverter which processes HashMap entries,
     * triggering NativeString.hashCode() -> Base64Data.toString() -> URLDataSource -> SSRF.
     */
    @PostMapping(value = "/vulnerable/xstream", consumes = "application/xml")
    public Map<String, Object> deserializeXml(@RequestBody String xml) {
        Map<String, Object> resp = new HashMap<>();
        try {
            System.out.println("[VULN] XStream.fromXML called with XML payload");
            XStream xstream = new XStream();
            Object result = xstream.fromXML(xml);
            resp.put("success", true);
            resp.put("result_type", result != null ? result.getClass().getName() : "null");
            resp.put("result", result != null ? result.toString() : "null");
            System.out.println("[VULN] Deserialization completed: " + (result != null ? result.getClass().getName() : "null"));
        } catch (Exception e) {
            System.out.println("[VULN] Deserialization error (expected for SSRF gadget): " + e.getClass().getName() + ": " + e.getMessage());
            resp.put("success", false);
            resp.put("error", e.getClass().getName());
            resp.put("error_message", e.getMessage());
            resp.put("note", "Error is expected - SSRF occurs during deserialization before completion");
        }
        return resp;
    }

    /**
     * Internal callback endpoint to detect SSRF. If this endpoint receives
     * a request during XStream deserialization, SSRF is confirmed.
     */
    @GetMapping("/vulnerable/callback")
    public Map<String, Object> callbackEndpoint(@RequestParam(required = false) String data) {
        System.out.println("[VULN] SSRF CALLBACK RECEIVED! data=" + data);
        Map<String, Object> resp = new HashMap<>();
        resp.put("callback_received", true);
        resp.put("data", data);
        resp.put("timestamp", System.currentTimeMillis());
        return resp;
    }
}
