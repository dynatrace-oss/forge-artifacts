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
        resp.put("cve", "CVE-2017-7957");
        resp.put("package", "xstream:1.4.9");
        resp.put("vulnerable", true);
        return resp;
    }

    /**
     * Vulnerable endpoint: deserializes XML using XStream 1.4.9.
     * CVE-2017-7957: <void/> causes InstantiationException crash.
     * PrimitiveTypePermission.allows(void.class) returns true,
     * but Unsafe.allocateInstance(void.class) crashes.
     */
    @PostMapping(value = "/vulnerable/xstream", consumes = "application/xml")
    public Map<String, Object> deserializeXml(@RequestBody String xml) {
        Map<String, Object> resp = new HashMap<>();
        try {
            System.out.println("[VULN] XStream.fromXML called with: " + xml.substring(0, Math.min(xml.length(), 200)));
            XStream xstream = new XStream();
            Object result = xstream.fromXML(xml);
            resp.put("success", true);
            resp.put("result_type", result != null ? result.getClass().getName() : "null");
            resp.put("result", result != null ? result.toString() : "null");
        } catch (Exception e) {
            System.out.println("[VULN] Deserialization error: " + e.getClass().getName() + ": " + e.getMessage());
            resp.put("success", false);
            resp.put("error", e.getClass().getName());
            resp.put("error_message", e.getMessage() != null ? e.getMessage() : "null");
            // Capture XStream-relevant stack trace
            StringBuilder trace = new StringBuilder();
            for (StackTraceElement ste : e.getStackTrace()) {
                if (ste.getClassName().contains("xstream") || ste.getClassName().contains("sun.misc")) {
                    trace.append(ste.toString()).append("\n");
                }
            }
            resp.put("stack_trace_summary", trace.toString());
        }
        return resp;
    }
}
