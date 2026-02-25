package com.vuln;

import org.jboss.resteasy.plugins.delegates.MediaTypeHeaderDelegate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import javax.servlet.http.HttpServletResponse;
import javax.ws.rs.core.MediaType;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    private final MediaTypeHeaderDelegate delegate = new MediaTypeHeaderDelegate();

    @GetMapping("/")
    public Map<String, Object> index() {
        Map<String, Object> result = new HashMap<>();
        result.put("app", "CVE-2020-1695 RESTEasy Header Injection Demo");
        result.put("package", "resteasy-jaxrs 3.9.0.Final");
        result.put("vulnerability", "MediaTypeHeaderDelegate.isValid() accepts newline characters");
        return result;
    }

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        Map<String, Object> result = new HashMap<>();
        result.put("status", "UP");
        result.put("cve", "CVE-2020-1695");
        result.put("package", "org.jboss.resteasy:resteasy-jaxrs:3.9.0.Final");
        result.put("vulnerable_class", "MediaTypeHeaderDelegate");
        result.put("vulnerable_function", "isValid");
        return result;
    }

    /**
     * Parse a user-provided media type string using MediaTypeHeaderDelegate.fromString().
     * On vulnerable versions, strings containing \n will be accepted.
     * On fixed versions (3.12.0+), they will throw IllegalArgumentException.
     */
    @GetMapping("/vulnerable/parse")
    public ResponseEntity<Map<String, Object>> parse(@RequestParam String type) {
        Map<String, Object> result = new HashMap<>();
        result.put("input", type);
        result.put("input_length", type.length());
        result.put("contains_newline", type.contains("\n"));
        result.put("contains_cr", type.contains("\r"));

        try {
            // This calls isValid() internally - vulnerable to newline bypass
            MediaType mt = (MediaType) delegate.fromString(type);
            result.put("parsed", true);
            result.put("type", mt.getType());
            result.put("subtype", mt.getSubtype());
            result.put("parameters", mt.getParameters());
            result.put("toString", delegate.toString(mt));
            result.put("vulnerable", type.contains("\n") || type.contains("\r"));
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            result.put("parsed", false);
            result.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
            result.put("rejected", true);
            return ResponseEntity.badRequest().body(result);
        }
    }

    /**
     * Attempt to call isValid() via reflection to directly show the return value.
     */
    @GetMapping("/vulnerable/isValid")
    public ResponseEntity<Map<String, Object>> isValid(@RequestParam String type) {
        Map<String, Object> result = new HashMap<>();
        result.put("input", type);
        result.put("contains_newline", type.contains("\n"));

        try {
            // isValid is private - use reflection to call it directly
            Method isValidMethod = MediaTypeHeaderDelegate.class.getDeclaredMethod("isValid", String.class);
            isValidMethod.setAccessible(true);
            boolean valid = (boolean) isValidMethod.invoke(null, type);
            result.put("isValid_result", valid);
            result.put("vulnerable", valid && (type.contains("\n") || type.contains("\r")));
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            // Fallback: test via fromString
            try {
                delegate.fromString(type);
                result.put("fromString_accepted", true);
                result.put("vulnerable", type.contains("\n") || type.contains("\r"));
            } catch (Exception e2) {
                result.put("fromString_accepted", false);
                result.put("error", e2.getMessage());
            }
            return ResponseEntity.ok(result);
        }
    }

    /**
     * Set response Content-Type header from user input.
     * On vulnerable versions, newlines in the media type will inject into response headers.
     */
    @GetMapping("/vulnerable/header-injection")
    public void headerInjection(@RequestParam String type, HttpServletResponse response) throws Exception {
        try {
            MediaType mt = (MediaType) delegate.fromString(type);
            String serialized = delegate.toString(mt);

            // Directly set the raw header value - allows injection if serialized contains \n
            response.setHeader("Content-Type", serialized);
            response.setHeader("X-Parsed-Type", mt.getType());
            response.setHeader("X-Parsed-Subtype", mt.getSubtype());
            response.setStatus(200);
            response.getWriter().write("Media type set: " + serialized);
            response.getWriter().flush();
        } catch (Exception e) {
            response.setStatus(400);
            response.getWriter().write("Rejected: " + e.getMessage());
            response.getWriter().flush();
        }
    }

    /**
     * Response splitting test - attempts to inject full HTTP headers via media type.
     */
    @GetMapping("/vulnerable/response-split")
    public void responseSplit(@RequestParam String type, HttpServletResponse response) throws Exception {
        try {
            MediaType mt = (MediaType) delegate.fromString(type);
            String serialized = delegate.toString(mt);

            // Use addHeader which may be less strict than setHeader
            response.addHeader("X-MediaType", serialized);
            response.setStatus(200);
            response.setContentType("text/plain");
            response.getWriter().write("Response splitting test.\nSerialized: " + serialized.replace("\n", "\\n").replace("\r", "\\r"));
            response.getWriter().flush();
        } catch (Exception e) {
            response.setStatus(400);
            response.getWriter().write("Rejected: " + e.getMessage());
            response.getWriter().flush();
        }
    }
}
