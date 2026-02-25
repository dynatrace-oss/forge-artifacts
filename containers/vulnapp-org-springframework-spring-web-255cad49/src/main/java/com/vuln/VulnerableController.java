package com.vuln;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    @Autowired
    private RestTemplate restTemplate;

    private static final String ALLOWED_HOST = "example.com";

    @GetMapping("/")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("service", "Spring Web URL Validation");
        response.put("vulnerability", "CVE-2024-22243");
        response.put("cwe", "CWE-601");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, String>> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("vulnerability", "CVE-2024-22243");
        response.put("description", "UriComponentsBuilder host validation bypass");
        return ResponseEntity.ok(response);
    }

    /**
     * VULNERABLE: Open Redirect endpoint
     * Accepts a URL parameter, validates the host, then redirects
     * CVE-2024-22243: UriComponentsBuilder can be bypassed with crafted URLs
     */
    @GetMapping("/redirect")
    public void redirect(
            @RequestParam("url") String targetUrl,
            HttpServletResponse response) throws IOException {

        try {
            // VULNERABLE: Parse URL using UriComponentsBuilder
            URI uri = UriComponentsBuilder.fromUriString(targetUrl).build().toUri();

            // Attempt to validate host
            String host = uri.getHost();

            if (host == null || !host.equals(ALLOWED_HOST)) {
                response.setStatus(HttpStatus.BAD_REQUEST.value());
                response.getWriter().write("{\"error\": \"Invalid host. Only " + ALLOWED_HOST + " is allowed\", \"provided_host\": \"" + host + "\"}");
                return;
            }

            // VULNERABILITY: If validation passes, redirect to the URL
            // Attacker can bypass validation with crafted URLs
            System.out.println("[VULN] Redirecting to: " + uri.toString());
            response.sendRedirect(uri.toString());

        } catch (Exception e) {
            response.setStatus(HttpStatus.BAD_REQUEST.value());
            response.getWriter().write("{\"error\": \"Invalid URL format\", \"message\": \"" + e.getMessage() + "\"}");
        }
    }

    /**
     * VULNERABLE: SSRF endpoint
     * Accepts a URL parameter, validates the host, then makes a request
     * CVE-2024-22243: UriComponentsBuilder can be bypassed with crafted URLs
     */
    @GetMapping("/fetch")
    public ResponseEntity<?> fetch(@RequestParam("url") String targetUrl) {
        try {
            // VULNERABLE: Parse URL using UriComponentsBuilder
            URI uri = UriComponentsBuilder.fromUriString(targetUrl).build().toUri();

            // Attempt to validate host
            String host = uri.getHost();

            if (host == null || !host.equals(ALLOWED_HOST)) {
                Map<String, String> error = new HashMap<>();
                error.put("error", "Invalid host. Only " + ALLOWED_HOST + " is allowed");
                error.put("provided_host", String.valueOf(host));
                return ResponseEntity.badRequest().body(error);
            }

            // VULNERABILITY: If validation passes, make HTTP request
            // Attacker can bypass validation to perform SSRF
            System.out.println("[VULN] Fetching URL: " + uri.toString());
            String result = restTemplate.getForObject(uri, String.class);

            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("url", uri.toString());
            response.put("content_length", result != null ? result.length() : 0);
            response.put("content_preview", result != null && result.length() > 100 ? result.substring(0, 100) + "..." : result);
            return ResponseEntity.ok(response);

        } catch (Exception e) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Request failed");
            error.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(error);
        }
    }

    /**
     * Test endpoint to verify the application is running
     */
    @GetMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> vulnerableInfo() {
        Map<String, Object> info = new HashMap<>();
        info.put("vulnerability", "CVE-2024-22243");
        info.put("description", "UriComponentsBuilder host validation bypass");
        info.put("endpoints", new String[]{
            "/redirect?url=<url> - Open Redirect",
            "/fetch?url=<url> - SSRF"
        });
        info.put("attack_vector", "Craft URLs that bypass host validation");
        info.put("allowed_host", ALLOWED_HOST);
        return ResponseEntity.ok(info);
    }
}
