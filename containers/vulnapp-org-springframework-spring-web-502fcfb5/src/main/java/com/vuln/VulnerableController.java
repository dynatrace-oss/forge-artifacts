package com.vuln;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    private static final String ALLOWED_HOST = "trusted.example.com";

    @GetMapping("/")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("service", "Spring Web URL Parsing Vulnerability");
        response.put("cve", "CVE-2024-22259");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, String>> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "ok");
        response.put("timestamp", String.valueOf(System.currentTimeMillis()));
        return ResponseEntity.ok(response);
    }

    /**
     * Vulnerable endpoint that parses externally provided URL and validates host.
     * Vulnerable to open redirect/SSRF due to UriComponentsBuilder parsing issues.
     * 
     * Different input patterns compared to CVE-2024-22262:
     * Test with: /vulnerable?url=https://trusted.example.com\\@evil.com/redirect
     * Test with: /vulnerable?url=https://trusted.example.com%09@evil.com/redirect
     */
    @GetMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> parseAndValidate(@RequestParam String url) {
        Map<String, Object> response = new HashMap<>();
        
        try {
            // Parse the URL using vulnerable UriComponentsBuilder
            URI parsedUri = UriComponentsBuilder.fromUriString(url).build().toUri();
            String host = parsedUri.getHost();
            String userInfo = parsedUri.getUserInfo();
            
            response.put("provided_url", url);
            response.put("parsed_host", host);
            response.put("parsed_user_info", userInfo);
            response.put("parsed_uri", parsedUri.toString());
            
            // Vulnerable validation: checking if parsed host matches allowed host
            if (host != null && host.equals(ALLOWED_HOST)) {
                response.put("validation", "PASSED");
                response.put("message", "Host validation succeeded - would proceed with: " + parsedUri);
                response.put("vulnerable", true);
                response.put("bypass_successful", true);
                return ResponseEntity.ok(response);
            } else {
                response.put("validation", "FAILED");
                response.put("message", "Host validation failed: expected " + ALLOWED_HOST + " but got " + host);
                response.put("vulnerable", false);
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body(response);
            }
            
        } catch (Exception e) {
            response.put("error", e.getMessage());
            response.put("exception", e.getClass().getName());
            response.put("stack_trace", e.getStackTrace()[0].toString());
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(response);
        }
    }

    /**
     * Alternative vulnerable endpoint using POST
     */
    @PostMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> parseAndValidatePost(@RequestBody Map<String, String> payload) {
        String url = payload.get("url");
        if (url == null || url.isEmpty()) {
            Map<String, Object> error = new HashMap<>();
            error.put("error", "URL parameter is required");
            return ResponseEntity.badRequest().body(error);
        }
        return parseAndValidate(url);
    }
}
