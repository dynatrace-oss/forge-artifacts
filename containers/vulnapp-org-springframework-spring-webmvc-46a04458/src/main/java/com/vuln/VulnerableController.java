package com.vuln;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.util.FileCopyUtils;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.io.InputStreamReader;
import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    @GetMapping("/")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("service", "Spring MVC Static Resource Server");
        response.put("vulnerability", "CVE-2025-41242");
        response.put("cwe", "CWE-22");
        response.put("description", "Path traversal via URI-encoded sequences");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, String>> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("vulnerability", "CVE-2025-41242");
        response.put("description", "Path traversal in static resource handling");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> vulnerableInfo() {
        Map<String, Object> info = new HashMap<>();
        info.put("vulnerability", "CVE-2025-41242");
        info.put("description", "Path traversal via URI-encoded path segments in static resource handling");
        info.put("cwe", "CWE-22");
        info.put("cvss", 5.9);
        info.put("severity", "MEDIUM");
        info.put("static_resource_patterns", new String[]{
            "/resources/**",
            "/static/**"
        });
        info.put("resource_location", "classpath:/static/");
        info.put("attack_vector", "URI-encoded path traversal sequences");
        info.put("example_paths", new String[]{
            "/resources/public.txt - legitimate file",
            "/resources/../../../etc/passwd - path traversal attempt",
            "/resources/%2e%2e/%2e%2e/%2e%2e/etc/passwd - URI-encoded traversal"
        });
        return ResponseEntity.ok(info);
    }

    /**
     * Additional endpoint to manually test file access
     * This demonstrates the vulnerable behavior in application code
     */
    @GetMapping("/fetch-resource")
    public ResponseEntity<?> fetchResource(@RequestParam("path") String resourcePath) {
        try {
            System.out.println("[VULN] Attempting to fetch resource: " + resourcePath);
            
            // VULNERABLE: Directly using user-provided path
            // CVE-2025-41242: Improper handling of URI-encoded sequences
            Resource resource = new ClassPathResource("static/" + resourcePath);
            
            if (!resource.exists()) {
                Map<String, String> error = new HashMap<>();
                error.put("error", "Resource not found");
                error.put("path", resourcePath);
                return ResponseEntity.status(HttpStatus.NOT_FOUND).body(error);
            }
            
            String content = FileCopyUtils.copyToString(
                new InputStreamReader(resource.getInputStream())
            );
            
            System.out.println("[VULN] Successfully read resource: " + resourcePath);
            
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("path", resourcePath);
            response.put("content", content);
            response.put("size", content.length());
            
            return ResponseEntity.ok(response);
            
        } catch (IOException e) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Failed to read resource");
            error.put("message", e.getMessage());
            error.put("path", resourcePath);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(error);
        }
    }
}
