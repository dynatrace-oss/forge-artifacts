package com.vuln;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    @GetMapping("/")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("service", "Spring Boot EndpointRequest Security Test");
        response.put("vulnerability", "CVE-2025-22235");
        response.put("cwe", "CWE-862, CWE-20");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, String>> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("vulnerability", "CVE-2025-22235");
        response.put("description", "EndpointRequest.to() creates wrong matcher for disabled endpoints");
        return ResponseEntity.ok(response);
    }

    /**
     * VULNERABLE: /null endpoint that should be protected
     * When EndpointRequest.to("metrics") references a disabled/unexposed endpoint,
     * it creates a matcher for /null/** instead of the intended endpoint path.
     * This allows unauthorized access to /null without admin credentials.
     */
    @GetMapping("/null")
    public ResponseEntity<Map<String, Object>> nullEndpoint() {
        Map<String, Object> response = new HashMap<>();
        response.put("vulnerability", "CVE-2025-22235");
        response.put("status", "EXPLOITED");
        response.put("message", "This endpoint should require ADMIN role, but is accessible due to EndpointRequest bug");
        response.put("sensitive_data", "This could contain sensitive information");
        response.put("user_count", 1337);
        response.put("api_keys", new String[]{"key-12345", "key-67890"});

        System.out.println("[VULN] /null endpoint accessed - should require ADMIN but EndpointRequest created wrong matcher");

        return ResponseEntity.ok(response);
    }

    @GetMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> vulnerableInfo() {
        Map<String, Object> info = new HashMap<>();
        info.put("vulnerability", "CVE-2025-22235");
        info.put("description", "EndpointRequest.to() creates matcher for null/** when endpoint is disabled/not exposed");
        info.put("affected_conditions", new String[]{
            "Uses Spring Security",
            "EndpointRequest.to() in security chain",
            "Referenced endpoint is disabled/not exposed",
            "Application handles /null path"
        });
        info.put("exploit", "Access /null without admin credentials");
        info.put("expected_behavior", "Should require ADMIN role");
        info.put("actual_behavior", "Accessible without authentication");
        return ResponseEntity.ok(info);
    }

    @GetMapping("/admin")
    public ResponseEntity<Map<String, String>> adminEndpoint() {
        Map<String, String> response = new HashMap<>();
        response.put("message", "This endpoint requires authentication");
        response.put("role_required", "ADMIN or USER");
        return ResponseEntity.ok(response);
    }
}
