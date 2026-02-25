package com.vuln;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("vulnerability", "CVE-2023-20883");
        response.put("description", "Welcome Page DoS");
        response.put("spring_boot_version", "3.0.5");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/test")
    public ResponseEntity<Map<String, Object>> test() {
        Map<String, Object> info = new HashMap<>();
        info.put("message", "API endpoint working");
        info.put("timestamp", System.currentTimeMillis());
        return ResponseEntity.ok(info);
    }

    @GetMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> vulnerableInfo() {
        Map<String, Object> info = new HashMap<>();
        info.put("vulnerability", "CVE-2023-20883");
        info.put("description", "DoS via welcome page and reverse proxy cache");
        info.put("affected_conditions", new String[]{
            "Spring MVC auto-configuration enabled",
            "Welcome page support present (static index.html)",
            "Behind reverse proxy that caches 404s"
        });
        info.put("attack_vector", "Request root (/) without Accept: text/html header");
        info.put("impact", "Root path becomes inaccessible due to cached 404");
        info.put("exploitation_steps", new String[]{
            "1. Send request to / without Accept: text/html header",
            "2. Server returns 404 (no content negotiation match)",
            "3. Reverse proxy caches the 404 response",
            "4. Legitimate users get cached 404 and cannot access site"
        });
        return ResponseEntity.ok(info);
    }
}
