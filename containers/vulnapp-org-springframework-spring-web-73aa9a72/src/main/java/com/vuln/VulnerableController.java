package com.vuln;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.context.request.WebRequest;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    /**
     * Health check endpoint
     */
    @GetMapping("/")
    public Map<String, String> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "UP");
        response.put("application", "Spring Web ETag DoS Vulnerability Demo");
        response.put("version", "6.1.10");
        response.put("cve", "CVE-2024-38809");
        return response;
    }

    /**
     * API health check
     */
    @GetMapping("/api/health")
    public Map<String, String> apiHealth() {
        return health();
    }

    /**
     * VULNERABLE ENDPOINT: DoS via ETag parsing in conditional headers
     * 
     * This endpoint demonstrates CVE-2024-38809 - DoS vulnerability when parsing
     * ETag values from If-Match or If-None-Match request headers.
     * 
     * The vulnerability exists because Spring Framework processes conditional
     * headers (If-Match, If-None-Match) without proper size limits. Attackers
     * can send extremely large ETag values, causing:
     * 1. Excessive CPU usage during parsing
     * 2. Memory exhaustion from large string allocations
     * 3. Application unresponsiveness
     * 
     * Attack Pattern:
     * 1. Client sends GET/POST request with If-Match or If-None-Match header
     * 2. Header contains extremely large ETag value (e.g., 100KB+ string)
     * 3. Spring parses the header, consuming excessive resources
     * 4. Repeated requests cause DoS condition
     */
    @GetMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> getData(
            @RequestHeader(value = "If-None-Match", required = false) String ifNoneMatch,
            @RequestHeader(value = "If-Match", required = false) String ifMatch,
            WebRequest request) {
        
        long startTime = System.nanoTime();
        
        // VULNERABLE: Spring automatically processes conditional headers
        // The framework parses If-Match and If-None-Match headers internally
        // without size limits, making it vulnerable to DoS via large ETags
        
        // Capture header sizes for analysis
        int ifNoneMatchSize = ifNoneMatch != null ? ifNoneMatch.length() : 0;
        int ifMatchSize = ifMatch != null ? ifMatch.length() : 0;
        
        // Generate response data
        Map<String, Object> data = new HashMap<>();
        data.put("id", 1);
        data.put("name", "Resource");
        data.put("timestamp", Instant.now().toString());
        data.put("value", "Sample data for ETag DoS demonstration");
        
        // Vulnerability analysis info (for demonstration)
        Map<String, Object> vulnerabilityInfo = new HashMap<>();
        vulnerabilityInfo.put("if_none_match_size", ifNoneMatchSize);
        vulnerabilityInfo.put("if_match_size", ifMatchSize);
        vulnerabilityInfo.put("total_etag_size", ifNoneMatchSize + ifMatchSize);
        
        long endTime = System.nanoTime();
        long processingTimeMs = (endTime - startTime) / 1_000_000;
        vulnerabilityInfo.put("processing_time_ms", processingTimeMs);
        
        if (ifNoneMatchSize > 10000 || ifMatchSize > 10000) {
            vulnerabilityInfo.put("warning", "Large ETag detected - potential DoS attack");
            vulnerabilityInfo.put("vulnerable", true);
        } else {
            vulnerabilityInfo.put("vulnerable", false);
        }
        
        data.put("_vulnerability_analysis", vulnerabilityInfo);
        
        // Generate ETag for response
        String etag = generateETag(data);
        
        // Check if client's ETag matches (conditional request processing)
        // This is where Spring's vulnerable parsing logic is triggered
        boolean etagMatches = false;
        if (ifNoneMatch != null) {
            // Spring processes the If-None-Match header here
            // Large values cause excessive resource consumption
            etagMatches = ifNoneMatch.contains(etag);
        }
        
        if (etagMatches) {
            // Return 304 Not Modified if ETag matches
            return ResponseEntity.status(HttpStatus.NOT_MODIFIED)
                    .eTag(etag)
                    .build();
        }
        
        // Return 200 OK with data and ETag
        return ResponseEntity.ok()
                .eTag(etag)
                .body(data);
    }

    /**
     * POST endpoint for ETag DoS demonstration
     */
    @PostMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> postData(
            @RequestHeader(value = "If-Match", required = false) String ifMatch,
            @RequestBody Map<String, Object> requestData,
            WebRequest request) {
        
        long startTime = System.nanoTime();
        
        // VULNERABLE: Spring processes If-Match header without size limits
        int ifMatchSize = ifMatch != null ? ifMatch.length() : 0;
        
        Map<String, Object> response = new HashMap<>();
        response.put("received", requestData);
        response.put("processed", true);
        response.put("timestamp", Instant.now().toString());
        
        Map<String, Object> vulnerabilityInfo = new HashMap<>();
        vulnerabilityInfo.put("if_match_size", ifMatchSize);
        
        long endTime = System.nanoTime();
        long processingTimeMs = (endTime - startTime) / 1_000_000;
        vulnerabilityInfo.put("processing_time_ms", processingTimeMs);
        
        if (ifMatchSize > 10000) {
            vulnerabilityInfo.put("warning", "Large If-Match ETag detected - potential DoS attack");
            vulnerabilityInfo.put("vulnerable", true);
        }
        
        response.put("_vulnerability_analysis", vulnerabilityInfo);
        
        String etag = generateETag(response);
        
        return ResponseEntity.ok()
                .eTag(etag)
                .body(response);
    }

    /**
     * Endpoint demonstrating CPU exhaustion with massive ETags
     */
    @GetMapping("/cpu-intensive")
    public ResponseEntity<Map<String, Object>> cpuIntensive(
            @RequestHeader(value = "If-None-Match", required = false) String ifNoneMatch) {
        
        long startTime = System.nanoTime();
        
        // Simulate CPU-intensive ETag processing
        // In vulnerable Spring versions, large ETags cause excessive parsing overhead
        int iterations = 0;
        if (ifNoneMatch != null) {
            // Process each character to simulate parsing overhead
            for (char c : ifNoneMatch.toCharArray()) {
                iterations++;
                // Simulate ETag validation logic
                if (c == '"' || c == 'W' || c == '/') {
                    iterations += 10; // Extra processing for special chars
                }
            }
        }
        
        long endTime = System.nanoTime();
        long processingTimeMs = (endTime - startTime) / 1_000_000;
        
        Map<String, Object> response = new HashMap<>();
        response.put("iterations", iterations);
        response.put("processing_time_ms", processingTimeMs);
        response.put("etag_size", ifNoneMatch != null ? ifNoneMatch.length() : 0);
        
        if (iterations > 100000) {
            response.put("status", "CPU exhaustion demonstrated");
            response.put("vulnerable", true);
        } else {
            response.put("status", "Normal processing");
            response.put("vulnerable", false);
        }
        
        return ResponseEntity.ok(response);
    }

    /**
     * Safe endpoint with ETag size validation
     */
    @GetMapping("/safe")
    public ResponseEntity<Map<String, Object>> safeEndpoint(
            @RequestHeader(value = "If-None-Match", required = false) String ifNoneMatch) {
        
        // SAFE: Validate ETag size before processing
        final int MAX_ETAG_SIZE = 1024; // 1KB limit
        
        if (ifNoneMatch != null && ifNoneMatch.length() > MAX_ETAG_SIZE) {
            Map<String, Object> error = new HashMap<>();
            error.put("error", "ETag too large");
            error.put("max_size", MAX_ETAG_SIZE);
            error.put("received_size", ifNoneMatch.length());
            
            return ResponseEntity.badRequest().body(error);
        }
        
        Map<String, Object> data = new HashMap<>();
        data.put("message", "Safe endpoint with ETag validation");
        data.put("etag_size", ifNoneMatch != null ? ifNoneMatch.length() : 0);
        data.put("status", "protected");
        
        return ResponseEntity.ok(data);
    }

    /**
     * Generate ETag from data
     */
    private String generateETag(Object data) {
        int hashCode = data.hashCode();
        return String.format("\"%08x\"", hashCode);
    }
}