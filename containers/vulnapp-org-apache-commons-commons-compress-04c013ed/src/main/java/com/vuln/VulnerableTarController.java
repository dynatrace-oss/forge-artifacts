package com.vuln;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * CVE-2023-42503: TAR File Parsing DoS via BigDecimal CPU Exhaustion
 * 
 * This controller accepts TAR file uploads and parses them using Apache Commons Compress 1.23.0.
 * Vulnerable to DoS when TAR files contain PAX extended headers with malicious time values:
 * - Very long fractions (300,000+ digits)
 * - Exponent notation (e.g., "9e9999999")
 * 
 * Affected fields: atime, ctime, mtime, LIBARCHIVE.creationtime
 */
@RestController
@RequestMapping("/api")
public class VulnerableTarController {
    
    private static final Logger logger = LoggerFactory.getLogger(VulnerableTarController.class);
    
    @GetMapping("/")
    public ResponseEntity<Map<String, Object>> health() {
        Map<String, Object> response = new HashMap<>();
        response.put("status", "UP");
        response.put("application", "Commons Compress TAR DoS Demo");
        response.put("vulnerability", "CVE-2023-42503");
        response.put("package", "org.apache.commons:commons-compress:1.23.0");
        response.put("endpoints", Map.of(
            "health", "/api/",
            "parse_tar", "/api/parse-tar (POST with file upload)",
            "vulnerable", "/api/vulnerable (GET test endpoint)"
        ));
        return ResponseEntity.ok(response);
    }
    
    @GetMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> vulnerable() {
        Map<String, Object> response = new HashMap<>();
        response.put("message", "TAR parsing endpoint ready");
        response.put("vulnerability", "CVE-2023-42503");
        response.put("method", "Upload a TAR file with malicious PAX headers to /api/parse-tar");
        response.put("payload_example", "PAX header with mtime=1." + "9".repeat(300000) + " or mtime=9e9999999");
        return ResponseEntity.ok(response);
    }
    
    /**
     * Vulnerable TAR parsing endpoint.
     * Accepts TAR file uploads and parses them using TarArchiveInputStream.
     * 
     * VULNERABILITY: No validation of PAX extended header time values before BigDecimal parsing.
     * Malicious TAR files with extremely long fractions or exponent notation cause CPU exhaustion.
     */
    @PostMapping("/parse-tar")
    public ResponseEntity<?> parseTar(@RequestParam("file") MultipartFile file) {
        if (file.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("error", "File is empty"));
        }
        
        if (!file.getOriginalFilename().endsWith(".tar")) {
            return ResponseEntity.badRequest().body(Map.of("error", "File must be a .tar file"));
        }
        
        logger.info("Parsing TAR file: {}", file.getOriginalFilename());
        long startTime = System.currentTimeMillis();
        
        List<Map<String, Object>> entries = new ArrayList<>();
        
        try (ByteArrayInputStream bis = new ByteArrayInputStream(file.getBytes());
             TarArchiveInputStream tarInput = new TarArchiveInputStream(bis)) {
            
            logger.info("Starting TAR entry iteration...");
            int entryCount = 0;

            // VULNERABLE CODE: Iterates through TAR entries without validating PAX header values
            // When getNextEntry() is called, it parses PAX extended headers
            // If PAX headers contain malicious time values, BigDecimal parsing causes CPU exhaustion
            TarArchiveEntry entry;
            while ((entry = (TarArchiveEntry) tarInput.getNextEntry()) != null) {
                entryCount++;
                logger.info("Processing entry {}: {}", entryCount, entry.getName());
                
                Map<String, Object> entryInfo = new HashMap<>();
                entryInfo.put("name", entry.getName());
                entryInfo.put("size", entry.getSize());
                entryInfo.put("isDirectory", entry.isDirectory());
                
                // These method calls trigger PAX header parsing if present
                // Vulnerable to BigDecimal DoS if PAX headers contain malicious time values
                try {
                    entryInfo.put("modTime", entry.getModTime().toString());
                    logger.info("Entry mod time: {}", entry.getModTime());
                } catch (Exception e) {
                    logger.warn("Error getting mod time: {}", e.getMessage());
                    entryInfo.put("modTime", "error: " + e.getMessage());
                }
                
                entries.add(entryInfo);
                
                // Limit entries to prevent legitimate memory issues
                if (entryCount > 100) {
                    logger.warn("Too many entries, stopping at 100");
                    break;
                }
            }
            
            long duration = System.currentTimeMillis() - startTime;
            logger.info("TAR parsing completed in {} ms", duration);
            
            Map<String, Object> response = new HashMap<>();
            response.put("message", "TAR file parsed successfully");
            response.put("filename", file.getOriginalFilename());
            response.put("entryCount", entryCount);
            response.put("entries", entries);
            response.put("parsingTime_ms", duration);
            
            return ResponseEntity.ok(response);
            
        } catch (IOException e) {
            long duration = System.currentTimeMillis() - startTime;
            logger.error("Error parsing TAR file: {}", e.getMessage(), e);
            
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("error", "Failed to parse TAR file");
            errorResponse.put("message", e.getMessage());
            errorResponse.put("parsingTime_ms", duration);
            
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorResponse);
        } catch (Exception e) {
            // Catch any other exceptions including timeout or CPU exhaustion
            long duration = System.currentTimeMillis() - startTime;
            logger.error("Unexpected error: {}", e.getMessage(), e);
            
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("error", "Unexpected error during TAR parsing");
            errorResponse.put("message", e.getMessage());
            errorResponse.put("parsingTime_ms", duration);
            
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorResponse);
        }
    }
}
