package com.vuln;

import org.apache.commons.compress.compressors.pack200.Pack200CompressorInputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/**
 * CVE-2024-26308: Pack200 File Unpacking OOM
 * 
 * This controller accepts Pack200 file uploads and unpacks them using Apache Commons Compress 1.25.0.
 * Vulnerable to OutOfMemoryError when processing malformed Pack200 files that claim to unpack to
 * extremely large sizes, causing uncontrolled memory allocation.
 * 
 * Pack200 is a compression format for JAR files used in Java applications.
 */
@RestController
@RequestMapping("/api")
public class VulnerablePack200Controller {
    
    private static final Logger logger = LoggerFactory.getLogger(VulnerablePack200Controller.class);
    private static final long MAX_OUTPUT_SIZE = 100 * 1024 * 1024; // 100MB limit
    
    @GetMapping("/")
    public ResponseEntity<Map<String, Object>> health() {
        Map<String, Object> response = new HashMap<>();
        response.put("status", "UP");
        response.put("application", "Commons Compress Pack200 OOM Demo");
        response.put("vulnerability", "CVE-2024-26308");
        response.put("package", "org.apache.commons:commons-compress:1.25.0");
        response.put("endpoints", Map.of(
            "health", "/api/",
            "unpack_pack200", "/api/unpack-pack200 (POST with file upload)",
            "vulnerable", "/api/vulnerable (GET test endpoint)"
        ));
        return ResponseEntity.ok(response);
    }
    
    @GetMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> vulnerable() {
        Map<String, Object> response = new HashMap<>();
        response.put("message", "Pack200 unpacking endpoint ready");
        response.put("vulnerability", "CVE-2024-26308");
        response.put("method", "Upload a malformed Pack200 file to /api/unpack-pack200");
        response.put("impact", "OutOfMemoryError causing application crash");
        return ResponseEntity.ok(response);
    }
    
    /**
     * Vulnerable Pack200 unpacking endpoint.
     * Accepts Pack200 file uploads and unpacks them.
     * 
     * VULNERABILITY: No proper validation of claimed uncompressed size before allocation.
     * Malformed Pack200 files can claim extremely large uncompressed sizes, causing
     * OutOfMemoryError when Commons Compress attempts to allocate buffers.
     */
    @PostMapping("/unpack-pack200")
    public ResponseEntity<?> unpackPack200(@RequestParam("file") MultipartFile file) {
        if (file.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("error", "File is empty"));
        }
        
        if (!file.getOriginalFilename().endsWith(".pack") && 
            !file.getOriginalFilename().endsWith(".pack.gz")) {
            return ResponseEntity.badRequest().body(
                Map.of("error", "File must be a .pack or .pack.gz file")
            );
        }
        
        logger.info("Unpacking Pack200 file: {}", file.getOriginalFilename());
        long startTime = System.currentTimeMillis();
        
        Runtime runtime = Runtime.getRuntime();
        long memBefore = runtime.totalMemory() - runtime.freeMemory();
        
        try (ByteArrayInputStream bis = new ByteArrayInputStream(file.getBytes());
             Pack200CompressorInputStream pack200Input = new Pack200CompressorInputStream(bis);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            
            logger.info("Starting Pack200 decompression...");
            
            // VULNERABLE CODE: Reads from Pack200 stream without size limits
            // If the Pack200 file is malformed and claims huge uncompressed size,
            // this will attempt to allocate massive amounts of memory
            byte[] buffer = new byte[8192];
            int bytesRead;
            long totalRead = 0;
            
            while ((bytesRead = pack200Input.read(buffer)) != -1) {
                bos.write(buffer, 0, bytesRead);
                totalRead += bytesRead;
                
                // Basic size check to prevent legitimate large files from crashing
                // But malformed Pack200 can still trigger OOM before reaching here
                if (totalRead > MAX_OUTPUT_SIZE) {
                    logger.warn("Output size exceeded {}MB, stopping", MAX_OUTPUT_SIZE / 1024 / 1024);
                    return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE)
                        .body(Map.of(
                            "error", "Unpacked size exceeds limit",
                            "limit_mb", MAX_OUTPUT_SIZE / 1024 / 1024,
                            "read_bytes", totalRead
                        ));
                }
            }
            
            long duration = System.currentTimeMillis() - startTime;
            long memAfter = runtime.totalMemory() - runtime.freeMemory();
            long memUsed = memAfter - memBefore;
            
            logger.info("Pack200 decompression completed in {} ms", duration);
            logger.info("Memory used: {} MB", memUsed / 1024 / 1024);
            
            Map<String, Object> response = new HashMap<>();
            response.put("message", "Pack200 file unpacked successfully");
            response.put("filename", file.getOriginalFilename());
            response.put("compressed_size", file.getSize());
            response.put("uncompressed_size", totalRead);
            response.put("processing_time_ms", duration);
            response.put("memory_used_mb", memUsed / 1024 / 1024);
            
            return ResponseEntity.ok(response);
            
        } catch (OutOfMemoryError e) {
            long duration = System.currentTimeMillis() - startTime;
            logger.error("OutOfMemoryError during Pack200 decompression: {}", e.getMessage());
            
            // Try to recover
            System.gc();
            
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("error", "OutOfMemoryError");
            errorResponse.put("message", "Malformed Pack200 file caused memory exhaustion");
            errorResponse.put("processing_time_ms", duration);
            errorResponse.put("vulnerability", "CVE-2024-26308");
            
            return ResponseEntity.status(HttpStatus.INSUFFICIENT_STORAGE).body(errorResponse);
            
        } catch (IOException e) {
            long duration = System.currentTimeMillis() - startTime;
            logger.error("Error unpacking Pack200 file: {}", e.getMessage(), e);
            
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("error", "Failed to unpack Pack200 file");
            errorResponse.put("message", e.getMessage());
            errorResponse.put("processing_time_ms", duration);
            
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorResponse);
        } catch (Exception e) {
            long duration = System.currentTimeMillis() - startTime;
            logger.error("Unexpected error: {}", e.getMessage(), e);
            
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("error", "Unexpected error during Pack200 unpacking");
            errorResponse.put("message", e.getMessage());
            errorResponse.put("processing_time_ms", duration);
            
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorResponse);
        }
    }
}
