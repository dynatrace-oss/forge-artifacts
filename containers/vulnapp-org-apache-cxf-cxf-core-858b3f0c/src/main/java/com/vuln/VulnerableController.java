package com.vuln;

import org.apache.cxf.io.CachedOutputStream;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableController {

    // Health check endpoint
    @GetMapping("/")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "UP");
        response.put("service", "CXF File Logging DoS Demo");
        response.put("vulnerability", "CVE-2025-48795");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, String>> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        return ResponseEntity.ok(response);
    }

    /**
     * Vulnerable endpoint that processes large stream-based messages using CXF CachedOutputStream.
     * When files are large, the CachedOutputStream stores them as temporary files.
     * During cleanup/logging, the entire file is read into memory via toString() causing OOM.
     * 
     * CVE-2025-48795: DelayedCachedOutputStreamCleaner.toString() reads entire temp file into memory
     */
    @PostMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> processLargeStream(
            @RequestParam("size") int sizeInMB,
            @RequestParam(value = "triggerCleanup", defaultValue = "true") boolean triggerCleanup) {
        
        Map<String, Object> response = new HashMap<>();
        CachedOutputStream cachedStream = null;
        
        try {
            // Create CachedOutputStream with threshold that forces file storage
            // Default threshold is 64KB - anything larger goes to disk
            cachedStream = new CachedOutputStream();
            
            // Generate large data stream
            int totalBytes = sizeInMB * 1024 * 1024;
            byte[] chunk = new byte[8192];
            for (int i = 0; i < chunk.length; i++) {
                chunk[i] = (byte) ('A' + (i % 26));
            }
            
            int written = 0;
            while (written < totalBytes) {
                int toWrite = Math.min(chunk.length, totalBytes - written);
                cachedStream.write(chunk, 0, toWrite);
                written += toWrite;
            }
            
            cachedStream.flush();
            
            response.put("status", "success");
            response.put("bytesWritten", written);
            response.put("cached", true);
            
            // VULNERABILITY: Calling toString() on CachedOutputStream when data is on disk
            // This reads the ENTIRE temporary file into memory
            if (triggerCleanup) {
                // Simulate the vulnerable logging behavior from DelayedCachedOutputStreamCleaner
                // Original code: LOG.warning("Unclosed (leaked?) stream detected: " + next.closeable);
                // This implicitly calls toString() which loads entire file into memory
                String streamContent = cachedStream.toString();
                response.put("streamToString", "Called (memory loaded)");
                response.put("contentLength", streamContent.length());
                
                // In real scenario, this would be logged, causing memory exhaustion
                System.out.println("Stream info: " + streamContent.substring(0, Math.min(100, streamContent.length())));
            }
            
            return ResponseEntity.ok(response);
            
        } catch (OutOfMemoryError e) {
            response.put("status", "error");
            response.put("error", "OutOfMemoryError");
            response.put("message", "Denial of Service triggered - heap exhausted");
            response.put("vulnerability", "CVE-2025-48795");
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
            
        } catch (IOException e) {
            response.put("status", "error");
            response.put("error", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
            
        } finally {
            if (cachedStream != null) {
                try {
                    cachedStream.close();
                } catch (IOException e) {
                    // Ignore
                }
            }
        }
    }

    /**
     * Alternative vulnerable endpoint using file upload
     */
    @PostMapping("/vulnerable/upload")
    public ResponseEntity<Map<String, Object>> uploadFile(@RequestParam("file") MultipartFile file) {
        Map<String, Object> response = new HashMap<>();
        CachedOutputStream cachedStream = null;
        
        try {
            cachedStream = new CachedOutputStream();
            
            // Write uploaded file to CachedOutputStream
            InputStream inputStream = file.getInputStream();
            byte[] buffer = new byte[8192];
            int bytesRead;
            
            while ((bytesRead = inputStream.read(buffer)) != -1) {
                cachedStream.write(buffer, 0, bytesRead);
            }
            
            cachedStream.flush();
            
            response.put("status", "success");
            response.put("filename", file.getOriginalFilename());
            response.put("size", file.getSize());
            
            // VULNERABILITY: toString() loads entire file into memory
            String content = cachedStream.toString();
            response.put("processed", true);
            response.put("contentLength", content.length());
            
            return ResponseEntity.ok(response);
            
        } catch (OutOfMemoryError e) {
            response.put("status", "error");
            response.put("error", "OutOfMemoryError - DoS triggered");
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
            
        } catch (IOException e) {
            response.put("status", "error");
            response.put("error", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(response);
        } finally {
            if (cachedStream != null) {
                try {
                    cachedStream.close();
                } catch (IOException e) {
                    // Ignore
                }
            }
        }
    }
}
