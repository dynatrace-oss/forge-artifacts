package com.vuln;

import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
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
        response.put("application", "Spring Web RFD Vulnerability Demo");
        response.put("version", "6.1.10");
        response.put("cve", "CVE-2025-41234");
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
     * VULNERABLE ENDPOINT: Reflected File Download via Content-Disposition
     * 
     * This endpoint demonstrates CVE-2025-41234 - RFD vulnerability when using
     * Content-Disposition headers with non-ASCII charsets and user-supplied filenames.
     * 
     * The vulnerability allows attackers to inject malicious content through the filename
     * parameter when charset encoding is applied, potentially causing browsers to execute
     * attacker-controlled files.
     * 
     * Attack Pattern:
     * 1. Attacker crafts filename with charset-encoded malicious payload
     * 2. Spring processes Content-Disposition with specified charset
     * 3. Browser receives response with manipulated Content-Disposition header
     * 4. Browser may execute content based on injected filename/type
     */
    @GetMapping("/vulnerable")
    public ResponseEntity<Resource> downloadFile(
            @RequestParam(defaultValue="document.txt") String filename,
            @RequestParam(defaultValue="UTF-8") String charset,
            @RequestParam(defaultValue="Hello from vulnerable Spring Web application!") String content) {
        
        try {
            // Create response content
            byte[] fileContent = content.getBytes(StandardCharsets.UTF_8);
            ByteArrayResource resource = new ByteArrayResource(fileContent);
            
            // VULNERABLE: Using user-supplied filename and charset in Content-Disposition
            // The vulnerability exists when Content-Disposition is built with non-ASCII
            // charset and unsanitized user input in the filename parameter
            
            Charset charsetObj;
            try {
                charsetObj = Charset.forName(charset);
            } catch (Exception e) {
                // Fallback to UTF-8 if invalid charset
                charsetObj = StandardCharsets.UTF_8;
            }
            
            // Build Content-Disposition with user-controlled filename and charset
            // This is where the vulnerability manifests - Spring Framework 6.1.10
            // doesn't properly sanitize the filename when using non-ASCII charsets
            ContentDisposition contentDisposition = ContentDisposition
                    .attachment()
                    .filename(filename, charsetObj)
                    .build();
            
            HttpHeaders headers = new HttpHeaders();
            headers.setContentDisposition(contentDisposition);
            headers.setContentType(MediaType.TEXT_PLAIN);
            headers.setContentLength(fileContent.length);
            
            return new ResponseEntity<>(resource, headers, HttpStatus.OK);
            
        } catch (Exception e) {
            Map<String, String> errorResponse = new HashMap<>();
            errorResponse.put("error", "File download failed");
            errorResponse.put("message", e.getMessage());
            
            ByteArrayResource errorResource = new ByteArrayResource(
                errorResponse.toString().getBytes(StandardCharsets.UTF_8)
            );
            
            return new ResponseEntity<>(errorResource, HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    /**
     * POST endpoint for file download with request body
     */
    @PostMapping("/vulnerable")
    public ResponseEntity<Resource> downloadFilePost(@RequestBody Map<String, String> request) {
        String filename = request.getOrDefault("filename", "document.txt");
        String charset = request.getOrDefault("charset", "UTF-8");
        String content = request.getOrDefault("content", "Hello from vulnerable Spring Web application!");
        
        return downloadFile(filename, charset, content);
    }

    /**
     * Test endpoint to demonstrate normal file download
     */
    @GetMapping("/safe-download")
    public ResponseEntity<Resource> safeDownload() {
        byte[] content = "This is a safe file download.".getBytes(StandardCharsets.UTF_8);
        ByteArrayResource resource = new ByteArrayResource(content);
        
        // Safe implementation with hardcoded filename
        ContentDisposition contentDisposition = ContentDisposition
                .attachment()
                .filename("safe-file.txt")
                .build();
        
        HttpHeaders headers = new HttpHeaders();
        headers.setContentDisposition(contentDisposition);
        headers.setContentType(MediaType.TEXT_PLAIN);
        
        return new ResponseEntity<>(resource, headers, HttpStatus.OK);
    }
}