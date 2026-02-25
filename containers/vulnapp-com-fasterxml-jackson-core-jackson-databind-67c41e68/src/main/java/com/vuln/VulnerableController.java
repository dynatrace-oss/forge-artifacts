package com.vuln;

import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;
import org.springframework.http.MediaType;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import java.io.*;
import java.util.Base64;

/**
 * Controller exposing CVE-2021-46877 vulnerability
 * JsonNode JDK deserialization without size validation
 */
@RestController
public class VulnerableController {
    
    private final ObjectMapper objectMapper;
    
    public VulnerableController(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }
    
    @GetMapping("/")
    public ResponseEntity<String> health() {
        return ResponseEntity.ok("Jackson Databind DoS Demo - CVE-2021-46877");
    }
    
    @GetMapping("/api/health")
    public ResponseEntity<String> apiHealth() {
        return ResponseEntity.ok("{\"status\":\"healthy\",\"cve\":\"CVE-2021-46877\"}");
    }
    
    /**
     * VULNERABLE: Accepts base64-encoded JDK serialized JsonNode
     * CVE-2021-46877: No validation of buffer size during deserialization
     * Attacker can send payload with Integer.MAX_VALUE causing 2GB allocation
     */
    @PostMapping(value = "/vulnerable/deserialize", 
                 consumes = MediaType.APPLICATION_JSON_VALUE,
                 produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> deserializeJsonNode(@RequestBody DeserializeRequest request) {
        try {
            System.out.println("[VULN] Received deserialization request");
            System.out.println("[VULN] Payload size: " + request.getData().length() + " chars");
            
            // Decode base64 payload
            byte[] serializedData = Base64.getDecoder().decode(request.getData());
            System.out.println("[VULN] Decoded size: " + serializedData.length + " bytes");
            
            // VULNERABLE: JDK deserialization of JsonNode
            // This triggers CVE-2021-46877 when payload contains MAX_VALUE length
            ByteArrayInputStream bais = new ByteArrayInputStream(serializedData);
            ObjectInputStream ois = new ObjectInputStream(bais);
            
            System.out.println("[VULN] Starting JDK deserialization...");
            long startMemory = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
            
            Object obj = ois.readObject();
            
            long endMemory = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
            long memoryUsed = endMemory - startMemory;
            
            System.out.println("[VULN] Deserialization complete");
            System.out.println("[VULN] Memory used: " + (memoryUsed / 1024 / 1024) + " MB");
            
            ois.close();
            
            if (obj instanceof JsonNode) {
                JsonNode node = (JsonNode) obj;
                return ResponseEntity.ok("{\"success\":true,\"nodeType\":\"" + node.getNodeType() + "\",\"memoryUsedMB\":" + (memoryUsed / 1024 / 1024) + "}");
            } else {
                return ResponseEntity.ok("{\"success\":true,\"type\":\"" + obj.getClass().getName() + "\"}");
            }
            
        } catch (OutOfMemoryError e) {
            System.err.println("[VULN] OutOfMemoryError during deserialization!");
            System.err.println("[VULN] This demonstrates CVE-2021-46877");
            e.printStackTrace();
            return ResponseEntity.status(500)
                .body("{\"error\":\"OutOfMemoryError\",\"cve\":\"CVE-2021-46877\",\"message\":\"" + e.getMessage() + "\"}");
        } catch (Exception e) {
            System.err.println("[VULN] Deserialization error: " + e.getMessage());
            e.printStackTrace();
            return ResponseEntity.status(500)
                .body("{\"error\":\"" + e.getClass().getSimpleName() + "\",\"message\":\"" + e.getMessage() + "\"}");
        }
    }
    
    /**
     * Helper endpoint to create JsonNode from JSON for testing
     */
    @PostMapping(value = "/vulnerable/jsonnode",
                 consumes = MediaType.APPLICATION_JSON_VALUE,
                 produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> createJsonNode(@RequestBody String json) {
        try {
            JsonNode node = objectMapper.readTree(json);
            
            // Serialize using JDK serialization
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(baos);
            oos.writeObject(node);
            oos.close();
            
            byte[] serialized = baos.toByteArray();
            String base64 = Base64.getEncoder().encodeToString(serialized);
            
            return ResponseEntity.ok("{\"success\":true,\"serialized\":\"" + base64 + "\",\"size\":" + serialized.length + "}");
        } catch (Exception e) {
            return ResponseEntity.status(500)
                .body("{\"error\":\"" + e.getMessage() + "\"}");
        }
    }
    
    public static class DeserializeRequest {
        private String data;
        
        public String getData() {
            return data;
        }
        
        public void setData(String data) {
            this.data = data;
        }
    }
}
