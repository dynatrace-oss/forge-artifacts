package com.vuln;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import javax.crypto.Cipher;
import java.security.*;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableRSAController {

    private static KeyPair serverKeyPair;

    static {
        // Add BouncyCastle provider
        Security.addProvider(new BouncyCastleProvider());
        
        try {
            // Generate RSA key pair for demonstration
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA", "BC");
            keyGen.initialize(2048, new SecureRandom());
            serverKeyPair = keyGen.generateKeyPair();
        } catch (Exception e) {
            throw new RuntimeException("Failed to initialize RSA keys", e);
        }
    }

    @GetMapping("/")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("service", "BouncyCastle RSA Service");
        response.put("version", "1.70");
        response.put("provider", "BC");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, String>> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "UP");
        response.put("bcProvider", "installed");
        response.put("rsaKeySize", "2048");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/public-key")
    public ResponseEntity<Map<String, String>> getPublicKey() {
        Map<String, String> response = new HashMap<>();
        String publicKeyBase64 = Base64.getEncoder()
            .encodeToString(serverKeyPair.getPublic().getEncoded());
        response.put("publicKey", publicKeyBase64);
        response.put("algorithm", "RSA");
        response.put("format", serverKeyPair.getPublic().getFormat());
        return ResponseEntity.ok(response);
    }

    /**
     * Vulnerable endpoint: RSA decryption using BouncyCastle provider
     * CVE-2024-30171: Timing differences in exception processing can leak 
     * information about the private key (Marvin Attack)
     */
    @PostMapping("/vulnerable/decrypt")
    public ResponseEntity<Map<String, Object>> rsaDecrypt(
            @RequestParam("ciphertext") String ciphertextBase64) {
        
        Map<String, Object> response = new HashMap<>();
        long startTime = System.nanoTime();
        
        try {
            if (ciphertextBase64 == null || ciphertextBase64.isEmpty()) {
                response.put("error", "No ciphertext provided");
                return ResponseEntity.badRequest().body(response);
            }

            // Decode base64 ciphertext
            byte[] ciphertext = Base64.getDecoder().decode(ciphertextBase64);
            
            // Vulnerable: RSA decryption with BouncyCastle
            // Timing differences during padding validation can leak private key info
            Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding", "BC");
            cipher.init(Cipher.DECRYPT_MODE, serverKeyPair.getPrivate());
            
            byte[] plaintext = cipher.doFinal(ciphertext);
            long decryptTime = System.nanoTime() - startTime;
            
            // Return decrypted result with timing information
            response.put("success", true);
            response.put("plaintext", Base64.getEncoder().encodeToString(plaintext));
            response.put("decryptTimeNs", decryptTime);
            response.put("decryptTimeMs", decryptTime / 1_000_000.0);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            // Vulnerable: Exception handling timing can leak information
            // Different exceptions take different amounts of time to process
            long errorTime = System.nanoTime() - startTime;
            
            response.put("success", false);
            response.put("error", "Decryption failed");
            response.put("message", e.getMessage());
            response.put("exception", e.getClass().getSimpleName());
            response.put("errorTimeNs", errorTime);
            response.put("errorTimeMs", errorTime / 1_000_000.0);
            
            return ResponseEntity.status(400).body(response);
        }
    }

    @PostMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> vulnerableAlias(
            @RequestParam("ciphertext") String ciphertextBase64) {
        return rsaDecrypt(ciphertextBase64);
    }
}
