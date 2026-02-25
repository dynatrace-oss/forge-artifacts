package com.vuln;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;

@RestController
public class VulnerableCertificateController {

    static {
        // Add BouncyCastle provider
        Security.addProvider(new BouncyCastleProvider());
    }

    @GetMapping("/")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("service", "BouncyCastle Certificate Parser");
        response.put("version", "1.70");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, String>> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "UP");
        response.put("bcProvider", "installed");
        return ResponseEntity.ok(response);
    }

    /**
     * Vulnerable endpoint: Parses uploaded X.509 certificate using BouncyCastle
     * CVE-2024-29857: Crafted EC F2m curve parameters cause CPU exhaustion
     */
    @PostMapping("/vulnerable/parse-certificate")
    public ResponseEntity<Map<String, Object>> parseCertificate(
            @RequestParam("certificate") MultipartFile file) {
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            if (file.isEmpty()) {
                response.put("error", "No certificate file provided");
                return ResponseEntity.badRequest().body(response);
            }

            // Vulnerable: Parse certificate using BouncyCastle provider
            // This triggers evaluation of EC curve parameters
            long startTime = System.currentTimeMillis();
            
            byte[] certBytes = file.getBytes();
            CertificateFactory cf = CertificateFactory.getInstance("X.509", "BC");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(certBytes)
            );
            
            long parseTime = System.currentTimeMillis() - startTime;
            
            // Extract certificate information
            response.put("success", true);
            response.put("subject", cert.getSubjectX500Principal().getName());
            response.put("issuer", cert.getIssuerX500Principal().getName());
            response.put("serialNumber", cert.getSerialNumber().toString());
            response.put("notBefore", cert.getNotBefore().toString());
            response.put("notAfter", cert.getNotAfter().toString());
            response.put("publicKeyAlgorithm", cert.getPublicKey().getAlgorithm());
            response.put("parseTimeMs", parseTime);
            
            // If EC certificate, include curve information
            if ("EC".equals(cert.getPublicKey().getAlgorithm())) {
                response.put("curveType", "Elliptic Curve");
                response.put("keyFormat", cert.getPublicKey().getFormat());
            }
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            response.put("error", "Certificate parsing failed");
            response.put("message", e.getMessage());
            response.put("exception", e.getClass().getSimpleName());
            return ResponseEntity.status(500).body(response);
        }
    }

    @PostMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> vulnerableAlias(
            @RequestParam("certificate") MultipartFile file) {
        return parseCertificate(file);
    }
}
