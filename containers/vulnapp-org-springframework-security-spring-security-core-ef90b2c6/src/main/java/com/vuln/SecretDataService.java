package com.vuln;

import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PreAuthorize;

import java.util.HashMap;
import java.util.Map;

// NOTE: NO @Service annotation - this is manually created as a bean
// This is required for CVE-2024-38810 exploitation
public class SecretDataService {

    /**
     * This method should only be accessible to ADMIN role
     * But @AuthorizeReturnObject wrapping makes @PreAuthorize ineffective in 6.3.0-6.3.1
     */
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> getAdminSecret() {
        Map<String, Object> secret = new HashMap<>();
        secret.put("secretData", "TOP_SECRET_ADMIN_DATA");
        secret.put("accessLevel", "ADMIN");
        secret.put("timestamp", System.currentTimeMillis());
        return secret;
    }

    /**
     * This method uses @PostAuthorize which is also bypassed
     */
    @PostAuthorize("hasRole('ADMIN')")
    public String getSecretMessage() {
        return "This is a confidential admin message that should not be accessible to regular users";
    }

    /**
     * Public method - no restriction
     */
    public Map<String, Object> getPublicData() {
        Map<String, Object> data = new HashMap<>();
        data.put("message", "Public data accessible to all");
        data.put("timestamp", System.currentTimeMillis());
        return data;
    }
}
