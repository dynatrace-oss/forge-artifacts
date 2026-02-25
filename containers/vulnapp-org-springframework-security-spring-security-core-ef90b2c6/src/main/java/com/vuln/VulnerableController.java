package com.vuln;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/vulnerable")
public class VulnerableController {

    @Autowired
    private SecretDataService secretDataService;

    /**
     * Endpoint that calls wrapped service method with @PreAuthorize
     * In Spring Security 6.3.0-6.3.1, the @PreAuthorize on service method is bypassed
     */
    @GetMapping("/admin-secret")
    public Map<String, Object> getAdminSecret(Authentication auth) {
        Map<String, Object> response = new HashMap<>();
        response.put("username", auth.getName());
        response.put("roles", auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList()));

        try {
            // This should fail for non-admin users, but bypasses in vulnerable version
            Map<String, Object> secret = secretDataService.getAdminSecret();
            response.put("secretData", secret);
            response.put("authorizationBypassed", true);
        } catch (Exception e) {
            response.put("error", e.getMessage());
            response.put("authorizationBypassed", false);
        }

        return response;
    }

    /**
     * Endpoint that calls wrapped service method with @PostAuthorize
     */
    @GetMapping("/secret-message")
    public Map<String, Object> getSecretMessage(Authentication auth) {
        Map<String, Object> response = new HashMap<>();
        response.put("username", auth.getName());
        response.put("roles", auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList()));

        try {
            // This should fail for non-admin users due to @PostAuthorize
            String message = secretDataService.getSecretMessage();
            response.put("message", message);
            response.put("authorizationBypassed", true);
        } catch (Exception e) {
            response.put("error", e.getMessage());
            response.put("authorizationBypassed", false);
        }

        return response;
    }

    /**
     * Endpoint calling public method - should always work
     */
    @GetMapping("/public-data")
    public Map<String, Object> getPublicData(Authentication auth) {
        Map<String, Object> response = new HashMap<>();
        response.put("username", auth.getName());
        response.put("publicData", secretDataService.getPublicData());
        return response;
    }

    /**
     * Direct admin endpoint with controller-level @PreAuthorize
     * This should still work correctly
     */
    @GetMapping("/controller-admin")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> controllerAdmin(Authentication auth) {
        Map<String, Object> response = new HashMap<>();
        response.put("message", "Controller-level @PreAuthorize works correctly");
        response.put("username", auth.getName());
        return response;
    }
}
