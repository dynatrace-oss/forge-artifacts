package com.vuln;

import org.springframework.http.ResponseEntity;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.WebDataBinder;
import org.springframework.web.bind.annotation.*;

import jakarta.validation.Valid;
import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
public class VulnerableController {

    @GetMapping("/")
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("service", "Spring Web DataBinder");
        response.put("vulnerability", "CVE-2024-38820");
        response.put("cwe", "CWE-178");
        response.put("locale", System.getProperty("user.language") + "_" + System.getProperty("user.country"));
        return ResponseEntity.ok(response);
    }

    @GetMapping("/api/health")
    public ResponseEntity<Map<String, String>> apiHealth() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "healthy");
        response.put("vulnerability", "CVE-2024-38820");
        response.put("description", "DataBinder case-insensitive field bypass");
        response.put("locale", System.getProperty("user.language") + "_" + System.getProperty("user.country"));
        return ResponseEntity.ok(response);
    }

    /**
     * VULNERABLE: DataBinder with disallowed fields
     * CVE-2024-38820: Turkish locale lowercase conversion bypass
     *
     * Disallowed fields: "isAdmin", "role"
     * In Turkish locale, 'I' toLowerCase becomes 'ı' (not 'i')
     * This can bypass the case-insensitive match
     */
    @PostMapping("/update-user")
    public ResponseEntity<?> updateUser(@Valid @ModelAttribute UserData userData, BindingResult bindingResult) {

        if (bindingResult.hasErrors()) {
            Map<String, Object> errors = new HashMap<>();
            errors.put("errors", bindingResult.getAllErrors().stream()
                .map(error -> error.getDefaultMessage())
                .collect(Collectors.toList()));
            return ResponseEntity.badRequest().body(errors);
        }

        Map<String, Object> response = new HashMap<>();
        response.put("success", true);
        response.put("username", userData.getUsername());
        response.put("email", userData.getEmail());
        response.put("isAdmin", userData.getIsAdmin());
        response.put("role", userData.getRole());
        response.put("locale", System.getProperty("user.language") + "_" + System.getProperty("user.country"));

        if (userData.getIsAdmin()) {
            System.out.println("[VULN] Admin field was set! Field disallow pattern bypassed!");
            response.put("exploitation_confirmed", true);
        }

        return ResponseEntity.ok(response);
    }

    /**
     * Configure DataBinder to disallow sensitive fields
     * VULNERABLE: Case-insensitive matching fails in Turkish locale
     */
    @InitBinder("userData")
    public void initBinder(WebDataBinder binder) {
        // VULNERABLE: Attempt to block sensitive fields
        // In Turkish locale, field names with 'I' may bypass this protection
        binder.setDisallowedFields("isAdmin", "role");

        System.out.println("[*] DataBinder configured with disallowed fields: isAdmin, role");
        System.out.println("[*] Locale: " + System.getProperty("user.language") + "_" + System.getProperty("user.country"));
    }

    @GetMapping("/vulnerable")
    public ResponseEntity<Map<String, Object>> vulnerableInfo() {
        Map<String, Object> info = new HashMap<>();
        info.put("vulnerability", "CVE-2024-38820");
        info.put("description", "DataBinder case-insensitive field bypass via Turkish locale");
        info.put("disallowed_fields", new String[]{"isAdmin", "role"});
        info.put("locale", System.getProperty("user.language") + "_" + System.getProperty("user.country"));
        info.put("attack_vector", "Submit form with field names that bypass lowercase matching in Turkish locale");
        info.put("example_bypass", "Use 'IsAdmin' or 'ISADMIN' which may not match 'isadmin' in Turkish locale");
        return ResponseEntity.ok(info);
    }
}
