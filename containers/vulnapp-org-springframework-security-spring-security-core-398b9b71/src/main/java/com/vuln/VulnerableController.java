package com.vuln;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/vulnerable")
public class VulnerableController {

    /**
     * Demonstrates locale-dependent case conversion vulnerability
     * Turkish locale: 'İ'.toLowerCase() = 'i\u0307' != 'i'
     */
    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> adminEndpoint(Authentication auth) {
        Map<String, Object> response = new HashMap<>();
        response.put("message", "Admin access granted!");
        response.put("username", auth.getName());
        response.put("authorities", auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList()));
        response.put("vulnerable", true);
        return response;
    }

    /**
     * Demonstrates role check with Turkish locale
     */
    @PostMapping("/check-role")
    public Map<String, Object> checkRole(
            @RequestParam String role,
            @RequestParam(required = false) String locale,
            Authentication auth) {

        Map<String, Object> response = new HashMap<>();

        // Get user roles
        String userRoles = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(", "));

        // Vulnerable: Using locale-dependent case conversion
        Locale targetLocale = locale != null ?
                new Locale(locale.split("_")[0], locale.split("_")[1]) :
                Locale.getDefault();

        String roleLower = role.toLowerCase(targetLocale);
        boolean hasRole = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(a -> a.toLowerCase(targetLocale).equals(roleLower));

        response.put("username", auth.getName());
        response.put("userRoles", userRoles);
        response.put("requestedRole", role);
        response.put("locale", targetLocale.toString());
        response.put("roleNormalized", roleLower);
        response.put("hasRole", hasRole);

        return response;
    }

    /**
     * Demonstrates case-insensitive comparison vulnerability
     */
    @GetMapping("/case-test")
    public Map<String, Object> caseTest(@RequestParam(required = false) String locale) {
        Map<String, Object> response = new HashMap<>();

        String testString = "ADMİN";  // Turkish 'İ'

        // Test with different locales
        Locale defaultLocale = Locale.getDefault();
        Locale turkishLocale = new Locale("tr", "TR");
        Locale targetLocale = locale != null ?
                new Locale(locale.split("_")[0], locale.split("_")[1]) :
                defaultLocale;

        response.put("original", testString);
        response.put("default_lower", testString.toLowerCase(defaultLocale));
        response.put("turkish_lower", testString.toLowerCase(turkishLocale));
        response.put("target_lower", testString.toLowerCase(targetLocale));
        response.put("matches_admin_default", testString.toLowerCase(defaultLocale).equals("admin"));
        response.put("matches_admin_turkish", testString.toLowerCase(turkishLocale).equals("admin"));
        response.put("vulnerability", "Locale-dependent case conversion can bypass authorization");

        return response;
    }
}
