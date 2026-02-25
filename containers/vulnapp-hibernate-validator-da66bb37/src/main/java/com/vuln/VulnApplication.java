package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Spring Boot application demonstrating CVE-2020-10693
 * Hibernate Validator EL Expression Injection Bypass
 *
 * Vulnerability: A bug in the message interpolation processor enables
 * invalid EL expressions to be evaluated as if they were valid.
 * The bypass pattern $\A{expression} circumvents ${} sanitization.
 */
@SpringBootApplication
public class VulnApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnApplication.class, args);
        System.out.println("[VULN] Hibernate Validator EL Injection Demo Started");
        System.out.println("[VULN] Package: hibernate-validator 6.1.2.Final");
        System.out.println("[VULN] CVE-2020-10693: EL Expression Injection via Parser Bypass");
        System.out.println("[VULN] Bypass Payload: $\\A{expression}");
        System.out.println("[VULN] Endpoints:");
        System.out.println("[VULN]   GET  / - Health check");
        System.out.println("[VULN]   GET  /api/health - API health");
        System.out.println("[VULN]   POST /vulnerable/validate - Validate input (VULNERABLE)");
        System.out.println("[VULN]   POST /vulnerable/interpolate - Direct EL interpolation test");
        System.out.println("[VULN]   GET  /config - Check validator configuration");
    }
}
