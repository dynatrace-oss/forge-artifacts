package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[*] Starting Spring MVC CVE-2025-41242 Demo Application");
        System.out.println("[VULN] Path traversal via URI-encoded sequences");
        System.out.println("[*] Serving static resources from /static directory");
        System.out.println("[*] Port: 8080");
        SpringApplication.run(VulnApplication.class, args);
    }
}
