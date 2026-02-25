package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[*] Starting Spring Boot CVE-2025-22235 Demo Application");
        System.out.println("[VULN] EndpointRequest.to() security bypass for disabled/unexposed endpoints");
        System.out.println("[*] Port: 8080");
        SpringApplication.run(VulnApplication.class, args);
    }
}
