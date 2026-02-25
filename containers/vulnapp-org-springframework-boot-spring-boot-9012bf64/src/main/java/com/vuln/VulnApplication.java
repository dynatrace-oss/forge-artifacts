package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[*] Starting Spring Boot CVE-2023-20883 Demo Application");
        System.out.println("[VULN] Welcome Page DoS via reverse proxy cache poisoning");
        System.out.println("[*] Spring Boot version: 3.0.5 (vulnerable)");
        System.out.println("[*] Port: 8080");
        SpringApplication.run(VulnApplication.class, args);
    }
}
