package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        // Set Turkish locale to demonstrate lowercase conversion issue
        System.setProperty("user.language", "tr");
        System.setProperty("user.country", "TR");

        System.out.println("[*] Starting Spring Web CVE-2024-38820 Demo Application");
        System.out.println("[VULN] DataBinder case-insensitive field bypass");
        System.out.println("[*] Locale: Turkish (TR) - demonstrates String.toLowerCase() issue");
        System.out.println("[*] Port: 8080");
        SpringApplication.run(VulnApplication.class, args);
    }
}
