package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[STARTUP] CVE-2015-6748 - jsoup XSS via unclosed tag parser bypass");
        System.out.println("[STARTUP] jsoup 1.8.2 - TokeniserState EOF drops pending tags");
        SpringApplication.run(VulnApplication.class, args);
    }
}
