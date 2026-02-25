package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN-APP] Starting CVE-2015-5262 HttpClient SSL Handshake Timeout Bypass Demo");
        System.out.println("[VULN-APP] Package: org.apache.httpcomponents:httpclient:4.3.3");
        SpringApplication.run(VulnApplication.class, args);
    }
}
