package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting Spring Security URL Bypass Demo");
        System.out.println("[VULN] Package: spring-security-web 4.1.3.RELEASE");
        System.out.println("[VULN] CVE-2016-9879: URL Encoded Slash Bypass via DefaultHttpFirewall");
        SpringApplication.run(VulnApplication.class, args);
    }
}
