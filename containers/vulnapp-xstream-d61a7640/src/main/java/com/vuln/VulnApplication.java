package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN-APP] Starting CVE-2013-7285 XStream RCE Demo");
        System.out.println("[VULN-APP] Package: com.thoughtworks.xstream:xstream:1.4.6");
        System.out.println("[VULN-APP] No security framework - all types deserializable");
        SpringApplication.run(VulnApplication.class, args);
    }
}
