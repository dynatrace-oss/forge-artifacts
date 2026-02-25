package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting XStream RCE Demo");
        System.out.println("[VULN] Package: xstream 1.4.13");
        System.out.println("[VULN] CVE-2020-26217: RCE via ImageIO$ContainsFilter gadget");
        SpringApplication.run(VulnApplication.class, args);
    }
}
