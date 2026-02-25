package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting XStream XXE Demo");
        System.out.println("[VULN] Package: xstream 1.4.8");
        System.out.println("[VULN] CVE-2016-3674: XXE via DomDriver, Dom4JDriver, JDomDriver");
        SpringApplication.run(VulnApplication.class, args);
    }
}
