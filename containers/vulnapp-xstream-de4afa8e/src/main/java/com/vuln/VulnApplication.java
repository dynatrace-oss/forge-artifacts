package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting XStream void DoS Demo");
        System.out.println("[VULN] Package: xstream 1.4.9");
        System.out.println("[VULN] CVE-2017-7957: DoS via void type deserialization");
        SpringApplication.run(VulnApplication.class, args);
    }
}
