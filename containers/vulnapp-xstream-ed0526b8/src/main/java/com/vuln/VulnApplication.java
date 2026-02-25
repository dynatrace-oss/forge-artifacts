package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting XStream File Deletion Demo");
        System.out.println("[VULN] Package: xstream 1.4.14");
        System.out.println("[VULN] CVE-2020-26259: Arbitrary File Deletion via ReadAllStream$FileStream");
        SpringApplication.run(VulnApplication.class, args);
    }
}
