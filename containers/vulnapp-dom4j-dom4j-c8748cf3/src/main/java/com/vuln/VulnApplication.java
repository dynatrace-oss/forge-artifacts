package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Spring Boot application demonstrating CVE-2018-1000632
 * dom4j XML Injection via addElement/addAttribute with no input validation
 */
@SpringBootApplication
public class VulnApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnApplication.class, args);
        System.out.println("[VULN] dom4j XML Injection Demo Started");
        System.out.println("[VULN] Package: dom4j:dom4j 1.6.1");
        System.out.println("[VULN] CVE-2018-1000632: XML Injection via addElement/addAttribute");
        System.out.println("[VULN] No validation on element/attribute names - arbitrary characters accepted");
        System.out.println("[VULN] Endpoints:");
        System.out.println("[VULN]   GET  / - Health check");
        System.out.println("[VULN]   GET  /api/health - API health");
        System.out.println("[VULN]   POST /vulnerable/xml/create - Create XML with user-controlled element names");
        System.out.println("[VULN]   POST /vulnerable/xml/attribute - Create XML with user-controlled attribute names");
    }
}
