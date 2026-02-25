package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting Struts 1 RequestUtils ClassLoader Manipulation Demo");
        System.out.println("[VULN] Package: org.apache.struts:struts-core:1.3.10");
        System.out.println("[VULN] CVE-2014-0114: RequestUtils.populate() allows class property access");
        SpringApplication.run(VulnApplication.class, args);
    }
}
