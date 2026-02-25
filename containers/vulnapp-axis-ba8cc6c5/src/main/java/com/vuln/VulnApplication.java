package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting Apache Axis Hostname Bypass Demo");
        System.out.println("[VULN] Package: axis:axis:1.4");
        System.out.println("[VULN] CVE-2014-3596: SSL hostname verification bypass");
        SpringApplication.run(VulnApplication.class, args);
    }
}
