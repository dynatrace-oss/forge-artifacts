package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[STARTUP] CVE-2018-11775 - ActiveMQ TLS Hostname Verification Bypass");
        System.out.println("[STARTUP] ActiveMQ Client 5.15.5 - Missing hostname verification");
        SpringApplication.run(VulnApplication.class, args);
    }
}
