package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN-APP] Starting CVE-2014-3577 HttpClient Hostname Bypass Demo");
        System.out.println("[VULN-APP] Package: org.apache.httpcomponents:httpclient:4.3.4");
        SpringApplication.run(VulnApplication.class, args);
    }
}
