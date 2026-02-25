package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[VULN] Starting RESTEasy MediaType Header Injection Demo");
        System.out.println("[VULN] Package: resteasy-jaxrs 3.9.0.Final");
        System.out.println("[VULN] CVE-2020-1695: MediaTypeHeaderDelegate.isValid() accepts newlines");
        System.out.println("[VULN] Vulnerability: HTTP header injection via CRLF in media type");
        SpringApplication.run(VulnApplication.class, args);
    }
}
