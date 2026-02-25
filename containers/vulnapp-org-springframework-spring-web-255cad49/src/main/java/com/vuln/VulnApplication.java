package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.web.client.RestTemplate;

@SpringBootApplication
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("[*] Starting Spring Web CVE-2024-22243 Demo Application");
        System.out.println("[VULN] UriComponentsBuilder host validation bypass");
        System.out.println("[*] Port: 8080");
        SpringApplication.run(VulnApplication.class, args);
    }

    @Bean
    public RestTemplate restTemplate() {
        return new RestTemplate();
    }
}
