package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Spring Boot application demonstrating CVE-2021-46877
 * Jackson Databind JsonNode JDK Serialization DoS vulnerability
 */
@SpringBootApplication
public class VulnApplication {
    
    public static void main(String[] args) {
        SpringApplication.run(VulnApplication.class, args);
        System.out.println("[VULN] Jackson Databind DoS Demo Started");
        System.out.println("[VULN] Package: jackson-databind 2.12.5");
        System.out.println("[VULN] CVE-2021-46877: JsonNode JDK Serialization DoS");
        System.out.println("[VULN] Endpoints:");
        System.out.println("[VULN]   GET  / - Health check");
        System.out.println("[VULN]   POST /vulnerable/deserialize - Deserialize JsonNode from bytes");
        System.out.println("[VULN]   POST /vulnerable/jsonnode - Create JsonNode from JSON");
    }
    
    @Bean
    public ObjectMapper objectMapper() {
        return Jackson2ObjectMapperBuilder.json().build();
    }
}
