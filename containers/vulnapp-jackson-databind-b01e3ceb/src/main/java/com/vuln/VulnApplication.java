package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Spring Boot application demonstrating CVE-2020-9548
 * Jackson Databind Polymorphic Deserialization via AnterosDBCPConfig
 */
@SpringBootApplication
public class VulnApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnApplication.class, args);
        System.out.println("[VULN] Jackson Databind RCE Demo Started");
        System.out.println("[VULN] Package: jackson-databind 2.9.10.3");
        System.out.println("[VULN] CVE-2020-9548: Polymorphic Deserialization via AnterosDBCPConfig");
        System.out.println("[VULN] DANGEROUS: enableDefaultTyping() is enabled!");
        System.out.println("[VULN] Endpoints:");
        System.out.println("[VULN]   GET  / - Health check");
        System.out.println("[VULN]   GET  /api/health - API health");
        System.out.println("[VULN]   POST /vulnerable/deserialize - Deserialize arbitrary JSON (VULNERABLE)");
    }

    /**
     * VULNERABLE: ObjectMapper with enableDefaultTyping()
     * This allows polymorphic deserialization attacks
     */
    @Bean
    public ObjectMapper objectMapper() {
        ObjectMapper mapper = new ObjectMapper();
        // VULNERABLE CONFIGURATION!
        // enableDefaultTyping() allows attackers to specify types in JSON
        // Combined with gadget classes like AnterosDBCPConfig, this enables RCE
        mapper.enableDefaultTyping();
        System.out.println("[VULN] WARNING: ObjectMapper configured with enableDefaultTyping() - vulnerable to CVE-2020-9548");
        return mapper;
    }
}
