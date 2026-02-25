package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Spring Boot application demonstrating CVE-2020-5397
 * CSRF via CORS Preflight Requests
 */
@SpringBootApplication
public class VulnApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnApplication.class, args);
        System.out.println("[VULN] Spring WebMVC CSRF Demo Started");
        System.out.println("[VULN] Package: spring-webmvc 5.2.2.RELEASE");
        System.out.println("[VULN] CVE-2020-5397: CSRF via CORS Preflight Requests");
        System.out.println("[VULN] WARNING: CORS is globally enabled with permissive settings!");
        System.out.println("[VULN] Endpoints:");
        System.out.println("[VULN]   GET  / - Health check");
        System.out.println("[VULN]   GET  /api/health - API health");
        System.out.println("[VULN]   GET  /api/action - State-changing action via GET (VULNERABLE)");
        System.out.println("[VULN]   POST /api/update - State-changing update endpoint");
        System.out.println("[VULN]   OPTIONS /* - CORS preflight handler");
    }

    /**
     * VULNERABLE: Global CORS configuration allowing all origins
     * CVE-2020-5397: Enables CSRF via CORS preflight requests
     */
    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                // VULNERABLE CONFIGURATION!
                // Allow all origins for CORS - enables cross-origin requests
                registry.addMapping("/**")
                    .allowedOrigins("*")
                    .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                    .allowedHeaders("*")
                    .maxAge(3600);
                System.out.println("[VULN] WARNING: CORS configured to allow ALL origins - vulnerable to CVE-2020-5397");
            }
        };
    }
}
