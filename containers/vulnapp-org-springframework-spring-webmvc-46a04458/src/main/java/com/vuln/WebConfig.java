package com.vuln;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {

    /**
     * VULNERABLE CONFIGURATION:
     * Configure Spring to serve static resources from classpath:/static/
     * CVE-2025-41242: Path traversal through improper URI-encoded path handling
     */
    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        System.out.println("[VULN] Registering static resource handler for /resources/**");
        System.out.println("[VULN] Resources will be served from classpath:/static/");
        
        // VULNERABLE: This configuration is vulnerable to path traversal
        // when deployed on non-compliant servlet containers
        registry.addResourceHandler("/resources/**")
                .addResourceLocations("classpath:/static/");
        
        // Also expose /static/** pattern
        registry.addResourceHandler("/static/**")
                .addResourceLocations("classpath:/static/");
    }
}
