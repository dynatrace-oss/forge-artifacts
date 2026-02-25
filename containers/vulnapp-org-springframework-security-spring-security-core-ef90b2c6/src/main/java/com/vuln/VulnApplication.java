package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.authorization.method.AuthorizationAdvisorProxyFactory;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@SpringBootApplication
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
public class VulnApplication {
    public static void main(String[] args) {
        System.out.println("Starting Spring Security @AuthorizeReturnObject Bypass Demo...");
        SpringApplication.run(VulnApplication.class, args);
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
        UserDetails user = User.builder()
                .username("user")
                .password(passwordEncoder.encode("password"))
                .roles("USER")
                .build();

        UserDetails admin = User.builder()
                .username("admin")
                .password(passwordEncoder.encode("adminpass"))
                .roles("ADMIN")
                .build();

        return new InMemoryUserDetailsManager(user, admin);
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/", "/actuator/health", "/api/health").permitAll()
                        .requestMatchers("/vulnerable/**").authenticated()
                        .anyRequest().authenticated()
                )
                .httpBasic(httpBasic -> {});
        return http.build();
    }

    @Bean
    public SecretDataService secretDataService() {
        // CVE-2024-38810: Create service WITHOUT @Service annotation
        // then wrap it with AuthorizationAdvisorProxyFactory
        // In 6.3.0-6.3.1 with AspectJ, this bypasses @PreAuthorize/@PostAuthorize
        SecretDataService service = new SecretDataService();
        System.out.println("Creating SecretDataService without Spring proxy - using AuthorizationAdvisorProxyFactory");
        AuthorizationAdvisorProxyFactory proxyFactory = AuthorizationAdvisorProxyFactory.withDefaults();
        SecretDataService proxied = (SecretDataService) proxyFactory.proxy(service);
        System.out.println("SecretDataService wrapped with AuthorizationAdvisorProxyFactory: " + proxied.getClass().getName());
        return proxied;
    }
}
