package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.encrypt.Encryptors;
import org.springframework.security.crypto.encrypt.TextEncryptor;
import org.springframework.security.crypto.keygen.KeyGenerators;

@SpringBootApplication
public class VulnApplication extends WebSecurityConfigurerAdapter {

    public static void main(String[] args) {
        System.out.println("=== CVE-2020-5408: Spring Security Null IV Demo ===");
        System.out.println("Package: spring-security-crypto 5.3.1.RELEASE");
        System.out.println("Vulnerability: Encryptors.queryableText() uses null IV with AES-CBC");
        SpringApplication.run(VulnApplication.class, args);
    }

    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http.csrf().disable()
            .authorizeRequests()
            .antMatchers("/api/**").permitAll()
            .anyRequest().permitAll();
    }

    @Bean
    public TextEncryptor queryableEncryptor() {
        // VULNERABLE: Uses null IV - same plaintext always produces same ciphertext
        return Encryptors.queryableText("supersecretpassword", "deadbeef");
    }

    @Bean
    public TextEncryptor secureEncryptor() {
        // SECURE: Uses random IV - same plaintext produces different ciphertext each time
        return Encryptors.text("supersecretpassword", "deadbeef");
    }

    @Bean
    public BCryptPasswordEncoder bCryptPasswordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
