package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.boot.jdbc.DataSourceBuilder;
import javax.sql.DataSource;

@SpringBootApplication(exclude = {DataSourceAutoConfiguration.class})
public class VulnApplication {
    public static void main(String[] args) {
        SpringApplication.run(VulnApplication.class, args);
    }

    @Bean
    public DataSource dataSource() {
        // Configure PostgreSQL JDBC with vulnerable preferQueryMode=simple
        // Use environment variable for database host (default to localhost for local testing)
        String dbHost = System.getenv("DB_HOST") != null ? System.getenv("DB_HOST") : "localhost";
        String dbUrl = String.format("jdbc:postgresql://%s:5432/testdb?preferQueryMode=simple", dbHost);

        return DataSourceBuilder.create()
            .driverClassName("org.postgresql.Driver")
            .url(dbUrl)
            .username("testuser")
            .password("testpass")
            .build();
    }
}
