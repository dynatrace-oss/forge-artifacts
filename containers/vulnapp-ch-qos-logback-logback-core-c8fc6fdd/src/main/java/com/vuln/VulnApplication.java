package com.vuln;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.net.server.ServerSocketReceiver;
import org.slf4j.LoggerFactory;
import jakarta.annotation.PostConstruct;

@SpringBootApplication
public class VulnApplication {

    private static final int RECEIVER_PORT = 4561;

    public static void main(String[] args) {
        System.out.println("[*] Starting Logback Receiver DoS Vulnerable Application");
        System.out.println("[*] CVE-2023-6378 - Serialization Vulnerability");
        System.out.println("[*] Logback version: 1.4.11 (VULNERABLE)");
        SpringApplication.run(VulnApplication.class, args);
    }

    @PostConstruct
    public void startLogbackReceiver() {
        System.out.println("[*] Starting Logback ServerSocketReceiver on port " + RECEIVER_PORT);
        System.out.println("[VULN] Receiver accepts serialized log events without validation");
        System.out.println("[VULN] Poisoned serialized data will cause DoS (memory exhaustion)");

        try {
            LoggerContext lc = (LoggerContext) LoggerFactory.getILoggerFactory();

            // VULNERABILITY: Create and start ServerSocketReceiver
            // This receiver deserializes incoming data without validation (CVE-2023-6378)
            ServerSocketReceiver receiver = new ServerSocketReceiver();
            receiver.setContext(lc);
            receiver.setPort(RECEIVER_PORT);

            // Start the receiver in a separate thread
            receiver.start();

            System.out.println("[*] Logback receiver started successfully");
            System.out.println("[*] Listening on port " + RECEIVER_PORT + " for log events");
            System.out.println("[VULN] Send poisoned serialized objects to trigger DoS");

        } catch (Exception e) {
            System.err.println("[ERROR] Failed to start logback receiver: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
