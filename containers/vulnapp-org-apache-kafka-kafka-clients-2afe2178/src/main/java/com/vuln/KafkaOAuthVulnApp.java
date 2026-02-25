package com.vuln;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.common.serialization.StringSerializer;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class KafkaOAuthVulnApp {
    private static final int PORT = 8080;

    public static void main(String[] args) throws Exception {
        System.out.println("Starting Kafka SASL/OAUTHBEARER Vulnerable Application...");
        System.out.println("CVE-2025-27817: Arbitrary file read and SSRF via OAUTHBEARER config");
        System.out.println("Version: kafka-clients 3.5.2");

        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);
        server.createContext("/", new HealthHandler());
        server.createContext("/api/health", new HealthHandler());
        server.createContext("/vulnerable", new VulnerableHandler());
        server.setExecutor(null);
        server.start();

        System.out.println("Server started on port " + PORT);
        System.out.println("Endpoints:");
        System.out.println("  GET  / - Health check");
        System.out.println("  POST /vulnerable - Create Kafka producer with user-supplied OAuth config (VULNERABLE)");
    }

    static class HealthHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String response = "OK - Kafka OAUTHBEARER Vulnerable App";
            exchange.sendResponseHeaders(200, response.length());
            OutputStream os = exchange.getResponseBody();
            os.write(response.getBytes());
            os.close();
        }
    }

    static class VulnerableHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod())) {
                String response = "Method not allowed. Use POST.";
                exchange.sendResponseHeaders(405, response.length());
                OutputStream os = exchange.getResponseBody();
                os.write(response.getBytes());
                os.close();
                return;
            }

            try {
                // Read request body
                InputStreamReader isr = new InputStreamReader(exchange.getRequestBody(), StandardCharsets.UTF_8);
                BufferedReader br = new BufferedReader(isr);
                StringBuilder requestBody = new StringBuilder();
                String line;
                while ((line = br.readLine()) != null) {
                    requestBody.append(line);
                }

                // Parse configuration from request
                Map<String, String> userConfig = parseConfig(requestBody.toString());

                System.out.println("[VULN] Creating Kafka producer with user-supplied OAuth config:");
                for (Map.Entry<String, String> entry : userConfig.entrySet()) {
                    System.out.println("  " + entry.getKey() + " = " + entry.getValue());
                }

                // VULNERABILITY: User-controlled SASL/OAUTHBEARER configuration
                Properties props = new Properties();
                props.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, "localhost:9092");
                props.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
                props.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
                
                // Configure SASL/OAUTHBEARER
                props.put("security.protocol", "SASL_PLAINTEXT");
                props.put("sasl.mechanism", "OAUTHBEARER");
                
                // CRITICAL: Allow user to specify OAuth endpoint URLs
                // This is the vulnerability - file:// URLs will be accessed
                for (Map.Entry<String, String> entry : userConfig.entrySet()) {
                    props.put(entry.getKey(), entry.getValue());
                }

                StringBuilder responseMsg = new StringBuilder();
                responseMsg.append("OAuth configuration accepted\n");
                
                // Add timeouts to prevent hanging
                props.put(ProducerConfig.REQUEST_TIMEOUT_MS_CONFIG, "2000");
                props.put(ProducerConfig.MAX_BLOCK_MS_CONFIG, "2000");

                try {
                    // CRITICAL: Creating KafkaProducer will trigger file:// URL access
                    // The OAuth handler attempts to fetch token/JWKS from the URLs
                    System.out.println("[VULN] Attempting to create producer with OAuth config...");
                    KafkaProducer<String, String> producer = new KafkaProducer<>(props);
                    
                    responseMsg.append("Producer created (OAuth URLs may have been accessed)\n");
                    
                    try {
                        producer.close();
                    } catch (Exception e) {
                        // Ignore close errors
                    }
                } catch (Exception e) {
                    // Error messages may contain file contents or reveal filesystem structure
                    String errorMsg = e.getMessage();
                    responseMsg.append("Error during OAuth configuration: ").append(errorMsg).append("\n");
                    
                    System.out.println("[EXPLOIT] Error message (may contain file contents): " + errorMsg);
                    
                    // Check if error message leaks file contents
                    if (errorMsg != null && (errorMsg.contains("SECRET") || errorMsg.contains("PASSWORD") || errorMsg.contains("API") || errorMsg.length() > 100)) {
                        responseMsg.append("\n[LEAKED] Possible file contents in error:\n");
                        responseMsg.append(errorMsg).append("\n");
                    }
                    
                    // Include stack trace which may contain file contents
                    StringWriter sw = new StringWriter();
                    PrintWriter pw = new PrintWriter(sw);
                    e.printStackTrace(pw);
                    String stackTrace = sw.toString();
                    System.out.println("[DEBUG] Full stack trace:\n" + stackTrace);
                }

                String finalResponse = responseMsg.toString();
                exchange.sendResponseHeaders(200, finalResponse.getBytes().length);
                OutputStream os = exchange.getResponseBody();
                os.write(finalResponse.getBytes());
                os.close();

            } catch (Exception e) {
                System.out.println("[ERROR] Request handling failed: " + e.getMessage());
                e.printStackTrace();
                String response = "Internal server error: " + e.getMessage();
                exchange.sendResponseHeaders(500, response.getBytes().length);
                OutputStream os = exchange.getResponseBody();
                os.write(response.getBytes());
                os.close();
            }
        }

        private Map<String, String> parseConfig(String body) {
            Map<String, String> config = new HashMap<>();
            String[] pairs = body.split("&");
            for (String pair : pairs) {
                String[] keyValue = pair.split("=", 2);
                if (keyValue.length == 2) {
                    try {
                        String key = URLDecoder.decode(keyValue[0], StandardCharsets.UTF_8.name());
                        String value = URLDecoder.decode(keyValue[1], StandardCharsets.UTF_8.name());
                        config.put(key, value);
                    } catch (UnsupportedEncodingException e) {
                        // Ignore
                    }
                }
            }
            return config;
        }
    }
}
