package com.vuln;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.common.serialization.StringSerializer;
import org.apache.kafka.common.serialization.StringDeserializer;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import org.apache.kafka.common.config.AbstractConfig;
import org.apache.kafka.common.config.ConfigDef;
import org.apache.kafka.common.config.ConfigDef.Type;
import org.apache.kafka.common.config.ConfigDef.Importance;
import org.apache.kafka.common.config.provider.ConfigProvider;
import org.apache.kafka.common.config.provider.FileConfigProvider;
import org.apache.kafka.common.config.provider.DirectoryConfigProvider;
import org.apache.kafka.common.config.provider.EnvVarConfigProvider;

public class KafkaVulnApp {
    private static final int PORT = 8080;

    public static void main(String[] args) throws Exception {
        System.out.println("Starting Kafka ConfigProvider Vulnerable Application...");
        System.out.println("CVE-2024-31141: Privilege escalation via ConfigProvider");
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
        System.out.println("  POST /vulnerable - Create Kafka producer with user-supplied config (VULNERABLE)");
    }

    static class HealthHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String response = "OK - Kafka ConfigProvider Vulnerable App";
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

                System.out.println("[VULN] Creating Kafka producer with user-supplied config:");
                for (Map.Entry<String, String> entry : userConfig.entrySet()) {
                    System.out.println("  " + entry.getKey() + " = " + entry.getValue());
                }

                // VULNERABILITY: User-controlled configuration including ConfigProvider
                Properties props = new Properties();
                props.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, "localhost:9092");
                props.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
                props.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());

                // CRITICAL: Enable automatic ConfigProvider resolution
                // This is the vulnerability - allowing user to control config.providers
                props.put("config.providers", "file,directory,env");
                props.put("config.providers.file.class", "org.apache.kafka.common.config.provider.FileConfigProvider");
                props.put("config.providers.directory.class", "org.apache.kafka.common.config.provider.DirectoryConfigProvider");
                props.put("config.providers.env.class", "org.apache.kafka.common.config.provider.EnvVarConfigProvider");

                // Apply user-supplied configuration WITHOUT validation
                // This allows exploitation via FileConfigProvider, DirectoryConfigProvider, EnvVarConfigProvider
                // User can now inject references like ${file:/app/resources/secrets.txt:SECRET_API_KEY}
                for (Map.Entry<String, String> entry : userConfig.entrySet()) {
                    props.put(entry.getKey(), entry.getValue());
                }

                StringBuilder responseMsg = new StringBuilder();
                boolean success = false;

                // Set a network timeout to prevent hanging
                props.put(ProducerConfig.REQUEST_TIMEOUT_MS_CONFIG, "2000");
                props.put(ProducerConfig.MAX_BLOCK_MS_CONFIG, "2000");
                props.put(ProducerConfig.CONNECTIONS_MAX_IDLE_MS_CONFIG, "2000");

                System.out.println("[DEBUG] About to start ConfigProvider resolution");
                System.out.flush();

                // CRITICAL: Test ConfigProvider resolution WITHOUT creating KafkaProducer
                // Use AbstractConfig directly to test ConfigProvider resolution
                System.out.println("[EXPLOIT] Testing ConfigProvider resolution...");
                System.out.flush();

                try {
                    System.out.println("[DEBUG] Creating ConfigDef");
                    System.out.flush();

                    // Create a simple ConfigDef to test ConfigProvider
                    ConfigDef configDef = new ConfigDef()
                        .define("client.id", Type.STRING, "default-client", Importance.LOW, "Client ID")
                        .define("test.value", Type.STRING, "default", Importance.LOW, "Test value");

                    System.out.println("[DEBUG] ConfigDef created, now instantiating ConfigProviders");
                    System.out.flush();

                    // CRITICAL: Instantiate ConfigProviders (this is what Kafka Connect does automatically)
                    // This is the vulnerability - we're enabling ConfigProviders based on user-controlled config
                    Map<String, ConfigProvider> configProviders = new HashMap<>();

                    // Instantiate FileConfigProvider
                    FileConfigProvider fileProvider = new FileConfigProvider();
                    fileProvider.configure(Collections.emptyMap());
                    configProviders.put("file", fileProvider);

                    // Instantiate DirectoryConfigProvider
                    DirectoryConfigProvider dirProvider = new DirectoryConfigProvider();
                    dirProvider.configure(Collections.emptyMap());
                    configProviders.put("directory", dirProvider);

                    // Instantiate EnvVarConfigProvider
                    EnvVarConfigProvider envProvider = new EnvVarConfigProvider();
                    envProvider.configure(Collections.emptyMap());
                    configProviders.put("env", envProvider);

                    System.out.println("[DEBUG] ConfigProviders instantiated, now creating AbstractConfig");
                    System.out.flush();

                    // Create AbstractConfig WITH ConfigProviders - this will trigger automatic resolution
                    // This is equivalent to what Kafka Connect does
                    // CRITICAL: AbstractConfig resolves ConfigProvider references IN-PLACE in the props object
                    AbstractConfig config = new AbstractConfig(configDef, props, configProviders, false);

                    // Get the resolved client.id value from the props object
                    // AbstractConfig modifies the props object during construction to resolve ${} references
                    String resolvedClientId = props.getProperty("client.id");
                    System.out.println("[EXPLOIT] Resolved client.id from props: " + resolvedClientId);

                    responseMsg.append("ConfigProvider resolution successful!\n");
                    responseMsg.append("Resolved client.id: ").append(resolvedClientId).append("\n");

                    // If the file was read, the resolved value will contain file contents
                    if (resolvedClientId != null && !resolvedClientId.startsWith("${")) {
                        responseMsg.append("\n[SUCCESS] File contents resolved:\n");
                        responseMsg.append(resolvedClientId).append("\n");
                        System.out.println("[EXPLOIT SUCCESS] File read via ConfigProvider!");
                        success = true;
                    }

                    // Now try to create producer which will use the resolved config values
                    System.out.println("[EXPLOIT] Attempting to create producer...");
                    KafkaProducer<String, String> producer = null;
                    try {
                        // Use ExecutorService with timeout to prevent hanging
                        ExecutorService executor = Executors.newSingleThreadExecutor();
                        Future<KafkaProducer<String, String>> future = executor.submit(() -> new KafkaProducer<String, String>(props));

                        try {
                            producer = future.get(3, TimeUnit.SECONDS);

                            // Extract the resolved client.id from the producer's metrics
                            // The producer internally resolves ConfigProvider references
                            if (producer != null && producer.metrics() != null) {
                                // Get clientId from metrics reporter
                                String metricsClientId = null;
                                for (var metric : producer.metrics().values()) {
                                    if (metric.metricName().tags().containsKey("client-id")) {
                                        metricsClientId = metric.metricName().tags().get("client-id");
                                        break;
                                    }
                                }

                                if (metricsClientId != null && !metricsClientId.startsWith("${")) {
                                    System.out.println("[EXPLOIT SUCCESS] Extracted resolved client.id from producer: " + metricsClientId);
                                    responseMsg.append("Producer created successfully\n");
                                    responseMsg.append("\n[SUCCESS] ConfigProvider resolved file contents:\n");
                                    responseMsg.append("Leaked value: ").append(metricsClientId).append("\n");
                                    success = true;
                                } else {
                                    responseMsg.append("Producer created successfully\n");
                                }
                            } else {
                                responseMsg.append("Producer created successfully\n");
                            }
                        } catch (TimeoutException e) {
                            future.cancel(true);
                            responseMsg.append("Producer creation timed out (expected without Kafka broker)\n");
                            System.out.println("[INFO] Producer creation timed out");
                        } finally {
                            executor.shutdownNow();
                        }
                    } catch (Exception prodEx) {
                        responseMsg.append("Producer creation failed: ").append(prodEx.getMessage()).append("\n");
                        System.out.println("[INFO] Producer creation failed: " + prodEx.getMessage());
                    }

                    if (producer != null) {
                        try {
                            producer.close();
                        } catch (Exception closeEx) {
                            System.out.println("[INFO] Close failed: " + closeEx.getMessage());
                        }
                    }
                } catch (Exception e) {
                    // Error messages may leak file contents or reveal filesystem structure
                    responseMsg.append("Error creating Kafka producer: ").append(e.getMessage()).append("\n");
                    System.out.println("[EXPLOIT] Error during producer creation: " + e.getMessage());

                    // Log full stack trace which may contain file contents
                    StringWriter sw = new StringWriter();
                    PrintWriter pw = new PrintWriter(sw);
                    e.printStackTrace(pw);
                    String stackTrace = sw.toString();
                    System.out.println(stackTrace);

                    // Include stack trace in response (which may leak file contents)
                    responseMsg.append("\nStack trace:\n").append(stackTrace);
                }

                String finalResponse = responseMsg.toString();
                try {
                    exchange.sendResponseHeaders(200, finalResponse.getBytes().length);
                    OutputStream os = exchange.getResponseBody();
                    os.write(finalResponse.getBytes());
                    os.flush();
                    os.close();
                    System.out.println("[INFO] Response sent: " + finalResponse.substring(0, Math.min(100, finalResponse.length())));
                } catch (Exception respEx) {
                    System.out.println("[ERROR] Failed to send response: " + respEx.getMessage());
                }

            } catch (Exception e) {
                System.out.println("[ERROR] Request handling failed: " + e.getMessage());
                e.printStackTrace();
                try {
                    String response = "Internal server error: " + e.getMessage();
                    exchange.sendResponseHeaders(500, response.getBytes().length);
                    OutputStream os = exchange.getResponseBody();
                    os.write(response.getBytes());
                    os.flush();
                    os.close();
                } catch (Exception respEx) {
                    System.out.println("[ERROR] Failed to send error response: " + respEx.getMessage());
                }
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
