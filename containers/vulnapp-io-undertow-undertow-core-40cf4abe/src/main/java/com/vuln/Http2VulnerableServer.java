package com.vuln;

import io.undertow.Undertow;
import io.undertow.UndertowOptions;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.util.Headers;
import org.xnio.Options;
import java.nio.charset.StandardCharsets;

/**
 * Vulnerable HTTP/2 server demonstrating CVE-2025-9784
 * MadeYouReset attack - stream resets without abuse counter increments
 */
public class Http2VulnerableServer {
    private static final int PORT = 8080;
    private static final String HOST = "0.0.0.0";

    public static void main(String[] args) {
        System.out.println("[*] Starting Undertow HTTP/2 server on " + HOST + ":" + PORT);
        System.out.println("[*] Undertow version: " + getUndertowVersion());
        System.out.println("[VULN] CVE-2025-9784: MadeYouReset HTTP/2 stream reset vulnerability");
        System.out.println("[VULN] Server-side stream resets do not trigger abuse counters");

        Undertow server = Undertow.builder()
                .addHttpListener(PORT, HOST)
                // Enable HTTP/2 support
                .setServerOption(UndertowOptions.ENABLE_HTTP2, true)
                .setServerOption(UndertowOptions.HTTP2_SETTINGS_ENABLE_PUSH, false)
                // VULNERABILITY: Default stream reset handling without proper abuse tracking
                // Undertow versions < 2.2.38.Final don't properly track server-initiated resets
                .setServerOption(UndertowOptions.MAX_CONCURRENT_REQUESTS_PER_CONNECTION, 100)
                .setServerOption(Options.WORKER_IO_THREADS, 4)
                .setServerOption(Options.WORKER_TASK_CORE_THREADS, 8)
                .setHandler(new RootHandler())
                .build();

        server.start();

        System.out.println("[*] HTTP/2 server started successfully");
        System.out.println("[*] Test endpoints:");
        System.out.println("    - http://localhost:" + PORT + "/ (health)");
        System.out.println("    - http://localhost:" + PORT + "/api/health");
        System.out.println("    - http://localhost:" + PORT + "/vulnerable (stream reset trigger)");
        System.out.println("[INFO] Use HTTP/2 client to exploit stream reset vulnerability");
    }

    private static String getUndertowVersion() {
        try {
            Package pkg = Undertow.class.getPackage();
            String version = pkg.getImplementationVersion();
            return version != null ? version : "Unknown";
        } catch (Exception e) {
            return "Unknown";
        }
    }

    static class RootHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) throws Exception {
            String path = exchange.getRequestPath();

            if (path.equals("/") || path.equals("/api/health")) {
                handleHealth(exchange);
            } else if (path.equals("/vulnerable")) {
                handleVulnerable(exchange);
            } else {
                exchange.setStatusCode(404);
                exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
                exchange.getResponseSender().send("Not Found");
            }
        }

        private void handleHealth(HttpServerExchange exchange) {
            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");
            String protocol = exchange.getProtocol().toString();
            String response = String.format(
                "{\n" +
                "  \"status\": \"healthy\",\n" +
                "  \"service\": \"Undertow HTTP/2 Server\",\n" +
                "  \"vulnerability\": \"CVE-2025-9784\",\n" +
                "  \"cwe\": \"CWE-404, CWE-770\",\n" +
                "  \"protocol\": \"%s\",\n" +
                "  \"http2_enabled\": %s\n" +
                "}",
                protocol,
                protocol.contains("HTTP/2")
            );
            exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
        }

        private void handleVulnerable(HttpServerExchange exchange) throws Exception {
            // VULNERABILITY: Endpoint that can trigger conditions leading to stream resets
            // In vulnerable versions, malformed requests can cause server-side RST_STREAM
            // without incrementing abuse counters, allowing DoS attacks

            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");

            // Simulate processing that might trigger stream reset in vulnerable versions
            String response = "Vulnerable endpoint - send malformed HTTP/2 frames to trigger stream resets";
            exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
        }
    }
}
