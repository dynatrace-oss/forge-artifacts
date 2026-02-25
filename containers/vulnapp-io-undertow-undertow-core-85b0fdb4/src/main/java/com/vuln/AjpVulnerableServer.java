package com.vuln;

import io.undertow.Undertow;
import io.undertow.UndertowOptions;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.util.Headers;
import org.xnio.Options;
import java.nio.charset.StandardCharsets;

/**
 * Vulnerable Undertow AJP server demonstrating CVE-2024-6162
 * Race condition in URL-encoded path decoding on AJP listener
 */
public class AjpVulnerableServer {
    private static final int HTTP_PORT = 8080;
    private static final int AJP_PORT = 8009;
    private static final String HOST = "0.0.0.0";

    public static void main(String[] args) {
        System.out.println("[*] Starting Undertow server with AJP listener");
        System.out.println("[*] HTTP Port: " + HTTP_PORT);
        System.out.println("[*] AJP Port: " + AJP_PORT);
        System.out.println("[*] Undertow version: " + getUndertowVersion());
        System.out.println("[VULN] CVE-2024-6162: AJP URL-encoded path race condition");
        System.out.println("[VULN] Concurrent requests can cause path decoding buffer reuse");

        Undertow server = Undertow.builder()
                // HTTP listener for health checks
                .addHttpListener(HTTP_PORT, HOST)
                // AJP listener - VULNERABLE to CVE-2024-6162
                // In versions < 2.2.33.Final, concurrent AJP requests reuse the same buffer
                // for URL-decoding, causing path confusion
                .addAjpListener(AJP_PORT, HOST)
                .setServerOption(UndertowOptions.ENABLE_HTTP2, false)
                .setServerOption(UndertowOptions.MAX_CONCURRENT_REQUESTS_PER_CONNECTION, 100)
                .setServerOption(Options.WORKER_IO_THREADS, 4)
                .setServerOption(Options.WORKER_TASK_CORE_THREADS, 8)
                .setHandler(new RootHandler())
                .build();

        server.start();

        System.out.println("[*] Server started successfully");
        System.out.println("[*] Test endpoints:");
        System.out.println("    - http://localhost:" + HTTP_PORT + "/ (health - HTTP)");
        System.out.println("    - http://localhost:" + HTTP_PORT + "/api/health (HTTP)");
        System.out.println("    - http://localhost:" + HTTP_PORT + "/vulnerable (HTTP)");
        System.out.println("    - AJP://localhost:" + AJP_PORT + "/ (vulnerable AJP listener)");
        System.out.println("[INFO] Send concurrent AJP requests with URL-encoded paths to trigger race condition");
        System.out.println("[INFO] Example paths: /test%2Fpath, /api%2Fdata, /resource%2F123");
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
            String protocol = exchange.getProtocol().toString();

            System.out.println("[REQUEST] Protocol: " + protocol + ", Path: " + path);

            if (path.equals("/") || path.equals("/api/health")) {
                handleHealth(exchange);
            } else if (path.equals("/vulnerable")) {
                handleVulnerable(exchange);
            } else if (path.startsWith("/test")) {
                handleTestPath(exchange);
            } else {
                exchange.setStatusCode(404);
                exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
                String response = String.format("Path not found: %s (decoded via %s)", path, protocol);
                exchange.getResponseSender().send(response);
                System.out.println("[404] Path not found: " + path);
            }
        }

        private void handleHealth(HttpServerExchange exchange) {
            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");
            String protocol = exchange.getProtocol().toString();
            String response = String.format(
                "{\n" +
                "  \"status\": \"healthy\",\n" +
                "  \"service\": \"Undertow AJP Server\",\n" +
                "  \"vulnerability\": \"CVE-2024-6162\",\n" +
                "  \"cwe\": \"CWE-400\",\n" +
                "  \"protocol\": \"%s\",\n" +
                "  \"ajp_port\": %d,\n" +
                "  \"http_port\": %d\n" +
                "}",
                protocol,
                AJP_PORT,
                HTTP_PORT
            );
            exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
        }

        private void handleVulnerable(HttpServerExchange exchange) {
            // VULNERABILITY: This endpoint exposes the path decoding behavior
            // When accessed via AJP with URL-encoded paths in concurrent requests,
            // the buffer reuse can cause path confusion

            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");

            String path = exchange.getRequestPath();
            String relativePath = exchange.getRelativePath();
            String protocol = exchange.getProtocol().toString();

            String response = String.format(
                "Vulnerable AJP endpoint\n" +
                "Protocol: %s\n" +
                "Decoded Path: %s\n" +
                "Relative Path: %s\n" +
                "\n" +
                "VULNERABILITY: In Undertow < 2.2.33.Final, concurrent AJP requests\n" +
                "can cause URL-encoded path buffer reuse, leading to path confusion.\n" +
                "Send concurrent requests with URL-encoded paths to trigger the race condition.",
                protocol, path, relativePath
            );

            exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
        }

        private void handleTestPath(HttpServerExchange exchange) {
            // Test endpoint to verify path decoding
            exchange.setStatusCode(200);
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");

            String path = exchange.getRequestPath();
            String response = String.format("Test endpoint accessed: %s", path);
            exchange.getResponseSender().send(response, StandardCharsets.UTF_8);
            System.out.println("[TEST] Path accessed: " + path);
        }
    }
}
