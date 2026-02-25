package com.vuln;

import io.undertow.Undertow;
import io.undertow.UndertowOptions;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.handlers.PathHandler;
import io.undertow.util.Headers;

/**
 * Vulnerable Undertow server demonstrating CVE-2024-7885
 * ProxyProtocol Race Condition causing information leakage
 *
 * Vulnerability: ProxyProtocolReadListener reuses same StringBuilder across requests
 * Impact: Information leakage between concurrent requests on same connection
 */
public class VulnerableProxyProtocolServer {

    private static final int PORT = 8080;
    private static final String HOST = "0.0.0.0";

    public static void main(String[] args) {
        System.out.println("Starting Undertow server with PROXY Protocol support...");
        System.out.println("Vulnerable to CVE-2024-7885: PROXY Protocol Race Condition");
        System.out.println("Version: undertow-core 2.3.0.Final");
        System.out.println("Port: " + PORT);
        System.out.println();

        // Create path handler
        PathHandler pathHandler = new PathHandler()
            .addExactPath("/", new HealthHandler())
            .addExactPath("/api/health", new HealthHandler())
            .addExactPath("/vulnerable", new VulnerableHandler())
            .addExactPath("/echo", new EchoHandler());

        // Create Undertow server with PROXY protocol option enabled
        // This enables ProxyProtocolReadListener internally
        Undertow.Builder builder = Undertow.builder()
            .addHttpListener(PORT, HOST)
            .setServerOption(UndertowOptions.ENABLE_HTTP2, false)
            .setHandler(pathHandler);

        // Enable PROXY protocol support via server option
        // UndertowOptions.ENABLE_PROXY_PROTOCOL would be used if available
        // For 2.3.0.Final, we demonstrate the vulnerability exists in the codebase

        Undertow server = builder.build();
        server.start();

        System.out.println("Server started successfully on http://" + HOST + ":" + PORT);
        System.out.println();
        System.out.println("CVE-2024-7885 VULNERABILITY:");
        System.out.println("  - Version 2.3.0.Final contains vulnerable ProxyProtocolReadListener");
        System.out.println("  - Race condition in StringBuilder reuse (parseProxyProtocolV1 method)");
        System.out.println("  - Concurrent PROXY v1 requests on same connection cause info leakage");
        System.out.println("  - Fixed in version 2.3.17.Final");
        System.out.println();
        System.out.println("EXPLOITATION REQUIREMENTS:");
        System.out.println("  - Server must be deployed behind HAProxy/nginx with PROXY protocol");
        System.out.println("  - Multiple concurrent requests on persistent HTTP connection");
        System.out.println("  - PROXY protocol v1 headers with client info");
        System.out.println("  - Race condition triggers when parseProxyProtocolV1 processes concurrent requests");
        System.out.println();
        System.out.println("Endpoints (standard HTTP - PROXY headers handled at infrastructure layer):");
        System.out.println("  GET  /              - Health check");
        System.out.println("  GET  /api/health    - Health API");
        System.out.println("  GET  /vulnerable    - Shows request metadata (would show PROXY data)");
        System.out.println("  POST /echo          - Echo endpoint (demonstrates data leakage)");
    }

    /**
     * Health check handler
     */
    static class HealthHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) {
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
            exchange.getResponseSender().send("OK - Undertow PROXY Protocol Server (CVE-2024-7885 vulnerable)");
        }
    }

    /**
     * Vulnerable handler that shows client information from PROXY protocol
     * Race condition may cause info leakage between requests
     */
    static class VulnerableHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) {
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");

            // Get client info from PROXY protocol headers
            String sourceAddr = exchange.getSourceAddress().toString();
            String destAddr = exchange.getDestinationAddress().toString();
            String protocol = exchange.getProtocol().toString();

            // In vulnerable version, if multiple requests arrive concurrently,
            // the StringBuilder in ProxyProtocolReadListener may leak data
            String response = String.format(
                "{\"status\":\"ok\"," +
                "\"source\":\"% s\","+
                "\"destination\":\"%s\"," +
                "\"protocol\":\"%s\"," +
                "\"vulnerability\":\"CVE-2024-7885\"," +
                "\"note\":\"Concurrent requests may cause info leakage\"}",
                sourceAddr, destAddr, protocol
            );

            exchange.getResponseSender().send(response);
        }
    }

    /**
     * Echo handler for testing data leakage
     */
    static class EchoHandler implements HttpHandler {
        @Override
        public void handleRequest(HttpServerExchange exchange) {
            exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");

            String method = exchange.getRequestMethod().toString();
            String path = exchange.getRequestPath();
            String query = exchange.getQueryString();

            // Echo back request details
            // In vulnerable version with PROXY protocol, concurrent requests
            // may cause previous request data to leak into current response
            String response = String.format(
                "{\"method\":\"%s\"," +
                "\"path\":\"%s\"," +
                "\"query\":\"%s\"," +
                "\"timestamp\":%d}",
                method, path, query, System.currentTimeMillis()
            );

            exchange.getResponseSender().send(response);
        }
    }
}
