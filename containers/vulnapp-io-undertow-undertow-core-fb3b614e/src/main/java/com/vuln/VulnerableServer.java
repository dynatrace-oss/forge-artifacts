package com.vuln;

import io.undertow.Undertow;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.handlers.LearningPushHandler;
import io.undertow.util.Headers;

import java.util.concurrent.atomic.AtomicInteger;

/**
 * Vulnerable Undertow server with learning-push handler configured with default maxAge=-1
 * Demonstrates CVE-2024-3653 - Memory leak in LearningPushHandler
 */
public class VulnerableServer {

    private static final AtomicInteger requestCounter = new AtomicInteger(0);

    public static void main(String[] args) {
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));

        System.out.println("Starting Undertow server with vulnerable learning-push handler...");
        System.out.println("CVE-2024-3653: Memory leak via LearningPushHandler with maxAge=-1");
        System.out.println("Port: " + port);

        // Create base handler
        HttpHandler baseHandler = new HttpHandler() {
            @Override
            public void handleRequest(HttpServerExchange exchange) throws Exception {
                int count = requestCounter.incrementAndGet();

                String path = exchange.getRelativePath();

                if (path.equals("/") || path.equals("/health")) {
                    exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
                    exchange.getResponseSender().send("OK - Request #" + count);
                } else if (path.equals("/vulnerable")) {
                    handleVulnerableEndpoint(exchange, count);
                } else if (path.equals("/api/health")) {
                    exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");
                    exchange.getResponseSender().send("{\"status\":\"healthy\",\"requests\":" + count + "}");
                } else if (path.equals("/stats")) {
                    Runtime runtime = Runtime.getRuntime();
                    long usedMemory = (runtime.totalMemory() - runtime.freeMemory()) / 1024 / 1024;
                    long maxMemory = runtime.maxMemory() / 1024 / 1024;

                    String stats = String.format(
                        "Memory Stats:\nUsed: %d MB\nMax: %d MB\nRequests: %d",
                        usedMemory, maxMemory, count
                    );

                    exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
                    exchange.getResponseSender().send(stats);
                } else {
                    exchange.setStatusCode(404);
                    exchange.getResponseSender().send("Not Found");
                }
            }
        };

        // Wrap with vulnerable LearningPushHandler
        // maxAge=-1 (default) causes memory leak - no cleanup of push history
        LearningPushHandler learningPushHandler = new LearningPushHandler(
            100,  // maxEntries
            -1,   // maxAge = -1 (VULNERABLE: no expiration, unbounded memory growth)
            baseHandler
        );

        Undertow server = Undertow.builder()
                .addHttpListener(port, "0.0.0.0")
                .setHandler(learningPushHandler)
                .build();

        server.start();
        System.out.println("Server started on port " + port);
        System.out.println("Endpoints:");
        System.out.println("  GET  /              - Health check");
        System.out.println("  GET  /vulnerable    - Trigger memory leak");
        System.out.println("  POST /vulnerable    - Trigger memory leak with body");
        System.out.println("  GET  /stats         - Memory statistics");
        System.out.println("  GET  /api/health    - JSON health check");
    }

    private static void handleVulnerableEndpoint(HttpServerExchange exchange, int count) {
        // This endpoint triggers the learning-push handler to record push history
        // With maxAge=-1, this data is never cleaned up, causing memory leak

        String clientId = exchange.getRequestHeaders().getFirst("X-Client-ID");
        if (clientId == null) {
            clientId = exchange.getSourceAddress().toString();
        }

        // Simulate response with resources that would be learned for push
        String response = String.format(
            "Request #%d processed for client %s\n" +
            "This request adds entry to LearningPushHandler history (never cleaned up due to maxAge=-1)\n" +
            "Repeated requests cause unbounded memory growth.",
            count, clientId
        );

        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
        exchange.getResponseSender().send(response);
    }
}
