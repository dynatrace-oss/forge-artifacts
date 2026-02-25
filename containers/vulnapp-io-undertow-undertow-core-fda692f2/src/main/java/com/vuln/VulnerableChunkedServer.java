package com.vuln;

import io.undertow.Undertow;
import io.undertow.UndertowOptions;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.util.Headers;
import io.undertow.util.HttpString;
import org.xnio.Options;
import org.xnio.SslClientAuthMode;

import javax.net.ssl.*;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.KeyStore;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Vulnerable Undertow server demonstrating chunked response termination bug
 * CVE-2024-5971: Chunked response hangs after body flush (Java 17 + TLSv1.3)
 */
public class VulnerableChunkedServer {

    private static final AtomicInteger requestCounter = new AtomicInteger(0);

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));

        System.out.println("Starting Undertow server with HTTPS and chunked encoding...");
        System.out.println("CVE-2024-5971: Chunked response termination bug (Java 17 + TLSv1.3)");
        System.out.println("Port: " + port);
        System.out.println("Java version: " + System.getProperty("java.version"));

        // Setup SSL context with TLSv1.3
        SSLContext sslContext = createSSLContext();

        Undertow server = Undertow.builder()
                .addHttpsListener(port, "0.0.0.0", sslContext)
                .setServerOption(UndertowOptions.ENABLE_HTTP2, false)  // Disable HTTP/2 to use HTTP/1.1 with TLS
                .setHandler(exchange -> {
                    int count = requestCounter.incrementAndGet();
                    String path = exchange.getRelativePath();

                    if (path.equals("/") || path.equals("/health")) {
                        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
                        exchange.getResponseSender().send("OK - Request #" + count);
                    } else if (path.equals("/vulnerable")) {
                        handleVulnerableChunkedResponse(exchange, count);
                    } else if (path.equals("/api/health")) {
                        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");
                        exchange.getResponseSender().send("{\"status\":\"healthy\",\"requests\":" + count + "}");
                    } else if (path.equals("/stats")) {
                        handleStats(exchange, count);
                    } else {
                        exchange.setStatusCode(404);
                        exchange.getResponseSender().send("Not Found");
                    }
                })
                .build();

        server.start();
        System.out.println("Server started on HTTPS port " + port + " with TLSv1.3");
        System.out.println("Endpoints:");
        System.out.println("  GET  https://localhost:" + port + "/              - Health check");
        System.out.println("  GET  https://localhost:" + port + "/vulnerable    - Trigger chunked response bug");
        System.out.println("  POST https://localhost:" + port + "/vulnerable    - Trigger chunked response bug");
        System.out.println("  GET  https://localhost:" + port + "/stats         - Connection statistics");
        System.out.println("  GET  https://localhost:" + port + "/api/health    - JSON health check");
    }

    private static SSLContext createSSLContext() throws Exception {
        // Load keystore
        KeyStore keyStore = KeyStore.getInstance("JKS");
        String keystorePath = System.getenv().getOrDefault("KEYSTORE_PATH", "/app/keystore.jks");
        String keystorePassword = "changeit";

        try (FileInputStream fis = new FileInputStream(keystorePath)) {
            keyStore.load(fis, keystorePassword.toCharArray());
        }

        // Setup key manager factory
        KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, keystorePassword.toCharArray());

        // Setup trust manager factory
        TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(keyStore);

        // Create SSL context with TLSv1.3
        SSLContext sslContext = SSLContext.getInstance("TLSv1.3");
        sslContext.init(keyManagerFactory.getKeyManagers(), trustManagerFactory.getTrustManagers(), null);

        return sslContext;
    }

    private static void handleVulnerableChunkedResponse(HttpServerExchange exchange, int count) {
        // Enable chunked transfer encoding
        exchange.getResponseHeaders().put(Headers.TRANSFER_ENCODING, "chunked");
        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");

        // Send response in chunks
        try {
            // Chunk 1
            String chunk1 = "Request #" + count + " - Processing chunked response...\n";
            exchange.getResponseSender().send(chunk1);

            // Chunk 2
            String chunk2 = "This is a chunked response that will hang...\n";
            exchange.getResponseSender().send(chunk2);

            // Chunk 3
            String chunk3 = "The chunked response terminator (0\\r\\n) will not be sent properly.\n";
            exchange.getResponseSender().send(chunk3);

            // At this point, with Java 17 + TLSv1.3, the 0\r\n terminator is not sent
            // causing the client to hang waiting for more data

        } catch (Exception e) {
            System.err.println("Error handling chunked response: " + e.getMessage());
        }
    }

    private static void handleStats(HttpServerExchange exchange, int count) {
        Runtime runtime = Runtime.getRuntime();
        long usedMemory = (runtime.totalMemory() - runtime.freeMemory()) / 1024 / 1024;
        long maxMemory = runtime.maxMemory() / 1024 / 1024;

        String stats = String.format(
            "Server Statistics:\n" +
            "Requests: %d\n" +
            "Memory Used: %d MB\n" +
            "Memory Max: %d MB\n" +
            "Java Version: %s\n" +
            "Active Threads: %d",
            count, usedMemory, maxMemory,
            System.getProperty("java.version"),
            Thread.activeCount()
        );

        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/plain");
        exchange.getResponseSender().send(stats);
    }
}
