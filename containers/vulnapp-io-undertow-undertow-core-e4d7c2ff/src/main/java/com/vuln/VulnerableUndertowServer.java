package com.vuln;

import io.undertow.Undertow;
import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.server.handlers.HttpContinueReadHandler;
import io.undertow.util.Headers;
import io.undertow.util.StatusCodes;

import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryUsage;
import java.nio.ByteBuffer;

/**
 * CVE-2020-10705 - Undertow HTTP Continue Buffer Leak DoS
 *
 * Vulnerability: HttpResponseConduit allocates a pooled buffer for 100-Continue
 * responses. When the server writes a response before reading the request body,
 * this buffer is never released, causing memory exhaustion.
 *
 * Vulnerable functions:
 * 1. HttpContinueReadHandler.handleRequest() - processes Expect: 100-continue
 * 2. HttpServerConnection$2.wrap() - wraps conduit, allocating pooled buffer
 *
 * Vulnerable version: Undertow 2.1.0.Final
 * Fixed in: 2.1.1.Final
 */
public class VulnerableUndertowServer {

    private static final MemoryMXBean memoryBean = ManagementFactory.getMemoryMXBean();
    private static volatile long requestCount = 0;
    private static volatile long continueRequestCount = 0;

    public static void main(String[] args) {
        System.out.println("=== CVE-2020-10705 Vulnerable Undertow Server ===");
        System.out.println("Undertow version: 2.1.0.Final (vulnerable)");
        System.out.println("Vulnerability: Buffer leak in HTTP Continue handling");
        System.out.println("Starting on port 8080...");

        HttpHandler appHandler = new HttpHandler() {
            @Override
            public void handleRequest(HttpServerExchange exchange) throws Exception {
                requestCount++;
                String path = exchange.getRequestPath();

                if ("/api/health".equals(path)) {
                    handleHealth(exchange);
                } else if ("/api/memory".equals(path)) {
                    handleMemory(exchange);
                } else if ("/upload".equals(path)) {
                    handleUpload(exchange);
                } else {
                    handleIndex(exchange);
                }
            }
        };

        // Wrap with HttpContinueReadHandler - this is the vulnerable handler
        // It processes Expect: 100-continue headers and allocates buffers
        HttpHandler continueHandler = new HttpContinueReadHandler(appHandler);

        Undertow server = Undertow.builder()
                .addHttpListener(8080, "0.0.0.0")
                .setHandler(continueHandler)
                .build();

        server.start();
        System.out.println("Server started successfully on port 8080");
        System.out.println("HttpContinueReadHandler active - buffer leak vulnerability enabled");
    }

    private static void handleHealth(HttpServerExchange exchange) {
        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");
        exchange.setStatusCode(StatusCodes.OK);
        exchange.getResponseSender().send("{\"status\":\"UP\",\"cve\":\"CVE-2020-10705\",\"undertow_version\":\"2.1.0.Final\"}");
    }

    private static void handleMemory(HttpServerExchange exchange) {
        MemoryUsage heapUsage = memoryBean.getHeapMemoryUsage();
        MemoryUsage nonHeapUsage = memoryBean.getNonHeapMemoryUsage();

        String json = String.format(
            "{\"heap_used_mb\":%.2f,\"heap_max_mb\":%.2f,\"heap_usage_pct\":%.1f,"
            + "\"non_heap_used_mb\":%.2f,\"total_requests\":%d,\"continue_requests\":%d}",
            heapUsage.getUsed() / 1048576.0,
            heapUsage.getMax() / 1048576.0,
            (heapUsage.getUsed() * 100.0) / heapUsage.getMax(),
            nonHeapUsage.getUsed() / 1048576.0,
            requestCount,
            continueRequestCount
        );

        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");
        exchange.setStatusCode(StatusCodes.OK);
        exchange.getResponseSender().send(json);
    }

    private static void handleUpload(HttpServerExchange exchange) {
        continueRequestCount++;

        // Key vulnerability trigger: respond WITHOUT reading the request body.
        // When Expect: 100-continue is set, HttpResponseConduit allocates a pooled
        // buffer for the 100 Continue response. If we respond directly without
        // reading the body, the buffer is never freed (no freeContinueResponse() exists).
        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "application/json");
        exchange.setStatusCode(StatusCodes.OK);
        exchange.getResponseSender().send("{\"status\":\"accepted\",\"continue_count\":" + continueRequestCount + "}");
    }

    private static void handleIndex(HttpServerExchange exchange) {
        exchange.getResponseHeaders().put(Headers.CONTENT_TYPE, "text/html");
        exchange.setStatusCode(StatusCodes.OK);
        exchange.getResponseSender().send(
            "<html><body>"
            + "<h1>CVE-2020-10705 - Undertow Continue Buffer Leak</h1>"
            + "<p>Undertow 2.1.0.Final - Buffer leak in HTTP Continue handling</p>"
            + "<p>POST to /upload with Expect: 100-continue to trigger leak</p>"
            + "</body></html>"
        );
    }
}
