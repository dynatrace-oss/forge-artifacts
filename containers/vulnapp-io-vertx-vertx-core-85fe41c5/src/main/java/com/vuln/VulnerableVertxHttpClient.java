package com.vuln;

import io.vertx.core.AbstractVerticle;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientOptions;
import io.vertx.core.http.HttpMethod;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import java.util.concurrent.atomic.AtomicInteger;

public class VulnerableVertxHttpClient extends AbstractVerticle {

    private HttpClient httpClient;
    private AtomicInteger requestCount = new AtomicInteger(0);

    public static void main(String[] args) {
        Vertx vertx = Vertx.vertx();
        vertx.deployVerticle(new VulnerableVertxHttpClient());
    }

    @Override
    public void start() {
        // Create HTTP client - VULNERABLE to FastThreadLocal leak
        HttpClientOptions clientOptions = new HttpClientOptions()
            .setConnectTimeout(5000)
            .setIdleTimeout(30)
            .setMaxPoolSize(10);

        httpClient = vertx.createHttpClient(clientOptions);

        // Create HTTP server to accept requests
        Router router = Router.router(vertx);

        router.get("/").handler(this::handleHealth);
        router.get("/health").handler(this::handleHealth);
        router.get("/vulnerable").handler(this::handleVulnerableEndpoint);
        router.get("/memory-stats").handler(this::handleMemoryStats);
        router.get("/request-count").handler(this::handleRequestCount);

        vertx.createHttpServer()
            .requestHandler(router)
            .listen(8080, result -> {
                if (result.succeeded()) {
                    System.out.println("Vert.x HTTP Client server started on port 8080");
                    System.out.println("CVE-2024-1023: FastThreadLocal memory leak");
                    System.out.println("Vulnerable version: 4.5.0");
                } else {
                    System.err.println("Failed to start server: " + result.cause());
                }
            });
    }

    private void handleHealth(RoutingContext ctx) {
        ctx.response()
            .putHeader("content-type", "text/plain")
            .end("Vert.x HTTP Client Running (CVE-2024-1023)");
    }

    private void handleVulnerableEndpoint(RoutingContext ctx) {
        // Get target host from query parameter
        String targetHost = ctx.request().getParam("host");

        if (targetHost == null || targetHost.isEmpty()) {
            ctx.response()
                .setStatusCode(400)
                .putHeader("content-type", "application/json")
                .end("{\"error\":\"Missing 'host' parameter\"}");
            return;
        }

        // Trigger FastThreadLocal leak by making HTTP client request
        // Each connection to a different host creates new FastThreadLocal instances
        requestCount.incrementAndGet();

        httpClient
            .request(HttpMethod.GET, 80, targetHost, "/")
            .compose(request -> {
                request.setTimeout(5000);
                return request.send();
            })
            .compose(response -> response.body())
            .onSuccess(body -> {
                ctx.response()
                    .putHeader("content-type", "application/json")
                    .end(String.format(
                        "{\"status\":\"success\",\"host\":\"%s\",\"request_count\":%d,\"message\":\"HTTP client request completed\"}",
                        targetHost,
                        requestCount.get()
                    ));
            })
            .onFailure(err -> {
                ctx.response()
                    .putHeader("content-type", "application/json")
                    .end(String.format(
                        "{\"status\":\"failed\",\"host\":\"%s\",\"request_count\":%d,\"error\":\"%s\"}",
                        targetHost,
                        requestCount.get(),
                        err.getMessage()
                    ));
            });
    }

    private void handleMemoryStats(RoutingContext ctx) {
        Runtime runtime = Runtime.getRuntime();
        long totalMemory = runtime.totalMemory();
        long freeMemory = runtime.freeMemory();
        long usedMemory = totalMemory - freeMemory;
        long maxMemory = runtime.maxMemory();

        ctx.response()
            .putHeader("content-type", "application/json")
            .end(String.format(
                "{\"used_mb\":%d,\"total_mb\":%d,\"max_mb\":%d,\"free_mb\":%d}",
                usedMemory / (1024 * 1024),
                totalMemory / (1024 * 1024),
                maxMemory / (1024 * 1024),
                freeMemory / (1024 * 1024)
            ));
    }

    private void handleRequestCount(RoutingContext ctx) {
        ctx.response()
            .putHeader("content-type", "application/json")
            .end(String.format(
                "{\"request_count\":%d}",
                requestCount.get()
            ));
    }
}
