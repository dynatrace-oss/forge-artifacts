package com.vuln;

import io.vertx.core.AbstractVerticle;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.core.net.JksOptions;

public class VulnerableVertxApp extends AbstractVerticle {

    public static void main(String[] args) {
        Vertx vertx = Vertx.vertx();
        vertx.deployVerticle(new VulnerableVertxApp());
    }

    @Override
    public void start() {
        // Configure TLS with SNI support - VULNERABLE configuration
        HttpServerOptions options = new HttpServerOptions()
            .setSsl(true)
            .setUseAlpn(true)
            .setSni(true)  // SNI enabled - triggers vulnerability
            .setKeyStoreOptions(
                new JksOptions()
                    .setPath("/app/keystore.jks")
                    .setPassword("changeit")
            );

        HttpServer server = vertx.createHttpServer(options);

        server.requestHandler(req -> {
            String path = req.path();

            if ("/".equals(path) || "/health".equals(path)) {
                req.response()
                    .putHeader("content-type", "text/plain")
                    .end("Vert.x TLS+SNI Server Running (CVE-2024-1300)");
            } else if ("/vulnerable".equals(path)) {
                // Endpoint that demonstrates server is handling TLS+SNI
                String sniServerName = req.connection().indicatedServerName();
                req.response()
                    .putHeader("content-type", "application/json")
                    .end(String.format(
                        "{\"status\":\"ok\",\"sni_name\":\"%s\",\"message\":\"Server processing SNI requests\"}",
                        sniServerName != null ? sniServerName : "none"
                    ));
            } else if ("/memory-stats".equals(path)) {
                // Endpoint to check memory usage
                Runtime runtime = Runtime.getRuntime();
                long totalMemory = runtime.totalMemory();
                long freeMemory = runtime.freeMemory();
                long usedMemory = totalMemory - freeMemory;
                long maxMemory = runtime.maxMemory();

                req.response()
                    .putHeader("content-type", "application/json")
                    .end(String.format(
                        "{\"used_mb\":%d,\"total_mb\":%d,\"max_mb\":%d,\"free_mb\":%d}",
                        usedMemory / (1024 * 1024),
                        totalMemory / (1024 * 1024),
                        maxMemory / (1024 * 1024),
                        freeMemory / (1024 * 1024)
                    ));
            } else {
                req.response().setStatusCode(404).end("Not Found");
            }
        });

        server.listen(8080, result -> {
            if (result.succeeded()) {
                System.out.println("Vert.x HTTPS server with SNI started on port 8080");
                System.out.println("CVE-2024-1300: Memory leak via fake SNI server names");
                System.out.println("Vulnerable version: 4.5.1");
            } else {
                System.err.println("Failed to start server: " + result.cause());
            }
        });
    }
}
